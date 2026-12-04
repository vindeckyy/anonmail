use crate::{
    wire::{
        parse_pinned_endpoint, quorum_client_max_req_frame, quorum_seal_max_frame,
        validate_static_pubkey, NoiseStream, Socks5Isolation, CLIENT_PIR_RESP_FRAME,
        CLIENT_WRITE_RESP_FRAME,
    },
    DaemonError,
};
use anonmail_crypto::{
    locked_mem::LockedEpochSlab,
    pir::{eval_pir_batch, FIXED_PIR_BATCH_SIZE as CRYPTO_FIXED_PIR_BATCH_SIZE},
    vdpf::VdpfKey,
    MAX_DOMAIN_BITS, PURB_LEN,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{watch, RwLock, Semaphore},
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

pub const FIXED_PIR_BATCH_SIZE: usize = CRYPTO_FIXED_PIR_BATCH_SIZE;
pub const MAX_PENDING_WRITES_PER_EPOCH: usize = 256;
pub const MAX_PENDING_EPOCHS: usize = 4;
pub const MAX_CLIENT_CONNS: usize = 128;
pub const MAX_SEAL_CONNS: usize = 4;
const MAX_CONCURRENT_VDPF_EVALS: usize = 8;

// Slabs must be mlocked in production; tests and debug builds may run with a tight RLIMIT_MEMLOCK.
static STRICT_SLAB_LOCK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(
    !cfg!(any(test, debug_assertions)),
);

fn alloc_slab(num_slots: usize) -> Result<LockedEpochSlab, DaemonError> {
    if STRICT_SLAB_LOCK.load(std::sync::atomic::Ordering::Relaxed) {
        LockedEpochSlab::new_strict(num_slots).map_err(DaemonError::Crypto)
    } else {
        LockedEpochSlab::try_new(num_slots).map_err(DaemonError::Crypto)
    }
}

// Sets whether slab allocations must fail closed when mlock is denied.
pub fn set_strict_slab_lock(strict: bool) {
    STRICT_SLAB_LOCK.store(strict, std::sync::atomic::Ordering::Relaxed);
}

pub fn strict_slab_lock() -> bool {
    STRICT_SLAB_LOCK.load(std::sync::atomic::Ordering::Relaxed)
}
const SEAL_SESSION_TTL_SECS: u64 = 30;
const MAX_FUTURE_WRITE_EPOCHS: u64 = 4;

// Public client RPCs accepted over Noise-NK TCP and authenticated HTTP POST /nmep/v1/quorum.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum QuorumWireMessage {
    SubmitWrite {
        epoch: u64,
        write_id: [u8; 16],
        key: VdpfKey,
    },
    WriteAck {
        accepted: bool,
        latest_sealed_epoch: u64,
    },
    QueryPirBatch {
        epoch: u64,
        masks: Vec<Vec<u8>>,
    },
    PirBatchResponse {
        epoch: u64,
        sealed: bool,
        latest_sealed_epoch: u64,
        responses: Vec<Vec<u8>>,
    },
}

// Private inter-peer sealing RPCs served exclusively on the mutually authenticated Noise-KK listener.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum QuorumSealMessage {
    SealCommit {
        epoch: u64,
        write_set_hash: [u8; 32],
        accum_commit: [u8; 32],
        fill_seed_commit: [u8; 32],
        write_count: u32,
    },
    SealCommitResp {
        accepted: bool,
        write_set_hash: [u8; 32],
        accum_commit: [u8; 32],
        fill_seed_commit: [u8; 32],
        write_count: u32,
    },
    SealExchange {
        epoch: u64,
        peer0_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
        fill_seed_0: [u8; 32],
        accum_nonce_0: [u8; 32],
    },
    SealExchangeResp {
        accepted: bool,
        peer1_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
        accum_1_flat: Vec<u8>,
        fill_seed_1: [u8; 32],
        accum_nonce_1: [u8; 32],
    },
    SealFinalize {
        epoch: u64,
        accum_0_flat: Vec<u8>,
        sealed_slab_hash: [u8; 32],
    },
    SealFinalizeAck {
        accepted: bool,
    },
}

impl Drop for QuorumSealMessage {
    fn drop(&mut self) {
        match self {
            Self::SealExchange {
                fill_seed_0,
                accum_nonce_0,
                ..
            } => {
                fill_seed_0.zeroize();
                accum_nonce_0.zeroize();
            }
            Self::SealExchangeResp {
                accum_1_flat,
                fill_seed_1,
                accum_nonce_1,
                ..
            } => {
                accum_1_flat.zeroize();
                fill_seed_1.zeroize();
                accum_nonce_1.zeroize();
            }
            Self::SealFinalize { accum_0_flat, .. } => {
                accum_0_flat.zeroize();
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubpoenaSnapshot {
    pub peer_bit: u8,
    pub sealed_epoch_ids: Vec<u64>,
    pub accepted_writes_per_epoch: BTreeMap<u64, usize>,
    pub rejected_poison_writes: u64,
    pub latest_slab_mlocked: bool,
    pub latest_slab_entropy_bits: f64,
    pub disk_files_created: usize,
    pub user_identifiers_held: usize,
    pub pending_write_count: usize,
    pub sealed_slabs_mlocked_count: usize,
    pub strict_slab_lock: bool,
}

#[derive(Clone)]
struct PendingWriteEntry {
    pi_digest: [u8; 32],
    cw_digest: [u8; 32],
    key: VdpfKey,
}

enum SealSessionStage {
    Committed {
        accum_all_1: LockedEpochSlab,
        fill_seed_1: Zeroizing<[u8; 32]>,
        accum_nonce_1: Zeroizing<[u8; 32]>,
    },
    Exchanged {
        accum_1: LockedEpochSlab,
        fill_seed_0: Zeroizing<[u8; 32]>,
        fill_seed_1: Zeroizing<[u8; 32]>,
        peer0_accum_nonce: Zeroizing<[u8; 32]>,
        peer0_all_matched: bool,
        matched_count: usize,
        rejected_count: u64,
    },
}

struct PendingSealSession {
    epoch: u64,
    created_at: Instant,
    peer0_write_set_hash: [u8; 32],
    peer0_accum_commit: [u8; 32],
    peer0_fill_seed_commit: [u8; 32],
    peer0_write_count: u32,
    local_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
    stage: SealSessionStage,
}

struct QuorumState {
    peer_bit: u8,
    domain_bits: u8,
    num_slots: usize,
    epoch_ms: u64,
    retention_epochs: usize,
    transport_sec: Zeroizing<[u8; 32]>,
    transport_pub: [u8; 32],
    partner_seal_addr: Option<String>,
    partner_pubkey: Option<[u8; 32]>,
    seal_socks5_proxy: Option<SocketAddr>,
    epoch_override: Option<Arc<AtomicU64>>,
    state_dir: Option<PathBuf>,
    held_user_identifiers: BTreeSet<String>,
    pending_writes: BTreeMap<u64, HashMap<[u8; 16], PendingWriteEntry>>,
    sealed_slabs: BTreeMap<u64, Arc<LockedEpochSlab>>,
    accepted_counts: BTreeMap<u64, usize>,
    rejected_poison_writes: u64,
    latest_sealed_epoch: u64,
    active_seal_session: Option<PendingSealSession>,
}

impl QuorumState {
    fn new(
        peer_bit: u8,
        domain_bits: u8,
        epoch_ms: u64,
        retention_epochs: usize,
        partner_seal_addr: Option<String>,
        partner_pubkey: Option<[u8; 32]>,
        persisted_transport_sec: Option<[u8; 32]>,
    ) -> Self {
        let mut transport_sec = Zeroizing::new([0u8; 32]);
        let transport_pub = if let Some(persisted) = persisted_transport_sec {
            *transport_sec = persisted;
            X25519Public::from(&X25519Secret::from(persisted)).to_bytes()
        } else {
            loop {
                OsRng.fill_bytes(&mut *transport_sec);
                let pk = X25519Public::from(&X25519Secret::from(*transport_sec)).to_bytes();
                if validate_static_pubkey(&pk).is_ok() {
                    break pk;
                }
            }
        };
        Self {
            peer_bit,
            domain_bits,
            num_slots: 1usize << domain_bits,
            epoch_ms: epoch_ms.max(50),
            retention_epochs: retention_epochs.max(4),
            transport_sec,
            transport_pub,
            partner_seal_addr,
            partner_pubkey,
            seal_socks5_proxy: None,
            epoch_override: None,
            state_dir: None,
            held_user_identifiers: BTreeSet::new(),
            pending_writes: BTreeMap::new(),
            sealed_slabs: BTreeMap::new(),
            accepted_counts: BTreeMap::new(),
            rejected_poison_writes: 0,
            latest_sealed_epoch: 0,
            active_seal_session: None,
        }
    }

    fn current_epoch(&self) -> u64 {
        if let Some(ov) = &self.epoch_override {
            ov.load(Ordering::Relaxed)
        } else {
            epoch_from_unix_ms(current_unix_ms(), self.epoch_ms)
        }
    }

    fn is_seal_epoch_allowed(&self, epoch: u64) -> bool {
        if epoch == 0 || epoch <= self.latest_sealed_epoch || self.sealed_slabs.contains_key(&epoch)
        {
            return false;
        }
        let cur_ep = self.current_epoch();
        if epoch > cur_ep.saturating_add(1) {
            return false;
        }
        if self.latest_sealed_epoch > 0
            && epoch
                > self
                    .latest_sealed_epoch
                    .saturating_add(self.retention_epochs as u64)
        {
            return false;
        }
        true
    }

    fn is_write_epoch_allowed(&self, epoch: u64) -> bool {
        if epoch == 0 || epoch <= self.latest_sealed_epoch {
            return false;
        }
        let cur_ep = self.current_epoch();
        if epoch > cur_ep.saturating_add(1) {
            return false;
        }
        if self.latest_sealed_epoch > 0
            && epoch
                > self
                    .latest_sealed_epoch
                    .saturating_add(MAX_FUTURE_WRITE_EPOCHS)
        {
            return false;
        }
        if !self.pending_writes.contains_key(&epoch)
            && self.pending_writes.len() >= MAX_PENDING_EPOCHS
        {
            return false;
        }
        true
    }

    fn record_sealed_slab(&mut self, epoch: u64, slab: LockedEpochSlab, accepted: usize) {
        self.sealed_slabs.insert(epoch, Arc::new(slab));
        self.accepted_counts.insert(epoch, accepted);
        if epoch > self.latest_sealed_epoch {
            self.latest_sealed_epoch = epoch;
        }
        while self.sealed_slabs.len() > self.retention_epochs {
            if let Some(oldest) = self.sealed_slabs.keys().next().copied() {
                self.sealed_slabs.remove(&oldest);
                self.accepted_counts.remove(&oldest);
            }
        }
        let stale_pending: Vec<u64> = self
            .pending_writes
            .keys()
            .copied()
            .filter(|&ep| ep <= self.latest_sealed_epoch)
            .collect();
        for ep in stale_pending {
            self.pending_writes.remove(&ep);
        }
    }
}

pub fn current_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn epoch_from_unix_ms(unix_ms: u128, epoch_ms: u64) -> u64 {
    (unix_ms / (epoch_ms.max(50) as u128)) as u64
}

pub fn hash_write_set(epoch: u64, sorted_proofs: &[([u8; 16], [u8; 32], [u8; 32])]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-seal-writeset-v2");
    h.update(&epoch.to_le_bytes());
    h.update(&(sorted_proofs.len() as u32).to_le_bytes());
    for (id, pi, cw) in sorted_proofs {
        h.update(id);
        h.update(pi);
        h.update(cw);
    }
    *h.finalize().as_bytes()
}

pub fn commit_fill_seed(epoch: u64, fill_seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-seal-fill-commit-v2");
    h.update(&epoch.to_le_bytes());
    h.update(fill_seed);
    *h.finalize().as_bytes()
}

pub fn commit_accum_slab(epoch: u64, slab: &LockedEpochSlab, nonce: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-seal-accum-commit-v2");
    h.update(&epoch.to_le_bytes());
    h.update(nonce);
    for slot in slab.slots() {
        h.update(slot);
    }
    *h.finalize().as_bytes()
}

pub fn derive_baseline_cover_mask(
    fill_seed_0: &[u8; 32],
    fill_seed_1: &[u8; 32],
    epoch: u64,
    num_slots: usize,
) -> Zeroizing<Vec<u8>> {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-seal-cover-mask-v2");
    h.update(fill_seed_0);
    h.update(fill_seed_1);
    h.update(&epoch.to_le_bytes());
    h.update(&(num_slots as u64).to_le_bytes());
    let mut out = Zeroizing::new(vec![0u8; num_slots * PURB_LEN]);
    h.finalize_xof().fill(&mut out);
    out
}

pub fn derive_empty_slot_pad(
    fill_seed_0: &[u8; 32],
    fill_seed_1: &[u8; 32],
    epoch: u64,
    slot_idx: usize,
) -> [u8; PURB_LEN] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-empty-pad-v2");
    h.update(fill_seed_0);
    h.update(fill_seed_1);
    h.update(&epoch.to_le_bytes());
    h.update(&(slot_idx as u64).to_le_bytes());
    let mut pad = [0u8; PURB_LEN];
    h.finalize_xof().fill(&mut pad);
    pad
}

pub fn hash_sealed_slab(epoch: u64, slab: &LockedEpochSlab) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-sealed-slab-hash-v2");
    h.update(&epoch.to_le_bytes());
    for slot in slab.slots() {
        h.update(slot);
    }
    *h.finalize().as_bytes()
}

fn is_all_zero_slice(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    bool::from(acc.ct_eq(&0u8))
}

fn is_slab_all_zero(slab: &LockedEpochSlab) -> bool {
    let mut acc = 0u8;
    for slot in slab.slots() {
        for &b in slot {
            acc |= b;
        }
    }
    bool::from(acc.ct_eq(&0u8))
}

// Rejects unilateral pruning that isolates a single victim write or drops multiple partner writes.
fn is_asymmetric_cherry_pick(local_count: usize, matched: usize, omitted: usize) -> bool {
    if omitted == 0 {
        return false;
    }
    matched <= 1 || omitted >= matched || omitted > 1 || (local_count >= 2 && matched == 0)
}

fn verify_sorted_unique_proofs(proofs: &[([u8; 16], [u8; 32], [u8; 32])]) -> bool {
    for w in proofs.windows(2) {
        if w[0].0 >= w[1].0 {
            return false;
        }
    }
    true
}

fn flatten_slab_xor_mask(slab: &LockedEpochSlab, mask: &[u8]) -> Zeroizing<Vec<u8>> {
    let total = slab.slots().len() * PURB_LEN;
    let mut flat = Zeroizing::new(Vec::with_capacity(total));
    for (idx, slot) in slab.slots().iter().enumerate() {
        let off = idx * PURB_LEN;
        for (b, &m) in slot.iter().zip(mask[off..off + PURB_LEN].iter()) {
            flat.push(*b ^ m);
        }
    }
    flat
}

fn unflatten_slab_xor_mask(
    flat: &[u8],
    mask: &[u8],
    num_slots: usize,
) -> Result<LockedEpochSlab, DaemonError> {
    let expected = num_slots
        .checked_mul(PURB_LEN)
        .ok_or(DaemonError::Serialization)?;
    if flat.len() != expected || mask.len() != expected {
        return Err(DaemonError::Serialization);
    }
    let mut slab = alloc_slab(num_slots)?;
    for (idx, dst) in slab.slots_mut().iter_mut().enumerate() {
        let off = idx * PURB_LEN;
        for ((d, &f), &m) in dst
            .iter_mut()
            .zip(flat[off..off + PURB_LEN].iter())
            .zip(mask[off..off + PURB_LEN].iter())
        {
            *d = f ^ m;
        }
    }
    Ok(slab)
}

fn eval_keys_into_slab(
    peer_bit: u8,
    num_slots: usize,
    keys: Vec<VdpfKey>,
) -> Result<LockedEpochSlab, DaemonError> {
    let mut accum = alloc_slab(num_slots)?;
    let mut scratch = alloc_slab(num_slots)?;
    for key in keys {
        key.eval_and_prove_for_peer(peer_bit, scratch.slots_mut())?;
        accum.xor_in_slab(scratch.slots())?;
    }
    Ok(accum)
}

#[derive(Clone)]
pub struct QuorumPeerHandle {
    state: Arc<RwLock<QuorumState>>,
    eval_limit: Arc<Semaphore>,
    local_addr: SocketAddr,
    seal_local_addr: SocketAddr,
    transport_pub: [u8; 32],
    domain_bits: u8,
}

impl QuorumPeerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn seal_local_addr(&self) -> SocketAddr {
        self.seal_local_addr
    }

    pub fn domain_bits(&self) -> u8 {
        self.domain_bits
    }

    pub fn transport_pub_sync(&self) -> [u8; 32] {
        self.transport_pub
    }

    pub async fn transport_pub(&self) -> [u8; 32] {
        self.transport_pub
    }

    pub async fn transport_sec_and_pub(&self) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
        let g = self.state.read().await;
        (g.transport_sec.clone(), g.transport_pub)
    }

    pub async fn set_partner_peer(
        &self,
        partner_seal_addr: String,
        partner_pubkey: [u8; 32],
    ) -> Result<(), DaemonError> {
        validate_static_pubkey(&partner_pubkey)?;
        let mut g = self.state.write().await;
        g.partner_seal_addr = Some(partner_seal_addr);
        g.partner_pubkey = Some(partner_pubkey);
        Ok(())
    }

    pub async fn set_seal_socks5_proxy(&self, socks5: Option<SocketAddr>) {
        self.state.write().await.seal_socks5_proxy = socks5;
    }

    pub async fn set_epoch_override(&self, ov: Option<Arc<AtomicU64>>) {
        self.state.write().await.epoch_override = ov;
    }

    pub async fn set_state_dir(&self, dir: Option<PathBuf>) {
        self.state.write().await.state_dir = dir;
    }

    pub async fn dispatch_wire(
        &self,
        msg: QuorumWireMessage,
    ) -> Option<(QuorumWireMessage, usize)> {
        dispatch_client_wire_message(&self.state, &self.eval_limit, msg).await
    }

    pub async fn subpoena_snapshot(&self) -> SubpoenaSnapshot {
        snapshot_from_state(&self.state).await
    }

    pub async fn seal_epoch(&self, epoch: u64) -> Result<(), DaemonError> {
        seal_epoch_with_peer(&self.state, &self.eval_limit, epoch).await
    }
}

pub struct QuorumPeerServer {
    listener: TcpListener,
    seal_listener: TcpListener,
    local_addr: SocketAddr,
    seal_local_addr: SocketAddr,
    epoch_ms: u64,
    domain_bits: u8,
    transport_pub: [u8; 32],
    state: Arc<RwLock<QuorumState>>,
    eval_limit: Arc<Semaphore>,
    client_conn_limit: Arc<Semaphore>,
    seal_conn_limit: Arc<Semaphore>,
}

// Loads a persisted transport static key (0600, O_NOFOLLOW, 32 bytes) or writes a fresh one.
fn load_or_save_transport_key(path: &std::path::Path) -> Result<[u8; 32], DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DaemonError::Config(
                "refusing unsafe symlink or non-file quorum key path".into(),
            ));
        }
        let raw = std::fs::read(path)?;
        let key: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| DaemonError::Config("quorum key file must be exactly 32 bytes".into()))?;
        let pk = X25519Public::from(&X25519Secret::from(key)).to_bytes();
        validate_static_pubkey(&pk)?;
        return Ok(key);
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let pk = loop {
        OsRng.fill_bytes(&mut *key);
        let pk = X25519Public::from(&X25519Secret::from(*key)).to_bytes();
        if validate_static_pubkey(&pk).is_ok() {
            break pk;
        }
    };
    let _ = pk;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let mut file = opts.open(path)?;
        std::io::Write::write_all(&mut file, &*key)?;
        file.sync_all()?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        return Ok(*key);
    }
    #[cfg(not(unix))]
    {
        let mut file = opts.open(path)?;
        std::io::Write::write_all(&mut file, &*key)?;
        file.sync_all()?;
        Ok(*key)
    }
}

fn count_disk_files_in_dir(dir: &PathBuf) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count = count.saturating_add(count_disk_files_in_dir(&path));
        } else {
            count = count.saturating_add(1);
        }
    }
    count
}

async fn snapshot_from_state(state: &Arc<RwLock<QuorumState>>) -> SubpoenaSnapshot {
    let g = state.read().await;
    let (latest_slab_mlocked, latest_slab_entropy_bits) = g
        .sealed_slabs
        .values()
        .next_back()
        .map(|s| (s.is_mlocked(), s.shannon_entropy_bits_per_byte()))
        .unwrap_or((false, 0.0));
    let sealed_slabs_mlocked_count = g.sealed_slabs.values().filter(|s| s.is_mlocked()).count();
    let pending_write_count = g.pending_writes.values().map(HashMap::len).sum();
    let disk_files_created = g
        .state_dir
        .as_ref()
        .map(count_disk_files_in_dir)
        .unwrap_or(0);
    let user_identifiers_held = g.held_user_identifiers.len();

    SubpoenaSnapshot {
        peer_bit: g.peer_bit,
        sealed_epoch_ids: g.sealed_slabs.keys().copied().collect(),
        accepted_writes_per_epoch: g.accepted_counts.clone(),
        rejected_poison_writes: g.rejected_poison_writes,
        latest_slab_mlocked,
        latest_slab_entropy_bits,
        disk_files_created,
        user_identifiers_held,
        pending_write_count,
        sealed_slabs_mlocked_count,
        strict_slab_lock: STRICT_SLAB_LOCK.load(std::sync::atomic::Ordering::Relaxed),
    }
}

impl QuorumPeerServer {
    pub async fn bind(
        listen_addr: SocketAddr,
        peer_bit: u8,
        pair_peer_addr: String,
        epoch_ms: u64,
        domain_bits: u8,
        retention_epochs: usize,
    ) -> Result<Self, DaemonError> {
        let seal_bind = SocketAddr::new(listen_addr.ip(), 0);
        Self::bind_with_seal_addr(
            listen_addr,
            seal_bind,
            peer_bit,
            pair_peer_addr,
            None,
            epoch_ms,
            domain_bits,
            retention_epochs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn bind_with_seal_addr(
        listen_addr: SocketAddr,
        seal_listen_addr: SocketAddr,
        peer_bit: u8,
        pair_peer_addr: String,
        partner_pubkey: Option<[u8; 32]>,
        epoch_ms: u64,
        domain_bits: u8,
        retention_epochs: usize,
    ) -> Result<Self, DaemonError> {
        Self::bind_with_key_file(
            listen_addr,
            seal_listen_addr,
            peer_bit,
            pair_peer_addr,
            partner_pubkey,
            epoch_ms,
            domain_bits,
            retention_epochs,
            None,
        )
        .await
    }

    /// Binds a quorum peer, optionally loading/saving its transport static key from `key_file`.
    ///
    /// Persisting the key keeps pinned `#pk=` endpoints stable across restarts. Over the HTTP
    /// quorum transport the inner encryption is single-shot ECDH against this static key (no
    /// server ephemeral), so a seized key file can decrypt recorded HTTP quorum traffic; the
    /// Noise-NK/KK TCP transports retain forward secrecy via their ephemeral DH.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_with_key_file(
        listen_addr: SocketAddr,
        seal_listen_addr: SocketAddr,
        peer_bit: u8,
        pair_peer_addr: String,
        partner_pubkey: Option<[u8; 32]>,
        epoch_ms: u64,
        domain_bits: u8,
        retention_epochs: usize,
        key_file: Option<&std::path::Path>,
    ) -> Result<Self, DaemonError> {
        if peer_bit > 1 {
            return Err(DaemonError::Config("peer_bit must be 0 or 1".into()));
        }
        if !(3..=MAX_DOMAIN_BITS).contains(&domain_bits) {
            return Err(DaemonError::Config(format!(
                "invalid domain_bits {domain_bits}: expected 3..={MAX_DOMAIN_BITS}"
            )));
        }

        let (parsed_addr, parsed_pk) = if pair_peer_addr.trim().is_empty() {
            (None, None)
        } else {
            let (clean, pk) = parse_pinned_endpoint(&pair_peer_addr)?;
            (Some(clean), pk)
        };
        let resolved_pk = match (partner_pubkey, parsed_pk) {
            (Some(a), Some(b)) => {
                if !bool::from(a.ct_eq(&b)) {
                    return Err(DaemonError::Config(
                        "conflicting partner public keys in quorum bind".into(),
                    ));
                }
                validate_static_pubkey(&a)?;
                Some(a)
            }
            (Some(a), None) => {
                validate_static_pubkey(&a)?;
                Some(a)
            }
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let seal_listener = TcpListener::bind(seal_listen_addr).await?;
        let seal_local_addr = seal_listener.local_addr()?;

        let persisted = match key_file {
            Some(path) => Some(load_or_save_transport_key(path)?),
            None => None,
        };
        let qstate = QuorumState::new(
            peer_bit,
            domain_bits,
            epoch_ms,
            retention_epochs,
            parsed_addr,
            resolved_pk,
            persisted,
        );
        let transport_pub = qstate.transport_pub;

        Ok(Self {
            listener,
            seal_listener,
            local_addr,
            seal_local_addr,
            epoch_ms: epoch_ms.max(50),
            domain_bits,
            transport_pub,
            state: Arc::new(RwLock::new(qstate)),
            eval_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_VDPF_EVALS)),
            client_conn_limit: Arc::new(Semaphore::new(MAX_CLIENT_CONNS)),
            seal_conn_limit: Arc::new(Semaphore::new(MAX_SEAL_CONNS)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn seal_local_addr(&self) -> SocketAddr {
        self.seal_local_addr
    }

    pub fn transport_pub(&self) -> [u8; 32] {
        self.transport_pub
    }

    pub fn handle(&self) -> QuorumPeerHandle {
        QuorumPeerHandle {
            state: self.state.clone(),
            eval_limit: self.eval_limit.clone(),
            local_addr: self.local_addr,
            seal_local_addr: self.seal_local_addr,
            transport_pub: self.transport_pub,
            domain_bits: self.domain_bits,
        }
    }

    pub async fn set_partner_peer(
        &self,
        partner_seal_addr: String,
        partner_pubkey: [u8; 32],
    ) -> Result<(), DaemonError> {
        validate_static_pubkey(&partner_pubkey)?;
        let mut g = self.state.write().await;
        g.partner_seal_addr = Some(partner_seal_addr);
        g.partner_pubkey = Some(partner_pubkey);
        Ok(())
    }

    pub async fn set_seal_socks5_proxy(&self, socks5: Option<SocketAddr>) {
        self.state.write().await.seal_socks5_proxy = socks5;
    }

    pub async fn set_epoch_override(&self, ov: Option<Arc<AtomicU64>>) {
        self.state.write().await.epoch_override = ov;
    }

    pub async fn subpoena_snapshot(&self) -> SubpoenaSnapshot {
        snapshot_from_state(&self.state).await
    }

    pub async fn seal_epoch(&self, epoch: u64) -> Result<(), DaemonError> {
        seal_epoch_with_peer(&self.state, &self.eval_limit, epoch).await
    }

    pub async fn run(
        self,
        auto_seal_leader: bool,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), DaemonError> {
        let (peer_bit, retention_epochs) = {
            let g = self.state.read().await;
            (g.peer_bit, g.retention_epochs)
        };

        if auto_seal_leader && peer_bit == 0 {
            let seal_state = self.state.clone();
            let eval_sem = self.eval_limit.clone();
            let epoch_ms = self.epoch_ms;
            let mut shut_seal = shutdown.clone();
            tokio::spawn(async move {
                let mut last_sealed =
                    epoch_from_unix_ms(current_unix_ms(), epoch_ms).saturating_sub(1);
                loop {
                    tokio::select! {
                        _ = shut_seal.changed() => {
                            if *shut_seal.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis((epoch_ms / 10).max(20))) => {
                            let now_ms = current_unix_ms();
                            let cur_ep = epoch_from_unix_ms(now_ms, epoch_ms);
                            let in_epoch_ms = (now_ms % (epoch_ms as u128)) as u64;
                            // Bound catch-up after clock jumps to retention_epochs to avoid OOM storms.
                            if cur_ep > last_sealed && in_epoch_ms >= (epoch_ms * 6 / 10) {
                                let start = (last_sealed + 1)
                                    .max(cur_ep.saturating_sub(retention_epochs as u64 - 1));
                                for ep in start..=cur_ep {
                                    if seal_epoch_with_peer(&seal_state, &eval_sem, ep).await.is_ok() {
                                        last_sealed = ep;
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (stream, _) = accept_res?;
                    let Ok(permit) = self.client_conn_limit.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = self.state.clone();
                    let eval_sem = self.eval_limit.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_client_connection(stream, st, eval_sem).await;
                    });
                }
                seal_accept = self.seal_listener.accept() => {
                    let (stream, _) = seal_accept?;
                    let Ok(permit) = self.seal_conn_limit.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = self.state.clone();
                    let eval_sem = self.eval_limit.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_seal_connection(stream, st, eval_sem).await;
                    });
                }
            }
        }
        Ok(())
    }
}

async fn seal_epoch_with_peer(
    state: &Arc<RwLock<QuorumState>>,
    eval_limit: &Arc<Semaphore>,
    epoch: u64,
) -> Result<(), DaemonError> {
    let (
        peer_bit,
        domain_bits,
        num_slots,
        local_sec,
        partner_addr,
        partner_pub,
        socks5,
        local_proofs,
        local_entries,
    ) = {
        let g = state.read().await;
        if g.peer_bit != 0 {
            return Err(DaemonError::Config(
                "only peer 0 may initiate epoch sealing".into(),
            ));
        }
        if g.sealed_slabs.contains_key(&epoch) {
            return Ok(());
        }
        if !g.is_seal_epoch_allowed(epoch) {
            return Err(DaemonError::Config(format!(
                "seal epoch {epoch} outside allowed window"
            )));
        }
        let partner_addr = g
            .partner_seal_addr
            .clone()
            .ok_or_else(|| DaemonError::Config("partner seal address not configured".into()))?;
        let partner_pub = g
            .partner_pubkey
            .ok_or_else(|| DaemonError::Config("partner static key not pinned".into()))?;

        let mut proofs = Vec::new();
        let mut entries = HashMap::new();
        if let Some(map) = g.pending_writes.get(&epoch) {
            for (&id, e) in map {
                proofs.push((id, e.pi_digest, e.cw_digest));
                entries.insert(id, e.clone());
            }
        }
        proofs.sort_unstable_by_key(|p| p.0);

        (
            g.peer_bit,
            g.domain_bits,
            g.num_slots,
            g.transport_sec.clone(),
            partner_addr,
            partner_pub,
            g.seal_socks5_proxy,
            proofs,
            entries,
        )
    };

    let all_keys_0: Vec<VdpfKey> = local_proofs
        .iter()
        .filter_map(|(id, _, _)| local_entries.get(id).map(|e| e.key.clone()))
        .collect();
    let _permit = eval_limit
        .acquire()
        .await
        .map_err(|_| DaemonError::Config("eval semaphore closed".into()))?;
    let accum_all_0 =
        tokio::task::spawn_blocking(move || eval_keys_into_slab(peer_bit, num_slots, all_keys_0))
            .await
            .map_err(|_| DaemonError::Config("vdpf eval task panicked".into()))??;
    drop(_permit);

    let mut fill_seed_0 = Zeroizing::new([0u8; 32]);
    let mut accum_nonce_0 = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *fill_seed_0);
    OsRng.fill_bytes(&mut *accum_nonce_0);

    let write_set_hash_0 = hash_write_set(epoch, &local_proofs);
    let accum_commit_0 = commit_accum_slab(epoch, &accum_all_0, &accum_nonce_0);
    let fill_seed_commit_0 = commit_fill_seed(epoch, &fill_seed_0);
    let write_count_0 =
        u32::try_from(local_proofs.len()).map_err(|_| DaemonError::Serialization)?;

    let seal_max = quorum_seal_max_frame(domain_bits)?;
    let iso = Socks5Isolation {
        purpose: "seal",
        pair_idx: 0,
        peer_bit: 1,
    };
    let mut conn = NoiseStream::connect_mutual(
        &partner_addr,
        &local_sec,
        &partner_pub,
        socks5,
        socks5.map(|_| &iso),
        seal_max,
    )
    .await?;

    conn.send_var(&QuorumSealMessage::SealCommit {
        epoch,
        write_set_hash: write_set_hash_0,
        accum_commit: accum_commit_0,
        fill_seed_commit: fill_seed_commit_0,
        write_count: write_count_0,
    })
    .await?;

    let (peer1_ws_hash, peer1_accum_commit, peer1_fill_commit, peer1_write_count) =
        match conn.recv::<QuorumSealMessage>().await? {
            QuorumSealMessage::SealCommitResp {
                accepted: true,
                write_set_hash,
                accum_commit,
                fill_seed_commit,
                write_count,
            } => (write_set_hash, accum_commit, fill_seed_commit, write_count),
            _ => {
                return Err(DaemonError::Config(
                    "partner rejected seal commit phase".into(),
                ));
            }
        };

    conn.send_var(&QuorumSealMessage::SealExchange {
        epoch,
        peer0_proofs: local_proofs.clone(),
        fill_seed_0: *fill_seed_0,
        accum_nonce_0: *accum_nonce_0,
    })
    .await?;

    let mut exchange_resp = conn.recv::<QuorumSealMessage>().await?;
    let (peer1_proofs, mut accum_1_flat, fill_seed_1, accum_nonce_1) = match &mut exchange_resp {
        QuorumSealMessage::SealExchangeResp {
            accepted: true,
            peer1_proofs,
            accum_1_flat,
            fill_seed_1,
            accum_nonce_1,
        } => (
            std::mem::take(peer1_proofs),
            Zeroizing::new(std::mem::take(accum_1_flat)),
            Zeroizing::new(*fill_seed_1),
            Zeroizing::new(*accum_nonce_1),
        ),
        _ => {
            return Err(DaemonError::Config(
                "partner rejected seal exchange phase".into(),
            ));
        }
    };
    drop(exchange_resp);

    if peer1_proofs.len() != peer1_write_count as usize
        || !verify_sorted_unique_proofs(&peer1_proofs)
        || !bool::from(hash_write_set(epoch, &peer1_proofs).ct_eq(&peer1_ws_hash))
        || !bool::from(commit_fill_seed(epoch, &fill_seed_1).ct_eq(&peer1_fill_commit))
    {
        return Err(DaemonError::Config(
            "partner reveal failed Phase A commitment check".into(),
        ));
    }

    if accum_1_flat.len() != num_slots * PURB_LEN || is_all_zero_slice(&accum_1_flat) {
        return Err(DaemonError::Config(
            "partner returned degenerate or invalid accumulator share".into(),
        ));
    }

    let peer1_map: HashMap<[u8; 16], ([u8; 32], [u8; 32])> = peer1_proofs
        .iter()
        .map(|&(id, pi, cw)| (id, (pi, cw)))
        .collect();

    let mut matched_ids = Vec::new();
    let mut rejected = 0u64;
    let mut omitted = 0usize;
    for &(id, pi0, cw0) in &local_proofs {
        match peer1_map.get(&id) {
            Some(&(pi1, cw1)) if bool::from(pi0.ct_eq(&pi1) & cw0.ct_eq(&cw1)) => {
                matched_ids.push(id);
            }
            Some(_) => {
                rejected += 1;
            }
            None => {
                omitted += 1;
                rejected += 1;
            }
        }
    }

    if is_asymmetric_cherry_pick(local_proofs.len(), matched_ids.len(), omitted) {
        return Err(DaemonError::Config(
            "aborted seal: partner asymmetrically omitted local pending writes".into(),
        ));
    }

    let baseline = derive_baseline_cover_mask(&fill_seed_0, &fill_seed_1, epoch, num_slots);
    let accum_1 = unflatten_slab_xor_mask(&accum_1_flat, &baseline, num_slots)?;
    accum_1_flat.zeroize();

    if !matched_ids.is_empty() && is_slab_all_zero(&accum_1) {
        return Err(DaemonError::Config(
            "aborted seal: partner unmasked accumulator is all-zero".into(),
        ));
    }
    if matched_ids.len() == peer1_proofs.len()
        && !bool::from(
            commit_accum_slab(epoch, &accum_1, &accum_nonce_1).ct_eq(&peer1_accum_commit),
        )
    {
        return Err(DaemonError::Config(
            "aborted seal: partner accumulator does not match Phase A commitment".into(),
        ));
    }

    let mut accum_0 = if matched_ids.len() == local_proofs.len() {
        accum_all_0
    } else {
        drop(accum_all_0);
        let matched_keys: Vec<VdpfKey> = matched_ids
            .iter()
            .filter_map(|id| local_entries.get(id).map(|e| e.key.clone()))
            .collect();
        let _permit = eval_limit
            .acquire()
            .await
            .map_err(|_| DaemonError::Config("eval semaphore closed".into()))?;
        tokio::task::spawn_blocking(move || eval_keys_into_slab(peer_bit, num_slots, matched_keys))
            .await
            .map_err(|_| DaemonError::Config("vdpf eval task panicked".into()))??
    };

    let masked_0_flat = flatten_slab_xor_mask(&accum_0, &baseline);
    accum_0.xor_in_slab(accum_1.slots())?;
    for (slot_idx, slot) in accum_0.slots_mut().iter_mut().enumerate() {
        if bool::from(slot.ct_eq(&[0u8; PURB_LEN])) {
            *slot = derive_empty_slot_pad(&fill_seed_0, &fill_seed_1, epoch, slot_idx);
        }
    }
    let sealed_slab_hash = hash_sealed_slab(epoch, &accum_0);

    let finalize_msg = QuorumSealMessage::SealFinalize {
        epoch,
        accum_0_flat: masked_0_flat.to_vec(),
        sealed_slab_hash,
    };
    drop(masked_0_flat);
    conn.send_var(&finalize_msg).await?;
    drop(finalize_msg);

    match conn.recv::<QuorumSealMessage>().await? {
        QuorumSealMessage::SealFinalizeAck { accepted: true } => {}
        _ => {
            return Err(DaemonError::Config(
                "partner rejected seal finalization".into(),
            ));
        }
    }

    // Retain pending writes until Partner confirms finalization so retries never drop writes.
    let mut g = state.write().await;
    g.rejected_poison_writes += rejected;
    g.record_sealed_slab(epoch, accum_0, matched_ids.len());
    Ok(())
}

async fn handle_seal_connection(
    stream: tokio::net::TcpStream,
    state: Arc<RwLock<QuorumState>>,
    eval_limit: Arc<Semaphore>,
) -> Result<(), DaemonError> {
    let (peer_bit, domain_bits, local_sec, partner_pub) = {
        let g = state.read().await;
        let Some(pk) = g.partner_pubkey else {
            return Err(DaemonError::Config("partner static key not pinned".into()));
        };
        (g.peer_bit, g.domain_bits, g.transport_sec.clone(), pk)
    };
    if peer_bit != 1 {
        return Err(DaemonError::Config(
            "seal listener only accepts requests on peer 1".into(),
        ));
    }

    let max_frame = quorum_seal_max_frame(domain_bits)?;
    let mut conn = NoiseStream::accept_mutual(stream, &local_sec, &partner_pub, max_frame).await?;

    while let Ok(msg) = conn.recv::<QuorumSealMessage>().await {
        let resp = dispatch_seal_message(&state, &eval_limit, msg).await;
        conn.send_var(&resp).await?;
        if matches!(resp, QuorumSealMessage::SealFinalizeAck { .. }) {
            break;
        }
    }
    Ok(())
}

async fn dispatch_seal_message(
    state: &Arc<RwLock<QuorumState>>,
    eval_limit: &Arc<Semaphore>,
    mut msg: QuorumSealMessage,
) -> QuorumSealMessage {
    match &mut msg {
        QuorumSealMessage::SealCommit {
            epoch,
            write_set_hash,
            accum_commit,
            fill_seed_commit,
            write_count,
        } => {
            let epoch = *epoch;
            let write_set_hash = *write_set_hash;
            let accum_commit = *accum_commit;
            let fill_seed_commit = *fill_seed_commit;
            let write_count = *write_count;
            let prep = {
                let mut g = state.write().await;
                if g.peer_bit != 1 || !g.is_seal_epoch_allowed(epoch) {
                    return QuorumSealMessage::SealCommitResp {
                        accepted: false,
                        write_set_hash: [0u8; 32],
                        accum_commit: [0u8; 32],
                        fill_seed_commit: [0u8; 32],
                        write_count: 0,
                    };
                }
                if let Some(ref existing) = g.active_seal_session {
                    if existing.created_at.elapsed().as_secs() < SEAL_SESSION_TTL_SECS
                        && existing.epoch != epoch
                    {
                        return QuorumSealMessage::SealCommitResp {
                            accepted: false,
                            write_set_hash: [0u8; 32],
                            accum_commit: [0u8; 32],
                            fill_seed_commit: [0u8; 32],
                            write_count: 0,
                        };
                    }
                }
                let mut local_proofs = Vec::new();
                let mut keys = Vec::new();
                if let Some(map) = g.pending_writes.get(&epoch) {
                    for (&id, e) in map {
                        local_proofs.push((id, e.pi_digest, e.cw_digest));
                    }
                    local_proofs.sort_unstable_by_key(|p| p.0);
                    for (id, _, _) in &local_proofs {
                        if let Some(e) = map.get(id) {
                            keys.push(e.key.clone());
                        }
                    }
                }
                g.active_seal_session = None;
                (g.num_slots, local_proofs, keys)
            };

            let (num_slots, local_proofs, keys) = prep;
            let Ok(_permit) = eval_limit.acquire().await else {
                return QuorumSealMessage::SealCommitResp {
                    accepted: false,
                    write_set_hash: [0u8; 32],
                    accum_commit: [0u8; 32],
                    fill_seed_commit: [0u8; 32],
                    write_count: 0,
                };
            };
            let eval_res =
                tokio::task::spawn_blocking(move || eval_keys_into_slab(1, num_slots, keys)).await;
            drop(_permit);

            let Ok(Ok(accum_all_1)) = eval_res else {
                return QuorumSealMessage::SealCommitResp {
                    accepted: false,
                    write_set_hash: [0u8; 32],
                    accum_commit: [0u8; 32],
                    fill_seed_commit: [0u8; 32],
                    write_count: 0,
                };
            };

            let mut fill_seed_1 = Zeroizing::new([0u8; 32]);
            let mut accum_nonce_1 = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *fill_seed_1);
            OsRng.fill_bytes(&mut *accum_nonce_1);

            let ws_hash_1 = hash_write_set(epoch, &local_proofs);
            let accum_commit_1 = commit_accum_slab(epoch, &accum_all_1, &accum_nonce_1);
            let fill_commit_1 = commit_fill_seed(epoch, &fill_seed_1);
            let count_1 = local_proofs.len() as u32;

            let mut g = state.write().await;
            if !g.is_seal_epoch_allowed(epoch) {
                return QuorumSealMessage::SealCommitResp {
                    accepted: false,
                    write_set_hash: [0u8; 32],
                    accum_commit: [0u8; 32],
                    fill_seed_commit: [0u8; 32],
                    write_count: 0,
                };
            }
            g.active_seal_session = Some(PendingSealSession {
                epoch,
                created_at: Instant::now(),
                peer0_write_set_hash: write_set_hash,
                peer0_accum_commit: accum_commit,
                peer0_fill_seed_commit: fill_seed_commit,
                peer0_write_count: write_count,
                local_proofs,
                stage: SealSessionStage::Committed {
                    accum_all_1,
                    fill_seed_1,
                    accum_nonce_1,
                },
            });

            QuorumSealMessage::SealCommitResp {
                accepted: true,
                write_set_hash: ws_hash_1,
                accum_commit: accum_commit_1,
                fill_seed_commit: fill_commit_1,
                write_count: count_1,
            }
        }
        QuorumSealMessage::SealExchange {
            epoch,
            peer0_proofs,
            fill_seed_0,
            accum_nonce_0,
        } => {
            let epoch = *epoch;
            let peer0_proofs = std::mem::take(peer0_proofs);
            let fill_seed_0 = *fill_seed_0;
            let accum_nonce_0 = *accum_nonce_0;
            let reject_exchange = || QuorumSealMessage::SealExchangeResp {
                accepted: false,
                peer1_proofs: Vec::new(),
                accum_1_flat: Vec::new(),
                fill_seed_1: [0u8; 32],
                accum_nonce_1: [0u8; 32],
            };

            let extracted = {
                let mut g = state.write().await;
                if g.peer_bit != 1 || !g.is_seal_epoch_allowed(epoch) {
                    g.active_seal_session = None;
                    return reject_exchange();
                }
                let Some(session) = g.active_seal_session.take() else {
                    return reject_exchange();
                };
                if session.epoch != epoch
                    || peer0_proofs.len() != session.peer0_write_count as usize
                    || !verify_sorted_unique_proofs(&peer0_proofs)
                    || !bool::from(
                        hash_write_set(epoch, &peer0_proofs).ct_eq(&session.peer0_write_set_hash),
                    )
                    || !bool::from(
                        commit_fill_seed(epoch, &fill_seed_0)
                            .ct_eq(&session.peer0_fill_seed_commit),
                    )
                {
                    return reject_exchange();
                }
                let SealSessionStage::Committed {
                    accum_all_1,
                    fill_seed_1,
                    accum_nonce_1,
                } = session.stage
                else {
                    return reject_exchange();
                };

                let peer0_map: HashMap<[u8; 16], ([u8; 32], [u8; 32])> = peer0_proofs
                    .iter()
                    .map(|&(id, pi, cw)| (id, (pi, cw)))
                    .collect();

                let mut matched_ids = Vec::new();
                let mut rejected = 0u64;
                let mut omitted = 0usize;
                for &(id, pi1, cw1) in &session.local_proofs {
                    match peer0_map.get(&id) {
                        Some(&(pi0, cw0)) if bool::from(pi0.ct_eq(&pi1) & cw0.ct_eq(&cw1)) => {
                            matched_ids.push(id);
                        }
                        Some(_) => {
                            rejected += 1;
                        }
                        None => {
                            omitted += 1;
                            rejected += 1;
                        }
                    }
                }

                if is_asymmetric_cherry_pick(session.local_proofs.len(), matched_ids.len(), omitted)
                {
                    return reject_exchange();
                }

                let matched_keys: Option<Vec<VdpfKey>> =
                    if matched_ids.len() == session.local_proofs.len() {
                        None
                    } else {
                        let map = g.pending_writes.get(&epoch);
                        Some(
                            matched_ids
                                .iter()
                                .filter_map(|id| map.and_then(|m| m.get(id)).map(|e| e.key.clone()))
                                .collect(),
                        )
                    };

                (
                    g.num_slots,
                    session.peer0_write_set_hash,
                    session.peer0_accum_commit,
                    session.peer0_fill_seed_commit,
                    session.peer0_write_count,
                    session.local_proofs,
                    accum_all_1,
                    fill_seed_1,
                    accum_nonce_1,
                    matched_ids.len(),
                    rejected,
                    matched_ids.len() == peer0_proofs.len(),
                    matched_keys,
                )
            };

            let (
                num_slots,
                peer0_ws_hash,
                peer0_accum_commit,
                peer0_fill_commit,
                peer0_write_count,
                local_proofs,
                accum_all_1,
                fill_seed_1,
                accum_nonce_1,
                matched_count,
                rejected_count,
                peer0_all_matched,
                matched_keys_opt,
            ) = extracted;

            let accum_1 = if let Some(keys) = matched_keys_opt {
                drop(accum_all_1);
                let Ok(_permit) = eval_limit.acquire().await else {
                    return reject_exchange();
                };
                let res =
                    tokio::task::spawn_blocking(move || eval_keys_into_slab(1, num_slots, keys))
                        .await;
                drop(_permit);
                match res {
                    Ok(Ok(slab)) => slab,
                    _ => return reject_exchange(),
                }
            } else {
                accum_all_1
            };

            let fill_seed_0_z = Zeroizing::new(fill_seed_0);
            let baseline =
                derive_baseline_cover_mask(&fill_seed_0_z, &fill_seed_1, epoch, num_slots);
            let masked_1_flat = flatten_slab_xor_mask(&accum_1, &baseline);
            let resp_fill_1 = *fill_seed_1;
            let resp_nonce_1 = *accum_nonce_1;
            let resp_proofs = local_proofs.clone();

            let mut g = state.write().await;
            g.active_seal_session = Some(PendingSealSession {
                epoch,
                created_at: Instant::now(),
                peer0_write_set_hash: peer0_ws_hash,
                peer0_accum_commit,
                peer0_fill_seed_commit: peer0_fill_commit,
                peer0_write_count,
                local_proofs,
                stage: SealSessionStage::Exchanged {
                    accum_1,
                    fill_seed_0: fill_seed_0_z,
                    fill_seed_1,
                    peer0_accum_nonce: Zeroizing::new(accum_nonce_0),
                    peer0_all_matched,
                    matched_count,
                    rejected_count,
                },
            });

            QuorumSealMessage::SealExchangeResp {
                accepted: true,
                peer1_proofs: resp_proofs,
                accum_1_flat: masked_1_flat.to_vec(),
                fill_seed_1: resp_fill_1,
                accum_nonce_1: resp_nonce_1,
            }
        }
        QuorumSealMessage::SealFinalize {
            epoch,
            accum_0_flat,
            sealed_slab_hash,
        } => {
            let epoch = *epoch;
            let sealed_slab_hash = *sealed_slab_hash;
            let mut accum_0_flat = Zeroizing::new(std::mem::take(accum_0_flat));
            let mut g = state.write().await;
            if g.peer_bit != 1 || !g.is_seal_epoch_allowed(epoch) {
                g.active_seal_session = None;
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }
            let Some(session) = g.active_seal_session.take() else {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            };
            if session.epoch != epoch {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }
            let SealSessionStage::Exchanged {
                mut accum_1,
                fill_seed_0,
                fill_seed_1,
                peer0_accum_nonce,
                peer0_all_matched,
                matched_count,
                rejected_count,
            } = session.stage
            else {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            };

            if accum_0_flat.len() != g.num_slots * PURB_LEN || is_all_zero_slice(&accum_0_flat) {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }

            let baseline =
                derive_baseline_cover_mask(&fill_seed_0, &fill_seed_1, epoch, g.num_slots);
            let Ok(accum_0) = unflatten_slab_xor_mask(&accum_0_flat, &baseline, g.num_slots) else {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            };
            accum_0_flat.zeroize();

            if matched_count > 0 && is_slab_all_zero(&accum_0) {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }
            if peer0_all_matched
                && !bool::from(
                    commit_accum_slab(epoch, &accum_0, &peer0_accum_nonce)
                        .ct_eq(&session.peer0_accum_commit),
                )
            {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }

            if accum_1.xor_in_slab(accum_0.slots()).is_err() {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }
            for (slot_idx, slot) in accum_1.slots_mut().iter_mut().enumerate() {
                if bool::from(slot.ct_eq(&[0u8; PURB_LEN])) {
                    *slot = derive_empty_slot_pad(&fill_seed_0, &fill_seed_1, epoch, slot_idx);
                }
            }
            let computed_hash = hash_sealed_slab(epoch, &accum_1);
            if !bool::from(computed_hash.ct_eq(&sealed_slab_hash)) {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }

            g.rejected_poison_writes += rejected_count;
            g.record_sealed_slab(epoch, accum_1, matched_count);
            QuorumSealMessage::SealFinalizeAck { accepted: true }
        }
        _ => QuorumSealMessage::SealFinalizeAck { accepted: false },
    }
}

async fn dispatch_client_wire_message(
    state: &Arc<RwLock<QuorumState>>,
    eval_limit: &Arc<Semaphore>,
    msg: QuorumWireMessage,
) -> Option<(QuorumWireMessage, usize)> {
    match msg {
        QuorumWireMessage::SubmitWrite {
            epoch,
            write_id,
            key,
        } => {
            let (peer_bit, domain_bits, num_slots, latest_sealed, precheck_ok) = {
                let g = state.read().await;
                let duplicate = g
                    .pending_writes
                    .get(&epoch)
                    .is_some_and(|m| m.contains_key(&write_id));
                let at_cap = g
                    .pending_writes
                    .get(&epoch)
                    .is_some_and(|m| m.len() >= MAX_PENDING_WRITES_PER_EPOCH);
                let ok = g.is_write_epoch_allowed(epoch)
                    && key.domain_bits == g.domain_bits
                    && key.root_t == g.peer_bit
                    && !duplicate
                    && !at_cap
                    && key.validate().is_ok();
                (
                    g.peer_bit,
                    g.domain_bits,
                    g.num_slots,
                    g.latest_sealed_epoch,
                    ok,
                )
            };

            let accepted = if !precheck_ok {
                if key.domain_bits != domain_bits
                    || key.root_t != peer_bit
                    || key.validate().is_err()
                {
                    state.write().await.rejected_poison_writes += 1;
                }
                false
            } else {
                let Ok(_permit) = eval_limit.acquire().await else {
                    return Some((
                        QuorumWireMessage::WriteAck {
                            accepted: false,
                            latest_sealed_epoch: latest_sealed,
                        },
                        CLIENT_WRITE_RESP_FRAME,
                    ));
                };
                let key_clone = key.clone();
                let eval_res = tokio::task::spawn_blocking(move || {
                    let mut delta = alloc_slab(num_slots)
                        .map_err(|_| anonmail_crypto::CryptoError::MemoryLockFailed)?;
                    key_clone.eval_and_prove_for_peer(peer_bit, delta.slots_mut())
                })
                .await;
                drop(_permit);

                match eval_res {
                    Ok(Ok((pi_digest, cw_digest))) => {
                        let mut g = state.write().await;
                        if g.is_write_epoch_allowed(epoch) {
                            let epoch_map = g.pending_writes.entry(epoch).or_default();
                            if epoch_map.len() < MAX_PENDING_WRITES_PER_EPOCH {
                                match epoch_map.entry(write_id) {
                                    Entry::Vacant(slot) => {
                                        slot.insert(PendingWriteEntry {
                                            pi_digest,
                                            cw_digest,
                                            key,
                                        });
                                        true
                                    }
                                    Entry::Occupied(_) => false,
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    }
                    _ => {
                        state.write().await.rejected_poison_writes += 1;
                        false
                    }
                }
            };

            let latest_now = state.read().await.latest_sealed_epoch;
            Some((
                QuorumWireMessage::WriteAck {
                    accepted,
                    latest_sealed_epoch: latest_now,
                },
                CLIENT_WRITE_RESP_FRAME,
            ))
        }
        QuorumWireMessage::QueryPirBatch { epoch, masks } => {
            if masks.len() != FIXED_PIR_BATCH_SIZE {
                return None;
            }
            let (num_slots, latest, slab_opt) = {
                let g = state.read().await;
                (
                    g.num_slots,
                    g.latest_sealed_epoch,
                    g.sealed_slabs.get(&epoch).cloned(),
                )
            };
            let expected_mask_len = num_slots / 8;
            if masks.iter().any(|m| m.len() != expected_mask_len) {
                return None;
            }

            let (sealed, responses) = match slab_opt {
                Some(slab) => {
                    let eval =
                        tokio::task::spawn_blocking(move || eval_pir_batch(slab.slots(), &masks))
                            .await;
                    match eval {
                        Ok(Ok(res)) => (true, res.into_iter().map(|r| r.to_vec()).collect()),
                        _ => (false, vec![vec![0u8; PURB_LEN]; FIXED_PIR_BATCH_SIZE]),
                    }
                }
                None => (false, vec![vec![0u8; PURB_LEN]; FIXED_PIR_BATCH_SIZE]),
            };

            Some((
                QuorumWireMessage::PirBatchResponse {
                    epoch,
                    sealed,
                    latest_sealed_epoch: latest,
                    responses,
                },
                CLIENT_PIR_RESP_FRAME,
            ))
        }
        _ => None,
    }
}

async fn handle_client_connection(
    stream: tokio::net::TcpStream,
    state: Arc<RwLock<QuorumState>>,
    eval_limit: Arc<Semaphore>,
) -> Result<(), DaemonError> {
    let (server_sec, domain_bits) = {
        let g = state.read().await;
        (g.transport_sec.clone(), g.domain_bits)
    };
    let max_req_frame = quorum_client_max_req_frame(domain_bits)?;
    let mut conn = NoiseStream::accept_authenticated(stream, &server_sec, max_req_frame).await?;
    while let Ok(msg) = conn.recv::<QuorumWireMessage>().await {
        if let Some((resp, padded_len)) =
            dispatch_client_wire_message(&state, &eval_limit, msg).await
        {
            if padded_len > 0 {
                conn.send_padded(&resp, padded_len).await?;
            } else {
                conn.send_var(&resp).await?;
            }
        } else {
            break;
        }
    }
    Ok(())
}
