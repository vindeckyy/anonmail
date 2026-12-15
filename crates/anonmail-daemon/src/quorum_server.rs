use crate::{
    wire::{
        parse_pinned_endpoint, quorum_client_max_req_frame, quorum_seal_io_timeout,
        quorum_seal_max_frame, validate_static_pubkey, NoiseStream, Socks5Isolation,
        CLIENT_PIR_RESP_FRAME, CLIENT_WRITE_RESP_FRAME,
    },
    DaemonError,
};
use anonmail_crypto::{
    locked_mem::LockedEpochSlab,
    pir::{eval_pir_batch, PirMask, FIXED_PIR_BATCH_SIZE as CRYPTO_FIXED_PIR_BATCH_SIZE},
    vdpf::VdpfKey,
    MAX_DOMAIN_BITS, MIN_DOMAIN_BITS, PURB_LEN,
};
use core::fmt;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
pub const MAX_CONCURRENT_PIR_EVALS: usize = 8;
pub const MAX_SEAL_ATTEMPTS_PER_EPOCH: u32 = 2;
pub const SEAL_CTRL_FRAME: usize = 256;
pub const SEAL_RECONCILE_FRAME: usize = 24 * 1024;
const MAX_CONCURRENT_VDPF_EVALS: usize = 8;
const MAX_CLIENT_REQS_PER_CONN: usize = 64;
const MAX_CLIENT_CONN_LIFETIME: Duration = Duration::from_secs(60);
const SEAL_SESSION_TTL_SECS: u64 = 30;
const MAX_FUTURE_WRITE_EPOCHS: u64 = 4;
const PIR_RATE_WINDOW_SECS: u64 = 10;
const PIR_RATE_PER_IP: usize = 512;
const PIR_RATE_GLOBAL: usize = 2048;
const MAX_PIR_RATE_BUCKETS: usize = 2048;

// Slabs must be mlocked in production; tests and debug builds may run with a tight RLIMIT_MEMLOCK.
static STRICT_SLAB_LOCK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(!cfg!(any(test, debug_assertions)));

fn alloc_slab(num_slots: usize) -> Result<LockedEpochSlab, DaemonError> {
    if STRICT_SLAB_LOCK.load(Ordering::Relaxed) {
        LockedEpochSlab::new_strict(num_slots).map_err(DaemonError::Crypto)
    } else {
        LockedEpochSlab::try_new(num_slots).map_err(DaemonError::Crypto)
    }
}

// Sets whether slab allocations must fail closed when mlock is denied.
pub fn set_strict_slab_lock(strict: bool) {
    STRICT_SLAB_LOCK.store(strict, Ordering::Relaxed);
}

pub fn strict_slab_lock() -> bool {
    STRICT_SLAB_LOCK.load(Ordering::Relaxed)
}

pub fn seal_slab_frame_len(domain_bits: u8) -> Result<usize, DaemonError> {
    if !(MIN_DOMAIN_BITS..=MAX_DOMAIN_BITS).contains(&domain_bits) {
        return Err(DaemonError::Serialization);
    }
    let slab_bytes = (1usize << domain_bits)
        .checked_mul(PURB_LEN)
        .ok_or(DaemonError::Serialization)?;
    slab_bytes
        .checked_add(512)
        .ok_or(DaemonError::Serialization)
}

pub fn seal_padded_frame_len(
    msg: &QuorumSealMessage,
    domain_bits: u8,
) -> Result<usize, DaemonError> {
    match msg {
        QuorumSealMessage::SealCommit { .. }
        | QuorumSealMessage::SealCommitResp { .. }
        | QuorumSealMessage::SealAccumCommit { .. }
        | QuorumSealMessage::SealFinalizeAck { .. } => Ok(SEAL_CTRL_FRAME),
        QuorumSealMessage::SealReconcile { .. } | QuorumSealMessage::SealReconcileResp { .. } => {
            Ok(SEAL_RECONCILE_FRAME)
        }
        QuorumSealMessage::SealAccumReveal { .. } | QuorumSealMessage::SealFinalize { .. } => {
            seal_slab_frame_len(domain_bits)
        }
    }
}

// Public client RPCs accepted over Noise-NK TCP and authenticated HTTP POST /nmep/v1/quorum.
#[derive(Clone, Serialize, Deserialize)]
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
        masks: Vec<PirMask>,
    },
    PirBatchResponse {
        epoch: u64,
        sealed: bool,
        latest_sealed_epoch: u64,
        responses: Vec<Vec<u8>>,
    },
}

impl fmt::Debug for QuorumWireMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SubmitWrite {
                epoch,
                write_id,
                key,
            } => f
                .debug_struct("SubmitWrite")
                .field("epoch", epoch)
                .field("write_id_len", &write_id.len())
                .field("key", key)
                .finish(),
            Self::WriteAck {
                accepted,
                latest_sealed_epoch,
            } => f
                .debug_struct("WriteAck")
                .field("accepted", accepted)
                .field("latest_sealed_epoch", latest_sealed_epoch)
                .finish(),
            Self::QueryPirBatch { epoch, masks } => f
                .debug_struct("QueryPirBatch")
                .field("epoch", epoch)
                .field("masks_count", &masks.len())
                .field("masks", &"[REDACTED]")
                .finish(),
            Self::PirBatchResponse {
                epoch,
                sealed,
                latest_sealed_epoch,
                responses,
            } => f
                .debug_struct("PirBatchResponse")
                .field("epoch", epoch)
                .field("sealed", sealed)
                .field("latest_sealed_epoch", latest_sealed_epoch)
                .field("responses_count", &responses.len())
                .field("responses", &"[REDACTED]")
                .finish(),
        }
    }
}

// Private inter-peer 2-round sealing RPCs served exclusively on the mutually authenticated Noise-KK listener.
// Round 1 (SealCommit + SealReconcile): commit & reconcile write sets before any accumulator is revealed,
// committing unconditionally to post-intersection accum_1(matched_ids).
// Round 2 (SealAccumCommit + SealAccumReveal + SealFinalize): Peer 0 commits unconditionally to
// accum_0(matched_ids) before Peer 1 releases accum_1, and both peers unconditionally verify commitments.
#[derive(Clone, Serialize, Deserialize)]
pub enum QuorumSealMessage {
    SealCommit {
        epoch: u64,
        write_set_hash: [u8; 32],
        fill_seed_commit: [u8; 32],
        write_count: u32,
    },
    SealCommitResp {
        accepted: bool,
        write_set_hash: [u8; 32],
        fill_seed_commit: [u8; 32],
        write_count: u32,
    },
    SealReconcile {
        epoch: u64,
        peer0_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
        fill_seed_0: [u8; 32],
    },
    SealReconcileResp {
        accepted: bool,
        peer1_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
        fill_seed_1: [u8; 32],
        accum_commit_1: [u8; 32],
    },
    SealAccumCommit {
        epoch: u64,
        matched_set_hash: [u8; 32],
        accum_commit_0: [u8; 32],
    },
    SealAccumReveal {
        accepted: bool,
        accum_1_flat: Vec<u8>,
        accum_nonce_1: [u8; 32],
    },
    SealFinalize {
        epoch: u64,
        accum_0_flat: Vec<u8>,
        accum_nonce_0: [u8; 32],
        sealed_slab_hash: [u8; 32],
    },
    SealFinalizeAck {
        accepted: bool,
    },
}

impl fmt::Debug for QuorumSealMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SealCommit {
                epoch, write_count, ..
            } => f
                .debug_struct("SealCommit")
                .field("epoch", epoch)
                .field("write_count", write_count)
                .finish(),
            Self::SealCommitResp {
                accepted,
                write_count,
                ..
            } => f
                .debug_struct("SealCommitResp")
                .field("accepted", accepted)
                .field("write_count", write_count)
                .finish(),
            Self::SealReconcile {
                epoch,
                peer0_proofs,
                ..
            } => f
                .debug_struct("SealReconcile")
                .field("epoch", epoch)
                .field("peer0_proofs_len", &peer0_proofs.len())
                .field("fill_seed_0", &"[REDACTED]")
                .finish(),
            Self::SealReconcileResp {
                accepted,
                peer1_proofs,
                ..
            } => f
                .debug_struct("SealReconcileResp")
                .field("accepted", accepted)
                .field("peer1_proofs_len", &peer1_proofs.len())
                .field("fill_seed_1", &"[REDACTED]")
                .finish(),
            Self::SealAccumCommit { epoch, .. } => f
                .debug_struct("SealAccumCommit")
                .field("epoch", epoch)
                .finish(),
            Self::SealAccumReveal {
                accepted,
                accum_1_flat,
                ..
            } => f
                .debug_struct("SealAccumReveal")
                .field("accepted", accepted)
                .field("accum_1_flat_len", &accum_1_flat.len())
                .field("accum_1_flat", &"[REDACTED]")
                .field("accum_nonce_1", &"[REDACTED]")
                .finish(),
            Self::SealFinalize {
                epoch,
                accum_0_flat,
                ..
            } => f
                .debug_struct("SealFinalize")
                .field("epoch", epoch)
                .field("accum_0_flat_len", &accum_0_flat.len())
                .field("accum_0_flat", &"[REDACTED]")
                .field("accum_nonce_0", &"[REDACTED]")
                .finish(),
            Self::SealFinalizeAck { accepted } => f
                .debug_struct("SealFinalizeAck")
                .field("accepted", accepted)
                .finish(),
        }
    }
}

impl Drop for QuorumSealMessage {
    fn drop(&mut self) {
        match self {
            Self::SealReconcile { fill_seed_0, .. } => {
                fill_seed_0.zeroize();
            }
            Self::SealReconcileResp { fill_seed_1, .. } => {
                fill_seed_1.zeroize();
            }
            Self::SealAccumReveal {
                accum_1_flat,
                accum_nonce_1,
                ..
            } => {
                accum_1_flat.zeroize();
                accum_nonce_1.zeroize();
            }
            Self::SealFinalize {
                accum_0_flat,
                accum_nonce_0,
                ..
            } => {
                accum_0_flat.zeroize();
                accum_nonce_0.zeroize();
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
    WriteSetCommitted {
        fill_seed_1: Zeroizing<[u8; 32]>,
    },
    Reconciled {
        accum_1: LockedEpochSlab,
        fill_seed_0: Zeroizing<[u8; 32]>,
        fill_seed_1: Zeroizing<[u8; 32]>,
        accum_nonce_1: Zeroizing<[u8; 32]>,
        matched_set_hash: [u8; 32],
        matched_count: usize,
    },
    Exchanged {
        accum_1: LockedEpochSlab,
        fill_seed_0: Zeroizing<[u8; 32]>,
        fill_seed_1: Zeroizing<[u8; 32]>,
        peer0_accum_commit: [u8; 32],
        matched_count: usize,
    },
}

struct PendingSealSession {
    session_id: u64,
    epoch: u64,
    created_at: Instant,
    peer0_write_set_hash: [u8; 32],
    peer0_fill_seed_commit: [u8; 32],
    peer0_write_count: u32,
    local_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
    stage: SealSessionStage,
}

static NEXT_SEAL_SESSION_ID: AtomicU64 = AtomicU64::new(1);

struct PirRateLimiter {
    salt: Zeroizing<[u8; 32]>,
    per_bucket: HashMap<[u8; 16], VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

impl PirRateLimiter {
    fn new() -> Self {
        let mut salt = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *salt);
        Self {
            salt,
            per_bucket: HashMap::new(),
            global: VecDeque::new(),
        }
    }

    fn check_and_record(&mut self, peer_ip: IpAddr) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(PIR_RATE_WINDOW_SECS);
        while self
            .global
            .front()
            .is_some_and(|t| now.duration_since(*t) > window)
        {
            self.global.pop_front();
        }
        if self.global.len() >= PIR_RATE_GLOBAL {
            return false;
        }

        let mut h = Zeroizing::new(blake3::Hasher::new_keyed(&self.salt));
        match peer_ip {
            IpAddr::V4(v4) => h.update(&v4.octets()),
            IpAddr::V6(v6) => h.update(&v6.octets()),
        };
        let digest = Zeroizing::new(h.finalize());
        let mut bucket_key = [0u8; 16];
        bucket_key.copy_from_slice(&digest.as_bytes()[..16]);

        if self.per_bucket.len() >= MAX_PIR_RATE_BUCKETS
            && !self.per_bucket.contains_key(&bucket_key)
        {
            for q in self.per_bucket.values_mut() {
                while q.front().is_some_and(|t| now.duration_since(*t) > window) {
                    q.pop_front();
                }
            }
            self.per_bucket.retain(|_, v| !v.is_empty());
            if self.per_bucket.len() >= MAX_PIR_RATE_BUCKETS {
                return false;
            }
        }

        let q = self.per_bucket.entry(bucket_key).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) > window) {
            q.pop_front();
        }
        if q.len() >= PIR_RATE_PER_IP {
            return false;
        }
        q.push_back(now);
        self.global.push_back(now);
        true
    }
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
    latest_sealed_epoch: u64,
    // Tracks an in-progress seal (epoch, session_id, started) so late SubmitWrite(E) requests fail closed.
    sealing_epoch: Option<(u64, u64, Instant)>,
    // Bounds seal attempts per epoch and locks any released accumulator subset to block per-client oracles.
    seal_attempts: BTreeMap<u64, u32>,
    epoch_locked_matched_set: BTreeMap<u64, [u8; 32]>,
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
        persisted_transport_sec: Option<Zeroizing<[u8; 32]>>,
    ) -> Self {
        let mut transport_sec = Zeroizing::new([0u8; 32]);
        let transport_pub = if let Some(persisted) = persisted_transport_sec {
            *transport_sec = *persisted;
            X25519Public::from(&X25519Secret::from(*transport_sec)).to_bytes()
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
            latest_sealed_epoch: 0,
            sealing_epoch: None,
            seal_attempts: BTreeMap::new(),
            epoch_locked_matched_set: BTreeMap::new(),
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

    fn active_sealing_epoch(&self) -> Option<u64> {
        self.sealing_epoch.and_then(|(ep, _, started)| {
            (started.elapsed().as_secs() < SEAL_SESSION_TTL_SECS).then_some(ep)
        })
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
        // Allow normal progression within retention_epochs OR live-window catch-up after partitions >= 2*retention.
        if self.latest_sealed_epoch > 0 {
            let max_from_last = self
                .latest_sealed_epoch
                .saturating_add(self.retention_epochs as u64);
            let live_window_start = cur_ep.saturating_sub(self.retention_epochs as u64 - 1);
            if epoch > max_from_last && epoch < live_window_start {
                return false;
            }
        }
        true
    }

    fn is_write_epoch_allowed(&self, epoch: u64) -> bool {
        if epoch == 0 || epoch <= self.latest_sealed_epoch {
            return false;
        }
        if self.active_sealing_epoch().is_some_and(|se| epoch <= se) {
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
            // Permit newer epochs to evict stale non-sealing epochs so old-epoch floods cannot lock
            // out cur_ep, while NEVER evicting an actively sealing epoch (NET-03 / NET-05).
            let sealing = self.active_sealing_epoch();
            let oldest_evictable = self
                .pending_writes
                .keys()
                .copied()
                .find(|&k| Some(k) != sealing);
            if !oldest_evictable.is_some_and(|oldest| epoch > oldest) {
                return false;
            }
        }
        true
    }

    fn prune_seal_tracking(&mut self) {
        let cutoff = self.latest_sealed_epoch;
        self.seal_attempts.retain(|&ep, _| ep > cutoff);
        self.epoch_locked_matched_set.retain(|&ep, _| ep > cutoff);
        while self.seal_attempts.len() > 64 {
            if let Some(oldest) = self.seal_attempts.keys().next().copied() {
                self.seal_attempts.remove(&oldest);
            }
        }
        while self.epoch_locked_matched_set.len() > 64 {
            if let Some(oldest) = self.epoch_locked_matched_set.keys().next().copied() {
                self.epoch_locked_matched_set.remove(&oldest);
            }
        }
    }

    fn record_sealed_slab(&mut self, epoch: u64, slab: LockedEpochSlab, accepted: usize) {
        self.sealed_slabs.insert(epoch, Arc::new(slab));
        self.accepted_counts.insert(epoch, accepted);
        if epoch > self.latest_sealed_epoch {
            self.latest_sealed_epoch = epoch;
        }
        if self.sealing_epoch.is_some_and(|(ep, _, _)| ep <= epoch) {
            self.sealing_epoch = None;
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
        self.prune_seal_tracking();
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
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-seal-writeset-v2"));
    h.update(&epoch.to_le_bytes());
    h.update(&(sorted_proofs.len() as u32).to_le_bytes());
    for (id, pi, cw) in sorted_proofs {
        h.update(id);
        h.update(pi);
        h.update(cw);
    }
    let out = Zeroizing::new(h.finalize());
    *out.as_bytes()
}

pub fn commit_fill_seed(epoch: u64, fill_seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key(
        "nmep-v1-seal-fill-commit-v2",
    ));
    h.update(&epoch.to_le_bytes());
    h.update(fill_seed);
    let out = Zeroizing::new(h.finalize());
    *out.as_bytes()
}

pub fn commit_accum_slab(epoch: u64, slab: &LockedEpochSlab, nonce: &[u8; 32]) -> [u8; 32] {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key(
        "nmep-v1-seal-accum-commit-v2",
    ));
    h.update(&epoch.to_le_bytes());
    h.update(nonce);
    for slot in slab.slots() {
        h.update(slot);
    }
    let out = Zeroizing::new(h.finalize());
    *out.as_bytes()
}

pub fn derive_baseline_cover_mask(
    fill_seed_0: &[u8; 32],
    fill_seed_1: &[u8; 32],
    epoch: u64,
    num_slots: usize,
) -> Zeroizing<Vec<u8>> {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-seal-cover-mask-v2"));
    h.update(fill_seed_0);
    h.update(fill_seed_1);
    h.update(&epoch.to_le_bytes());
    h.update(&(num_slots as u64).to_le_bytes());
    let mut out = Zeroizing::new(vec![0u8; num_slots * PURB_LEN]);
    let mut xof = Zeroizing::new(h.finalize_xof());
    xof.fill(&mut out);
    out
}

pub fn derive_empty_slot_pad(
    fill_seed_0: &[u8; 32],
    fill_seed_1: &[u8; 32],
    epoch: u64,
    slot_idx: usize,
) -> [u8; PURB_LEN] {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-empty-pad-v2"));
    h.update(fill_seed_0);
    h.update(fill_seed_1);
    h.update(&epoch.to_le_bytes());
    h.update(&(slot_idx as u64).to_le_bytes());
    let mut pad = [0u8; PURB_LEN];
    let mut xof = Zeroizing::new(h.finalize_xof());
    xof.fill(&mut pad);
    pad
}

pub fn hash_sealed_slab(epoch: u64, slab: &LockedEpochSlab) -> [u8; 32] {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key(
        "nmep-v1-sealed-slab-hash-v2",
    ));
    h.update(&epoch.to_le_bytes());
    for slot in slab.slots() {
        h.update(slot);
    }
    let out = Zeroizing::new(h.finalize());
    *out.as_bytes()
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

// H-01 + NET-01: Reject any unilateral omission (omitted > 0) and any selective mismatch pruning
// that drops > 1 write or shrinks an anonymity set of >= 2 down to <= 1.
fn is_asymmetric_cherry_pick(
    local_count: usize,
    matched: usize,
    omitted: usize,
    mismatched: usize,
) -> bool {
    if omitted > 0 {
        return true;
    }
    let unmatched = omitted.saturating_add(mismatched);
    if unmatched == 0 {
        return false;
    }
    unmatched > 1 || (local_count >= 2 && matched <= 1)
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
    pir_eval_limit: Arc<Semaphore>,
    pir_rate_limiter: Arc<StdMutex<PirRateLimiter>>,
    rejected_poison_writes: Arc<AtomicU64>,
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
        self.dispatch_wire_for_peer(None, msg).await
    }

    pub async fn dispatch_wire_for_peer(
        &self,
        peer_ip: Option<IpAddr>,
        msg: QuorumWireMessage,
    ) -> Option<(QuorumWireMessage, usize)> {
        dispatch_client_wire_message(
            &self.state,
            &self.eval_limit,
            &self.pir_eval_limit,
            &self.pir_rate_limiter,
            &self.rejected_poison_writes,
            peer_ip,
            msg,
        )
        .await
    }

    pub async fn subpoena_snapshot(&self) -> SubpoenaSnapshot {
        snapshot_from_state(&self.state, &self.rejected_poison_writes).await
    }

    pub async fn seal_epoch(&self, epoch: u64) -> Result<(), DaemonError> {
        seal_epoch_with_peer(
            &self.state,
            &self.eval_limit,
            &self.rejected_poison_writes,
            epoch,
        )
        .await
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
    pir_eval_limit: Arc<Semaphore>,
    pir_rate_limiter: Arc<StdMutex<PirRateLimiter>>,
    rejected_poison_writes: Arc<AtomicU64>,
    client_conn_limit: Arc<Semaphore>,
    seal_conn_limit: Arc<Semaphore>,
}

// Loads a persisted transport static key (0600, owner-only, O_NOFOLLOW, 32 bytes) or writes a fresh one.
fn load_or_save_transport_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, DaemonError> {
    let mut read_opts = std::fs::OpenOptions::new();
    read_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        read_opts.custom_flags(libc::O_NOFOLLOW);
    }

    match read_opts.open(path) {
        Ok(mut file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(DaemonError::Config(
                    "refusing non-regular quorum key path".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let mode = meta.mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return Err(DaemonError::Config(format!(
                        "refusing quorum key file with unsafe permissions {mode:04o} (require 0600)"
                    )));
                }
                let euid = unsafe { libc::geteuid() };
                if meta.uid() != euid {
                    return Err(DaemonError::Config(
                        "refusing quorum key file not owned by current user".into(),
                    ));
                }
            }
            if meta.len() != 32 {
                return Err(DaemonError::Config(
                    "quorum key file must be exactly 32 bytes".into(),
                ));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            std::io::Read::read_exact(&mut file, &mut *key)?;
            let pk = X25519Public::from(&X25519Secret::from(*key)).to_bytes();
            validate_static_pubkey(&pk)?;
            return Ok(key);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err(DaemonError::Config(
                    "refusing symlink quorum key path".into(),
                ));
            }
            return Err(DaemonError::Io(e));
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    loop {
        OsRng.fill_bytes(&mut *key);
        let pk = X25519Public::from(&X25519Secret::from(*key)).to_bytes();
        if validate_static_pubkey(&pk).is_ok() {
            break;
        }
    }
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
        Ok(key)
    }
    #[cfg(not(unix))]
    {
        let mut file = opts.open(path)?;
        std::io::Write::write_all(&mut file, &*key)?;
        file.sync_all()?;
        Ok(key)
    }
}

fn count_disk_files_in_dir(dir: &Path, depth: usize) -> usize {
    if depth > 16 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        // Use file_type() (lstat, never follows symlinks) so symlink cycles cannot stack-overflow.
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            count = count.saturating_add(1);
        } else if ft.is_dir() {
            count = count.saturating_add(count_disk_files_in_dir(&entry.path(), depth + 1));
        } else {
            count = count.saturating_add(1);
        }
    }
    count
}

async fn snapshot_from_state(
    state: &Arc<RwLock<QuorumState>>,
    rejected_poison_writes: &Arc<AtomicU64>,
) -> SubpoenaSnapshot {
    let (
        peer_bit,
        sealed_epoch_ids,
        accepted_writes_per_epoch,
        latest_slab,
        pending_write_count,
        sealed_slabs_mlocked_count,
        state_dir,
        user_identifiers_held,
    ) = {
        let g = state.read().await;
        let latest_slab = g.sealed_slabs.values().next_back().cloned();
        let sealed_slabs_mlocked_count = g.sealed_slabs.values().filter(|s| s.is_mlocked()).count();
        let pending_write_count = g.pending_writes.values().map(HashMap::len).sum();
        (
            g.peer_bit,
            g.sealed_slabs.keys().copied().collect(),
            g.accepted_counts.clone(),
            latest_slab,
            pending_write_count,
            sealed_slabs_mlocked_count,
            g.state_dir.clone(),
            g.held_user_identifiers.len(),
        )
    };

    let (latest_slab_mlocked, latest_slab_entropy_bits, disk_files_created) =
        tokio::task::spawn_blocking(move || {
            let (mlocked, entropy) = latest_slab
                .map(|s| (s.is_mlocked(), s.shannon_entropy_bits_per_byte()))
                .unwrap_or((false, 0.0));
            let disk_files = state_dir
                .as_deref()
                .map(|d| count_disk_files_in_dir(d, 0))
                .unwrap_or(0);
            (mlocked, entropy, disk_files)
        })
        .await
        .unwrap_or((false, 0.0, 0));

    SubpoenaSnapshot {
        peer_bit,
        sealed_epoch_ids,
        accepted_writes_per_epoch,
        rejected_poison_writes: rejected_poison_writes.load(Ordering::Relaxed),
        latest_slab_mlocked,
        latest_slab_entropy_bits,
        disk_files_created,
        user_identifiers_held,
        pending_write_count,
        sealed_slabs_mlocked_count,
        strict_slab_lock: STRICT_SLAB_LOCK.load(Ordering::Relaxed),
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
    /// server ephemeral), so forward secrecy on HTTP relies on TLS 1.3 and a seized key file can
    /// decrypt recorded inner HTTP quorum payloads; Noise-NK/KK TCP retains inner forward secrecy.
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
        key_file: Option<&Path>,
    ) -> Result<Self, DaemonError> {
        if peer_bit > 1 {
            return Err(DaemonError::Config("peer_bit must be 0 or 1".into()));
        }
        if !(MIN_DOMAIN_BITS..=MAX_DOMAIN_BITS).contains(&domain_bits) {
            return Err(DaemonError::Config(format!(
                "invalid domain_bits {domain_bits}: expected {MIN_DOMAIN_BITS}..={MAX_DOMAIN_BITS}"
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
            pir_eval_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_PIR_EVALS)),
            pir_rate_limiter: Arc::new(StdMutex::new(PirRateLimiter::new())),
            rejected_poison_writes: Arc::new(AtomicU64::new(0)),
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
            pir_eval_limit: self.pir_eval_limit.clone(),
            pir_rate_limiter: self.pir_rate_limiter.clone(),
            rejected_poison_writes: self.rejected_poison_writes.clone(),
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
        snapshot_from_state(&self.state, &self.rejected_poison_writes).await
    }

    pub async fn seal_epoch(&self, epoch: u64) -> Result<(), DaemonError> {
        seal_epoch_with_peer(
            &self.state,
            &self.eval_limit,
            &self.rejected_poison_writes,
            epoch,
        )
        .await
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

        let (internal_shut_tx, mut internal_shut_rx) = watch::channel(false);

        if auto_seal_leader && peer_bit == 0 {
            let seal_state = self.state.clone();
            let eval_sem = self.eval_limit.clone();
            let poison_ctr = self.rejected_poison_writes.clone();
            let epoch_ms = self.epoch_ms;
            let mut shut_seal = shutdown.clone();
            tokio::spawn(async move {
                let mut last_sealed =
                    epoch_from_unix_ms(current_unix_ms(), epoch_ms).saturating_sub(1);
                let mut fail_counts: BTreeMap<u64, u32> = BTreeMap::new();
                let mut next_retry_at: Option<Instant> = None;
                loop {
                    tokio::select! {
                        res = shut_seal.changed() => {
                            if res.is_err() || *shut_seal.borrow() {
                                break;
                            }
                        }
                        res = internal_shut_rx.changed() => {
                            if res.is_err() || *internal_shut_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis((epoch_ms / 10).max(20))) => {
                            if next_retry_at.is_some_and(|t| Instant::now() < t) {
                                continue;
                            }
                            let now_ms = current_unix_ms();
                            let cur_ep = epoch_from_unix_ms(now_ms, epoch_ms);
                            let in_epoch_ms = (now_ms % (epoch_ms as u128)) as u64;
                            // Bound catch-up after clock jumps to retention_epochs to avoid OOM storms.
                            if cur_ep > last_sealed && in_epoch_ms >= (epoch_ms * 6 / 10) {
                                let start = last_sealed
                                    .saturating_add(1)
                                    .max(cur_ep.saturating_sub(retention_epochs as u64 - 1));
                                for ep in start..=cur_ep {
                                    if seal_epoch_with_peer(&seal_state, &eval_sem, &poison_ctr, ep)
                                        .await
                                        .is_ok()
                                    {
                                        last_sealed = ep;
                                        fail_counts.retain(|&k, _| k > ep);
                                        next_retry_at = None;
                                    } else {
                                        let fails = fail_counts.entry(ep).or_insert(0);
                                        *fails = fails.saturating_add(1);
                                        if *fails >= MAX_SEAL_ATTEMPTS_PER_EPOCH {
                                            // Do not let one poisoned/one-sided epoch stall the quorum for 32 epochs.
                                            last_sealed = ep;
                                            fail_counts.retain(|&k, _| k > ep);
                                            let mut g = seal_state.write().await;
                                            g.pending_writes.remove(&ep);
                                            next_retry_at = None;
                                            continue;
                                        }
                                        let backoff_ms = (200u64 << (*fails).min(4)).min(epoch_ms / 2);
                                        next_retry_at = Some(Instant::now() + Duration::from_millis(backoff_ms.max(50)));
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
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = self.client_conn_limit.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = self.state.clone();
                    let eval_sem = self.eval_limit.clone();
                    let pir_sem = self.pir_eval_limit.clone();
                    let pir_rl = self.pir_rate_limiter.clone();
                    let poison_ctr = self.rejected_poison_writes.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_client_connection(
                            stream,
                            peer_addr.ip(),
                            st,
                            eval_sem,
                            pir_sem,
                            pir_rl,
                            poison_ctr,
                        )
                        .await;
                    });
                }
                seal_accept = self.seal_listener.accept() => {
                    let (stream, _) = match seal_accept {
                        Ok(pair) => pair,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = self.seal_conn_limit.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = self.state.clone();
                    let eval_sem = self.eval_limit.clone();
                    let poison_ctr = self.rejected_poison_writes.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_seal_connection(stream, st, eval_sem, poison_ctr).await;
                    });
                }
            }
        }
        let _ = internal_shut_tx.send(true);
        Ok(())
    }
}

async fn send_seal_padded(
    conn: &mut NoiseStream,
    msg: &QuorumSealMessage,
    domain_bits: u8,
) -> Result<(), DaemonError> {
    let cap = seal_padded_frame_len(msg, domain_bits)?;
    conn.send_padded(msg, cap).await?;
    Ok(())
}

async fn seal_epoch_with_peer(
    state: &Arc<RwLock<QuorumState>>,
    eval_limit: &Arc<Semaphore>,
    rejected_poison_writes: &Arc<AtomicU64>,
    epoch: u64,
) -> Result<(), DaemonError> {
    let session_id = NEXT_SEAL_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let res =
        seal_epoch_with_peer_inner(state, eval_limit, rejected_poison_writes, epoch, session_id)
            .await;
    let mut g = state.write().await;
    if g.sealing_epoch
        .is_some_and(|(ep, sid, _)| ep == epoch && sid == session_id)
    {
        g.sealing_epoch = None;
    }
    res
}

async fn seal_epoch_with_peer_inner(
    state: &Arc<RwLock<QuorumState>>,
    eval_limit: &Arc<Semaphore>,
    rejected_poison_writes: &Arc<AtomicU64>,
    epoch: u64,
    session_id: u64,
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
        let mut g = state.write().await;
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

        // Freeze writes for this epoch atomically with snapshotting so accepted writes are never silently dropped.
        g.sealing_epoch = Some((epoch, session_id, Instant::now()));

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

    let mut fill_seed_0 = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *fill_seed_0);

    let write_set_hash_0 = hash_write_set(epoch, &local_proofs);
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
    conn.set_io_timeout(quorum_seal_io_timeout(domain_bits));

    // Round 1A: Exchange write-set and fill-seed commitments before either peer reveals its proofs.
    send_seal_padded(
        &mut conn,
        &QuorumSealMessage::SealCommit {
            epoch,
            write_set_hash: write_set_hash_0,
            fill_seed_commit: fill_seed_commit_0,
            write_count: write_count_0,
        },
        domain_bits,
    )
    .await?;

    let (peer1_ws_hash, peer1_fill_commit, peer1_write_count) =
        match conn.recv::<QuorumSealMessage>().await? {
            QuorumSealMessage::SealCommitResp {
                accepted: true,
                write_set_hash,
                fill_seed_commit,
                write_count,
            } => (write_set_hash, fill_seed_commit, write_count),
            _ => {
                return Err(DaemonError::Config(
                    "partner rejected seal commit phase".into(),
                ));
            }
        };

    // Round 1B: Reveal write proofs & fill_seed_0; receive partner's proofs, fill_seed_1, and unconditional accum_commit_1.
    send_seal_padded(
        &mut conn,
        &QuorumSealMessage::SealReconcile {
            epoch,
            peer0_proofs: local_proofs.clone(),
            fill_seed_0: *fill_seed_0,
        },
        domain_bits,
    )
    .await?;

    let mut reconcile_resp = conn.recv::<QuorumSealMessage>().await?;
    let (peer1_proofs, fill_seed_1, peer1_accum_commit) = match &mut reconcile_resp {
        QuorumSealMessage::SealReconcileResp {
            accepted: true,
            peer1_proofs,
            fill_seed_1,
            accum_commit_1,
        } => (
            std::mem::take(peer1_proofs),
            Zeroizing::new(*fill_seed_1),
            *accum_commit_1,
        ),
        _ => {
            return Err(DaemonError::Config(
                "partner rejected seal reconciliation phase".into(),
            ));
        }
    };
    drop(reconcile_resp);

    if peer1_proofs.len() > MAX_PENDING_WRITES_PER_EPOCH
        || peer1_proofs.len() != peer1_write_count as usize
        || !verify_sorted_unique_proofs(&peer1_proofs)
        || !bool::from(hash_write_set(epoch, &peer1_proofs).ct_eq(&peer1_ws_hash))
        || !bool::from(commit_fill_seed(epoch, &fill_seed_1).ct_eq(&peer1_fill_commit))
    {
        return Err(DaemonError::Config(
            "partner reveal failed Round 1 commitment check".into(),
        ));
    }

    let peer1_map: HashMap<[u8; 16], ([u8; 32], [u8; 32])> = peer1_proofs
        .iter()
        .map(|&(id, pi, cw)| (id, (pi, cw)))
        .collect();

    let mut matched_proofs = Vec::new();
    let mut mismatched = 0usize;
    let mut omitted_by_partner = 0usize;
    for &(id, pi0, cw0) in &local_proofs {
        match peer1_map.get(&id) {
            Some(&(pi1, cw1)) if bool::from(pi0.ct_eq(&pi1) & cw0.ct_eq(&cw1)) => {
                matched_proofs.push((id, pi0, cw0));
            }
            Some(_) => {
                mismatched += 1;
            }
            None => {
                omitted_by_partner += 1;
            }
        }
    }
    let partner_extra = peer1_proofs
        .len()
        .saturating_sub(matched_proofs.len() + mismatched);

    if is_asymmetric_cherry_pick(
        local_proofs.len(),
        matched_proofs.len(),
        omitted_by_partner,
        mismatched,
    ) || is_asymmetric_cherry_pick(
        peer1_proofs.len(),
        matched_proofs.len(),
        partner_extra,
        mismatched,
    ) {
        return Err(DaemonError::Config(
            "aborted seal: asymmetric write-set omission or selective pruning detected".into(),
        ));
    }

    if mismatched > 0 {
        rejected_poison_writes.fetch_add(mismatched as u64, Ordering::Relaxed);
    }

    let matched_set_hash = hash_write_set(epoch, &matched_proofs);
    let matched_keys: Vec<VdpfKey> = matched_proofs
        .iter()
        .filter_map(|(id, _, _)| local_entries.get(id).map(|e| e.key.clone()))
        .collect();
    if matched_keys.len() != matched_proofs.len() {
        return Err(DaemonError::Serialization);
    }

    // Round 2A: Evaluate post-intersection accum_0(matched_ids) and commit unconditionally BEFORE seeing accum_1.
    let _permit = eval_limit
        .acquire()
        .await
        .map_err(|_| DaemonError::Config("eval semaphore closed".into()))?;
    let mut accum_0 =
        tokio::task::spawn_blocking(move || eval_keys_into_slab(peer_bit, num_slots, matched_keys))
            .await
            .map_err(|_| DaemonError::Config("vdpf eval task panicked".into()))??;
    drop(_permit);

    let mut accum_nonce_0 = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *accum_nonce_0);
    let accum_commit_0 = commit_accum_slab(epoch, &accum_0, &accum_nonce_0);

    send_seal_padded(
        &mut conn,
        &QuorumSealMessage::SealAccumCommit {
            epoch,
            matched_set_hash,
            accum_commit_0,
        },
        domain_bits,
    )
    .await?;

    let mut reveal_resp = conn.recv::<QuorumSealMessage>().await?;
    let (mut accum_1_flat, accum_nonce_1) = match &mut reveal_resp {
        QuorumSealMessage::SealAccumReveal {
            accepted: true,
            accum_1_flat,
            accum_nonce_1,
        } => (
            Zeroizing::new(std::mem::take(accum_1_flat)),
            Zeroizing::new(*accum_nonce_1),
        ),
        _ => {
            return Err(DaemonError::Config(
                "partner rejected seal accumulator reveal phase".into(),
            ));
        }
    };
    drop(reveal_resp);

    if accum_1_flat.len() != num_slots * PURB_LEN || is_all_zero_slice(&accum_1_flat) {
        return Err(DaemonError::Config(
            "partner returned degenerate or invalid accumulator share".into(),
        ));
    }

    // Round 2B: Unmask partner accum_1 and UNCONDITIONALLY verify peer1_accum_commit (never skipped!).
    let baseline = derive_baseline_cover_mask(&fill_seed_0, &fill_seed_1, epoch, num_slots);
    let accum_1 = unflatten_slab_xor_mask(&accum_1_flat, &baseline, num_slots)?;
    accum_1_flat.zeroize();

    if !matched_proofs.is_empty() && is_slab_all_zero(&accum_1) {
        return Err(DaemonError::Config(
            "aborted seal: partner unmasked accumulator is all-zero".into(),
        ));
    }
    if !bool::from(commit_accum_slab(epoch, &accum_1, &accum_nonce_1).ct_eq(&peer1_accum_commit)) {
        return Err(DaemonError::Config(
            "aborted seal: partner accumulator failed unconditional commitment check".into(),
        ));
    }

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
        accum_nonce_0: *accum_nonce_0,
        sealed_slab_hash,
    };
    drop(masked_0_flat);
    send_seal_padded(&mut conn, &finalize_msg, domain_bits).await?;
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
    g.record_sealed_slab(epoch, accum_0, matched_proofs.len());
    Ok(())
}

async fn handle_seal_connection(
    stream: tokio::net::TcpStream,
    state: Arc<RwLock<QuorumState>>,
    eval_limit: Arc<Semaphore>,
    rejected_poison_writes: Arc<AtomicU64>,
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
    conn.set_io_timeout(quorum_seal_io_timeout(domain_bits));

    let conn_session_id = NEXT_SEAL_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let mut msg_count = 0usize;
    while msg_count < 8 {
        let Ok(msg) = conn.recv::<QuorumSealMessage>().await else {
            break;
        };
        msg_count += 1;
        let resp = dispatch_seal_message(
            &state,
            &eval_limit,
            &rejected_poison_writes,
            conn_session_id,
            msg,
        )
        .await;
        let should_stop = matches!(resp, QuorumSealMessage::SealFinalizeAck { .. });
        let send_res = send_seal_padded(&mut conn, &resp, domain_bits).await;
        if should_stop || send_res.is_err() {
            break;
        }
    }

    let mut g = state.write().await;
    if g.sealing_epoch
        .is_some_and(|(_, sid, _)| sid == conn_session_id)
    {
        g.sealing_epoch = None;
    }
    if g.active_seal_session
        .as_ref()
        .is_some_and(|s| s.session_id == conn_session_id)
    {
        g.active_seal_session = None;
    }
    Ok(())
}

async fn dispatch_seal_message(
    state: &Arc<RwLock<QuorumState>>,
    eval_limit: &Arc<Semaphore>,
    rejected_poison_writes: &Arc<AtomicU64>,
    conn_session_id: u64,
    mut msg: QuorumSealMessage,
) -> QuorumSealMessage {
    match &mut msg {
        QuorumSealMessage::SealCommit {
            epoch,
            write_set_hash,
            fill_seed_commit,
            write_count,
        } => {
            let epoch = *epoch;
            let write_set_hash = *write_set_hash;
            let fill_seed_commit = *fill_seed_commit;
            let write_count = *write_count;
            let reject_commit = || QuorumSealMessage::SealCommitResp {
                accepted: false,
                write_set_hash: [0u8; 32],
                fill_seed_commit: [0u8; 32],
                write_count: 0,
            };

            if (write_count as usize) > MAX_PENDING_WRITES_PER_EPOCH {
                return reject_commit();
            }

            let mut g = state.write().await;
            if g.peer_bit != 1 || !g.is_seal_epoch_allowed(epoch) {
                return reject_commit();
            }
            if let Some(ref existing) = g.active_seal_session {
                if existing.created_at.elapsed().as_secs() < SEAL_SESSION_TTL_SECS
                    && existing.epoch != epoch
                {
                    return reject_commit();
                }
            }
            // NET-01: Strictly bound seal attempts per epoch so a malicious Peer 0 cannot re-probe.
            let attempts = g.seal_attempts.entry(epoch).or_insert(0);
            if *attempts >= MAX_SEAL_ATTEMPTS_PER_EPOCH {
                return reject_commit();
            }
            *attempts = attempts.saturating_add(1);

            // NET-05: Freeze pending writes for this epoch atomically on SealCommit snapshot.
            g.sealing_epoch = Some((epoch, conn_session_id, Instant::now()));

            let mut local_proofs = Vec::new();
            if let Some(map) = g.pending_writes.get(&epoch) {
                for (&id, e) in map {
                    local_proofs.push((id, e.pi_digest, e.cw_digest));
                }
                local_proofs.sort_unstable_by_key(|p| p.0);
            }

            let mut fill_seed_1 = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *fill_seed_1);
            let ws_hash_1 = hash_write_set(epoch, &local_proofs);
            let fill_commit_1 = commit_fill_seed(epoch, &fill_seed_1);
            let count_1 = local_proofs.len() as u32;

            g.active_seal_session = Some(PendingSealSession {
                session_id: conn_session_id,
                epoch,
                created_at: Instant::now(),
                peer0_write_set_hash: write_set_hash,
                peer0_fill_seed_commit: fill_seed_commit,
                peer0_write_count: write_count,
                local_proofs,
                stage: SealSessionStage::WriteSetCommitted { fill_seed_1 },
            });

            QuorumSealMessage::SealCommitResp {
                accepted: true,
                write_set_hash: ws_hash_1,
                fill_seed_commit: fill_commit_1,
                write_count: count_1,
            }
        }
        QuorumSealMessage::SealReconcile {
            epoch,
            peer0_proofs,
            fill_seed_0,
        } => {
            let epoch = *epoch;
            let peer0_proofs = std::mem::take(peer0_proofs);
            let fill_seed_0_z = Zeroizing::new(*fill_seed_0);
            let reject_reconcile = || QuorumSealMessage::SealReconcileResp {
                accepted: false,
                peer1_proofs: Vec::new(),
                fill_seed_1: [0u8; 32],
                accum_commit_1: [0u8; 32],
            };

            let extracted = {
                let mut g = state.write().await;
                if g.peer_bit != 1 || !g.is_seal_epoch_allowed(epoch) {
                    g.active_seal_session = None;
                    return reject_reconcile();
                }
                let Some(session) = g.active_seal_session.take() else {
                    return reject_reconcile();
                };
                if session.session_id != conn_session_id
                    || session.epoch != epoch
                    || peer0_proofs.len() > MAX_PENDING_WRITES_PER_EPOCH
                    || peer0_proofs.len() != session.peer0_write_count as usize
                    || !verify_sorted_unique_proofs(&peer0_proofs)
                    || !bool::from(
                        hash_write_set(epoch, &peer0_proofs).ct_eq(&session.peer0_write_set_hash),
                    )
                    || !bool::from(
                        commit_fill_seed(epoch, &fill_seed_0_z)
                            .ct_eq(&session.peer0_fill_seed_commit),
                    )
                {
                    return reject_reconcile();
                }
                let SealSessionStage::WriteSetCommitted { fill_seed_1 } = session.stage else {
                    return reject_reconcile();
                };

                let peer0_map: HashMap<[u8; 16], ([u8; 32], [u8; 32])> = peer0_proofs
                    .iter()
                    .map(|&(id, pi, cw)| (id, (pi, cw)))
                    .collect();

                let mut matched_proofs = Vec::new();
                let mut mismatched = 0usize;
                let mut omitted_by_0 = 0usize;
                for &(id, pi1, cw1) in &session.local_proofs {
                    match peer0_map.get(&id) {
                        Some(&(pi0, cw0)) if bool::from(pi0.ct_eq(&pi1) & cw0.ct_eq(&cw1)) => {
                            matched_proofs.push((id, pi1, cw1));
                        }
                        Some(_) => {
                            mismatched += 1;
                        }
                        None => {
                            omitted_by_0 += 1;
                        }
                    }
                }
                let partner_extra = peer0_proofs
                    .len()
                    .saturating_sub(matched_proofs.len() + mismatched);

                if is_asymmetric_cherry_pick(
                    session.local_proofs.len(),
                    matched_proofs.len(),
                    omitted_by_0,
                    mismatched,
                ) || is_asymmetric_cherry_pick(
                    peer0_proofs.len(),
                    matched_proofs.len(),
                    partner_extra,
                    mismatched,
                ) {
                    if mismatched > 0 {
                        rejected_poison_writes.fetch_add(mismatched as u64, Ordering::Relaxed);
                    }
                    return reject_reconcile();
                }

                let matched_set_hash = hash_write_set(epoch, &matched_proofs);
                // NET-01: If an accumulator was already revealed for this epoch, never allow a different subset.
                if let Some(&locked_hash) = g.epoch_locked_matched_set.get(&epoch) {
                    if !bool::from(locked_hash.ct_eq(&matched_set_hash)) {
                        return reject_reconcile();
                    }
                }

                if mismatched > 0 {
                    rejected_poison_writes.fetch_add(mismatched as u64, Ordering::Relaxed);
                }

                let map = g.pending_writes.get(&epoch);
                let matched_keys: Vec<VdpfKey> = matched_proofs
                    .iter()
                    .filter_map(|(id, _, _)| map.and_then(|m| m.get(id)).map(|e| e.key.clone()))
                    .collect();
                if matched_keys.len() != matched_proofs.len() {
                    return reject_reconcile();
                }

                (
                    g.num_slots,
                    session.peer0_write_set_hash,
                    session.peer0_fill_seed_commit,
                    session.peer0_write_count,
                    session.local_proofs,
                    fill_seed_1,
                    matched_set_hash,
                    matched_proofs.len(),
                    matched_keys,
                )
            };

            let (
                num_slots,
                peer0_ws_hash,
                peer0_fill_commit,
                peer0_write_count,
                local_proofs,
                fill_seed_1,
                matched_set_hash,
                matched_count,
                matched_keys,
            ) = extracted;

            let Ok(_permit) = eval_limit.acquire().await else {
                return reject_reconcile();
            };
            let eval_res = tokio::task::spawn_blocking(move || {
                let accum_1 = eval_keys_into_slab(1, num_slots, matched_keys)?;
                let mut accum_nonce_1 = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut *accum_nonce_1);
                let accum_commit_1 = commit_accum_slab(epoch, &accum_1, &accum_nonce_1);
                Ok::<_, DaemonError>((accum_1, accum_nonce_1, accum_commit_1))
            })
            .await;
            drop(_permit);

            let Ok(Ok((accum_1, accum_nonce_1, accum_commit_1))) = eval_res else {
                return reject_reconcile();
            };

            let resp_fill_1 = *fill_seed_1;
            let resp_proofs = local_proofs.clone();

            let mut g = state.write().await;
            if !g.is_seal_epoch_allowed(epoch) {
                return reject_reconcile();
            }
            g.active_seal_session = Some(PendingSealSession {
                session_id: conn_session_id,
                epoch,
                created_at: Instant::now(),
                peer0_write_set_hash: peer0_ws_hash,
                peer0_fill_seed_commit: peer0_fill_commit,
                peer0_write_count,
                local_proofs,
                stage: SealSessionStage::Reconciled {
                    accum_1,
                    fill_seed_0: fill_seed_0_z,
                    fill_seed_1,
                    accum_nonce_1,
                    matched_set_hash,
                    matched_count,
                },
            });

            QuorumSealMessage::SealReconcileResp {
                accepted: true,
                peer1_proofs: resp_proofs,
                fill_seed_1: resp_fill_1,
                accum_commit_1,
            }
        }
        QuorumSealMessage::SealAccumCommit {
            epoch,
            matched_set_hash,
            accum_commit_0,
        } => {
            let epoch = *epoch;
            let matched_set_hash = *matched_set_hash;
            let accum_commit_0 = *accum_commit_0;
            let reject_reveal = || QuorumSealMessage::SealAccumReveal {
                accepted: false,
                accum_1_flat: Vec::new(),
                accum_nonce_1: [0u8; 32],
            };

            let extracted = {
                let mut g = state.write().await;
                if g.peer_bit != 1 || !g.is_seal_epoch_allowed(epoch) {
                    g.active_seal_session = None;
                    return reject_reveal();
                }
                let Some(session) = g.active_seal_session.take() else {
                    return reject_reveal();
                };
                if session.session_id != conn_session_id || session.epoch != epoch {
                    return reject_reveal();
                }
                let SealSessionStage::Reconciled {
                    accum_1,
                    fill_seed_0,
                    fill_seed_1,
                    accum_nonce_1,
                    matched_set_hash: expected_matched_hash,
                    matched_count,
                } = session.stage
                else {
                    return reject_reveal();
                };
                if !bool::from(matched_set_hash.ct_eq(&expected_matched_hash)) {
                    return reject_reveal();
                }
                // NET-01: Permanently lock this epoch to expected_matched_hash before releasing accum_1!
                if let Some(&locked) = g.epoch_locked_matched_set.get(&epoch) {
                    if !bool::from(locked.ct_eq(&expected_matched_hash)) {
                        return reject_reveal();
                    }
                } else {
                    g.epoch_locked_matched_set
                        .insert(epoch, expected_matched_hash);
                }

                (
                    g.num_slots,
                    session.peer0_write_set_hash,
                    session.peer0_fill_seed_commit,
                    session.peer0_write_count,
                    session.local_proofs,
                    accum_1,
                    fill_seed_0,
                    fill_seed_1,
                    accum_nonce_1,
                    matched_count,
                )
            };

            let (
                num_slots,
                peer0_ws_hash,
                peer0_fill_commit,
                peer0_write_count,
                local_proofs,
                accum_1,
                fill_seed_0,
                fill_seed_1,
                accum_nonce_1,
                matched_count,
            ) = extracted;

            let mask_res = tokio::task::spawn_blocking(move || {
                let baseline =
                    derive_baseline_cover_mask(&fill_seed_0, &fill_seed_1, epoch, num_slots);
                let masked_1_flat = flatten_slab_xor_mask(&accum_1, &baseline);
                (accum_1, fill_seed_0, fill_seed_1, masked_1_flat)
            })
            .await;

            let Ok((accum_1, fill_seed_0, fill_seed_1, masked_1_flat)) = mask_res else {
                return reject_reveal();
            };

            let resp_nonce_1 = *accum_nonce_1;
            let mut g = state.write().await;
            if !g.is_seal_epoch_allowed(epoch) {
                return reject_reveal();
            }
            g.active_seal_session = Some(PendingSealSession {
                session_id: conn_session_id,
                epoch,
                created_at: Instant::now(),
                peer0_write_set_hash: peer0_ws_hash,
                peer0_fill_seed_commit: peer0_fill_commit,
                peer0_write_count,
                local_proofs,
                stage: SealSessionStage::Exchanged {
                    accum_1,
                    fill_seed_0,
                    fill_seed_1,
                    peer0_accum_commit: accum_commit_0,
                    matched_count,
                },
            });

            QuorumSealMessage::SealAccumReveal {
                accepted: true,
                accum_1_flat: masked_1_flat.to_vec(),
                accum_nonce_1: resp_nonce_1,
            }
        }
        QuorumSealMessage::SealFinalize {
            epoch,
            accum_0_flat,
            accum_nonce_0,
            sealed_slab_hash,
        } => {
            let epoch = *epoch;
            let sealed_slab_hash = *sealed_slab_hash;
            let accum_nonce_0 = Zeroizing::new(*accum_nonce_0);
            let accum_0_flat = Zeroizing::new(std::mem::take(accum_0_flat));

            // NET-13: Extract session under lock, then drop state.write() BEFORE heavy slab crypto/mlock!
            let extracted = {
                let mut g = state.write().await;
                if g.peer_bit != 1 || !g.is_seal_epoch_allowed(epoch) {
                    g.active_seal_session = None;
                    return QuorumSealMessage::SealFinalizeAck { accepted: false };
                }
                let Some(session) = g.active_seal_session.take() else {
                    return QuorumSealMessage::SealFinalizeAck { accepted: false };
                };
                if session.session_id != conn_session_id || session.epoch != epoch {
                    return QuorumSealMessage::SealFinalizeAck { accepted: false };
                }
                let SealSessionStage::Exchanged {
                    accum_1,
                    fill_seed_0,
                    fill_seed_1,
                    peer0_accum_commit,
                    matched_count,
                } = session.stage
                else {
                    return QuorumSealMessage::SealFinalizeAck { accepted: false };
                };
                (
                    g.num_slots,
                    accum_1,
                    fill_seed_0,
                    fill_seed_1,
                    peer0_accum_commit,
                    matched_count,
                )
            };

            let (
                num_slots,
                mut accum_1,
                fill_seed_0,
                fill_seed_1,
                peer0_accum_commit,
                matched_count,
            ) = extracted;

            if accum_0_flat.len() != num_slots * PURB_LEN || is_all_zero_slice(&accum_0_flat) {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }

            let finalize_res = tokio::task::spawn_blocking(move || {
                let baseline =
                    derive_baseline_cover_mask(&fill_seed_0, &fill_seed_1, epoch, num_slots);
                let accum_0 = unflatten_slab_xor_mask(&accum_0_flat, &baseline, num_slots)?;

                if matched_count > 0 && is_slab_all_zero(&accum_0) {
                    return Err(DaemonError::Config("peer0 accumulator is all-zero".into()));
                }
                // NET-02: UNCONDITIONAL verification of Peer 0's post-intersection accumulator commitment.
                if !bool::from(
                    commit_accum_slab(epoch, &accum_0, &accum_nonce_0).ct_eq(&peer0_accum_commit),
                ) {
                    return Err(DaemonError::Config(
                        "peer0 accumulator failed unconditional commitment check".into(),
                    ));
                }

                accum_1.xor_in_slab(accum_0.slots())?;
                for (slot_idx, slot) in accum_1.slots_mut().iter_mut().enumerate() {
                    if bool::from(slot.ct_eq(&[0u8; PURB_LEN])) {
                        *slot = derive_empty_slot_pad(&fill_seed_0, &fill_seed_1, epoch, slot_idx);
                    }
                }
                let computed_hash = hash_sealed_slab(epoch, &accum_1);
                if !bool::from(computed_hash.ct_eq(&sealed_slab_hash)) {
                    return Err(DaemonError::Config("sealed slab hash mismatch".into()));
                }
                Ok::<LockedEpochSlab, DaemonError>(accum_1)
            })
            .await;

            let Ok(Ok(sealed_slab)) = finalize_res else {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            };

            let mut g = state.write().await;
            if !g.is_seal_epoch_allowed(epoch) {
                return QuorumSealMessage::SealFinalizeAck { accepted: false };
            }
            g.record_sealed_slab(epoch, sealed_slab, matched_count);
            QuorumSealMessage::SealFinalizeAck { accepted: true }
        }
        _ => QuorumSealMessage::SealFinalizeAck { accepted: false },
    }
}

async fn dispatch_client_wire_message(
    state: &Arc<RwLock<QuorumState>>,
    eval_limit: &Arc<Semaphore>,
    pir_eval_limit: &Arc<Semaphore>,
    pir_rate_limiter: &Arc<StdMutex<PirRateLimiter>>,
    rejected_poison_writes: &Arc<AtomicU64>,
    peer_ip: Option<IpAddr>,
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
                    rejected_poison_writes.fetch_add(1, Ordering::Relaxed);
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
                            if !g.pending_writes.contains_key(&epoch)
                                && g.pending_writes.len() >= MAX_PENDING_EPOCHS
                            {
                                let sealing = g.active_sealing_epoch();
                                let oldest_evictable = g
                                    .pending_writes
                                    .keys()
                                    .copied()
                                    .find(|&k| Some(k) != sealing);
                                if let Some(oldest) = oldest_evictable {
                                    if epoch > oldest {
                                        g.pending_writes.remove(&oldest);
                                    } else {
                                        return Some((
                                            QuorumWireMessage::WriteAck {
                                                accepted: false,
                                                latest_sealed_epoch: g.latest_sealed_epoch,
                                            },
                                            CLIENT_WRITE_RESP_FRAME,
                                        ));
                                    }
                                } else {
                                    return Some((
                                        QuorumWireMessage::WriteAck {
                                            accepted: false,
                                            latest_sealed_epoch: g.latest_sealed_epoch,
                                        },
                                        CLIENT_WRITE_RESP_FRAME,
                                    ));
                                }
                            }
                            let epoch_map = g.pending_writes.entry(epoch).or_default();
                            // NET-03: Reject duplicate VDPF key submitted under a different write_id
                            // (prevents XOR self-cancellation to an all-zero slab).
                            let dup_key = epoch_map.values().any(|e| {
                                bool::from(
                                    e.pi_digest.ct_eq(&pi_digest) & e.cw_digest.ct_eq(&cw_digest),
                                )
                            });
                            if dup_key {
                                false
                            } else if epoch_map.len() < MAX_PENDING_WRITES_PER_EPOCH {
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
                    Ok(Err(anonmail_crypto::CryptoError::MemoryLockFailed)) => false,
                    _ => {
                        rejected_poison_writes.fetch_add(1, Ordering::Relaxed);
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
            // M-02: Per-IP token bucket throttling for PIR queries.
            if let Some(ip) = peer_ip {
                let allowed = pir_rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_and_record(ip);
                if !allowed {
                    return None;
                }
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
                    // M-02: Bound concurrent blocking PIR evaluations via dedicated semaphore.
                    let Ok(_pir_permit) = pir_eval_limit.acquire().await else {
                        return None;
                    };
                    let eval =
                        tokio::task::spawn_blocking(move || eval_pir_batch(slab.slots(), &masks))
                            .await;
                    drop(_pir_permit);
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
    peer_ip: IpAddr,
    state: Arc<RwLock<QuorumState>>,
    eval_limit: Arc<Semaphore>,
    pir_eval_limit: Arc<Semaphore>,
    pir_rate_limiter: Arc<StdMutex<PirRateLimiter>>,
    rejected_poison_writes: Arc<AtomicU64>,
) -> Result<(), DaemonError> {
    let (server_sec, domain_bits) = {
        let g = state.read().await;
        (g.transport_sec.clone(), g.domain_bits)
    };
    let max_req_frame = quorum_client_max_req_frame(domain_bits)?;
    let mut conn = NoiseStream::accept_authenticated(stream, &server_sec, max_req_frame).await?;
    let conn_deadline = tokio::time::Instant::now() + MAX_CLIENT_CONN_LIFETIME;

    for _ in 0..MAX_CLIENT_REQS_PER_CONN {
        if tokio::time::Instant::now() >= conn_deadline {
            break;
        }
        let msg =
            match tokio::time::timeout_at(conn_deadline, conn.recv::<QuorumWireMessage>()).await {
                Ok(Ok(m)) => m,
                _ => break,
            };
        if let Some((resp, padded_len)) = dispatch_client_wire_message(
            &state,
            &eval_limit,
            &pir_eval_limit,
            &pir_rate_limiter,
            &rejected_poison_writes,
            Some(peer_ip),
            msg,
        )
        .await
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
