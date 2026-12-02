use crate::wire::{NoiseStream, CLIENT_PIR_RESP_FRAME, CLIENT_WRITE_RESP_FRAME};
use anonmail_crypto::{locked_mem::LockedEpochSlab, pir::eval_pir_batch, vdpf::VdpfKey, PURB_LEN};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpListener,
    sync::{watch, Mutex},
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const FIXED_PIR_BATCH_SIZE: usize = 4;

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
    SealExchange {
        epoch: u64,
        peer0_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
    },
    SealExchangeResp {
        peer1_proofs: Vec<([u8; 16], [u8; 32], [u8; 32])>,
        accum_1_flat: Vec<u8>,
    },
    SealFinalize {
        epoch: u64,
        accum_0_flat: Vec<u8>,
    },
    SealFinalizeAck,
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
}

struct PendingWriteEntry {
    pi_digest: [u8; 32],
    cw_digest: [u8; 32],
    delta: LockedEpochSlab,
}

struct QuorumState {
    peer_bit: u8,
    domain_bits: u8,
    num_slots: usize,
    retention_epochs: usize,
    transport_sec: [u8; 32],
    transport_pub: [u8; 32],
    pending_writes: BTreeMap<u64, HashMap<[u8; 16], PendingWriteEntry>>,
    sealed_slabs: BTreeMap<u64, LockedEpochSlab>,
    accepted_counts: BTreeMap<u64, usize>,
    rejected_poison_writes: u64,
    latest_sealed_epoch: u64,
    pending_accum_for_peer1: BTreeMap<u64, LockedEpochSlab>,
}

impl Drop for QuorumState {
    fn drop(&mut self) {
        self.transport_sec.zeroize();
    }
}

impl QuorumState {
    fn new(peer_bit: u8, domain_bits: u8, retention_epochs: usize) -> Self {
        let mut transport_sec = [0u8; 32];
        OsRng.fill_bytes(&mut transport_sec);
        let transport_pub = X25519Public::from(&X25519Secret::from(transport_sec)).to_bytes();
        Self {
            peer_bit,
            domain_bits,
            num_slots: 1usize << domain_bits,
            retention_epochs: retention_epochs.max(4),
            transport_sec,
            transport_pub,
            pending_writes: BTreeMap::new(),
            sealed_slabs: BTreeMap::new(),
            accepted_counts: BTreeMap::new(),
            rejected_poison_writes: 0,
            latest_sealed_epoch: 0,
            pending_accum_for_peer1: BTreeMap::new(),
        }
    }

    fn record_sealed_slab(&mut self, epoch: u64, slab: LockedEpochSlab, accepted: usize) {
        self.sealed_slabs.insert(epoch, slab);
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

#[derive(Clone)]
pub struct QuorumPeerHandle {
    state: Arc<Mutex<QuorumState>>,
    pair_peer_addr: String,
    local_addr: SocketAddr,
}

impl QuorumPeerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn transport_pub(&self) -> [u8; 32] {
        self.state.lock().await.transport_pub
    }

    pub async fn transport_sec_and_pub(&self) -> ([u8; 32], [u8; 32]) {
        let g = self.state.lock().await;
        (g.transport_sec, g.transport_pub)
    }

    pub async fn dispatch_wire(
        &self,
        msg: QuorumWireMessage,
    ) -> Option<(QuorumWireMessage, usize)> {
        dispatch_wire_message(&self.state, msg).await
    }

    pub async fn subpoena_snapshot(&self) -> SubpoenaSnapshot {
        snapshot_from_state(&self.state).await
    }

    pub async fn seal_epoch(&self, epoch: u64) -> Result<(), crate::DaemonError> {
        seal_epoch_with_peer(&self.state, &self.pair_peer_addr, epoch).await
    }
}

pub struct QuorumPeerServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    pair_peer_addr: String,
    epoch_ms: u64,
    state: Arc<Mutex<QuorumState>>,
}

async fn snapshot_from_state(state: &Arc<Mutex<QuorumState>>) -> SubpoenaSnapshot {
    let g = state.lock().await;
    let (latest_slab_mlocked, latest_slab_entropy_bits) = g
        .sealed_slabs
        .values()
        .next_back()
        .map(|s| (s.is_mlocked(), s.shannon_entropy_bits_per_byte()))
        .unwrap_or((false, 0.0));
    SubpoenaSnapshot {
        peer_bit: g.peer_bit,
        sealed_epoch_ids: g.sealed_slabs.keys().copied().collect(),
        accepted_writes_per_epoch: g.accepted_counts.clone(),
        rejected_poison_writes: g.rejected_poison_writes,
        latest_slab_mlocked,
        latest_slab_entropy_bits,
        disk_files_created: 0,
        user_identifiers_held: 0,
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
    ) -> Result<Self, crate::DaemonError> {
        if peer_bit > 1 {
            return Err(crate::DaemonError::Config("peer_bit must be 0 or 1".into()));
        }
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            pair_peer_addr,
            epoch_ms: epoch_ms.max(50),
            state: Arc::new(Mutex::new(QuorumState::new(
                peer_bit,
                domain_bits,
                retention_epochs,
            ))),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn handle(&self) -> QuorumPeerHandle {
        QuorumPeerHandle {
            state: self.state.clone(),
            pair_peer_addr: self.pair_peer_addr.clone(),
            local_addr: self.local_addr,
        }
    }

    pub fn set_pair_peer_addr(&mut self, addr: String) {
        self.pair_peer_addr = addr;
    }

    pub async fn subpoena_snapshot(&self) -> SubpoenaSnapshot {
        snapshot_from_state(&self.state).await
    }

    pub async fn seal_epoch(&self, epoch: u64) -> Result<(), crate::DaemonError> {
        seal_epoch_with_peer(&self.state, &self.pair_peer_addr, epoch).await
    }

    pub async fn run(
        self,
        auto_seal_leader: bool,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), crate::DaemonError> {
        let state_accept = self.state.clone();
        let peer_bit = state_accept.lock().await.peer_bit;

        if auto_seal_leader && peer_bit == 0 {
            let seal_state = self.state.clone();
            let pair_addr = self.pair_peer_addr.clone();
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
                            // Seal current epoch 60% into the window after clients submit writes at 10%.
                            if cur_ep > last_sealed && in_epoch_ms >= (epoch_ms * 6 / 10) {
                                for ep in (last_sealed + 1)..=cur_ep {
                                    if seal_epoch_with_peer(&seal_state, &pair_addr, ep).await.is_ok() {
                                        last_sealed = ep;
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
                    let st = self.state.clone();
                    tokio::spawn(async move {
                        let _ = handle_peer_connection(stream, st).await;
                    });
                }
            }
        }
        Ok(())
    }
}

fn flatten_slab(slab: &LockedEpochSlab) -> Vec<u8> {
    let mut flat = Vec::with_capacity(slab.slots().len() * PURB_LEN);
    for slot in slab.slots() {
        flat.extend_from_slice(slot);
    }
    flat
}

fn unflatten_slab(flat: &[u8], num_slots: usize) -> Option<LockedEpochSlab> {
    if flat.len() != num_slots * PURB_LEN {
        return None;
    }
    let mut slab = LockedEpochSlab::new(num_slots);
    for (dst, src) in slab
        .slots_mut()
        .iter_mut()
        .zip(flat.as_chunks::<PURB_LEN>().0.iter())
    {
        dst.copy_from_slice(src);
    }
    Some(slab)
}

async fn seal_epoch_with_peer(
    state: &Arc<Mutex<QuorumState>>,
    pair_peer_addr: &str,
    epoch: u64,
) -> Result<(), crate::DaemonError> {
    let (peer0_proofs, num_slots) = {
        let g = state.lock().await;
        if g.sealed_slabs.contains_key(&epoch) {
            return Ok(());
        }
        let proofs = g
            .pending_writes
            .get(&epoch)
            .map(|map| {
                map.iter()
                    .map(|(id, e)| (*id, e.pi_digest, e.cw_digest))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        (proofs, g.num_slots)
    };

    let is_http = pair_peer_addr.starts_with("http://") || pair_peer_addr.starts_with("https://");

    let mut conn_opt = if is_http {
        None
    } else {
        Some(NoiseStream::connect(pair_peer_addr, None, None).await?)
    };

    let resp: QuorumWireMessage = if let Some(conn) = &mut conn_opt {
        conn.send_var(&QuorumWireMessage::SealExchange {
            epoch,
            peer0_proofs,
        })
        .await?;
        conn.recv().await?
    } else {
        crate::clearnet::quorum_rpc_exchange(
            pair_peer_addr,
            &QuorumWireMessage::SealExchange {
                epoch,
                peer0_proofs,
            },
            0,
            None,
            None,
        )
        .await?
    };

    let (peer1_proofs, mut accum_1_flat) = match resp {
        QuorumWireMessage::SealExchangeResp {
            peer1_proofs,
            accum_1_flat,
        } => (peer1_proofs, accum_1_flat),
        _ => return Err(crate::DaemonError::Serialization),
    };

    let accum_1 =
        unflatten_slab(&accum_1_flat, num_slots).ok_or(crate::DaemonError::Serialization)?;
    accum_1_flat.zeroize();

    let peer1_map: HashMap<[u8; 16], ([u8; 32], [u8; 32])> = peer1_proofs
        .into_iter()
        .map(|(id, pi, cw)| (id, (pi, cw)))
        .collect();

    let (accum_0_flat, sealed_slab, accepted_count) = {
        let mut g = state.lock().await;
        let local_entries = g.pending_writes.remove(&epoch).unwrap_or_default();
        let mut accum_0 = LockedEpochSlab::new(g.num_slots);
        let mut accepted = 0usize;
        let mut rejected = 0u64;

        for (id, entry) in local_entries {
            match peer1_map.get(&id) {
                Some(&(pi1, cw1)) if pi1 == entry.pi_digest && cw1 == entry.cw_digest => {
                    accum_0.xor_in_slab(entry.delta.slots());
                    accepted += 1;
                }
                _ => {
                    rejected += 1;
                }
            }
        }
        g.rejected_poison_writes += rejected;

        let mut flat_0 = flatten_slab(&accum_0);
        accum_0.xor_in_slab(accum_1.slots());
        let mut pad = [0u8; PURB_LEN];
        for (slot_idx, slot) in accum_0.slots_mut().iter_mut().enumerate() {
            if *slot == [0u8; PURB_LEN] {
                OsRng.fill_bytes(&mut pad);
                *slot = pad;
                let off = slot_idx * PURB_LEN;
                for (dst, &p) in flat_0[off..off + PURB_LEN].iter_mut().zip(pad.iter()) {
                    *dst ^= p;
                }
            }
        }
        pad.zeroize();
        (flat_0, accum_0, accepted)
    };

    if let Some(conn) = &mut conn_opt {
        conn.send_var(&QuorumWireMessage::SealFinalize {
            epoch,
            accum_0_flat,
        })
        .await?;
        let _ack: QuorumWireMessage = conn.recv().await?;
    } else {
        let _ack = crate::clearnet::quorum_rpc_exchange(
            pair_peer_addr,
            &QuorumWireMessage::SealFinalize {
                epoch,
                accum_0_flat,
            },
            0,
            None,
            None,
        )
        .await?;
    }

    let mut g = state.lock().await;
    g.record_sealed_slab(epoch, sealed_slab, accepted_count);
    Ok(())
}

async fn dispatch_wire_message(
    state: &Arc<Mutex<QuorumState>>,
    msg: QuorumWireMessage,
) -> Option<(QuorumWireMessage, usize)> {
    match msg {
        QuorumWireMessage::SubmitWrite {
            epoch,
            write_id,
            key,
        } => {
            let (domain_bits, num_slots, latest_sealed) = {
                let g = state.lock().await;
                (g.domain_bits, g.num_slots, g.latest_sealed_epoch)
            };
            let accepted = if key.domain_bits != domain_bits || epoch <= latest_sealed {
                false
            } else {
                let mut delta = LockedEpochSlab::new(num_slots);
                match key.eval_and_prove(delta.slots_mut()) {
                    Ok((pi_digest, cw_digest)) => {
                        let mut g = state.lock().await;
                        if epoch > g.latest_sealed_epoch {
                            g.pending_writes.entry(epoch).or_default().insert(
                                write_id,
                                PendingWriteEntry {
                                    pi_digest,
                                    cw_digest,
                                    delta,
                                },
                            );
                            true
                        } else {
                            false
                        }
                    }
                    Err(_) => {
                        let mut g = state.lock().await;
                        g.rejected_poison_writes += 1;
                        false
                    }
                }
            };
            Some((
                QuorumWireMessage::WriteAck {
                    accepted,
                    latest_sealed_epoch: latest_sealed,
                },
                CLIENT_WRITE_RESP_FRAME,
            ))
        }
        QuorumWireMessage::QueryPirBatch { epoch, masks } => {
            let g = state.lock().await;
            let latest = g.latest_sealed_epoch;
            let batch_len = masks.len().max(1);
            let (sealed, responses) = match g.sealed_slabs.get(&epoch) {
                Some(slab) => match eval_pir_batch(slab.slots(), &masks) {
                    Ok(res) => (true, res.into_iter().map(|r| r.to_vec()).collect()),
                    Err(_) => (false, vec![vec![0u8; PURB_LEN]; batch_len]),
                },
                None => (false, vec![vec![0u8; PURB_LEN]; batch_len]),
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
        QuorumWireMessage::SealExchange {
            epoch,
            peer0_proofs,
        } => {
            let peer0_map: HashMap<[u8; 16], ([u8; 32], [u8; 32])> = peer0_proofs
                .into_iter()
                .map(|(id, pi, cw)| (id, (pi, cw)))
                .collect();

            let (peer1_proofs, accum_1_flat) = {
                let mut g = state.lock().await;
                let local_entries = g.pending_writes.remove(&epoch).unwrap_or_default();
                let proofs: Vec<([u8; 16], [u8; 32], [u8; 32])> = local_entries
                    .iter()
                    .map(|(id, e)| (*id, e.pi_digest, e.cw_digest))
                    .collect();

                let mut accum_1 = LockedEpochSlab::new(g.num_slots);
                let mut accepted = 0usize;
                let mut rejected = 0u64;
                for (id, entry) in local_entries {
                    match peer0_map.get(&id) {
                        Some(&(pi0, cw0)) if pi0 == entry.pi_digest && cw0 == entry.cw_digest => {
                            accum_1.xor_in_slab(entry.delta.slots());
                            accepted += 1;
                        }
                        _ => {
                            rejected += 1;
                        }
                    }
                }
                g.rejected_poison_writes += rejected;
                g.accepted_counts.insert(epoch, accepted);
                let flat_1 = flatten_slab(&accum_1);
                g.pending_accum_for_peer1.insert(epoch, accum_1);
                (proofs, flat_1)
            };

            Some((
                QuorumWireMessage::SealExchangeResp {
                    peer1_proofs,
                    accum_1_flat,
                },
                0,
            ))
        }
        QuorumWireMessage::SealFinalize {
            epoch,
            mut accum_0_flat,
        } => {
            let mut g = state.lock().await;
            let accepted = g.accepted_counts.get(&epoch).copied().unwrap_or(0);
            if let (Some(mut accum_1), Some(accum_0)) = (
                g.pending_accum_for_peer1.remove(&epoch),
                unflatten_slab(&accum_0_flat, g.num_slots),
            ) {
                accum_1.xor_in_slab(accum_0.slots());
                g.record_sealed_slab(epoch, accum_1, accepted);
            }
            accum_0_flat.zeroize();
            Some((QuorumWireMessage::SealFinalizeAck, 0))
        }
        _ => None,
    }
}

async fn handle_peer_connection(
    stream: tokio::net::TcpStream,
    state: Arc<Mutex<QuorumState>>,
) -> Result<(), crate::DaemonError> {
    let mut conn = NoiseStream::accept(stream).await?;
    while let Ok(msg) = conn.recv::<QuorumWireMessage>().await {
        if let Some((resp, padded_len)) = dispatch_wire_message(&state, msg).await {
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
