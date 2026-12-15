use anonmail_crypto::{
    locked_mem::LockedEpochSlab,
    pir::{eval_pir_batch, PirMask, PirQueryPair, FIXED_PIR_BATCH_SIZE},
    vdpf::VdpfKey,
    DEFAULT_DOMAIN_BITS, PURB_LEN,
};
use anonmail_daemon::{
    clearnet::quorum_rpc_exchange,
    engine::{ControlRequest, ControlResponse, DaemonConfig, DaemonEngine, QuorumPairConfig},
    quorum_server::{
        commit_accum_slab, commit_fill_seed, derive_baseline_cover_mask, derive_empty_slot_pad,
        hash_sealed_slab, hash_write_set, seal_padded_frame_len, QuorumPeerHandle,
        QuorumPeerServer, QuorumSealMessage, QuorumWireMessage, MAX_SEAL_ATTEMPTS_PER_EPOCH,
        SEAL_RECONCILE_FRAME,
    },
    wire::{
        client_pir_req_frame, connect_raw_or_socks5_isolated, quorum_seal_max_frame, NoiseStream,
        Socks5Isolation, WireError, CLIENT_WRITE_REQ_FRAME,
    },
};
use anonmail_vault::{DeniableVault, KdfPreset, MIN_BLOCKS_PER_PARTITION};
use rand_core::{OsRng, RngCore};
use std::{
    net::Ipv6Addr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

fn temp_path(name: &str, ext: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("anonmail_wq_{name}_{nanos}.{ext}"))
}

async fn start_quorum_pair_with_bits(
    shut: &watch::Receiver<bool>,
    domain_bits: u8,
) -> (QuorumPairConfig, QuorumPeerHandle, QuorumPeerHandle) {
    let p1 = QuorumPeerServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        1,
        String::new(),
        500,
        domain_bits,
        32,
    )
    .await
    .unwrap();
    let p1_addr = p1.local_addr().to_string();
    let p1_seal = p1.seal_local_addr().to_string();
    let p1_pub = p1.transport_pub();
    let p1_handle = p1.handle();

    let p0 = QuorumPeerServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        0,
        String::new(),
        500,
        domain_bits,
        32,
    )
    .await
    .unwrap();
    let p0_addr = p0.local_addr().to_string();
    let p0_seal = p0.seal_local_addr().to_string();
    let p0_pub = p0.transport_pub();
    let p0_handle = p0.handle();

    p0.set_partner_peer(p1_seal, p1_pub).await.unwrap();
    p1.set_partner_peer(p0_seal, p0_pub).await.unwrap();

    let shut1 = shut.clone();
    tokio::spawn(async move {
        let _ = p1.run(false, shut1).await;
    });
    let shut0 = shut.clone();
    tokio::spawn(async move {
        let _ = p0.run(false, shut0).await;
    });

    (
        QuorumPairConfig {
            pair_id: format!("pair-{p0_addr}"),
            peer0_addr: p0_addr,
            peer0_pubkey: p0_pub,
            peer1_addr: p1_addr,
            peer1_pubkey: p1_pub,
        },
        p0_handle,
        p1_handle,
    )
}

async fn submit_write_pair(
    pair: &QuorumPairConfig,
    epoch: u64,
    write_id: [u8; 16],
    k0: VdpfKey,
    k1: VdpfKey,
) -> (bool, bool) {
    let r0 = quorum_rpc_exchange(
        &pair.peer0_addr,
        &pair.peer0_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch,
            write_id,
            key: k0,
        },
        CLIENT_WRITE_REQ_FRAME,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let r1 = quorum_rpc_exchange(
        &pair.peer1_addr,
        &pair.peer1_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch,
            write_id,
            key: k1,
        },
        CLIENT_WRITE_REQ_FRAME,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let a0 = matches!(r0, QuorumWireMessage::WriteAck { accepted: true, .. });
    let a1 = matches!(r1, QuorumWireMessage::WriteAck { accepted: true, .. });
    (a0, a1)
}

#[tokio::test]
async fn finding_02_poc_2a_mitm_and_wrong_key_rejected() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, _h0, _h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;

    // 1. Active MITM proxy terminating NoiseStream with its own static key must be rejected.
    let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mitm_addr = mitm_listener.local_addr().unwrap();
    let mut mitm_sec = [0u8; 32];
    OsRng.fill_bytes(&mut mitm_sec);
    let mitm_task = tokio::spawn(async move {
        let (sock, _) = mitm_listener.accept().await.unwrap();
        NoiseStream::accept_authenticated(sock, &mitm_sec, 8192).await
    });

    let client_res = NoiseStream::connect_authenticated(
        &mitm_addr.to_string(),
        &pair.peer0_pubkey,
        None,
        None,
        None,
    )
    .await;
    assert!(
        client_res.is_err(),
        "client pinned to honest peer key must reject active MITM"
    );
    let mitm_res = mitm_task.await.unwrap();
    assert!(
        matches!(mitm_res, Err(WireError::AuthenticationFailed)),
        "MITM without honest static secret must fail client tag verification"
    );

    // 2. Connecting directly to honest Peer 0 with a mismatched pinned key must fail closed.
    let mut wrong_sec = [0u8; 32];
    OsRng.fill_bytes(&mut wrong_sec);
    let wrong_pub = X25519Public::from(&X25519Secret::from(wrong_sec)).to_bytes();
    let bad_pin =
        NoiseStream::connect_authenticated(&pair.peer0_addr, &wrong_pub, None, None, None).await;
    assert!(bad_pin.is_err());

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_03_poc_f_dn_03_selective_proof_isolation_rejected_both_directions() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;
    let num_slots = 1usize << DEFAULT_DOMAIN_BITS;
    let epoch = 300u64;

    // Submit 3 honest writes to both Peer 0 and Peer 1.
    let mut writes = Vec::new();
    for i in 0u8..3 {
        let mut payload = [0u8; PURB_LEN];
        payload.fill(0x20 + i);
        let (k0, k1) =
            VdpfKey::generate_write(10 + i as usize, DEFAULT_DOMAIN_BITS, &payload).unwrap();
        let write_id = [0xA0 + i; 16];
        let mut d0 = LockedEpochSlab::new(num_slots);
        let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
        assert_eq!(
            submit_write_pair(&pair, epoch, write_id, k0, k1).await,
            (true, true)
        );
        writes.push((write_id, pi0, cw0, d0));
    }

    // Direction (a): Malicious Peer 0 connects to honest Peer 1 over Noise-KK and reveals only 1 of 3 writes.
    {
        let (p0_sec, _) = h0.transport_sec_and_pub().await;
        let p1_seal = h1.seal_local_addr().to_string();
        let mut conn = NoiseStream::connect_mutual(
            &p1_seal,
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();

        let only_victim = vec![(writes[0].0, writes[0].1, writes[0].2)];
        let fill_seed_0 = [0x11u8; 32];
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch,
                write_set_hash: hash_write_set(epoch, &only_victim),
                fill_seed_commit: commit_fill_seed(epoch, &fill_seed_0),
                write_count: 1,
            },
            256,
        )
        .await
        .unwrap();
        let commit_resp: QuorumSealMessage = conn.recv().await.unwrap();
        assert!(matches!(
            commit_resp,
            QuorumSealMessage::SealCommitResp { accepted: true, .. }
        ));

        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch,
                peer0_proofs: only_victim,
                fill_seed_0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        let rec_resp: QuorumSealMessage = conn.recv().await.unwrap();
        match &rec_resp {
            QuorumSealMessage::SealReconcileResp {
                accepted,
                peer1_proofs,
                ..
            } => {
                assert!(
                    !*accepted,
                    "honest Peer 1 must reject selective-proof isolation (1 of 3 writes)"
                );
                assert!(
                    peer1_proofs.is_empty(),
                    "honest Peer 1 must not proceed on rejected seal reconciliation"
                );
            }
            other => panic!("unexpected seal reconcile response: {other:?}"),
        }
    }

    // Direction (b): Malicious Peer 1 returns degenerate zero accum_1_flat to honest Peer 0.
    {
        let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = rogue_listener.local_addr().unwrap();
        let mut rogue_sec = [0u8; 32];
        OsRng.fill_bytes(&mut rogue_sec);
        let rogue_pub = X25519Public::from(&X25519Secret::from(rogue_sec)).to_bytes();

        let p0_honest = QuorumPeerServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            0,
            String::new(),
            500,
            DEFAULT_DOMAIN_BITS,
            32,
        )
        .await
        .unwrap();
        let p0_honest_pub = p0_honest.transport_pub();
        let p0_honest_handle = p0_honest.handle();
        p0_honest
            .set_partner_peer(rogue_addr.to_string(), rogue_pub)
            .await
            .unwrap();
        let shut_p0 = shut_rx.clone();
        tokio::spawn(async move {
            let _ = p0_honest.run(false, shut_p0).await;
        });

        // Submit 3 writes to honest Peer 0.
        let mut honest_proofs = Vec::new();
        for i in 0u8..3 {
            let mut payload = [0u8; PURB_LEN];
            payload.fill(0x50 + i);
            let (k0, _) =
                VdpfKey::generate_write(40 + i as usize, DEFAULT_DOMAIN_BITS, &payload).unwrap();
            let write_id = [0xB0 + i; 16];
            let mut d0 = LockedEpochSlab::new(num_slots);
            let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
            honest_proofs.push((write_id, pi0, cw0));
            let resp = p0_honest_handle
                .dispatch_wire(QuorumWireMessage::SubmitWrite {
                    epoch: 301,
                    write_id,
                    key: k0,
                })
                .await
                .unwrap();
            assert!(matches!(
                resp.0,
                QuorumWireMessage::WriteAck { accepted: true, .. }
            ));
        }
        honest_proofs.sort_unstable_by_key(|p| p.0);
        let rogue_proofs = honest_proofs.clone();

        let rogue_task = tokio::spawn(async move {
            let (sock, _) = rogue_listener.accept().await.unwrap();
            let mut conn = NoiseStream::accept_mutual(
                sock,
                &rogue_sec,
                &p0_honest_pub,
                quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
            )
            .await
            .unwrap();
            let _commit: QuorumSealMessage = conn.recv().await.unwrap();
            let fill_seed_1 = [0x33u8; 32];
            let nonce_1 = [0x44u8; 32];
            let zero_slab = LockedEpochSlab::new(num_slots);
            conn.send_padded(
                &QuorumSealMessage::SealCommitResp {
                    accepted: true,
                    write_set_hash: hash_write_set(301, &rogue_proofs),
                    fill_seed_commit: commit_fill_seed(301, &fill_seed_1),
                    write_count: rogue_proofs.len() as u32,
                },
                256,
            )
            .await
            .unwrap();
            let _rec: QuorumSealMessage = conn.recv().await.unwrap();
            conn.send_padded(
                &QuorumSealMessage::SealReconcileResp {
                    accepted: true,
                    peer1_proofs: rogue_proofs,
                    fill_seed_1,
                    accum_commit_1: commit_accum_slab(301, &zero_slab, &nonce_1),
                },
                SEAL_RECONCILE_FRAME,
            )
            .await
            .unwrap();
            let _accum_commit: QuorumSealMessage = conn.recv().await.unwrap();
            // Return all-zero accum_1_flat attempting PoC-F-DN-03(b).
            let reveal = QuorumSealMessage::SealAccumReveal {
                accepted: true,
                accum_1_flat: vec![0u8; num_slots * PURB_LEN],
                accum_nonce_1: nonce_1,
            };
            let cap = seal_padded_frame_len(&reveal, DEFAULT_DOMAIN_BITS).unwrap();
            conn.send_padded(&reveal, cap).await.unwrap();
            // Honest Peer 0 must abort without sending SealFinalize!
            let next = conn.recv::<QuorumSealMessage>().await;
            assert!(
                next.is_err(),
                "honest Peer 0 must abort and never transmit accum_0_flat"
            );
        });

        let seal_err = p0_honest_handle.seal_epoch(301).await;
        assert!(
            seal_err.is_err(),
            "honest Peer 0 must reject zero accum_1_flat from malicious Peer 1"
        );
        rogue_task.await.unwrap();
    }

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_04_poc_2b_and_f_dn_02_seal_rpc_isolated_and_u64_max_blocked() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;

    // 1. Sending a serialized QuorumSealMessage to Peer 1's PUBLIC client port must fail.
    {
        let mut s = NoiseStream::connect_authenticated(
            &pair.peer1_addr,
            &pair.peer1_pubkey,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        s.send_var(&QuorumSealMessage::SealCommit {
            epoch: u64::MAX,
            write_set_hash: [0u8; 32],
            fill_seed_commit: [0u8; 32],
            write_count: 0,
        })
        .await
        .unwrap();
        let resp = s.recv::<QuorumSealMessage>().await;
        assert!(
            resp.is_err(),
            "public client port must never process sealing RPCs"
        );
    }

    // 2. Unpinned attacker connecting to Peer 1's dedicated seal listener fails Noise-KK auth.
    {
        let mut attacker_sec = [0u8; 32];
        OsRng.fill_bytes(&mut attacker_sec);
        let res = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &attacker_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await;
        assert!(
            res.is_err(),
            "unpinned caller must fail Noise-KK mutual authentication on seal port"
        );
    }

    // 3. Even authenticated Peer 0 attempting epoch = u64::MAX is rejected by epoch bounds.
    {
        let (p0_sec, _) = h0.transport_sec_and_pub().await;
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch: u64::MAX,
                write_set_hash: [0u8; 32],
                fill_seed_commit: [0u8; 32],
                write_count: 0,
            },
            256,
        )
        .await
        .unwrap();
        let resp: QuorumSealMessage = conn.recv().await.unwrap();
        assert!(matches!(
            resp,
            QuorumSealMessage::SealCommitResp {
                accepted: false,
                ..
            }
        ));
    }

    // Honest write for normal epoch 500 still succeeds (not locked out by u64::MAX!).
    let (k0, k1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    assert_eq!(
        submit_write_pair(&pair, 500, [0x77u8; 16], k0, k1).await,
        (true, true)
    );

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_12_empty_slot_fill_tamper_rejected_and_seal_retry_preserves_writes() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;
    let num_slots = 1usize << DEFAULT_DOMAIN_BITS;
    let epoch = 400u64;

    let mut real_payload = [0u8; PURB_LEN];
    real_payload.fill(0xAB);
    let (k0, k1) = VdpfKey::generate_write(17, DEFAULT_DOMAIN_BITS, &real_payload).unwrap();
    let write_id = [0xCDu8; 16];
    let mut d0 = LockedEpochSlab::new(num_slots);
    let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
    assert_eq!(
        submit_write_pair(&pair, epoch, write_id, k0, k1).await,
        (true, true)
    );

    // 1. Tamper with sealed_slab_hash / empty-slot fill in SealFinalize -> Peer 1 must reject!
    {
        let (p0_sec, _) = h0.transport_sec_and_pub().await;
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();

        let proofs = vec![(write_id, pi0, cw0)];
        let fill_seed_0 = [0x51u8; 32];
        let accum_nonce_0 = [0x61u8; 32];
        let matched_set_hash = hash_write_set(epoch, &proofs);
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch,
                write_set_hash: matched_set_hash,
                fill_seed_commit: commit_fill_seed(epoch, &fill_seed_0),
                write_count: 1,
            },
            256,
        )
        .await
        .unwrap();
        let _: QuorumSealMessage = conn.recv().await.unwrap();

        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch,
                peer0_proofs: proofs,
                fill_seed_0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        let rec: QuorumSealMessage = conn.recv().await.unwrap();
        let fill_seed_1 = match rec {
            QuorumSealMessage::SealReconcileResp {
                accepted: true,
                fill_seed_1,
                ..
            } => fill_seed_1,
            other => panic!("unexpected reconcile response: {other:?}"),
        };

        conn.send_padded(
            &QuorumSealMessage::SealAccumCommit {
                epoch,
                matched_set_hash,
                accum_commit_0: commit_accum_slab(epoch, &d0, &accum_nonce_0),
            },
            256,
        )
        .await
        .unwrap();
        let rev: QuorumSealMessage = conn.recv().await.unwrap();
        assert!(matches!(
            rev,
            QuorumSealMessage::SealAccumReveal { accepted: true, .. }
        ));

        let baseline = derive_baseline_cover_mask(&fill_seed_0, &fill_seed_1, epoch, num_slots);
        let mut masked_0 = Vec::with_capacity(num_slots * PURB_LEN);
        for (idx, slot) in d0.slots().iter().enumerate() {
            let off = idx * PURB_LEN;
            for (b, &m) in slot.iter().zip(baseline[off..off + PURB_LEN].iter()) {
                masked_0.push(*b ^ m);
            }
        }
        // Flip an empty slot unilaterally (wrong sealed_slab_hash) -> Peer 1 must reject!
        let mut forged_slab = LockedEpochSlab::new(num_slots);
        for (idx, slot) in forged_slab.slots_mut().iter_mut().enumerate() {
            *slot = derive_empty_slot_pad(&fill_seed_0, &fill_seed_1, epoch, idx);
        }
        forged_slab.slots_mut()[0][0] ^= 0xFF;

        let fin = QuorumSealMessage::SealFinalize {
            epoch,
            accum_0_flat: masked_0,
            accum_nonce_0,
            sealed_slab_hash: hash_sealed_slab(epoch, &forged_slab),
        };
        let cap = seal_padded_frame_len(&fin, DEFAULT_DOMAIN_BITS).unwrap();
        conn.send_padded(&fin, cap).await.unwrap();
        let ack: QuorumSealMessage = conn.recv().await.unwrap();
        assert!(matches!(
            ack,
            QuorumSealMessage::SealFinalizeAck { accepted: false }
        ));
    }

    // 2. Retry safety: Peer 1 retained pending_writes[epoch] after aborted seal, so honest seal succeeds!
    h0.seal_epoch(epoch).await.unwrap();
    let snap1 = h1.subpoena_snapshot().await;
    assert_eq!(snap1.accepted_writes_per_epoch.get(&epoch), Some(&1));

    // Verify slot 17 holds the exact original payload via PIR.
    let (m0, m1) = PirQueryPair::generate(17, num_slots).unwrap();
    let mut b0 = vec![m0];
    let mut b1 = vec![m1];
    for _ in 1..FIXED_PIR_BATCH_SIZE {
        let (c0, c1) = PirQueryPair::generate_chaff(num_slots).unwrap();
        b0.push(c0);
        b1.push(c1);
    }
    let frame_cap = client_pir_req_frame(DEFAULT_DOMAIN_BITS).unwrap();
    let r0 = quorum_rpc_exchange(
        &pair.peer0_addr,
        &pair.peer0_pubkey,
        &QuorumWireMessage::QueryPirBatch { epoch, masks: b0 },
        frame_cap,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let r1 = quorum_rpc_exchange(
        &pair.peer1_addr,
        &pair.peer1_pubkey,
        &QuorumWireMessage::QueryPirBatch { epoch, masks: b1 },
        frame_cap,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    match (r0, r1) {
        (
            QuorumWireMessage::PirBatchResponse {
                sealed: true,
                responses: v0,
                ..
            },
            QuorumWireMessage::PirBatchResponse {
                sealed: true,
                responses: v1,
                ..
            },
        ) => {
            let combined: Vec<u8> = v0[0].iter().zip(v1[0].iter()).map(|(a, b)| a ^ b).collect();
            assert_eq!(combined.as_slice(), &real_payload[..]);
        }
        other => panic!("unexpected PIR response: {other:?}"),
    }

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_16_dos_invalid_pir_batch_oversized_frame_and_domain_bits_validation() {
    // 1. Invalid domain_bits must fail with Config error, never panic on 1usize << 64.
    let bad_64 = QuorumPeerServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        0,
        String::new(),
        500,
        64,
        32,
    )
    .await;
    assert!(bad_64.is_err());
    let bad_2 =
        QuorumPeerServer::bind("127.0.0.1:0".parse().unwrap(), 0, String::new(), 500, 2, 32).await;
    assert!(bad_2.is_err());

    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;

    // 2. QueryPirBatch with masks.len() != FIXED_PIR_BATCH_SIZE must be rejected pre-lock.
    let bad_pir = h0
        .dispatch_wire(QuorumWireMessage::QueryPirBatch {
            epoch: 100,
            masks: vec![PirMask::from_bytes(vec![0u8; 128]); 500],
        })
        .await;
    assert!(bad_pir.is_none());

    // 3. Oversized TCP wire frame length header rejected without pre-allocating 32 MiB.
    let mut s =
        NoiseStream::connect_authenticated(&pair.peer0_addr, &pair.peer0_pubkey, None, None, None)
            .await
            .unwrap();
    let giant_msg = QuorumWireMessage::QueryPirBatch {
        epoch: 100,
        masks: vec![PirMask::from_bytes(vec![0u8; 4096]); 4],
    };
    let _ = s.send_var(&giant_msg).await;
    let recv_res = s.recv::<QuorumWireMessage>().await;
    assert!(
        recv_res.is_err(),
        "server must close connection on oversized client frame"
    );

    // Confirm eval_pir_batch enforces FIXED_PIR_BATCH_SIZE directly too.
    let slab = LockedEpochSlab::new(1usize << DEFAULT_DOMAIN_BITS);
    assert!(eval_pir_batch(slab.slots(), &vec![vec![0u8; 128]; 2]).is_err());

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_31_wire_low_order_and_non_canonical_x25519_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut s_sec = [0u8; 32];
    OsRng.fill_bytes(&mut s_sec);

    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        NoiseStream::accept_authenticated(sock, &s_sec, 4096).await
    });

    // Send all-zero low-order X25519 pubkey [0u8; 32] + random salt + dummy tag.
    let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut bogus_hello = [0u8; 80];
    bogus_hello[32..80].fill(0x42);
    raw.write_all(&bogus_hello).await.unwrap();
    let mut reply_buf = [0u8; 16];
    let n = raw.read(&mut reply_buf).await.unwrap();
    assert_eq!(
        n, 0,
        "server must close stream with zero reply on [0u8; 32]"
    );

    let srv_res = srv.await.unwrap();
    assert!(matches!(srv_res, Err(WireError::InvalidKey)));
}

#[tokio::test]
async fn finding_33_dynamic_pir_frame_domain_bits_11_roundtrip() {
    let domain_bits = 11u8;
    assert!(client_pir_req_frame(domain_bits).unwrap() > 1024);

    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair_with_bits(&shut_rx, domain_bits).await;

    let alice_vp = temp_path("d11_alice", "vault");
    let bob_vp = temp_path("d11_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "decoy-d11",
            "real-d11",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice_v = DeniableVault::open(&alice_vp, "real-d11", KdfPreset::FastTest).unwrap();
    let bob_v = DeniableVault::open(&bob_vp, "real-d11", KdfPreset::FastTest).unwrap();

    let mut cfg_a = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg_a.epoch_ms = 500;
    cfg_a.domain_bits = domain_bits;
    let alice = DaemonEngine::new(alice_v, cfg_a, None).await.unwrap();

    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair]);
    cfg_b.epoch_ms = 500;
    cfg_b.domain_bits = domain_bits;
    let bob = DaemonEngine::new(bob_v, cfg_b, None).await.unwrap();

    let (uri, auth_token_hex) = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => (uri, None),
        ControlResponse::OkAuthenticatedInvite {
            uri,
            auth_token_hex,
        } => (uri, Some(auth_token_hex)),
        other => panic!("unexpected invite: {other:?}"),
    };
    let accept_req = match auth_token_hex {
        Some(tok) => ControlRequest::AcceptInviteWithToken {
            petname: "alice".into(),
            uri,
            auth_token_hex: Some(tok),
        },
        None => ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri,
        },
    };
    assert!(matches!(
        bob.execute_control(accept_req).await,
        ControlResponse::OkUnit
    ));

    // Epoch 600: Intro; 601: Alice activates Bob; 602: Bob sends mail; 603: Alice receives via d=11 PIR!
    bob.tick_epoch(600, 599).await.unwrap();
    h0.seal_epoch(600).await.unwrap();
    alice.tick_epoch(601, 600).await.unwrap();
    h0.seal_epoch(601).await.unwrap();

    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: "alice".into(),
            subject: "Domain 11 Test".into(),
            body: "Delivered with dynamic PIR frame size at d=11".into(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { .. }
    ));

    bob.tick_epoch(602, 601).await.unwrap();
    alice.tick_epoch(602, 601).await.unwrap();
    h0.seal_epoch(602).await.unwrap();
    alice.tick_epoch(603, 602).await.unwrap();

    let inbox = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "Domain 11 Test");

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn finding_41_socks5_ipv6_atyp04_isolate_socks_auth_and_seal_proxy() {
    #[derive(Debug, Clone)]
    struct SocksCapture {
        methods: Vec<u8>,
        username: Option<String>,
        password: Option<String>,
        atyp: u8,
        ipv6: Option<Ipv6Addr>,
        port: u16,
    }

    let captures: Arc<Mutex<Vec<SocksCapture>>> = Arc::new(Mutex::new(Vec::new()));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    // Target echo/relay TCP server for forwarding test (used for seal proxy test too).
    let (shut_tx, shut_rx) = watch::channel(false);
    let (_pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;
    let p1_seal_addr = h1.seal_local_addr();

    let cap_clone = captures.clone();
    let proxy_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut sock, _) = proxy_listener.accept().await.unwrap();
            let caps = cap_clone.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                sock.read_exact(&mut hdr).await.unwrap();
                let mut methods = vec![0u8; hdr[1] as usize];
                sock.read_exact(&mut methods).await.unwrap();

                let mut username = None;
                let mut password = None;
                if methods.contains(&0x02) {
                    sock.write_all(&[0x05, 0x02]).await.unwrap();
                    let mut ver_ulen = [0u8; 2];
                    sock.read_exact(&mut ver_ulen).await.unwrap();
                    let mut ubuf = vec![0u8; ver_ulen[1] as usize];
                    sock.read_exact(&mut ubuf).await.unwrap();
                    let mut plen = [0u8; 1];
                    sock.read_exact(&mut plen).await.unwrap();
                    let mut pbuf = vec![0u8; plen[0] as usize];
                    sock.read_exact(&mut pbuf).await.unwrap();
                    username = Some(String::from_utf8_lossy(&ubuf).into_owned());
                    password = Some(String::from_utf8_lossy(&pbuf).into_owned());
                    sock.write_all(&[0x01, 0x00]).await.unwrap();
                } else {
                    sock.write_all(&[0x05, 0x00]).await.unwrap();
                }

                let mut req_hdr = [0u8; 4];
                sock.read_exact(&mut req_hdr).await.unwrap();
                let atyp = req_hdr[3];
                let mut ipv6 = None;
                let forward_target: Option<std::net::SocketAddr> = match atyp {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port_b = [0u8; 2];
                        sock.read_exact(&mut ip).await.unwrap();
                        sock.read_exact(&mut port_b).await.unwrap();
                        Some(std::net::SocketAddr::from((ip, u16::from_be_bytes(port_b))))
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        let mut port_b = [0u8; 2];
                        sock.read_exact(&mut ip).await.unwrap();
                        sock.read_exact(&mut port_b).await.unwrap();
                        ipv6 = Some(Ipv6Addr::from(ip));
                        None
                    }
                    _ => None,
                };
                let port = forward_target.map(|a| a.port()).unwrap_or(9443);

                caps.lock().unwrap().push(SocksCapture {
                    methods,
                    username,
                    password,
                    atyp,
                    ipv6,
                    port,
                });

                sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();

                if let Some(target) = forward_target {
                    if target == p1_seal_addr {
                        if let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await {
                            let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
                        }
                    }
                }
            });
        }
    });

    // 1. Connect to IPv6 literal with Peer 0 isolation credentials.
    let iso0 = Socks5Isolation {
        purpose: "write",
        pair_idx: 0,
        peer_bit: 0,
    };
    let _s0 = connect_raw_or_socks5_isolated("[::1]:9443", Some(proxy_addr), Some(&iso0))
        .await
        .unwrap();

    // 2. Connect to IPv6 literal with Peer 1 isolation credentials.
    let iso1 = Socks5Isolation {
        purpose: "write",
        pair_idx: 0,
        peer_bit: 1,
    };
    let _s1 = connect_raw_or_socks5_isolated("[::1]:9443", Some(proxy_addr), Some(&iso1))
        .await
        .unwrap();

    // 3. Configure seal SOCKS5 proxy on Peer 0 and verify inter-peer sealing completes through SOCKS5!
    h0.set_seal_socks5_proxy(Some(proxy_addr)).await;
    h0.seal_epoch(700).await.unwrap();

    proxy_task.await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let captured = captures.lock().unwrap();
    assert_eq!(captured.len(), 3);
    let ipv6_caps: Vec<&SocksCapture> = captured.iter().filter(|c| c.atyp == 0x04).collect();
    assert_eq!(
        ipv6_caps.len(),
        2,
        "IPv6 targets must use RFC 1928 ATYP=0x04"
    );
    assert!(ipv6_caps[0].methods.contains(&0x02));
    assert_eq!(ipv6_caps[0].port, 9443);
    assert_eq!(ipv6_caps[0].ipv6, Some(Ipv6Addr::LOCALHOST));
    assert_eq!(ipv6_caps[1].ipv6, Some(Ipv6Addr::LOCALHOST));
    assert_ne!(
        ipv6_caps[0].username, ipv6_caps[1].username,
        "Peer 0 and Peer 1 must use distinct IsolateSOCKSAuth usernames"
    );
    assert_ne!(
        ipv6_caps[0].password, ipv6_caps[1].password,
        "IsolateSOCKSAuth must use fresh random passwords per stream"
    );
    assert!(
        captured
            .iter()
            .any(|c| c.username.as_deref() == Some("nmep-seal-0-1")),
        "inter-peer sealing must traverse configured SOCKS5 proxy with isolation auth"
    );

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_42_duplicate_write_id_rejected_first_write_wins() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, _h0, _h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;

    let write_id = [0x99u8; 16];
    let (k0_first, _) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let (k0_second, _) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();

    let r1 = quorum_rpc_exchange(
        &pair.peer0_addr,
        &pair.peer0_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch: 800,
            write_id,
            key: k0_first,
        },
        CLIENT_WRITE_REQ_FRAME,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        r1,
        QuorumWireMessage::WriteAck { accepted: true, .. }
    ));

    // Second submission with colliding write_id must be rejected (first-write-wins).
    let r2 = quorum_rpc_exchange(
        &pair.peer0_addr,
        &pair.peer0_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch: 800,
            write_id,
            key: k0_second,
        },
        CLIENT_WRITE_REQ_FRAME,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        r2,
        QuorumWireMessage::WriteAck {
            accepted: false,
            ..
        }
    ));

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn finding_50_wire_aad_length_prefix_tamper_rejected() {
    // Proxy sits between authenticated client & server and tampers with ciphertext bytes/length.
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let mut s_sec = [0u8; 32];
    OsRng.fill_bytes(&mut s_sec);
    let s_pub = X25519Public::from(&X25519Secret::from(s_sec)).to_bytes();

    let srv_task = tokio::spawn(async move {
        let (sock, _) = srv_listener.accept().await.unwrap();
        let mut ns = NoiseStream::accept_authenticated(sock, &s_sec, 4096)
            .await
            .unwrap();
        ns.recv::<u64>().await
    });

    let proxy_task = tokio::spawn(async move {
        let (mut cli, _) = proxy_listener.accept().await.unwrap();
        let mut srv = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        // Forward 80-byte handshake in both directions untouched.
        let mut h_c = [0u8; 80];
        cli.read_exact(&mut h_c).await.unwrap();
        srv.write_all(&h_c).await.unwrap();
        let mut h_s = [0u8; 80];
        srv.read_exact(&mut h_s).await.unwrap();
        cli.write_all(&h_s).await.unwrap();

        // Read first encrypted frame from client and append 1 garbage byte while bumping length header.
        let mut len_b = [0u8; 4];
        cli.read_exact(&mut len_b).await.unwrap();
        let ct_len = u32::from_le_bytes(len_b) as usize;
        let mut ct = vec![0u8; ct_len];
        cli.read_exact(&mut ct).await.unwrap();
        let tampered_len = (ct_len as u32 + 1).to_le_bytes();
        srv.write_all(&tampered_len).await.unwrap();
        srv.write_all(&ct).await.unwrap();
        srv.write_all(&[0x00]).await.unwrap();
    });

    let mut cli_ns =
        NoiseStream::connect_authenticated(&proxy_addr.to_string(), &s_pub, None, None, None)
            .await
            .unwrap();
    cli_ns.send_padded(&12345u64, 64).await.unwrap();

    proxy_task.await.unwrap();
    let srv_res = srv_task.await.unwrap();
    assert!(
        matches!(srv_res, Err(WireError::AeadFailed)),
        "tampering with wire frame length prefix must fail AEAD AAD check"
    );
}

#[tokio::test]
async fn finding_58_live_subpoena_snapshot_and_poc_1d_vdpf_poisoning_rejected() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;

    // 1. SubpoenaSnapshot counts real disk files in state_dir rather than returning hardcoded 0.
    let tmp_dir = temp_path("subpoena_dir", "d");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    h0.set_state_dir(Some(tmp_dir.clone())).await;
    assert_eq!(h0.subpoena_snapshot().await.disk_files_created, 0);
    let probe_file = tmp_dir.join("probe.tmp");
    std::fs::write(&probe_file, b"disk-artifact").unwrap();
    assert_eq!(
        h0.subpoena_snapshot().await.disk_files_created,
        1,
        "SubpoenaSnapshot must inspect actual directory contents"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
    h0.set_state_dir(None).await;

    // 2. PoC-1D live QuorumPeerServer VDPF poisoning: submit 2 honest writes + 1 forged dual-peer poison write
    //    (N=3 -> filtering the single poison write preserves anonymity set >= 2 per NET-01).
    let epoch = 900u64;
    let mut honest_payload_a = [0u8; PURB_LEN];
    honest_payload_a.fill(0x3C);
    let (hk0_a, hk1_a) =
        VdpfKey::generate_write(7, DEFAULT_DOMAIN_BITS, &honest_payload_a).unwrap();
    assert_eq!(
        submit_write_pair(&pair, epoch, [0x01u8; 16], hk0_a, hk1_a).await,
        (true, true)
    );
    let mut honest_payload_b = [0u8; PURB_LEN];
    honest_payload_b.fill(0x5A);
    let (hk0_b, hk1_b) =
        VdpfKey::generate_write(9, DEFAULT_DOMAIN_BITS, &honest_payload_b).unwrap();
    assert_eq!(
        submit_write_pair(&pair, epoch, [0x02u8; 16], hk0_b, hk1_b).await,
        (true, true)
    );

    let (mut poison0, mut poison1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    // Same root_seed on both peers with distinct root_t (0 vs 1) creates multi-slot non-zero deltas if leaf_tag ignores t_bit.
    poison1.root_seed = poison0.root_seed;
    poison0.verify_cs = [0x42u8; 64];
    poison1.verify_cs = [0x42u8; 64];
    let poison_id = [0xF0u8; 16];
    let _ = submit_write_pair(&pair, epoch, poison_id, poison0, poison1).await;

    h0.seal_epoch(epoch).await.unwrap();
    let snap0 = h0.subpoena_snapshot().await;
    let snap1 = h1.subpoena_snapshot().await;
    assert_eq!(snap0.accepted_writes_per_epoch.get(&epoch), Some(&2));
    assert_eq!(snap1.accepted_writes_per_epoch.get(&epoch), Some(&2));
    assert!(
        snap0.rejected_poison_writes >= 1 && snap1.rejected_poison_writes >= 1,
        "PoC-1D forged multi-slot VDPF keys must be rejected on live quorum peers"
    );

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn net_01_selective_mismatch_isolation_and_multi_probe_oracle_blocked() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;
    let num_slots = 1usize << DEFAULT_DOMAIN_BITS;
    let epoch = 910u64;

    // Submit 3 honest writes to both peers.
    let mut writes = Vec::new();
    for i in 0u8..3 {
        let mut payload = [0u8; PURB_LEN];
        payload.fill(0x30 + i);
        let (k0, k1) =
            VdpfKey::generate_write(20 + i as usize, DEFAULT_DOMAIN_BITS, &payload).unwrap();
        let write_id = [0xC0 + i; 16];
        let mut d0 = LockedEpochSlab::new(num_slots);
        let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
        assert_eq!(
            submit_write_pair(&pair, epoch, write_id, k0, k1).await,
            (true, true)
        );
        writes.push((write_id, pi0, cw0));
    }
    writes.sort_unstable_by_key(|w| w.0);

    // Attack 1 (NET-01 on N=3): keep all 3 write_ids (omitted=0), corrupt (pi, cw) on W1 & W2 to isolate W0.
    let (p0_sec, _) = h0.transport_sec_and_pub().await;
    let mut forged_3 = writes.clone();
    forged_3[1].1 = [0xFF; 32];
    forged_3[1].2 = [0xFF; 32];
    forged_3[2].1 = [0xEE; 32];
    forged_3[2].2 = [0xEE; 32];
    {
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        let fs0 = [0x71u8; 32];
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch,
                write_set_hash: hash_write_set(epoch, &forged_3),
                fill_seed_commit: commit_fill_seed(epoch, &fs0),
                write_count: 3,
            },
            256,
        )
        .await
        .unwrap();
        assert!(matches!(
            conn.recv::<QuorumSealMessage>().await.unwrap(),
            QuorumSealMessage::SealCommitResp { accepted: true, .. }
        ));
        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch,
                peer0_proofs: forged_3,
                fill_seed_0: fs0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        assert!(
            matches!(
                conn.recv::<QuorumSealMessage>().await.unwrap(),
                QuorumSealMessage::SealReconcileResp {
                    accepted: false,
                    ..
                }
            ),
            "NET-01: Peer 1 must reject selective mismatch isolation (omitted=0, mismatched=2) before revealing accum_1"
        );
    }

    // Attack 2a (NET-01 single-shot 2-client isolation blocked on Attempt #1):
    // On N=2 ({W0, W1}), corrupting W1's proof (omitted=0, mismatched=1, matched=1) MUST be rejected
    // BEFORE SealAccumReveal so Peer 0 cannot isolate W0 in a single shot.
    let ep2 = 911u64;
    let mut w2 = Vec::new();
    for i in 0u8..2 {
        let mut payload = [0u8; PURB_LEN];
        payload.fill(0x60 + i);
        let (k0, k1) =
            VdpfKey::generate_write(50 + i as usize, DEFAULT_DOMAIN_BITS, &payload).unwrap();
        let write_id = [0xD0 + i; 16];
        let mut d0 = LockedEpochSlab::new(num_slots);
        let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
        assert_eq!(
            submit_write_pair(&pair, ep2, write_id, k0, k1).await,
            (true, true)
        );
        w2.push((write_id, pi0, cw0));
    }
    w2.sort_unstable_by_key(|w| w.0);
    let mut single_shot_2 = w2.clone();
    single_shot_2[1].1 = [0xAA; 32];
    {
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        let fs0 = [0x72u8; 32];
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch: ep2,
                write_set_hash: hash_write_set(ep2, &single_shot_2),
                fill_seed_commit: commit_fill_seed(ep2, &fs0),
                write_count: 2,
            },
            256,
        )
        .await
        .unwrap();
        assert!(matches!(
            conn.recv::<QuorumSealMessage>().await.unwrap(),
            QuorumSealMessage::SealCommitResp { accepted: true, .. }
        ));
        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch: ep2,
                peer0_proofs: single_shot_2,
                fill_seed_0: fs0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        assert!(
            matches!(
                conn.recv::<QuorumSealMessage>().await.unwrap(),
                QuorumSealMessage::SealReconcileResp {
                    accepted: false,
                    ..
                }
            ),
            "NET-01: N=2 single-mismatch isolation (2 -> 1) must be rejected BEFORE SealAccumReveal"
        );
    }

    // Attack 2b (NET-01 multi-probe subset lock on N=3 + MAX_SEAL_ATTEMPTS_PER_EPOCH cap):
    let ep3 = 912u64;
    let mut w3 = Vec::new();
    for i in 0u8..3 {
        let mut payload = [0u8; PURB_LEN];
        payload.fill(0x64 + i);
        let (k0, k1) =
            VdpfKey::generate_write(60 + i as usize, DEFAULT_DOMAIN_BITS, &payload).unwrap();
        let write_id = [0xD4 + i; 16];
        let mut d0 = LockedEpochSlab::new(num_slots);
        let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
        assert_eq!(
            submit_write_pair(&pair, ep3, write_id, k0, k1).await,
            (true, true)
        );
        w3.push((write_id, pi0, cw0, d0));
    }
    w3.sort_unstable_by_key(|w| w.0);

    // Attempt 1: Peer 0 corrupts W2 (matched={W0, W1}, anonymity set 2), obtains accum_1({W0, W1})
    // which locks epoch_locked_matched_set, then drops before SealFinalize.
    let mut probe_a: Vec<_> = w3.iter().map(|(id, pi, cw, _)| (*id, *pi, *cw)).collect();
    probe_a[2].1 = [0xAA; 32];
    {
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        let fs0 = [0x74u8; 32];
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch: ep3,
                write_set_hash: hash_write_set(ep3, &probe_a),
                fill_seed_commit: commit_fill_seed(ep3, &fs0),
                write_count: 3,
            },
            256,
        )
        .await
        .unwrap();
        let _: QuorumSealMessage = conn.recv().await.unwrap();
        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch: ep3,
                peer0_proofs: probe_a,
                fill_seed_0: fs0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        assert!(matches!(
            conn.recv::<QuorumSealMessage>().await.unwrap(),
            QuorumSealMessage::SealReconcileResp { accepted: true, .. }
        ));
        let matched_01 = vec![(w3[0].0, w3[0].1, w3[0].2), (w3[1].0, w3[1].1, w3[1].2)];
        let mut d0_01 = LockedEpochSlab::new(num_slots);
        d0_01.xor_in_slab(w3[0].3.slots()).unwrap();
        d0_01.xor_in_slab(w3[1].3.slots()).unwrap();
        conn.send_padded(
            &QuorumSealMessage::SealAccumCommit {
                epoch: ep3,
                matched_set_hash: hash_write_set(ep3, &matched_01),
                accum_commit_0: commit_accum_slab(ep3, &d0_01, &[0x11; 32]),
            },
            256,
        )
        .await
        .unwrap();
        assert!(matches!(
            conn.recv::<QuorumSealMessage>().await.unwrap(),
            QuorumSealMessage::SealAccumReveal { accepted: true, .. }
        ));
        // Drop without finalizing.
    }

    // Attempt 2: Trying to probe {W0, W2} (different subset) on the same epoch MUST be rejected by epoch_locked_matched_set!
    let mut probe_b: Vec<_> = w3.iter().map(|(id, pi, cw, _)| (*id, *pi, *cw)).collect();
    probe_b[1].1 = [0xBB; 32];
    {
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        let fs0 = [0x75u8; 32];
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch: ep3,
                write_set_hash: hash_write_set(ep3, &probe_b),
                fill_seed_commit: commit_fill_seed(ep3, &fs0),
                write_count: 3,
            },
            256,
        )
        .await
        .unwrap();
        assert!(matches!(
            conn.recv::<QuorumSealMessage>().await.unwrap(),
            QuorumSealMessage::SealCommitResp { accepted: true, .. }
        ));
        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch: ep3,
                peer0_proofs: probe_b,
                fill_seed_0: fs0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        assert!(
            matches!(
                conn.recv::<QuorumSealMessage>().await.unwrap(),
                QuorumSealMessage::SealReconcileResp {
                    accepted: false,
                    ..
                }
            ),
            "NET-01: Peer 1 must reject probing a second subset on the same epoch"
        );
    }

    // Attempt 3: Exceeding MAX_SEAL_ATTEMPTS_PER_EPOCH (2) MUST fail immediately at SealCommit!
    assert_eq!(MAX_SEAL_ATTEMPTS_PER_EPOCH, 2);
    assert!(
        h0.seal_epoch(ep3).await.is_err(),
        "NET-01: 3rd seal attempt for the same epoch must be rejected"
    );

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn net_02_unconditional_accum_commit_blocks_slab_forgery_both_directions() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;
    let num_slots = 1usize << DEFAULT_DOMAIN_BITS;
    let epoch = 920u64;

    // Submit 2 honest writes + 1 PoC-1D mismatched poison write (N=3 -> matched=2, mismatched=1)
    // so matched_ids != local_proofs while preserving anonymity set >= 2.
    let mut payload = [0u8; PURB_LEN];
    payload.fill(0x99);
    let (hk0_a, hk1_a) = VdpfKey::generate_write(12, DEFAULT_DOMAIN_BITS, &payload).unwrap();
    let honest_id_a = [0x10u8; 16];
    let mut d0_a = LockedEpochSlab::new(num_slots);
    let (hpi0_a, hcw0_a) = hk0_a.eval_and_prove_for_peer(0, d0_a.slots_mut()).unwrap();
    assert_eq!(
        submit_write_pair(&pair, epoch, honest_id_a, hk0_a, hk1_a).await,
        (true, true)
    );

    let mut payload_b = [0u8; PURB_LEN];
    payload_b.fill(0x88);
    let (hk0_b, hk1_b) = VdpfKey::generate_write(13, DEFAULT_DOMAIN_BITS, &payload_b).unwrap();
    let honest_id_b = [0x11u8; 16];
    let mut d0_b = LockedEpochSlab::new(num_slots);
    let (hpi0_b, hcw0_b) = hk0_b.eval_and_prove_for_peer(0, d0_b.slots_mut()).unwrap();
    assert_eq!(
        submit_write_pair(&pair, epoch, honest_id_b, hk0_b, hk1_b).await,
        (true, true)
    );

    let (mut pk0, mut pk1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    pk1.root_seed = pk0.root_seed;
    pk0.verify_cs = [0x77u8; 64];
    pk1.verify_cs = [0x77u8; 64];
    let poison_id = [0x20u8; 16];
    let mut pd0 = LockedEpochSlab::new(num_slots);
    let (ppi0, pcw0) = pk0.eval_and_prove_for_peer(0, pd0.slots_mut()).unwrap();
    assert_eq!(
        submit_write_pair(&pair, epoch, poison_id, pk0, pk1).await,
        (true, true)
    );

    // Direction A: Malicious Peer 0 reconciles {honest_id_a, honest_id_b}, commits accum_commit_0(d0),
    // receives accum_1, and then sends a FORGED accum_0 = accum_1 ^ forged_slab + matching sealed_slab_hash in SealFinalize.
    let (p0_sec, _) = h0.transport_sec_and_pub().await;
    {
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        let mut proofs = vec![
            (honest_id_a, hpi0_a, hcw0_a),
            (honest_id_b, hpi0_b, hcw0_b),
            (poison_id, ppi0, pcw0),
        ];
        proofs.sort_unstable_by_key(|p| p.0);
        let fs0 = [0x81u8; 32];
        let nonce0 = [0x82u8; 32];
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch,
                write_set_hash: hash_write_set(epoch, &proofs),
                fill_seed_commit: commit_fill_seed(epoch, &fs0),
                write_count: 3,
            },
            256,
        )
        .await
        .unwrap();
        let _: QuorumSealMessage = conn.recv().await.unwrap();

        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch,
                peer0_proofs: proofs,
                fill_seed_0: fs0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        let fill_seed_1 = match conn.recv::<QuorumSealMessage>().await.unwrap() {
            QuorumSealMessage::SealReconcileResp {
                accepted: true,
                fill_seed_1,
                ..
            } => fill_seed_1,
            other => panic!("unexpected reconcile: {other:?}"),
        };

        let matched = vec![(honest_id_a, hpi0_a, hcw0_a), (honest_id_b, hpi0_b, hcw0_b)];
        let mut d0 = LockedEpochSlab::new(num_slots);
        d0.xor_in_slab(d0_a.slots()).unwrap();
        d0.xor_in_slab(d0_b.slots()).unwrap();
        conn.send_padded(
            &QuorumSealMessage::SealAccumCommit {
                epoch,
                matched_set_hash: hash_write_set(epoch, &matched),
                accum_commit_0: commit_accum_slab(epoch, &d0, &nonce0),
            },
            256,
        )
        .await
        .unwrap();
        let accum_1_flat = match conn.recv::<QuorumSealMessage>().await.unwrap() {
            QuorumSealMessage::SealAccumReveal {
                accepted: true,
                ref accum_1_flat,
                ..
            } => accum_1_flat.clone(),
            other => panic!("unexpected reveal: {other:?}"),
        };

        // Construct forged accum_0 different from committed d0 so accum_1 ^ accum_0_forged = target_slab.
        let baseline = derive_baseline_cover_mask(&fs0, &fill_seed_1, epoch, num_slots);
        let mut target_slab = LockedEpochSlab::new(num_slots);
        for slot in target_slab.slots_mut() {
            slot.fill(0x5A);
        }
        let mut forged_masked_0 = Vec::with_capacity(num_slots * PURB_LEN);
        for (idx, slot) in target_slab.slots().iter().enumerate() {
            let off = idx * PURB_LEN;
            for j in 0..PURB_LEN {
                let a1 = accum_1_flat[off + j] ^ baseline[off + j];
                let forged_a0 = a1 ^ slot[j];
                forged_masked_0.push(forged_a0 ^ baseline[off + j]);
            }
        }
        let fin = QuorumSealMessage::SealFinalize {
            epoch,
            accum_0_flat: forged_masked_0,
            accum_nonce_0: nonce0,
            sealed_slab_hash: hash_sealed_slab(epoch, &target_slab),
        };
        let cap = seal_padded_frame_len(&fin, DEFAULT_DOMAIN_BITS).unwrap();
        conn.send_padded(&fin, cap).await.unwrap();
        assert!(
            matches!(
                conn.recv::<QuorumSealMessage>().await.unwrap(),
                QuorumSealMessage::SealFinalizeAck { accepted: false }
            ),
            "NET-02: Peer 1 must reject forged accum_0 even when mismatched poison write is present"
        );
    }

    // Direction B: Malicious Peer 1 returns 1-byte-nonzero fake accum_1 not matching accum_commit_1 -> Peer 0 aborts!
    {
        let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = rogue_listener.local_addr().unwrap();
        let mut rogue_sec = [0u8; 32];
        OsRng.fill_bytes(&mut rogue_sec);
        let rogue_pub = X25519Public::from(&X25519Secret::from(rogue_sec)).to_bytes();

        let p0_honest = QuorumPeerServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            0,
            String::new(),
            500,
            DEFAULT_DOMAIN_BITS,
            32,
        )
        .await
        .unwrap();
        let p0_pub = p0_honest.transport_pub();
        let p0_h = p0_honest.handle();
        p0_honest
            .set_partner_peer(rogue_addr.to_string(), rogue_pub)
            .await
            .unwrap();
        let shut_p0 = shut_rx.clone();
        tokio::spawn(async move {
            let _ = p0_honest.run(false, shut_p0).await;
        });

        let (k0, _) = VdpfKey::generate_write(5, DEFAULT_DOMAIN_BITS, &payload).unwrap();
        let wid = [0x33u8; 16];
        let mut d0_local = LockedEpochSlab::new(num_slots);
        let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0_local.slots_mut()).unwrap();
        let _ = p0_h
            .dispatch_wire(QuorumWireMessage::SubmitWrite {
                epoch: 921,
                write_id: wid,
                key: k0,
            })
            .await;
        let proofs = vec![(wid, pi0, cw0)];

        let rogue_task = tokio::spawn(async move {
            let (sock, _) = rogue_listener.accept().await.unwrap();
            let mut conn = NoiseStream::accept_mutual(
                sock,
                &rogue_sec,
                &p0_pub,
                quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
            )
            .await
            .unwrap();
            let _: QuorumSealMessage = conn.recv().await.unwrap();
            let fs1 = [0x91u8; 32];
            let n1 = [0x92u8; 32];
            conn.send_padded(
                &QuorumSealMessage::SealCommitResp {
                    accepted: true,
                    write_set_hash: hash_write_set(921, &proofs),
                    fill_seed_commit: commit_fill_seed(921, &fs1),
                    write_count: 1,
                },
                256,
            )
            .await
            .unwrap();
            let fs0 = match conn.recv::<QuorumSealMessage>().await.unwrap() {
                QuorumSealMessage::SealReconcile { fill_seed_0, .. } => fill_seed_0,
                other => panic!("unexpected: {other:?}"),
            };
            // Commit to real slab A, then send different non-zero fake slab B!
            let mut committed_slab = LockedEpochSlab::new(num_slots);
            committed_slab.slots_mut()[0][0] = 0xAA;
            conn.send_padded(
                &QuorumSealMessage::SealReconcileResp {
                    accepted: true,
                    peer1_proofs: proofs,
                    fill_seed_1: fs1,
                    accum_commit_1: commit_accum_slab(921, &committed_slab, &n1),
                },
                SEAL_RECONCILE_FRAME,
            )
            .await
            .unwrap();
            let _: QuorumSealMessage = conn.recv().await.unwrap();
            let baseline = derive_baseline_cover_mask(&fs0, &fs1, 921, num_slots);
            let mut fake_masked = baseline.to_vec();
            fake_masked[0] ^= 0x01; // 1-byte-nonzero unmasked accum_1 != committed_slab!
            let rev = QuorumSealMessage::SealAccumReveal {
                accepted: true,
                accum_1_flat: fake_masked,
                accum_nonce_1: n1,
            };
            let cap = seal_padded_frame_len(&rev, DEFAULT_DOMAIN_BITS).unwrap();
            conn.send_padded(&rev, cap).await.unwrap();
            assert!(
                conn.recv::<QuorumSealMessage>().await.is_err(),
                "NET-02: honest Peer 0 must abort and never transmit accum_0"
            );
        });

        assert!(p0_h.seal_epoch(921).await.is_err());
        rogue_task.await.unwrap();
    }

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn h_01_single_omitted_write_out_of_three_rejected_and_m_03_padded_seal_frames() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;
    let epoch = 930u64;

    // Submit 2 shared writes (A, B) to both peers, C only to Peer 0, D only to Peer 1.
    for i in 0u8..2 {
        let (k0, k1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
        assert_eq!(
            submit_write_pair(&pair, epoch, [0x01 + i; 16], k0, k1).await,
            (true, true)
        );
    }
    let (kc0, _) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let r_c = quorum_rpc_exchange(
        &pair.peer0_addr,
        &pair.peer0_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch,
            write_id: [0x03; 16],
            key: kc0,
        },
        CLIENT_WRITE_REQ_FRAME,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        r_c,
        QuorumWireMessage::WriteAck { accepted: true, .. }
    ));

    let (_, kd1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let r_d = quorum_rpc_exchange(
        &pair.peer1_addr,
        &pair.peer1_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch,
            write_id: [0x04; 16],
            key: kd1,
        },
        CLIENT_WRITE_REQ_FRAME,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        r_d,
        QuorumWireMessage::WriteAck { accepted: true, .. }
    ));

    // H-01: local_count=3, matched=2, omitted=1 MUST be rejected (never silently dropped!).
    assert!(
        h0.seal_epoch(epoch).await.is_err(),
        "H-01: single omitted write out of 3 must abort seal"
    );

    // M-03: SealReconcile frames pad to identical fixed size regardless of 0 vs 50 writes.
    let m_empty = QuorumSealMessage::SealReconcile {
        epoch,
        peer0_proofs: vec![],
        fill_seed_0: [0u8; 32],
    };
    let m_many = QuorumSealMessage::SealReconcile {
        epoch,
        peer0_proofs: (0u8..50).map(|i| ([i; 16], [i; 32], [i; 32])).collect(),
        fill_seed_0: [0u8; 32],
    };
    assert_eq!(
        seal_padded_frame_len(&m_empty, DEFAULT_DOMAIN_BITS).unwrap(),
        SEAL_RECONCILE_FRAME
    );
    assert_eq!(
        seal_padded_frame_len(&m_many, DEFAULT_DOMAIN_BITS).unwrap(),
        SEAL_RECONCILE_FRAME
    );

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn net_03_net_04_net_05_m_02_l_01_l_05_quorum_hardening() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, h1) = start_quorum_pair_with_bits(&shut_rx, DEFAULT_DOMAIN_BITS).await;

    // NET-03a: Submitting the exact same VdpfKey under two distinct write_ids must be rejected.
    let (k_dup, _) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let r1 = h0
        .dispatch_wire(QuorumWireMessage::SubmitWrite {
            epoch: 940,
            write_id: [0xA1; 16],
            key: k_dup.clone(),
        })
        .await
        .unwrap();
    assert!(matches!(
        r1.0,
        QuorumWireMessage::WriteAck { accepted: true, .. }
    ));
    let r2 = h0
        .dispatch_wire(QuorumWireMessage::SubmitWrite {
            epoch: 940,
            write_id: [0xA2; 16],
            key: k_dup,
        })
        .await
        .unwrap();
    assert!(
        matches!(
            r2.0,
            QuorumWireMessage::WriteAck {
                accepted: false,
                ..
            }
        ),
        "NET-03: duplicate VdpfKey under a second write_id must be rejected"
    );

    // NET-03b: Filling MAX_PENDING_EPOCHS with old epochs 1..=4 before first seal must not lock out newer epoch 945.
    let mut ep2_proof = None;
    for old_ep in 1u64..=4 {
        let (k0, k1) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
        let wid = [old_ep as u8; 16];
        if old_ep == 2 {
            let mut d0 = LockedEpochSlab::new(1usize << DEFAULT_DOMAIN_BITS);
            let (pi0, cw0) = k0.eval_and_prove_for_peer(0, d0.slots_mut()).unwrap();
            ep2_proof = Some((wid, pi0, cw0));
        }
        let _ = h1
            .dispatch_wire(QuorumWireMessage::SubmitWrite {
                epoch: old_ep,
                write_id: wid,
                key: k1,
            })
            .await;
    }
    let (_, k_fresh) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let r_fresh = h1
        .dispatch_wire(QuorumWireMessage::SubmitWrite {
            epoch: 945,
            write_id: [0xF5; 16],
            key: k_fresh,
        })
        .await
        .unwrap();
    assert!(
        matches!(
            r_fresh.0,
            QuorumWireMessage::WriteAck { accepted: true, .. }
        ),
        "NET-03: newer epoch must evict stale pre-first-seal pending epoch"
    );

    // NET-03/NET-05 eviction race: pending_writes now holds {2, 3, 4, 945} (oldest = 2).
    // While epoch 2 is actively sealing, a write for epoch 946 must evict epoch 3 (NOT epoch 2),
    // and epoch 2's pending key must remain intact for SealReconcile.
    {
        let ep2_proofs = vec![ep2_proof.unwrap()];
        let (p0_sec, _) = h0.transport_sec_and_pub().await;
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        let fs0 = [0x22u8; 32];
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch: 2,
                write_set_hash: hash_write_set(2, &ep2_proofs),
                fill_seed_commit: commit_fill_seed(2, &fs0),
                write_count: 1,
            },
            256,
        )
        .await
        .unwrap();
        assert!(matches!(
            conn.recv::<QuorumSealMessage>().await.unwrap(),
            QuorumSealMessage::SealCommitResp { accepted: true, .. }
        ));

        let (_, k_newer) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
        let newer_resp = h1
            .dispatch_wire(QuorumWireMessage::SubmitWrite {
                epoch: 946,
                write_id: [0xF6; 16],
                key: k_newer,
            })
            .await
            .unwrap();
        assert!(
            matches!(
                newer_resp.0,
                QuorumWireMessage::WriteAck { accepted: true, .. }
            ),
            "NET-03: newer epoch must evict oldest non-sealing epoch (3) without failing"
        );

        // Epoch 2 must NOT have been evicted: SealReconcile must succeed with epoch 2's key intact.
        conn.send_padded(
            &QuorumSealMessage::SealReconcile {
                epoch: 2,
                peer0_proofs: ep2_proofs,
                fill_seed_0: fs0,
            },
            SEAL_RECONCILE_FRAME,
        )
        .await
        .unwrap();
        assert!(
            matches!(
                conn.recv::<QuorumSealMessage>().await.unwrap(),
                QuorumSealMessage::SealReconcileResp { accepted: true, .. }
            ),
            "NET-03/NET-05: actively sealing oldest epoch must NEVER be evicted mid-seal"
        );
    }

    // NET-05: Once Peer 1 enters SealCommit for epoch 947, late SubmitWrite(947) must return accepted=false.
    {
        let (p0_sec, _) = h0.transport_sec_and_pub().await;
        let mut conn = NoiseStream::connect_mutual(
            &h1.seal_local_addr().to_string(),
            &p0_sec,
            &pair.peer1_pubkey,
            None,
            None,
            quorum_seal_max_frame(DEFAULT_DOMAIN_BITS).unwrap(),
        )
        .await
        .unwrap();
        conn.send_padded(
            &QuorumSealMessage::SealCommit {
                epoch: 947,
                write_set_hash: hash_write_set(947, &[]),
                fill_seed_commit: commit_fill_seed(947, &[0x11; 32]),
                write_count: 0,
            },
            256,
        )
        .await
        .unwrap();
        assert!(matches!(
            conn.recv::<QuorumSealMessage>().await.unwrap(),
            QuorumSealMessage::SealCommitResp { accepted: true, .. }
        ));
        let (_, k_late) = VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
        let late_resp = h1
            .dispatch_wire(QuorumWireMessage::SubmitWrite {
                epoch: 947,
                write_id: [0xFA; 16],
                key: k_late,
            })
            .await
            .unwrap();
        assert!(
            matches!(
                late_resp.0,
                QuorumWireMessage::WriteAck {
                    accepted: false,
                    ..
                }
            ),
            "NET-05: late write during active sealing must fail closed instead of being silently dropped"
        );
    }

    // NET-04: Partition/clock jump >= 2 * retention_epochs must NOT permanently brick sealing.
    {
        let ep_ov = Arc::new(std::sync::atomic::AtomicU64::new(100));
        let p1_r = QuorumPeerServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            1,
            String::new(),
            500,
            DEFAULT_DOMAIN_BITS,
            4,
        )
        .await
        .unwrap();
        let p0_r = QuorumPeerServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            0,
            String::new(),
            500,
            DEFAULT_DOMAIN_BITS,
            4,
        )
        .await
        .unwrap();
        p0_r.set_partner_peer(p1_r.seal_local_addr().to_string(), p1_r.transport_pub())
            .await
            .unwrap();
        p1_r.set_partner_peer(p0_r.seal_local_addr().to_string(), p0_r.transport_pub())
            .await
            .unwrap();
        p0_r.set_epoch_override(Some(ep_ov.clone())).await;
        p1_r.set_epoch_override(Some(ep_ov.clone())).await;
        let h0_r = p0_r.handle();
        let s1 = shut_rx.clone();
        tokio::spawn(async move {
            let _ = p1_r.run(false, s1).await;
        });
        let s0 = shut_rx.clone();
        tokio::spawn(async move {
            let _ = p0_r.run(false, s0).await;
        });
        h0_r.seal_epoch(100).await.unwrap();
        // Jump forward by 15 epochs (> 2 * retention_epochs = 8) and catch up inside [112..=115].
        ep_ov.store(115, std::sync::atomic::Ordering::Relaxed);
        for ep in 112..=115 {
            h0_r.seal_epoch(ep)
                .await
                .expect("NET-04: live-window catch-up after >= 2*retention outage must succeed");
        }
    }

    // M-02: Per-IP PIR rate limiter throttles bursts past 512 batches.
    let ip: std::net::IpAddr = "198.51.100.77".parse().unwrap();
    let num_slots = 1usize << DEFAULT_DOMAIN_BITS;
    let mut throttled = false;
    for _ in 0..520 {
        let masks: Vec<PirMask> = (0..FIXED_PIR_BATCH_SIZE)
            .map(|_| PirQueryPair::generate_chaff(num_slots).unwrap().0)
            .collect();
        if h0
            .dispatch_wire_for_peer(
                Some(ip),
                QuorumWireMessage::QueryPirBatch { epoch: 1, masks },
            )
            .await
            .is_none()
        {
            throttled = true;
            break;
        }
    }
    assert!(throttled, "M-02: PIR rate limiter must throttle bursts");

    // L-01: Debug formatting redacts secret PIR masks and seal material.
    let wire_dbg = format!(
        "{:?}",
        QuorumWireMessage::QueryPirBatch {
            epoch: 1,
            masks: vec![PirMask::from_bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]); 4],
        }
    );
    assert!(wire_dbg.contains("[REDACTED]") && !wire_dbg.contains("222"));
    let seal_dbg = format!(
        "{:?}",
        QuorumSealMessage::SealReconcile {
            epoch: 1,
            peer0_proofs: vec![],
            fill_seed_0: [0xAB; 32],
        }
    );
    assert!(seal_dbg.contains("[REDACTED]") && !seal_dbg.contains("171"));

    // L-05: Persisted transport key file with world-readable permissions (0644) must be rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_key = temp_path("l05_bad_perm", "key");
        let mut sk = [0u8; 32];
        OsRng.fill_bytes(&mut sk);
        std::fs::write(&bad_key, sk).unwrap();
        std::fs::set_permissions(&bad_key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bind_res = QuorumPeerServer::bind_with_key_file(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            0,
            String::new(),
            None,
            500,
            DEFAULT_DOMAIN_BITS,
            8,
            Some(&bad_key),
        )
        .await;
        assert!(
            bind_res.is_err(),
            "L-05: 0644 transport key file must be rejected"
        );
        let _ = std::fs::remove_file(&bad_key);
    }

    let _ = shut_tx.send(true);
}
