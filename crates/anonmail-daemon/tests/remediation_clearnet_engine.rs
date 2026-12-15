use anonmail_crypto::{
    pir::{PirQueryPair, FIXED_PIR_BATCH_SIZE},
    pq_ratchet::{
        derive_intro_slot_material, BilateralRatchet, PendingContactInvite, PQ_REKEY_EPOCH_INTERVAL,
    },
    purb::open_purb_chunk,
    DEFAULT_DOMAIN_BITS, PURB_LEN,
};
use anonmail_daemon::{
    clearnet::{
        decode_chunked_http, fetch_clearnet_beacon, http_exchange, http_exchange_with_options,
        is_blocked_outbound_ip, is_loopback_authority, parse_clearnet_recipient,
        quorum_rpc_exchange, MAX_HTTP_RESP_BYTES,
    },
    engine::{
        send_control_request, AttachmentDto, ClearnetConfig, ControlFileInfo, ControlRequest,
        ControlResponse, DaemonConfig, DaemonEngine, QuorumPairConfig, MAX_QUARANTINED_INTROS,
    },
    quorum_server::{QuorumPeerHandle, QuorumPeerServer, QuorumWireMessage},
    wire::{client_pir_req_frame, WireDirection, WireTapObserver},
};
use anonmail_vault::{
    DeniableVault, DraftMessageInput, KdfPreset, SentMessageInput, VaultMessageBody,
    MIN_BLOCKS_PER_PARTITION,
};
use rand_core::{OsRng, RngCore};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

fn temp_path(name: &str, ext: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("anonmail_ce_{name}_{nanos}.{ext}"))
}

fn extract_csrf_token(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let start = html.find(marker).expect("csrf_token present") + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

async fn start_quorum_pair(
    shut: &watch::Receiver<bool>,
) -> (QuorumPairConfig, QuorumPeerHandle, QuorumPeerHandle) {
    let p1 = QuorumPeerServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        1,
        String::new(),
        500,
        DEFAULT_DOMAIN_BITS,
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
        DEFAULT_DOMAIN_BITS,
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

#[tokio::test]
async fn finding_07_poc_f_dn_04_http_quorum_no_tofu_no_401_swap_and_replay_rejected() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let vp = temp_path("f07_alice", "vault");
    DeniableVault::init(
        &vp,
        "decoy",
        "real",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vp, "real", KdfPreset::FastTest).unwrap();

    let mut cfg = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg.epoch_ms = 500;
    cfg.clearnet = Some(ClearnetConfig {
        handle: "alice".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: Some(h0.clone()),
        epoch_override: Some(Arc::new(AtomicU64::new(100))),
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });
    let mut alice = DaemonEngine::new(vault, cfg, None).await.unwrap();
    let gw_addr = alice.clearnet_local_addr().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    let quorum_http_url = format!("http://{gw_addr}/nmep/v1/quorum");

    // 1. GET /nmep/v1/quorum TOFU key-fetch endpoint must be completely removed (404).
    let (st_get, _, _) =
        http_exchange_with_options(&quorum_http_url, "GET", None, &[], None, &[], true)
            .await
            .unwrap();
    assert_eq!(
        st_get, 404,
        "GET /nmep/v1/quorum TOFU endpoint must not exist"
    );

    // 2. Rogue server returning 401 on POST must trigger ZERO GET refreshes and ZERO retry POSTs.
    let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    let gets = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let g_c = gets.clone();
    let p_c = posts.clone();
    let rogue_task = tokio::spawn(async move {
        let (mut sock, _) = rogue_listener.accept().await.unwrap();
        let mut buf = [0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        if req.starts_with("GET ") {
            g_c.fetch_add(1, Ordering::SeqCst);
        } else if req.starts_with("POST ") {
            p_c.fetch_add(1, Ordering::SeqCst);
        }
        sock.write_all(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    });

    let (k0, _) = anonmail_crypto::vdpf::VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let rogue_url = format!("http://{rogue_addr}/nmep/v1/quorum");
    let rpc_err = quorum_rpc_exchange(
        &rogue_url,
        &pair.peer0_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch: 100,
            write_id: [0x11u8; 16],
            key: k0,
        },
        4608,
        None,
        None,
        None,
    )
    .await;
    assert!(rpc_err.is_err());
    rogue_task.await.unwrap();
    assert_eq!(
        gets.load(Ordering::SeqCst),
        0,
        "must never issue GET on 401"
    );
    assert_eq!(
        posts.load(Ordering::SeqCst),
        1,
        "must never retry POST on 401"
    );

    // 3. Replaying an exact captured valid POST /nmep/v1/quorum body must return 409 Conflict!
    let capture_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let capture_addr = capture_listener.local_addr().unwrap();
    let captured_body: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured_body.clone();
    let cap_task = tokio::spawn(async move {
        let (mut cli, _) = capture_listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            let n = cli.read(&mut tmp).await.unwrap();
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let hdrs = String::from_utf8_lossy(&raw[..hdr_end]);
        let cl: usize = hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap();
        let mut body = raw[hdr_end + 4..].to_vec();
        while body.len() < cl {
            let n = cli.read(&mut tmp).await.unwrap();
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
        *cap_clone.lock().unwrap() = body.clone();

        // Forward verbatim to real gateway and relay response back.
        let (st, _, resp_b) = http_exchange_with_options(
            &format!("http://{gw_addr}/nmep/v1/quorum"),
            "POST",
            Some("application/octet-stream"),
            &body,
            None,
            &[],
            true,
        )
        .await
        .unwrap();
        assert_eq!(st, 200);
        let resp_hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_b.len()
        );
        cli.write_all(resp_hdr.as_bytes()).await.unwrap();
        cli.write_all(&resp_b).await.unwrap();
    });

    let (k_live, _) = anonmail_crypto::vdpf::VdpfKey::generate_chaff(DEFAULT_DOMAIN_BITS).unwrap();
    let ok_resp = quorum_rpc_exchange(
        &format!("http://{capture_addr}/nmep/v1/quorum"),
        &pair.peer0_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch: 100,
            write_id: [0x22u8; 16],
            key: k_live,
        },
        4608,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        ok_resp,
        QuorumWireMessage::WriteAck { accepted: true, .. }
    ));
    cap_task.await.unwrap();

    // Replay the exact captured POST body -> server must reject with 409 Conflict!
    let replayed = captured_body.lock().unwrap().clone();
    let (st_replay, _, _) = http_exchange_with_options(
        &quorum_http_url,
        "POST",
        Some("application/octet-stream"),
        &replayed,
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_replay, 409, "replayed HTTP quorum POST must be rejected");

    // 4. Low-order [0u8; 32] client pubkey on POST /nmep/v1/quorum must fail with 403.
    let mut low_order_body = replayed.clone();
    low_order_body[0..32].fill(0);
    let (st_low, _, _) = http_exchange_with_options(
        &quorum_http_url,
        "POST",
        Some("application/octet-stream"),
        &low_order_body,
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_low, 403);

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&vp);
}

#[tokio::test]
async fn finding_13_multi_quorum_n_of_n_xor_secret_sharing() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair_a, a0, _a1) = start_quorum_pair(&shut_rx).await;
    let (pair_b, b0, _b1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("f13_alice", "vault");
    let bob_vp = temp_path("f13_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "decoy",
            "real",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice_v = DeniableVault::open(&alice_vp, "real", KdfPreset::FastTest).unwrap();
    let bob_v = DeniableVault::open(&bob_vp, "real", KdfPreset::FastTest).unwrap();

    let mut cfg_a = DaemonConfig::safe_defaults(vec![pair_a.clone(), pair_b.clone()]);
    cfg_a.epoch_ms = 500;
    let alice = DaemonEngine::new(alice_v, cfg_a, None).await.unwrap();

    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair_a.clone(), pair_b.clone()]);
    cfg_b.epoch_ms = 500;
    let bob = DaemonEngine::new(bob_v, cfg_b, None).await.unwrap();

    let uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri,
        })
        .await,
        ControlResponse::OkUnit
    ));

    bob.tick_epoch(100, 99).await.unwrap();
    a0.seal_epoch(100).await.unwrap();
    b0.seal_epoch(100).await.unwrap();
    alice.tick_epoch(101, 100).await.unwrap();
    a0.seal_epoch(101).await.unwrap();
    b0.seal_epoch(101).await.unwrap();

    // Bob sends secret message at epoch 102 across Pair A + Pair B.
    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: "alice".into(),
            subject: "Secret Shared".into(),
            body: "Requires both quorum pairs to reconstruct".into(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { .. }
    ));

    bob.tick_epoch(102, 101).await.unwrap();
    alice.tick_epoch(102, 101).await.unwrap();
    a0.seal_epoch(102).await.unwrap();
    b0.seal_epoch(102).await.unwrap();

    // Query EVERY slot on Pair A and Pair B for epoch 102 and confirm NO single pair holds the plaintext PURB
    // and NO identical 4096-byte slot appears on both Pair A and Pair B!
    let num_slots = 1usize << DEFAULT_DOMAIN_BITS;
    let frame_cap = client_pir_req_frame(DEFAULT_DOMAIN_BITS).unwrap();
    let mut pair_a_slots = Vec::new();
    let mut pair_b_slots = Vec::new();
    for base in (0..num_slots).step_by(FIXED_PIR_BATCH_SIZE) {
        let mut q0 = Vec::new();
        let mut q1 = Vec::new();
        for off in 0..FIXED_PIR_BATCH_SIZE {
            let (m0, m1) = PirQueryPair::generate(base + off, num_slots).unwrap();
            q0.push(m0);
            q1.push(m1);
        }
        let ra0 = quorum_rpc_exchange(
            &pair_a.peer0_addr,
            &pair_a.peer0_pubkey,
            &QuorumWireMessage::QueryPirBatch {
                epoch: 102,
                masks: q0.clone(),
            },
            frame_cap,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let ra1 = quorum_rpc_exchange(
            &pair_a.peer1_addr,
            &pair_a.peer1_pubkey,
            &QuorumWireMessage::QueryPirBatch {
                epoch: 102,
                masks: q1.clone(),
            },
            frame_cap,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        if let (
            QuorumWireMessage::PirBatchResponse { responses: r0, .. },
            QuorumWireMessage::PirBatchResponse { responses: r1, .. },
        ) = (ra0, ra1)
        {
            for i in 0..FIXED_PIR_BATCH_SIZE {
                let mut slot = [0u8; PURB_LEN];
                for j in 0..PURB_LEN {
                    slot[j] = r0[i][j] ^ r1[i][j];
                }
                pair_a_slots.push(slot);
            }
        }

        let rb0 = quorum_rpc_exchange(
            &pair_b.peer0_addr,
            &pair_b.peer0_pubkey,
            &QuorumWireMessage::QueryPirBatch {
                epoch: 102,
                masks: q0,
            },
            frame_cap,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let rb1 = quorum_rpc_exchange(
            &pair_b.peer1_addr,
            &pair_b.peer1_pubkey,
            &QuorumWireMessage::QueryPirBatch {
                epoch: 102,
                masks: q1,
            },
            frame_cap,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        if let (
            QuorumWireMessage::PirBatchResponse { responses: r0, .. },
            QuorumWireMessage::PirBatchResponse { responses: r1, .. },
        ) = (rb0, rb1)
        {
            for i in 0..FIXED_PIR_BATCH_SIZE {
                let mut slot = [0u8; PURB_LEN];
                for j in 0..PURB_LEN {
                    slot[j] = r0[i][j] ^ r1[i][j];
                }
                pair_b_slots.push(slot);
            }
        }
    }

    // No 4096-byte slot in Pair A may equal any slot in Pair B (proving no mirrored PURB copies).
    for sa in &pair_a_slots {
        assert!(
            !pair_b_slots.contains(sa),
            "Pair A and Pair B must hold independent XOR shares, never identical mirrored ciphertexts"
        );
    }

    // Peek Alice's REAL epoch-102 receive keys before tick 103 consumes them, and prove:
    // (1) neither Pair A alone nor Pair B alone decrypts under the real key,
    // (2) only Pair A XOR Pair B decrypts the real PURB chunk.
    {
        // Copy locked vault file to an independent snapshot so flock prevents live double-open (VAULT-01).
        let alice_snap = temp_path("f13_alice_snap", "vault");
        std::fs::copy(&alice_vp, &alice_snap).unwrap();
        let v_check = DeniableVault::open(&alice_snap, "real", KdfPreset::FastTest).unwrap();
        let bob_contact = v_check.get_contact("bob").unwrap();
        let ratchet = match &bob_contact.state {
            anonmail_vault::ContactState::Active(r) => r,
            other => panic!("expected Active contact state for bob, got {other:?}"),
        };
        let cands = ratchet.peek_recv_for_epoch(102, 102, num_slots).unwrap();
        assert!(!cands.is_empty());
        let mut combined_opened = false;
        for cand in &cands {
            // Pair 0 and Pair 1 each derive independent secret slots from `pair_slot_key`.
            let slot_a = cand.derive_pair_slot(0, DEFAULT_DOMAIN_BITS).unwrap();
            let slot_b = cand.derive_pair_slot(1, DEFAULT_DOMAIN_BITS).unwrap();
            assert!(
                open_purb_chunk(&pair_a_slots[slot_a], &cand.purb_key, &cand.dv_mac_key, 102)
                    .is_err(),
                "Pair A share alone must never decrypt under Alice's real epoch-102 key"
            );
            assert!(
                open_purb_chunk(&pair_b_slots[slot_b], &cand.purb_key, &cand.dv_mac_key, 102)
                    .is_err(),
                "Pair B share alone must never decrypt under Alice's real epoch-102 key"
            );
            let mut xored = [0u8; PURB_LEN];
            for j in 0..PURB_LEN {
                xored[j] = pair_a_slots[slot_a][j] ^ pair_b_slots[slot_b][j];
            }
            if open_purb_chunk(&xored, &cand.purb_key, &cand.dv_mac_key, 102).is_ok() {
                combined_opened = true;
            }
        }
        assert!(
            combined_opened,
            "Pair A XOR Pair B must decrypt cleanly under Alice's real epoch-102 key"
        );
        drop(v_check);
        let _ = std::fs::remove_file(&alice_snap);
    }

    // Alice XORs both pairs during PIR tick 103 and recovers the exact message!
    alice.tick_epoch(103, 102).await.unwrap();
    let inbox = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "Secret Shared");

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn finding_14_poc_f_dn_11_constant_pir_frames_across_0_to_5_contacts_and_scheduled_beacon() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let vp = temp_path("f14_alice", "vault");
    DeniableVault::init(
        &vp,
        "decoy",
        "real",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vp, "real", KdfPreset::FastTest).unwrap();

    let tap_log: Arc<Mutex<Vec<(WireDirection, usize)>>> = Arc::new(Mutex::new(Vec::new()));
    let tap_clone = tap_log.clone();
    let tap: WireTapObserver = Arc::new(move |dir, len| {
        tap_clone.lock().unwrap().push((dir, len));
    });

    let mut cfg = DaemonConfig::safe_defaults(vec![pair]);
    cfg.epoch_ms = 500;
    cfg.pir_batches_per_epoch = 2;
    let alice = DaemonEngine::new(vault, cfg, Some(tap)).await.unwrap();

    let mut snapshots = Vec::new();
    for (epoch, target_contacts) in (200u64..).zip([0usize, 1, 2, 3, 5]) {
        let current = match alice.execute_control(ControlRequest::ListContacts).await {
            ControlResponse::OkContacts { contacts } => contacts.len(),
            other => panic!("unexpected contacts: {other:?}"),
        };
        for c in current..target_contacts {
            assert!(matches!(
                alice
                    .execute_control(ControlRequest::CreateInvite {
                        petname: format!("contact-{c}"),
                    })
                    .await,
                ControlResponse::OkInvite { .. }
            ));
        }

        h0.seal_epoch(epoch).await.unwrap();
        tap_log.lock().unwrap().clear();
        alice.tick_epoch(epoch + 1, epoch).await.unwrap();
        let mut frames = tap_log.lock().unwrap().clone();
        frames.sort_by_key(|(d, l)| (matches!(d, WireDirection::Recv), *l));
        snapshots.push((target_contacts, frames));
    }

    let baseline = &snapshots[0].1;
    for (count, frames) in &snapshots[1..] {
        assert_eq!(
            baseline, frames,
            "PIR + write frame counts/sizes for {count} contacts must exactly match 0 contacts"
        );
    }

    // Verify compose-time SendMail to a clearnet URL fires ZERO live HTTP GETs until epoch tick!
    let spy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spy_addr = spy_listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let spy_task = tokio::spawn(async move {
        if let Ok(Ok(_)) =
            tokio::time::timeout(std::time::Duration::from_millis(120), spy_listener.accept()).await
        {
            hits_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    assert!(matches!(
        alice
            .execute_control(ControlRequest::SendMail {
                to_petname: format!("http://{spy_addr}/u/target"),
                subject: "Scheduled Lookup".into(),
                body: "Must not leak lookup at compose time".into(),
                attachments: vec![],
                burn_after_read: false,
            })
            .await,
        ControlResponse::OkQueued { .. }
    ));
    spy_task.await.unwrap();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "SendMail must queue beacon resolution for epoch tick instead of fetching at compose time"
    );

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&vp);
}

#[tokio::test]
async fn finding_15_web_drop_csrf_origin_rate_limit_and_constant_rate_queue() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let vp = temp_path("f15_alice", "vault");
    DeniableVault::init(
        &vp,
        "decoy",
        "real",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vp, "real", KdfPreset::FastTest).unwrap();

    let mut cfg = DaemonConfig::safe_defaults(vec![pair]);
    cfg.epoch_ms = 500;
    cfg.clearnet = Some(ClearnetConfig {
        handle: "alice".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: None,
        epoch_override: Some(Arc::new(AtomicU64::new(300))),
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });
    let mut alice = DaemonEngine::new(vault, cfg, None).await.unwrap();
    let pub_url = alice.clearnet_public_url().unwrap();
    let drop_url = format!("{pub_url}/drop");
    let gw_handle = alice.clearnet_handle().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    let (st, _, html_b) = http_exchange_with_options(&pub_url, "GET", None, &[], None, &[], true)
        .await
        .unwrap();
    assert_eq!(st, 200);
    let csrf = extract_csrf_token(&String::from_utf8_lossy(&html_b));

    // 1. Missing CSRF token -> 403 Forbidden.
    let (st_no_csrf, _, _) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        b"subject=Hi&body=NoCsrf",
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_no_csrf, 403);

    // 2. Cross-site Sec-Fetch-Site or mismatched Origin -> 403 Forbidden.
    let form = format!("csrf_token={csrf}&subject=Hi&body=CrossOrigin");
    let (st_xsite, _, _) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        form.as_bytes(),
        None,
        &[("Sec-Fetch-Site", "cross-site")],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_xsite, 403);

    let (st_xorig, _, _) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        form.as_bytes(),
        None,
        &[("Origin", "https://evil.example")],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_xorig, 403);

    // 3. Oversized >16 KiB body -> 413 Payload Too Large.
    let huge = format!("csrf_token={csrf}&subject=Big&body={}", "A".repeat(20_000));
    let (st_big, _, _) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        huge.as_bytes(),
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_big, 413);

    // 4. Valid drop enqueues without synchronous future-epoch VDPF burst!
    let (st_ok, _, ok_b) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        form.as_bytes(),
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_ok, 200);
    let ok_html = String::from_utf8_lossy(&ok_b);
    assert!(ok_html.contains("[QUEUED]"));
    assert!(!ok_html.contains("epoch #"));
    assert_eq!(
        h0.subpoena_snapshot().await.pending_write_count,
        0,
        "POST /drop must queue rather than burst-writing future epochs synchronously"
    );
    assert_eq!(gw_handle.queued_drop_items().await, 1);

    // Reusing the same spent CSRF token must fail with 403!
    let (st_reuse, _, _) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        form.as_bytes(),
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_reuse, 403);

    // 5. Bursting past per-bucket rate limit triggers 429 Too Many Requests.
    let mut saw_429 = false;
    for i in 0..12 {
        let (_, _, page_b) =
            http_exchange_with_options(&pub_url, "GET", None, &[], None, &[], true)
                .await
                .unwrap();
        let tok = extract_csrf_token(&String::from_utf8_lossy(&page_b));
        let f = format!("csrf_token={tok}&subject=S{i}&body=B{i}");
        let (code, _, _) = http_exchange_with_options(
            &drop_url,
            "POST",
            Some("application/x-www-form-urlencoded"),
            f.as_bytes(),
            None,
            &[],
            true,
        )
        .await
        .unwrap();
        if code == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "web-drop endpoint must enforce rate limiting with 429"
    );

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&vp);
}

#[tokio::test]
async fn finding_17_clearnet_intro_quarantine_and_unique_contact_ids() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let vp = temp_path("f17_alice", "vault");
    DeniableVault::init(
        &vp,
        "decoy",
        "real",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vp, "real", KdfPreset::FastTest).unwrap();

    let mut cfg = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg.epoch_ms = 500;
    cfg.pir_batches_per_epoch = 4;
    cfg.clearnet = Some(ClearnetConfig {
        handle: "alice".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: None,
        epoch_override: Some(Arc::new(AtomicU64::new(400))),
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });
    let mut alice = DaemonEngine::new(vault, cfg, None).await.unwrap();
    let gw_handle = alice.clearnet_handle().unwrap();
    let beacon = gw_handle.current_beacon().await;
    alice.spawn_airlock_and_control(shut_rx.clone());

    let bundle = PendingContactInvite::parse_invite_uri(&beacon.invite_uri).unwrap();
    let num_slots = 1usize << DEFAULT_DOMAIN_BITS;

    // Flood 36 distinct unauthenticated clearnet intros across epochs (1 per epoch to avoid slot collision).
    for offset in 0u64..36 {
        let ep = 400 + offset;
        let accepted = BilateralRatchet::accept_invite_with_alias(
            &beacon.invite_uri,
            ep,
            num_slots,
            "spammer",
        )
        .unwrap();
        let intro_mat = derive_intro_slot_material(&bundle.intro_seed, ep, num_slots).unwrap();
        let idx0 = intro_mat
            .slots
            .iter()
            .position(|&s| s == accepted.intro_slot_primary)
            .unwrap();
        let slot = intro_mat.slots[idx0];
        let (k0, k1) = anonmail_crypto::vdpf::VdpfKey::generate_write(
            slot,
            DEFAULT_DOMAIN_BITS,
            &accepted.intro_purb,
        )
        .unwrap();
        let mut wid = [0u8; 16];
        OsRng.fill_bytes(&mut wid);
        let _ = quorum_rpc_exchange(
            &pair.peer0_addr,
            &pair.peer0_pubkey,
            &QuorumWireMessage::SubmitWrite {
                epoch: ep,
                write_id: wid,
                key: k0,
            },
            4608,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let _ = quorum_rpc_exchange(
            &pair.peer1_addr,
            &pair.peer1_pubkey,
            &QuorumWireMessage::SubmitWrite {
                epoch: ep,
                write_id: wid,
                key: k1,
            },
            4608,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        h0.seal_epoch(ep).await.unwrap();
        alice.tick_epoch(ep + 1, ep).await.unwrap();
    }

    // PartitionIndex must still have 0 contacts (no IndexOverflow brick!) and quarantine capped at 32!
    let status = alice.status().unwrap();
    assert_eq!(
        status.contact_count, 0,
        "unauthenticated beacon intros must remain quarantined outside PartitionIndex"
    );
    assert_eq!(status.quarantined_intro_count, MAX_QUARANTINED_INTROS);

    // Approving two intros with the exact same alias must yield distinct contacts (never overwriting!).
    let intros = match alice
        .execute_control(ControlRequest::ListQuarantinedIntros)
        .await
    {
        ControlResponse::OkQuarantinedIntros { intros } => intros,
        other => panic!("unexpected quarantine list: {other:?}"),
    };
    let name1 = match alice
        .execute_control(ControlRequest::ApproveQuarantinedIntro {
            intro_id_hex: intros[0].intro_id_hex.clone(),
            override_petname: None,
        })
        .await
    {
        ControlResponse::OkApprovedContact { petname, .. } => petname,
        other => panic!("unexpected approve 1: {other:?}"),
    };
    let name2 = match alice
        .execute_control(ControlRequest::ApproveQuarantinedIntro {
            intro_id_hex: intros[1].intro_id_hex.clone(),
            override_petname: None,
        })
        .await
    {
        ControlResponse::OkApprovedContact { petname, .. } => petname,
        other => panic!("unexpected approve 2: {other:?}"),
    };
    assert_eq!(name1, "spammer");
    assert_ne!(name1, name2);
    assert!(
        name2.starts_with("spammer-") && name2.len() >= "spammer-".len() + 16,
        "collision suffix must carry at least 64 bits (16 hex chars), got {name2}"
    );
    assert_eq!(alice.status().unwrap().contact_count, 2);

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&vp);
}

#[tokio::test]
async fn finding_18_poc_f_dn_13_crlf_ssrf_loopback_127_domain_and_chunked_overflow() {
    // 1. CRLF smuggling via email alias or URL must be rejected.
    assert!(parse_clearnet_recipient(
        "alice@127.0.0.1:6379/ HTTP/1.1\r\nX-Injected-Header: evil\r\n\r\n"
    )
    .is_none());
    assert!(http_exchange(
        "http://127.0.0.1:8080/u/alice HTTP/1.1\r\nX-Injected: yes",
        "GET",
        None,
        &[],
        None,
    )
    .await
    .is_err());

    // 2. Domain starting with "127." must NOT be downgraded to plaintext http://, and [::1] IS loopback.
    let parsed_127_domain = parse_clearnet_recipient("alice@127.attacker.example").unwrap();
    assert!(
        parsed_127_domain.public_url.starts_with("https://"),
        "127.attacker.example must use https://, got {}",
        parsed_127_domain.public_url
    );
    assert!(!is_loopback_authority("127.attacker.example"));
    assert!(is_loopback_authority("[::1]:8080"));

    // 3. SSRF blocking covers loopback (when allow_loopback=false), RFC1918, IMDS, fe80::, fc00::, 0.0.0.0.
    for blocked in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "fe80::1",
        "fc00::1",
        "0.0.0.0",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(
            is_blocked_outbound_ip(ip, false),
            "{blocked} must be blocked on outbound clearnet fetches"
        );
    }
    assert!(
        fetch_clearnet_beacon("http://127.0.0.1:8080/.well-known/nmep/alice", None)
            .await
            .is_err()
    );
    assert!(
        fetch_clearnet_beacon("http://169.254.169.254/latest/meta-data/", None)
            .await
            .is_err()
    );

    // 4. decode_chunked_http must return Err cleanly on 0xffffffffffffffff without panicking!
    let res = decode_chunked_http(b"ffffffffffffffff\r\nA", MAX_HTTP_RESP_BYTES);
    assert!(
        res.is_err(),
        "chunked overflow must return Err, never panic"
    );
}

#[tokio::test]
async fn finding_21_23_26_imap_peek_burn_inbound_airlock_and_deniable_outer_open() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    // 1. Opening an Outer decoy vault with ClearnetConfig (persist_beacon=false) mutates ZERO bytes on disk.
    let decoy_vp = temp_path("f26_decoy", "vault");
    DeniableVault::init(
        &decoy_vp,
        "decoy-pass",
        "real-pass",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let before_bytes = std::fs::read(&decoy_vp).unwrap();
    let outer_v = DeniableVault::open(&decoy_vp, "decoy-pass", KdfPreset::FastTest).unwrap();
    let mut decoy_cfg = DaemonConfig::safe_defaults(vec![pair.clone()]);
    decoy_cfg.clearnet = Some(ClearnetConfig {
        handle: "decoy".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: None,
        epoch_override: None,
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });
    let decoy_daemon = DaemonEngine::new(outer_v, decoy_cfg, None).await.unwrap();
    assert_eq!(
        decoy_daemon.status().unwrap().active_partition,
        "Unlocked Vault"
    );
    let after_bytes = std::fs::read(&decoy_vp).unwrap();
    assert_eq!(
        before_bytes, after_bytes,
        "opening Outer vault must not write HandleBeaconRecord to disk"
    );

    // 2. Inbound airlock sanitizes CRLF header injection in wire envelopes, and IMAP SELECT FETCH burns burn_after_read.
    let alice_vp = temp_path("f23_alice", "vault");
    let bob_vp = temp_path("f23_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice_v = DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap();
    let bob_v = DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap();

    let mut cfg_a = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg_a.epoch_ms = 500;
    let alice = DaemonEngine::new(alice_v, cfg_a, None).await.unwrap();

    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair]);
    cfg_b.epoch_ms = 500;
    cfg_b.imap_bind = Some("127.0.0.1:0".parse().unwrap());
    let mut bob = DaemonEngine::new(bob_v, cfg_b, None).await.unwrap();
    let bob_imap = bob.imap_local_addr().unwrap();
    let bob_imap_tok = bob.imap_auth_token().unwrap();
    bob.spawn_airlock_and_control(shut_rx.clone());

    let uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri,
        })
        .await,
        ControlResponse::OkUnit
    ));
    bob.tick_epoch(100, 99).await.unwrap();
    h0.seal_epoch(100).await.unwrap();
    alice.tick_epoch(101, 100).await.unwrap();
    h0.seal_epoch(101).await.unwrap();

    // Send a burn-after-read email with CRLF header injection attempt in subject.
    assert!(matches!(
        alice
            .execute_control(ControlRequest::SendMail {
                to_petname: "bob".into(),
                subject: "Alert\r\nContent-Type: text/html\r\n\r\n<img src=x>".into(),
                body: "One-time secret body".into(),
                attachments: vec![],
                burn_after_read: true,
            })
            .await,
        ControlResponse::OkQueued { .. }
    ));
    alice.tick_epoch(102, 101).await.unwrap();
    h0.seal_epoch(102).await.unwrap();
    bob.tick_epoch(103, 102).await.unwrap();

    let bob_inbox = match bob.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(bob_inbox.len(), 1);
    // Burn-after-read suppresses plaintext subject_preview in index listings (L-08).
    assert!(
        bob_inbox[0].subject.is_empty(),
        "burn-after-read messages must suppress subject_preview in index"
    );

    // Non-peek IMAP SELECT + FETCH 1 (BODY[]) must return CRLF-sanitized subject and trigger burn_after_read erasure!
    let mut imap = TcpStream::connect(&bob_imap).await.unwrap();
    let mut buf = [0u8; 4096];
    let _ = imap.read(&mut buf).await.unwrap();
    imap.write_all(
        format!("A1 LOGIN bob {bob_imap_tok}\r\nA2 SELECT INBOX\r\nA3 FETCH 1 (BODY[])\r\nA4 LOGOUT\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let n_imap = imap.read(&mut buf).await.unwrap_or(0);
    let imap_body = String::from_utf8_lossy(&buf[..n_imap]);
    assert!(
        !imap_body.contains("\r\nContent-Type: text/html\r\n\r\n<img"),
        "inbound airlock must strip CRLF header injection from subject"
    );

    let inbox_after = match bob.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox after imap burn: {other:?}"),
    };
    assert!(
        inbox_after.is_empty(),
        "non-PEEK IMAP SELECT FETCH must burn burn_after_read message"
    );

    let _ = shut_tx.send(true);
    for p in [&decoy_vp, &alice_vp, &bob_vp] {
        let _ = std::fs::remove_file(p);
    }
}

#[tokio::test]
async fn finding_40_ctl_unix_socket_0600_ct_token_64k_cap_and_non_loopback_reject() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, _h0, _h1) = start_quorum_pair(&shut_rx).await;

    let ctl_dir = temp_path("f40_ctldir", "d");
    let ctl_file = ctl_dir.join("daemon.ctl");
    let vp = temp_path("f40_vault", "vault");
    DeniableVault::init(
        &vp,
        "d",
        "r",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vp, "r", KdfPreset::FastTest).unwrap();

    let mut cfg = DaemonConfig::safe_defaults(vec![pair]);
    cfg.control_file = Some(ctl_file.clone());
    let mut daemon = DaemonEngine::new(vault, cfg, None).await.unwrap();
    daemon.spawn_airlock_and_control(shut_rx.clone());

    #[cfg(unix)]
    {
        use anonmail_daemon::engine::MAX_CONTROL_LINE_BYTES;
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&ctl_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "control dir must have 0700 permissions");
        let ctl_mode = std::fs::metadata(&ctl_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(ctl_mode, 0o600, ".ctl file must have 0600 permissions");
        let ctl_info: ControlFileInfo =
            serde_json::from_str(&std::fs::read_to_string(&ctl_file).unwrap()).unwrap();
        let sock_str = ctl_info
            .addr
            .strip_prefix("unix://")
            .expect("unix socket address in .ctl");
        let sock_path = PathBuf::from(sock_str);
        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            sock_mode, 0o600,
            "unix control socket must have 0600 permissions"
        );

        // 1. Valid request over Unix socket succeeds.
        let resp = send_control_request(&ctl_file, ControlRequest::Status)
            .await
            .unwrap();
        assert!(matches!(resp, ControlResponse::OkStatus { .. }));

        // 2. Wrong token fails and closes connection on first failure.
        let mut s = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        s.write_all(b"{\"token\":\"wrong\",\"req\":{\"op\":\"Status\"}}\n")
            .await
            .unwrap();
        let mut resp_buf = [0u8; 512];
        let n = s.read(&mut resp_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_buf[..n]).contains("invalid control token"));
        let n2 = s.read(&mut resp_buf).await.unwrap();
        assert_eq!(
            n2, 0,
            "daemon must disconnect immediately on first failed control auth"
        );

        // 3. Request exceeding 8 MiB control line cap is rejected and closed cleanly.
        let mut s_big = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        let giant = format!("{}\n", "A".repeat(MAX_CONTROL_LINE_BYTES + 128));
        let _ = s_big.write_all(giant.as_bytes()).await;
        let mut err_buf = [0u8; 512];
        let nb = s_big.read(&mut err_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&err_buf[..nb]).contains("8 MiB"));
    }

    // 4. Tampered .ctl pointing at a non-loopback IP (even with 0600 mode) must be refused by send_control_request.
    let fake_ctl = temp_path("f40_fake", "ctl");
    let bad_info = ControlFileInfo {
        addr: "8.8.8.8:9999".into(),
        token: "secret-token".into(),
    };
    std::fs::write(&fake_ctl, serde_json::to_string(&bad_info).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 0644 .ctl must also be refused before connecting.
        std::fs::set_permissions(&fake_ctl, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(send_control_request(&fake_ctl, ControlRequest::Status)
            .await
            .is_err());
        std::fs::set_permissions(&fake_ctl, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bad_res = send_control_request(&fake_ctl, ControlRequest::Status).await;
    assert!(
        bad_res.is_err(),
        "send_control_request must refuse non-loopback target in .ctl"
    );

    drop(daemon);
    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&fake_ctl);
    let _ = std::fs::remove_dir_all(&ctl_dir);
    let _ = std::fs::remove_file(&vp);
}

#[tokio::test]
async fn finding_43_write_ack_rejected_retains_outbound_queue_and_partial_seal_no_skip() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair_a, a0, _a1) = start_quorum_pair(&shut_rx).await;
    let (pair_b, b0, _b1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("f43_alice", "vault");
    let bob_vp = temp_path("f43_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice_v = DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap();
    let bob_v = DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap();

    let mut cfg_a = DaemonConfig::safe_defaults(vec![pair_a.clone(), pair_b.clone()]);
    cfg_a.epoch_ms = 500;
    let alice = DaemonEngine::new(alice_v, cfg_a, None).await.unwrap();

    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair_a, pair_b]);
    cfg_b.epoch_ms = 500;
    let bob = DaemonEngine::new(bob_v, cfg_b, None).await.unwrap();

    let uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri,
        })
        .await,
        ControlResponse::OkUnit
    ));

    // Pre-seal epoch 100 on Pair A so Bob's write to epoch 100 gets WriteAck { accepted: false }!
    a0.seal_epoch(100).await.unwrap();
    bob.tick_epoch(100, 99).await.unwrap();
    assert_eq!(
        bob.status().unwrap().queued_outbound_chunks,
        1,
        "rejected WriteAck must retain outbound item in queue instead of dropping it"
    );

    // Retry at epoch 101 succeeds on both Pair A and Pair B!
    bob.tick_epoch(101, 100).await.unwrap();
    assert_eq!(bob.status().unwrap().queued_outbound_chunks, 0);

    // Partial seal: Pair A seals 101 first, Pair B is delayed until next tick -> Alice must NOT skip Pair B!
    a0.seal_epoch(101).await.unwrap();
    alice.tick_epoch(102, 101).await.unwrap();
    // Still pending because Pair B hasn't sealed 101 yet.
    let contacts_mid = match alice.execute_control(ControlRequest::ListContacts).await {
        ControlResponse::OkContacts { contacts } => contacts,
        other => panic!("unexpected contacts: {other:?}"),
    };
    assert_eq!(contacts_mid[0].status, "PENDING-INTRO");

    // Now Pair B seals 101 -> Alice's next tick completes the 2-of-2 XOR recombination!
    b0.seal_epoch(101).await.unwrap();
    alice.tick_epoch(103, 101).await.unwrap();
    let contacts_after = match alice.execute_control(ControlRequest::ListContacts).await {
        ControlResponse::OkContacts { contacts } => contacts,
        other => panic!("unexpected contacts: {other:?}"),
    };
    assert_eq!(
        contacts_after[0].status, "ACTIVE",
        "partial seal on one pair must not skip slower quorum pair"
    );

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn finding_44_http_smuggling_400_strict_csp_no_unsafe_inline_no_ua_no_ip_leak() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, _h0, _h1) = start_quorum_pair(&shut_rx).await;

    let vp = temp_path("f44_alice", "vault");
    DeniableVault::init(
        &vp,
        "d",
        "r",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vp, "r", KdfPreset::FastTest).unwrap();

    let mut cfg = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg.clearnet = Some(ClearnetConfig {
        handle: "alice".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: None,
        epoch_override: None,
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });
    let mut alice = DaemonEngine::new(vault, cfg, None).await.unwrap();
    let gw_addr = alice.clearnet_local_addr().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    // 1. Transfer-Encoding header -> 400 Bad Request.
    {
        let mut s = TcpStream::connect(gw_addr).await.unwrap();
        s.write_all(
            b"POST /u/alice/drop HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = [0u8; 512];
        let n = s.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 400"));
    }

    // 2. Duplicate Content-Length -> 400 Bad Request.
    {
        let mut s = TcpStream::connect(gw_addr).await.unwrap();
        s.write_all(
            b"POST /u/alice/drop HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
        )
        .await
        .unwrap();
        let mut resp = [0u8; 512];
        let n = s.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 400"));
    }

    // 3. Strict CSP without 'unsafe-inline', plus external /assets/theme.js and /assets/drop.css.
    let (st_page, hdrs, _) = http_exchange_with_options(
        &format!("http://{gw_addr}/u/alice"),
        "GET",
        None,
        &[],
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_page, 200);
    let hdr_low = hdrs.to_ascii_lowercase();
    assert!(hdr_low.contains("script-src 'self'"));
    assert!(hdr_low.contains("style-src 'self'"));
    assert!(hdr_low.contains("frame-ancestors 'none'"));
    assert!(!hdr_low.contains("'unsafe-inline'"));

    let (st_js, _, _) = http_exchange_with_options(
        &format!("http://{gw_addr}/assets/theme.js"),
        "GET",
        None,
        &[],
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_js, 200);

    // 4. /.well-known/nmep/alice must NOT auto-leak internal peer0_addr/peer1_addr.
    let (_, _, beacon_bytes) = http_exchange_with_options(
        &format!("http://{gw_addr}/.well-known/nmep/alice"),
        "GET",
        None,
        &[],
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    let beacon_text = String::from_utf8_lossy(&beacon_bytes);
    assert!(!beacon_text.contains(&pair.peer0_addr));
    assert!(!beacon_text.contains(&pair.peer1_addr));

    // 5. Outbound HTTP requests omit identifying User-Agent header.
    let ua_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ua_addr = ua_listener.local_addr().unwrap();
    let ua_task = tokio::spawn(async move {
        let (mut s, _) = ua_listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        req
    });
    let _ = http_exchange_with_options(
        &format!("http://{ua_addr}/probe"),
        "GET",
        None,
        &[],
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    let captured_req = ua_task.await.unwrap();
    assert!(
        !captured_req.to_ascii_lowercase().contains("user-agent:"),
        "outbound HTTP requests must not leak identifying User-Agent"
    );

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&vp);
}

#[tokio::test]
async fn finding_08_34_clearnet_beacon_rotates_and_preserves_grace_window() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let vp = temp_path("f08_rot", "vault");
    DeniableVault::init(
        &vp,
        "d",
        "r",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vp, "r", KdfPreset::FastTest).unwrap();

    let mut cfg = DaemonConfig::safe_defaults(vec![pair]);
    cfg.epoch_ms = 500;
    cfg.pir_batches_per_epoch = 4;
    cfg.clearnet = Some(ClearnetConfig {
        handle: "alice".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: None,
        epoch_override: Some(Arc::new(AtomicU64::new(100))),
        beacon_rotation_epochs: 10,
        persist_beacon: false,
    });
    let mut alice = DaemonEngine::new(vault, cfg, None).await.unwrap();
    let gw = alice.clearnet_handle().unwrap();
    let initial_beacon = gw.current_beacon().await;
    assert_eq!(initial_beacon.expires_epoch, 110);
    alice.spawn_airlock_and_control(shut_rx.clone());

    // Advance past rotation threshold (epoch 111 >= 100 + 10) -> beacon rotates to fresh keys.
    h0.seal_epoch(110).await.unwrap();
    alice.tick_epoch(111, 110).await.unwrap();
    let rotated_beacon = gw.current_beacon().await;
    assert_ne!(
        initial_beacon.invite_uri, rotated_beacon.invite_uri,
        "clearnet beacon must rotate ephemeral X25519 + ML-KEM keys on window boundary"
    );
    assert_eq!(rotated_beacon.expires_epoch, 121);

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&vp);
}

#[tokio::test]
async fn finding_27_accept_invite_routes_clearnet_fetch_via_daemon_socks5() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, _h0, _h1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("f27_alice", "vault");
    let bob_vp = temp_path("f27_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice_v = DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap();
    let bob_v = DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap();

    let mut cfg_a = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg_a.clearnet = Some(ClearnetConfig {
        handle: "alice".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: None,
        epoch_override: Some(Arc::new(AtomicU64::new(100))),
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });
    let mut alice = DaemonEngine::new(alice_v, cfg_a, None).await.unwrap();
    let alice_url = alice.clearnet_public_url().unwrap();
    let alice_gw_addr = alice.clearnet_local_addr().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    // Local mock SOCKS5 proxy verifies AcceptInvite routes clearnet beacon GET through socks5_proxy!
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let socks_used = Arc::new(AtomicUsize::new(0));
    let socks_used_c = socks_used.clone();
    let socks_task = tokio::spawn(async move {
        let (mut cli, _) = socks_listener.accept().await.unwrap();
        let mut greet = [0u8; 2];
        cli.read_exact(&mut greet).await.unwrap();
        let mut methods = vec![0u8; greet[1] as usize];
        cli.read_exact(&mut methods).await.unwrap();
        if methods.contains(&0x02) {
            // Handle RFC 1929 IsolateSOCKSAuth credentials sent by fetch_clearnet_beacon_verified.
            cli.write_all(&[0x05, 0x02]).await.unwrap();
            let mut ver_ulen = [0u8; 2];
            cli.read_exact(&mut ver_ulen).await.unwrap();
            let mut ubuf = vec![0u8; ver_ulen[1] as usize];
            cli.read_exact(&mut ubuf).await.unwrap();
            let mut plen = [0u8; 1];
            cli.read_exact(&mut plen).await.unwrap();
            let mut pbuf = vec![0u8; plen[0] as usize];
            cli.read_exact(&mut pbuf).await.unwrap();
            cli.write_all(&[0x01, 0x00]).await.unwrap();
        } else {
            cli.write_all(&[0x05, 0x00]).await.unwrap();
        }
        let mut req = [0u8; 4];
        cli.read_exact(&mut req).await.unwrap();
        assert_eq!(req[3], 0x01);
        let mut ip_port = [0u8; 6];
        cli.read_exact(&mut ip_port).await.unwrap();
        socks_used_c.fetch_add(1, Ordering::SeqCst);
        cli.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let mut upstream = TcpStream::connect(alice_gw_addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut cli, &mut upstream).await;
    });

    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair]);
    cfg_b.socks5_proxy = Some(socks_addr);
    cfg_b.allow_loopback_clearnet_for_tests = true;
    let bob = DaemonEngine::new(bob_v, cfg_b, None).await.unwrap();

    let resp = bob
        .execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri: alice_url,
        })
        .await;
    assert!(matches!(resp, ControlResponse::OkUnit));
    socks_task.await.unwrap();
    assert_eq!(
        socks_used.load(Ordering::SeqCst),
        1,
        "AcceptInvite must fetch clearnet beacons through daemon socks5_proxy"
    );

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn engcli_01_02_pq_rekey_reject_rollback_and_full_promotion() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("pq_rekey_alice", "vault");
    let bob_vp = temp_path("pq_rekey_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice_v = DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap();
    let bob_v = DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap();

    let alice = DaemonEngine::new(
        alice_v,
        DaemonConfig::safe_defaults(vec![pair.clone()]),
        None,
    )
    .await
    .unwrap();
    let bob = DaemonEngine::new(bob_v, DaemonConfig::safe_defaults(vec![pair]), None)
        .await
        .unwrap();

    // Establish authenticated session at epoch 100 (Alice = initiator via CreateInvite, Bob = responder).
    let (uri, tok) = match alice
        .execute_control(ControlRequest::CreateAuthenticatedInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkAuthenticatedInvite {
            uri,
            auth_token_hex,
        } => (uri, auth_token_hex),
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInviteWithToken {
            petname: "alice".into(),
            uri,
            auth_token_hex: Some(tok),
        })
        .await,
        ControlResponse::OkUnit
    ));
    bob.tick_epoch(100, 99).await.unwrap();
    h0.seal_epoch(100).await.unwrap();
    alice.tick_epoch(101, 100).await.unwrap();
    h0.seal_epoch(101).await.unwrap();

    let inspect_pq = |vp: &PathBuf, petname: &str| -> (u64, Option<u64>, bool) {
        let snap = temp_path("e01_snap", "vault");
        std::fs::copy(vp, &snap).unwrap();
        let v = DeniableVault::open(&snap, "r", KdfPreset::FastTest).unwrap();
        let out = v
            .contacts()
            .iter()
            .find(|c| c.petname == petname)
            .map(|c| match &c.state {
                anonmail_vault::ContactState::Active(r) => (
                    r.pq_generation(),
                    r.pending_pq_generation(),
                    r.has_staged_pq_send(),
                ),
                other => panic!("expected active contact, got {other:?}"),
            })
            .expect("contact must exist");
        let _ = std::fs::remove_file(&snap);
        out
    };

    // Advance quorum and both peers smoothly to the PQ rekey threshold (respecting quorum window).
    let rekey_ep = 100 + PQ_REKEY_EPOCH_INTERVAL;
    for ep in (130..rekey_ep).step_by(30) {
        h0.seal_epoch(ep).await.unwrap();
    }
    h0.seal_epoch(rekey_ep - 1).await.unwrap();
    // Advance both peers' constant-rate scan cursors cleanly through the skip window to rekey_ep - 1.
    for _ in 0..(anonmail_crypto::pq_ratchet::MAX_SKIP_EPOCHS as usize + 2) {
        alice.tick_epoch(rekey_ep - 1, rekey_ep - 1).await.unwrap();
        bob.tick_epoch(rekey_ep - 1, rekey_ep - 1).await.unwrap();
    }

    // Queue message from Alice (initiator) at rekey_ep; pre-seal rekey_ep so write is rejected (ENGCLI-01).
    assert!(matches!(
        alice
            .execute_control(ControlRequest::SendMail {
                to_petname: "bob".into(),
                subject: "Trigger PQ Rekey".into(),
                body: "Triggers initiator offer after WriteAck".into(),
                attachments: vec![],
                burn_after_read: false,
            })
            .await,
        ControlResponse::OkQueued { .. }
    ));
    h0.seal_epoch(rekey_ep).await.unwrap();
    alice.tick_epoch(rekey_ep, rekey_ep - 1).await.unwrap();
    // Rejected WriteAck must NOT enqueue an orphaned PqControl Offer or persist staged_pq_offer!
    assert_eq!(
        alice.status().unwrap().queued_outbound_chunks,
        1,
        "ENGCLI-01: rejected WriteAck must keep only the original chunk, never enqueue orphaned PQ offer"
    );
    assert_eq!(inspect_pq(&alice_vp, "bob"), (0, None, false));

    // Next epoch succeeds -> commits staged_pq_offer AND enqueues 1 PqControl Offer!
    let ep1 = rekey_ep + 1;
    alice.tick_epoch(ep1, rekey_ep).await.unwrap();
    assert_eq!(alice.status().unwrap().queued_outbound_chunks, 1);
    assert_eq!(inspect_pq(&alice_vp, "bob"), (0, Some(1), false));
    h0.seal_epoch(ep1).await.unwrap();
    bob.tick_epoch(ep1 + 1, rekey_ep).await.unwrap();
    bob.tick_epoch(ep1 + 1, ep1).await.unwrap();

    // Alice sends the PQ Offer at ep2; Bob receives it and queues Accept (WITHOUT committing yet!).
    let ep2 = ep1 + 1;
    alice.tick_epoch(ep2, ep1).await.unwrap();
    h0.seal_epoch(ep2).await.unwrap();
    bob.tick_epoch(ep2 + 1, ep2).await.unwrap();
    assert_eq!(bob.status().unwrap().queued_outbound_chunks, 1);
    assert_eq!(
        inspect_pq(&bob_vp, "alice"),
        (0, None, false),
        "ENGCLI-02: receiving Offer must NOT commit responder PQ state before Accept WriteAck"
    );

    // Pre-seal ep3 so Bob's first Accept WriteAck is rejected -> responder must stay on gen 0 and retry!
    let ep3 = ep2 + 1;
    h0.seal_epoch(ep3).await.unwrap();
    bob.tick_epoch(ep3, ep2).await.unwrap();
    assert_eq!(
        bob.status().unwrap().queued_outbound_chunks,
        1,
        "ENGCLI-02: rejected Accept must stay queued with pending_commit intact"
    );
    assert_eq!(
        inspect_pq(&bob_vp, "alice"),
        (0, None, false),
        "ENGCLI-02: rejected Accept WriteAck must leave responder uncommitted on gen 0"
    );

    // Retry Accept at ep4 succeeds -> Bob commits staged PQ gen 1; Alice receives Accept and completes PQ rekey!
    let ep4 = ep3 + 1;
    bob.tick_epoch(ep4, ep3).await.unwrap();
    assert_eq!(bob.status().unwrap().queued_outbound_chunks, 0);
    assert_eq!(
        inspect_pq(&bob_vp, "alice"),
        (0, Some(1), true),
        "ENGCLI-02: accepted Accept WriteAck must stage gen-1 send/recv until initiator proof arrives"
    );
    h0.seal_epoch(ep4).await.unwrap();
    for _ in 0..4 {
        alice.tick_epoch(ep4 + 1, ep4).await.unwrap();
    }
    assert_eq!(
        inspect_pq(&alice_vp, "bob"),
        (1, Some(1), false),
        "initiator must advance send chain to ML-KEM gen-1 (with staged gen-1 recv) upon receiving Accept"
    );

    // Alice now sends a post-PQ (gen-1) message -> Bob decrypts it (spanning 2 PIR slices while
    // staged PQ+DH candidates are active!) and promotes staged_pq_send!
    assert!(matches!(
        alice
            .execute_control(ControlRequest::SendMail {
                to_petname: "bob".into(),
                subject: "Post-PQ Alice".into(),
                body: "Encrypted under ML-KEM gen-1".into(),
                attachments: vec![],
                burn_after_read: false,
            })
            .await,
        ControlResponse::OkQueued { .. }
    ));
    let ep5 = ep4 + 1;
    alice.tick_epoch(ep5, ep4).await.unwrap();
    h0.seal_epoch(ep5).await.unwrap();
    // Complete multi-slice scans through ep4 and ep5 on Bob.
    for _ in 0..6 {
        bob.tick_epoch(ep5 + 1, ep5).await.unwrap();
    }
    assert_eq!(
        inspect_pq(&bob_vp, "alice"),
        (1, None, false),
        "XMOD-01: decrypting initiator gen-1 message must promote responder staged_pq_send to gen-1"
    );

    // Bob replies under promoted gen-1 send chain -> Alice decrypts cleanly!
    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: "alice".into(),
            subject: "Post-PQ Bob Reply".into(),
            body: "Promoted responder gen-1 reply".into(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { .. }
    ));
    let ep6 = ep5 + 1;
    bob.tick_epoch(ep6, ep5).await.unwrap();
    h0.seal_epoch(ep6).await.unwrap();
    for _ in 0..4 {
        alice.tick_epoch(ep6 + 1, ep6).await.unwrap();
    }
    assert_eq!(
        inspect_pq(&alice_vp, "bob"),
        (1, None, false),
        "initiator must promote staged_pq_recv to gen-1 upon receiving responder's gen-1 reply"
    );

    let bob_inbox = match bob.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected bob inbox: {other:?}"),
    };
    let bob_subjects: Vec<String> = bob_inbox.into_iter().map(|m| m.subject).collect();
    assert!(bob_subjects.contains(&"Trigger PQ Rekey".to_string()));
    assert!(bob_subjects.contains(&"Post-PQ Alice".to_string()));

    let alice_inbox = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected alice inbox: {other:?}"),
    };
    assert_eq!(alice_inbox.len(), 1);
    assert_eq!(alice_inbox[0].subject, "Post-PQ Bob Reply");

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn engcli_03_fresh_quorum_and_skipped_seal_no_livelock() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("e03_alice", "vault");
    let bob_vp = temp_path("e03_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice = DaemonEngine::new(
        DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair.clone()]),
        None,
    )
    .await
    .unwrap();
    let bob = DaemonEngine::new(
        DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair]),
        None,
    )
    .await
    .unwrap();

    let uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri,
        })
        .await,
        ControlResponse::OkUnit
    ));

    // Fresh quorum seals first at epoch 500 (never sealed 498 or 499).
    bob.tick_epoch(500, 499).await.unwrap();
    h0.seal_epoch(500).await.unwrap();

    // Alice tries to read unsealed 498 first: must immediately advance past unsealable 498!
    alice.tick_epoch(500, 498).await.unwrap();
    // Next tick skips unsealable 499, then scans 500 without a 31-tick livelock!
    alice.tick_epoch(501, 500).await.unwrap();
    alice.tick_epoch(502, 500).await.unwrap();

    let contacts = match alice.execute_control(ControlRequest::ListContacts).await {
        ControlResponse::OkContacts { contacts } => contacts,
        other => panic!("unexpected contacts: {other:?}"),
    };
    assert_eq!(contacts[0].status, "ACTIVE");

    // Quorum skips sealing 501 and seals 502 with Bob's mail: Alice must recover in 2 ticks, not 32!
    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: "alice".into(),
            subject: "After Skipped Seal".into(),
            body: "No livelock!".into(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { .. }
    ));
    bob.tick_epoch(502, 500).await.unwrap();
    h0.seal_epoch(502).await.unwrap();

    alice.tick_epoch(503, 502).await.unwrap(); // skips unsealable 501 immediately
    alice.tick_epoch(504, 502).await.unwrap(); // scans 502 and decrypts mail!
    let inbox = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "After Skipped Seal");

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn engcli_04_sysx05_control_rpc_base64_large_attachment_and_burn_read() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("e04_alice", "vault");
    let bob_vp = temp_path("e04_bob", "vault");
    let alice_ctl_dir = temp_path("e04_actl", "d");
    let bob_ctl_dir = temp_path("e04_bctl", "d");
    let alice_ctl = alice_ctl_dir.join("daemon.ctl");
    let bob_ctl = bob_ctl_dir.join("daemon.ctl");

    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 4,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let mut cfg_a = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg_a.control_file = Some(alice_ctl.clone());
    let mut alice = DaemonEngine::new(
        DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap(),
        cfg_a,
        None,
    )
    .await
    .unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair]);
    cfg_b.control_file = Some(bob_ctl.clone());
    let mut bob = DaemonEngine::new(
        DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap(),
        cfg_b,
        None,
    )
    .await
    .unwrap();
    bob.spawn_airlock_and_control(shut_rx.clone());

    // Verify AttachmentDto serializes compact base64 string (not JSON integer array).
    let sample_dto = AttachmentDto {
        filename: "blob.bin".into(),
        content_type: "application/octet-stream".into(),
        data: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let dto_json = serde_json::to_string(&sample_dto).unwrap();
    assert!(
        dto_json.contains("\"3q2+7w==\""),
        "AttachmentDto::data must serialize as base64 string, got: {dto_json}"
    );

    let uri = match send_control_request(
        &alice_ctl,
        ControlRequest::CreateInvite {
            petname: "bob".into(),
        },
    )
    .await
    .unwrap()
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        send_control_request(
            &bob_ctl,
            ControlRequest::AcceptInvite {
                petname: "alice".into(),
                uri,
            },
        )
        .await
        .unwrap(),
        ControlResponse::OkUnit
    ));
    bob.tick_epoch(100, 99).await.unwrap();
    h0.seal_epoch(100).await.unwrap();
    alice.tick_epoch(101, 100).await.unwrap();
    h0.seal_epoch(101).await.unwrap();

    // Send an 80 KiB burn-after-read attachment over Unix control RPC (previously failed 64 KiB cap!).
    let payload: Vec<u8> = (0..80_000usize).map(|i| (i % 251) as u8).collect();
    let chunks = match send_control_request(
        &bob_ctl,
        ControlRequest::SendMail {
            to_petname: "alice".into(),
            subject: "Large Burn Attachment".into(),
            body: "Roundtrip over base64 control RPC".into(),
            attachments: vec![AttachmentDto {
                filename: "evidence.bin".into(),
                content_type: "application/octet-stream".into(),
                data: payload.clone(),
            }],
            burn_after_read: true,
        },
    )
    .await
    .unwrap()
    {
        ControlResponse::OkQueued { chunks, .. } => chunks,
        other => panic!("large attachment SendMail over control RPC must succeed, got: {other:?}"),
    };
    assert!(chunks > 10);

    for step in 0..=(chunks as u64 + 1) {
        let ep = 102 + step;
        bob.tick_epoch(ep, ep - 1).await.unwrap();
        h0.seal_epoch(ep).await.unwrap();
        alice.tick_epoch(ep + 1, ep).await.unwrap();
    }

    let inbox = match send_control_request(&alice_ctl, ControlRequest::ListInbox)
        .await
        .unwrap()
    {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(inbox.len(), 1);

    // ReadMessage over Unix socket must return the full 80 KiB attachment cleanly without hitting line cap!
    let read_out = match send_control_request(
        &alice_ctl,
        ControlRequest::ReadMessage {
            id_hex: inbox[0].id_hex.clone(),
            trigger_burn: true,
        },
    )
    .await
    .unwrap()
    {
        ControlResponse::OkRead { message } => message,
        other => panic!("large burn ReadMessage must succeed cleanly, got: {other:?}"),
    };
    assert!(read_out.burned_now);
    assert_eq!(read_out.subject, "Large Burn Attachment");
    assert_eq!(read_out.attachments.len(), 1);
    assert_eq!(read_out.attachments[0].data, payload);

    drop(alice);
    drop(bob);
    let _ = shut_tx.send(true);
    let _ = std::fs::remove_dir_all(&alice_ctl_dir);
    let _ = std::fs::remove_dir_all(&bob_ctl_dir);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn engcli_06_07_auto_clearnet_pir_budget_and_quarantined_intro_retro_scan() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("e07_alice", "vault");
    let bob_vp = temp_path("e07_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }

    // Leave `pir_batches_per_epoch` at safe_defaults (0 = auto -> 4 batches for clearnet!).
    let mut cfg_a = DaemonConfig::safe_defaults(vec![pair.clone()]);
    cfg_a.epoch_ms = 500;
    cfg_a.clearnet = Some(ClearnetConfig {
        handle: "alice".into(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: None,
        epoch_override: Some(Arc::new(AtomicU64::new(300))),
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });
    let mut alice = DaemonEngine::new(
        DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap(),
        cfg_a,
        None,
    )
    .await
    .unwrap();
    let alice_url = alice.clearnet_public_url().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair]);
    cfg_b.epoch_ms = 500;
    cfg_b.allow_loopback_clearnet_for_tests = true;
    let bob = DaemonEngine::new(
        DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap(),
        cfg_b,
        None,
    )
    .await
    .unwrap();

    // Bob cold-sends to Alice's clearnet URL (queues PendingBeaconResolve + DeferredEnvelope).
    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: alice_url,
            subject: "Pre-Approval Clearnet Mail".into(),
            body: "Sent at epoch 301 BEFORE Alice approves Bob!".into(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { .. }
    ));

    // Epoch 300: Bob resolves beacon & sends Intro; Epoch 301: Bob sends Chunk 0 BEFORE Alice approves!
    bob.tick_epoch(300, 299).await.unwrap();
    h0.seal_epoch(300).await.unwrap();
    bob.tick_epoch(301, 300).await.unwrap();
    h0.seal_epoch(301).await.unwrap();

    // Alice scans BOTH epoch 300 (quarantining Bob) AND epoch 301 (BEFORE approving Bob!).
    alice.tick_epoch(301, 300).await.unwrap();
    alice.tick_epoch(302, 301).await.unwrap();

    // Inbox is empty before approval, and Bob's intro is quarantined.
    let intros = match alice
        .execute_control(ControlRequest::ListQuarantinedIntros)
        .await
    {
        ControlResponse::OkQuarantinedIntros { intros } => intros,
        other => panic!("unexpected intros: {other:?}"),
    };
    assert_eq!(intros.len(), 1);

    // Alice approves Bob AFTER already scanning epoch 301 -> schedules bounded retro-scan!
    assert!(matches!(
        alice
            .execute_control(ControlRequest::ApproveQuarantinedIntro {
                intro_id_hex: intros[0].intro_id_hex.clone(),
                override_petname: Some("bob-clearnet".into()),
            })
            .await,
        ControlResponse::OkApprovedContact { .. }
    ));

    // Next PIR tick executes retro-scan of epoch 301 and recovers the pre-approval message!
    h0.seal_epoch(302).await.unwrap();
    alice.tick_epoch(303, 302).await.unwrap();

    let inbox = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(
        inbox.len(),
        1,
        "ENGCLI-07: retro-scan after ApproveQuarantinedIntro must recover pre-approval mail"
    );
    assert_eq!(inbox[0].subject, "Pre-Approval Clearnet Mail");

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn engcli_08_10_21_contact_validation_rename_scope_and_ordered_quorum_hints() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair_a, a0, _a1) = start_quorum_pair(&shut_rx).await;
    let (pair_b, b0, _b1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("e08_alice", "vault");
    let bob_vp = temp_path("e08_bob", "vault");
    let carol_vp = temp_path("e08_carol", "vault");
    for vp in [&alice_vp, &bob_vp, &carol_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }

    let alice = DaemonEngine::new(
        DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair_a.clone(), pair_b.clone()]),
        None,
    )
    .await
    .unwrap();
    let bob = DaemonEngine::new(
        DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair_a.clone(), pair_b.clone()]),
        None,
    )
    .await
    .unwrap();
    // Carol has the SAME quorum pairs in REVERSED order!
    let carol = DaemonEngine::new(
        DeniableVault::open(&carol_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair_b, pair_a]),
        None,
    )
    .await
    .unwrap();

    // 1. Invalid petnames rejected.
    for bad in ["", "   ", "bad\r\nname", "dir/slash"] {
        assert!(matches!(
            alice
                .execute_control(ControlRequest::CreateInvite {
                    petname: bad.into(),
                })
                .await,
            ControlResponse::Err { .. }
        ));
    }

    // 2. Create invite for bob; duplicate CreateInvite must fail (no silent overwrite).
    let uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        alice
            .execute_control(ControlRequest::CreateInvite {
                petname: "bob".into(),
            })
            .await,
        ControlResponse::Err { .. }
    ));

    // 3. Carol (reversed pair order) MUST be rejected by ordered reachability check (ENGCLI-10).
    assert!(matches!(
        carol
            .execute_control(ControlRequest::AcceptInvite {
                petname: "alice".into(),
                uri: uri.clone(),
            })
            .await,
        ControlResponse::Err { .. }
    ));

    // 4. Unpinned hint invite MUST also be rejected (ENGCLI-10).
    let (_, unpinned_uri) =
        PendingContactInvite::generate_public_beacon(vec!["127.0.0.1:7000".into()], None).unwrap();
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "unpinned".into(),
            uri: unpinned_uri,
        })
        .await,
        ControlResponse::Err { .. }
    ));

    // 5. Bob accepts with matching order; duplicate AcceptInvite must fail.
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri: uri.clone(),
        })
        .await,
        ControlResponse::OkUnit
    ));
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri,
        })
        .await,
        ControlResponse::Err { .. }
    ));

    bob.tick_epoch(100, 99).await.unwrap();
    a0.seal_epoch(100).await.unwrap();
    b0.seal_epoch(100).await.unwrap();
    alice.tick_epoch(101, 100).await.unwrap();
    a0.seal_epoch(101).await.unwrap();
    b0.seal_epoch(101).await.unwrap();

    // 6. Queue a 2-chunk email from Bob -> Alice, send Chunk 0, then RENAME on BOTH sides mid-flight!
    let big_body = "RENAME-MID-FLIGHT-TEST ".repeat(220);
    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: "alice".into(),
            subject: "Survived Rename".into(),
            body: big_body.clone(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { chunks: 2, .. }
    ));
    bob.tick_epoch(102, 101).await.unwrap(); // sends Chunk 0
    alice.tick_epoch(102, 101).await.unwrap(); // advances Alice past epoch 101
    a0.seal_epoch(102).await.unwrap();
    b0.seal_epoch(102).await.unwrap();
    alice.tick_epoch(103, 102).await.unwrap(); // scans epoch 102 and buffers Chunk 0 in ChunkAssembler

    // Rename "alice" -> "alice-renamed" on Bob (while Chunk 1 is queued!) and "bob" -> "bob@example.com" on Alice!
    assert!(matches!(
        bob.execute_control(ControlRequest::RenameContact {
            from: "alice".into(),
            to: "alice-renamed".into(),
        })
        .await,
        ControlResponse::OkContactRenamed { .. }
    ));
    assert!(matches!(
        alice
            .execute_control(ControlRequest::RenameContact {
                from: "bob".into(),
                to: "bob@example.com".into(),
            })
            .await,
        ControlResponse::OkContactRenamed { .. }
    ));

    // Chunk 1 still transmits under renamed Bob queue and reassembles cleanly on renamed Alice!
    bob.tick_epoch(103, 102).await.unwrap();
    a0.seal_epoch(103).await.unwrap();
    b0.seal_epoch(103).await.unwrap();
    alice.tick_epoch(104, 103).await.unwrap();

    let inbox = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "Survived Rename");
    // SYSX-04: clearnet contact petname with `@` must be preserved verbatim!
    assert_eq!(inbox[0].petname, "bob@example.com");

    let _ = shut_tx.send(true);
    for vp in [&alice_vp, &bob_vp, &carol_vp] {
        let _ = std::fs::remove_file(vp);
    }
}

#[tokio::test]
async fn engcli_18_sysx03_imap_filters_inbox_only_uses_monotonic_uid_and_truthful_sanitized() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("sysx03_alice", "vault");
    let bob_vp = temp_path("sysx03_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }

    // Seed Bob's vault with a Draft and a Sent message BEFORE starting IMAP airlock!
    {
        let mut bob_seed = DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap();
        bob_seed
            .save_or_update_draft(DraftMessageInput {
                draft_id: None,
                to_target: "alice".into(),
                epoch_utc: 99,
                burn_after_read: false,
                body: VaultMessageBody {
                    subject: "SECRET-DRAFT-MUST-NOT-LEAK-IN-IMAP".into(),
                    body_text: "draft body".into(),
                    attachments: vec![],
                },
            })
            .unwrap();
        bob_seed
            .record_sent_message(SentMessageInput {
                id: [0x99u8; 16],
                petname: "alice".into(),
                to_target: "alice".into(),
                epoch_utc: 99,
                burn_after_read: false,
                body: VaultMessageBody {
                    subject: "SECRET-SENT-MUST-NOT-LEAK-IN-IMAP".into(),
                    body_text: "sent body".into(),
                    attachments: vec![],
                },
            })
            .unwrap();
    }

    let alice = DaemonEngine::new(
        DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair.clone()]),
        None,
    )
    .await
    .unwrap();
    let mut cfg_b = DaemonConfig::safe_defaults(vec![pair]);
    cfg_b.imap_bind = Some("127.0.0.1:0".parse().unwrap());
    let mut bob = DaemonEngine::new(
        DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap(),
        cfg_b,
        None,
    )
    .await
    .unwrap();
    let bob_imap = bob.imap_local_addr().unwrap();
    let bob_imap_tok = bob.imap_auth_token().unwrap();
    bob.spawn_airlock_and_control(shut_rx.clone());

    let uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice@example.com".into(),
            uri,
        })
        .await,
        ControlResponse::OkUnit
    ));
    bob.tick_epoch(100, 99).await.unwrap();
    h0.seal_epoch(100).await.unwrap();
    alice.tick_epoch(101, 100).await.unwrap();
    h0.seal_epoch(101).await.unwrap();

    assert!(matches!(
        alice
            .execute_control(ControlRequest::SendMail {
                to_petname: "bob".into(),
                subject: "Only Real Inbox Message".into(),
                body: "With opaque binary attachment".into(),
                attachments: vec![AttachmentDto {
                    filename: "archive.bin".into(),
                    content_type: "application/octet-stream".into(),
                    data: b"raw-opaque-binary-data".to_vec(),
                }],
                burn_after_read: false,
            })
            .await,
        ControlResponse::OkQueued { .. }
    ));
    alice.tick_epoch(102, 101).await.unwrap();
    h0.seal_epoch(102).await.unwrap();
    bob.tick_epoch(103, 102).await.unwrap();

    // IMAP SELECT INBOX must show EXACTLY 1 EXISTS (never Drafts or Sent!) and monotonic UID = 3!
    let mut imap = TcpStream::connect(&bob_imap).await.unwrap();
    let mut buf = [0u8; 4096];
    let _ = imap.read(&mut buf).await.unwrap();
    imap.write_all(
        format!(
            "A1 LOGIN bob {bob_imap_tok}\r\nA2 EXAMINE INBOX\r\nA3 FETCH 1 (UID BODY.PEEK[])\r\nA4 LOGOUT\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let mut fetched = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(std::time::Duration::from_millis(40), imap.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(k)) => fetched.extend_from_slice(&chunk[..k]),
            Ok(Err(_)) => break,
        }
    }
    let imap_text = String::from_utf8_lossy(&fetched);
    assert!(
        imap_text.contains("* 1 EXISTS"),
        "IMAP INBOX must expose ONLY MailFolder::Inbox (not Drafts or Sent), got:\n{imap_text}"
    );
    assert!(!imap_text.contains("SECRET-DRAFT-MUST-NOT-LEAK-IN-IMAP"));
    assert!(!imap_text.contains("SECRET-SENT-MUST-NOT-LEAK-IN-IMAP"));
    assert!(imap_text.contains("UID 3"));
    assert!(imap_text.contains("Only Real Inbox Message"));

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}

#[tokio::test]
async fn m10_slot_collision_detection_and_secondary_slot_recovery() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair, h0, _h1) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_path("m10_alice", "vault");
    let bob_vp = temp_path("m10_bob", "vault");
    for vp in [&alice_vp, &bob_vp] {
        DeniableVault::init(
            vp,
            "d",
            "r",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }
    let alice = DaemonEngine::new(
        DeniableVault::open(&alice_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair.clone()]),
        None,
    )
    .await
    .unwrap();
    let bob = DaemonEngine::new(
        DeniableVault::open(&bob_vp, "r", KdfPreset::FastTest).unwrap(),
        DaemonConfig::safe_defaults(vec![pair.clone()]),
        None,
    )
    .await
    .unwrap();

    let uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".into(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected invite: {other:?}"),
    };
    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".into(),
            uri,
        })
        .await,
        ControlResponse::OkUnit
    ));
    bob.tick_epoch(100, 99).await.unwrap();
    h0.seal_epoch(100).await.unwrap();
    alice.tick_epoch(101, 100).await.unwrap();
    h0.seal_epoch(101).await.unwrap();

    // Peek the exact primary slot Bob will write to at epoch 102 using a snapshot copy of Alice's vault.
    let alice_snap = temp_path("m10_alice_snap", "vault");
    std::fs::copy(&alice_vp, &alice_snap).unwrap();
    let colliding_slot = {
        let v_snap = DeniableVault::open(&alice_snap, "r", KdfPreset::FastTest).unwrap();
        let ratchet = match &v_snap.get_contact("bob").unwrap().state {
            anonmail_vault::ContactState::Active(r) => r,
            _ => panic!("expected active contact"),
        };
        let cands = ratchet
            .peek_recv_for_epoch(102, 102, 1usize << DEFAULT_DOMAIN_BITS)
            .unwrap();
        cands[0].derive_pair_slot(0, DEFAULT_DOMAIN_BITS).unwrap()
    };
    let _ = std::fs::remove_file(&alice_snap);

    // Bob sends a real message at epoch 102 into `colliding_slot`.
    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: "alice".into(),
            subject: "Recovered After Collision".into(),
            body: "Primary slot collided; secondary slot saved the message!".into(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { .. }
    ));
    bob.tick_epoch(102, 101).await.unwrap();

    // Inject a colliding real write into the EXACT SAME primary slot at epoch 102!
    let mut collider = [0u8; PURB_LEN];
    OsRng.fill_bytes(&mut collider);
    let (ck0, ck1) = anonmail_crypto::vdpf::VdpfKey::generate_write(
        colliding_slot,
        DEFAULT_DOMAIN_BITS,
        &collider,
    )
    .unwrap();
    let mut wid = [0u8; 16];
    OsRng.fill_bytes(&mut wid);
    let _ = quorum_rpc_exchange(
        &pair.peer0_addr,
        &pair.peer0_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch: 102,
            write_id: wid,
            key: ck0,
        },
        4608,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let _ = quorum_rpc_exchange(
        &pair.peer1_addr,
        &pair.peer1_pubkey,
        &QuorumWireMessage::SubmitWrite {
            epoch: 102,
            write_id: wid,
            key: ck1,
        },
        4608,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    h0.seal_epoch(102).await.unwrap();

    // Epoch 103: Alice scans 101 then 102 (XOR-corrupted -> 0 msgs!); Bob scans 102 -> detects collision and queues retry!
    alice.tick_epoch(102, 101).await.unwrap();
    alice.tick_epoch(103, 102).await.unwrap();
    let inbox_mid = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert!(
        inbox_mid.is_empty(),
        "collided primary slot must fail AEAD at epoch 102"
    );
    bob.tick_epoch(103, 102).await.unwrap();
    assert_eq!(
        bob.status().unwrap().queued_outbound_chunks,
        1,
        "M-10: Bob must detect primary slot XOR collision and automatically re-queue chunk"
    );
    h0.seal_epoch(103).await.unwrap();

    // Epoch 104: Bob retransmits onto epoch 104's secondary slot; seal 104; Alice scans 103 then 104!
    bob.tick_epoch(104, 103).await.unwrap();
    h0.seal_epoch(104).await.unwrap();
    alice.tick_epoch(104, 103).await.unwrap();
    alice.tick_epoch(105, 104).await.unwrap();

    let inbox_final = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert_eq!(
        inbox_final.len(),
        1,
        "M-10: Alice must recover message from retransmitted secondary slot"
    );
    assert_eq!(inbox_final[0].subject, "Recovered After Collision");

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vp);
    let _ = std::fs::remove_file(&bob_vp);
}
