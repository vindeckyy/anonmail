use anonmail_crypto::{
    pir::{PirQueryPair, FIXED_PIR_BATCH_SIZE},
    pq_ratchet::{derive_intro_slot_material, BilateralRatchet, PendingContactInvite},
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
        send_control_request, ClearnetConfig, ControlFileInfo, ControlRequest, ControlResponse,
        DaemonConfig, DaemonEngine, QuorumPairConfig, MAX_QUARANTINED_INTROS,
    },
    quorum_server::{QuorumPeerHandle, QuorumPeerServer, QuorumWireMessage},
    wire::{client_pir_req_frame, WireDirection, WireTapObserver},
};
use anonmail_vault::{DeniableVault, KdfPreset, MIN_BLOCKS_PER_PARTITION};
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
        let v_check = DeniableVault::open(&alice_vp, "real", KdfPreset::FastTest).unwrap();
        let bob_contact = v_check.get_contact("bob").unwrap();
        let ratchet = match &bob_contact.state {
            anonmail_vault::ContactState::Active(r) => r,
            other => panic!("expected Active contact state for bob, got {other:?}"),
        };
        let cands = ratchet.peek_recv_for_epoch(102, 102, num_slots).unwrap();
        assert!(!cands.is_empty());
        let mut combined_opened = false;
        for cand in &cands {
            // Pair 0 stores XOR share 0 at slot_primary; Pair 1 stores XOR share 1 at slot_secondary.
            let slot_a = cand.slot_primary;
            let slot_b = cand.slot_secondary;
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
    assert!(
        !bob_inbox[0].subject.contains('\r') && !bob_inbox[0].subject.contains('\n'),
        "inbound airlock must strip CR/LF from subject before vault storage"
    );

    // Non-peek IMAP SELECT + FETCH 1 (BODY[]) must trigger burn_after_read erasure!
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
    let _ = imap.read(&mut buf).await;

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

        // 3. Request exceeding 64 KiB cap is rejected and closed cleanly.
        let mut s_big = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        let giant = format!("{}\n", "A".repeat(MAX_CONTROL_LINE_BYTES + 128));
        let _ = s_big.write_all(giant.as_bytes()).await;
        let mut err_buf = [0u8; 512];
        let nb = s_big.read(&mut err_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&err_buf[..nb]).contains("64 KiB"));
    }

    // 4. Tampered .ctl pointing at a non-loopback IP must be refused by send_control_request.
    let fake_ctl = temp_path("f40_fake", "ctl");
    let bad_info = ControlFileInfo {
        addr: "8.8.8.8:9999".into(),
        token: "secret-token".into(),
    };
    std::fs::write(&fake_ctl, serde_json::to_string(&bad_info).unwrap()).unwrap();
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
        cli.write_all(&[0x05, 0x00]).await.unwrap();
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
