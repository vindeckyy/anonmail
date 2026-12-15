use anonmail_crypto::{
    pir::{PirMask, FIXED_PIR_BATCH_SIZE},
    pq_ratchet::PendingContactInvite,
    DEFAULT_DOMAIN_BITS,
};
use anonmail_daemon::{
    clearnet::{
        build_clearnet_beacon_with_expiry, fetch_clearnet_beacon, fetch_clearnet_beacon_verified,
        fetch_clearnet_beacon_with_options, http_exchange_with_options, parse_clearnet_recipient,
        quorum_rpc_exchange, ClearnetBeacon, ClearnetGatewayConfig, ClearnetGatewayServer,
        PinnedQuorumPair,
    },
    engine::{
        ClearnetConfig, ControlRequest, ControlResponse, DaemonConfig, DaemonEngine,
        QuorumPairConfig,
    },
    quorum_server::{QuorumPeerHandle, QuorumPeerServer, QuorumWireMessage},
    wire::encode_x25519_pubkey,
};
use anonmail_vault::{DeniableVault, KdfPreset, MIN_BLOCKS_PER_PARTITION};
use std::{
    path::PathBuf,
    sync::{atomic::AtomicU64, Arc},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Mutex},
};

fn temp_vault(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("anonmail_clearnet_{name}_{nanos}.vault"))
}

fn extract_csrf_token(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let start = html.find(marker).expect("csrf_token hidden input present") + marker.len();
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

async fn approve_all_quarantined(daemon: &DaemonEngine) {
    let intros = match daemon
        .execute_control(ControlRequest::ListQuarantinedIntros)
        .await
    {
        ControlResponse::OkQuarantinedIntros { intros } => intros,
        other => panic!("unexpected quarantine response: {other:?}"),
    };
    for intro in intros {
        assert!(matches!(
            daemon
                .execute_control(ControlRequest::ApproveQuarantinedIntro {
                    intro_id_hex: intro.intro_id_hex,
                    override_petname: None,
                })
                .await,
            ControlResponse::OkApprovedContact { .. }
        ));
    }
}

#[tokio::test]
async fn clearnet_url_beacon_web_drop_and_multi_sender_delivery() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair_a, a0_handle, _a1_handle) = start_quorum_pair(&shut_rx).await;
    let (pair_b, b0_handle, _b1_handle) = start_quorum_pair(&shut_rx).await;

    let alice_vp = temp_vault("alice");
    let bob_vp = temp_vault("bob");
    let carol_vp = temp_vault("carol");
    for vp in [&alice_vp, &bob_vp, &carol_vp] {
        DeniableVault::init(
            vp,
            "decoy-pass",
            "real-pass",
            MIN_BLOCKS_PER_PARTITION * 2,
            KdfPreset::FastTest,
        )
        .unwrap();
    }

    let alice_vault = DeniableVault::open(&alice_vp, "real-pass", KdfPreset::FastTest).unwrap();
    let bob_vault = DeniableVault::open(&bob_vp, "real-pass", KdfPreset::FastTest).unwrap();
    let carol_vault = DeniableVault::open(&carol_vp, "real-pass", KdfPreset::FastTest).unwrap();

    let epoch_override = Arc::new(AtomicU64::new(200));

    let mut alice_cfg = DaemonConfig::safe_defaults(vec![pair_a.clone(), pair_b.clone()]);
    alice_cfg.epoch_ms = 500;
    alice_cfg.pir_batches_per_epoch = 4;
    alice_cfg.allow_loopback_clearnet_for_tests = true;
    alice_cfg.clearnet = Some(ClearnetConfig {
        handle: "alice".to_string(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: Vec::new(),
        hosted_quorum: Some(a0_handle.clone()),
        epoch_override: Some(epoch_override.clone()),
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });

    let mut alice = DaemonEngine::new(alice_vault, alice_cfg, None)
        .await
        .unwrap();
    let alice_public_url = alice.clearnet_public_url().unwrap();
    let alice_http_addr = alice.clearnet_local_addr().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    let parsed_u = parse_clearnet_recipient(&alice_public_url).unwrap();
    let parsed_email = parse_clearnet_recipient(&format!("alice@{alice_http_addr}")).unwrap();
    assert_eq!(parsed_u, parsed_email);

    let beacon = fetch_clearnet_beacon_with_options(&parsed_u.beacon_url, None, true)
        .await
        .unwrap();
    assert_eq!(beacon.handle, "alice");
    assert_eq!(beacon.public_url, alice_public_url);
    assert_eq!(
        beacon.pq_fingerprint.len(),
        39,
        "M-04: PQ fingerprint must carry 128 bits (8 x 4-hex groups)"
    );
    assert_eq!(
        beacon.beacon_binding.len(),
        64,
        "M-06: beacon_binding must carry 256-bit hex digest"
    );
    assert!(
        beacon.quorum_urls.is_empty(),
        "internal bind addresses must not auto-leak into beacon JSON"
    );

    let (st_get, hdrs_get, html_bytes) =
        http_exchange_with_options(&alice_public_url, "GET", None, &[], None, &[], true)
            .await
            .unwrap();
    assert_eq!(st_get, 200);
    let hdr_lower = hdrs_get.to_ascii_lowercase();
    assert!(hdr_lower.contains("content-security-policy: default-src 'none'"));
    assert!(!hdr_lower.contains("'unsafe-inline'"));
    assert!(hdr_lower.contains("frame-ancestors 'none'"));

    let html_str = String::from_utf8_lossy(&html_bytes);
    assert!(html_str.contains("<html lang=\"en\""));
    assert!(html_str.contains("<main>"));
    assert!(html_str.contains("Switch to Light Theme"));
    assert!(!html_str.contains('\u{2014}'));
    let csrf_1 = extract_csrf_token(&html_str);

    // Verify POST /u/alice/drop validates empty subject with HTTP 400 [ERR] banner.
    let drop_url = format!("{alice_public_url}/drop");
    let bad_body = format!("csrf_token={csrf_1}&sender_alias=tipster&subject=&body=hello");
    let (st_bad, _, bad_bytes) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        bad_body.as_bytes(),
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_bad, 400);
    let bad_html = String::from_utf8_lossy(&bad_bytes);
    assert!(bad_html.contains("[ERR]"));
    let csrf_2 = extract_csrf_token(&bad_html);

    // Valid browser drop queues for constant-rate transmission (1 chunk per epoch tick).
    let ok_body = format!(
        "csrf_token={csrf_2}&sender_alias=webtip&subject=Clearnet+Drop&body=Dropped+via+browser+URL&burn_after_read=1"
    );
    let (st_ok, _, ok_bytes) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        ok_body.as_bytes(),
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st_ok, 200);
    let ok_html = String::from_utf8_lossy(&ok_bytes);
    assert!(ok_html.contains("[QUEUED]"));
    assert!(!ok_html.contains("epoch #200"));

    // Epoch 200: gateway emits web-drop Intro PURB, peers seal 200, Alice quarantines & approves.
    assert!(alice.flush_web_drop_tick(200).await.unwrap());
    a0_handle.seal_epoch(200).await.unwrap();
    b0_handle.seal_epoch(200).await.unwrap();
    alice.tick_epoch(201, 200).await.unwrap();
    approve_all_quarantined(&alice).await;

    // Epoch 201: gateway emits web-drop message chunk, peers seal 201, Alice receives message.
    assert!(alice.flush_web_drop_tick(201).await.unwrap());
    a0_handle.seal_epoch(201).await.unwrap();
    b0_handle.seal_epoch(201).await.unwrap();
    alice.tick_epoch(202, 201).await.unwrap();

    // Bob uses pinned HTTP quorum (/nmep/v1/quorum), Carol uses pinned Noise-NK TCP.
    let http_quorum_url = format!("http://{alice_http_addr}/nmep/v1/quorum");
    let bob_pairs = vec![
        QuorumPairConfig {
            pair_id: "http-pair".to_string(),
            peer0_addr: http_quorum_url,
            peer0_pubkey: pair_a.peer0_pubkey,
            peer1_addr: pair_a.peer1_addr.clone(),
            peer1_pubkey: pair_a.peer1_pubkey,
        },
        pair_b.clone(),
    ];

    let mut bob_cfg = DaemonConfig::safe_defaults(bob_pairs);
    bob_cfg.epoch_ms = 500;
    bob_cfg.allow_loopback_clearnet_for_tests = true;
    let bob = DaemonEngine::new(bob_vault, bob_cfg, None).await.unwrap();

    let mut carol_cfg = DaemonConfig::safe_defaults(vec![pair_a, pair_b]);
    carol_cfg.epoch_ms = 500;
    carol_cfg.allow_loopback_clearnet_for_tests = true;
    let carol = DaemonEngine::new(carol_vault, carol_cfg, None)
        .await
        .unwrap();

    assert!(matches!(
        bob.execute_control(ControlRequest::SendMail {
            to_petname: alice_public_url.clone(),
            subject: "From Bob via HTTP Quorum".to_string(),
            body: "Cold clearnet URL email from Bob".to_string(),
            attachments: vec![],
            burn_after_read: false,
        })
        .await,
        ControlResponse::OkQueued { .. }
    ));

    assert!(matches!(
        carol
            .execute_control(ControlRequest::SendMail {
                to_petname: format!("alice@{alice_http_addr}"),
                subject: "From Carol via Email Alias".to_string(),
                body: "Cold clearnet alias email from Carol".to_string(),
                attachments: vec![],
                burn_after_read: true,
            })
            .await,
        ControlResponse::OkQueued { .. }
    ));

    // Epoch 202: Bob resolves beacon on tick and sends Intro PURB; seal 202.
    bob.tick_epoch(202, 201).await.unwrap();
    a0_handle.seal_epoch(202).await.unwrap();
    b0_handle.seal_epoch(202).await.unwrap();

    // Epoch 203: Alice scans 202 (quarantines & approves Bob); Bob writes chunk; seal 203.
    alice.tick_epoch(203, 202).await.unwrap();
    approve_all_quarantined(&alice).await;
    bob.tick_epoch(203, 202).await.unwrap();
    a0_handle.seal_epoch(203).await.unwrap();
    b0_handle.seal_epoch(203).await.unwrap();

    // Epoch 204: Alice scans 203 (receives Bob mail); Carol sends Intro PURB; seal 204.
    alice.tick_epoch(204, 203).await.unwrap();
    carol.tick_epoch(204, 203).await.unwrap();
    a0_handle.seal_epoch(204).await.unwrap();
    b0_handle.seal_epoch(204).await.unwrap();

    // Epoch 205: Alice scans 204 (quarantines & approves Carol); Carol writes chunk; seal 205.
    alice.tick_epoch(205, 204).await.unwrap();
    approve_all_quarantined(&alice).await;
    carol.tick_epoch(205, 204).await.unwrap();
    a0_handle.seal_epoch(205).await.unwrap();
    b0_handle.seal_epoch(205).await.unwrap();

    // Epoch 206: Alice scans 205 (receives Carol mail).
    alice.tick_epoch(206, 205).await.unwrap();

    let inbox = match alice.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected alice inbox: {other:?}"),
    };
    assert_eq!(inbox.len(), 3);
    // L-08: Burn-after-read messages intentionally omit subject preview in ListInbox;
    // read each message via ReadMessage to verify all three full subjects arrived intact.
    let mut full_subjects = Vec::with_capacity(inbox.len());
    for summary in &inbox {
        if summary.burn_after_read {
            assert!(
                summary.subject.is_empty(),
                "L-08: burn-after-read summary must suppress subject preview"
            );
        } else {
            assert_eq!(summary.subject, "From Bob via HTTP Quorum");
        }
        match alice
            .execute_control(ControlRequest::ReadMessage {
                id_hex: summary.id_hex.clone(),
                trigger_burn: false,
            })
            .await
        {
            ControlResponse::OkRead { message } => full_subjects.push(message.subject.clone()),
            other => panic!("unexpected read response: {other:?}"),
        }
    }
    assert!(full_subjects.contains(&"Clearnet Drop".to_string()));
    assert!(full_subjects.contains(&"From Bob via HTTP Quorum".to_string()));
    assert!(full_subjects.contains(&"From Carol via Email Alias".to_string()));

    let _ = shut_tx.send(true);
    for vp in [&alice_vp, &bob_vp, &carol_vp] {
        let _ = std::fs::remove_file(vp);
    }
}

async fn spawn_beacon_mock_server(
    payload: Arc<Mutex<Vec<u8>>>,
) -> (std::net::SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shut_tx, mut shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shut_rx.changed() => {
                    if *shut_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let Ok((mut s, _)) = res else { break; };
                    let body = payload.lock().await.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf).await;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.write_all(&body).await;
                        let _ = s.shutdown().await;
                    });
                }
            }
        }
    });
    (addr, shut_tx)
}

async fn spawn_recording_socks5_proxy(
    recorded_users: Arc<Mutex<Vec<String>>>,
) -> (std::net::SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shut_tx, mut shut_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shut_rx.changed() => {
                    if *shut_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let Ok((mut client, _)) = res else { break; };
                    let rec = recorded_users.clone();
                    tokio::spawn(async move {
                        let mut hdr = [0u8; 2];
                        if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                            return;
                        }
                        let mut methods = vec![0u8; hdr[1] as usize];
                        if client.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if methods.contains(&0x02) {
                            let _ = client.write_all(&[0x05, 0x02]).await;
                            let mut u_hdr = [0u8; 2];
                            if client.read_exact(&mut u_hdr).await.is_err() || u_hdr[0] != 0x01 {
                                return;
                            }
                            let mut uname = vec![0u8; u_hdr[1] as usize];
                            if client.read_exact(&mut uname).await.is_err() {
                                return;
                            }
                            let mut plen = [0u8; 1];
                            if client.read_exact(&mut plen).await.is_err() {
                                return;
                            }
                            let mut pass = vec![0u8; plen[0] as usize];
                            if client.read_exact(&mut pass).await.is_err() {
                                return;
                            }
                            rec.lock()
                                .await
                                .push(String::from_utf8_lossy(&uname).into_owned());
                            let _ = client.write_all(&[0x01, 0x00]).await;
                        } else {
                            let _ = client.write_all(&[0x05, 0x00]).await;
                        }

                        let mut req = [0u8; 4];
                        if client.read_exact(&mut req).await.is_err() || req[1] != 0x01 {
                            return;
                        }
                        let target_host = match req[3] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                if client.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                std::net::Ipv4Addr::from(ip).to_string()
                            }
                            0x03 => {
                                let mut len = [0u8; 1];
                                if client.read_exact(&mut len).await.is_err() {
                                    return;
                                }
                                let mut host = vec![0u8; len[0] as usize];
                                if client.read_exact(&mut host).await.is_err() {
                                    return;
                                }
                                String::from_utf8_lossy(&host).into_owned()
                            }
                            _ => return,
                        };
                        let mut port_b = [0u8; 2];
                        if client.read_exact(&mut port_b).await.is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_b);
                        let Ok(mut upstream) = TcpStream::connect((target_host.as_str(), port)).await
                        else {
                            let _ = client
                                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            return;
                        };
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            }
        }
    });
    (addr, shut_tx)
}

#[tokio::test]
async fn m_06_beacon_verification_https_binding_expiry_and_net_10_tor_isolation() {
    // M-06: Cleartext http:// non-loopback clearnet URLs must be rejected at parse & fetch.
    assert!(parse_clearnet_recipient("http://example.com/u/alice").is_none());
    assert!(parse_clearnet_recipient("http://example.com/.well-known/nmep/alice").is_none());
    assert!(parse_clearnet_recipient("https://example.com/u/alice").is_some());
    assert!(
        fetch_clearnet_beacon("http://example.com/.well-known/nmep/alice", None)
            .await
            .is_err()
    );

    // NET-10: .onion URL must fail closed when no SOCKS5 proxy is configured.
    assert!(
        fetch_clearnet_beacon("https://abcd1234.onion/.well-known/nmep/alice", None)
            .await
            .is_err()
    );

    let payload = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (mock_addr, mock_shut) = spawn_beacon_mock_server(payload.clone()).await;
    let public_url = format!("http://{mock_addr}/u/alice");
    let beacon_url = format!("http://{mock_addr}/.well-known/nmep/alice");
    let (_, invite_uri) =
        PendingContactInvite::generate_public_beacon(Vec::new(), Some(400)).unwrap();
    let valid_beacon = build_clearnet_beacon_with_expiry(
        "alice",
        &public_url,
        &invite_uri,
        Vec::new(),
        500,
        DEFAULT_DOMAIN_BITS,
        400,
    )
    .unwrap();
    assert_eq!(valid_beacon.pq_fingerprint.len(), 39);
    assert_eq!(valid_beacon.beacon_binding.len(), 64);

    *payload.lock().await = serde_json::to_vec(&valid_beacon).unwrap();
    let fetched = fetch_clearnet_beacon_verified(&beacon_url, None, true, Some(250))
        .await
        .expect("valid beacon at epoch 250 <= 400 must verify");
    assert_eq!(fetched.handle, "alice");

    // Expired epoch must fail.
    assert!(
        fetch_clearnet_beacon_verified(&beacon_url, None, true, Some(401))
            .await
            .is_err(),
        "M-06: expired beacon must be rejected"
    );

    // Tampered handle / public_url / email_alias / pq_fingerprint / beacon_binding must all fail.
    type BeaconTamper<'a> = Box<dyn Fn(&mut ClearnetBeacon) + 'a>;
    let tamper_cases: Vec<BeaconTamper<'_>> = vec![
        Box::new(|b| b.handle = "mallory".to_string()),
        Box::new(|b| b.public_url = format!("http://{mock_addr}/u/other")),
        Box::new(|b| b.public_url = format!("http://{mock_addr}/evil/u/alice")),
        Box::new(|b| b.email_alias = format!("other@{mock_addr}")),
        Box::new(|b| b.pq_fingerprint = "0000-0000-0000-0000-0000-0000-0000-0000".to_string()),
        Box::new(|b| b.beacon_binding.clear()),
        Box::new(|b| b.beacon_binding = "0".repeat(64)),
    ];
    for mutate in tamper_cases {
        let mut tampered = valid_beacon.clone();
        mutate(&mut tampered);
        *payload.lock().await = serde_json::to_vec(&tampered).unwrap();
        assert!(
            fetch_clearnet_beacon_verified(&beacon_url, None, true, Some(250))
                .await
                .is_err(),
            "M-06: tampered beacon field must be rejected"
        );
    }

    // Restore valid beacon and verify NET-10 Tor SOCKS5 circuit isolation + NET-09 SSRF block.
    *payload.lock().await = serde_json::to_vec(&valid_beacon).unwrap();
    let recorded_users = Arc::new(Mutex::new(Vec::<String>::new()));
    let (socks_addr, socks_shut) = spawn_recording_socks5_proxy(recorded_users.clone()).await;

    let via_tor = fetch_clearnet_beacon_verified(&beacon_url, Some(socks_addr), true, Some(250))
        .await
        .expect("beacon fetch over SOCKS5 must succeed");
    assert_eq!(via_tor.handle, "alice");
    let users = recorded_users.lock().await.clone();
    assert_eq!(users.len(), 1);
    assert!(
        users[0].starts_with("nmep-beacon-"),
        "NET-10: beacon fetch over SOCKS5 must pass isolated RFC 1929 credentials, got {}",
        users[0]
    );

    // NET-09: Non-canonical IP / internal hostnames must be blocked BEFORE touching SOCKS5.
    for blocked_url in [
        "http://2852039166/",
        "http://0x7f000001/",
        "http://127.1/",
        "http://0177.0.0.1/",
        "http://meta.internal/",
    ] {
        assert!(
            http_exchange_with_options(blocked_url, "GET", None, &[], Some(socks_addr), &[], false)
                .await
                .is_err(),
            "NET-09: SSRF target {blocked_url} must be blocked over SOCKS5"
        );
    }
    assert_eq!(
        recorded_users.lock().await.len(),
        1,
        "NET-09: blocked SSRF URLs must never reach the SOCKS5 proxy"
    );

    let _ = mock_shut.send(true);
    let _ = socks_shut.send(true);
}

#[tokio::test]
async fn net_15_net_17_net_18_http_hardening_and_rpc_query_binding() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair_a, a0_handle, _a1_handle) = start_quorum_pair(&shut_rx).await;

    let (_, invite_uri) =
        PendingContactInvite::generate_public_beacon(Vec::new(), Some(400)).unwrap();
    let dummy_beacon = build_clearnet_beacon_with_expiry(
        "alice",
        "http://127.0.0.1:8080/u/alice",
        &invite_uri,
        Vec::new(),
        500,
        DEFAULT_DOMAIN_BITS,
        400,
    )
    .unwrap();

    // NET-17: from_listener must reject invalid domain_bits (64, 2) and malformed handle.
    for (bad_handle, bad_bits) in [("alice", 64u8), ("alice", 2u8), ("bad\r\nhdr", 8u8)] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = ClearnetGatewayConfig {
            handle: bad_handle.to_string(),
            public_url: "http://127.0.0.1:8080/u/alice".to_string(),
            beacon: dummy_beacon.clone(),
            quorum_endpoints: Vec::new(),
            hosted_quorum: Some(a0_handle.clone()),
            epoch_ms: 500,
            domain_bits: bad_bits,
            socks5_proxy: None,
            epoch_override: Some(Arc::new(AtomicU64::new(300))),
        };
        assert!(
            ClearnetGatewayServer::from_listener(l, cfg).is_err(),
            "NET-17: invalid gateway config ({bad_handle:?}, {bad_bits}) must fail closed"
        );
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let gw_pub_url = format!("http://{gw_addr}/u/alice");
    let gw_beacon = build_clearnet_beacon_with_expiry(
        "alice",
        &gw_pub_url,
        &invite_uri,
        Vec::new(),
        500,
        DEFAULT_DOMAIN_BITS,
        400,
    )
    .unwrap();
    let gw = ClearnetGatewayServer::from_listener(
        listener,
        ClearnetGatewayConfig {
            handle: "alice".to_string(),
            public_url: gw_pub_url,
            beacon: gw_beacon,
            quorum_endpoints: vec![PinnedQuorumPair {
                peer0_addr: pair_a.peer0_addr.clone(),
                peer0_pubkey: pair_a.peer0_pubkey,
                peer1_addr: pair_a.peer1_addr.clone(),
                peer1_pubkey: pair_a.peer1_pubkey,
            }],
            hosted_quorum: Some(a0_handle.clone()),
            epoch_ms: 500,
            domain_bits: DEFAULT_DOMAIN_BITS,
            socks5_proxy: None,
            epoch_override: Some(Arc::new(AtomicU64::new(300))),
        },
    )
    .unwrap();
    let gw_shut = shut_rx.clone();
    tokio::spawn(async move {
        let _ = gw.run(gw_shut).await;
    });

    // NET-17: GET / 302 redirect carries security headers.
    let raw_get_root = format!("GET / HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n");
    let mut s = TcpStream::connect(gw_addr).await.unwrap();
    s.write_all(raw_get_root.as_bytes()).await.unwrap();
    let mut resp_buf = Vec::new();
    s.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(resp_str.starts_with("HTTP/1.1 302 Found\r\n"));
    assert!(resp_str.contains("X-Frame-Options: DENY"));
    assert!(resp_str.contains("Cache-Control: no-store"));

    // NET-18: Reject whitespace before ':', signed Content-Length, and duplicate Origin.
    let malformed_reqs = [
        format!(
            "POST /u/alice/drop HTTP/1.1\r\nHost: {gw_addr}\r\nContent-Length : 5\r\n\r\nhello"
        ),
        format!(
            "POST /u/alice/drop HTTP/1.1\r\nHost: {gw_addr}\r\nContent-Length: +5\r\n\r\nhello"
        ),
        format!(
            "POST /u/alice/drop HTTP/1.1\r\nHost: {gw_addr}\r\nOrigin: http://{gw_addr}\r\nOrigin: https://evil.test\r\nContent-Length: 0\r\n\r\n"
        ),
    ];
    for req in malformed_reqs {
        let mut s = TcpStream::connect(gw_addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let status_line = String::from_utf8_lossy(&out);
        assert!(
            status_line.starts_with("HTTP/1.1 400 "),
            "NET-18: malformed HTTP request must return 400, got: {status_line}"
        );
    }

    // NET-15: HTTP quorum RPC with extra query string (?node=0&pk=...) binds path-only AAD and succeeds.
    let rpc_url_with_query = format!(
        "http://{gw_addr}/nmep/v1/quorum?node=0&pk={}",
        encode_x25519_pubkey(&pair_a.peer0_pubkey)
    );
    let valid_masks = vec![
        PirMask::from_bytes(vec![0u8; (1usize << DEFAULT_DOMAIN_BITS) / 8]);
        FIXED_PIR_BATCH_SIZE
    ];
    let resp = quorum_rpc_exchange(
        &rpc_url_with_query,
        &pair_a.peer0_pubkey,
        &QuorumWireMessage::QueryPirBatch {
            epoch: 300,
            masks: valid_masks,
        },
        0,
        None,
        None,
        None,
    )
    .await
    .expect("NET-15: HTTP quorum RPC with query parameters must authenticate cleanly");
    assert!(matches!(resp, QuorumWireMessage::PirBatchResponse { .. }));

    // NET-15: Truncated HTTP response (EOF before Content-Length) must be rejected.
    let trunc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trunc_addr = trunc_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut c, _)) = trunc_listener.accept().await {
            let mut b = [0u8; 512];
            let _ = c.read(&mut b).await;
            let _ = c
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\nshort",
                )
                .await;
            let _ = c.shutdown().await;
        }
    });
    assert!(
        http_exchange_with_options(
            &format!("http://{trunc_addr}/test"),
            "GET",
            None,
            &[],
            None,
            &[],
            true,
        )
        .await
        .is_err(),
        "NET-15: truncated HTTP body shorter than Content-Length must fail closed"
    );

    let _ = shut_tx.send(true);
}

#[tokio::test]
async fn net_07_net_08_net_12_web_drop_chaff_slot_accounting_and_rate_limit_order() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair_a, a0_handle, a1_handle) = start_quorum_pair(&shut_rx).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let gw_pub_url = format!("http://{gw_addr}/u/alice");
    let drop_url = format!("{gw_pub_url}/drop");
    let (_, invite_uri) =
        PendingContactInvite::generate_public_beacon(Vec::new(), Some(400)).unwrap();
    let gw_beacon = build_clearnet_beacon_with_expiry(
        "alice",
        &gw_pub_url,
        &invite_uri,
        Vec::new(),
        500,
        DEFAULT_DOMAIN_BITS,
        400,
    )
    .unwrap();
    let gw = ClearnetGatewayServer::from_listener(
        listener,
        ClearnetGatewayConfig {
            handle: "alice".to_string(),
            public_url: gw_pub_url.clone(),
            beacon: gw_beacon,
            quorum_endpoints: vec![PinnedQuorumPair {
                peer0_addr: pair_a.peer0_addr.clone(),
                peer0_pubkey: pair_a.peer0_pubkey,
                peer1_addr: pair_a.peer1_addr.clone(),
                peer1_pubkey: pair_a.peer1_pubkey,
            }],
            hosted_quorum: Some(a0_handle.clone()),
            epoch_ms: 500,
            domain_bits: DEFAULT_DOMAIN_BITS,
            socks5_proxy: None,
            epoch_override: Some(Arc::new(AtomicU64::new(300))),
        },
    )
    .unwrap();
    let gw_handle = gw.handle();
    let gw_shut = shut_rx.clone();
    tokio::spawn(async move {
        let _ = gw.run(gw_shut).await;
    });

    // NET-07: Idle constant-rate tick emits 1 chaff VDPF write to BOTH peers of every pair.
    assert_eq!(a0_handle.subpoena_snapshot().await.pending_write_count, 0);
    assert_eq!(a1_handle.subpoena_snapshot().await.pending_write_count, 0);
    let flushed_real = gw_handle.tick_constant_rate_drop(300).await.unwrap();
    assert!(!flushed_real, "idle tick must report no real drop flushed");
    assert_eq!(
        a0_handle.subpoena_snapshot().await.pending_write_count,
        1,
        "NET-07: Peer 0 must receive 1 chaff write on idle epoch"
    );
    assert_eq!(
        a1_handle.subpoena_snapshot().await.pending_write_count,
        1,
        "NET-07: Peer 1 must receive 1 chaff write on idle epoch"
    );

    // NET-08: Multi-chunk web drops accurately account for (1 Intro + 4 chunks = 5 slots) in the 32-slot queue cap.
    // 6 drops * 5 slots = 30 <= 32 succeed; 7th drop needs 35 > 32 and must return 429 queue-full
    // BEFORE hitting the 8-req/min IP rate limit.
    let (_, _, html_bytes) =
        http_exchange_with_options(&gw_pub_url, "GET", None, &[], None, &[], true)
            .await
            .unwrap();
    let mut next_csrf = extract_csrf_token(&String::from_utf8_lossy(&html_bytes));
    let four_chunk_body = "a".repeat(12_500);

    for i in 0..6 {
        let form =
            format!("csrf_token={next_csrf}&sender_alias=s&subject=sub{i}&body={four_chunk_body}");
        let (st, _, resp) = http_exchange_with_options(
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
        assert_eq!(
            st,
            200,
            "drop #{i} (slots={}) must be accepted",
            (i + 1) * 5
        );
        next_csrf = extract_csrf_token(&String::from_utf8_lossy(&resp));
    }
    let form7 =
        format!("csrf_token={next_csrf}&sender_alias=s&subject=sub6&body={four_chunk_body}");
    let (st7, _, resp7) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        form7.as_bytes(),
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        st7, 429,
        "NET-08: 7th 5-slot web drop (35 > 32 slots) must be rejected with 429 queue-full"
    );
    let resp7_str = String::from_utf8_lossy(&resp7);
    assert!(
        resp7_str.contains("queue is temporarily full"),
        "NET-08: expected queue-full banner, got: {resp7_str}"
    );

    // NET-12: Exhaust the 8-request per-IP bucket (7 used above + 1 invalid-CSRF request = 8),
    // then verify a 9th request with an INVALID CSRF returns 429 (not 403), proving rate limiting
    // executes BEFORE CSRF verification/spending.
    let (st8, _, _) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        b"csrf_token=invalid&subject=x&body=y",
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(st8, 403, "8th request still within rate limit fails CSRF");

    let (st9, _, _) = http_exchange_with_options(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        b"csrf_token=invalid&subject=x&body=y",
        None,
        &[],
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        st9, 429,
        "NET-12: 9th request must return 429 rate-limit BEFORE CSRF validation"
    );

    let _ = shut_tx.send(true);
}
