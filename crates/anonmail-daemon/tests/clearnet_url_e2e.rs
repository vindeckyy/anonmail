use anonmail_crypto::DEFAULT_DOMAIN_BITS;
use anonmail_daemon::{
    clearnet::{
        fetch_clearnet_beacon_with_options, http_exchange_with_options, parse_clearnet_recipient,
    },
    engine::{
        ClearnetConfig, ControlRequest, ControlResponse, DaemonConfig, DaemonEngine,
        QuorumPairConfig,
    },
    quorum_server::{QuorumPeerHandle, QuorumPeerServer},
};
use anonmail_vault::{DeniableVault, KdfPreset, MIN_BLOCKS_PER_PARTITION};
use std::{
    path::PathBuf,
    sync::{atomic::AtomicU64, Arc},
};
use tokio::sync::watch;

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
    let subjects: Vec<String> = inbox.into_iter().map(|m| m.subject).collect();
    assert!(subjects.contains(&"Clearnet Drop".to_string()));
    assert!(subjects.contains(&"From Bob via HTTP Quorum".to_string()));
    assert!(subjects.contains(&"From Carol via Email Alias".to_string()));

    let _ = shut_tx.send(true);
    for vp in [&alice_vp, &bob_vp, &carol_vp] {
        let _ = std::fs::remove_file(vp);
    }
}
