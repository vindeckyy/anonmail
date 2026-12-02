use anonmail_crypto::DEFAULT_DOMAIN_BITS;
use anonmail_daemon::{
    clearnet::{fetch_clearnet_beacon, http_exchange, parse_clearnet_recipient},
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
    let p1_handle = p1.handle();
    let shut1 = shut.clone();
    tokio::spawn(async move {
        let _ = p1.run(false, shut1).await;
    });

    let p0 = QuorumPeerServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        0,
        p1_addr.clone(),
        500,
        DEFAULT_DOMAIN_BITS,
        32,
    )
    .await
    .unwrap();
    let p0_addr = p0.local_addr().to_string();
    let p0_handle = p0.handle();
    let shut0 = shut.clone();
    tokio::spawn(async move {
        let _ = p0.run(false, shut0).await;
    });

    (
        QuorumPairConfig {
            pair_id: format!("pair-{p0_addr}"),
            peer0_addr: p0_addr,
            peer1_addr: p1_addr,
        },
        p0_handle,
        p1_handle,
    )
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

    let mut alice = DaemonEngine::new(
        alice_vault,
        DaemonConfig {
            epoch_ms: 500,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs: vec![pair_a.clone(), pair_b.clone()],
            socks5_proxy: None,
            smtp_bind: None,
            imap_bind: None,
            control_bind: "127.0.0.1:0".parse().unwrap(),
            control_file: None,
            clearnet: Some(ClearnetConfig {
                handle: "alice".to_string(),
                http_bind: "127.0.0.1:0".parse().unwrap(),
                public_url: String::new(),
                hosted_quorum: Some(a0_handle.clone()),
                epoch_override: Some(epoch_override.clone()),
            }),
        },
        None,
    )
    .await
    .unwrap();

    let alice_public_url = alice.clearnet_public_url().unwrap();
    let alice_http_addr = alice.clearnet_local_addr().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());

    // Verify URL parsing across URL, .well-known, and email-style address forms.
    let parsed_u = parse_clearnet_recipient(&alice_public_url).unwrap();
    let parsed_email = parse_clearnet_recipient(&format!("alice@{alice_http_addr}")).unwrap();
    assert_eq!(parsed_u, parsed_email);

    // Verify GET /.well-known/nmep/alice returns valid PQ beacon JSON.
    let beacon = fetch_clearnet_beacon(&parsed_u.beacon_url, None)
        .await
        .unwrap();
    assert_eq!(beacon.handle, "alice");
    assert_eq!(beacon.public_url, alice_public_url);

    // Verify GET /u/alice HTML structure and accessibility markers.
    let (st_get, hdrs_get, html_bytes) = http_exchange(&alice_public_url, "GET", None, &[], None)
        .await
        .unwrap();
    assert_eq!(st_get, 200);
    let hdr_lower = hdrs_get.to_ascii_lowercase();
    assert!(hdr_lower.contains("content-security-policy: default-src 'none'"));
    let html_str = String::from_utf8_lossy(&html_bytes);
    assert!(html_str.contains("<html lang=\"en\""));
    assert!(html_str.contains("<main>"));
    assert!(html_str.contains("Switch to Light Theme"));
    assert!(!html_str.contains('\u{2014}'));

    // Verify POST /u/alice/drop validates empty subject with HTTP 400 [ERR] banner.
    let drop_url = format!("{alice_public_url}/drop");
    let (st_bad, _, bad_bytes) = http_exchange(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        b"sender_alias=tipster&subject=&body=hello",
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_bad, 400);
    assert!(String::from_utf8_lossy(&bad_bytes).contains("[ERR]"));

    // Verify valid browser drop submits blind VDPF writes into epoch 200 + 201 and delivers to Alice.
    let (st_ok, _, ok_bytes) = http_exchange(
        &drop_url,
        "POST",
        Some("application/x-www-form-urlencoded"),
        b"sender_alias=webtip&subject=Clearnet+Drop&body=Dropped+via+browser+URL&burn_after_read=1",
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_ok, 200);
    assert!(String::from_utf8_lossy(&ok_bytes).contains("[QUEUED]"));

    // Seal epoch 200 & 201 and let Alice PIR-scan them.
    a0_handle.seal_epoch(200).await.unwrap();
    b0_handle.seal_epoch(200).await.unwrap();
    alice.tick_epoch(201, 200).await.unwrap();
    a0_handle.seal_epoch(201).await.unwrap();
    b0_handle.seal_epoch(201).await.unwrap();
    alice.tick_epoch(202, 201).await.unwrap();

    // Now test Bob connecting directly via Clearnet HTTPS/HTTP quorum URL (/nmep/v1/quorum)
    // and Carol connecting via raw Noise TCP to the same Clearnet Email URL!
    let http_quorum_url = format!("http://{alice_http_addr}/nmep/v1/quorum");
    let bob_pairs = vec![
        QuorumPairConfig {
            pair_id: "http-pair".to_string(),
            peer0_addr: http_quorum_url,
            peer1_addr: pair_a.peer1_addr.clone(),
        },
        pair_b.clone(),
    ];

    let bob = DaemonEngine::new(
        bob_vault,
        DaemonConfig {
            epoch_ms: 500,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs: bob_pairs,
            socks5_proxy: None,
            smtp_bind: None,
            imap_bind: None,
            control_bind: "127.0.0.1:0".parse().unwrap(),
            control_file: None,
            clearnet: None,
        },
        None,
    )
    .await
    .unwrap();

    let carol = DaemonEngine::new(
        carol_vault,
        DaemonConfig {
            epoch_ms: 500,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs: vec![pair_a, pair_b],
            socks5_proxy: None,
            smtp_bind: None,
            imap_bind: None,
            control_bind: "127.0.0.1:0".parse().unwrap(),
            control_file: None,
            clearnet: None,
        },
        None,
    )
    .await
    .unwrap();

    // Cold send from Bob to http://.../u/alice and Carol to alice@host:port (no prior invite exchange!).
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

    // Epoch 202: Bob sends Intro PURB; seal 202.
    bob.tick_epoch(202, 201).await.unwrap();
    a0_handle.seal_epoch(202).await.unwrap();
    b0_handle.seal_epoch(202).await.unwrap();

    // Epoch 203: Alice PIR-scans 202 (completes Bob Intro); Bob writes DeferredEnvelope chunk; seal 203.
    alice.tick_epoch(203, 202).await.unwrap();
    bob.tick_epoch(203, 202).await.unwrap();
    a0_handle.seal_epoch(203).await.unwrap();
    b0_handle.seal_epoch(203).await.unwrap();

    // Epoch 204: Alice PIR-scans 203 (receives Bob message); Carol sends Intro PURB; seal 204.
    alice.tick_epoch(204, 203).await.unwrap();
    carol.tick_epoch(204, 203).await.unwrap();
    a0_handle.seal_epoch(204).await.unwrap();
    b0_handle.seal_epoch(204).await.unwrap();

    // Epoch 205: Alice PIR-scans 204 (completes Carol Intro); Carol writes DeferredEnvelope chunk; seal 205.
    alice.tick_epoch(205, 204).await.unwrap();
    carol.tick_epoch(205, 204).await.unwrap();
    a0_handle.seal_epoch(205).await.unwrap();
    b0_handle.seal_epoch(205).await.unwrap();

    // Epoch 206: Alice PIR-scans 205 (receives Carol message).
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
