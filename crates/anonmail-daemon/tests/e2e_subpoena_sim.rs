use anonmail_crypto::{vdpf::VdpfKey, DEFAULT_DOMAIN_BITS, PURB_LEN};
use anonmail_daemon::{
    engine::{ControlRequest, ControlResponse, DaemonConfig, DaemonEngine, QuorumPairConfig},
    quorum_server::{QuorumPeerHandle, QuorumPeerServer, QuorumWireMessage},
    wire::{NoiseStream, WireDirection, WireTapObserver, CLIENT_WRITE_REQ_FRAME},
};
use anonmail_vault::{DeniableVault, KdfPreset, MIN_BLOCKS_PER_PARTITION};
use rand_core::{OsRng, RngCore};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

fn temp_vault(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("anonmail_e2e_{name}_{nanos}.vault"))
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
async fn e2e_constant_rate_wire_tap_and_subpoena_simulation() {
    let (shut_tx, shut_rx) = watch::channel(false);
    let (pair_a, a0_handle, _a1_handle) = start_quorum_pair(&shut_rx).await;
    let (pair_b, b0_handle, _b1_handle) = start_quorum_pair(&shut_rx).await;
    let quorum_pairs = vec![pair_a.clone(), pair_b.clone()];

    let alice_vault_path = temp_vault("alice");
    let bob_vault_path = temp_vault("bob");
    DeniableVault::init(
        &alice_vault_path,
        "alice-decoy",
        "alice-real",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();
    DeniableVault::init(
        &bob_vault_path,
        "bob-decoy",
        "bob-real",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let alice_vault =
        DeniableVault::open(&alice_vault_path, "alice-real", KdfPreset::FastTest).unwrap();
    let bob_vault = DeniableVault::open(&bob_vault_path, "bob-real", KdfPreset::FastTest).unwrap();

    // Wire tap captures every (WireDirection, frame_byte_len) transmitted by Alice per epoch.
    let tap_log: Arc<Mutex<Vec<(WireDirection, usize)>>> = Arc::new(Mutex::new(Vec::new()));
    let tap_clone = tap_log.clone();
    let alice_tap: WireTapObserver = Arc::new(move |dir, len| {
        tap_clone.lock().unwrap().push((dir, len));
    });

    let mut alice = DaemonEngine::new(
        alice_vault,
        DaemonConfig {
            epoch_ms: 500,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs: quorum_pairs.clone(),
            socks5_proxy: None,
            smtp_bind: Some("127.0.0.1:0".parse().unwrap()),
            imap_bind: None,
            control_bind: "127.0.0.1:0".parse().unwrap(),
            control_file: None,
            clearnet: None,
        },
        Some(alice_tap),
    )
    .await
    .unwrap();

    let mut bob = DaemonEngine::new(
        bob_vault,
        DaemonConfig {
            epoch_ms: 500,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs,
            socks5_proxy: None,
            smtp_bind: None,
            imap_bind: Some("127.0.0.1:0".parse().unwrap()),
            control_bind: "127.0.0.1:0".parse().unwrap(),
            control_file: None,
            clearnet: None,
        },
        None,
    )
    .await
    .unwrap();

    let alice_smtp = alice.smtp_local_addr().unwrap();
    let bob_imap = bob.imap_local_addr().unwrap();
    alice.spawn_airlock_and_control(shut_rx.clone());
    bob.spawn_airlock_and_control(shut_rx.clone());

    // Step 1: Out-of-band invite and 1-RTT Oblivious Intro Handshake at epoch 100.
    let invite_uri = match alice
        .execute_control(ControlRequest::CreateInvite {
            petname: "bob".to_string(),
        })
        .await
    {
        ControlResponse::OkInvite { uri } => uri,
        other => panic!("unexpected create invite response: {other:?}"),
    };

    assert!(matches!(
        bob.execute_control(ControlRequest::AcceptInvite {
            petname: "alice".to_string(),
            uri: invite_uri,
        })
        .await,
        ControlResponse::OkUnit
    ));

    // Epoch 100: Bob emits Intro PURB, Alice emits Chaff, both quorums seal 100.
    alice.tick_epoch(100, 99).await.unwrap();
    bob.tick_epoch(100, 99).await.unwrap();
    a0_handle.seal_epoch(100).await.unwrap();
    b0_handle.seal_epoch(100).await.unwrap();

    // Epoch 101 (Idle 1): Alice PIR-reads sealed 100 (completes Intro!) while both emit Chaff.
    tap_log.lock().unwrap().clear();
    alice.tick_epoch(101, 100).await.unwrap();
    bob.tick_epoch(101, 100).await.unwrap();
    a0_handle.seal_epoch(101).await.unwrap();
    b0_handle.seal_epoch(101).await.unwrap();
    let ep101_frames = tap_log.lock().unwrap().clone();

    let alice_contacts = match alice.execute_control(ControlRequest::ListContacts).await {
        ControlResponse::OkContacts { contacts } => contacts,
        other => panic!("unexpected contacts: {other:?}"),
    };
    assert_eq!(alice_contacts[0].status, "ACTIVE");

    // Epoch 102 (Idle 2): pure idle epoch.
    tap_log.lock().unwrap().clear();
    alice.tick_epoch(102, 101).await.unwrap();
    bob.tick_epoch(102, 101).await.unwrap();
    a0_handle.seal_epoch(102).await.unwrap();
    b0_handle.seal_epoch(102).await.unwrap();
    let ep102_frames = tap_log.lock().unwrap().clone();

    // Inject a Byzantine slab-poisoning write into Pair A Peer 0 only during epoch 103
    // to verify VDPF proof rejection leaves honest slab traffic intact.
    {
        let mut poison_payload = [0u8; PURB_LEN];
        OsRng.fill_bytes(&mut poison_payload);
        let (mut bad_k0, _) =
            VdpfKey::generate_write(5, DEFAULT_DOMAIN_BITS, &poison_payload).unwrap();
        bad_k0.tree_cws[2].seed_cw[0] ^= 0x40;
        let mut s = NoiseStream::connect(&pair_a.peer0_addr, None, None)
            .await
            .unwrap();
        s.send_padded(
            &QuorumWireMessage::SubmitWrite {
                epoch: 103,
                write_id: [0xEEu8; 16],
                key: bad_k0,
            },
            CLIENT_WRITE_REQ_FRAME,
        )
        .await
        .unwrap();
        let _: QuorumWireMessage = s.recv().await.unwrap();
    }

    // Step 2: Alice submits a multi-chunk email (~4.8 KiB with EXIF-tagged JPEG) via 127.0.0.1 SMTP!
    let mut dirty_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0C];
    dirty_jpeg.extend_from_slice(b"ExifSecret");
    dirty_jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x55, 0xFF, 0xD9]);
    let big_body = "NMEP1-CONFIDENTIAL-CHUNK-CHECK ".repeat(140);
    let raw_smtp_mime = format!(
        "Received: from spy-host.lan ([10.0.0.4])\r\n\
         User-Agent: LeakAgent/1.0\r\n\
         From: <alice@anon.local>\r\n\
         To: <bob@anon.local>\r\n\
         X-AnonMail-Burn: true\r\n\
         Subject: Subpoena Test Multi-Chunk\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"smtpb\"\r\n\
         \r\n\
         --smtpb\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {big_body}\r\n\
         --smtpb\r\n\
         Content-Type: image/jpeg\r\n\
         Content-Disposition: attachment; filename=\"evidence.jpg\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {}\r\n\
         --smtpb--\r\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &dirty_jpeg)
    );

    let mut smtp_cli = TcpStream::connect(&alice_smtp).await.unwrap();
    let mut buf = [0u8; 4096];
    let _ = smtp_cli.read(&mut buf).await.unwrap();
    smtp_cli.write_all(b"EHLO localhost\r\n").await.unwrap();
    let _ = smtp_cli.read(&mut buf).await.unwrap();
    smtp_cli
        .write_all(b"MAIL FROM:<alice@anon.local>\r\n")
        .await
        .unwrap();
    let _ = smtp_cli.read(&mut buf).await.unwrap();
    smtp_cli
        .write_all(b"RCPT TO:<bob@anon.local>\r\n")
        .await
        .unwrap();
    let _ = smtp_cli.read(&mut buf).await.unwrap();
    smtp_cli.write_all(b"DATA\r\n").await.unwrap();
    let _ = smtp_cli.read(&mut buf).await.unwrap();
    smtp_cli
        .write_all(format!("{raw_smtp_mime}\r\n.\r\n").as_bytes())
        .await
        .unwrap();
    let n = smtp_cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("250"));
    smtp_cli.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(alice.drain_smtp_into_queue().await, 1);

    // Epochs 103 and 104: Alice transmits Chunk 0 and Chunk 1 (real ticks).
    tap_log.lock().unwrap().clear();
    alice.tick_epoch(103, 102).await.unwrap();
    bob.tick_epoch(103, 102).await.unwrap();
    a0_handle.seal_epoch(103).await.unwrap();
    b0_handle.seal_epoch(103).await.unwrap();
    let ep103_frames = tap_log.lock().unwrap().clone();

    tap_log.lock().unwrap().clear();
    alice.tick_epoch(104, 103).await.unwrap();
    bob.tick_epoch(104, 103).await.unwrap();
    a0_handle.seal_epoch(104).await.unwrap();
    b0_handle.seal_epoch(104).await.unwrap();
    let ep104_frames = tap_log.lock().unwrap().clone();

    // Epochs 105 and 106: Idle 3 & Idle 4; Bob receives Chunk 1 in 105 and completes assembly.
    tap_log.lock().unwrap().clear();
    alice.tick_epoch(105, 104).await.unwrap();
    bob.tick_epoch(105, 104).await.unwrap();
    a0_handle.seal_epoch(105).await.unwrap();
    b0_handle.seal_epoch(105).await.unwrap();
    let ep105_frames = tap_log.lock().unwrap().clone();

    alice.tick_epoch(106, 105).await.unwrap();
    bob.tick_epoch(106, 105).await.unwrap();
    a0_handle.seal_epoch(106).await.unwrap();
    b0_handle.seal_epoch(106).await.unwrap();

    // Assertion A: Passive wire tap sees identical frame vectors across idle and send epochs!
    assert_eq!(ep101_frames, ep102_frames, "idle epoch frames diverged");
    assert_eq!(
        ep101_frames, ep103_frames,
        "send chunk 0 wire traffic must be identical to idle chaff traffic"
    );
    assert_eq!(
        ep101_frames, ep104_frames,
        "send chunk 1 wire traffic must be identical to idle chaff traffic"
    );
    assert_eq!(ep101_frames, ep105_frames);

    let alice_status = alice.status().unwrap();
    assert_eq!(alice_status.real_ticks, 2);
    assert_eq!(alice_status.chaff_ticks, 5);
    assert_eq!(alice_status.queued_outbound_chunks, 0);

    // Assertion B: Subpoena inspection of Peer A0's RAM snapshot.
    let snap = a0_handle.subpoena_snapshot().await;
    assert_eq!(snap.disk_files_created, 0);
    assert_eq!(snap.user_identifiers_held, 0);
    assert_eq!(
        snap.rejected_poison_writes, 1,
        "poisoned write must be dropped"
    );
    assert!(
        snap.latest_slab_entropy_bits > 7.95,
        "sealed RAM slab must look like uniform random noise: {}",
        snap.latest_slab_entropy_bits
    );
    // Every epoch saw exactly 2 client writes (Alice + Bob), indistinguishable between idle and send.
    for ep in [101u64, 102, 103, 104, 105, 106] {
        assert_eq!(snap.accepted_writes_per_epoch.get(&ep), Some(&2));
    }

    // Assertion C: Bob received sanitized multi-chunk email and can read & expunge via 127.0.0.1 IMAP!
    let bob_inbox = match bob.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected bob inbox: {other:?}"),
    };
    assert_eq!(bob_inbox.len(), 1);
    assert_eq!(bob_inbox[0].subject, "Subpoena Test Multi-Chunk");
    assert!(bob_inbox[0].burn_after_read);

    let mut imap_cli = TcpStream::connect(&bob_imap).await.unwrap();
    let _ = imap_cli.read(&mut buf).await.unwrap();
    imap_cli
        .write_all(b"T1 LOGIN bob local\r\nT2 SELECT INBOX\r\nT3 FETCH 1 (BODY[])\r\n")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let mut fetched = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(
            std::time::Duration::from_millis(40),
            imap_cli.read(&mut chunk),
        )
        .await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(k)) => fetched.extend_from_slice(&chunk[..k]),
            Ok(Err(_)) => break,
        }
    }
    let imap_text = String::from_utf8_lossy(&fetched);
    assert!(imap_text.contains("Subpoena Test Multi-Chunk"));
    assert!(imap_text.contains("NMEP1-CONFIDENTIAL-CHUNK-CHECK"));
    assert!(!imap_text.contains("LeakAgent"));
    assert!(!imap_text.contains("spy-host.lan"));

    // Verify burn-on-read shreds the message in Bob's vault when opened via daemon control RPC.
    let read_out = match bob
        .execute_control(ControlRequest::ReadMessage {
            id_hex: bob_inbox[0].id_hex.clone(),
            trigger_burn: true,
        })
        .await
    {
        ControlResponse::OkRead { message } => message,
        other => panic!("unexpected read output: {other:?}"),
    };
    assert!(read_out.burned_now);
    assert_eq!(read_out.attachments.len(), 1);
    assert_eq!(read_out.attachments[0].filename, "evidence.jpg");
    assert!(
        !read_out.attachments[0]
            .data
            .windows(10)
            .any(|w| w == b"ExifSecret"),
        "EXIF must be stripped from delivered attachment"
    );

    let bob_inbox_after = match bob.execute_control(ControlRequest::ListInbox).await {
        ControlResponse::OkInbox { messages } => messages,
        other => panic!("unexpected bob inbox after burn: {other:?}"),
    };
    assert!(
        bob_inbox_after.is_empty(),
        "burn-on-read must erase message"
    );

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&alice_vault_path);
    let _ = std::fs::remove_file(&bob_vault_path);
}
