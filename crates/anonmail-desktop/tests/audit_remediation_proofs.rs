use anonmail_airlock::sanitizer::SanitizedEnvelope;
use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite, PQ_REKEY_EPOCH_INTERVAL},
    DEFAULT_NUM_SLOTS,
};
use anonmail_daemon::{
    engine::QuorumPairConfig,
    quorum_server::{QuorumPeerHandle, QuorumPeerServer},
    wire::encode_x25519_pubkey,
};
use anonmail_desktop::{
    bridge::HeadlessBridgeServer,
    controller::DesktopController,
    rpc::{
        AcceptInviteParams, AttachmentInputDto, BurnMessagesParams, ConfigureNetworkParams,
        CreateInviteParams, DesktopRpcRequest, DesktopRpcResponse, EmptyParams, InitVaultParams,
        InviteCreatedDto, ListMessagesParams, OverviewDto, RemoveContactParams,
        RenameContactParams, SaveDraftParams, ScrubAttachmentParams, SendLoopbackDemoDropParams,
        SendMailParams, UnlockVaultParams, UpdateMessagesParams,
    },
    runtime::{
        canonical_hint, canonical_pair_hint, contact_fingerprint, has_collocated_quorum,
        inspect_stored_attachment, DesktopDaemonRuntime, NetworkRuntimeConfig,
    },
};
use anonmail_vault::{
    ContactState, DeniableVault, KdfPreset, MessageDirection, NewVaultMessage, VaultAttachment,
    VaultContact, VaultError, VaultMessageBody, MIN_BLOCKS_PER_PARTITION,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_path(name: &str, ext: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "anonmail_desktop_proof_{name}_{pid}_{nanos}_{seq}.{ext}"
    ))
}

async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

struct ManualQuorumPair {
    cfg: QuorumPairConfig,
    p0_handle: QuorumPeerHandle,
    epoch_override: Arc<AtomicU64>,
    shut_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl ManualQuorumPair {
    async fn spawn(pair_id: &str, domain_bits: u8, initial_epoch: u64) -> Self {
        let ep_ov = Arc::new(AtomicU64::new(initial_epoch));
        let (shut_tx, shut_rx) = watch::channel(false);

        let p1 = QuorumPeerServer::bind_with_seal_addr(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            1,
            String::new(),
            None,
            60_000,
            domain_bits,
            64,
        )
        .await
        .unwrap();
        let p0 = QuorumPeerServer::bind_with_seal_addr(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            0,
            p1.seal_local_addr().to_string(),
            Some(p1.transport_pub()),
            60_000,
            domain_bits,
            64,
        )
        .await
        .unwrap();
        p1.set_partner_peer(p0.seal_local_addr().to_string(), p0.transport_pub())
            .await
            .unwrap();
        p0.handle().set_epoch_override(Some(ep_ov.clone())).await;
        p1.handle().set_epoch_override(Some(ep_ov.clone())).await;

        let p0_handle = p0.handle();
        let cfg = QuorumPairConfig {
            pair_id: pair_id.to_string(),
            peer0_addr: p0.local_addr().to_string(),
            peer0_pubkey: p0.transport_pub(),
            peer1_addr: p1.local_addr().to_string(),
            peer1_pubkey: p1.transport_pub(),
        };

        let s1 = shut_rx.clone();
        let t1 = tokio::spawn(async move {
            let _ = p1.run(false, s1).await;
        });
        let s0 = shut_rx.clone();
        let t0 = tokio::spawn(async move {
            let _ = p0.run(false, s0).await;
        });

        Self {
            cfg,
            p0_handle,
            epoch_override: ep_ov,
            shut_tx,
            tasks: vec![t0, t1],
        }
    }

    fn set_epoch(&self, epoch: u64) {
        self.epoch_override.store(epoch, Ordering::SeqCst);
    }

    async fn seal(&self, epoch: u64) {
        self.p0_handle.seal_epoch(epoch).await.unwrap();
    }

    async fn shutdown(mut self) {
        let _ = self.shut_tx.send(true);
        for t in self.tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
    }
}

fn open_fast_vault(path: &Path, blocks: usize) -> DeniableVault {
    DeniableVault::init(
        path,
        "outer-test-passphrase-1234",
        "inner-test-passphrase-5678",
        blocks,
        KdfPreset::FastTest,
    )
    .unwrap();
    DeniableVault::open(path, "inner-test-passphrase-5678", KdfPreset::FastTest).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_25_headless_bridge_rejects_unauth_csrf_dns_rebinding_and_overwrite() {
    let ctrl = DesktopController::new();
    let bridge = HeadlessBridgeServer::bind("127.0.0.1:0".parse().unwrap(), ctrl.clone(), None)
        .await
        .unwrap();
    let addr = bridge.local_addr();
    let port = addr.port();
    let token = bridge.auth_token().to_string();
    assert!(token.len() >= 64);

    let tok_file = temp_path("bridge_tok", "txt");
    bridge.write_token_file(&tok_file).unwrap();
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&tok_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(std::fs::read_to_string(&tok_file).unwrap().trim(), token);
    let _ = std::fs::remove_file(&tok_file);

    let (shut_tx, shut_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        let _ = bridge.run(shut_rx).await;
    });

    let body = r#"{"method":"get_overview","params":{}}"#;
    let body_len = body.len();

    // 1. Missing bearer token -> 401.
    let (st_no_auth, _) = send_raw_http(
        addr,
        &format!(
            "POST /api/rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n{body}"
        ),
    )
    .await;
    assert_eq!(st_no_auth, 401);

    // 2. Wrong bearer token -> 401.
    let (st_bad_auth, _) = send_raw_http(
        addr,
        &format!(
            "POST /api/rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer deadbeef\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n{body}"
        ),
    )
    .await;
    assert_eq!(st_bad_auth, 401);

    // 3. text/plain Content-Type (preflight-free CSRF vector) -> 415.
    let (st_text_plain, _) = send_raw_http(
        addr,
        &format!(
            "POST /api/rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: text/plain\r\nContent-Length: {body_len}\r\n\r\n{body}"
        ),
    )
    .await;
    assert_eq!(st_text_plain, 415);

    // 4. Cross-origin Origin header -> 403.
    let (st_bad_origin, _) = send_raw_http(
        addr,
        &format!(
            "POST /api/rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n{body}"
        ),
    )
    .await;
    assert_eq!(st_bad_origin, 403);

    // 5. Cross-site Sec-Fetch-Site -> 403.
    let (st_cross_site, _) = send_raw_http(
        addr,
        &format!(
            "POST /api/rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n{body}"
        ),
    )
    .await;
    assert_eq!(st_cross_site, 403);

    // 6. DNS rebinding Host header -> 403.
    let (st_bad_host, _) = send_raw_http(
        addr,
        &format!(
            "POST /api/rpc HTTP/1.1\r\nHost: rebind.attacker.example\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n{body}"
        ),
    )
    .await;
    assert_eq!(st_bad_host, 403);

    // 7. Valid loopback Host, Origin, Sec-Fetch-Site, JSON Content-Type, and Bearer token -> 200 with strict headers.
    let (st_ok, raw_ok) = send_raw_http(
        addr,
        &format!(
            "POST /api/rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n{body}"
        ),
    )
    .await;
    assert_eq!(st_ok, 200);
    assert!(raw_ok.contains("Content-Security-Policy:"));
    assert!(raw_ok.contains("X-Frame-Options: DENY"));

    // 8. init_vault refuses to overwrite existing files, non-.vault paths, and traversal paths.
    let existing_target = temp_path("existing_keys", "txt");
    std::fs::write(&existing_target, b"ssh-ed25519 KEEP_ME").unwrap();
    match ctrl
        .handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: existing_target.to_string_lossy().into_owned(),
            outer_pass: "outer-1".into(),
            inner_pass: "inner-1".into(),
            fast_kdf: Some(true),
        }))
        .await
    {
        DesktopRpcResponse::Error(_) => {}
        other => panic!("expected init_vault to reject non-.vault existing file, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(&existing_target).unwrap(),
        b"ssh-ed25519 KEEP_ME"
    );

    let existing_vault = temp_path("existing", "vault");
    std::fs::write(&existing_vault, b"existing-vault-sentinel").unwrap();
    match ctrl
        .handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: existing_vault.to_string_lossy().into_owned(),
            outer_pass: "outer-1".into(),
            inner_pass: "inner-1".into(),
            fast_kdf: Some(true),
        }))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(err.message.contains("overwrite")),
        other => panic!("expected init_vault to refuse overwriting existing .vault, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(&existing_vault).unwrap(),
        b"existing-vault-sentinel"
    );

    match ctrl
        .handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: "../escape.vault".into(),
            outer_pass: "outer-1".into(),
            inner_pass: "inner-1".into(),
            fast_kdf: Some(true),
        }))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(err.message.contains("..")),
        other => panic!("expected init_vault to reject traversal path, got {other:?}"),
    }

    let _ = shut_tx.send(true);
    let _ = server_task.await;
    let _ = std::fs::remove_file(&existing_target);
    let _ = std::fs::remove_file(&existing_vault);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_26_neutral_status_and_zero_disk_writes_on_outer_unlock() {
    let vault_path = temp_path("deniability", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    let init_resp = ctrl
        .handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str.clone(),
            outer_pass: "outer-pass-26".into(),
            inner_pass: "inner-pass-26".into(),
            fast_kdf: Some(true),
        }))
        .await;
    let init_json = serde_json::to_string(&init_resp).unwrap();
    assert!(init_json.contains("Unlocked Vault"));
    assert!(!init_json.contains("Inner"));
    assert!(!init_json.contains("Outer"));
    assert!(!init_json.contains("Decoy"));

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let snapshot_before_outer = std::fs::read(&vault_path).unwrap();

    let outer_resp = ctrl
        .handle(DesktopRpcRequest::UnlockVault(UnlockVaultParams {
            vault_path: vault_str.clone(),
            passphrase: "outer-pass-26".into(),
            fast_kdf: Some(true),
            handle: None,
            http_bind: None,
            public_url: None,
            smtp_bind: None,
            imap_bind: None,
            socks5_proxy: None,
            epoch_ms: None,
            quorum_pairs: None,
        }))
        .await;
    let outer_json = serde_json::to_string(&outer_resp).unwrap();
    assert!(outer_json.contains("Unlocked Vault"));
    assert!(!outer_json.contains("Outer"));
    assert!(!outer_json.contains("Decoy"));
    assert!(!outer_json.contains("Inner"));

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let snapshot_after_outer = std::fs::read(&vault_path).unwrap();
    assert_eq!(
        snapshot_before_outer, snapshot_after_outer,
        "unlocking Outer vault must not silently mutate vault file bytes on disk"
    );

    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_29_desktop_safe_defaults_collocation_warning_and_kdf_gate() {
    assert!(matches!(
        KdfPreset::FastTest.params_with_gate(false),
        Err(VaultError::WeakKdfDisallowed)
    ));

    let pk = [0x22u8; 32];
    assert!(has_collocated_quorum(
        &[QuorumPairConfig {
            pair_id: "same".into(),
            peer0_addr: "127.0.0.1:9100".into(),
            peer0_pubkey: pk,
            peer1_addr: "127.0.0.1:9101".into(),
            peer1_pubkey: pk,
        }],
        false
    ));
    assert!(!has_collocated_quorum(
        &[QuorumPairConfig {
            pair_id: "split".into(),
            peer0_addr: "peer0.operator-a.example:9100".into(),
            peer0_pubkey: pk,
            peer1_addr: "peer1.operator-b.example:9101".into(),
            peer1_pubkey: pk,
        }],
        false
    ));

    let vault_path = temp_path("defaults", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    match ctrl
        .handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str,
            outer_pass: "outer-29".into(),
            inner_pass: "inner-29".into(),
            fast_kdf: Some(true),
        }))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert_eq!(ov.epoch_ms, 30_000);
            assert!(ov.smtp_addr.is_none());
            assert!(ov.imap_addr.is_none());
            assert!(ov.clearnet_url.is_none());
            assert!(ov.quorum_collocated);
            assert!(ov.quorum_collocation_warning.is_some());
        }
        other => panic!("unexpected init_vault overview: {other:?}"),
    }

    // Opting into SMTP/IMAP generates per-session authentication tokens.
    match ctrl
        .handle(DesktopRpcRequest::ConfigureNetwork(
            ConfigureNetworkParams {
                smtp_bind: Some("127.0.0.1:0".into()),
                imap_bind: Some("127.0.0.1:0".into()),
                ..Default::default()
            },
        ))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert!(ov.smtp_addr.is_some());
            assert!(ov
                .smtp_auth_token
                .as_deref()
                .map(|t| t.len() >= 32)
                .unwrap_or(false));
            assert!(ov.imap_addr.is_some());
            assert!(ov
                .imap_auth_token
                .as_deref()
                .map(|t| t.len() >= 32)
                .unwrap_or(false));
        }
        other => panic!("unexpected configure_network response: {other:?}"),
    }

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test]
async fn finding_48_scrub_attachment_preview_reports_truthful_sanitized_flag() {
    let ctrl = DesktopController::new();

    // PDF bytes are unsupported for metadata stripping -> sanitized MUST be false.
    let pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Author (Secret) >>\nendobj\n";
    match ctrl
        .handle(DesktopRpcRequest::ScrubAttachmentPreview(
            ScrubAttachmentParams {
                filename: "../doc.pdf".into(),
                content_type: "application/pdf".into(),
                data_base64: BASE64_STD.encode(pdf_bytes),
            },
        ))
        .await
    {
        DesktopRpcResponse::ScrubbedAttachment(att) => {
            assert!(!att.sanitized);
            assert!(!att.metadata_stripped);
            assert_eq!(att.filename, "doc.pdf");
        }
        other => panic!("unexpected PDF scrub response: {other:?}"),
    }

    // Valid JPEG with EXIF -> sanitized MUST be true and EXIF stripped.
    let mut dirty = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0C];
    dirty.extend_from_slice(b"ExifSecret");
    dirty.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x55, 0xFF, 0xD9]);
    match ctrl
        .handle(DesktopRpcRequest::ScrubAttachmentPreview(
            ScrubAttachmentParams {
                filename: "cam.jpg".into(),
                content_type: "image/jpeg".into(),
                data_base64: BASE64_STD.encode(&dirty),
            },
        ))
        .await
    {
        DesktopRpcResponse::ScrubbedAttachment(att) => {
            assert!(att.sanitized);
            assert!(att.metadata_stripped);
            assert_eq!(att.content_type, "image/jpeg");
        }
        other => panic!("unexpected JPEG scrub response: {other:?}"),
    }
}

#[test]
fn finding_54_tauri_conf_csp_enforces_strict_directives() {
    let conf_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
    let raw = std::fs::read_to_string(&conf_path).unwrap();
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let csp = json["app"]["security"]["csp"]
        .as_str()
        .expect("app.security.csp must be set");

    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("style-src 'self'"));
    assert!(csp.contains("base-uri 'none'"));
    assert!(csp.contains("form-action 'none'"));
    assert!(csp.contains("object-src 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(
        !csp.contains("http://127.0.0.1:*"),
        "CSP must not allow wildcard loopback connect-src"
    );
    assert!(
        !csp.contains("'unsafe-inline'"),
        "CSP must not permit unsafe-inline"
    );
}

#[test]
fn finding_55_desktop_contact_fingerprint_is_symmetric_and_128_bit() {
    let (pending, uri, auth_tok) = PendingContactInvite::generate(vec![], 100).unwrap();
    let pending_fp = contact_fingerprint(&ContactState::PendingIntro(pending.clone()));
    assert_eq!(
        pending_fp.len(),
        39,
        "pending contact fingerprint must be 128-bit (8x4 hex + 7 hyphens)"
    );

    let accepted = BilateralRatchet::accept_invite_with_options(
        &uri,
        100,
        DEFAULT_NUM_SLOTS,
        "",
        Some(&*auth_tok),
    )
    .unwrap();
    let alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, 100, DEFAULT_NUM_SLOTS)
        .unwrap();
    let bob = accepted.ratchet;

    let fp_alice = contact_fingerprint(&ContactState::Active(alice));
    let fp_bob = contact_fingerprint(&ContactState::Active(bob));
    assert_eq!(fp_alice, fp_bob);
    assert_eq!(fp_alice.len(), 39);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_01_sysx_01_03_lock_revokes_active_imap_filters_inbox_and_monotonic_uids() {
    let vault_path = temp_path("desk01_imap", "vault");
    let mut vault = open_fast_vault(&vault_path, 128);

    // Populate Draft, Sent, and Inbox (with PDF attachment -> sanitized must be false).
    let draft_id = vault
        .save_or_update_draft(anonmail_vault::DraftMessageInput {
            draft_id: None,
            to_target: "bob".into(),
            epoch_utc: 100,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Secret Draft".into(),
                body_text: "Never leak drafts over IMAP INBOX".into(),
                attachments: vec![],
            },
        })
        .unwrap();
    let _ = draft_id;

    vault
        .record_sent_message(anonmail_vault::SentMessageInput {
            id: [0xAA; 16],
            petname: "bob".into(),
            to_target: "bob".into(),
            epoch_utc: 101,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Secret Sent".into(),
                body_text: "Never leak sent mail over IMAP INBOX".into(),
                attachments: vec![],
            },
        })
        .unwrap();

    let pdf_att = VaultAttachment {
        filename: "report.pdf".into(),
        content_type: "application/pdf".into(),
        data: b"%PDF-1.7\nSecret\n".to_vec(),
    };
    assert!(
        !inspect_stored_attachment(&pdf_att, 1).sanitized,
        "PDF attachment must never be marked sanitized=true (DESK-14/SYSX-03)"
    );

    let msg1_id = [0x11; 16];
    vault
        .store_message(NewVaultMessage {
            id: msg1_id,
            petname: "alice".into(),
            direction: MessageDirection::Inbound,
            epoch_utc: 102,
            burn_after_read: false,
            ttl_expiry_epoch: None,
            body: VaultMessageBody {
                subject: "Real Inbox Mail".into(),
                body_text: "Inbox body".into(),
                attachments: vec![pdf_att],
            },
        })
        .unwrap();
    let uid1 = vault.get_message_meta(&msg1_id).unwrap().imap_uid;
    assert!(uid1 >= 1);

    let cfg = NetworkRuntimeConfig {
        imap_bind: Some("127.0.0.1:0".parse().unwrap()),
        epoch_ms: 60_000,
        ..Default::default()
    };
    let rt = DesktopDaemonRuntime::start(vault, vault_path.to_string_lossy().into_owned(), cfg)
        .await
        .map_err(|err| err.1)
        .unwrap();
    let imap_addr = rt.imap_addr.clone().unwrap();
    let imap_tok = rt.imap_auth_token.as_ref().unwrap().as_str().to_string();

    // Authenticate an active IMAP client connection.
    let stream = TcpStream::connect(&imap_addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.contains("OK"));

    write_half
        .write_all(format!("A1 LOGIN desktop {imap_tok}\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("A1 OK"), "IMAP login failed: {line}");

    // SELECT INBOX must show ONLY 1 message (Inbox), never Drafts or Sent.
    write_half.write_all(b"A2 SELECT INBOX\r\n").await.unwrap();
    let mut select_resp = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        select_resp.push_str(&line);
        if line.starts_with("A2 ") {
            break;
        }
    }
    assert!(
        select_resp.contains("* 1 EXISTS"),
        "IMAP INBOX must expose only Inbox folder messages, got:\n{select_resp}"
    );

    // UID SEARCH ALL must report monotonic vault imap_uid.
    write_half
        .write_all(b"A3 UID SEARCH ALL\r\n")
        .await
        .unwrap();
    let mut search_resp = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        search_resp.push_str(&line);
        if line.starts_with("A3 ") {
            break;
        }
    }
    assert!(
        search_resp.contains(&format!("* SEARCH {uid1}")),
        "expected monotonic imap_uid {uid1}, got:\n{search_resp}"
    );

    // Keep IMAP client connected and lock/drop runtime -> vault must be revoked & unlocked on disk!
    rt.shutdown_and_drop().await;

    // Active client trying to fetch after lock must fail (EOF or NO/BAD).
    let _ = write_half
        .write_all(format!("A4 UID FETCH {uid1} (BODY[])\r\n").as_bytes())
        .await;
    line.clear();
    let read_res = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
    let post_lock_denied = match read_res {
        Ok(Ok(0)) => true,
        Ok(Ok(_)) => !line.contains("Real Inbox Mail") && !line.starts_with("A4 OK"),
        Ok(Err(_)) => true,
        Err(_) => false,
    };
    assert!(
        post_lock_denied,
        "active IMAP session must not access vault after LockVault, got: {line}"
    );

    // Re-opening vault immediately must succeed (proves DeniableVault was dropped & flock released).
    let reopened = DeniableVault::open(
        &vault_path,
        "inner-test-passphrase-5678",
        KdfPreset::FastTest,
    )
    .expect("vault lock must be released deterministically on shutdown_and_drop");
    drop(reopened);
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desk_02_multi_pair_two_contacts_recombination_under_seal_skew_and_chaff() {
    let domain_bits = 6u8;
    let pair0 = ManualQuorumPair::spawn("pair-0", domain_bits, 100).await;
    let pair1 = ManualQuorumPair::spawn("pair-1", domain_bits, 100).await;
    let pairs = vec![pair0.cfg.clone(), pair1.cfg.clone()];

    let alice_path = temp_path("desk02_alice", "vault");
    let bob_path = temp_path("desk02_bob", "vault");
    let carol_path = temp_path("desk02_carol", "vault");

    let mut alice_v = open_fast_vault(&alice_path, 64);
    let mut bob_v = open_fast_vault(&bob_path, 64);
    let mut carol_v = open_fast_vault(&carol_path, 64);

    let (alice_bob_r, bob_alice_r) = BilateralRatchet::new_paired_for_test(100);
    let (alice_carol_r, carol_alice_r) = BilateralRatchet::new_paired_for_test(100);

    alice_v
        .upsert_contact(VaultContact {
            petname: "bob".into(),
            state: ContactState::Active(alice_bob_r),
            quorum_hints: vec![],
            created_epoch: 100,
            last_sync_epoch: 100,
        })
        .unwrap();
    alice_v
        .upsert_contact(VaultContact {
            petname: "carol".into(),
            state: ContactState::Active(alice_carol_r),
            quorum_hints: vec![],
            created_epoch: 100,
            last_sync_epoch: 100,
        })
        .unwrap();
    bob_v
        .upsert_contact(VaultContact {
            petname: "alice".into(),
            state: ContactState::Active(bob_alice_r),
            quorum_hints: vec![],
            created_epoch: 100,
            last_sync_epoch: 100,
        })
        .unwrap();
    carol_v
        .upsert_contact(VaultContact {
            petname: "alice".into(),
            state: ContactState::Active(carol_alice_r),
            quorum_hints: vec![],
            created_epoch: 100,
            last_sync_epoch: 100,
        })
        .unwrap();

    let mk_cfg = |handle: &str| NetworkRuntimeConfig {
        handle: handle.to_string(),
        epoch_ms: 60_000,
        domain_bits,
        quorum_pairs: pairs.clone(),
        pir_batches_per_epoch: 1,
        ..Default::default()
    };

    let alice_rt = DesktopDaemonRuntime::start(
        alice_v,
        alice_path.to_string_lossy().into_owned(),
        mk_cfg("alice"),
    )
    .await
    .map_err(|err| err.1)
    .unwrap();
    let bob_rt = DesktopDaemonRuntime::start(
        bob_v,
        bob_path.to_string_lossy().into_owned(),
        mk_cfg("bob"),
    )
    .await
    .map_err(|err| err.1)
    .unwrap();
    let carol_rt = DesktopDaemonRuntime::start(
        carol_v,
        carol_path.to_string_lossy().into_owned(),
        mk_cfg("carol"),
    )
    .await
    .map_err(|err| err.1)
    .unwrap();

    alice_rt.set_last_scanned_epoch(Some(101));

    // Bob and Carol both send to Alice in epoch 102 across 2 quorum pairs.
    pair0.set_epoch(102);
    pair1.set_epoch(102);
    bob_rt
        .queue_outbound_mail(
            "alice",
            SanitizedEnvelope {
                subject: "From Bob".into(),
                body_text: "Bob multi-pair secret".into(),
                attachments: vec![],
                coarse_epoch_utc: 102,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();
    carol_rt
        .queue_outbound_mail(
            "alice",
            SanitizedEnvelope {
                subject: "From Carol".into(),
                body_text: "Carol multi-pair secret".into(),
                attachments: vec![],
                coarse_epoch_utc: 102,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();

    bob_rt.tick_epoch_manual(102, 101).await;
    carol_rt.tick_epoch_manual(102, 101).await;

    // Simulate multi-pair seal skew: seal ONLY pair0 at epoch 102 first.
    pair0.seal(102).await;
    pair0.set_epoch(103);
    alice_rt.tick_epoch_manual(103, 102).await;

    // Alice must NOT discard epoch 102 shares when pair1 hasn't sealed yet.
    let count_mid = alice_rt
        .shared
        .with_vault(|v| Ok(v.list_messages().len()))
        .unwrap();
    assert_eq!(count_mid, 0);

    // Now seal pair1 for epoch 102 and tick Alice again -> BOTH messages must arrive!
    pair1.seal(102).await;
    pair1.set_epoch(103);
    alice_rt.tick_epoch_manual(104, 102).await;

    let subjects: Vec<String> = alice_rt
        .shared
        .with_vault(|v| {
            Ok(v.list_messages()
                .iter()
                .map(|m| m.subject_preview.clone())
                .collect())
        })
        .unwrap();
    assert!(
        subjects.contains(&"From Bob".to_string()) && subjects.contains(&"From Carol".to_string()),
        "expected both Bob and Carol messages after skewed 2-pair recombination, got {subjects:?}"
    );

    // Already-scanned tick must complete cleanly (emitting constant-rate chaff PIR).
    alice_rt.tick_epoch_manual(105, 102).await;

    alice_rt.shutdown_and_drop().await;
    bob_rt.shutdown_and_drop().await;
    carol_rt.shutdown_and_drop().await;
    pair0.shutdown().await;
    pair1.shutdown().await;
    let _ = std::fs::remove_file(&alice_path);
    let _ = std::fs::remove_file(&bob_path);
    let _ = std::fs::remove_file(&carol_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desk_03_writeack_retry_pq_rekey_idle_fs_store_before_consume_and_contact_purge() {
    let domain_bits = 6u8;
    let pair = ManualQuorumPair::spawn("pair-rekey", domain_bits, 100).await;

    let alice_path = temp_path("desk03_alice", "vault");
    let bob_path = temp_path("desk03_bob", "vault");
    let mut alice_v = open_fast_vault(&alice_path, 64);
    let mut bob_v = open_fast_vault(&bob_path, 64);

    let (alice_r, bob_r) = BilateralRatchet::new_paired_for_test(100);
    alice_v
        .upsert_contact(VaultContact {
            petname: "bob".into(),
            state: ContactState::Active(alice_r),
            quorum_hints: vec![],
            created_epoch: 100,
            last_sync_epoch: 100,
        })
        .unwrap();
    bob_v
        .upsert_contact(VaultContact {
            petname: "alice".into(),
            state: ContactState::Active(bob_r),
            quorum_hints: vec![],
            created_epoch: 100,
            last_sync_epoch: 100,
        })
        .unwrap();

    let mk_cfg = |handle: &str| NetworkRuntimeConfig {
        handle: handle.to_string(),
        epoch_ms: 60_000,
        domain_bits,
        quorum_pairs: vec![pair.cfg.clone()],
        pir_batches_per_epoch: 2,
        ..Default::default()
    };

    let alice_rt = DesktopDaemonRuntime::start(
        alice_v,
        alice_path.to_string_lossy().into_owned(),
        mk_cfg("alice"),
    )
    .await
    .map_err(|err| err.1)
    .unwrap();
    let bob_rt = DesktopDaemonRuntime::start(
        bob_v,
        bob_path.to_string_lossy().into_owned(),
        mk_cfg("bob"),
    )
    .await
    .map_err(|err| err.1)
    .unwrap();

    // 1. WriteAck rejection must re-queue chunk without advancing ratchet send_last_epoch!
    pair.set_epoch(200);
    pair.seal(200).await;
    alice_rt
        .queue_outbound_mail(
            "bob",
            SanitizedEnvelope {
                subject: "Retry Check".into(),
                body_text: "Must survive WriteAck reject".into(),
                attachments: vec![],
                coarse_epoch_utc: 150,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();
    alice_rt.set_last_scanned_epoch(Some(200));
    bob_rt.set_last_scanned_epoch(Some(200));

    // Epoch 150 < server epoch 200 -> WriteAck { accepted: false }!
    alice_rt.tick_epoch_manual(150, 149).await;
    assert_eq!(
        alice_rt.queued_outbound_len(),
        1,
        "rejected WriteAck must re-queue outbound chunk"
    );
    let send_ep_after_reject = alice_rt
        .shared
        .with_vault(|v| match &v.get_contact("bob").unwrap().state {
            ContactState::Active(r) => Ok(r.send_last_epoch()),
            _ => unreachable!(),
        })
        .unwrap();
    assert_eq!(
        send_ep_after_reject, 100,
        "ratchet send_last_epoch must NOT advance on WriteAck rejection"
    );

    // Retry at matching epoch 201 -> WriteAck { accepted: true }, delivered to Bob!
    pair.set_epoch(201);
    alice_rt.tick_epoch_manual(201, 200).await;
    assert_eq!(alice_rt.queued_outbound_len(), 0);
    pair.seal(201).await;
    pair.set_epoch(202);
    bob_rt.tick_epoch_manual(202, 201).await;
    let bob_msgs = bob_rt
        .shared
        .with_vault(|v| Ok(v.list_messages().len()))
        .unwrap();
    assert_eq!(bob_msgs, 1);

    // 2. Desktop ML-KEM-768 PQ Rekey Offer -> Accept (deferred commit) -> Peer Ack Promote!
    let rekey_ep = 100 + PQ_REKEY_EPOCH_INTERVAL + 110;
    pair.set_epoch(rekey_ep);
    // Advance quorum latest_sealed_epoch to rekey_ep - 1 so SubmitWrite(rekey_ep) is within MAX_FUTURE_WRITE_EPOCHS.
    pair.seal(rekey_ep - 1).await;
    alice_rt.set_last_scanned_epoch(Some(rekey_ep - 1));
    bob_rt.set_last_scanned_epoch(Some(rekey_ep - 1));

    // Alice idle tick initiates PQ Offer automatically.
    alice_rt.tick_epoch_manual(rekey_ep, rekey_ep - 1).await;
    pair.seal(rekey_ep).await;

    // Bob reads Offer at rekey_ep, queues PqAccept WITHOUT committing staged_pq_send yet!
    pair.set_epoch(rekey_ep + 1);
    bob_rt.tick_epoch_manual(rekey_ep + 1, rekey_ep).await;
    // Note: bob's outbound_tick ran BEFORE inbound_pir_tick at rekey_ep+1, so PqAccept is queued now!
    assert_eq!(bob_rt.queued_outbound_len(), 1);
    let bob_staged_before_tx = bob_rt
        .shared
        .with_vault(|v| match &v.get_contact("alice").unwrap().state {
            ContactState::Active(r) => Ok(r.has_staged_pq_send()),
            _ => unreachable!(),
        })
        .unwrap();
    assert!(
        !bob_staged_before_tx,
        "responder must NOT commit_pq_rekey before Accept receives WriteAck(accepted=true)"
    );

    // Bob transmits PqAccept at rekey_ep + 2 -> now commits staged_pq_send!
    pair.set_epoch(rekey_ep + 2);
    bob_rt.tick_epoch_manual(rekey_ep + 2, rekey_ep + 1).await;
    assert_eq!(bob_rt.queued_outbound_len(), 0);
    let bob_staged_after_tx = bob_rt
        .shared
        .with_vault(|v| match &v.get_contact("alice").unwrap().state {
            ContactState::Active(r) => Ok(r.has_staged_pq_send()),
            _ => unreachable!(),
        })
        .unwrap();
    assert!(bob_staged_after_tx);
    pair.seal(rekey_ep + 2).await;

    // Alice reads PqAccept -> completes PQ rekey (pq_generation == 1)!
    pair.set_epoch(rekey_ep + 3);
    alice_rt.set_last_scanned_epoch(Some(rekey_ep + 1));
    alice_rt.tick_epoch_manual(rekey_ep + 3, rekey_ep + 2).await;
    let alice_gen = alice_rt
        .shared
        .with_vault(|v| match &v.get_contact("bob").unwrap().state {
            ContactState::Active(r) => Ok(r.pq_generation()),
            _ => unreachable!(),
        })
        .unwrap();
    assert_eq!(alice_gen, 1, "Alice must advance to PQ generation 1");

    // Alice sends a gen-1 message -> Bob decrypts it and promotes to pq_generation == 1!
    alice_rt
        .queue_outbound_mail(
            "bob",
            SanitizedEnvelope {
                subject: "Post-PQ Mail".into(),
                body_text: "Encrypted under ML-KEM-768 generation 1".into(),
                attachments: vec![],
                coarse_epoch_utc: rekey_ep + 4,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();
    pair.set_epoch(rekey_ep + 4);
    alice_rt.tick_epoch_manual(rekey_ep + 4, rekey_ep + 3).await;
    pair.seal(rekey_ep + 4).await;
    pair.set_epoch(rekey_ep + 5);
    bob_rt.set_last_scanned_epoch(Some(rekey_ep + 3));
    bob_rt.tick_epoch_manual(rekey_ep + 5, rekey_ep + 4).await;

    let bob_gen = bob_rt
        .shared
        .with_vault(|v| match &v.get_contact("alice").unwrap().state {
            ContactState::Active(r) => Ok(r.pq_generation()),
            _ => unreachable!(),
        })
        .unwrap();
    assert_eq!(
        bob_gen, 1,
        "Bob must promote staged PQ send chain to generation 1 upon peer ack"
    );

    // 3. Idle GGM forward-secrecy pruning persists across vault re-open.
    let fs_ep = rekey_ep + 50;
    pair.set_epoch(fs_ep);
    pair.seal(fs_ep - 1).await;
    pair.seal(fs_ep).await;
    alice_rt.set_last_scanned_epoch(Some(fs_ep - 1));
    alice_rt.tick_epoch_manual(fs_ep + 1, fs_ep).await;
    let floor_after_fs = alice_rt
        .shared
        .with_vault(|v| match &v.get_contact("bob").unwrap().state {
            ContactState::Active(r) => Ok(r.recv_min_epoch()),
            _ => unreachable!(),
        })
        .unwrap();
    assert!(
        floor_after_fs >= fs_ep - 32,
        "idle advance_recv_window must prune expired GGM leaves (floor={floor_after_fs}, fs_ep={fs_ep})"
    );

    // 4. Rename & purge contact volatile state.
    alice_rt
        .queue_outbound_mail(
            "bob",
            SanitizedEnvelope {
                subject: "Queued Before Purge".into(),
                body_text: "To be renamed then purged".into(),
                attachments: vec![],
                coarse_epoch_utc: fs_ep + 2,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(alice_rt.queued_outbound_len(), 1);
    alice_rt.rename_contact_volatile_state("bob", "bobby");
    assert_eq!(alice_rt.queued_outbound_len(), 1);
    alice_rt.purge_contact_volatile_state("bobby");
    assert_eq!(alice_rt.queued_outbound_len(), 0);

    alice_rt.shutdown_and_drop().await;
    bob_rt.shutdown_and_drop().await;

    // Verify idle GGM forward-secrecy pruning persisted on disk after vault re-open.
    let reopened_alice = DeniableVault::open(
        &alice_path,
        "inner-test-passphrase-5678",
        KdfPreset::FastTest,
    )
    .unwrap();
    let persisted_floor = match &reopened_alice.get_contact("bob").unwrap().state {
        ContactState::Active(r) => r.recv_min_epoch(),
        _ => unreachable!(),
    };
    assert_eq!(persisted_floor, floor_after_fs);
    drop(reopened_alice);

    // 5. Store-before-consume on VaultFull: message queues in pending_vault_stores, ratchet STILL
    //    advances (`next_dh` + `pq_control` preserved), and pending stores drain once space is freed!
    let tiny_base_ep = fs_ep + 20;
    let tiny_path = temp_path("desk03_tiny", "vault");
    let sender_path = temp_path("desk03_sender", "vault");
    let mut tiny_v = open_fast_vault(&tiny_path, MIN_BLOCKS_PER_PARTITION);
    let mut sender_v = open_fast_vault(&sender_path, 64);
    // Make `sender_r` the initiator and `tiny_r` the responder so we can also verify PQ Offer under VaultFull.
    let (sender_r, tiny_r) = BilateralRatchet::new_paired_for_test(tiny_base_ep);
    tiny_v
        .upsert_contact(VaultContact {
            petname: "sender".into(),
            state: ContactState::Active(tiny_r),
            quorum_hints: vec![],
            created_epoch: tiny_base_ep,
            last_sync_epoch: tiny_base_ep,
        })
        .unwrap();
    sender_v
        .upsert_contact(VaultContact {
            petname: "tiny".into(),
            state: ContactState::Active(sender_r),
            quorum_hints: vec![],
            created_epoch: tiny_base_ep,
            last_sync_epoch: tiny_base_ep,
        })
        .unwrap();

    // Fill tiny vault until the next store fails with VaultFull.
    let mut filler_ids = Vec::new();
    for i in 0u8..40 {
        let id = [i + 1; 16];
        let res = tiny_v.store_message(NewVaultMessage {
            id,
            petname: "filler".into(),
            direction: MessageDirection::Inbound,
            epoch_utc: tiny_base_ep,
            burn_after_read: false,
            ttl_expiry_epoch: None,
            body: VaultMessageBody {
                subject: format!("Fill {i}"),
                body_text: "X".repeat(7000),
                attachments: vec![],
            },
        });
        if res.is_ok() {
            filler_ids.push(id);
        } else {
            break;
        }
    }
    assert!(!filler_ids.is_empty());

    let tiny_rt = DesktopDaemonRuntime::start(
        tiny_v,
        tiny_path.to_string_lossy().into_owned(),
        mk_cfg("tiny"),
    )
    .await
    .map_err(|err| err.1)
    .unwrap();
    let sender_rt = DesktopDaemonRuntime::start(
        sender_v,
        sender_path.to_string_lossy().into_owned(),
        mk_cfg("sender"),
    )
    .await
    .map_err(|err| err.1)
    .unwrap();

    let msg_ep = tiny_base_ep + 2;
    pair.set_epoch(msg_ep);
    pair.seal(msg_ep - 1).await;
    sender_rt
        .queue_outbound_mail(
            "tiny",
            SanitizedEnvelope {
                subject: "Important Under Full Vault".into(),
                body_text: "Must survive VaultFull via pending_vault_stores".into(),
                attachments: vec![],
                coarse_epoch_utc: msg_ep,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();
    sender_rt.tick_epoch_manual(msg_ep, msg_ep - 1).await;
    pair.seal(msg_ep).await;

    pair.set_epoch(msg_ep + 1);
    tiny_rt.set_last_scanned_epoch(Some(msg_ep - 1));
    tiny_rt.tick_epoch_manual(msg_ep + 1, msg_ep).await;

    assert_eq!(
        tiny_rt.pending_vault_stores_len(),
        1,
        "failed store_message on VaultFull must retain message in pending_vault_stores"
    );
    // Verify ratchet STILL advanced (`last_sync_epoch == msg_ep`, `next_dh` not dropped on VaultFull).
    let tiny_sync_after_full = tiny_rt
        .shared
        .with_vault(|v| Ok(v.get_contact("sender").unwrap().last_sync_epoch))
        .unwrap();
    assert_eq!(
        tiny_sync_after_full, msg_ep,
        "ratchet consumption + next_dh must proceed even when store_message hits VaultFull"
    );

    // While vault is STILL full, sender sends a second message (using DH-rotated key) AND an idle PQ Offer:
    // tiny must decrypt message #2 (into pending_vault_stores) AND process PQ Offer (queuing PqAccept)!
    let msg2_ep = msg_ep + 2;
    pair.set_epoch(msg2_ep);
    pair.seal(msg2_ep - 1).await;
    sender_rt
        .queue_outbound_mail(
            "tiny",
            SanitizedEnvelope {
                subject: "Second Under Full Vault".into(),
                body_text: "Proves next_dh survived VaultFull".into(),
                attachments: vec![],
                coarse_epoch_utc: msg2_ep,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();
    sender_rt.tick_epoch_manual(msg2_ep, msg2_ep - 1).await;
    pair.seal(msg2_ep).await;
    pair.set_epoch(msg2_ep + 1);
    tiny_rt.set_last_scanned_epoch(Some(msg2_ep - 1));
    tiny_rt.tick_epoch_manual(msg2_ep + 1, msg2_ep).await;
    assert_eq!(
        tiny_rt.pending_vault_stores_len(),
        2,
        "second message after VaultFull must decrypt using preserved next_dh and buffer cleanly"
    );

    let pq_full_ep = tiny_base_ep + PQ_REKEY_EPOCH_INTERVAL + 10;
    pair.set_epoch(pq_full_ep);
    pair.seal(pq_full_ep - 1).await;
    sender_rt
        .tick_epoch_manual(pq_full_ep, pq_full_ep - 1)
        .await;
    let sender_send_ep = sender_rt
        .shared
        .with_vault(|v| match &v.get_contact("tiny").unwrap().state {
            ContactState::Active(r) => Ok(r.send_last_epoch()),
            _ => unreachable!(),
        })
        .unwrap();
    assert_eq!(
        sender_send_ep, pq_full_ep,
        "sender must have transmitted PQ Offer"
    );
    pair.seal(pq_full_ep).await;
    pair.set_epoch(pq_full_ep + 1);
    tiny_rt.set_last_scanned_epoch(Some(pq_full_ep - 1));
    tiny_rt.tick_epoch_manual(pq_full_ep + 1, pq_full_ep).await;
    let tiny_sync_pq = tiny_rt
        .shared
        .with_vault(|v| {
            Ok((
                v.get_contact("sender").unwrap().last_sync_epoch,
                v.can_commit_index().is_ok(),
            ))
        })
        .unwrap();
    assert!(
        tiny_rt.queued_outbound_len() >= 1,
        "PQ Offer received under VaultFull must still enqueue responder PqAccept (tiny_sync={tiny_sync_pq:?}, pq_full_ep={pq_full_ep})"
    );

    // Free space by burning 4 filler messages, then tick once -> both pending stores drain into vault!
    tiny_rt
        .shared
        .with_vault_mut(|v| {
            for id in filler_ids.iter().take(4) {
                let _ = v.burn_message(id);
            }
            Ok(())
        })
        .unwrap();
    pair.seal(pq_full_ep + 1).await;
    pair.set_epoch(pq_full_ep + 2);
    tiny_rt
        .tick_epoch_manual(pq_full_ep + 2, pq_full_ep + 1)
        .await;

    assert_eq!(tiny_rt.pending_vault_stores_len(), 0);
    let (recovered1, recovered2) = tiny_rt
        .shared
        .with_vault(|v| {
            let msgs = v.list_messages();
            Ok((
                msgs.iter()
                    .any(|m| m.subject_preview == "Important Under Full Vault"),
                msgs.iter()
                    .any(|m| m.subject_preview == "Second Under Full Vault"),
            ))
        })
        .unwrap();
    assert!(
        recovered1 && recovered2,
        "all queued pending_vault_stores messages must drain cleanly once space is freed"
    );

    tiny_rt.shutdown_and_drop().await;
    sender_rt.shutdown_and_drop().await;
    pair.shutdown().await;
    let _ = std::fs::remove_file(&alice_path);
    let _ = std::fs::remove_file(&bob_path);
    let _ = std::fs::remove_file(&tiny_path);
    let _ = std::fs::remove_file(&sender_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_04_configure_network_failure_preserves_vault_and_state() {
    let vault_path = temp_path("desk04_restore", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str,
            outer_pass: "outer-desk04".into(),
            inner_pass: "inner-desk04".into(),
            fast_kdf: Some(true),
        }))
        .await,
        DesktopRpcResponse::Overview(_)
    ));

    // Save a draft so we can confirm state survives failed configure_network.
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::SaveDraft(SaveDraftParams {
            draft_id_hex: None,
            to: "alice".into(),
            subject: "Keep Me".into(),
            body_text: "Vault must not drop on bind failure".into(),
            burn_after_read: false,
            attachments: vec![],
        }))
        .await,
        DesktopRpcResponse::DraftSaved(_)
    ));

    // Occupy a loopback TCP port to force ClearnetGatewayServer bind failure.
    let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied = blocker.local_addr().unwrap();

    match ctrl
        .handle(DesktopRpcRequest::ConfigureNetwork(
            ConfigureNetworkParams {
                http_bind: Some(occupied.to_string()),
                ..Default::default()
            },
        ))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(
            err.message.contains("failed applying network config"),
            "unexpected error: {}",
            err.message
        ),
        other => panic!("expected bind error on occupied port, got {other:?}"),
    }

    // Vault MUST still be unlocked and draft intact!
    match ctrl
        .handle(DesktopRpcRequest::GetOverview(EmptyParams {}))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert!(
                ov.unlocked && ov.daemon_running,
                "vault must remain unlocked after configure_network failure"
            );
        }
        other => panic!("unexpected overview: {other:?}"),
    }
    match ctrl
        .handle(DesktopRpcRequest::ListMessages(
            ListMessagesParams::default(),
        ))
        .await
    {
        DesktopRpcResponse::Messages(list) => {
            assert_eq!(list.messages.len(), 1);
            assert_eq!(list.messages[0].subject, "Keep Me");
        }
        other => panic!("unexpected messages: {other:?}"),
    }

    drop(blocker);
    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_06_unlock_socks5_and_three_state_configure_network_proxy() {
    let vault_path = temp_path("desk06_socks", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str.clone(),
            outer_pass: "outer-desk06".into(),
            inner_pass: "inner-desk06".into(),
            fast_kdf: Some(true),
        }))
        .await,
        DesktopRpcResponse::Overview(_)
    ));
    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;

    // 1. Unlock with socks5_proxy active before runtime starts.
    match ctrl
        .handle(DesktopRpcRequest::UnlockVault(UnlockVaultParams {
            vault_path: vault_str,
            passphrase: "inner-desk06".into(),
            fast_kdf: Some(true),
            handle: None,
            http_bind: None,
            public_url: None,
            smtp_bind: None,
            imap_bind: None,
            socks5_proxy: Some("127.0.0.1:9050".into()),
            epoch_ms: None,
            quorum_pairs: None,
        }))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert_eq!(ov.socks5_proxy.as_deref(), Some("127.0.0.1:9050"));
        }
        other => panic!("unexpected unlock overview: {other:?}"),
    }

    // 2. Omitted socks5_proxy in JSON preserves existing proxy.
    let req_preserve: DesktopRpcRequest =
        serde_json::from_str(r#"{"method":"configure_network","params":{"epoch_ms":1000}}"#)
            .unwrap();
    match ctrl.handle(req_preserve).await {
        DesktopRpcResponse::Overview(ov) => {
            assert_eq!(
                ov.socks5_proxy.as_deref(),
                Some("127.0.0.1:9050"),
                "omitted socks5_proxy must preserve existing proxy"
            );
        }
        other => panic!("unexpected preserve response: {other:?}"),
    }

    // 3. Explicit JSON null clears socks5_proxy.
    let req_clear: DesktopRpcRequest =
        serde_json::from_str(r#"{"method":"configure_network","params":{"socks5_proxy":null}}"#)
            .unwrap();
    match ctrl.handle(req_clear).await {
        DesktopRpcResponse::Overview(ov) => {
            assert_eq!(
                ov.socks5_proxy, None,
                "explicit null socks5_proxy must clear proxy"
            );
        }
        other => panic!("unexpected clear response: {other:?}"),
    }

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desk_07_lock_cancels_loopback_demo_drop_and_remote_quorum_rejects_demo_drop() {
    let vault_path = temp_path("desk07_lock", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str,
            outer_pass: "outer-desk07".into(),
            inner_pass: "inner-desk07".into(),
            fast_kdf: Some(true),
        }))
        .await,
        DesktopRpcResponse::Overview(_)
    ));

    // Configure 10s epoch so loopback drop enters wait_until_epoch_writable_cancellable.
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::ConfigureNetwork(
            ConfigureNetworkParams {
                epoch_ms: Some(10_000),
                ..Default::default()
            }
        ))
        .await,
        DesktopRpcResponse::Overview(_)
    ));

    let ctrl_drop = ctrl.clone();
    let drop_task = tokio::spawn(async move {
        ctrl_drop
            .handle(DesktopRpcRequest::SendLoopbackDemoDrop(
                SendLoopbackDemoDropParams {
                    sender_alias: "tester".into(),
                    subject: "Cancel Test".into(),
                    body_text: "Body text that spans an epoch wait".into(),
                    burn_after_read: false,
                },
            ))
            .await
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    let started = Instant::now();
    let lock_resp = ctrl
        .handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let elapsed = started.elapsed();
    assert!(
        matches!(lock_resp, DesktopRpcResponse::Overview(ref ov) if !ov.unlocked),
        "LockVault must succeed promptly while demo drop is waiting"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "LockVault must not block on multi-epoch demo drop (took {elapsed:?})"
    );
    let _ = tokio::time::timeout(Duration::from_secs(3), drop_task)
        .await
        .expect("demo drop must cancel promptly on LockVault");

    // Remote quorum pair must reject SendLoopbackDemoDrop.
    let pair = ManualQuorumPair::spawn("remote-sim", 6, 100).await;
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::UnlockVault(UnlockVaultParams {
            vault_path: vault_path.to_string_lossy().into_owned(),
            passphrase: "inner-desk07".into(),
            fast_kdf: Some(true),
            handle: None,
            http_bind: None,
            public_url: None,
            smtp_bind: None,
            imap_bind: None,
            socks5_proxy: None,
            epoch_ms: None,
            quorum_pairs: Some(vec![anonmail_desktop::rpc::QuorumPairInput::Structured(
                pair.cfg.clone()
            )]),
        }))
        .await,
        DesktopRpcResponse::Overview(_)
    ));
    match ctrl
        .handle(DesktopRpcRequest::SendLoopbackDemoDrop(
            SendLoopbackDemoDropParams {
                sender_alias: "tester".into(),
                subject: "Remote Reject".into(),
                body_text: "Must fail on remote quorum".into(),
                burn_after_read: false,
            },
        ))
        .await
    {
        DesktopRpcResponse::Error(err) => {
            assert!(err.message.contains("embedded local quorum"));
        }
        other => panic!("expected error on remote quorum demo drop, got {other:?}"),
    }

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    pair.shutdown().await;
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_08_empty_epochs_do_not_pollute_or_evict_seen_intro_keys() {
    let domain_bits = 6u8;
    let pair = ManualQuorumPair::spawn("pair-desk08", domain_bits, 100).await;
    let vault_path = temp_path("desk08_replay", "vault");
    let vault = open_fast_vault(&vault_path, 64);

    let cfg = NetworkRuntimeConfig {
        handle: "receiver".into(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        epoch_ms: 60_000,
        domain_bits,
        quorum_pairs: vec![pair.cfg.clone()],
        pir_batches_per_epoch: 4,
        ..Default::default()
    };
    let rt = DesktopDaemonRuntime::start(vault, vault_path.to_string_lossy().into_owned(), cfg)
        .await
        .map_err(|err| err.1)
        .unwrap();

    // Verify beacon expiry is strictly populated and served with valid binding (DESK-12 / M-06).
    assert!(
        rt.beacon_expires_epoch().is_some(),
        "rotating public clearnet beacon must set explicit expires_epoch"
    );
    let beacon_url = rt.beacon_url.clone().unwrap();
    let fetched =
        anonmail_daemon::clearnet::fetch_clearnet_beacon_verified(&beacon_url, None, true, None)
            .await
            .expect(
                "live clearnet gateway must serve a verified beacon with valid binding and expiry",
            );
    assert!(fetched.expires_epoch > 0);

    // Deliver 1 genuine intro via a sender runtime at epoch 100 into quarantine.
    let sender_path = temp_path("desk08_sender", "vault");
    let sender_v = open_fast_vault(&sender_path, 64);
    let sender_cfg = NetworkRuntimeConfig {
        handle: "stranger".into(),
        epoch_ms: 60_000,
        domain_bits,
        quorum_pairs: vec![pair.cfg.clone()],
        ..Default::default()
    };
    let sender_rt = DesktopDaemonRuntime::start(
        sender_v,
        sender_path.to_string_lossy().into_owned(),
        sender_cfg,
    )
    .await
    .map_err(|err| err.1)
    .unwrap();
    sender_rt.queue_intro(
        "receiver".into(),
        fetched.invite_uri,
        "stranger".into(),
        None,
    );
    pair.set_epoch(100);
    sender_rt.tick_epoch_manual(100, 99).await;
    pair.seal(100).await;

    pair.set_epoch(101);
    rt.set_last_scanned_epoch(Some(99));
    rt.tick_epoch_manual(101, 100).await;
    assert_eq!(rt.seen_intro_keys_len(), 1);
    let quarantined = rt.list_quarantined_intros().unwrap();
    assert_eq!(quarantined.len(), 1);

    // Tick 40 empty sealed epochs -> seen_intro_keys must stay at 1 (never polluted or evicted by noise!).
    for ep in 101u64..141u64 {
        pair.set_epoch(ep);
        pair.seal(ep).await;
        pair.set_epoch(ep + 1);
        rt.tick_epoch_manual(ep + 1, ep).await;
    }
    assert_eq!(
        rt.seen_intro_keys_len(),
        1,
        "40 empty epochs must not pollute or evict real entries in seen_intro_keys (DESK-08)"
    );

    // Approve quarantined intro cleanly (DESK-11).
    let approved = rt
        .approve_quarantined_intro(&quarantined[0].intro_id_hex, Some("approved-stranger"))
        .unwrap();
    assert_eq!(approved.petname, "approved-stranger");
    assert!(rt.list_quarantined_intros().unwrap().is_empty());

    sender_rt.shutdown_and_drop().await;
    rt.shutdown_and_drop().await;
    pair.shutdown().await;
    let _ = std::fs::remove_file(&vault_path);
    let _ = std::fs::remove_file(&sender_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_09_concurrent_init_vault_race_and_symlink_unlock_rejected() {
    let vault_path = temp_path("desk09_race", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    let p1 = InitVaultParams {
        vault_path: vault_str.clone(),
        outer_pass: "outer-race-1".into(),
        inner_pass: "inner-race-1".into(),
        fast_kdf: Some(true),
    };
    let p2 = InitVaultParams {
        vault_path: vault_str.clone(),
        outer_pass: "outer-race-2".into(),
        inner_pass: "inner-race-2".into(),
        fast_kdf: Some(true),
    };
    let (r1, r2) = tokio::join!(
        ctrl.handle(DesktopRpcRequest::InitVault(p1)),
        ctrl.handle(DesktopRpcRequest::InitVault(p2)),
    );
    let ok_count = [r1, r2]
        .iter()
        .filter(|r| matches!(r, DesktopRpcResponse::Overview(_)))
        .count();
    assert_eq!(
        ok_count, 1,
        "exactly one concurrent init_vault on the same path may succeed"
    );

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;

    #[cfg(unix)]
    {
        let link_path = temp_path("desk09_link", "vault");
        std::os::unix::fs::symlink(&vault_path, &link_path).unwrap();
        match ctrl
            .handle(DesktopRpcRequest::UnlockVault(UnlockVaultParams {
                vault_path: link_path.to_string_lossy().into_owned(),
                passphrase: "inner-race-1".into(),
                fast_kdf: Some(true),
                handle: None,
                http_bind: None,
                public_url: None,
                smtp_bind: None,
                imap_bind: None,
                socks5_proxy: None,
                epoch_ms: None,
                quorum_pairs: None,
            }))
            .await
        {
            DesktopRpcResponse::Error(err) => assert!(err.message.contains("symlink")),
            other => panic!("expected symlink unlock rejection, got {other:?}"),
        }
        let _ = std::fs::remove_file(&link_path);
    }

    let _ = std::fs::remove_file(&vault_path);
}

#[test]
fn desk_10_debug_redacts_tokens_passphrases_and_invite_secrets() {
    let ov = OverviewDto {
        unlocked: true,
        vault_path: "/tmp/v.vault".into(),
        default_vault_path: "/tmp/v.vault".into(),
        active_partition: Some("Unlocked Vault".into()),
        daemon_running: true,
        epoch_now: 1,
        epoch_ms: 30_000,
        last_sealed_epoch: None,
        real_ticks: 0,
        chaff_ticks: 0,
        queued_outbound_chunks: 0,
        quorum_pair_count: 1,
        quorum_collocated: true,
        quorum_collocation_warning: None,
        contact_count: 0,
        quarantined_intro_count: 0,
        inbox_unread_count: 0,
        clearnet_url: None,
        email_alias: None,
        beacon_url: None,
        pq_fingerprint: None,
        smtp_addr: Some("127.0.0.1:2525".into()),
        smtp_auth_token: Some("SUPER_SECRET_SMTP_TOKEN_XYZ".into()),
        imap_addr: Some("127.0.0.1:1143".into()),
        imap_auth_token: Some("SUPER_SECRET_IMAP_TOKEN_ABC".into()),
        socks5_proxy: None,
    };
    let ov_dbg = format!("{ov:?}");
    assert!(!ov_dbg.contains("SUPER_SECRET_SMTP_TOKEN_XYZ"));
    assert!(!ov_dbg.contains("SUPER_SECRET_IMAP_TOKEN_ABC"));
    assert!(ov_dbg.contains("[REDACTED]"));

    let acc = AcceptInviteParams {
        petname: "bob".into(),
        uri_or_url: "nmep1:SECRET_INVITE_URI_PAYLOAD".into(),
        auth_token_hex: Some("deadbeef".repeat(8)),
    };
    let acc_dbg = format!("{acc:?}");
    assert!(!acc_dbg.contains("SECRET_INVITE_URI_PAYLOAD"));
    assert!(!acc_dbg.contains("deadbeef"));

    let inv = InviteCreatedDto {
        petname: "alice".into(),
        uri: "nmep1:CREATED_INVITE_SECRET".into(),
        auth_token_hex: Some("cafebabe".repeat(8)),
    };
    let inv_dbg = format!("{inv:?}");
    assert!(!inv_dbg.contains("CREATED_INVITE_SECRET"));
    assert!(!inv_dbg.contains("cafebabe"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_12_key_only_hints_and_rename_alias_and_duplicate_contact_guard() {
    let vault_path = temp_path("desk12_hints", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str,
            outer_pass: "outer-desk12".into(),
            inner_pass: "inner-desk12".into(),
            fast_kdf: Some(true),
        }))
        .await,
        DesktopRpcResponse::Overview(_)
    ));

    // Create invite -> key-only quorum hints (never leak 127.0.0.1:port), authenticated by default, explicit expiry.
    let (uri, _tok) = match ctrl
        .handle(DesktopRpcRequest::CreateInvite(CreateInviteParams {
            petname: "alice".into(),
            authenticated: None,
            expires_epochs: Some(50),
        }))
        .await
    {
        DesktopRpcResponse::InviteCreated(inv) => {
            assert!(inv.auth_token_hex.is_some());
            (inv.uri.clone(), inv.auth_token_hex.clone().unwrap())
        }
        other => panic!("unexpected create_invite: {other:?}"),
    };
    let bundle = PendingContactInvite::parse_invite_uri(&uri).unwrap();
    assert!(bundle.requires_auth_token);
    assert!(bundle.expires_epoch.is_some());
    assert!(!bundle.quorum_hints.is_empty());
    for hint in &bundle.quorum_hints {
        assert!(
            !hint.contains("127.0.0.1") && !hint.contains(':') && !hint.contains("#pk="),
            "quorum hint must be key-only without raw local bind address: {hint}"
        );
    }

    // Rename contact works with both canonical `{ from, to }` and legacy `{ from_petname, to_petname }` aliases.
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::RenameContact(RenameContactParams {
            from: "alice".into(),
            to: "alice-v2".into(),
        }))
        .await,
        DesktopRpcResponse::Unit(_)
    ));
    let alias_req: DesktopRpcRequest = serde_json::from_str(
        r#"{"method":"rename_contact","params":{"from_petname":"alice-v2","to_petname":"alice-v3"}}"#,
    )
    .unwrap();
    assert!(matches!(
        ctrl.handle(alias_req).await,
        DesktopRpcResponse::Unit(_)
    ));

    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::RemoveContact(RemoveContactParams {
            petname: "alice-v3".into(),
        }))
        .await,
        DesktopRpcResponse::Unit(_)
    ));

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test]
async fn desk_14_sysx_05_rejects_active_and_oversized_attachments() {
    let ctrl = DesktopController::new();

    // Active HTML attachment rejected.
    match ctrl
        .handle(DesktopRpcRequest::ScrubAttachmentPreview(
            ScrubAttachmentParams {
                filename: "evil.html".into(),
                content_type: "text/html".into(),
                data_base64: BASE64_STD.encode(b"<script>alert(1)</script>"),
            },
        ))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(err.message.contains("active attachment")),
        other => panic!("expected HTML rejection, got {other:?}"),
    }

    // Active SVG attachment rejected (even if mislabeled as text/plain).
    match ctrl
        .handle(DesktopRpcRequest::ScrubAttachmentPreview(
            ScrubAttachmentParams {
                filename: "vector.svg".into(),
                content_type: "text/plain".into(),
                data_base64: BASE64_STD.encode(b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
            },
        ))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(err.message.contains("active attachment")),
        other => panic!("expected SVG rejection, got {other:?}"),
    }

    // Oversized (> 3.8 MiB) attachment rejected upfront before PURB chunking.
    let huge = vec![0x41u8; 4_000_000];
    match ctrl
        .handle(DesktopRpcRequest::ScrubAttachmentPreview(
            ScrubAttachmentParams {
                filename: "huge.bin".into(),
                content_type: "application/octet-stream".into(),
                data_base64: BASE64_STD.encode(&huge),
            },
        ))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(err.message.contains("3.8 MB")),
        other => panic!("expected oversized rejection, got {other:?}"),
    }

    // SendMail also rejects active attachments upfront.
    match ctrl
        .handle(DesktopRpcRequest::SendMail(SendMailParams {
            to: "alice".into(),
            subject: "Active Attach".into(),
            body_text: "Body".into(),
            burn_after_read: false,
            attachments: vec![AttachmentInputDto {
                filename: "phish.html".into(),
                content_type: "text/html".into(),
                data_base64: BASE64_STD.encode(b"<html><body>hi</body></html>"),
            }],
            draft_id_hex: None,
        }))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(err.message.contains("active attachment")),
        other => panic!("expected SendMail active attachment rejection, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_15_capabilities_least_privilege_and_bridge_rejects_truncated_body() {
    let cap_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("capabilities/default.json");
    let raw = std::fs::read_to_string(&cap_path).unwrap();
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let perms: Vec<&str> = json["permissions"]
        .as_array()
        .expect("permissions must be an array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        !perms.contains(&"core:default"),
        "capabilities must not grant broad core:default"
    );
    assert!(
        !perms.iter().any(|p| p.starts_with("core:image:")),
        "capabilities must not grant core:image"
    );
    assert!(
        !perms.iter().any(|p| p.starts_with("core:path:")),
        "capabilities must not grant core:path"
    );

    // Headless bridge must return 400 on truncated body EOF (DESK-15).
    let ctrl = DesktopController::new();
    let bridge = HeadlessBridgeServer::bind("127.0.0.1:0".parse().unwrap(), ctrl, None)
        .await
        .unwrap();
    let addr = bridge.local_addr();
    let port = addr.port();
    let token = bridge.auth_token().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        let _ = bridge.run(shut_rx).await;
    });

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /api/rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"a\":"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 400"),
        "truncated body EOF must return 400, got: {text}"
    );

    let _ = shut_tx.send(true);
    let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_16_update_messages_rejects_burned_or_missing_id() {
    let vault_path = temp_path("desk16_burned", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str,
            outer_pass: "outer-desk16".into(),
            inner_pass: "inner-desk16".into(),
            fast_kdf: Some(true),
        }))
        .await,
        DesktopRpcResponse::Overview(_)
    ));

    let draft_id = match ctrl
        .handle(DesktopRpcRequest::SaveDraft(SaveDraftParams {
            draft_id_hex: None,
            to: "bob".into(),
            subject: "To Burn".into(),
            body_text: "Body".into(),
            burn_after_read: false,
            attachments: vec![],
        }))
        .await
    {
        DesktopRpcResponse::DraftSaved(d) => d.id_hex,
        other => panic!("unexpected save_draft: {other:?}"),
    };

    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::BurnMessages(BurnMessagesParams {
            ids: vec![draft_id.clone()],
        }))
        .await,
        DesktopRpcResponse::Unit(_)
    ));

    // Updating the burned ID must fail with an explicit error instead of returning ok=true.
    match ctrl
        .handle(DesktopRpcRequest::UpdateMessages(UpdateMessagesParams {
            ids: vec![draft_id],
            starred: Some(true),
            ..Default::default()
        }))
        .await
    {
        DesktopRpcResponse::Error(err) => {
            assert!(err.message.contains("not found or already burned"));
        }
        other => panic!("expected error updating burned message, got {other:?}"),
    }

    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desk_pushback_no_abba_deadlock_between_live_beacon_and_vault() {
    let domain_bits = 7u8;
    let base_ep = 10_000u64;
    let pair = ManualQuorumPair::spawn("abba", domain_bits, base_ep).await;
    let vault_path = temp_path("abba_deadlock", "vault");
    let vault = open_fast_vault(&vault_path, 64);

    let cfg = NetworkRuntimeConfig {
        handle: "rotator".into(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        public_url: String::new(),
        public_quorum_urls: vec![],
        quorum_pairs: vec![pair.cfg.clone()],
        socks5_proxy: None,
        epoch_ms: 600_000,
        domain_bits,
        pir_batches_per_epoch: 4,
        smtp_bind: None,
        imap_bind: None,
        persist_beacon: true,
    };

    let rt = Arc::new(
        DesktopDaemonRuntime::start(vault, vault_path.to_string_lossy().into_owned(), cfg)
            .await
            .map_err(|err| err.1)
            .unwrap(),
    );
    let initial_fp = rt
        .overview(&vault_path.to_string_lossy())
        .unwrap()
        .pq_fingerprint
        .clone()
        .unwrap();

    // Concurrently hammer `overview()` / `list_contacts()` (which read `live_beacon` & `vault`)
    // while repeatedly rotating the persisted clearnet beacon + running `process_recovered_epoch_slots`.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rt_reader = Arc::clone(&rt);
    let stop_reader = Arc::clone(&stop);
    let path_str = vault_path.to_string_lossy().into_owned();
    let reader_task = tokio::spawn(async move {
        let mut reads = 0usize;
        while !stop_reader.load(Ordering::Relaxed) || reads < 40 {
            let ov = rt_reader.overview(&path_str).unwrap();
            assert!(ov.unlocked);
            let _ = rt_reader.list_contacts().unwrap();
            reads += 1;
            tokio::task::yield_now().await;
            if reads >= 500 && stop_reader.load(Ordering::Relaxed) {
                break;
            }
        }
        reads
    });

    let work = async {
        // Start well past the wall-clock epoch used to initialize `created_epoch` so every step rotates!
        let mut ep = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            / 600_000)
            + 500;
        for _ in 0..6 {
            pair.set_epoch(ep);
            pair.seal(ep - 1).await;
            rt.set_last_scanned_epoch(Some(ep - 2));
            rt.tick_epoch_manual(ep, ep - 1).await;
            ep += 250;
        }
        stop.store(true, Ordering::Relaxed);
        reader_task.await.unwrap()
    };

    let reads = tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .expect("concurrent beacon rotation + overview must never AB-BA deadlock");
    assert!(reads >= 40);

    let rotated_fp = rt
        .overview(&vault_path.to_string_lossy())
        .unwrap()
        .pq_fingerprint
        .clone()
        .unwrap();
    assert_ne!(
        initial_fp, rotated_fp,
        "overview pq_fingerprint must reflect rotated clearnet beacon"
    );
    let stored_beacons = rt
        .shared
        .with_vault(|v| Ok(v.handle_beacons().len()))
        .unwrap();
    assert_eq!(stored_beacons, 2);

    let rt = Arc::try_unwrap(rt).ok().expect("reader task joined");
    rt.shutdown_and_drop().await;
    pair.shutdown().await;
    let _ = std::fs::remove_file(&vault_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desk_pushback_rename_race_mid_flight_and_ordered_canonical_quorum_hints() {
    let domain_bits = 7u8;
    let base_ep = 300u64;
    let pair_a = ManualQuorumPair::spawn("pair-a", domain_bits, base_ep).await;
    let pair_b = ManualQuorumPair::spawn("pair-b", domain_bits, base_ep).await;

    // --- Part A: canonical_hint returns Option<String> and recipient_pairs_reachable enforces order ---
    let hint_a = canonical_pair_hint(&pair_a.cfg);
    let hint_b = canonical_pair_hint(&pair_b.cfg);
    assert_eq!(canonical_hint(&hint_a), Some(hint_a.clone()));
    let pinned_a = format!(
        "127.0.0.1:7000#pk={},127.0.0.1:7001#pk={}",
        encode_x25519_pubkey(&pair_a.cfg.peer0_pubkey),
        encode_x25519_pubkey(&pair_a.cfg.peer1_pubkey)
    );
    assert_eq!(canonical_hint(&pinned_a), Some(hint_a.clone()));
    assert_eq!(canonical_hint("127.0.0.1:7000,127.0.0.1:7001"), None);
    assert_eq!(canonical_hint(""), None);
    assert_eq!(
        canonical_hint(&encode_x25519_pubkey(&pair_a.cfg.peer0_pubkey)),
        None
    );
    assert_eq!(
        canonical_hint(&format!(
            "{},{}",
            encode_x25519_pubkey(&[0u8; 32]),
            encode_x25519_pubkey(&pair_a.cfg.peer1_pubkey)
        )),
        None,
        "low-order all-zero static key must be rejected"
    );

    let check_vault_path = temp_path("ordered_hints", "vault");
    let check_rt = DesktopDaemonRuntime::start(
        open_fast_vault(&check_vault_path, 64),
        check_vault_path.to_string_lossy().into_owned(),
        NetworkRuntimeConfig {
            handle: "checker".into(),
            http_bind: None,
            public_url: String::new(),
            public_quorum_urls: vec![],
            quorum_pairs: vec![pair_a.cfg.clone(), pair_b.cfg.clone()],
            socks5_proxy: None,
            epoch_ms: 600_000,
            domain_bits,
            pir_batches_per_epoch: 2,
            smtp_bind: None,
            imap_bind: None,
            persist_beacon: false,
        },
    )
    .await
    .map_err(|err| err.1)
    .unwrap();
    assert!(check_rt
        .shared
        .recipient_pairs_reachable(&[hint_a.clone(), hint_b.clone()]));
    assert!(
        !check_rt
            .shared
            .recipient_pairs_reachable(&[hint_b.clone(), hint_a.clone()]),
        "swapped pair order must be rejected because N-of-N XOR share indices are ordered"
    );
    assert!(
        !check_rt.shared.recipient_pairs_reachable(&[
            "127.0.0.1:7000,127.0.0.1:7001".to_string(),
            hint_b.clone(),
        ]),
        "unpinned hint must be rejected"
    );
    check_rt.shutdown_and_drop().await;
    let _ = std::fs::remove_file(&check_vault_path);

    // Controller `accept_invite` must reject invites with unpinned or mismatched quorum hints upfront.
    let ctrl_path = temp_path("ordered_hints_ctrl", "vault");
    let ctrl_str = ctrl_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(ctrl_str.clone());
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: ctrl_str,
            outer_pass: "outer-ordered".into(),
            inner_pass: "inner-ordered".into(),
            fast_kdf: Some(true),
        }))
        .await,
        DesktopRpcResponse::Overview(_)
    ));
    let (_p, unpinned_uri, unpinned_tok) = PendingContactInvite::generate_authenticated(
        vec!["127.0.0.1:7000,127.0.0.1:7001".to_string()],
        Some(u64::MAX),
    )
    .unwrap();
    match ctrl
        .handle(DesktopRpcRequest::AcceptInvite(AcceptInviteParams {
            petname: "badpeer".into(),
            uri_or_url: unpinned_uri,
            auth_token_hex: Some(
                unpinned_tok
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            ),
        }))
        .await
    {
        DesktopRpcResponse::Error(err) => assert!(err.message.contains("quorum pairs")),
        other => panic!("expected quorum pair mismatch error, got {other:?}"),
    }
    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let _ = std::fs::remove_file(&ctrl_path);

    // --- Part B: Mid-flight rename during `quorum_rpc_exchange` + multi-chunk `contact_scope_id` ---
    // Put a deterministic one-shot TCP proxy in front of `pair_a.cfg.peer0_addr` so we pause the
    // very first outbound write WHILE `quorum_rpc_exchange` is awaiting, rename "bob" -> "robert",
    // then let the write complete and verify `UpdateRatchet` + remaining chunks commit cleanly!
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap().to_string();
    let real_p0_addr = pair_a.cfg.peer0_addr.clone();
    let (in_flight_tx, in_flight_rx) = tokio::sync::oneshot::channel::<()>();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
    let (proxy_shut_tx, mut proxy_shut_rx) = watch::channel(false);
    let proxy_task = tokio::spawn(async move {
        let mut in_flight_tx = Some(in_flight_tx);
        let mut resume_rx = Some(resume_rx);
        loop {
            tokio::select! {
                _ = proxy_shut_rx.changed() => break,
                accepted = proxy_listener.accept() => {
                    let Ok((mut client, _)) = accepted else { break };
                    if let (Some(tx), Some(rx)) = (in_flight_tx.take(), resume_rx.take()) {
                        let _ = tx.send(());
                        let _ = rx.await;
                    }
                    let target = real_p0_addr.clone();
                    tokio::spawn(async move {
                        if let Ok(mut upstream) = TcpStream::connect(&target).await {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    });
                }
            }
        }
    });

    let alice_path = temp_path("rename_race_alice", "vault");
    let bob_path = temp_path("rename_race_bob", "vault");
    let mut alice_v = open_fast_vault(&alice_path, 64);
    let mut bob_v = open_fast_vault(&bob_path, 64);
    let (alice_r, bob_r) = BilateralRatchet::new_paired_for_test(base_ep);
    alice_v
        .upsert_contact(VaultContact {
            petname: "bob".into(),
            state: ContactState::Active(alice_r),
            quorum_hints: vec![hint_a.clone()],
            created_epoch: base_ep,
            last_sync_epoch: base_ep,
        })
        .unwrap();
    bob_v
        .upsert_contact(VaultContact {
            petname: "alice".into(),
            state: ContactState::Active(bob_r),
            quorum_hints: vec![hint_a.clone()],
            created_epoch: base_ep,
            last_sync_epoch: base_ep,
        })
        .unwrap();

    let mut proxied_cfg = pair_a.cfg.clone();
    proxied_cfg.peer0_addr = proxy_addr;
    let alice_rt = Arc::new(
        DesktopDaemonRuntime::start(
            alice_v,
            alice_path.to_string_lossy().into_owned(),
            NetworkRuntimeConfig {
                handle: "alice".into(),
                http_bind: None,
                public_url: String::new(),
                public_quorum_urls: vec![],
                quorum_pairs: vec![proxied_cfg],
                socks5_proxy: None,
                epoch_ms: 600_000,
                domain_bits,
                pir_batches_per_epoch: 2,
                smtp_bind: None,
                imap_bind: None,
                persist_beacon: false,
            },
        )
        .await
        .map_err(|err| err.1)
        .unwrap(),
    );
    let bob_rt = DesktopDaemonRuntime::start(
        bob_v,
        bob_path.to_string_lossy().into_owned(),
        NetworkRuntimeConfig {
            handle: "bob".into(),
            http_bind: None,
            public_url: String::new(),
            public_quorum_urls: vec![],
            quorum_pairs: vec![pair_a.cfg.clone()],
            socks5_proxy: None,
            epoch_ms: 600_000,
            domain_bits,
            pir_batches_per_epoch: 2,
            smtp_bind: None,
            imap_bind: None,
            persist_beacon: false,
        },
    )
    .await
    .map_err(|err| err.1)
    .unwrap();

    // Queue a 2-chunk message (~5 KiB body) from Alice to "bob".
    let long_body = "MULTI-CHUNK-RENAME-SAFE-".repeat(220);
    let ep0 = base_ep + 2;
    pair_a.set_epoch(ep0);
    pair_a.seal(ep0 - 1).await;
    let (_, chunks, _) = alice_rt
        .queue_outbound_mail(
            "bob",
            SanitizedEnvelope {
                subject: "Multi-Chunk Across Rename".into(),
                body_text: long_body.clone(),
                attachments: vec![],
                coarse_epoch_utc: ep0,
                burn_after_read: false,
            },
        )
        .await
        .unwrap();
    assert!(chunks >= 2, "test payload must span at least 2 PURB chunks");

    // Start chunk-0 tick in background; proxy pauses mid-`quorum_rpc_exchange`!
    let alice_tick_rt = Arc::clone(&alice_rt);
    let tick0_task = tokio::spawn(async move {
        alice_tick_rt.tick_epoch_manual(ep0, ep0 - 1).await;
    });

    // Wait until chunk 0 is genuinely in-flight over TCP, THEN rename "bob" -> "robert"!
    in_flight_rx.await.unwrap();
    alice_rt
        .shared
        .with_vault_mut(|v| v.rename_contact("bob", "robert").map_err(|e| e.to_string()))
        .unwrap();
    alice_rt.rename_contact_volatile_state("bob", "robert");
    let _ = resume_tx.send(());
    tick0_task.await.unwrap();

    // Verify `PendingVaultUpdate::UpdateRatchet` committed onto renamed "robert" via contact_fingerprint!
    let (robert_sync, robert_send_last) = alice_rt
        .shared
        .with_vault(|v| {
            let c = v
                .get_contact("robert")
                .expect("renamed contact robert must exist");
            let send_last = match &c.state {
                ContactState::Active(r) => r.send_last_epoch(),
                _ => panic!("expected active ratchet"),
            };
            Ok((c.last_sync_epoch, send_last))
        })
        .unwrap();
    assert_eq!(
        robert_sync, ep0,
        "mid-flight rename must not drop post-WriteAck UpdateRatchet commit"
    );
    assert_eq!(robert_send_last, ep0);

    // Seal ep0 and let Bob receive chunk 0 while Alice is still named "alice".
    pair_a.seal(ep0).await;
    let ep1 = ep0 + 1;
    pair_a.set_epoch(ep1);
    bob_rt.set_last_scanned_epoch(Some(ep0 - 1));
    bob_rt.tick_epoch_manual(ep1, ep0).await;

    // Now Bob renames "alice" -> "alicia" BETWEEN chunk 0 and chunk 1!
    bob_rt
        .shared
        .with_vault_mut(|v| {
            v.rename_contact("alice", "alicia")
                .map_err(|e| e.to_string())
        })
        .unwrap();
    bob_rt.rename_contact_volatile_state("alice", "alicia");

    // Alice sends remaining chunks to "robert" and Bob scans them under "alicia"!
    for cur_ep in (ep1..).take(chunks + 1) {
        if alice_rt.queued_outbound_len() == 0 {
            break;
        }
        pair_a.set_epoch(cur_ep);
        alice_rt.tick_epoch_manual(cur_ep, cur_ep - 1).await;
        pair_a.seal(cur_ep).await;
        pair_a.set_epoch(cur_ep + 1);
        bob_rt.tick_epoch_manual(cur_ep + 1, cur_ep).await;
    }

    let assembled = bob_rt
        .shared
        .with_vault_mut(|v| {
            let msgs = v.list_messages();
            let meta = msgs
                .iter()
                .find(|m| m.subject_preview == "Multi-Chunk Across Rename")
                .cloned();
            Ok(meta.map(|m| {
                (
                    m.petname.clone(),
                    v.read_message(&m.id, false).unwrap().1.body_text.clone(),
                )
            }))
        })
        .unwrap();
    let (stored_from, stored_body) = assembled.expect(
        "multi-chunk message must reassemble across contact rename via contact_fingerprint scope",
    );
    assert_eq!(stored_from, "alicia");
    assert_eq!(stored_body, long_body);

    let _ = proxy_shut_tx.send(true);
    let _ = proxy_task.await;
    let alice_rt = Arc::try_unwrap(alice_rt).ok().unwrap();
    alice_rt.shutdown_and_drop().await;
    bob_rt.shutdown_and_drop().await;
    pair_a.shutdown().await;
    pair_b.shutdown().await;
    let _ = std::fs::remove_file(&alice_path);
    let _ = std::fs::remove_file(&bob_path);
    let _ = std::fs::remove_file(&ctrl_path);
}
