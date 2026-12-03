use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite},
    DEFAULT_NUM_SLOTS,
};
use anonmail_daemon::engine::QuorumPairConfig;
use anonmail_desktop::{
    bridge::HeadlessBridgeServer,
    controller::DesktopController,
    rpc::{
        ConfigureNetworkParams, DesktopRpcRequest, DesktopRpcResponse, EmptyParams,
        InitVaultParams, ScrubAttachmentParams, UnlockVaultParams,
    },
    runtime::{contact_fingerprint, has_collocated_quorum},
};
use anonmail_vault::{ContactState, KdfPreset, VaultError};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::{net::SocketAddr, path::PathBuf};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn temp_path(name: &str, ext: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    std::env::temp_dir().join(format!("anonmail_desktop_proof_{name}_{pid}_{nanos}.{ext}"))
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
fn finding_55_desktop_contact_fingerprint_is_symmetric_across_both_peers() {
    let (pending, uri) = PendingContactInvite::generate(vec![]).unwrap();
    let accepted = BilateralRatchet::accept_invite(&uri, 100, DEFAULT_NUM_SLOTS).unwrap();
    let alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, 100, DEFAULT_NUM_SLOTS)
        .unwrap();
    let bob = accepted.ratchet;

    let fp_alice = contact_fingerprint(&ContactState::Active(alice));
    let fp_bob = contact_fingerprint(&ContactState::Active(bob));
    assert_eq!(fp_alice, fp_bob);
    assert!(!fp_alice.is_empty());
}
