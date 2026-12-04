use anonmail_cli::{
    build_accept_control_request, has_collocated_quorum, prepare_cli_attachment,
    read_passphrase_file, read_passphrase_line, resolve_single_passphrase,
    tui::{format_epoch_utc, ActiveModal, FocusPane, TerminalGuard, TuiApp, TuiBackend},
    Cli, Commands,
};
use anonmail_daemon::{
    engine::{
        send_control_request, ClearnetConfig, ControlRequest, ControlResponse, DaemonConfig,
        DaemonEngine, DaemonStatus, InboxSummary, QuorumPairConfig, ReadMessageOutput,
        DEFAULT_CLEARNET_HTTP_BIND, DEFAULT_EPOCH_MS,
    },
    quorum_server::QuorumPeerServer,
};
use anonmail_vault::{DeniableVault, KdfPreset, VaultError};
use clap::Parser;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{backend::TestBackend, Terminal};
use std::{
    io::Cursor,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::{io::AsyncReadExt, net::TcpListener, sync::watch};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn temp_file(prefix: &str, ext: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    std::env::temp_dir().join(format!("anonmail_cli_proof_{prefix}_{pid}_{nanos}.{ext}"))
}

fn buffer_text(term: &Terminal<TestBackend>) -> String {
    let buf = term.backend().buffer();
    let mut s = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            s.push_str(buf[(x, y)].symbol());
        }
        s.push('\n');
    }
    s
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

struct MockTuiBackend {
    inbox: Vec<InboxSummary>,
    read_calls: usize,
    status_override: DaemonStatus,
}

impl TuiBackend for MockTuiBackend {
    fn request(&mut self, req: ControlRequest) -> ControlResponse {
        match req {
            ControlRequest::Status => ControlResponse::OkStatus {
                status: self.status_override.clone(),
            },
            ControlRequest::ListContacts => ControlResponse::OkContacts { contacts: vec![] },
            ControlRequest::ListInbox => ControlResponse::OkInbox {
                messages: self.inbox.clone(),
            },
            ControlRequest::ReadMessage {
                id_hex,
                trigger_burn,
            } => {
                self.read_calls += 1;
                let item = self.inbox.iter().find(|m| m.id_hex == id_hex).cloned();
                match item {
                    Some(m) => {
                        let burned_now = m.burn_after_read && trigger_burn;
                        if burned_now {
                            self.inbox.retain(|x| x.id_hex != id_hex);
                        }
                        ControlResponse::OkRead {
                            message: ReadMessageOutput {
                                id_hex,
                                petname: m.petname,
                                subject: m.subject,
                                body_text: "Classified payload".into(),
                                attachments: vec![],
                                epoch_utc: m.epoch_utc,
                                burn_after_read: m.burn_after_read,
                                burned_now,
                            },
                        }
                    }
                    None => ControlResponse::Err {
                        message: "not found".into(),
                    },
                }
            }
            _ => ControlResponse::OkUnit,
        }
    }
}

#[test]
fn finding_26_tui_header_never_reveals_partition_identity() {
    let mut backend = MockTuiBackend {
        inbox: vec![],
        read_calls: 0,
        status_override: DaemonStatus {
            epoch_now: 59_000_000,
            epoch_ms: 30_000,
            last_sealed_epoch: 58_999_999,
            // Even if a stale peer returned a partition string, TUI always displays neutral label.
            active_partition: "Outer (Decoy)".into(),
            real_ticks: 0,
            chaff_ticks: 5,
            queued_outbound_chunks: 0,
            quorum_pair_count: 1,
            contact_count: 0,
            quarantined_intro_count: 0,
            inbox_count: 0,
            smtp_addr: None,
            imap_addr: None,
            clearnet_url: None,
            pending_vault_stores: 0,
        },
    };
    let mut app = TuiApp::new();
    app.refresh(&mut backend);
    let mut term = Terminal::new(TestBackend::new(120, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let txt = buffer_text(&term);
    assert!(txt.contains("[Unlocked Vault]"));
    assert!(!txt.contains("Outer"));
    assert!(!txt.contains("Decoy"));
    assert!(!txt.contains("Inner"));
    assert!(!txt.contains("Switch Partition"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_27_cli_accept_routes_clearnet_through_daemon_socks5_and_preserves_alias() {
    let req = build_accept_control_request(
        "journalist".to_string(),
        "https://journalist.example/u/alice".to_string(),
        None,
    );
    match &req {
        ControlRequest::AcceptInvite { petname, uri } => {
            assert_eq!(petname, "journalist");
            assert_eq!(uri, "https://journalist.example/u/alice");
        }
        other => panic!("expected AcceptInvite forwarding raw URL, got {other:?}"),
    }

    // Start a mock SOCKS5 listener to observe that DaemonEngine routes the clearnet beacon fetch through SOCKS5.
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let socks_hit = Arc::new(AtomicBool::new(false));
    let socks_hit_bg = socks_hit.clone();
    let socks_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = socks_listener.accept().await {
            let mut greeting = [0u8; 4];
            if let Ok(n) = stream.read(&mut greeting).await {
                if n >= 2 && greeting[0] == 0x05 {
                    socks_hit_bg.store(true, Ordering::SeqCst);
                }
            }
        }
    });

    let vault_path = temp_file("accept_socks5", "vault");
    let ctl_path = temp_file("accept_socks5", "ctl");
    DeniableVault::init(
        &vault_path,
        "outer-pass",
        "inner-pass",
        64,
        KdfPreset::FastTest,
    )
    .unwrap();
    let vault = DeniableVault::open(&vault_path, "inner-pass", KdfPreset::FastTest).unwrap();

    let p1 = QuorumPeerServer::bind_with_seal_addr(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        1,
        String::new(),
        None,
        30_000,
        8,
        8,
    )
    .await
    .unwrap();
    let p0 = QuorumPeerServer::bind_with_seal_addr(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        0,
        p1.seal_local_addr().to_string(),
        Some(p1.transport_pub()),
        30_000,
        8,
        8,
    )
    .await
    .unwrap();
    p1.set_partner_peer(p0.seal_local_addr().to_string(), p0.transport_pub())
        .await
        .unwrap();

    let mut cfg = DaemonConfig::safe_defaults(vec![QuorumPairConfig {
        pair_id: "p0".to_string(),
        peer0_addr: p0.local_addr().to_string(),
        peer0_pubkey: p0.transport_pub(),
        peer1_addr: p1.local_addr().to_string(),
        peer1_pubkey: p1.transport_pub(),
    }]);
    cfg.domain_bits = 8;
    cfg.socks5_proxy = Some(socks_addr);
    cfg.control_file = Some(ctl_path.clone());
    cfg.clearnet = Some(ClearnetConfig {
        handle: "alice-local".to_string(),
        http_bind: "127.0.0.1:0".parse().unwrap(),
        public_url: String::new(),
        public_quorum_urls: vec![],
        hosted_quorum: Some(p0.handle()),
        epoch_override: None,
        beacon_rotation_epochs: 240,
        persist_beacon: false,
    });

    let mut engine = DaemonEngine::new(vault, cfg, None).await.unwrap();
    let (shut_tx, shut_rx) = watch::channel(false);
    engine.spawn_airlock_and_control(shut_rx);

    let _resp = send_control_request(&ctl_path, req).await.unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), socks_task).await;
    assert!(
        socks_hit.load(Ordering::SeqCst),
        "daemon must route clearnet beacon lookup through configured SOCKS5 proxy"
    );

    let _ = shut_tx.send(true);
    let _ = std::fs::remove_file(&vault_path);
    let _ = std::fs::remove_file(&ctl_path);
    let _ = std::fs::remove_file(ctl_path.with_extension("sock"));
}

#[test]
fn finding_28_cli_rejects_argv_passphrases_and_validates_0600_file_stdin_and_env() {
    // Raw secret argv flags must be rejected cleanly by CLI parser.
    assert!(Cli::try_parse_from([
        "anonmail",
        "init",
        "--vault",
        "test.vault",
        "--outer-pass",
        "leak-in-ps",
        "--inner-pass",
        "leak-in-ps-2"
    ])
    .is_err());
    assert!(Cli::try_parse_from([
        "anonmail",
        "host",
        "--vault",
        "test.vault",
        "--passphrase",
        "leak-in-ps",
        "--handle",
        "alice"
    ])
    .is_err());
    assert!(Cli::try_parse_from([
        "anonmail",
        "daemon",
        "--vault",
        "test.vault",
        "--passphrase",
        "leak-in-ps",
        "--quorum-pair",
        "p1,127.0.0.1:1,127.0.0.1:2"
    ])
    .is_err());

    // Stdin reader trims newline into Zeroizing<String>.
    let mut cursor = Cursor::new(b"stdin-passphrase-secret\r\n".as_slice());
    let from_stdin = read_passphrase_line(&mut cursor).unwrap();
    assert_eq!(from_stdin.as_str(), "stdin-passphrase-secret");

    // Passphrase file enforces 0600 permissions on Unix and rejects symlinks.
    let pass_path = temp_file("pass", "txt");
    std::fs::write(&pass_path, "file-secret-pass\n").unwrap();
    #[cfg(unix)]
    {
        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let loose_err = read_passphrase_file(&pass_path).unwrap_err();
        assert!(loose_err.to_string().contains("0600"));

        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sym_path = temp_file("pass_sym", "txt");
        std::os::unix::fs::symlink(&pass_path, &sym_path).unwrap();
        let sym_err = read_passphrase_file(&sym_path).unwrap_err();
        assert!(sym_err.to_string().contains("symlink"));
        let _ = std::fs::remove_file(&sym_path);
    }

    let ok_pass = read_passphrase_file(&pass_path).unwrap();
    assert_eq!(ok_pass.as_str(), "file-secret-pass");

    // Env variable fallback works via resolve_single_passphrase.
    let env_key = "ANONMAIL_TEST_PROOF_PASS_28";
    std::env::set_var(env_key, "env-secret-pass");
    let from_env = resolve_single_passphrase(None, false, env_key, "prompt: ").unwrap();
    assert_eq!(from_env.as_str(), "env-secret-pass");
    std::env::remove_var(env_key);
    let _ = std::fs::remove_file(&pass_path);
}

#[test]
fn finding_29_cli_safe_defaults_production_kdf_and_collocated_warning() {
    // Reject --fast-kdf in CLI.
    assert!(Cli::try_parse_from(["anonmail", "init", "--vault", "a.vault", "--fast-kdf"]).is_err());
    // Verify non-test production gate rejects FastTest KDF.
    assert!(matches!(
        KdfPreset::FastTest.params_with_gate(false),
        Err(VaultError::WeakKdfDisallowed)
    ));

    // Verify `anonmail host` defaults: 127.0.0.1:8080, 30_000 ms, smtp=None, imap=None, persist_beacon=false.
    let parsed = Cli::try_parse_from([
        "anonmail",
        "host",
        "--vault",
        "test.vault",
        "--handle",
        "alice",
    ])
    .expect("host CLI should parse with safe defaults");
    match parsed.cmd {
        Commands::Host {
            http_bind,
            epoch_ms,
            smtp,
            imap,
            persist_beacon,
            ..
        } => {
            assert_eq!(http_bind.to_string(), DEFAULT_CLEARNET_HTTP_BIND);
            assert_eq!(http_bind.to_string(), "127.0.0.1:8080");
            assert_eq!(epoch_ms, DEFAULT_EPOCH_MS);
            assert_eq!(epoch_ms, 30_000);
            assert!(smtp.is_none());
            assert!(imap.is_none());
            assert!(!persist_beacon);
        }
        other => panic!("expected Host command, got {other:?}"),
    }

    // Collocated quorum detection.
    let pk = [0x11u8; 32];
    let loopback_pair = QuorumPairConfig {
        pair_id: "local".into(),
        peer0_addr: "127.0.0.1:9000".into(),
        peer0_pubkey: pk,
        peer1_addr: "127.0.0.1:9001".into(),
        peer1_pubkey: pk,
    };
    let same_host_pair = QuorumPairConfig {
        pair_id: "same".into(),
        peer0_addr: "relay.example.org:9000".into(),
        peer0_pubkey: pk,
        peer1_addr: "relay.example.org:9001".into(),
        peer1_pubkey: pk,
    };
    let distinct_pair = QuorumPairConfig {
        pair_id: "split".into(),
        peer0_addr: "peer0.alpha.example:9000".into(),
        peer0_pubkey: pk,
        peer1_addr: "peer1.beta.example:9001".into(),
        peer1_pubkey: pk,
    };
    assert!(has_collocated_quorum(&[], true));
    assert!(has_collocated_quorum(&[loopback_pair], false));
    assert!(has_collocated_quorum(&[same_host_pair], false));
    assert!(!has_collocated_quorum(&[distinct_pair], false));

    // TUI displays non-dismissible collocated warning even after Esc.
    let mut backend = MockTuiBackend {
        inbox: vec![],
        read_calls: 0,
        status_override: DaemonStatus {
            epoch_now: 59_000_000,
            epoch_ms: 30_000,
            last_sealed_epoch: 58_999_999,
            active_partition: "Unlocked Vault".into(),
            real_ticks: 0,
            chaff_ticks: 1,
            queued_outbound_chunks: 0,
            quorum_pair_count: 1,
            contact_count: 0,
            quarantined_intro_count: 0,
            inbox_count: 0,
            smtp_addr: None,
            imap_addr: None,
            clearnet_url: None,
            pending_vault_stores: 0,
        },
    };
    let mut app = TuiApp::new();
    app.set_collocated_warning(true);
    app.refresh(&mut backend);
    app.handle_key(key(KeyCode::Esc), &mut backend);
    let mut term = Terminal::new(TestBackend::new(120, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let txt = buffer_text(&term);
    assert!(txt.contains("[WARN]"));
    assert!(txt.contains("collocated"));
}

#[test]
fn finding_48_cli_send_attach_sanitizes_filename_and_scrubs_jpeg() {
    let jpg_path = temp_file("photo_exif", "jpg");
    let mut dirty = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0C];
    dirty.extend_from_slice(b"ExifSecret");
    dirty.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x55, 0xFF, 0xD9]);
    std::fs::write(&jpg_path, &dirty).unwrap();

    let dto = prepare_cli_attachment(&jpg_path, 1).unwrap();
    assert_eq!(dto.content_type, "image/jpeg");
    assert!(!dto.data.windows(10).any(|w| w == b"ExifSecret"));
    assert!(!dto.filename.contains('/'));
    assert!(!dto.filename.contains(".."));
    let _ = std::fs::remove_file(&jpg_path);
}

#[test]
fn finding_55_tui_burn_confirm_modal_raii_guard_and_exact_epoch_utc() {
    // 1. Unread burn-on-read message requires confirmation modal on Enter; Esc keeps sealed.
    let mut backend = MockTuiBackend {
        inbox: vec![InboxSummary {
            id_hex: "00112233445566778899aabbccddeeff".into(),
            petname: "alice".into(),
            direction: "IN".into(),
            subject: "One-time drop".into(),
            epoch_utc: 59_000_000,
            burn_after_read: true,
            read: false,
        }],
        read_calls: 0,
        status_override: DaemonStatus {
            epoch_now: 59_000_000,
            epoch_ms: 30_000,
            last_sealed_epoch: 58_999_999,
            active_partition: "Unlocked Vault".into(),
            real_ticks: 1,
            chaff_ticks: 2,
            queued_outbound_chunks: 0,
            quorum_pair_count: 1,
            contact_count: 1,
            quarantined_intro_count: 0,
            inbox_count: 1,
            smtp_addr: None,
            imap_addr: None,
            clearnet_url: None,
            pending_vault_stores: 0,
        },
    };
    let mut app = TuiApp::new();
    app.refresh(&mut backend);
    app.focus = FocusPane::Inbox;

    app.handle_key(key(KeyCode::Enter), &mut backend);
    assert!(matches!(app.modal, ActiveModal::BurnReadConfirm { .. }));
    assert_eq!(backend.read_calls, 0);
    assert_eq!(backend.inbox.len(), 1);

    app.handle_key(key(KeyCode::Esc), &mut backend);
    assert!(matches!(app.modal, ActiveModal::None));
    assert_eq!(backend.read_calls, 0);
    assert_eq!(backend.inbox.len(), 1);

    app.handle_key(key(KeyCode::Enter), &mut backend);
    app.handle_key(key(KeyCode::Enter), &mut backend);
    assert_eq!(backend.read_calls, 1);
    assert!(backend.inbox.is_empty());

    // 2. RAII TerminalGuard restores terminal state even across panics.
    let restored = Arc::new(AtomicBool::new(false));
    let restored_flag = restored.clone();
    let res = std::panic::catch_unwind(move || {
        let _guard = TerminalGuard::with_cleanup(move || {
            restored_flag.store(true, Ordering::SeqCst);
        });
        panic!("simulated TUI panic");
    });
    assert!(res.is_err());
    assert!(
        restored.load(Ordering::SeqCst),
        "TerminalGuard Drop must restore terminal on panic"
    );

    // 3. Exact epoch_ms -> UTC formatting (2025-01-01T00:00:00Z = 1_735_689_600_000 ms).
    let target_unix_ms: u64 = 1_735_689_600_000;
    assert_eq!(
        format_epoch_utc(target_unix_ms / 30_000, 30_000).as_deref(),
        Some("2025-01-01 00:00 UTC")
    );
    assert_eq!(
        format_epoch_utc(target_unix_ms / 60_000, 60_000).as_deref(),
        Some("2025-01-01 00:00 UTC")
    );
    assert_eq!(
        format_epoch_utc(target_unix_ms / 1_000, 1_000).as_deref(),
        Some("2025-01-01 00:00 UTC")
    );
}
