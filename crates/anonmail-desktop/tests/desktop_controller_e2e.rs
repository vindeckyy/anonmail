use anonmail_daemon::clearnet::http_exchange;
use anonmail_desktop::{
    bridge::HeadlessBridgeServer,
    controller::DesktopController,
    rpc::{
        AcceptInviteParams, AttachmentInputDto, BurnMessagesParams, ConfigureNetworkParams,
        CreateInviteParams, DesktopRpcRequest, DesktopRpcResponse, EmptyParams, InitVaultParams,
        ListMessagesParams, ReadMessageParams, SaveDraftParams, ScrubAttachmentParams,
        SendLoopbackDemoDropParams, SendMailParams, UnlockVaultParams, UpdateMessagesParams,
    },
};
use anonmail_vault::MailFolder;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::path::PathBuf;
use tokio::sync::watch;

fn temp_path(name: &str, ext: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("anonmail_desktop_{name}_{nanos}.{ext}"))
}

fn dirty_jpeg_bytes() -> Vec<u8> {
    let mut dirty = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0C];
    dirty.extend_from_slice(b"ExifSecret");
    dirty.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x55, 0xFF, 0xD9]);
    dirty
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desktop_controller_e2e_lifecycle_loopback_burn_and_bridge() {
    let vault_path = temp_path("primary", "vault");
    let vault_str = vault_path.to_string_lossy().into_owned();
    let ctrl = DesktopController::with_default_vault_path(vault_str.clone());

    // 1. Locked overview baseline.
    match ctrl
        .handle(DesktopRpcRequest::GetOverview(EmptyParams {}))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert!(!ov.unlocked);
            assert!(!ov.daemon_running);
            assert_eq!(ov.default_vault_path, vault_str);
            assert_eq!(ov.active_partition, None);
        }
        other => panic!("unexpected locked overview: {other:?}"),
    }

    // 2. Init dual-passphrase vault (opens Inner Real partition with embedded Quorum Pair).
    match ctrl
        .handle(DesktopRpcRequest::InitVault(InitVaultParams {
            vault_path: vault_str.clone(),
            outer_pass: "outer-decoy-phrase".to_string(),
            inner_pass: "inner-real-phrase".to_string(),
            fast_kdf: Some(true),
        }))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert!(ov.unlocked);
            assert!(ov.daemon_running);
            assert_eq!(ov.active_partition.as_deref(), Some("Inner (Real)"));
            assert_eq!(ov.epoch_ms, 2500);
            assert_eq!(ov.quorum_pair_count, 1);
            assert!(ov.clearnet_url.is_some());
            assert!(ov.email_alias.is_some());
            assert!(ov.smtp_addr.is_some());
            assert!(ov.imap_addr.is_some());
        }
        other => panic!("unexpected init_vault response: {other:?}"),
    }

    // Speed up epoch window for fast loopback delivery verification.
    let my_email_alias = match ctrl
        .handle(DesktopRpcRequest::ConfigureNetwork(
            ConfigureNetworkParams {
                epoch_ms: Some(750),
                ..Default::default()
            },
        ))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert_eq!(ov.epoch_ms, 750);
            ov.email_alias.expect("email_alias must be active")
        }
        other => panic!("unexpected configure_network response: {other:?}"),
    };

    // 3. Create invite + verify contacts list.
    let invite_uri = match ctrl
        .handle(DesktopRpcRequest::CreateInvite(CreateInviteParams {
            petname: "source-alpha".to_string(),
        }))
        .await
    {
        DesktopRpcResponse::InviteCreated(inv) => {
            assert!(inv.uri.starts_with("nmep1:"));
            inv.uri
        }
        other => panic!("unexpected create_invite: {other:?}"),
    };
    assert!(invite_uri.len() > 20);

    // 4. Save & update draft (including burn_after_read flag, verify reading draft doesn't burn it).
    let draft_id = match ctrl
        .handle(DesktopRpcRequest::SaveDraft(SaveDraftParams {
            draft_id_hex: None,
            to: my_email_alias.clone(),
            subject: "Initial Draft".to_string(),
            body_text: "First draft text".to_string(),
            burn_after_read: true,
            attachments: vec![],
        }))
        .await
    {
        DesktopRpcResponse::DraftSaved(d) => d.id_hex,
        other => panic!("unexpected save_draft: {other:?}"),
    };

    match ctrl
        .handle(DesktopRpcRequest::SaveDraft(SaveDraftParams {
            draft_id_hex: Some(draft_id.clone()),
            to: my_email_alias.clone(),
            subject: "Updated Draft".to_string(),
            body_text: "Updated body text for send".to_string(),
            burn_after_read: true,
            attachments: vec![],
        }))
        .await
    {
        DesktopRpcResponse::DraftSaved(d) => assert_eq!(d.id_hex, draft_id),
        other => panic!("unexpected update draft: {other:?}"),
    }

    match ctrl
        .handle(DesktopRpcRequest::ReadMessage(ReadMessageParams {
            id_hex: draft_id.clone(),
            confirm_burn: false,
        }))
        .await
    {
        DesktopRpcResponse::MessageDetail(detail) => {
            assert!(!detail.burned_now);
            assert_eq!(detail.meta.folder, MailFolder::Drafts);
            assert_eq!(detail.body_text, "Updated body text for send");
        }
        other => panic!("reading draft should return message_detail without burn gate: {other:?}"),
    }

    // 5. Attachment EXIF scrub preview.
    let dirty = dirty_jpeg_bytes();
    let scrubbed_b64 = match ctrl
        .handle(DesktopRpcRequest::ScrubAttachmentPreview(
            ScrubAttachmentParams {
                filename: "../leak/photo.jpg".to_string(),
                content_type: "image/jpeg".to_string(),
                data_base64: BASE64_STD.encode(&dirty),
            },
        ))
        .await
    {
        DesktopRpcResponse::ScrubbedAttachment(att) => {
            assert!(att.metadata_stripped);
            assert_eq!(att.filename, "photo.jpg");
            assert!(att.cleaned_bytes < att.original_bytes);
            let decoded = BASE64_STD.decode(&att.data_base64).unwrap();
            assert!(!decoded.windows(10).any(|w| w == b"ExifSecret"));
            att.data_base64
        }
        other => panic!("unexpected scrub response: {other:?}"),
    };

    // 6. Send mail to own clearnet alias -> records Sent copy and deletes superseded draft.
    let sent_id = match ctrl
        .handle(DesktopRpcRequest::SendMail(SendMailParams {
            to: my_email_alias.clone(),
            subject: "Sent Clean Drop".to_string(),
            body_text: "Outbound mail with scrubbed image.".to_string(),
            burn_after_read: false,
            attachments: vec![AttachmentInputDto {
                filename: "photo.jpg".to_string(),
                content_type: "image/jpeg".to_string(),
                data_base64: scrubbed_b64,
            }],
            draft_id_hex: Some(draft_id.clone()),
        }))
        .await
    {
        DesktopRpcResponse::Queued(q) => {
            assert!(q.chunks >= 1);
            q.msg_id_hex
        }
        other => panic!("unexpected send_mail response: {other:?}"),
    };

    match ctrl
        .handle(DesktopRpcRequest::ListMessages(
            ListMessagesParams::default(),
        ))
        .await
    {
        DesktopRpcResponse::Messages(list) => {
            assert_eq!(list.folder_counts.get("drafts").copied(), Some(0));
            assert_eq!(list.folder_counts.get("sent").copied(), Some(1));
            assert_eq!(list.messages.len(), 1);
            assert_eq!(list.messages[0].id_hex, sent_id);
            assert_eq!(list.messages[0].folder, MailFolder::Sent);
            assert!(list.messages[0].has_attachments);
        }
        other => panic!("unexpected list_messages: {other:?}"),
    }

    // 7. Lock vault & test Outer Decoy partition isolation!
    match ctrl
        .handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert!(!ov.unlocked);
            assert!(!ov.daemon_running);
        }
        other => panic!("unexpected lock_vault: {other:?}"),
    }

    match ctrl
        .handle(DesktopRpcRequest::UnlockVault(UnlockVaultParams {
            vault_path: vault_str.clone(),
            passphrase: "outer-decoy-phrase".to_string(),
            fast_kdf: Some(true),
            epoch_ms: Some(750),
            ..Default::default()
        }))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert!(ov.unlocked);
            assert_eq!(ov.active_partition.as_deref(), Some("Outer (Decoy)"));
            assert_eq!(ov.contact_count, 0);
        }
        other => panic!("unexpected decoy unlock: {other:?}"),
    }
    match ctrl
        .handle(DesktopRpcRequest::ListMessages(
            ListMessagesParams::default(),
        ))
        .await
    {
        DesktopRpcResponse::Messages(list) => assert!(list.messages.is_empty()),
        other => panic!("expected empty decoy messages: {other:?}"),
    }

    // Re-unlock Inner Real partition and verify Sent message persisted.
    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    match ctrl
        .handle(DesktopRpcRequest::UnlockVault(UnlockVaultParams {
            vault_path: vault_str.clone(),
            passphrase: "inner-real-phrase".to_string(),
            fast_kdf: Some(true),
            epoch_ms: Some(750),
            ..Default::default()
        }))
        .await
    {
        DesktopRpcResponse::Overview(ov) => {
            assert_eq!(ov.active_partition.as_deref(), Some("Inner (Real)"));
        }
        other => panic!("unexpected real re-unlock: {other:?}"),
    }

    // 8. Live Loopback VDPF + PIR drop delivery into Inbox.
    match ctrl
        .handle(DesktopRpcRequest::SendLoopbackDemoDrop(
            SendLoopbackDemoDropParams {
                sender_alias: "whistleblower".to_string(),
                subject: "Loopback NMEP Drop".to_string(),
                body_text: "Delivered via real X25519 + ML-KEM-768 + VDPF + PIR.".to_string(),
                burn_after_read: true,
            },
        ))
        .await
    {
        DesktopRpcResponse::Queued(q) => assert!(q.chunks >= 1),
        other => panic!("unexpected send_loopback_demo_drop: {other:?}"),
    }

    let mut delivered_id = None;
    for _ in 0..80 {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        if let DesktopRpcResponse::Messages(list) = ctrl
            .handle(DesktopRpcRequest::ListMessages(ListMessagesParams {
                folder: Some("inbox".to_string()),
                ..Default::default()
            }))
            .await
        {
            if let Some(found) = list
                .messages
                .iter()
                .find(|m| m.subject == "Loopback NMEP Drop")
            {
                delivered_id = Some(found.id_hex.clone());
                break;
            }
        }
    }
    let inbox_id = delivered_id.expect("loopback drop did not arrive in Inbox via VDPF+PIR");

    // 9. Star, label, filter, archive, and restore Inbox message.
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::UpdateMessages(UpdateMessagesParams {
            ids: vec![inbox_id.clone()],
            folder: Some("archive".to_string()),
            starred: Some(true),
            read: None,
            labels: Some(vec!["Verification".to_string(), "VDPF".to_string()]),
        }))
        .await,
        DesktopRpcResponse::Unit(_)
    ));

    match ctrl
        .handle(DesktopRpcRequest::ListMessages(ListMessagesParams {
            folder: Some("archive".to_string()),
            label: Some("verification".to_string()),
            starred_only: Some(true),
            unread_only: Some(true),
            burn_only: Some(true),
            query: Some("ml-kem-768".to_string()),
            ..Default::default()
        }))
        .await
    {
        DesktopRpcResponse::Messages(list) => {
            assert_eq!(list.messages.len(), 1);
            assert_eq!(list.messages[0].id_hex, inbox_id);
        }
        other => panic!("unexpected filtered archive response: {other:?}"),
    }

    // 10. Burn-gate enforcement and permanent CSPRNG shred.
    match ctrl
        .handle(DesktopRpcRequest::ReadMessage(ReadMessageParams {
            id_hex: inbox_id.clone(),
            confirm_burn: false,
        }))
        .await
    {
        DesktopRpcResponse::BurnGateRequired(gate) => {
            assert_eq!(gate.meta.id_hex, inbox_id);
            assert!(!gate.meta.read);
        }
        other => panic!("expected burn_gate_required: {other:?}"),
    }

    match ctrl
        .handle(DesktopRpcRequest::ReadMessage(ReadMessageParams {
            id_hex: inbox_id.clone(),
            confirm_burn: true,
        }))
        .await
    {
        DesktopRpcResponse::MessageDetail(detail) => {
            assert!(detail.burned_now);
            assert!(detail.body_text.contains("ML-KEM-768"));
        }
        other => panic!("expected message_detail with burned_now=true: {other:?}"),
    }

    // Also test explicit burn_messages on the Sent message.
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::BurnMessages(BurnMessagesParams {
            ids: vec![sent_id],
        }))
        .await,
        DesktopRpcResponse::Unit(_)
    ));

    // 11. Designated-verifier deniability proof + accept_invite validation.
    match ctrl
        .handle(DesktopRpcRequest::VerifyDeniability(EmptyParams {}))
        .await
    {
        DesktopRpcResponse::DeniabilityProof(proof) => {
            assert!(proof.passed);
            assert!(proof.genuine_verified);
            assert!(proof.forged_verified);
        }
        other => panic!("unexpected verify_deniability response: {other:?}"),
    }

    // Accept an invite URI and verify PENDING-INTRO contact appears.
    assert!(matches!(
        ctrl.handle(DesktopRpcRequest::AcceptInvite(AcceptInviteParams {
            petname: "peer-bob".to_string(),
            uri_or_url: invite_uri,
        }))
        .await,
        DesktopRpcResponse::Unit(_)
    ));
    match ctrl
        .handle(DesktopRpcRequest::ListContacts(EmptyParams {}))
        .await
    {
        DesktopRpcResponse::Contacts(c) => {
            assert!(c.contacts.iter().any(|item| item.petname == "peer-bob"));
        }
        other => panic!("unexpected list_contacts: {other:?}"),
    }

    // 12. Headless HTTP bridge loopback check, static assets, and POST /api/rpc.
    assert!(
        HeadlessBridgeServer::bind("0.0.0.0:0".parse().unwrap(), ctrl.clone(), None)
            .await
            .is_err(),
        "non-loopback headless bridge address must be rejected"
    );

    let dist_dir = temp_path("dist", "dir");
    std::fs::create_dir_all(&dist_dir).unwrap();
    std::fs::write(
        dist_dir.join("index.html"),
        b"<html><body>AnonMail UI</body></html>",
    )
    .unwrap();
    std::fs::write(dist_dir.join("app.js"), b"console.log('anonmail');").unwrap();

    let bridge = HeadlessBridgeServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ctrl.clone(),
        Some(dist_dir.clone()),
    )
    .await
    .unwrap();
    let bridge_addr = bridge.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let bridge_task = tokio::spawn(async move {
        let _ = bridge.run(shut_rx).await;
    });

    let (st_html, hdr_html, body_html) =
        http_exchange(&format!("http://{bridge_addr}/"), "GET", None, &[], None)
            .await
            .unwrap();
    assert_eq!(st_html, 200);
    assert!(hdr_html.to_ascii_lowercase().contains("text/html"));
    assert!(String::from_utf8_lossy(&body_html).contains("AnonMail UI"));

    let (st_js, hdr_js, _) = http_exchange(
        &format!("http://{bridge_addr}/app.js"),
        "GET",
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_js, 200);
    assert!(hdr_js
        .to_ascii_lowercase()
        .contains("application/javascript"));

    let (st_trav, _, _) = http_exchange(
        &format!("http://{bridge_addr}/../Cargo.toml"),
        "GET",
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert!(st_trav == 403 || st_trav == 404);

    let (st_rpc, _, body_rpc) = http_exchange(
        &format!("http://{bridge_addr}/api/rpc"),
        "POST",
        Some("application/json"),
        br#"{"method":"get_overview","params":{}}"#,
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_rpc, 200);
    let rpc_resp: DesktopRpcResponse = serde_json::from_slice(&body_rpc).unwrap();
    match rpc_resp {
        DesktopRpcResponse::Overview(ov) => assert!(ov.unlocked),
        other => panic!("unexpected HTTP RPC response: {other:?}"),
    }

    // Also test omitted params normalization over HTTP POST /api/rpc.
    let (st_den, _, body_den) = http_exchange(
        &format!("http://{bridge_addr}/api/rpc"),
        "POST",
        Some("application/json"),
        br#"{"method":"verify_deniability"}"#,
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_den, 200);
    match serde_json::from_slice::<DesktopRpcResponse>(&body_den).unwrap() {
        DesktopRpcResponse::DeniabilityProof(p) => assert!(p.passed),
        other => panic!("unexpected HTTP deniability response: {other:?}"),
    }

    let _ = shut_tx.send(true);
    let _ = bridge_task.await;
    ctrl.handle(DesktopRpcRequest::LockVault(EmptyParams {}))
        .await;
    let _ = std::fs::remove_file(&vault_path);
    let _ = std::fs::remove_dir_all(&dist_dir);
}
