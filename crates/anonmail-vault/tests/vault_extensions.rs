use anonmail_vault::{
    DeniableVault, DraftMessageInput, KdfPreset, MailFolder, MessageDirection, MessageFilter,
    MessageUpdate, NewVaultMessage, SentMessageInput, VaultAttachment, VaultError,
    VaultMessageBody, VaultMessageMeta, MIN_BLOCKS_PER_PARTITION, VAULT_BLOCK_SIZE,
};
use std::path::PathBuf;

fn temp_vault_path(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("anonmail_ext_{name}_{nanos}.vault"))
}

#[test]
fn folders_filters_bulk_updates_drafts_and_sent_persistence() {
    let path = temp_vault_path("folders");
    DeniableVault::init(
        &path,
        "outer-decoy",
        "inner-real",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-real", KdfPreset::FastTest).unwrap();

    let in_id = [0x11u8; 16];
    vault
        .store_message(NewVaultMessage {
            id: in_id,
            petname: "alice".to_string(),
            direction: MessageDirection::Inbound,
            epoch_utc: 100,
            burn_after_read: true,
            ttl_expiry_epoch: None,
            body: VaultMessageBody {
                subject: "Key Rotation Notice".to_string(),
                body_text: "Rotate epoch keys before Friday evening.".to_string(),
                attachments: vec![VaultAttachment {
                    filename: "notes.txt".to_string(),
                    content_type: "text/plain".to_string(),
                    data: b"attachment payload".to_vec(),
                }],
            },
        })
        .unwrap();

    // Save draft, then update it and confirm old draft blocks were shredded on disk.
    let draft_id = vault
        .save_or_update_draft(DraftMessageInput {
            draft_id: None,
            to_target: "bob@127.0.0.1:9000".to_string(),
            epoch_utc: 101,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Draft One".to_string(),
                body_text: "OLD_DRAFT_SECRET_TEXT_SHOULD_BE_SHREDDED".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    let old_blocks = vault
        .get_message_meta(&draft_id)
        .unwrap()
        .data_blocks
        .clone();
    let old_off = vault.raw_block_offset(old_blocks[0]) as usize;
    let raw_before = std::fs::read(&path).unwrap();
    let old_cipher = raw_before[old_off..old_off + VAULT_BLOCK_SIZE].to_vec();

    let updated_id = vault
        .save_or_update_draft(DraftMessageInput {
            draft_id: Some(draft_id),
            to_target: "bob@127.0.0.1:9000".to_string(),
            epoch_utc: 102,
            burn_after_read: true,
            body: VaultMessageBody {
                subject: "Draft Two".to_string(),
                body_text: "Updated draft body".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    assert_eq!(updated_id, draft_id);

    let raw_after = std::fs::read(&path).unwrap();
    assert_ne!(
        old_cipher.as_slice(),
        &raw_after[old_off..old_off + VAULT_BLOCK_SIZE]
    );

    // Record an outbound Sent copy and delete the superseded draft.
    let sent_id = [0x22u8; 16];
    vault
        .record_sent_message(SentMessageInput {
            id: sent_id,
            petname: "bob".to_string(),
            to_target: "bob@127.0.0.1:9000".to_string(),
            epoch_utc: 103,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Sent Report".to_string(),
                body_text: "Finalized cryptographic verification.".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    vault.delete_draft(&draft_id).unwrap();
    assert!(matches!(
        vault.delete_draft(&sent_id),
        Err(VaultError::MessageNotFound)
    ));

    // Bulk star and label inbound message.
    let updated_cnt = vault
        .update_messages(
            &[in_id],
            &MessageUpdate {
                folder: None,
                starred: Some(true),
                read: Some(false),
                labels: Some(vec![
                    "  Audit ".to_string(),
                    "Urgent".to_string(),
                    "audit".to_string(),
                ]),
            },
        )
        .unwrap();
    assert_eq!(updated_cnt, 1);

    // Burn-after-read messages must suppress both body snippets and subject previews in metadata.
    let in_meta = vault.get_message_meta(&in_id).unwrap();
    assert!(in_meta.snippet.is_empty());
    assert!(in_meta.subject_preview.is_empty());
    assert_eq!(in_meta.imap_uid, 1);

    // Searching by the suppressed burn-after-read subject must NOT match metadata.
    let suppressed_search = vault.list_messages_filtered(&MessageFilter {
        folder: Some(MailFolder::Inbox),
        query: Some("ROTATION".to_string()),
        ..Default::default()
    });
    assert!(suppressed_search.messages.is_empty());

    let filtered = vault.list_messages_filtered(&MessageFilter {
        folder: Some(MailFolder::Inbox),
        label: Some("urgent".to_string()),
        starred_only: true,
        unread_only: true,
        burn_only: true,
        has_attachment: true,
        query: Some("alice".to_string()),
    });
    assert_eq!(filtered.messages.len(), 1);
    assert_eq!(filtered.messages[0].id, in_id);
    assert_eq!(filtered.folder_counts.inbox, 1);
    assert_eq!(filtered.folder_counts.inbox_unread, 1);
    assert_eq!(filtered.folder_counts.sent, 1);
    assert_eq!(filtered.folder_counts.drafts, 0);
    assert_eq!(filtered.labels, vec!["Audit", "Urgent"]);

    // Move inbound message to Archive and reopen vault to verify full persistence.
    vault
        .update_messages(
            &[in_id],
            &MessageUpdate {
                folder: Some(MailFolder::Archive),
                read: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    drop(vault);

    let reopened = DeniableVault::open(&path, "inner-real", KdfPreset::FastTest).unwrap();
    let counts = reopened.folder_counts();
    assert_eq!(counts.inbox, 0);
    assert_eq!(counts.archive, 1);
    assert_eq!(counts.sent, 1);
    assert_eq!(counts.inbox_unread, 0);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn mail_folder_defaults_and_serde_backwards_compat() {
    assert_eq!(MailFolder::default(), MailFolder::Inbox);
    assert_eq!(
        postcard::from_bytes::<MailFolder>(&postcard::to_stdvec(&MailFolder::Drafts).unwrap())
            .unwrap(),
        MailFolder::Drafts
    );

    let json_legacy = r#"{
        "id": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
        "petname": "alice",
        "direction": "Inbound",
        "subject_preview": "Hello",
        "epoch_utc": 42,
        "burn_after_read": false,
        "read": false,
        "ttl_expiry_epoch": null,
        "data_blocks": [16]
    }"#;
    let parsed: VaultMessageMeta = serde_json::from_str(json_legacy).unwrap();
    assert_eq!(parsed.folder, MailFolder::Inbox);
    assert!(!parsed.starred);
    assert!(parsed.labels.is_empty());
    assert!(parsed.snippet.is_empty());
    assert!(parsed.to_target.is_empty());
    assert!(!parsed.has_attachments);
}
