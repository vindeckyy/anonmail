use anonmail_crypto::pq_ratchet::PendingContactInvite;
use anonmail_vault::{
    verify_single_snapshot_entropy, ActivePartition, ContactState, DeniableVault,
    DraftMessageInput, HandleBeaconRecord, KdfPreset, MessageDirection, NewVaultMessage,
    SentMessageInput, VaultAttachment, VaultContact, VaultError, VaultMessageBody,
    MAX_BLOCKS_PER_PARTITION, MAX_STORED_BEACONS, MIN_BLOCKS_PER_PARTITION, MIN_PASSPHRASE_LEN,
    VAULT_BLOCK_SIZE, VAULT_SALT_LEN,
};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_vault_path(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("anonmail_proof_{name}_{nanos}_{seq}.vault"))
}

fn write_secure_test_copy(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn diff_changed_blocks(snap_a: &[u8], snap_b: &[u8], total_blocks: usize) -> Vec<usize> {
    assert_eq!(snap_a.len(), snap_b.len());
    let mut changed = Vec::new();
    for blk in 0..total_blocks {
        let off = VAULT_SALT_LEN + blk * VAULT_BLOCK_SIZE;
        if snap_a[off..off + VAULT_BLOCK_SIZE] != snap_b[off..off + VAULT_BLOCK_SIZE] {
            changed.push(blk);
        }
    }
    changed
}

fn sample_msg(id: [u8; 16], subject: &str, body: &str, burn: bool) -> NewVaultMessage {
    NewVaultMessage {
        id,
        petname: "alice".to_string(),
        direction: MessageDirection::Inbound,
        epoch_utc: 100,
        burn_after_read: burn,
        ttl_expiry_epoch: None,
        body: VaultMessageBody {
            subject: subject.to_string(),
            body_text: body.to_string(),
            attachments: vec![],
        },
    }
}

#[test]
fn finding_19_poc5b_single_snapshot_uniformity_and_coarse_half_cover() {
    // Scope note (VAULT-04 / M-01): DeniableVault provides single-snapshot plausible deniability
    // (uniform entropy, fixed file size, indistinguishable init vs init_single_partition) plus
    // coarse half-file cover writes. Multi-snapshot differential inspection (e.g. compelling the
    // outer passphrase's layout_seed across snapshots, or root-block update-frequency analysis)
    // remains outside the fixed-pool single-snapshot threat model.
    let path = temp_vault_path("f19_poc5b");
    let n = MIN_BLOCKS_PER_PARTITION * 2;
    let total_blocks = 2 * n;

    DeniableVault::init(
        &path,
        "outer-pass-f19",
        "inner-pass-f19",
        n,
        KdfPreset::FastTest,
    )
    .unwrap();
    let t0 = std::fs::read(&path).unwrap();
    assert!(verify_single_snapshot_entropy(&t0) > 7.98);

    // Outer-only commit touches blocks in BOTH [0..N) and [N..2N) when both halves have free space.
    {
        let mut outer = DeniableVault::open(&path, "outer-pass-f19", KdfPreset::FastTest).unwrap();
        assert_eq!(outer.active_partition(), ActivePartition::Outer);
        outer
            .store_message(sample_msg([1u8; 16], "Outer Note", "decoy note", false))
            .unwrap();
    }
    let t1 = std::fs::read(&path).unwrap();
    let outer_diff = diff_changed_blocks(&t0, &t1, total_blocks);
    let outer_in_first_half = outer_diff.iter().filter(|&&b| b < n).count();
    let outer_in_second_half = outer_diff.iter().filter(|&&b| b >= n).count();
    assert!(
        outer_in_first_half > 0 && outer_in_second_half > 0,
        "Outer commit must touch both halves: first={outer_in_first_half}, second={outer_in_second_half}"
    );

    // Inner-only commit also touches blocks in BOTH [0..N) and [N..2N).
    {
        let mut inner = DeniableVault::open(&path, "inner-pass-f19", KdfPreset::FastTest).unwrap();
        assert_eq!(inner.active_partition(), ActivePartition::Inner);
        inner
            .store_message(sample_msg([2u8; 16], "Inner Note", "secret note", false))
            .unwrap();
    }
    let t2 = std::fs::read(&path).unwrap();
    let inner_diff = diff_changed_blocks(&t1, &t2, total_blocks);
    let inner_in_first_half = inner_diff.iter().filter(|&&b| b < n).count();
    let inner_in_second_half = inner_diff.iter().filter(|&&b| b >= n).count();
    assert!(
        inner_in_first_half > 0 && inner_in_second_half > 0,
        "Inner commit must touch both halves: first={inner_in_first_half}, second={inner_in_second_half}"
    );
    assert!(verify_single_snapshot_entropy(&t2) > 7.98);

    // Confirm single-partition mode yields identical file size and high entropy.
    let single_path = temp_vault_path("f19_single");
    DeniableVault::init_single_partition(&single_path, "solo-pass-f19", n, KdfPreset::FastTest)
        .unwrap();
    let single_raw = std::fs::read(&single_path).unwrap();
    assert_eq!(single_raw.len(), t2.len());
    assert!(verify_single_snapshot_entropy(&single_raw) > 7.98);
    let solo = DeniableVault::open(&single_path, "solo-pass-f19", KdfPreset::FastTest).unwrap();
    assert_eq!(solo.active_partition(), ActivePartition::Outer);

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&single_path);
}

#[test]
fn finding_20_poc5a_same_index_rollback_and_chunk_swap_rejected() {
    let path = temp_vault_path("f20_poc5a");
    let n = MIN_BLOCKS_PER_PARTITION;
    DeniableVault::init(&path, "outer-f20", "inner-f20", n, KdfPreset::FastTest).unwrap();

    let mut vault = DeniableVault::open(&path, "inner-f20", KdfPreset::FastTest).unwrap();
    let m1_id = [0xA1u8; 16];
    vault
        .store_message(sample_msg(m1_id, "M1", "BURNED_SECRET_BODY_FROM_T1", false))
        .unwrap();
    let m1_blk = vault.get_message_meta(&m1_id).unwrap().data_blocks[0];
    let m1_off = vault.raw_block_offset(m1_blk) as usize;
    let snap_t1 = std::fs::read(&path).unwrap();
    let m1_ct = snap_t1[m1_off..m1_off + VAULT_BLOCK_SIZE].to_vec();

    vault.burn_message(&m1_id).unwrap();

    // Allocate messages until one reuses physical block `m1_blk` (random pool guarantees hit quickly).
    let mut reused_id = None;
    for attempt in 0u8..200 {
        let mut id = [0u8; 16];
        id[0] = 0xB0;
        id[1] = attempt;
        vault
            .store_message(sample_msg(id, "M_NEW", "fresh body payload", false))
            .unwrap();
        let blk = vault.get_message_meta(&id).unwrap().data_blocks[0];
        if blk == m1_blk {
            reused_id = Some(id);
            break;
        }
        vault.burn_message(&id).unwrap();
    }
    let m_new_id = reused_id.expect("expected random allocator to reuse freed block");
    drop(vault);

    // Replay T1's ciphertext onto the exact same physical block (PoC-5A attack).
    let mut tampered = std::fs::read(&path).unwrap();
    tampered[m1_off..m1_off + VAULT_BLOCK_SIZE].copy_from_slice(&m1_ct);
    write_secure_test_copy(&path, &tampered);

    let mut reopened = DeniableVault::open(&path, "inner-f20", KdfPreset::FastTest).unwrap();
    let err = reopened.read_message(&m_new_id, false).unwrap_err();
    assert!(
        matches!(err, VaultError::IntegrityFailure),
        "same-index rollback must fail AEAD/integrity, got: {err:?}"
    );

    // Also prove multi-chunk message chunk-order swapping is rejected by chunk_idx AAD.
    let multi_id = [0xC2u8; 16];
    let big_body = "X".repeat(6000);
    reopened
        .store_message(sample_msg(multi_id, "Multi", &big_body, false))
        .unwrap();
    let chunks = reopened
        .get_message_meta(&multi_id)
        .unwrap()
        .data_blocks
        .clone();
    assert!(chunks.len() >= 2);
    let off0 = reopened.raw_block_offset(chunks[0]) as usize;
    let off1 = reopened.raw_block_offset(chunks[1]) as usize;
    drop(reopened);

    let mut swapped = std::fs::read(&path).unwrap();
    let c0 = swapped[off0..off0 + VAULT_BLOCK_SIZE].to_vec();
    let c1 = swapped[off1..off1 + VAULT_BLOCK_SIZE].to_vec();
    swapped[off0..off0 + VAULT_BLOCK_SIZE].copy_from_slice(&c1);
    swapped[off1..off1 + VAULT_BLOCK_SIZE].copy_from_slice(&c0);
    write_secure_test_copy(&path, &swapped);

    let mut reopened2 = DeniableVault::open(&path, "inner-f20", KdfPreset::FastTest).unwrap();
    assert!(matches!(
        reopened2.read_message(&multi_id, false),
        Err(VaultError::IntegrityFailure)
    ));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn finding_20_all_index_slots_authenticated_and_splicing_and_size_tampering_rejected() {
    let path = temp_vault_path("f20_index");
    let n = MIN_BLOCKS_PER_PARTITION * 2;
    DeniableVault::init(&path, "outer-idx", "inner-idx", n, KdfPreset::FastTest).unwrap();

    let mut vault = DeniableVault::open(&path, "inner-idx", KdfPreset::FastTest).unwrap();
    // Insert 3 pending ML-KEM contacts so PartitionIndex spans multiple index blocks (> 4052 bytes).
    for i in 0..3 {
        let (pending, _bundle, _tok) =
            PendingContactInvite::generate(vec!["hint".to_string()], 0).unwrap();
        vault
            .upsert_contact(VaultContact {
                petname: format!("peer-{i}"),
                state: ContactState::PendingIntro(pending),
                quorum_hints: vec!["hint".to_string()],
                created_epoch: 10,
                last_sync_epoch: 10,
            })
            .unwrap();
    }
    let idx_blocks_t1 = vault.active_index_blocks().to_vec();
    assert!(
        idx_blocks_t1.len() >= 2,
        "expected multi-block index, got {} blocks",
        idx_blocks_t1.len()
    );
    drop(vault);
    let snap_t1 = std::fs::read(&path).unwrap();

    // Advance one commit generation by adding a message.
    let mut vault = DeniableVault::open(&path, "inner-idx", KdfPreset::FastTest).unwrap();
    vault
        .store_message(sample_msg([0x44u8; 16], "Subj", "Body", false))
        .unwrap();
    let idx_blocks_t2 = vault.active_index_blocks().to_vec();
    assert!(idx_blocks_t2.len() >= 2);
    drop(vault);
    let snap_t2 = std::fs::read(&path).unwrap();

    // Tampering with ANY active index slot (including trailing slot) must fail with IntegrityFailure.
    for (slot_i, &blk) in idx_blocks_t2.iter().enumerate() {
        let copy_path = temp_vault_path(&format!("f20_slot_{slot_i}"));
        let mut bytes = snap_t2.clone();
        let off = VAULT_SALT_LEN + blk * VAULT_BLOCK_SIZE;
        bytes[off + VAULT_BLOCK_SIZE - 1] ^= 0x01;
        write_secure_test_copy(&copy_path, &bytes);
        assert!(
            matches!(
                DeniableVault::open(&copy_path, "inner-idx", KdfPreset::FastTest),
                Err(VaultError::IntegrityFailure)
            ),
            "tampering index slot {slot_i} must fail with IntegrityFailure"
        );
        let _ = std::fs::remove_file(&copy_path);
    }

    // Splicing slot 1 from T1 onto slot 1 of T2 must fail with IntegrityFailure.
    let splice_path = temp_vault_path("f20_splice");
    let mut spliced = snap_t2.clone();
    let off_t1_s1 = VAULT_SALT_LEN + idx_blocks_t1[1] * VAULT_BLOCK_SIZE;
    let off_t2_s1 = VAULT_SALT_LEN + idx_blocks_t2[1] * VAULT_BLOCK_SIZE;
    spliced[off_t2_s1..off_t2_s1 + VAULT_BLOCK_SIZE]
        .copy_from_slice(&snap_t1[off_t1_s1..off_t1_s1 + VAULT_BLOCK_SIZE]);
    write_secure_test_copy(&splice_path, &spliced);
    assert!(matches!(
        DeniableVault::open(&splice_path, "inner-idx", KdfPreset::FastTest),
        Err(VaultError::IntegrityFailure)
    ));
    let _ = std::fs::remove_file(&splice_path);

    // Extending file by 2*4096 bytes changes total_blocks and must fail open.
    let ext_path = temp_vault_path("f20_extend");
    let mut extended = snap_t2.clone();
    extended.extend_from_slice(&vec![0x5Au8; 2 * VAULT_BLOCK_SIZE]);
    write_secure_test_copy(&ext_path, &extended);
    assert!(matches!(
        DeniableVault::open(&ext_path, "inner-idx", KdfPreset::FastTest),
        Err(VaultError::WrongPassphrase)
    ));
    let _ = std::fs::remove_file(&ext_path);

    // Truncating file by 2*4096 bytes changes total_blocks and must fail open.
    let trunc_path = temp_vault_path("f20_trunc");
    let truncated = &snap_t2[..snap_t2.len() - 2 * VAULT_BLOCK_SIZE];
    write_secure_test_copy(&trunc_path, truncated);
    assert!(matches!(
        DeniableVault::open(&trunc_path, "inner-idx", KdfPreset::FastTest),
        Err(VaultError::WrongPassphrase)
    ));
    let _ = std::fs::remove_file(&trunc_path);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn finding_21_burn_after_read_suppresses_snippet_and_subject_wipes_key_and_supports_readonly_peek()
{
    let path = temp_vault_path("f21_burn");
    DeniableVault::init(
        &path,
        "outer-f21",
        "inner-f21",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-f21", KdfPreset::FastTest).unwrap();

    let in_id = [0x31u8; 16];
    vault
        .store_message(sample_msg(in_id, "Burn In", "SECRET_INBOUND_BODY", true))
        .unwrap();
    let in_meta = vault.get_message_meta(&in_id).unwrap();
    assert!(in_meta.snippet.is_empty());
    assert!(in_meta.subject_preview.is_empty());

    let sent_id = [0x32u8; 16];
    vault
        .record_sent_message(SentMessageInput {
            id: sent_id,
            petname: "bob".to_string(),
            to_target: "bob".to_string(),
            epoch_utc: 101,
            burn_after_read: true,
            body: VaultMessageBody {
                subject: "Burn Sent".to_string(),
                body_text: "SECRET_SENT_BODY".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    let sent_meta = vault.get_message_meta(&sent_id).unwrap();
    assert!(sent_meta.snippet.is_empty());
    assert!(sent_meta.subject_preview.is_empty());

    let draft_id = vault
        .save_or_update_draft(DraftMessageInput {
            draft_id: None,
            to_target: "bob".to_string(),
            epoch_utc: 102,
            burn_after_read: true,
            body: VaultMessageBody {
                subject: "Burn Draft".to_string(),
                body_text: "SECRET_DRAFT_BODY".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    let draft_meta = vault.get_message_meta(&draft_id).unwrap();
    assert!(draft_meta.snippet.is_empty());
    assert!(draft_meta.subject_preview.is_empty());

    // Read-only peek must NOT mark read, must NOT burn, and must NOT modify disk bytes.
    let disk_before_peek = std::fs::read(&path).unwrap();
    let (peek_meta, peek_body) = vault.peek_message(&in_id).unwrap();
    assert!(!peek_meta.read);
    assert_eq!(peek_body.body_text, "SECRET_INBOUND_BODY");
    assert_eq!(peek_body.subject, "Burn In");
    assert!(!vault.get_message_meta(&in_id).unwrap().read);
    let disk_after_peek = std::fs::read(&path).unwrap();
    assert_eq!(disk_before_peek, disk_after_peek);

    // Triggering burn returns the message once, shreds its disk block, and wipes its index entry + msg_key.
    let data_blk = vault.get_message_meta(&in_id).unwrap().data_blocks[0];
    let data_off = vault.raw_block_offset(data_blk) as usize;
    let cipher_before = disk_after_peek[data_off..data_off + VAULT_BLOCK_SIZE].to_vec();

    let (_m, body, burned) = vault.read_message(&in_id, true).unwrap();
    assert!(burned);
    assert_eq!(body.body_text, "SECRET_INBOUND_BODY");
    assert!(vault.get_message_meta(&in_id).is_none());
    drop(vault);

    let disk_after_burn = std::fs::read(&path).unwrap();
    assert_ne!(
        cipher_before.as_slice(),
        &disk_after_burn[data_off..data_off + VAULT_BLOCK_SIZE]
    );
    let reopened = DeniableVault::open(&path, "inner-f21", KdfPreset::FastTest).unwrap();
    assert!(reopened.get_message_meta(&in_id).is_none());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn finding_29_fast_test_kdf_gate_enforced() {
    assert!(matches!(
        KdfPreset::FastTest.params_with_gate(false),
        Err(VaultError::WeakKdfDisallowed)
    ));
    let prod = KdfPreset::Production.params_with_gate(false).unwrap();
    assert!(prod.m_cost() >= 131_072);
    assert!(prod.t_cost() >= 3);
    assert!(prod.p_cost() >= 4);
}

#[test]
fn finding_37_and_26_redacted_debug_and_neutral_partition_labels() {
    let path = temp_vault_path("f37_debug");
    DeniableVault::init(
        &path,
        "outer-f37",
        "inner-f37",
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "outer-f37", KdfPreset::FastTest).unwrap();
    let body = VaultMessageBody {
        subject: "Secret Subject Marker".to_string(),
        body_text: "VERY_SECRET_PLAINTEXT_BODY".to_string(),
        attachments: vec![VaultAttachment {
            filename: "secret-attachment-name.txt".to_string(),
            content_type: "text/plain".to_string(),
            data: b"ATTACHMENT_SECRET_BYTES".to_vec(),
        }],
    };
    let body_dbg = format!("{body:?}");
    assert!(!body_dbg.contains("VERY_SECRET_PLAINTEXT_BODY"));
    assert!(!body_dbg.contains("ATTACHMENT_SECRET_BYTES"));
    assert!(!body_dbg.contains("secret-attachment-name.txt"));

    let id = [0x77u8; 16];
    vault
        .store_message(NewVaultMessage {
            id,
            petname: "alice-secret-contact".to_string(),
            direction: MessageDirection::Inbound,
            epoch_utc: 50,
            burn_after_read: false,
            ttl_expiry_epoch: None,
            body,
        })
        .unwrap();

    let (pending, _, _) =
        PendingContactInvite::generate(vec!["quorum.secret.onion".to_string()], 0).unwrap();
    vault
        .upsert_contact(VaultContact {
            petname: "secret-peer-name".to_string(),
            state: ContactState::PendingIntro(pending),
            quorum_hints: vec!["quorum.secret.onion".to_string()],
            created_epoch: 50,
            last_sync_epoch: 50,
        })
        .unwrap();

    let vault_dbg = format!("{vault:?}");
    assert!(vault_dbg.contains("[REDACTED]"));
    assert!(!vault_dbg.contains("Decoy"));
    assert!(!vault_dbg.contains("Outer"));
    assert!(!vault_dbg.contains("Inner"));

    // VAULT-13: VaultMessageMeta::Debug and VaultContact::Debug must redact sensitive metadata.
    let meta_dbg = format!("{:?}", vault.get_message_meta(&id).unwrap());
    assert!(meta_dbg.contains("[REDACTED]"));
    assert!(!meta_dbg.contains("Secret Subject Marker"));
    assert!(!meta_dbg.contains("alice-secret-contact"));

    let contact_dbg = format!("{:?}", vault.get_contact("secret-peer-name").unwrap());
    assert!(contact_dbg.contains("[REDACTED]"));
    assert!(!contact_dbg.contains("secret-peer-name"));
    assert!(!contact_dbg.contains("quorum.secret.onion"));

    assert_eq!(ActivePartition::Outer.to_string(), "Unlocked Vault");
    assert_eq!(ActivePartition::Inner.to_string(), "Unlocked Vault");
    assert_eq!(
        ActivePartition::Outer.neutral_display_label(),
        ActivePartition::Inner.neutral_display_label()
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn finding_38_empty_passphrase_rejected_and_dual_argon2_timing_equalized() {
    let path = temp_vault_path("f38_timing");
    assert!(matches!(
        DeniableVault::init(
            &path,
            "",
            "inner",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest
        ),
        Err(VaultError::EmptyPassphrase)
    ));
    assert!(matches!(
        DeniableVault::init(
            &path,
            "outer",
            "",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest
        ),
        Err(VaultError::EmptyPassphrase)
    ));
    assert!(matches!(
        DeniableVault::init(
            &path,
            "same",
            "same",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest
        ),
        Err(VaultError::IdenticalPassphrases)
    ));

    // Use real Production Argon2id to verify Outer vs Inner open latency is equalized (~1.0x, not 2.0x).
    DeniableVault::init(
        &path,
        "outer-prod-timing",
        "inner-prod-timing",
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::Production,
    )
    .unwrap();

    assert!(matches!(
        DeniableVault::open(&path, "", KdfPreset::Production),
        Err(VaultError::EmptyPassphrase)
    ));

    let mut outer_ns = Vec::new();
    let mut inner_ns = Vec::new();
    for _ in 0..2 {
        let t = Instant::now();
        let v = DeniableVault::open(&path, "outer-prod-timing", KdfPreset::Production).unwrap();
        assert_eq!(v.active_partition(), ActivePartition::Outer);
        outer_ns.push(t.elapsed().as_nanos());
        drop(v);

        let t = Instant::now();
        let v = DeniableVault::open(&path, "inner-prod-timing", KdfPreset::Production).unwrap();
        assert_eq!(v.active_partition(), ActivePartition::Inner);
        inner_ns.push(t.elapsed().as_nanos());
        drop(v);
    }
    let outer_avg = (outer_ns.iter().sum::<u128>() / outer_ns.len() as u128) as f64;
    let inner_avg = (inner_ns.iter().sum::<u128>() / inner_ns.len() as u128) as f64;
    let ratio = outer_avg.max(inner_avg) / outer_avg.min(inner_avg);
    assert!(
        ratio < 1.35,
        "Outer vs Inner open timing ratio should be ~1.0x (not 2.0x): ratio={ratio:.2} (outer={outer_avg:.0}ns, inner={inner_avg:.0}ns)"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn finding_39_and_17_ab_atomic_recovery_overflow_rollback_and_0600_perms() {
    let dir = std::env::temp_dir().join(format!(
        "anonmail_f39_dir_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let path = dir.join("nested").join("vault.dat");

    DeniableVault::init(
        &path,
        "outer-f39",
        "inner-f39",
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::FastTest,
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "vault file must be mode 0600");
        let parent_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(parent_mode, 0o700, "created parent dir must be mode 0700");
    }

    // Store an existing draft, then trigger IndexOverflow and verify state + draft stay intact.
    let mut vault = DeniableVault::open(&path, "inner-f39", KdfPreset::FastTest).unwrap();
    let draft_id = vault
        .save_or_update_draft(DraftMessageInput {
            draft_id: None,
            to_target: "bob".to_string(),
            epoch_utc: 10,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Important Draft".to_string(),
                body_text: "Must survive IndexOverflow intact".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    let contacts_before = vault.contacts().len();
    let msgs_before = vault.list_messages().len();
    let gen_before = vault.commit_gen();

    // Oversized contact quorum_hints exceeds fixed partition metadata cap.
    let (pending, _, _) = PendingContactInvite::generate(vec![], 0).unwrap();
    let huge_hints = vec!["H".repeat(70_000)];
    let overflow_res = vault.upsert_contact(VaultContact {
        petname: "flooder".to_string(),
        state: ContactState::PendingIntro(pending),
        quorum_hints: huge_hints,
        created_epoch: 11,
        last_sync_epoch: 11,
    });
    assert!(matches!(overflow_res, Err(VaultError::IndexOverflow)));
    assert_eq!(vault.contacts().len(), contacts_before);
    assert_eq!(vault.list_messages().len(), msgs_before);
    assert_eq!(vault.commit_gen(), gen_before);

    // Oversized draft update also rolls back cleanly without shredding original draft.
    let draft_overflow = vault.save_or_update_draft(DraftMessageInput {
        draft_id: Some(draft_id),
        to_target: "T".repeat(70_000),
        epoch_utc: 12,
        burn_after_read: false,
        body: VaultMessageBody {
            subject: "Overflow Draft".to_string(),
            body_text: "should not overwrite".to_string(),
            attachments: vec![],
        },
    });
    assert!(matches!(draft_overflow, Err(VaultError::IndexOverflow)));
    let (_, recovered_draft) = vault.peek_message(&draft_id).unwrap();
    assert_eq!(
        recovered_draft.body_text,
        "Must survive IndexOverflow intact"
    );

    // Simulate torn mid-write crash on the standby root block: active root generation must still open cleanly.
    let standby_root = vault.standby_root_block();
    let standby_off = vault.raw_block_offset(standby_root) as usize;
    drop(vault);

    let mut torn = std::fs::read(&path).unwrap();
    for b in &mut torn[standby_off..standby_off + VAULT_BLOCK_SIZE] {
        *b ^= 0xFF;
    }
    write_secure_test_copy(&path, &torn);

    let mut recovered = DeniableVault::open(&path, "inner-f39", KdfPreset::FastTest).unwrap();
    assert_eq!(recovered.commit_gen(), gen_before);
    let (_, body) = recovered.peek_message(&draft_id).unwrap();
    assert_eq!(body.body_text, "Must survive IndexOverflow intact");

    // Next commit heals the torn standby root cleanly.
    recovered
        .store_message(sample_msg([0x88u8; 16], "After Recovery", "healed", false))
        .unwrap();
    assert_eq!(recovered.commit_gen(), gen_before + 1);
    drop(recovered);

    let final_open = DeniableVault::open(&path, "inner-f39", KdfPreset::FastTest).unwrap();
    assert_eq!(final_open.list_messages().len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vault_02_crash_between_root_sync_and_shred_resumes_on_reopen_with_zero_write_clean_open() {
    let path = temp_vault_path("v02_crash_shred");
    DeniableVault::init(
        &path,
        "outer-v02",
        "inner-v02",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-v02", KdfPreset::FastTest).unwrap();
    let draft_id = vault
        .save_or_update_draft(DraftMessageInput {
            draft_id: None,
            to_target: "bob".to_string(),
            epoch_utc: 10,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Draft V1".to_string(),
                body_text: "OLD_DRAFT_V1_BODY_MUST_BE_SHREDDED_AFTER_CRASH".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    let root_t1 = vault.active_root_block();
    let idx_t1 = vault.active_index_blocks().to_vec();
    let old_draft_blk = vault.get_message_meta(&draft_id).unwrap().data_blocks[0];
    let root_t1_off = vault.raw_block_offset(root_t1) as usize;
    let idx_t1_off = vault.raw_block_offset(idx_t1[0]) as usize;
    let old_draft_off = vault.raw_block_offset(old_draft_blk) as usize;
    drop(vault);

    let snap_t1 = std::fs::read(&path).unwrap();
    let root_t1_bytes = snap_t1[root_t1_off..root_t1_off + VAULT_BLOCK_SIZE].to_vec();
    let idx_t1_bytes = snap_t1[idx_t1_off..idx_t1_off + VAULT_BLOCK_SIZE].to_vec();
    let old_draft_bytes = snap_t1[old_draft_off..old_draft_off + VAULT_BLOCK_SIZE].to_vec();

    // Update the draft (gen g+1). Under normal completion, root_t1, idx_t1, and old_draft_blk are shredded.
    let mut vault = DeniableVault::open(&path, "inner-v02", KdfPreset::FastTest).unwrap();
    vault
        .save_or_update_draft(DraftMessageInput {
            draft_id: Some(draft_id),
            to_target: "bob".to_string(),
            epoch_utc: 11,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Draft V2".to_string(),
                body_text: "NEW_DRAFT_V2_BODY".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    let gen_t2 = vault.commit_gen();
    let new_idx_t2 = vault.active_index_blocks().to_vec();
    let new_draft_blk = vault.get_message_meta(&draft_id).unwrap().data_blocks[0];
    assert_ne!(old_draft_blk, new_draft_blk);
    assert!(!new_idx_t2.contains(&idx_t1[0]));
    drop(vault);

    // Simulate power loss immediately after gen_t2 root sync and BEFORE post-commit shred by
    // restoring T1's partner root, old index block, and old draft block onto the T2 disk image.
    let mut crashed = std::fs::read(&path).unwrap();
    crashed[root_t1_off..root_t1_off + VAULT_BLOCK_SIZE].copy_from_slice(&root_t1_bytes);
    crashed[idx_t1_off..idx_t1_off + VAULT_BLOCK_SIZE].copy_from_slice(&idx_t1_bytes);
    crashed[old_draft_off..old_draft_off + VAULT_BLOCK_SIZE].copy_from_slice(&old_draft_bytes);
    write_secure_test_copy(&path, &crashed);

    // Reopen must load gen_t2 AND deterministically shred partner_root + old index + old draft block.
    let mut recovered = DeniableVault::open(&path, "inner-v02", KdfPreset::FastTest).unwrap();
    assert_eq!(recovered.commit_gen(), gen_t2);
    let (_, body) = recovered.peek_message(&draft_id).unwrap();
    assert_eq!(body.body_text, "NEW_DRAFT_V2_BODY");
    drop(recovered);

    let after_recovery = std::fs::read(&path).unwrap();
    assert_ne!(
        &after_recovery[root_t1_off..root_t1_off + VAULT_BLOCK_SIZE],
        root_t1_bytes.as_slice(),
        "stale partner root must be shredded on crash recovery"
    );
    assert_ne!(
        &after_recovery[idx_t1_off..idx_t1_off + VAULT_BLOCK_SIZE],
        idx_t1_bytes.as_slice(),
        "stale old index block must be shredded on crash recovery"
    );
    assert_ne!(
        &after_recovery[old_draft_off..old_draft_off + VAULT_BLOCK_SIZE],
        old_draft_bytes.as_slice(),
        "pending_shred_blocks old draft data block must be shredded on crash recovery"
    );

    // Subsequent clean open must perform zero disk writes (preserves Outer read-only open guarantee).
    let clean = DeniableVault::open(&path, "inner-v02", KdfPreset::FastTest).unwrap();
    drop(clean);
    let after_clean_open = std::fs::read(&path).unwrap();
    assert_eq!(after_recovery, after_clean_open);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_03_concurrent_open_blocked_by_os_file_lock() {
    let path = temp_vault_path("v03_lock");
    DeniableVault::init(
        &path,
        "outer-v03",
        "inner-v03",
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::FastTest,
    )
    .unwrap();

    let first = DeniableVault::open(&path, "inner-v03", KdfPreset::FastTest).unwrap();
    assert!(matches!(
        DeniableVault::open(&path, "inner-v03", KdfPreset::FastTest),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        DeniableVault::open(&path, "outer-v03", KdfPreset::FastTest),
        Err(VaultError::Locked)
    ));

    drop(first);

    // Lock is released cleanly on Drop.
    let second = DeniableVault::open(&path, "outer-v03", KdfPreset::FastTest).unwrap();
    assert_eq!(second.active_partition(), ActivePartition::Outer);
    drop(second);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_04_and_05_tight_pool_reserve_prevents_burn_deadlock_and_cover_degrades_gracefully() {
    let path = temp_vault_path("v05_no_deadlock");
    DeniableVault::init(
        &path,
        "outer-v05",
        "inner-v05",
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-v05", KdfPreset::FastTest).unwrap();

    // Fill partition near capacity with a 26-block message (pool = 30 blocks, index = 1 block).
    let big_id = [0x61u8; 16];
    let big_payload = "A".repeat(25 * 4056 + 100);
    vault
        .store_message(sample_msg(big_id, "Huge", &big_payload, true))
        .unwrap();
    assert_eq!(
        vault.get_message_meta(&big_id).unwrap().data_blocks.len(),
        26
    );

    // Attempt to grow PartitionIndex from 1 -> 2 blocks via 2 ML-KEM PendingContactInvites (~5.2 KB).
    // With 26 data blocks + 2*2 index blocks = 30 <= 30, adding a 3rd contact (index -> 3 blocks,
    // 26 + 2*3 = 32 > 30) MUST fail with VaultFull BEFORE entering an unburnable deadlock state!
    let mut hit_full = false;
    for i in 0..4 {
        let (pending, _, _) = PendingContactInvite::generate(vec!["hint".to_string()], 0).unwrap();
        let res = vault.upsert_contact(VaultContact {
            petname: format!("c-{i}"),
            state: ContactState::PendingIntro(pending),
            quorum_hints: vec!["hint".to_string()],
            created_epoch: 1,
            last_sync_epoch: 1,
        });
        if matches!(res, Err(VaultError::VaultFull)) {
            hit_full = true;
            break;
        }
        res.unwrap();
    }
    assert!(
        hit_full,
        "index growth must fail closed with VaultFull before consuming A/B burn reserve"
    );

    // Burn-after-read MUST still succeed even at maximum tightness (zero deadlock!).
    let (_meta, body, burned) = vault.read_message(&big_id, true).unwrap();
    assert!(burned);
    assert_eq!(body.body_text.len(), big_payload.len());
    assert!(vault.list_messages().is_empty());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_06_duplicate_msg_id_rejected_and_imap_uid_strictly_monotonic() {
    let path = temp_vault_path("v06_dup_uid");
    DeniableVault::init(
        &path,
        "outer-v06",
        "inner-v06",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-v06", KdfPreset::FastTest).unwrap();
    assert_eq!(vault.next_imap_uid(), 1);

    let shared_id = [0x99u8; 16];
    vault
        .record_sent_message(SentMessageInput {
            id: shared_id,
            petname: "mallory".to_string(),
            to_target: "mallory".to_string(),
            epoch_utc: 10,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Alice Sent".to_string(),
                body_text: "Outbound message".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    assert_eq!(vault.get_message_meta(&shared_id).unwrap().imap_uid, 1);
    assert_eq!(vault.next_imap_uid(), 2);

    // Mallory replying with the same msg_id MUST be rejected so cross-folder burn hijacking fails.
    assert!(matches!(
        vault.store_message(sample_msg(shared_id, "Spoofed", "Reply", false)),
        Err(VaultError::DuplicateMessageId)
    ));
    assert!(matches!(
        vault.record_sent_message(SentMessageInput {
            id: shared_id,
            petname: "mallory".to_string(),
            to_target: "mallory".to_string(),
            epoch_utc: 11,
            burn_after_read: false,
            body: VaultMessageBody {
                subject: "Dup".to_string(),
                body_text: "Dup".to_string(),
                attachments: vec![],
            },
        }),
        Err(VaultError::DuplicateMessageId)
    ));

    // Store second message, burn it, store third: IMAP UIDs must stay strictly monotonic (never reused).
    let id2 = [0x9Au8; 16];
    vault
        .store_message(sample_msg(id2, "Msg 2", "Body 2", false))
        .unwrap();
    assert_eq!(vault.get_message_meta(&id2).unwrap().imap_uid, 2);
    vault.burn_message(&id2).unwrap();

    let id3 = [0x9Bu8; 16];
    vault
        .store_message(sample_msg(id3, "Msg 3", "Body 3", false))
        .unwrap();
    assert_eq!(vault.get_message_meta(&id3).unwrap().imap_uid, 3);
    assert_eq!(vault.next_imap_uid(), 4);
    drop(vault);

    let reopened = DeniableVault::open(&path, "inner-v06", KdfPreset::FastTest).unwrap();
    assert_eq!(reopened.next_imap_uid(), 4);
    assert_eq!(reopened.get_message_meta(&id3).unwrap().imap_uid, 3);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_07_no_silent_generation_rollback_when_newest_index_corrupted() {
    let path = temp_vault_path("v07_no_rollback");
    DeniableVault::init(
        &path,
        "outer-v07",
        "inner-v07",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-v07", KdfPreset::FastTest).unwrap();
    let m1 = [0xD1u8; 16];
    vault
        .store_message(sample_msg(m1, "M1", "secret", false))
        .unwrap();
    let root_t1 = vault.active_root_block();
    let idx_t1 = vault.active_index_blocks().to_vec();
    let root_t1_off = vault.raw_block_offset(root_t1) as usize;
    let idx_t1_off = vault.raw_block_offset(idx_t1[0]) as usize;
    drop(vault);

    let snap_t1 = std::fs::read(&path).unwrap();
    let root_t1_bytes = snap_t1[root_t1_off..root_t1_off + VAULT_BLOCK_SIZE].to_vec();
    let idx_t1_bytes = snap_t1[idx_t1_off..idx_t1_off + VAULT_BLOCK_SIZE].to_vec();

    // Burn M1 at gen g+1.
    let mut vault = DeniableVault::open(&path, "inner-v07", KdfPreset::FastTest).unwrap();
    vault.burn_message(&m1).unwrap();
    let idx_t2 = vault.active_index_blocks().to_vec();
    let idx_t2_off = vault.raw_block_offset(idx_t2[0]) as usize;
    drop(vault);

    // Adversary restores T1's root + T1's index into T2 AND flips 1 bit in T2's index attempting
    // to force try_load_partition to silently fall back to T1 (un-burning M1).
    let mut tampered = std::fs::read(&path).unwrap();
    tampered[root_t1_off..root_t1_off + VAULT_BLOCK_SIZE].copy_from_slice(&root_t1_bytes);
    tampered[idx_t1_off..idx_t1_off + VAULT_BLOCK_SIZE].copy_from_slice(&idx_t1_bytes);
    tampered[idx_t2_off + VAULT_BLOCK_SIZE - 1] ^= 0x01;
    write_secure_test_copy(&path, &tampered);

    assert!(
        matches!(
            DeniableVault::open(&path, "inner-v07", KdfPreset::FastTest),
            Err(VaultError::IntegrityFailure)
        ),
        "corrupted newest-generation index MUST fail closed instead of rolling back to prior gen"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_08_symlink_overwrite_and_unsafe_permissions_rejected() {
    let path = temp_vault_path("v08_hardening");
    DeniableVault::init(
        &path,
        "outer-v08",
        "inner-v08",
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::FastTest,
    )
    .unwrap();

    // Re-init on existing vault must refuse to truncate/overwrite.
    assert!(matches!(
        DeniableVault::init(
            &path,
            "outer-v08-new",
            "inner-v08-new",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest
        ),
        Err(VaultError::VaultAlreadyExists)
    ));
    assert!(matches!(
        DeniableVault::init_single_partition(
            &path,
            "solo-v08-new",
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::FastTest
        ),
        Err(VaultError::VaultAlreadyExists)
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        // Symlink to existing vault must be rejected by both init and open.
        let link_path = temp_vault_path("v08_symlink");
        symlink(&path, &link_path).unwrap();
        assert!(matches!(
            DeniableVault::init(
                &link_path,
                "outer-v08-sym",
                "inner-v08-sym",
                MIN_BLOCKS_PER_PARTITION,
                KdfPreset::FastTest
            ),
            Err(VaultError::UnsafePath)
        ));
        assert!(matches!(
            DeniableVault::open(&link_path, "outer-v08", KdfPreset::FastTest),
            Err(VaultError::UnsafePath)
        ));
        let _ = std::fs::remove_file(&link_path);

        // World/group-readable vault file must be rejected by open.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            DeniableVault::open(&path, "outer-v08", KdfPreset::FastTest),
            Err(VaultError::UnsafePermissions)
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(DeniableVault::open(&path, "outer-v08", KdfPreset::FastTest).is_ok());
    }

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_09_transactional_update_contacts_prevents_ram_disk_desync() {
    let path = temp_vault_path("v09_tx_contacts");
    DeniableVault::init(
        &path,
        "outer-v09",
        "inner-v09",
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-v09", KdfPreset::FastTest).unwrap();
    let (pending_a, _, _) = PendingContactInvite::generate(vec!["h1".to_string()], 0).unwrap();
    vault
        .upsert_contact(VaultContact {
            petname: "alice".to_string(),
            state: ContactState::PendingIntro(pending_a),
            quorum_hints: vec!["h1".to_string()],
            created_epoch: 1,
            last_sync_epoch: 1,
        })
        .unwrap();
    let gen_before = vault.commit_gen();

    // Mutate alice AND add an overflowing contact inside update_contacts: must fail atomically
    // with zero in-memory drift.
    let (pending_bad, _, _) = PendingContactInvite::generate(vec![], 0).unwrap();
    let err = vault
        .update_contacts(|contacts| {
            contacts[0].last_sync_epoch = 999;
            contacts.push(VaultContact {
                petname: "overflow".to_string(),
                state: ContactState::PendingIntro(pending_bad),
                quorum_hints: vec!["X".repeat(70_000)],
                created_epoch: 2,
                last_sync_epoch: 2,
            });
        })
        .unwrap_err();
    assert!(matches!(err, VaultError::IndexOverflow));
    assert_eq!(vault.contacts().len(), 1);
    assert_eq!(vault.get_contact("alice").unwrap().last_sync_epoch, 1);
    assert_eq!(vault.commit_gen(), gen_before);

    // try_update_contacts returning Err must NOT commit to disk.
    let app_err: Result<Result<(), &str>, VaultError> = vault.try_update_contacts(|contacts| {
        contacts[0].last_sync_epoch = 555;
        Err("aborted")
    });
    assert_eq!(app_err.unwrap(), Err("aborted"));
    assert_eq!(vault.get_contact("alice").unwrap().last_sync_epoch, 1);
    assert_eq!(vault.commit_gen(), gen_before);

    // Valid update_contacts commits atomically.
    vault
        .update_contacts(|contacts| {
            contacts[0].last_sync_epoch = 42;
        })
        .unwrap();
    assert_eq!(vault.get_contact("alice").unwrap().last_sync_epoch, 42);
    drop(vault);

    let reopened = DeniableVault::open(&path, "inner-v09", KdfPreset::FastTest).unwrap();
    assert_eq!(reopened.get_contact("alice").unwrap().last_sync_epoch, 42);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_10_handle_beacons_bounded_and_persisted() {
    let path = temp_vault_path("v10_beacons");
    DeniableVault::init(
        &path,
        "outer-v10",
        "inner-v10",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let make_beacon = |idx: u64| {
        let (pending, invite_uri) =
            PendingContactInvite::generate_public_beacon(vec!["q0".to_string()], Some(idx + 240))
                .unwrap();
        HandleBeaconRecord {
            handle: format!("alice-{idx}"),
            public_url: "https://example.invalid/u/alice".to_string(),
            invite_uri,
            pending,
            created_epoch: idx,
        }
    };

    let mut vault = DeniableVault::open(&path, "inner-v10", KdfPreset::FastTest).unwrap();
    assert!(vault.handle_beacons().is_empty());
    assert!(vault.primary_handle_beacon().is_none());

    // Reject > MAX_STORED_BEACONS.
    let too_many: Vec<HandleBeaconRecord> =
        (0..=(MAX_STORED_BEACONS as u64)).map(make_beacon).collect();
    assert!(matches!(
        vault.set_handle_beacons(too_many),
        Err(VaultError::TooManyBeacons)
    ));
    assert!(vault.handle_beacons().is_empty());

    // Store MAX_STORED_BEACONS (newest first) and verify round-trip persistence.
    let b_new = make_beacon(20);
    let b_prev = make_beacon(10);
    vault.set_handle_beacons(vec![b_new, b_prev]).unwrap();
    assert_eq!(vault.handle_beacons().len(), 2);
    assert_eq!(vault.primary_handle_beacon().unwrap().handle, "alice-20");
    drop(vault);

    let reopened = DeniableVault::open(&path, "inner-v10", KdfPreset::FastTest).unwrap();
    assert_eq!(reopened.handle_beacons().len(), 2);
    assert_eq!(reopened.primary_handle_beacon().unwrap().handle, "alice-20");
    assert_eq!(reopened.handle_beacons()[1].handle, "alice-10");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_12_blocks_per_partition_upper_bound_enforced() {
    let path = temp_vault_path("v12_bounds");
    assert!(matches!(
        DeniableVault::init(
            &path,
            "outer-v12",
            "inner-v12",
            MAX_BLOCKS_PER_PARTITION + 1,
            KdfPreset::FastTest
        ),
        Err(VaultError::PartitionTooLarge(_))
    ));
    assert!(matches!(
        DeniableVault::init_single_partition(
            &path,
            "solo-v12",
            usize::MAX / 2,
            KdfPreset::FastTest
        ),
        Err(VaultError::PartitionTooLarge(_))
    ));
    assert!(!path.exists(), "failed init must not leave a file behind");

    // Sparse file exceeding MAX_BLOCKS_PER_PARTITION must be rejected by open without allocating.
    let oversized_len = (VAULT_SALT_LEN as u64)
        + 2 * ((MAX_BLOCKS_PER_PARTITION as u64) + 1) * (VAULT_BLOCK_SIZE as u64);
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(oversized_len).unwrap();
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        DeniableVault::open(&path, "outer-v12", KdfPreset::FastTest),
        Err(VaultError::InvalidVaultSize(_))
    ));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_14_rename_contact_validation_and_single_commit_sweep_expired() {
    let path = temp_vault_path("v14_logic");
    DeniableVault::init(
        &path,
        "outer-v14",
        "inner-v14",
        MIN_BLOCKS_PER_PARTITION * 2,
        KdfPreset::FastTest,
    )
    .unwrap();

    let mut vault = DeniableVault::open(&path, "inner-v14", KdfPreset::FastTest).unwrap();
    // Missing contact with from == to must return ContactNotFound (not Ok).
    assert!(matches!(
        vault.rename_contact("ghost", "ghost"),
        Err(VaultError::ContactNotFound)
    ));
    assert!(matches!(
        vault.rename_contact("ghost", "   "),
        Err(VaultError::InvalidPetname)
    ));

    let (pending, _, _) = PendingContactInvite::generate(vec![], 0).unwrap();
    vault
        .upsert_contact(VaultContact {
            petname: "alice".to_string(),
            state: ContactState::PendingIntro(pending),
            quorum_hints: vec![],
            created_epoch: 1,
            last_sync_epoch: 1,
        })
        .unwrap();
    assert!(matches!(
        vault.rename_contact("alice", ""),
        Err(VaultError::InvalidPetname)
    ));
    let gen_before = vault.commit_gen();
    vault.rename_contact("alice", "alice").unwrap();
    assert_eq!(vault.commit_gen(), gen_before);
    vault.rename_contact("alice", "alice-renamed").unwrap();
    assert!(vault.get_contact("alice").is_none());
    assert!(vault.get_contact("alice-renamed").is_some());

    // Store 4 expired messages and 1 live message, then sweep_expired in ONE atomic commit.
    let mut expired_blocks = Vec::new();
    for i in 0u8..4 {
        let id = [0xE0 + i; 16];
        vault
            .store_message(NewVaultMessage {
                id,
                petname: "alice-renamed".to_string(),
                direction: MessageDirection::Inbound,
                epoch_utc: 10,
                burn_after_read: false,
                ttl_expiry_epoch: Some(50),
                body: VaultMessageBody {
                    subject: format!("Expired {i}"),
                    body_text: format!("Expired body {i}"),
                    attachments: vec![],
                },
            })
            .unwrap();
        expired_blocks.push(vault.get_message_meta(&id).unwrap().data_blocks[0]);
    }
    let live_id = [0xEFu8; 16];
    vault
        .store_message(NewVaultMessage {
            id: live_id,
            petname: "alice-renamed".to_string(),
            direction: MessageDirection::Inbound,
            epoch_utc: 10,
            burn_after_read: false,
            ttl_expiry_epoch: Some(100),
            body: VaultMessageBody {
                subject: "Live".to_string(),
                body_text: "Still alive".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();

    let raw_before = std::fs::read(&path).unwrap();
    let before_slices: Vec<Vec<u8>> = expired_blocks
        .iter()
        .map(|&blk| {
            let off = vault.raw_block_offset(blk) as usize;
            raw_before[off..off + VAULT_BLOCK_SIZE].to_vec()
        })
        .collect();

    let gen_before_sweep = vault.commit_gen();
    let swept = vault.sweep_expired(50).unwrap();
    assert_eq!(swept, 4);
    assert_eq!(
        vault.commit_gen(),
        gen_before_sweep + 1,
        "sweep_expired must batch all expired removals into a single A/B commit"
    );
    assert_eq!(vault.list_messages().len(), 1);
    assert_eq!(vault.list_messages()[0].id, live_id);
    drop(vault);

    let raw_after = std::fs::read(&path).unwrap();
    for (blk, prev) in expired_blocks.iter().zip(before_slices.iter()) {
        let off = VAULT_SALT_LEN + blk * VAULT_BLOCK_SIZE;
        assert_ne!(
            &raw_after[off..off + VAULT_BLOCK_SIZE],
            prev.as_slice(),
            "expired data block must be shredded"
        );
    }

    let _ = std::fs::remove_file(&path);
}

#[test]
fn vault_15_production_min_passphrase_length_enforced() {
    let path = temp_vault_path("v15_weak_pass");
    let short_pass = "a".repeat(MIN_PASSPHRASE_LEN - 1);
    let strong_pass = "b".repeat(MIN_PASSPHRASE_LEN);

    assert!(matches!(
        DeniableVault::init(
            &path,
            &short_pass,
            &strong_pass,
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::Production
        ),
        Err(VaultError::WeakPassphrase)
    ));
    assert!(matches!(
        DeniableVault::init(
            &path,
            &strong_pass,
            &short_pass,
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::Production
        ),
        Err(VaultError::WeakPassphrase)
    ));
    assert!(matches!(
        DeniableVault::init_single_partition(
            &path,
            &short_pass,
            MIN_BLOCKS_PER_PARTITION,
            KdfPreset::Production
        ),
        Err(VaultError::WeakPassphrase)
    ));
    assert!(!path.exists());
}

#[test]
fn production_kdf_smoke_test() {
    let path = temp_vault_path("prod_kdf_smoke");
    let outer_pass = "outer-production-passphrase-01";
    let inner_pass = "inner-production-passphrase-02";

    #[cfg(not(debug_assertions))]
    {
        assert!(
            !KdfPreset::FAST_TEST_ALLOWED,
            "FastTest KDF must be disallowed in release builds even under --all-features"
        );
        assert!(matches!(
            DeniableVault::init(
                &path,
                outer_pass,
                inner_pass,
                MIN_BLOCKS_PER_PARTITION,
                KdfPreset::FastTest
            ),
            Err(VaultError::WeakKdfDisallowed)
        ));
    }

    DeniableVault::init(
        &path,
        outer_pass,
        inner_pass,
        MIN_BLOCKS_PER_PARTITION,
        KdfPreset::Production,
    )
    .unwrap();

    let mut outer = DeniableVault::open(&path, outer_pass, KdfPreset::Production).unwrap();
    assert_eq!(outer.active_partition(), ActivePartition::Outer);
    let outer_id = [0x01u8; 16];
    outer
        .store_message(sample_msg(outer_id, "Decoy", "Outer body", false))
        .unwrap();
    drop(outer);

    let mut inner = DeniableVault::open(&path, inner_pass, KdfPreset::Production).unwrap();
    assert_eq!(inner.active_partition(), ActivePartition::Inner);
    assert!(inner.list_messages().is_empty());
    let inner_id = [0x02u8; 16];
    inner
        .store_message(sample_msg(inner_id, "Secret", "Inner body", true))
        .unwrap();
    let (_, body, burned) = inner.read_message(&inner_id, true).unwrap();
    assert!(burned);
    assert_eq!(body.body_text, "Inner body");
    assert!(inner.list_messages().is_empty());
    drop(inner);

    let outer_check = DeniableVault::open(&path, outer_pass, KdfPreset::Production).unwrap();
    assert_eq!(outer_check.list_messages().len(), 1);
    assert_eq!(outer_check.list_messages()[0].id, outer_id);

    let _ = std::fs::remove_file(&path);
}
