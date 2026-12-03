use anonmail_crypto::pq_ratchet::PendingContactInvite;
use anonmail_vault::{
    verify_single_snapshot_entropy, ActivePartition, ContactState, DeniableVault,
    DraftMessageInput, KdfPreset, MessageDirection, NewVaultMessage, SentMessageInput,
    VaultAttachment, VaultContact, VaultError, VaultMessageBody, MIN_BLOCKS_PER_PARTITION,
    VAULT_BLOCK_SIZE, VAULT_SALT_LEN,
};
use std::{
    path::PathBuf,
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
fn finding_19_poc5b_half_file_differential_defeated() {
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

    // Outer-only commit must mutate blocks in BOTH [0..N) and [N..2N).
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

    // Inner-only commit must also mutate blocks in BOTH [0..N) and [N..2N).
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
    std::fs::write(&path, &tampered).unwrap();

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
    std::fs::write(&path, &swapped).unwrap();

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
        let (pending, _bundle) = PendingContactInvite::generate(vec!["hint".to_string()]).unwrap();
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

    // Tampering with ANY active index slot (including trailing slot) must fail open.
    for (slot_i, &blk) in idx_blocks_t2.iter().enumerate() {
        let copy_path = temp_vault_path(&format!("f20_slot_{slot_i}"));
        let mut bytes = snap_t2.clone();
        let off = VAULT_SALT_LEN + blk * VAULT_BLOCK_SIZE;
        bytes[off + VAULT_BLOCK_SIZE - 1] ^= 0x01;
        std::fs::write(&copy_path, &bytes).unwrap();
        assert!(
            matches!(
                DeniableVault::open(&copy_path, "inner-idx", KdfPreset::FastTest),
                Err(VaultError::WrongPassphrase)
            ),
            "tampering index slot {slot_i} must fail open"
        );
        let _ = std::fs::remove_file(&copy_path);
    }

    // Splicing slot 1 from T1 onto slot 1 of T2 must fail open.
    let splice_path = temp_vault_path("f20_splice");
    let mut spliced = snap_t2.clone();
    let off_t1_s1 = VAULT_SALT_LEN + idx_blocks_t1[1] * VAULT_BLOCK_SIZE;
    let off_t2_s1 = VAULT_SALT_LEN + idx_blocks_t2[1] * VAULT_BLOCK_SIZE;
    spliced[off_t2_s1..off_t2_s1 + VAULT_BLOCK_SIZE]
        .copy_from_slice(&snap_t1[off_t1_s1..off_t1_s1 + VAULT_BLOCK_SIZE]);
    std::fs::write(&splice_path, &spliced).unwrap();
    assert!(matches!(
        DeniableVault::open(&splice_path, "inner-idx", KdfPreset::FastTest),
        Err(VaultError::WrongPassphrase)
    ));
    let _ = std::fs::remove_file(&splice_path);

    // Extending file by 2*4096 bytes changes total_blocks and must fail open.
    let ext_path = temp_vault_path("f20_extend");
    let mut extended = snap_t2.clone();
    extended.extend_from_slice(&vec![0x5Au8; 2 * VAULT_BLOCK_SIZE]);
    std::fs::write(&ext_path, &extended).unwrap();
    assert!(matches!(
        DeniableVault::open(&ext_path, "inner-idx", KdfPreset::FastTest),
        Err(VaultError::WrongPassphrase)
    ));
    let _ = std::fs::remove_file(&ext_path);

    // Truncating file by 2*4096 bytes changes total_blocks and must fail open.
    let trunc_path = temp_vault_path("f20_trunc");
    let truncated = &snap_t2[..snap_t2.len() - 2 * VAULT_BLOCK_SIZE];
    std::fs::write(&trunc_path, truncated).unwrap();
    assert!(matches!(
        DeniableVault::open(&trunc_path, "inner-idx", KdfPreset::FastTest),
        Err(VaultError::WrongPassphrase)
    ));
    let _ = std::fs::remove_file(&trunc_path);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn finding_21_burn_after_read_suppresses_snippet_wipes_key_and_supports_readonly_peek() {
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
    assert!(vault.get_message_meta(&in_id).unwrap().snippet.is_empty());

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
    assert!(vault.get_message_meta(&sent_id).unwrap().snippet.is_empty());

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
    assert!(vault
        .get_message_meta(&draft_id)
        .unwrap()
        .snippet
        .is_empty());

    // Read-only peek must NOT mark read, must NOT burn, and must NOT modify disk bytes.
    let disk_before_peek = std::fs::read(&path).unwrap();
    let (peek_meta, peek_body) = vault.peek_message(&in_id).unwrap();
    assert!(!peek_meta.read);
    assert_eq!(peek_body.body_text, "SECRET_INBOUND_BODY");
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
            filename: "secret.txt".to_string(),
            content_type: "text/plain".to_string(),
            data: b"ATTACHMENT_SECRET_BYTES".to_vec(),
        }],
    };
    let body_dbg = format!("{body:?}");
    assert!(!body_dbg.contains("VERY_SECRET_PLAINTEXT_BODY"));
    assert!(!body_dbg.contains("ATTACHMENT_SECRET_BYTES"));

    let id = [0x77u8; 16];
    vault
        .store_message(NewVaultMessage {
            id,
            petname: "alice".to_string(),
            direction: MessageDirection::Inbound,
            epoch_utc: 50,
            burn_after_read: false,
            ttl_expiry_epoch: None,
            body,
        })
        .unwrap();

    let vault_dbg = format!("{vault:?}");
    assert!(vault_dbg.contains("[REDACTED]"));
    assert!(!vault_dbg.contains("Decoy"));
    assert!(!vault_dbg.contains("Outer"));
    assert!(!vault_dbg.contains("Inner"));

    let meta_dbg = format!("{:?}", vault.get_message_meta(&id).unwrap());
    assert!(meta_dbg.contains("[REDACTED]"));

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

        let t = Instant::now();
        let v = DeniableVault::open(&path, "inner-prod-timing", KdfPreset::Production).unwrap();
        assert_eq!(v.active_partition(), ActivePartition::Inner);
        inner_ns.push(t.elapsed().as_nanos());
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
    let (pending, _) = PendingContactInvite::generate(vec![]).unwrap();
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
    std::fs::write(&path, &torn).unwrap();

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
