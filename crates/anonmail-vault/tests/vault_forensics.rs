use anonmail_vault::{
    ActivePartition, DeniableVault, KdfPreset, MessageDirection, NewVaultMessage, VaultAttachment,
    VaultError, VaultMessageBody, MIN_BLOCKS_PER_PARTITION, VAULT_BLOCK_SIZE, VAULT_SALT_LEN,
};
use std::path::PathBuf;

fn temp_vault_path(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("anonmail_{name}_{nanos}.vault"))
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

#[test]
fn dual_passphrase_isolation_uniform_entropy_and_burn_overwrite() {
    let path = temp_vault_path("forensics");
    let outer_pass = "benign-outer-decoy-phrase";
    let inner_pass = "sensitive-inner-real-phrase";
    let blocks_per_part = MIN_BLOCKS_PER_PARTITION;

    DeniableVault::init(
        &path,
        outer_pass,
        inner_pass,
        blocks_per_part,
        KdfPreset::FastTest,
    )
    .unwrap();

    // Verify wrong passphrase fails cleanly.
    assert!(matches!(
        DeniableVault::open(&path, "wrong-phrase", KdfPreset::FastTest),
        Err(VaultError::WrongPassphrase)
    ));

    // Write decoy message into Outer partition.
    let mut outer_vault = DeniableVault::open(&path, outer_pass, KdfPreset::FastTest).unwrap();
    assert_eq!(outer_vault.active_partition(), ActivePartition::Outer);
    outer_vault
        .store_message(NewVaultMessage {
            id: [1u8; 16],
            petname: "coworker".to_string(),
            direction: MessageDirection::Inbound,
            epoch_utc: 10,
            burn_after_read: false,
            ttl_expiry_epoch: None,
            body: VaultMessageBody {
                subject: "Lunch meeting".to_string(),
                body_text: "See you at noon.".to_string(),
                attachments: vec![],
            },
        })
        .unwrap();
    drop(outer_vault);

    // Open Inner partition and verify zero leakage of outer decoy and vice versa.
    let mut inner_vault = DeniableVault::open(&path, inner_pass, KdfPreset::FastTest).unwrap();
    assert_eq!(inner_vault.active_partition(), ActivePartition::Inner);
    assert!(inner_vault.list_messages().is_empty());

    let secret_id = [9u8; 16];
    inner_vault
        .store_message(NewVaultMessage {
            id: secret_id,
            petname: "source-alpha".to_string(),
            direction: MessageDirection::Inbound,
            epoch_utc: 12,
            burn_after_read: true,
            ttl_expiry_epoch: Some(100),
            body: VaultMessageBody {
                subject: "CONFIDENTIAL".to_string(),
                body_text: "SENSITIVE_MARKER_TEXT_DO_NOT_FIND_ON_DISK".to_string(),
                attachments: vec![VaultAttachment {
                    filename: "doc.txt".to_string(),
                    content_type: "text/plain".to_string(),
                    data: b"secret payload".to_vec(),
                }],
            },
        })
        .unwrap();
    let meta = inner_vault.list_messages()[0].clone();
    assert_eq!(meta.data_blocks.len(), 1);
    let block_off = inner_vault.raw_block_offset(meta.data_blocks[0]) as usize;

    // Inspect raw disk image: fixed size, near-ideal 8-bit entropy, zero plaintext leakage.
    let raw_before = std::fs::read(&path).unwrap();
    assert_eq!(
        raw_before.len(),
        VAULT_SALT_LEN + 2 * blocks_per_part * VAULT_BLOCK_SIZE
    );
    let ent = shannon_entropy(&raw_before);
    assert!(
        ent > 7.98,
        "raw vault file entropy must look uniform: {ent}"
    );
    assert!(
        !raw_before.windows(16).any(|w| w == b"SENSITIVE_MARKER"),
        "plaintext leaked onto raw disk vault"
    );

    let ciphertext_slice_before = raw_before[block_off..block_off + VAULT_BLOCK_SIZE].to_vec();

    // Reading with trigger_burn=true returns message once and shreds its block on disk.
    let (_m, body, burned) = inner_vault.read_message(&secret_id, true).unwrap();
    assert!(burned);
    assert_eq!(body.subject, "CONFIDENTIAL");
    assert!(inner_vault.list_messages().is_empty());
    drop(inner_vault);

    let raw_after = std::fs::read(&path).unwrap();
    let ciphertext_slice_after = &raw_after[block_off..block_off + VAULT_BLOCK_SIZE];
    assert_ne!(
        ciphertext_slice_before.as_slice(),
        ciphertext_slice_after,
        "burn_after_read must overwrite disk block with fresh CSPRNG noise"
    );

    // Confirm Outer partition remains intact and completely unaware of Inner messages.
    let outer_recheck = DeniableVault::open(&path, outer_pass, KdfPreset::FastTest).unwrap();
    assert_eq!(outer_recheck.list_messages().len(), 1);
    assert_eq!(
        outer_recheck.list_messages()[0].subject_preview,
        "Lunch meeting"
    );

    let _ = std::fs::remove_file(&path);
}
