pub use anonmail_daemon::engine::{hex_decode_16, hex_encode, QuorumPairConfig};
use anonmail_vault::{FolderCounts, MailFolder, MessageDirection, VaultMessageMeta};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EmptyParams {}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InitVaultParams {
    pub vault_path: String,
    pub outer_pass: String,
    pub inner_pass: String,
    pub fast_kdf: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum QuorumPairInput {
    Structured(QuorumPairConfig),
    Spec(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UnlockVaultParams {
    pub vault_path: String,
    pub passphrase: String,
    pub fast_kdf: Option<bool>,
    pub handle: Option<String>,
    pub http_bind: Option<String>,
    pub public_url: Option<String>,
    pub smtp_bind: Option<String>,
    pub imap_bind: Option<String>,
    pub epoch_ms: Option<u64>,
    pub quorum_pairs: Option<Vec<QuorumPairInput>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigureNetworkParams {
    pub handle: Option<String>,
    pub http_bind: Option<String>,
    pub public_url: Option<String>,
    pub smtp_bind: Option<String>,
    pub imap_bind: Option<String>,
    pub socks5_proxy: Option<String>,
    pub epoch_ms: Option<u64>,
    pub quorum_pairs: Option<Vec<QuorumPairInput>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ListMessagesParams {
    pub folder: Option<String>,
    pub label: Option<String>,
    pub starred_only: Option<bool>,
    pub unread_only: Option<bool>,
    pub burn_only: Option<bool>,
    pub has_attachment: Option<bool>,
    pub query: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadMessageParams {
    pub id_hex: String,
    pub confirm_burn: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateMessagesParams {
    pub ids: Vec<String>,
    pub folder: Option<String>,
    pub starred: Option<bool>,
    pub read: Option<bool>,
    pub labels: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BurnMessagesParams {
    pub ids: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AttachmentInputDto {
    pub filename: String,
    pub content_type: String,
    pub data_base64: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SaveDraftParams {
    pub draft_id_hex: Option<String>,
    pub to: String,
    pub subject: String,
    pub body_text: String,
    pub burn_after_read: bool,
    pub attachments: Vec<AttachmentInputDto>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScrubAttachmentParams {
    pub filename: String,
    pub content_type: String,
    pub data_base64: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SendMailParams {
    pub to: String,
    pub subject: String,
    pub body_text: String,
    pub burn_after_read: bool,
    pub attachments: Vec<AttachmentInputDto>,
    pub draft_id_hex: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateInviteParams {
    pub petname: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AcceptInviteParams {
    pub petname: String,
    pub uri_or_url: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SendLoopbackDemoDropParams {
    pub sender_alias: String,
    pub subject: String,
    pub body_text: String,
    pub burn_after_read: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum DesktopRpcRequest {
    GetOverview(EmptyParams),
    InitVault(InitVaultParams),
    UnlockVault(UnlockVaultParams),
    LockVault(EmptyParams),
    ConfigureNetwork(ConfigureNetworkParams),
    ListMessages(ListMessagesParams),
    ReadMessage(ReadMessageParams),
    UpdateMessages(UpdateMessagesParams),
    BurnMessages(BurnMessagesParams),
    SaveDraft(SaveDraftParams),
    ScrubAttachmentPreview(ScrubAttachmentParams),
    SendMail(SendMailParams),
    ListContacts(EmptyParams),
    CreateInvite(CreateInviteParams),
    AcceptInvite(AcceptInviteParams),
    VerifyDeniability(EmptyParams),
    SendLoopbackDemoDrop(SendLoopbackDemoDropParams),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewDto {
    pub unlocked: bool,
    pub vault_path: String,
    pub default_vault_path: String,
    pub active_partition: Option<String>,
    pub daemon_running: bool,
    pub epoch_now: u64,
    pub epoch_ms: u64,
    pub last_sealed_epoch: Option<u64>,
    pub real_ticks: u64,
    pub chaff_ticks: u64,
    pub queued_outbound_chunks: usize,
    pub quorum_pair_count: usize,
    pub contact_count: usize,
    pub inbox_unread_count: usize,
    pub clearnet_url: Option<String>,
    pub email_alias: Option<String>,
    pub beacon_url: Option<String>,
    pub pq_fingerprint: Option<String>,
    pub smtp_addr: Option<String>,
    pub imap_addr: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessageSummaryDto {
    pub id_hex: String,
    pub petname: String,
    pub direction: String,
    pub folder: MailFolder,
    pub subject: String,
    pub snippet: String,
    pub epoch_utc: u64,
    pub burn_after_read: bool,
    pub read: bool,
    pub starred: bool,
    pub has_attachments: bool,
    pub labels: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessagesPayloadDto {
    pub messages: Vec<MessageSummaryDto>,
    pub folder_counts: HashMap<String, usize>,
    pub labels: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BurnGateDto {
    pub meta: MessageSummaryDto,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessageAttachmentDto {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub data_base64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessageDetailDto {
    pub meta: MessageSummaryDto,
    pub to_target: String,
    pub body_text: String,
    pub attachments: Vec<MessageAttachmentDto>,
    pub burned_now: bool,
    pub security_summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnitDto {
    pub ok: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DraftSavedDto {
    pub id_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScrubbedAttachmentDto {
    pub filename: String,
    pub content_type: String,
    pub data_base64: String,
    pub original_bytes: usize,
    pub cleaned_bytes: usize,
    pub metadata_stripped: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueuedDto {
    pub msg_id_hex: String,
    pub chunks: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactDto {
    pub petname: String,
    pub status: String,
    pub quorum_hints: Vec<String>,
    pub created_epoch: u64,
    pub last_sync_epoch: u64,
    pub fingerprint: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactsPayloadDto {
    pub contacts: Vec<ContactDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteCreatedDto {
    pub petname: String,
    pub uri: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeniabilityProofDto {
    pub passed: bool,
    pub genuine_verified: bool,
    pub forged_verified: bool,
    pub epoch: u64,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorDto {
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum DesktopRpcResponse {
    Overview(OverviewDto),
    Messages(MessagesPayloadDto),
    BurnGateRequired(BurnGateDto),
    MessageDetail(MessageDetailDto),
    Unit(UnitDto),
    DraftSaved(DraftSavedDto),
    ScrubbedAttachment(ScrubbedAttachmentDto),
    Queued(QueuedDto),
    Contacts(ContactsPayloadDto),
    InviteCreated(InviteCreatedDto),
    DeniabilityProof(DeniabilityProofDto),
    Error(ErrorDto),
}

pub fn meta_to_summary(meta: &VaultMessageMeta) -> MessageSummaryDto {
    MessageSummaryDto {
        id_hex: hex_encode(&meta.id),
        petname: meta.petname.clone(),
        direction: match meta.direction {
            MessageDirection::Inbound => "inbound".to_string(),
            MessageDirection::Outbound => "outbound".to_string(),
        },
        folder: meta.folder,
        subject: meta.subject_preview.clone(),
        snippet: meta.snippet.clone(),
        epoch_utc: meta.epoch_utc,
        burn_after_read: meta.burn_after_read,
        read: meta.read,
        starred: meta.starred,
        has_attachments: meta.has_attachments,
        labels: meta.labels.clone(),
    }
}

pub fn folder_counts_to_map(counts: &FolderCounts) -> HashMap<String, usize> {
    let mut map = HashMap::with_capacity(5);
    map.insert("inbox".to_string(), counts.inbox);
    map.insert("sent".to_string(), counts.sent);
    map.insert("drafts".to_string(), counts.drafts);
    map.insert("archive".to_string(), counts.archive);
    map.insert("trash".to_string(), counts.trash);
    map
}

pub fn parse_quorum_pair_inputs(
    inputs: &[QuorumPairInput],
) -> Result<Vec<QuorumPairConfig>, String> {
    let mut pairs = Vec::with_capacity(inputs.len());
    for (idx, item) in inputs.iter().enumerate() {
        match item {
            QuorumPairInput::Structured(cfg) => {
                if cfg.peer0_addr.trim().is_empty() || cfg.peer1_addr.trim().is_empty() {
                    return Err("quorum pair peer addresses must not be empty".to_string());
                }
                pairs.push(QuorumPairConfig {
                    pair_id: if cfg.pair_id.trim().is_empty() {
                        format!("pair-{}", idx + 1)
                    } else {
                        cfg.pair_id.trim().to_string()
                    },
                    peer0_addr: cfg.peer0_addr.trim().to_string(),
                    peer1_addr: cfg.peer1_addr.trim().to_string(),
                });
            }
            QuorumPairInput::Spec(spec) => {
                let trimmed = spec.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
                match parts.as_slice() {
                    [id, p0, p1] if !id.is_empty() && !p0.is_empty() && !p1.is_empty() => {
                        pairs.push(QuorumPairConfig {
                            pair_id: (*id).to_string(),
                            peer0_addr: (*p0).to_string(),
                            peer1_addr: (*p1).to_string(),
                        });
                    }
                    [p0, p1] if !p0.is_empty() && !p1.is_empty() => {
                        pairs.push(QuorumPairConfig {
                            pair_id: format!("pair-{}", idx + 1),
                            peer0_addr: (*p0).to_string(),
                            peer1_addr: (*p1).to_string(),
                        });
                    }
                    _ => {
                        return Err(format!(
                            "invalid quorum pair '{trimmed}': expected <pair_id>,<peer0>,<peer1>"
                        ));
                    }
                }
            }
        }
    }
    Ok(pairs)
}

pub fn resolve_default_vault_path() -> String {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .or_else(|| std::env::var_os("APPDATA"))
        .unwrap_or_else(|| ".".into());
    PathBuf::from(home)
        .join(".anonmail")
        .join("desktop.vault")
        .to_string_lossy()
        .into_owned()
}
