pub use anonmail_daemon::engine::{hex_decode_16, hex_decode_32, hex_encode, QuorumPairConfig};
use anonmail_daemon::wire::{parse_pinned_endpoint, validate_static_pubkey};
use anonmail_vault::{FolderCounts, MailFolder, MessageDirection, VaultMessageMeta};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use zeroize::Zeroize;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EmptyParams {}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct InitVaultParams {
    #[serde(default)]
    pub vault_path: String,
    #[serde(default)]
    pub outer_pass: String,
    #[serde(default)]
    pub inner_pass: String,
    #[serde(default)]
    pub fast_kdf: Option<bool>,
}

impl fmt::Debug for InitVaultParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitVaultParams")
            .field("vault_path", &self.vault_path)
            .field("outer_pass", &"[REDACTED]")
            .field("inner_pass", &"[REDACTED]")
            .field("fast_kdf", &self.fast_kdf)
            .finish()
    }
}

impl Drop for InitVaultParams {
    fn drop(&mut self) {
        self.outer_pass.zeroize();
        self.inner_pass.zeroize();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum QuorumPairInput {
    Structured(QuorumPairConfig),
    Spec(String),
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct UnlockVaultParams {
    #[serde(default)]
    pub vault_path: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub fast_kdf: Option<bool>,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub http_bind: Option<String>,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub smtp_bind: Option<String>,
    #[serde(default)]
    pub imap_bind: Option<String>,
    #[serde(default)]
    pub socks5_proxy: Option<String>,
    #[serde(default)]
    pub epoch_ms: Option<u64>,
    #[serde(default)]
    pub quorum_pairs: Option<Vec<QuorumPairInput>>,
}

impl fmt::Debug for UnlockVaultParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockVaultParams")
            .field("vault_path", &self.vault_path)
            .field("passphrase", &"[REDACTED]")
            .field("fast_kdf", &self.fast_kdf)
            .field("handle", &self.handle)
            .field("http_bind", &self.http_bind)
            .field("public_url", &self.public_url)
            .field("smtp_bind", &self.smtp_bind)
            .field("imap_bind", &self.imap_bind)
            .field("socks5_proxy", &self.socks5_proxy)
            .field("epoch_ms", &self.epoch_ms)
            .field("quorum_pairs", &self.quorum_pairs)
            .finish()
    }
}

impl Drop for UnlockVaultParams {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
}

fn deserialize_nullable_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigureNetworkParams {
    pub handle: Option<String>,
    pub http_bind: Option<String>,
    pub public_url: Option<String>,
    pub public_quorum_urls: Option<Vec<String>>,
    pub persist_beacon: Option<bool>,
    pub smtp_bind: Option<String>,
    pub imap_bind: Option<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    pub socks5_proxy: Option<Option<String>>,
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
pub struct RemoveContactParams {
    pub petname: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RenameContactParams {
    #[serde(alias = "from_petname")]
    pub from: String,
    #[serde(alias = "to_petname")]
    pub to: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateInviteParams {
    pub petname: String,
    pub authenticated: Option<bool>,
    pub expires_epochs: Option<u64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AcceptInviteParams {
    #[serde(default)]
    pub petname: String,
    #[serde(default)]
    pub uri_or_url: String,
    #[serde(default)]
    pub auth_token_hex: Option<String>,
}

impl fmt::Debug for AcceptInviteParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptInviteParams")
            .field("petname", &self.petname)
            .field("uri_or_url_len", &self.uri_or_url.len())
            .field(
                "auth_token_hex",
                &self.auth_token_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for AcceptInviteParams {
    fn drop(&mut self) {
        self.uri_or_url.zeroize();
        if let Some(ref mut tok) = self.auth_token_hex {
            tok.zeroize();
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApproveQuarantinedIntroParams {
    pub intro_id_hex: String,
    pub override_petname: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RejectQuarantinedIntroParams {
    pub intro_id_hex: String,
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
    RemoveContact(RemoveContactParams),
    RenameContact(RenameContactParams),
    CreateInvite(CreateInviteParams),
    AcceptInvite(AcceptInviteParams),
    ListQuarantinedIntros(EmptyParams),
    ApproveQuarantinedIntro(ApproveQuarantinedIntroParams),
    RejectQuarantinedIntro(RejectQuarantinedIntroParams),
    VerifyDeniability(EmptyParams),
    SendLoopbackDemoDrop(SendLoopbackDemoDropParams),
}

#[derive(Clone, Serialize, Deserialize)]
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
    pub quorum_collocated: bool,
    pub quorum_collocation_warning: Option<String>,
    pub contact_count: usize,
    pub quarantined_intro_count: usize,
    pub inbox_unread_count: usize,
    pub clearnet_url: Option<String>,
    pub email_alias: Option<String>,
    pub beacon_url: Option<String>,
    pub pq_fingerprint: Option<String>,
    pub smtp_addr: Option<String>,
    pub smtp_auth_token: Option<String>,
    pub imap_addr: Option<String>,
    pub imap_auth_token: Option<String>,
    pub socks5_proxy: Option<String>,
}

impl fmt::Debug for OverviewDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverviewDto")
            .field("unlocked", &self.unlocked)
            .field("vault_path", &self.vault_path)
            .field("default_vault_path", &self.default_vault_path)
            .field("active_partition", &self.active_partition)
            .field("daemon_running", &self.daemon_running)
            .field("epoch_now", &self.epoch_now)
            .field("epoch_ms", &self.epoch_ms)
            .field("last_sealed_epoch", &self.last_sealed_epoch)
            .field("real_ticks", &self.real_ticks)
            .field("chaff_ticks", &self.chaff_ticks)
            .field("queued_outbound_chunks", &self.queued_outbound_chunks)
            .field("quorum_pair_count", &self.quorum_pair_count)
            .field("quorum_collocated", &self.quorum_collocated)
            .field(
                "quorum_collocation_warning",
                &self.quorum_collocation_warning,
            )
            .field("contact_count", &self.contact_count)
            .field("quarantined_intro_count", &self.quarantined_intro_count)
            .field("inbox_unread_count", &self.inbox_unread_count)
            .field("clearnet_url", &self.clearnet_url)
            .field("email_alias", &self.email_alias)
            .field("beacon_url", &self.beacon_url)
            .field("pq_fingerprint", &self.pq_fingerprint)
            .field("smtp_addr", &self.smtp_addr)
            .field(
                "smtp_auth_token",
                &self.smtp_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("imap_addr", &self.imap_addr)
            .field(
                "imap_auth_token",
                &self.imap_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("socks5_proxy", &self.socks5_proxy)
            .finish()
    }
}

impl Drop for OverviewDto {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.smtp_auth_token {
            tok.zeroize();
        }
        if let Some(ref mut tok) = self.imap_auth_token {
            tok.zeroize();
        }
    }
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
    pub sanitized: bool,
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
    pub sanitized: bool,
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
pub struct QuarantinedIntroDto {
    pub intro_id_hex: String,
    pub sender_alias: String,
    pub fingerprint: String,
    pub received_epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantinedIntrosPayloadDto {
    pub intros: Vec<QuarantinedIntroDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovedContactDto {
    pub petname: String,
    pub fingerprint: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InviteCreatedDto {
    pub petname: String,
    pub uri: String,
    pub auth_token_hex: Option<String>,
}

impl fmt::Debug for InviteCreatedDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteCreatedDto")
            .field("petname", &self.petname)
            .field("uri_len", &self.uri.len())
            .field(
                "auth_token_hex",
                &self.auth_token_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for InviteCreatedDto {
    fn drop(&mut self) {
        self.uri.zeroize();
        if let Some(ref mut tok) = self.auth_token_hex {
            tok.zeroize();
        }
    }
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
    QuarantinedIntros(QuarantinedIntrosPayloadDto),
    ApprovedContact(ApprovedContactDto),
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

fn parse_pinned_pair_spec(
    pair_id: String,
    raw_p0: &str,
    raw_p1: &str,
) -> Result<QuorumPairConfig, String> {
    let (peer0_addr, pk0_opt) =
        parse_pinned_endpoint(raw_p0).map_err(|e| format!("invalid peer0 '{raw_p0}': {e}"))?;
    let (peer1_addr, pk1_opt) =
        parse_pinned_endpoint(raw_p1).map_err(|e| format!("invalid peer1 '{raw_p1}': {e}"))?;
    let peer0_pubkey = pk0_opt
        .ok_or_else(|| format!("peer0 '{raw_p0}' requires pinned #pk=<base64url> static key"))?;
    let peer1_pubkey = pk1_opt
        .ok_or_else(|| format!("peer1 '{raw_p1}' requires pinned #pk=<base64url> static key"))?;
    validate_static_pubkey(&peer0_pubkey).map_err(|e| e.to_string())?;
    validate_static_pubkey(&peer1_pubkey).map_err(|e| e.to_string())?;
    Ok(QuorumPairConfig {
        pair_id,
        peer0_addr,
        peer0_pubkey,
        peer1_addr,
        peer1_pubkey,
    })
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
                validate_static_pubkey(&cfg.peer0_pubkey).map_err(|e| e.to_string())?;
                validate_static_pubkey(&cfg.peer1_pubkey).map_err(|e| e.to_string())?;
                pairs.push(QuorumPairConfig {
                    pair_id: if cfg.pair_id.trim().is_empty() {
                        format!("pair-{}", idx + 1)
                    } else {
                        cfg.pair_id.trim().to_string()
                    },
                    peer0_addr: cfg.peer0_addr.trim().to_string(),
                    peer0_pubkey: cfg.peer0_pubkey,
                    peer1_addr: cfg.peer1_addr.trim().to_string(),
                    peer1_pubkey: cfg.peer1_pubkey,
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
                        pairs.push(parse_pinned_pair_spec((*id).to_string(), p0, p1)?);
                    }
                    [p0, p1] if !p0.is_empty() && !p1.is_empty() => {
                        pairs.push(parse_pinned_pair_spec(format!("pair-{}", idx + 1), p0, p1)?);
                    }
                    _ => {
                        return Err(format!(
                            "invalid quorum pair '{trimmed}': expected <pair_id>,<peer0#pk=...>,<peer1#pk=...>"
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
