use crate::rpc::{
    folder_counts_to_map, hex_decode_16, hex_decode_32, hex_encode, meta_to_summary,
    parse_quorum_pair_inputs, resolve_default_vault_path, AcceptInviteParams,
    ApproveQuarantinedIntroParams, AttachmentInputDto, BurnGateDto, BurnMessagesParams,
    ConfigureNetworkParams, ContactsPayloadDto, CreateInviteParams, DeniabilityProofDto,
    DesktopRpcRequest, DesktopRpcResponse, DraftSavedDto, ErrorDto, InitVaultParams,
    InviteCreatedDto, ListMessagesParams, MessageDetailDto, MessagesPayloadDto, OverviewDto,
    QuarantinedIntrosPayloadDto, QueuedDto, ReadMessageParams, RejectQuarantinedIntroParams,
    RemoveContactParams, RenameContactParams, SaveDraftParams, ScrubAttachmentParams,
    ScrubbedAttachmentDto, SendLoopbackDemoDropParams, SendMailParams, UnitDto, UnlockVaultParams,
    UpdateMessagesParams,
};
use crate::runtime::{
    inspect_stored_attachment, queue_mail_for_target, send_loopback_demo_drop_shared,
    DesktopDaemonRuntime, NetworkRuntimeConfig,
};
use anonmail_airlock::{
    ensure_loopback,
    sanitizer::{
        is_active_attachment, sanitize_attachment_content_type, sanitize_filename,
        scrub_jpeg_metadata, scrub_png_metadata, SanitizedAttachment, SanitizedEnvelope,
        MAX_ATTACHMENTS,
    },
};
use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite},
    purb::{open_purb_chunk, plan_purb_chunks, seal_purb_chunk},
    DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS,
};
use anonmail_daemon::{
    clearnet::{fetch_clearnet_beacon_verified, parse_clearnet_recipient},
    engine::DEFAULT_EPOCH_MS,
    quorum_server::{current_unix_ms, epoch_from_unix_ms},
};
use anonmail_vault::{
    ContactState, DeniableVault, DraftMessageInput, KdfPreset, MailFolder, MessageFilter,
    MessageUpdate, SentMessageInput, VaultAttachment, VaultContact, VaultMessageBody,
    DEFAULT_BLOCKS_PER_PARTITION,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::{
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Upfront PURB payload budget (~3.8 MiB, safely under MAX_CHUNKS_PER_MSG * PURB_CHUNK_CAPACITY).
pub const MAX_PURB_PAYLOAD_BYTES: usize = 3_800_000;

struct ControllerState {
    default_vault_path: String,
    runtime: Option<DesktopDaemonRuntime>,
}

#[derive(Clone)]
pub struct DesktopController {
    inner: Arc<Mutex<ControllerState>>,
}

impl Default for DesktopController {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopController {
    pub fn new() -> Self {
        Self::with_default_vault_path(resolve_default_vault_path())
    }

    pub fn with_default_vault_path(default_vault_path: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ControllerState {
                default_vault_path,
                runtime: None,
            })),
        }
    }

    pub async fn handle(&self, request: DesktopRpcRequest) -> DesktopRpcResponse {
        match Box::pin(self.handle_inner(request)).await {
            Ok(resp) => resp,
            Err(message) => DesktopRpcResponse::Error(ErrorDto { message }),
        }
    }

    async fn handle_inner(&self, request: DesktopRpcRequest) -> Result<DesktopRpcResponse, String> {
        match request {
            DesktopRpcRequest::GetOverview(_) => {
                let guard = self.inner.lock().await;
                Ok(DesktopRpcResponse::Overview(build_overview(&guard)?))
            }
            DesktopRpcRequest::InitVault(params) => Box::pin(self.init_vault(params)).await,
            DesktopRpcRequest::UnlockVault(params) => Box::pin(self.unlock_vault(params)).await,
            DesktopRpcRequest::LockVault(_) => Box::pin(self.lock_vault()).await,
            DesktopRpcRequest::ConfigureNetwork(params) => {
                Box::pin(self.configure_network(params)).await
            }
            DesktopRpcRequest::ListMessages(params) => self.list_messages(params).await,
            DesktopRpcRequest::ReadMessage(params) => self.read_message(params).await,
            DesktopRpcRequest::UpdateMessages(params) => self.update_messages(params).await,
            DesktopRpcRequest::BurnMessages(params) => self.burn_messages(params).await,
            DesktopRpcRequest::SaveDraft(params) => self.save_draft(params).await,
            DesktopRpcRequest::ScrubAttachmentPreview(params) => scrub_attachment_preview(params),
            DesktopRpcRequest::SendMail(params) => Box::pin(self.send_mail(params)).await,
            DesktopRpcRequest::ListContacts(_) => self.list_contacts().await,
            DesktopRpcRequest::RemoveContact(params) => self.remove_contact(params).await,
            DesktopRpcRequest::RenameContact(params) => self.rename_contact(params).await,
            DesktopRpcRequest::CreateInvite(params) => self.create_invite(params).await,
            DesktopRpcRequest::AcceptInvite(params) => Box::pin(self.accept_invite(params)).await,
            DesktopRpcRequest::ListQuarantinedIntros(_) => self.list_quarantined_intros().await,
            DesktopRpcRequest::ApproveQuarantinedIntro(params) => {
                self.approve_quarantined_intro(params).await
            }
            DesktopRpcRequest::RejectQuarantinedIntro(params) => {
                self.reject_quarantined_intro(params).await
            }
            DesktopRpcRequest::VerifyDeniability(_) => self.verify_deniability().await,
            DesktopRpcRequest::SendLoopbackDemoDrop(params) => {
                Box::pin(self.send_loopback_demo_drop(params)).await
            }
        }
    }

    async fn init_vault(&self, params: InitVaultParams) -> Result<DesktopRpcResponse, String> {
        let outer = Zeroizing::new(params.outer_pass.clone());
        let inner = Zeroizing::new(params.inner_pass.clone());
        if outer.is_empty() || inner.is_empty() {
            return Err("both primary and secondary passphrases are required".to_string());
        }
        if outer.as_str() == inner.as_str() {
            return Err("primary and secondary passphrases must differ".to_string());
        }

        let kdf = resolve_kdf_preset(params.fast_kdf)?;

        // Hold controller lock across path validation + atomic create_new vault init to prevent
        // concurrent init_vault races on the same path (DESK-09).
        let mut guard = self.inner.lock().await;
        let path = validate_new_vault_path(&params.vault_path)?;
        let vault_path_str = path.to_string_lossy().into_owned();

        if let Some(old_rt) = guard.runtime.take() {
            old_rt.shutdown_and_drop().await;
        }

        let init_path = path.clone();
        let vault = tokio::task::spawn_blocking(move || -> Result<DeniableVault, String> {
            if let Some(parent) = init_path.parent() {
                if !parent.as_os_str().is_empty() {
                    #[cfg(unix)]
                    let existed = parent.exists();
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("failed creating vault directory: {e}"))?;
                    #[cfg(unix)]
                    if !existed {
                        let _ = std::fs::set_permissions(
                            parent,
                            std::fs::Permissions::from_mode(0o700),
                        );
                    }
                }
            }
            if std::fs::symlink_metadata(&init_path).is_ok() {
                return Err(format!(
                    "refusing to overwrite existing file at {}; choose a new .vault path",
                    init_path.display()
                ));
            }
            DeniableVault::init(
                &init_path,
                &outer,
                &inner,
                DEFAULT_BLOCKS_PER_PARTITION,
                kdf,
            )
            .map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                std::fs::set_permissions(&init_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("failed setting 0600 permissions on vault: {e}"))?;
            }
            DeniableVault::open(&init_path, &inner, kdf).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("vault initialization task failed: {e}"))??;

        let net_cfg = NetworkRuntimeConfig::default();
        let rt = DesktopDaemonRuntime::start(vault, vault_path_str, net_cfg)
            .await
            .map_err(|err| err.1)?;
        guard.runtime = Some(rt);
        Ok(DesktopRpcResponse::Overview(build_overview(&guard)?))
    }

    async fn unlock_vault(&self, params: UnlockVaultParams) -> Result<DesktopRpcResponse, String> {
        let vault_path_str = expand_tilde(&params.vault_path);
        if vault_path_str.is_empty() {
            return Err("vault_path is required".to_string());
        }
        if Path::new(&params.vault_path)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err("vault_path must not contain parent directory traversal (..)".to_string());
        }
        let passphrase = Zeroizing::new(params.passphrase.clone());
        if passphrase.is_empty() {
            return Err("passphrase is required".to_string());
        }
        let path = PathBuf::from(&vault_path_str);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|_| format!("vault file not found at {}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err("refusing to open vault through a symlink".to_string());
        }
        if !meta.file_type().is_file() {
            return Err("vault_path must point to a regular file".to_string());
        }

        // Keep HTTP gateway, SMTP, and IMAP airlocks disabled unless explicitly configured.
        let http_bind = parse_optional_socket(params.http_bind.as_deref())?;
        let smtp_bind = parse_optional_loopback(params.smtp_bind.as_deref())?;
        let imap_bind = parse_optional_loopback(params.imap_bind.as_deref())?;
        let socks5_proxy = parse_optional_socket(params.socks5_proxy.as_deref())?;
        let quorum_pairs = match params.quorum_pairs {
            Some(ref inputs) if !inputs.is_empty() => parse_quorum_pair_inputs(inputs)?,
            _ => Vec::new(),
        };

        let kdf = resolve_kdf_preset(params.fast_kdf)?;

        let mut guard = self.inner.lock().await;
        if let Some(old_rt) = guard.runtime.take() {
            old_rt.shutdown_and_drop().await;
        }

        let vault = tokio::task::spawn_blocking(move || -> Result<DeniableVault, String> {
            DeniableVault::open(&path, &passphrase, kdf).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("vault unlock task failed: {e}"))??;

        let handle = params
            .handle
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| vault.primary_handle_beacon().map(|b| b.handle.clone()))
            .unwrap_or_else(|| "desktop".to_string());

        let epoch_ms = params.epoch_ms.unwrap_or(DEFAULT_EPOCH_MS).max(50);
        let has_beacon_polling = http_bind.is_some() || !vault.handle_beacons().is_empty();
        let pir_batches_per_epoch = if has_beacon_polling { 4 } else { 2 };

        let net_cfg = NetworkRuntimeConfig {
            handle,
            http_bind,
            public_url: params
                .public_url
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string(),
            public_quorum_urls: Vec::new(),
            smtp_bind,
            imap_bind,
            socks5_proxy,
            epoch_ms,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs,
            persist_beacon: false,
            pir_batches_per_epoch,
        };
        let rt = DesktopDaemonRuntime::start(vault, vault_path_str, net_cfg)
            .await
            .map_err(|err| err.1)?;
        guard.runtime = Some(rt);
        Ok(DesktopRpcResponse::Overview(build_overview(&guard)?))
    }

    async fn lock_vault(&self) -> Result<DesktopRpcResponse, String> {
        let mut guard = self.inner.lock().await;
        if let Some(rt) = guard.runtime.take() {
            rt.shutdown_and_drop().await;
        }
        Ok(DesktopRpcResponse::Overview(build_overview(&guard)?))
    }

    async fn configure_network(
        &self,
        params: ConfigureNetworkParams,
    ) -> Result<DesktopRpcResponse, String> {
        let mut guard = self.inner.lock().await;
        let current_cfg = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?
            .config
            .clone();

        let next_cfg = merge_network_config(&current_cfg, params)?;
        let old_rt = guard
            .runtime
            .take()
            .ok_or_else(|| "vault is locked".to_string())?;
        let vault_path = old_rt.vault_path.clone();
        let (vault, preserved) = old_rt.shutdown_and_take_vault_with_state().await?;

        match DesktopDaemonRuntime::start_with_preserved(
            vault,
            vault_path.clone(),
            next_cfg,
            preserved,
        )
        .await
        {
            Ok(new_rt) => {
                guard.runtime = Some(new_rt);
                Ok(DesktopRpcResponse::Overview(build_overview(&guard)?))
            }
            Err(boxed_err) => {
                let (recovered_vault, preserved_back, err) = *boxed_err;
                // Restore previous working runtime so a bad bind/config never silently drops the vault (DESK-04).
                if let Ok(restored) = DesktopDaemonRuntime::start_with_preserved(
                    recovered_vault,
                    vault_path,
                    current_cfg,
                    preserved_back,
                )
                .await
                {
                    guard.runtime = Some(restored);
                }
                Err(format!("failed applying network config: {err}"))
            }
        }
    }

    async fn list_messages(
        &self,
        params: ListMessagesParams,
    ) -> Result<DesktopRpcResponse, String> {
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;

        let folder = match params.folder.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) if raw.eq_ignore_ascii_case("all") => None,
            Some(raw) => {
                Some(MailFolder::parse(raw).ok_or_else(|| format!("unknown mail folder '{raw}'"))?)
            }
        };

        let filter = MessageFilter {
            folder,
            label: params.label,
            starred_only: params.starred_only.unwrap_or(false),
            unread_only: params.unread_only.unwrap_or(false),
            burn_only: params.burn_only.unwrap_or(false),
            has_attachment: params.has_attachment.unwrap_or(false),
            query: params.query,
        };

        let res = rt
            .shared
            .with_vault(|v| Ok(v.list_messages_filtered(&filter)))?;

        Ok(DesktopRpcResponse::Messages(MessagesPayloadDto {
            messages: res.messages.iter().map(meta_to_summary).collect(),
            folder_counts: folder_counts_to_map(&res.folder_counts),
            labels: res.labels,
        }))
    }

    async fn read_message(&self, params: ReadMessageParams) -> Result<DesktopRpcResponse, String> {
        let id = hex_decode_16(&params.id_hex)
            .ok_or_else(|| "invalid 32-char message id hex".to_string())?;
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;

        rt.shared.with_vault_mut(|v| {
            let meta = v
                .get_message_meta(&id)
                .cloned()
                .ok_or_else(|| "message not found".to_string())?;

            let is_draft = meta.folder == MailFolder::Drafts;
            if !is_draft && meta.burn_after_read && !params.confirm_burn {
                return Ok(DesktopRpcResponse::BurnGateRequired(BurnGateDto {
                    meta: meta_to_summary(&meta),
                }));
            }

            let trigger_burn = !is_draft && meta.burn_after_read && params.confirm_burn;
            let (mut read_meta, body, burned_now) = v
                .read_message(&id, trigger_burn)
                .map_err(|e| e.to_string())?;
            if burned_now {
                read_meta.read = true;
            }
            let mut summary = meta_to_summary(&read_meta);
            summary.subject = body.subject.clone();

            let attachments = body
                .attachments
                .iter()
                .enumerate()
                .map(|(idx, a)| inspect_stored_attachment(a, idx + 1))
                .collect();

            let security_summary = if is_draft {
                "Encrypted locally in vault with XChaCha20-Poly1305.".to_string()
            } else if burned_now {
                "Verified XChaCha20-Poly1305 AEAD, PQ ratchet, and designated-verifier MAC; vault blocks shredded with OS CSPRNG.".to_string()
            } else {
                "Verified XChaCha20-Poly1305 AEAD, PQ ratchet, and designated-verifier MAC; stored encrypted at rest.".to_string()
            };

            Ok(DesktopRpcResponse::MessageDetail(MessageDetailDto {
                meta: summary,
                to_target: read_meta.to_target.clone(),
                body_text: body.body_text.clone(),
                attachments,
                burned_now,
                security_summary,
            }))
        })
    }

    async fn update_messages(
        &self,
        params: UpdateMessagesParams,
    ) -> Result<DesktopRpcResponse, String> {
        if params.ids.is_empty() {
            return Err("at least one message id is required".to_string());
        }
        let mut decoded_ids = Vec::with_capacity(params.ids.len());
        for hex_id in &params.ids {
            let id = hex_decode_16(hex_id)
                .ok_or_else(|| format!("invalid message id hex '{hex_id}'"))?;
            decoded_ids.push(id);
        }

        let folder = match params.folder.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => {
                Some(MailFolder::parse(raw).ok_or_else(|| format!("unknown mail folder '{raw}'"))?)
            }
        };

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;

        rt.shared.with_vault_mut(|v| {
            // Reject updates targeting shredded/non-existent messages instead of returning false ok (DESK-16).
            if decoded_ids
                .iter()
                .any(|id| v.get_message_meta(id).is_none())
            {
                return Err("message not found or already burned".to_string());
            }
            v.update_messages(
                &decoded_ids,
                &MessageUpdate {
                    folder,
                    starred: params.starred,
                    read: params.read,
                    labels: params.labels,
                },
            )
            .map_err(|e| e.to_string())?;
            Ok(DesktopRpcResponse::Unit(UnitDto { ok: true }))
        })
    }

    async fn burn_messages(
        &self,
        params: BurnMessagesParams,
    ) -> Result<DesktopRpcResponse, String> {
        let mut decoded_ids = Vec::with_capacity(params.ids.len());
        for hex_id in &params.ids {
            let id = hex_decode_16(hex_id)
                .ok_or_else(|| format!("invalid message id hex '{hex_id}'"))?;
            decoded_ids.push(id);
        }

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;

        rt.shared.with_vault_mut(|v| {
            for id in decoded_ids {
                v.burn_message(&id).map_err(|e| e.to_string())?;
            }
            Ok(DesktopRpcResponse::Unit(UnitDto { ok: true }))
        })
    }

    async fn save_draft(&self, params: SaveDraftParams) -> Result<DesktopRpcResponse, String> {
        let draft_id = match params.draft_id_hex.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) => Some(hex_decode_16(s).ok_or_else(|| "invalid draft_id_hex".to_string())?),
        };
        let (attachments, _) = decode_and_scrub_attachments(
            &params.attachments,
            false,
            params.subject.len().saturating_add(params.body_text.len()),
        )?;

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let epoch_utc = epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms);

        let saved_id = rt.shared.with_vault_mut(|v| {
            v.save_or_update_draft(DraftMessageInput {
                draft_id,
                to_target: params.to,
                epoch_utc,
                burn_after_read: params.burn_after_read,
                body: VaultMessageBody {
                    subject: params.subject,
                    body_text: params.body_text,
                    attachments,
                },
            })
            .map_err(|e| e.to_string())
        })?;

        Ok(DesktopRpcResponse::DraftSaved(DraftSavedDto {
            id_hex: hex_encode(&saved_id),
        }))
    }

    async fn send_mail(&self, params: SendMailParams) -> Result<DesktopRpcResponse, String> {
        let to_trimmed = params.to.trim();
        if to_trimmed.is_empty() {
            return Err("recipient is required".to_string());
        }
        let draft_id = match params.draft_id_hex.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) => Some(hex_decode_16(s).ok_or_else(|| "invalid draft_id_hex".to_string())?),
        };
        let (vault_atts, sanitized_flags) = decode_and_scrub_attachments(
            &params.attachments,
            true,
            params.subject.len().saturating_add(params.body_text.len()),
        )?;
        let sanitized_atts: Vec<SanitizedAttachment> = vault_atts
            .iter()
            .zip(sanitized_flags)
            .map(|(a, sanitized)| SanitizedAttachment {
                filename: a.filename.clone(),
                content_type: a.content_type.clone(),
                data: a.data.clone(),
                sanitized,
            })
            .collect();

        // Snapshot Arc<RuntimeShared> and drop controller mutex BEFORE any clearnet HTTP await (DESK-07).
        let (shared, cur_epoch) = {
            let guard = self.inner.lock().await;
            let rt = guard
                .runtime
                .as_ref()
                .ok_or_else(|| "vault is locked".to_string())?;
            let ep = epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms);
            (rt.shared.clone(), ep)
        };

        let env = SanitizedEnvelope {
            subject: params.subject.clone(),
            body_text: params.body_text.clone(),
            attachments: sanitized_atts,
            coarse_epoch_utc: cur_epoch,
            burn_after_read: params.burn_after_read,
        };

        let (msg_id, chunks, resolved_petname) =
            queue_mail_for_target(&shared, to_trimmed, env).await?;

        shared.with_vault_mut(|v| {
            v.record_sent_message(SentMessageInput {
                id: msg_id,
                petname: resolved_petname,
                to_target: to_trimmed.to_string(),
                epoch_utc: cur_epoch,
                burn_after_read: params.burn_after_read,
                body: VaultMessageBody {
                    subject: params.subject,
                    body_text: params.body_text,
                    attachments: vault_atts,
                },
            })
            .map_err(|e| e.to_string())?;

            if let Some(id) = draft_id {
                let _ = v.delete_draft(&id);
            }
            Ok(())
        })?;

        Ok(DesktopRpcResponse::Queued(QueuedDto {
            msg_id_hex: hex_encode(&msg_id),
            chunks,
        }))
    }

    async fn list_contacts(&self) -> Result<DesktopRpcResponse, String> {
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        Ok(DesktopRpcResponse::Contacts(ContactsPayloadDto {
            contacts: rt.list_contacts()?,
        }))
    }

    async fn list_quarantined_intros(&self) -> Result<DesktopRpcResponse, String> {
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        Ok(DesktopRpcResponse::QuarantinedIntros(
            QuarantinedIntrosPayloadDto {
                intros: rt.list_quarantined_intros()?,
            },
        ))
    }

    async fn approve_quarantined_intro(
        &self,
        params: ApproveQuarantinedIntroParams,
    ) -> Result<DesktopRpcResponse, String> {
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let approved =
            rt.approve_quarantined_intro(&params.intro_id_hex, params.override_petname.as_deref())?;
        Ok(DesktopRpcResponse::ApprovedContact(approved))
    }

    async fn reject_quarantined_intro(
        &self,
        params: RejectQuarantinedIntroParams,
    ) -> Result<DesktopRpcResponse, String> {
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        rt.reject_quarantined_intro(&params.intro_id_hex)?;
        Ok(DesktopRpcResponse::Unit(UnitDto { ok: true }))
    }

    async fn remove_contact(
        &self,
        params: RemoveContactParams,
    ) -> Result<DesktopRpcResponse, String> {
        let petname = validate_contact_petname(&params.petname)?;
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        rt.shared
            .with_vault_mut(|v| v.remove_contact(petname).map_err(|e| e.to_string()))?;
        rt.purge_contact_volatile_state(petname);
        Ok(DesktopRpcResponse::Unit(UnitDto { ok: true }))
    }

    async fn rename_contact(
        &self,
        params: RenameContactParams,
    ) -> Result<DesktopRpcResponse, String> {
        let from = validate_contact_petname(&params.from)?;
        let to = validate_contact_petname(&params.to)?;
        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        rt.shared
            .with_vault_mut(|v| v.rename_contact(from, to).map_err(|e| e.to_string()))?;
        rt.rename_contact_volatile_state(from, to);
        Ok(DesktopRpcResponse::Unit(UnitDto { ok: true }))
    }

    async fn create_invite(
        &self,
        params: CreateInviteParams,
    ) -> Result<DesktopRpcResponse, String> {
        let petname = validate_contact_petname(&params.petname)?.to_string();
        if let Some(0) = params.expires_epochs {
            return Err("expires_epochs must be at least 1".to_string());
        }

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;

        // Key-only canonical quorum hints (never leak raw local addresses / 127.0.0.1:port).
        let hints = rt.shared.pinned_quorum_hints();
        let now_ep = epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms);
        // Private invites default to authenticated + bounded TTL (DESK-12 / M-05).
        let authenticated = params.authenticated.unwrap_or(true);
        let (pending, uri, auth_token_hex) = if authenticated {
            let (p, u, tok) = match params.expires_epochs {
                Some(ttl) => PendingContactInvite::generate_authenticated(
                    hints.clone(),
                    Some(now_ep.saturating_add(ttl)),
                )
                .map_err(|e| e.to_string())?,
                None => PendingContactInvite::generate(hints.clone(), now_ep)
                    .map_err(|e| e.to_string())?,
            };
            (p, u, Some(hex_encode(&*tok)))
        } else {
            let expires = params.expires_epochs.map(|ttl| now_ep.saturating_add(ttl));
            let (p, u) = PendingContactInvite::generate_public_beacon(hints.clone(), expires)
                .map_err(|e| e.to_string())?;
            (p, u, None)
        };

        rt.shared.with_vault_mut(|v| {
            if let Some(existing) = v.get_contact(&petname) {
                if matches!(existing.state, ContactState::Active(_)) {
                    return Err(format!(
                        "contact '{petname}' is already active; remove or rename it before creating a new invite"
                    ));
                }
            }
            v.upsert_contact(VaultContact {
                petname: petname.clone(),
                state: ContactState::PendingIntro(pending),
                quorum_hints: hints,
                created_epoch: now_ep,
                last_sync_epoch: now_ep,
            })
            .map_err(|e| e.to_string())
        })?;

        Ok(DesktopRpcResponse::InviteCreated(InviteCreatedDto {
            petname,
            uri,
            auth_token_hex,
        }))
    }

    async fn accept_invite(
        &self,
        params: AcceptInviteParams,
    ) -> Result<DesktopRpcResponse, String> {
        let petname = validate_contact_petname(&params.petname)?.to_string();
        let uri_or_url = params.uri_or_url.trim().to_string();
        if uri_or_url.is_empty() {
            return Err("petname and invite URI or URL are required".to_string());
        }
        let auth_token = match params.auth_token_hex.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(hex_str) => {
                Some(Zeroizing::new(hex_decode_32(hex_str).ok_or_else(|| {
                    "invalid 64-char auth token hex".to_string()
                })?))
            }
        };

        let (socks5_proxy, sender_alias, own_beacon_url, cur_epoch) = {
            let guard = self.inner.lock().await;
            let rt = guard
                .runtime
                .as_ref()
                .ok_or_else(|| "vault is locked".to_string())?;
            rt.shared.with_vault(|v| {
                if let Some(existing) = v.get_contact(&petname) {
                    if matches!(existing.state, ContactState::Active(_)) {
                        return Err(format!(
                            "contact '{petname}' already exists; choose a different petname"
                        ));
                    }
                }
                Ok(())
            })?;
            (
                rt.shared.socks5_proxy,
                rt.shared.my_alias_hint(),
                rt.beacon_url.clone(),
                epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms),
            )
        };

        let maybe_parsed = parse_clearnet_recipient(&uri_or_url);
        let is_clearnet = maybe_parsed.is_some();
        let resolved_uri = if let Some(parsed) = maybe_parsed {
            let allow_loopback = own_beacon_url.as_deref() == Some(parsed.beacon_url.as_str());
            let beacon = fetch_clearnet_beacon_verified(
                &parsed.beacon_url,
                socks5_proxy,
                allow_loopback,
                Some(cur_epoch),
            )
            .await
            .map_err(|e| format!("clearnet beacon lookup failed: {e}"))?;
            beacon.invite_uri
        } else {
            uri_or_url
        };

        let bundle =
            PendingContactInvite::parse_invite_uri(&resolved_uri).map_err(|e| e.to_string())?;
        if bundle.requires_auth_token && auth_token.is_none() {
            return Err("this invite requires an out-of-band 64-char hex auth token".to_string());
        }
        if let Some(exp) = bundle.expires_epoch {
            if cur_epoch > exp {
                return Err(format!("invite URI expired at epoch {exp}"));
            }
        }

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        if !rt.shared.recipient_pairs_reachable(&bundle.quorum_hints) {
            return Err(
                "invite quorum pairs do not match configured quorum pairs (order or pinned keys mismatch)"
                    .to_string(),
            );
        }
        rt.shared.with_vault(|v| {
            if let Some(existing) = v.get_contact(&petname) {
                if matches!(existing.state, ContactState::Active(_)) {
                    return Err(format!(
                        "contact '{petname}' already exists; choose a different petname"
                    ));
                }
            }
            Ok(())
        })?;
        let alias = if is_clearnet {
            sender_alias
        } else {
            String::new()
        };
        rt.queue_intro(petname, resolved_uri, alias, auth_token);
        Ok(DesktopRpcResponse::Unit(UnitDto { ok: true }))
    }

    async fn verify_deniability(&self) -> Result<DesktopRpcResponse, String> {
        let epoch = {
            let guard = self.inner.lock().await;
            match &guard.runtime {
                Some(rt) => epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms).max(101),
                None => 101,
            }
        };
        let proof = run_verify_deniability(epoch)?;
        Ok(DesktopRpcResponse::DeniabilityProof(proof))
    }

    async fn send_loopback_demo_drop(
        &self,
        params: SendLoopbackDemoDropParams,
    ) -> Result<DesktopRpcResponse, String> {
        if params.subject.trim().is_empty() || params.body_text.trim().is_empty() {
            return Err("subject and body_text must not be empty".to_string());
        }

        // Snapshot shared runtime and drop controller lock BEFORE multi-epoch awaits (DESK-07).
        let (shared, shutdown_rx) = {
            let guard = self.inner.lock().await;
            let rt = guard
                .runtime
                .as_ref()
                .ok_or_else(|| "vault is locked".to_string())?;
            if !rt.embedded_local {
                return Err(
                    "loopback test drops are only permitted on the embedded local quorum pair"
                        .to_string(),
                );
            }
            (rt.shared.clone(), rt.shutdown_subscribe())
        };

        let (msg_id_hex, chunks) = send_loopback_demo_drop_shared(
            shared,
            shutdown_rx,
            &params.sender_alias,
            &params.subject,
            &params.body_text,
            params.burn_after_read,
        )
        .await?;

        Ok(DesktopRpcResponse::Queued(QueuedDto { msg_id_hex, chunks }))
    }
}

#[tauri::command]
pub async fn desktop_rpc(
    state: tauri::State<'_, DesktopController>,
    request: DesktopRpcRequest,
) -> Result<DesktopRpcResponse, String> {
    Ok(state.handle(request).await)
}

fn validate_contact_petname(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("petname is required".to_string());
    }
    if trimmed.len() > 128 {
        return Err("petname exceeds 128-byte limit".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("petname must not contain control characters".to_string());
    }
    Ok(trimmed)
}

fn resolve_kdf_preset(fast_kdf: Option<bool>) -> Result<KdfPreset, String> {
    if fast_kdf.unwrap_or(false) {
        KdfPreset::FastTest
            .params_with_gate(KdfPreset::FAST_TEST_ALLOWED)
            .map_err(|_| {
                "FastTest KDF is disabled in production builds; use Production KDF".to_string()
            })?;
        Ok(KdfPreset::FastTest)
    } else {
        Ok(KdfPreset::Production)
    }
}

fn validate_new_vault_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("vault_path is required".to_string());
    }
    if Path::new(trimmed)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("vault_path must not contain parent directory traversal (..)".to_string());
    }
    let expanded = expand_tilde(trimmed);
    let path = PathBuf::from(&expanded);
    let has_vault_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("vault"))
        .unwrap_or(false);
    if !has_vault_ext {
        return Err("vault_path must end with a .vault extension".to_string());
    }
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing file at {}; choose a new .vault path",
            path.display()
        ));
    }
    Ok(path)
}

fn build_overview(guard: &ControllerState) -> Result<OverviewDto, String> {
    if let Some(rt) = &guard.runtime {
        rt.overview(&guard.default_vault_path)
    } else {
        Ok(OverviewDto {
            unlocked: false,
            vault_path: String::new(),
            default_vault_path: guard.default_vault_path.clone(),
            active_partition: None,
            daemon_running: false,
            epoch_now: 0,
            epoch_ms: DEFAULT_EPOCH_MS,
            last_sealed_epoch: None,
            real_ticks: 0,
            chaff_ticks: 0,
            queued_outbound_chunks: 0,
            quorum_pair_count: 0,
            quorum_collocated: false,
            quorum_collocation_warning: None,
            contact_count: 0,
            quarantined_intro_count: 0,
            inbox_unread_count: 0,
            clearnet_url: None,
            email_alias: None,
            beacon_url: None,
            pq_fingerprint: None,
            smtp_addr: None,
            smtp_auth_token: None,
            imap_addr: None,
            imap_auth_token: None,
            socks5_proxy: None,
        })
    }
}

fn expand_tilde(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home)
                .join(rest)
                .to_string_lossy()
                .into_owned();
        }
    }
    trimmed.to_string()
}

fn parse_optional_socket(raw: Option<&str>) -> Result<Option<SocketAddr>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(addr) if addr.eq_ignore_ascii_case("off") || addr.eq_ignore_ascii_case("disabled") => {
            Ok(None)
        }
        Some(addr) => addr
            .parse::<SocketAddr>()
            .map(Some)
            .map_err(|e| format!("invalid socket address '{addr}': {e}")),
        None => Ok(None),
    }
}

fn parse_optional_loopback(raw: Option<&str>) -> Result<Option<SocketAddr>, String> {
    match parse_optional_socket(raw)? {
        Some(addr) => {
            ensure_loopback(addr).map_err(|e| e.to_string())?;
            Ok(Some(addr))
        }
        None => Ok(None),
    }
}

fn merge_network_config(
    current: &NetworkRuntimeConfig,
    params: ConfigureNetworkParams,
) -> Result<NetworkRuntimeConfig, String> {
    let mut next = current.clone();
    if let Some(handle) = params.handle {
        let trimmed = handle.trim();
        if !trimmed.is_empty() {
            next.handle = trimmed.to_string();
        }
    }
    if let Some(http_raw) = params.http_bind {
        let trimmed = http_raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            next.http_bind = None;
        } else {
            next.http_bind = Some(
                trimmed
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid http_bind '{trimmed}': {e}"))?,
            );
        }
    }
    if let Some(pub_url) = params.public_url {
        next.public_url = pub_url.trim().to_string();
    }
    if let Some(urls) = params.public_quorum_urls {
        next.public_quorum_urls = urls
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
    }
    if let Some(persist) = params.persist_beacon {
        next.persist_beacon = persist;
    }
    if let Some(smtp_raw) = params.smtp_bind {
        let trimmed = smtp_raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            next.smtp_bind = None;
        } else {
            let addr = trimmed
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid smtp_bind '{trimmed}': {e}"))?;
            ensure_loopback(addr).map_err(|e| e.to_string())?;
            next.smtp_bind = Some(addr);
        }
    }
    if let Some(imap_raw) = params.imap_bind {
        let trimmed = imap_raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            next.imap_bind = None;
        } else {
            let addr = trimmed
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid imap_bind '{trimmed}': {e}"))?;
            ensure_loopback(addr).map_err(|e| e.to_string())?;
            next.imap_bind = Some(addr);
        }
    }
    if let Some(socks_opt) = params.socks5_proxy {
        match socks_opt {
            None => next.socks5_proxy = None,
            Some(socks_raw) => {
                let trimmed = socks_raw.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("off")
                    || trimmed.eq_ignore_ascii_case("disabled")
                {
                    next.socks5_proxy = None;
                } else {
                    let addr = trimmed
                        .parse::<SocketAddr>()
                        .map_err(|e| format!("invalid socks5_proxy '{trimmed}': {e}"))?;
                    next.socks5_proxy = Some(addr);
                }
            }
        }
    }
    if let Some(ep_ms) = params.epoch_ms {
        next.epoch_ms = ep_ms.max(50);
    }
    if let Some(pairs) = params.quorum_pairs {
        next.quorum_pairs = parse_quorum_pair_inputs(&pairs)?;
    }
    if next.http_bind.is_some() && next.pir_batches_per_epoch < 4 {
        next.pir_batches_per_epoch = 4;
    }
    Ok(next)
}

fn scrub_attachment_bytes(
    filename: &str,
    content_type: &str,
    raw: &[u8],
    fallback_idx: usize,
) -> Result<(String, String, Vec<u8>, bool), String> {
    let clean_name = sanitize_filename(Some(filename), fallback_idx);
    if is_active_attachment(content_type, &clean_name, raw) {
        return Err(format!(
            "active attachment '{clean_name}' is disallowed (HTML/SVG/XML/script/RFC822)"
        ));
    }
    if raw.len() > MAX_PURB_PAYLOAD_BYTES {
        return Err(format!(
            "attachment '{clean_name}' exceeds the 3.8 MB PURB payload limit"
        ));
    }
    let safe_ct = sanitize_attachment_content_type(content_type);

    if raw.starts_with(&[0xFF, 0xD8, 0xFF]) || safe_ct == "image/jpeg" {
        let cleaned = scrub_jpeg_metadata(raw)
            .map_err(|e| format!("failed scrubbing JPEG attachment '{clean_name}': {e}"))?;
        Ok((clean_name, "image/jpeg".to_string(), cleaned, true))
    } else if raw.starts_with(b"\x89PNG\r\n\x1a\n") || safe_ct == "image/png" {
        let cleaned = scrub_png_metadata(raw)
            .map_err(|e| format!("failed scrubbing PNG attachment '{clean_name}': {e}"))?;
        Ok((clean_name, "image/png".to_string(), cleaned, true))
    } else if safe_ct == "text/plain" {
        if std::str::from_utf8(raw).is_ok() {
            Ok((clean_name, safe_ct, raw.to_vec(), true))
        } else {
            Ok((
                clean_name,
                "application/octet-stream".to_string(),
                raw.to_vec(),
                false,
            ))
        }
    } else {
        Ok((clean_name, safe_ct, raw.to_vec(), false))
    }
}

fn scrub_attachment_preview(params: ScrubAttachmentParams) -> Result<DesktopRpcResponse, String> {
    let trimmed_b64 = params.data_base64.trim();
    // Base64 expands 3 bytes into 4 chars; reject obviously oversized payloads before allocating.
    if trimmed_b64.len() > (MAX_PURB_PAYLOAD_BYTES / 3 + 2) * 4 {
        return Err("attachment exceeds the 3.8 MB PURB payload limit".to_string());
    }
    let raw = BASE64_STD
        .decode(trimmed_b64)
        .map_err(|e| format!("invalid attachment base64: {e}"))?;
    let original_bytes = raw.len();
    let (clean_name, safe_ct, cleaned, sanitized) =
        scrub_attachment_bytes(&params.filename, &params.content_type, &raw, 1)?;
    let cleaned_bytes = cleaned.len();
    let metadata_stripped = sanitized && cleaned != raw;

    Ok(DesktopRpcResponse::ScrubbedAttachment(
        ScrubbedAttachmentDto {
            filename: clean_name,
            content_type: safe_ct,
            data_base64: BASE64_STD.encode(&cleaned),
            original_bytes,
            cleaned_bytes,
            metadata_stripped,
            sanitized,
        },
    ))
}

fn decode_and_scrub_attachments(
    inputs: &[AttachmentInputDto],
    scrub: bool,
    base_payload_bytes: usize,
) -> Result<(Vec<VaultAttachment>, Vec<bool>), String> {
    if inputs.len() > MAX_ATTACHMENTS {
        return Err(format!("too many attachments (maximum {MAX_ATTACHMENTS})"));
    }
    let mut total_bytes = base_payload_bytes;
    let mut out = Vec::with_capacity(inputs.len());
    let mut sanitized_flags = Vec::with_capacity(inputs.len());
    for (idx, att) in inputs.iter().enumerate() {
        let trimmed_b64 = att.data_base64.trim();
        if trimmed_b64.len() > (MAX_PURB_PAYLOAD_BYTES / 3 + 2) * 4 {
            return Err(format!(
                "attachment '{}' exceeds the 3.8 MB PURB payload limit",
                att.filename
            ));
        }
        let raw = BASE64_STD
            .decode(trimmed_b64)
            .map_err(|e| format!("invalid attachment '{}' base64: {e}", att.filename))?;
        let (clean_name, content_type, data, sanitized) = if scrub {
            scrub_attachment_bytes(&att.filename, &att.content_type, &raw, idx + 1)?
        } else {
            let clean = sanitize_filename(Some(&att.filename), idx + 1);
            if is_active_attachment(&att.content_type, &clean, &raw) {
                return Err(format!(
                    "active attachment '{clean}' is disallowed (HTML/SVG/XML/script/RFC822)"
                ));
            }
            (
                clean,
                sanitize_attachment_content_type(&att.content_type),
                raw,
                false,
            )
        };
        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > MAX_PURB_PAYLOAD_BYTES {
            return Err("message and attachments exceed the 3.8 MB PURB payload limit".to_string());
        }
        out.push(VaultAttachment {
            filename: clean_name,
            content_type,
            data,
        });
        sanitized_flags.push(sanitized);
    }
    Ok((out, sanitized_flags))
}

fn run_verify_deniability(epoch: u64) -> Result<DeniabilityProofDto, String> {
    let base_epoch = epoch.saturating_sub(1);
    let (pending, uri, auth_tok) =
        PendingContactInvite::generate(vec![], base_epoch).map_err(|e| e.to_string())?;
    let accepted = BilateralRatchet::accept_invite_with_options(
        &uri,
        base_epoch,
        DEFAULT_NUM_SLOTS,
        "",
        Some(&*auth_tok),
    )
    .map_err(|e| e.to_string())?;
    let bob = accepted.ratchet;
    let mut alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, base_epoch, DEFAULT_NUM_SLOTS)
        .map_err(|e| e.to_string())?;

    let text = b"Message verified by designated symmetric MAC without non-repudiation";
    let (msg_id, merkle_root, slices) = plan_purb_chunks(text, 0).map_err(|e| e.to_string())?;
    let send_mat = alice
        .derive_send_for_epoch(epoch, DEFAULT_NUM_SLOTS)
        .map_err(|e| e.to_string())?;
    let next_dh = alice.ensure_staged_dh_pub();
    let genuine_purb = seal_purb_chunk(
        &send_mat.purb_key,
        &send_mat.dv_mac_key,
        epoch,
        msg_id,
        0,
        1,
        0,
        next_dh,
        merkle_root,
        &slices[0],
    )
    .map_err(|e| e.to_string())?;

    let forged_text = b"Transcript constructed entirely by recipient using shared recv MAC key";
    let (f_id, f_root, f_slices) = plan_purb_chunks(forged_text, 0).map_err(|e| e.to_string())?;
    let forged_purb = bob
        .forge_incoming_purb_as_recipient(
            epoch,
            DEFAULT_NUM_SLOTS,
            f_id,
            0,
            1,
            0,
            f_root,
            &f_slices[0],
            None,
            false,
        )
        .map_err(|e| e.to_string())?;

    let bob_recv = bob
        .peek_recv_for_epoch(epoch, epoch, DEFAULT_NUM_SLOTS)
        .map_err(|e| e.to_string())?;
    let genuine_verified = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&genuine_purb, &c.purb_key, &c.dv_mac_key, epoch).is_ok());
    let forged_verified = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&forged_purb, &c.purb_key, &c.dv_mac_key, epoch).is_ok());
    let passed = genuine_verified && forged_verified;

    Ok(DeniabilityProofDto {
        passed,
        genuine_verified,
        forged_verified,
        epoch,
        detail: if passed {
            "Both the sender-created PURB and the recipient-forged PURB pass AEAD and designated-verifier MAC verification under the shared symmetric key, so no third party can prove authorship.".to_string()
        } else {
            "Designated-verifier deniability verification failed.".to_string()
        },
    })
}
