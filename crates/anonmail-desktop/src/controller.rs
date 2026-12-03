use crate::rpc::{
    folder_counts_to_map, hex_decode_16, hex_encode, meta_to_summary, parse_quorum_pair_inputs,
    resolve_default_vault_path, AcceptInviteParams, AttachmentInputDto, BurnGateDto,
    BurnMessagesParams, ConfigureNetworkParams, ContactsPayloadDto, CreateInviteParams,
    DeniabilityProofDto, DesktopRpcRequest, DesktopRpcResponse, DraftSavedDto, ErrorDto,
    InitVaultParams, InviteCreatedDto, ListMessagesParams, MessageAttachmentDto, MessageDetailDto,
    MessagesPayloadDto, OverviewDto, QueuedDto, ReadMessageParams, SaveDraftParams,
    ScrubAttachmentParams, ScrubbedAttachmentDto, SendLoopbackDemoDropParams, SendMailParams,
    UnitDto, UnlockVaultParams, UpdateMessagesParams,
};
use crate::runtime::{DesktopDaemonRuntime, NetworkRuntimeConfig};
use anonmail_airlock::{
    ensure_loopback,
    sanitizer::{
        sanitize_filename, scrub_jpeg_metadata, scrub_png_metadata, SanitizedAttachment,
        SanitizedEnvelope,
    },
};
use anonmail_crypto::{
    pq_ratchet::{BilateralRatchet, PendingContactInvite},
    purb::{open_purb_chunk, plan_purb_chunks, seal_purb_chunk},
    DEFAULT_DOMAIN_BITS, DEFAULT_NUM_SLOTS,
};
use anonmail_daemon::{
    clearnet::{fetch_clearnet_beacon, parse_clearnet_recipient},
    quorum_server::{current_unix_ms, epoch_from_unix_ms},
};
use anonmail_vault::{
    ContactState, DeniableVault, DraftMessageInput, KdfPreset, MailFolder, MessageFilter,
    MessageUpdate, SentMessageInput, VaultAttachment, VaultContact, VaultMessageBody,
    DEFAULT_BLOCKS_PER_PARTITION,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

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
        match self.handle_inner(request).await {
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
            DesktopRpcRequest::InitVault(params) => self.init_vault(params).await,
            DesktopRpcRequest::UnlockVault(params) => self.unlock_vault(params).await,
            DesktopRpcRequest::LockVault(_) => self.lock_vault().await,
            DesktopRpcRequest::ConfigureNetwork(params) => self.configure_network(params).await,
            DesktopRpcRequest::ListMessages(params) => self.list_messages(params).await,
            DesktopRpcRequest::ReadMessage(params) => self.read_message(params).await,
            DesktopRpcRequest::UpdateMessages(params) => self.update_messages(params).await,
            DesktopRpcRequest::BurnMessages(params) => self.burn_messages(params).await,
            DesktopRpcRequest::SaveDraft(params) => self.save_draft(params).await,
            DesktopRpcRequest::ScrubAttachmentPreview(params) => {
                Ok(scrub_attachment_preview(params)?)
            }
            DesktopRpcRequest::SendMail(params) => self.send_mail(params).await,
            DesktopRpcRequest::ListContacts(_) => self.list_contacts().await,
            DesktopRpcRequest::CreateInvite(params) => self.create_invite(params).await,
            DesktopRpcRequest::AcceptInvite(params) => self.accept_invite(params).await,
            DesktopRpcRequest::VerifyDeniability(_) => self.verify_deniability().await,
            DesktopRpcRequest::SendLoopbackDemoDrop(params) => {
                self.send_loopback_demo_drop(params).await
            }
        }
    }

    async fn init_vault(&self, params: InitVaultParams) -> Result<DesktopRpcResponse, String> {
        let vault_path_str = expand_tilde(&params.vault_path);
        if vault_path_str.is_empty() {
            return Err("vault_path is required".to_string());
        }
        if params.outer_pass.is_empty() || params.inner_pass.is_empty() {
            return Err("both outer and inner passphrases are required".to_string());
        }
        if params.outer_pass == params.inner_pass {
            return Err("outer decoy and inner real passphrases must differ".to_string());
        }

        let fast_kdf = params.fast_kdf.unwrap_or(false);
        let kdf = if fast_kdf {
            KdfPreset::FastTest
        } else {
            KdfPreset::Production
        };

        let mut guard = self.inner.lock().await;
        if let Some(old_rt) = guard.runtime.take() {
            old_rt.shutdown_and_drop().await;
        }

        let path = PathBuf::from(&vault_path_str);
        let outer = params.outer_pass;
        let inner = params.inner_pass;
        let vault = tokio::task::spawn_blocking(move || -> Result<DeniableVault, String> {
            DeniableVault::init(&path, &outer, &inner, DEFAULT_BLOCKS_PER_PARTITION, kdf)
                .map_err(|e| e.to_string())?;
            DeniableVault::open(&path, &inner, kdf).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("vault initialization task failed: {e}"))??;

        let net_cfg = NetworkRuntimeConfig {
            epoch_ms: if fast_kdf { 2500 } else { 3000 },
            ..NetworkRuntimeConfig::default()
        };
        let rt = DesktopDaemonRuntime::start(vault, vault_path_str, net_cfg).await?;
        guard.runtime = Some(rt);
        Ok(DesktopRpcResponse::Overview(build_overview(&guard)?))
    }

    async fn unlock_vault(&self, params: UnlockVaultParams) -> Result<DesktopRpcResponse, String> {
        let vault_path_str = expand_tilde(&params.vault_path);
        if vault_path_str.is_empty() {
            return Err("vault_path is required".to_string());
        }
        if params.passphrase.is_empty() {
            return Err("passphrase is required".to_string());
        }
        let path = PathBuf::from(&vault_path_str);
        if !path.exists() {
            return Err(format!("vault file not found at {}", path.display()));
        }

        let http_bind = parse_socket_or_default(params.http_bind.as_deref(), "127.0.0.1:0")?;
        let smtp_bind = parse_optional_loopback_default(
            params.smtp_bind.as_deref(),
            Some("127.0.0.1:0".parse().unwrap()),
        )?;
        let imap_bind = parse_optional_loopback_default(
            params.imap_bind.as_deref(),
            Some("127.0.0.1:0".parse().unwrap()),
        )?;
        let quorum_pairs = match params.quorum_pairs {
            Some(ref inputs) if !inputs.is_empty() => parse_quorum_pair_inputs(inputs)?,
            _ => Vec::new(),
        };

        let fast_kdf = params.fast_kdf.unwrap_or(false);
        let kdf = if fast_kdf {
            KdfPreset::FastTest
        } else {
            KdfPreset::Production
        };

        let mut guard = self.inner.lock().await;
        if let Some(old_rt) = guard.runtime.take() {
            old_rt.shutdown_and_drop().await;
        }

        let passphrase = params.passphrase;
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
            .or_else(|| vault.handle_beacon().map(|b| b.handle.clone()))
            .unwrap_or_else(|| "desktop".to_string());

        let epoch_ms = params
            .epoch_ms
            .unwrap_or(if fast_kdf { 2500 } else { 3000 })
            .max(50);

        let net_cfg = NetworkRuntimeConfig {
            handle,
            http_bind,
            public_url: params.public_url.unwrap_or_default().trim().to_string(),
            smtp_bind,
            imap_bind,
            socks5_proxy: None,
            epoch_ms,
            domain_bits: DEFAULT_DOMAIN_BITS,
            quorum_pairs,
        };
        let rt = DesktopDaemonRuntime::start(vault, vault_path_str, net_cfg).await?;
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
        let vault = old_rt.shutdown_and_take_vault().await?;

        match DesktopDaemonRuntime::start(vault, vault_path, next_cfg).await {
            Ok(new_rt) => {
                guard.runtime = Some(new_rt);
                Ok(DesktopRpcResponse::Overview(build_overview(&guard)?))
            }
            Err(e) => Err(format!("failed applying network config: {e}")),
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

        let v = rt
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let res = v.list_messages_filtered(&filter);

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

        let mut v = rt
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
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
            .into_iter()
            .map(|a| MessageAttachmentDto {
                filename: a.filename,
                content_type: a.content_type,
                size_bytes: a.data.len(),
                data_base64: BASE64_STD.encode(&a.data),
            })
            .collect();

        let security_summary = if is_draft {
            "Encrypted locally in active vault partition with XChaCha20-Poly1305.".to_string()
        } else if burned_now {
            "Verified XChaCha20-Poly1305 AEAD, PQ ratchet, and designated-verifier MAC; vault blocks shredded with OS CSPRNG.".to_string()
        } else {
            "Verified XChaCha20-Poly1305 AEAD, PQ ratchet, and designated-verifier MAC; stored encrypted at rest.".to_string()
        };

        Ok(DesktopRpcResponse::MessageDetail(MessageDetailDto {
            meta: summary,
            to_target: read_meta.to_target,
            body_text: body.body_text,
            attachments,
            burned_now,
            security_summary,
        }))
    }

    async fn update_messages(
        &self,
        params: UpdateMessagesParams,
    ) -> Result<DesktopRpcResponse, String> {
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
        let mut v = rt
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;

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
        let mut v = rt
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;

        for id in decoded_ids {
            v.burn_message(&id).map_err(|e| e.to_string())?;
        }
        Ok(DesktopRpcResponse::Unit(UnitDto { ok: true }))
    }

    async fn save_draft(&self, params: SaveDraftParams) -> Result<DesktopRpcResponse, String> {
        let draft_id = match params.draft_id_hex.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) => Some(hex_decode_16(s).ok_or_else(|| "invalid draft_id_hex".to_string())?),
        };
        let attachments = decode_and_scrub_attachments(&params.attachments, false)?;

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let epoch_utc = epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms);

        let mut v = rt
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let saved_id = v
            .save_or_update_draft(DraftMessageInput {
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
            .map_err(|e| e.to_string())?;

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
        let vault_atts = decode_and_scrub_attachments(&params.attachments, true)?;
        let sanitized_atts: Vec<SanitizedAttachment> = vault_atts
            .iter()
            .map(|a| SanitizedAttachment {
                filename: a.filename.clone(),
                content_type: a.content_type.clone(),
                data: a.data.clone(),
            })
            .collect();

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let cur_epoch = epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms);

        let env = SanitizedEnvelope {
            subject: params.subject.clone(),
            body_text: params.body_text.clone(),
            attachments: sanitized_atts,
            coarse_epoch_utc: cur_epoch,
            burn_after_read: params.burn_after_read,
        };

        let (msg_id, chunks, resolved_petname) = rt.queue_outbound_mail(to_trimmed, env).await?;

        let mut v = rt
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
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

    async fn create_invite(
        &self,
        params: CreateInviteParams,
    ) -> Result<DesktopRpcResponse, String> {
        let petname = params.petname.trim().to_string();
        if petname.is_empty() {
            return Err("petname is required".to_string());
        }

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;

        let hints: Vec<String> = rt
            .shared
            .quorum_pairs
            .iter()
            .map(|q| format!("{},{}", q.peer0_addr, q.peer1_addr))
            .collect();
        let (pending, uri) =
            PendingContactInvite::generate(hints.clone()).map_err(|e| e.to_string())?;
        let now_ep = epoch_from_unix_ms(current_unix_ms(), rt.shared.epoch_ms);

        let mut v = rt
            .shared
            .vault
            .lock()
            .map_err(|_| "vault lock poisoned".to_string())?;
        v.upsert_contact(VaultContact {
            petname: petname.clone(),
            state: ContactState::PendingIntro(pending),
            quorum_hints: hints,
            created_epoch: now_ep,
            last_sync_epoch: now_ep,
        })
        .map_err(|e| e.to_string())?;

        Ok(DesktopRpcResponse::InviteCreated(InviteCreatedDto {
            petname,
            uri,
        }))
    }

    async fn accept_invite(
        &self,
        params: AcceptInviteParams,
    ) -> Result<DesktopRpcResponse, String> {
        let petname = params.petname.trim().to_string();
        let uri_or_url = params.uri_or_url.trim().to_string();
        if petname.is_empty() || uri_or_url.is_empty() {
            return Err("petname and invite URI or URL are required".to_string());
        }

        let (socks5_proxy, sender_alias) = {
            let guard = self.inner.lock().await;
            let rt = guard
                .runtime
                .as_ref()
                .ok_or_else(|| "vault is locked".to_string())?;
            let alias = rt
                .shared
                .vault
                .lock()
                .ok()
                .and_then(|v| v.handle_beacon().map(|b| b.handle.clone()))
                .unwrap_or_else(|| "desktop".to_string());
            (rt.shared.socks5_proxy, alias)
        };

        let maybe_parsed = parse_clearnet_recipient(&uri_or_url);
        let is_clearnet = maybe_parsed.is_some();
        let resolved_uri = if let Some(parsed) = maybe_parsed {
            let beacon = fetch_clearnet_beacon(&parsed.beacon_url, socks5_proxy)
                .await
                .map_err(|e| format!("clearnet beacon lookup failed: {e}"))?;
            beacon.invite_uri
        } else {
            uri_or_url
        };

        PendingContactInvite::parse_invite_uri(&resolved_uri).map_err(|e| e.to_string())?;

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let alias = if is_clearnet {
            sender_alias
        } else {
            String::new()
        };
        rt.queue_intro(petname, resolved_uri, alias);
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

        let guard = self.inner.lock().await;
        let rt = guard
            .runtime
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let (msg_id_hex, chunks) = rt
            .send_loopback_demo_drop(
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
            epoch_ms: 3000,
            last_sealed_epoch: None,
            real_ticks: 0,
            chaff_ticks: 0,
            queued_outbound_chunks: 0,
            quorum_pair_count: 0,
            contact_count: 0,
            inbox_unread_count: 0,
            clearnet_url: None,
            email_alias: None,
            beacon_url: None,
            pq_fingerprint: None,
            smtp_addr: None,
            imap_addr: None,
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

fn parse_socket_or_default(raw: Option<&str>, default_addr: &str) -> Result<SocketAddr, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(addr) => addr
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid socket address '{addr}': {e}")),
        None => default_addr
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid default address '{default_addr}': {e}")),
    }
}

fn parse_optional_loopback_default(
    raw: Option<&str>,
    default_addr: Option<SocketAddr>,
) -> Result<Option<SocketAddr>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(addr_str) => {
            let addr = addr_str
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid socket address '{addr_str}': {e}"))?;
            ensure_loopback(addr).map_err(|e| e.to_string())?;
            Ok(Some(addr))
        }
        None => Ok(default_addr),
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
        if !trimmed.is_empty() {
            next.http_bind = trimmed
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid http_bind '{trimmed}': {e}"))?;
        }
    }
    if let Some(pub_url) = params.public_url {
        next.public_url = pub_url.trim().to_string();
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
    if let Some(socks_raw) = params.socks5_proxy {
        let trimmed = socks_raw.trim();
        if trimmed.is_empty() {
            next.socks5_proxy = None;
        } else {
            let addr = trimmed
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid socks5_proxy '{trimmed}': {e}"))?;
            next.socks5_proxy = Some(addr);
        }
    }
    if let Some(ep_ms) = params.epoch_ms {
        next.epoch_ms = ep_ms.max(50);
    }
    if let Some(pairs) = params.quorum_pairs {
        next.quorum_pairs = parse_quorum_pair_inputs(&pairs)?;
    }
    Ok(next)
}

fn scrub_attachment_bytes(filename: &str, content_type: &str, raw: &[u8]) -> (String, Vec<u8>) {
    let clean_name = sanitize_filename(Some(filename), 1);
    let cleaned = if content_type.eq_ignore_ascii_case("image/jpeg")
        || content_type.eq_ignore_ascii_case("image/jpg")
        || raw.starts_with(&[0xFF, 0xD8])
    {
        scrub_jpeg_metadata(raw)
    } else if content_type.eq_ignore_ascii_case("image/png")
        || raw.starts_with(b"\x89PNG\r\n\x1a\n")
    {
        scrub_png_metadata(raw)
    } else {
        raw.to_vec()
    };
    (clean_name, cleaned)
}

fn scrub_attachment_preview(params: ScrubAttachmentParams) -> Result<DesktopRpcResponse, String> {
    let raw = BASE64_STD
        .decode(params.data_base64.trim())
        .map_err(|e| format!("invalid attachment base64: {e}"))?;
    let original_bytes = raw.len();
    let (clean_name, cleaned) =
        scrub_attachment_bytes(&params.filename, &params.content_type, &raw);
    let cleaned_bytes = cleaned.len();
    let metadata_stripped = cleaned != raw;

    Ok(DesktopRpcResponse::ScrubbedAttachment(
        ScrubbedAttachmentDto {
            filename: clean_name,
            content_type: params.content_type,
            data_base64: BASE64_STD.encode(&cleaned),
            original_bytes,
            cleaned_bytes,
            metadata_stripped,
        },
    ))
}

fn decode_and_scrub_attachments(
    inputs: &[AttachmentInputDto],
    scrub: bool,
) -> Result<Vec<VaultAttachment>, String> {
    let mut out = Vec::with_capacity(inputs.len());
    for (idx, att) in inputs.iter().enumerate() {
        let raw = BASE64_STD
            .decode(att.data_base64.trim())
            .map_err(|e| format!("invalid attachment '{}' base64: {e}", att.filename))?;
        let (clean_name, data) = if scrub {
            scrub_attachment_bytes(&att.filename, &att.content_type, &raw)
        } else {
            (sanitize_filename(Some(&att.filename), idx + 1), raw)
        };
        let content_type = if att.content_type.trim().is_empty() {
            "application/octet-stream".to_string()
        } else {
            att.content_type.trim().to_string()
        };
        out.push(VaultAttachment {
            filename: clean_name,
            content_type,
            data,
        });
    }
    Ok(out)
}

fn run_verify_deniability(epoch: u64) -> Result<DeniabilityProofDto, String> {
    let base_epoch = epoch.saturating_sub(1);
    let (pending, uri) =
        PendingContactInvite::generate(vec!["127.0.0.1:7100".into()]).map_err(|e| e.to_string())?;
    let accepted = BilateralRatchet::accept_invite(&uri, base_epoch, DEFAULT_NUM_SLOTS)
        .map_err(|e| e.to_string())?;
    let mut bob = accepted.ratchet;
    let mut alice = pending
        .complete_from_intro_purb(&accepted.intro_purb, base_epoch, DEFAULT_NUM_SLOTS)
        .map_err(|e| e.to_string())?;

    let text = b"Message verified by designated symmetric MAC without non-repudiation";
    let (msg_id, merkle_root, slices) = plan_purb_chunks(text).map_err(|e| e.to_string())?;
    let send_mat = alice
        .derive_send_for_epoch(epoch, DEFAULT_NUM_SLOTS)
        .map_err(|e| e.to_string())?;
    let next_dh = alice.ensure_staged_dh_pub();
    let genuine_purb = seal_purb_chunk(
        &send_mat.purb_key,
        &send_mat.dv_mac_key,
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
    let (f_id, f_root, f_slices) = plan_purb_chunks(forged_text).map_err(|e| e.to_string())?;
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
        )
        .map_err(|e| e.to_string())?;

    let bob_recv = bob
        .peek_recv_for_epoch(epoch, epoch, DEFAULT_NUM_SLOTS)
        .map_err(|e| e.to_string())?;
    let genuine_verified = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&genuine_purb, &c.purb_key, &c.dv_mac_key).is_ok());
    let forged_verified = bob_recv
        .iter()
        .any(|c| open_purb_chunk(&forged_purb, &c.purb_key, &c.dv_mac_key).is_ok());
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
