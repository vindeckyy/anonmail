import type {
  ContactDto,
  DesktopRpcRequest,
  DesktopRpcResponse,
  MailFolder,
  MessageAttachmentDto,
  MessageSummaryDto,
  OverviewDto,
  QuarantinedIntroDto,
  RpcTransport
} from "../types/rpc";

interface StoredMessage {
  meta: MessageSummaryDto;
  to_target: string;
  body_text: string;
  attachments: MessageAttachmentDto[];
  security_summary: string;
}

interface PartitionState {
  messages: StoredMessage[];
  contacts: ContactDto[];
  quarantined: QuarantinedIntroDto[];
}

export interface MockBackendOptions {
  preInitialized?: boolean;
  quorumCollocated?: boolean;
  seedInnerMessages?: StoredMessage[];
  seedInnerContacts?: ContactDto[];
  seedQuarantinedIntros?: QuarantinedIntroDto[];
}

export function createMockRpcBackend(options: MockBackendOptions = {}): {
  transport: RpcTransport;
  calls: DesktopRpcRequest[];
  forceBackendLock: () => void;
  pushQuarantinedIntro: (intro: QuarantinedIntroDto) => void;
} {
  let initialized = options.preInitialized ?? false;
  let outerPass = "primary-pass";
  let innerPass = "real-pass";
  let vaultPath = "/tmp/test-anonmail.vault";
  let unlocked = false;
  let activeVolume: "inner" | "outer" | null = null;
  let epochNow = 59_000_042;
  let epochMs = 30_000;
  let realTicks = 4;
  let chaffTicks = 12;
  let queuedChunks = 0;
  const quorumCollocated = options.quorumCollocated ?? true;
  let handleName: string | null = "alice";
  let publicUrl: string | null = null;
  let smtpAddr: string | null = null;
  let smtpAuthToken: string | null = null;
  let imapAddr: string | null = null;
  let imapAuthToken: string | null = null;
  let socks5Proxy: string | null = null;
  let idSeq = 100;

  const partitions: Record<"inner" | "outer", PartitionState> = {
    inner: {
      messages: options.seedInnerMessages ? [...options.seedInnerMessages] : [],
      contacts: options.seedInnerContacts ? [...options.seedInnerContacts] : [],
      quarantined: options.seedQuarantinedIntros ? [...options.seedQuarantinedIntros] : []
    },
    outer: {
      messages: [],
      contacts: [],
      quarantined: []
    }
  };

  function currentPartition(): PartitionState {
    return activeVolume === "outer" ? partitions.outer : partitions.inner;
  }

  function buildOverview(): OverviewDto {
    const part = currentPartition();
    const unread = unlocked
      ? part.messages.filter((m) => m.meta.folder === "inbox" && !m.meta.read).length
      : 0;
    return {
      unlocked,
      vault_path: vaultPath,
      default_vault_path: "/tmp/anonmail.vault",
      active_partition: unlocked ? "Unlocked Vault" : null,
      daemon_running: unlocked,
      epoch_now: epochNow,
      epoch_ms: epochMs,
      last_sealed_epoch: unlocked ? epochNow - 1 : null,
      real_ticks: realTicks,
      chaff_ticks: chaffTicks,
      queued_outbound_chunks: queuedChunks,
      quorum_pair_count: unlocked ? 1 : 0,
      quorum_collocated: unlocked ? quorumCollocated : false,
      quorum_collocation_warning:
        unlocked && quorumCollocated
          ? "Security warning: Quorum Peer 0 and Peer 1 are collocated on the same host or process. A single host compromise exposes both VDPF/PIR shares and removes 2-server metadata privacy. Configure independent remote quorum peer hosts for production use."
          : null,
      contact_count: unlocked ? part.contacts.length : 0,
      quarantined_intro_count: unlocked ? part.quarantined.length : 0,
      inbox_unread_count: unread,
      clearnet_url: unlocked && handleName ? publicUrl : null,
      email_alias: unlocked && handleName && publicUrl ? `${handleName}@127.0.0.1:8080` : null,
      beacon_url:
        unlocked && handleName && publicUrl
          ? `http://127.0.0.1:8080/.well-known/nmep/${handleName}`
          : null,
      pq_fingerprint: unlocked ? "nmep-fp-9f4a21c8e0b3" : null,
      smtp_addr: unlocked ? smtpAddr : null,
      smtp_auth_token: unlocked ? smtpAuthToken : null,
      imap_addr: unlocked ? imapAddr : null,
      imap_auth_token: unlocked ? imapAuthToken : null,
      socks5_proxy: unlocked ? socks5Proxy : null
    };
  }

  const calls: DesktopRpcRequest[] = [];

  const transport: RpcTransport = async (request): Promise<DesktopRpcResponse> => {
    calls.push(request);

    switch (request.method) {
      case "get_overview":
        return { kind: "overview", data: buildOverview() };

      case "init_vault": {
        const { vault_path, outer_pass, inner_pass } = request.params;
        if (!outer_pass || !inner_pass || outer_pass === inner_pass) {
          return {
            kind: "error",
            data: { message: "Primary and secondary passphrases must differ." }
          };
        }
        initialized = true;
        vaultPath = vault_path;
        outerPass = outer_pass;
        innerPass = inner_pass;
        unlocked = true;
        activeVolume = "inner";
        return { kind: "overview", data: buildOverview() };
      }

      case "unlock_vault": {
        if (!initialized) {
          return { kind: "error", data: { message: "Vault file not found." } };
        }
        const {
          vault_path,
          passphrase,
          handle,
          public_url,
          smtp_bind,
          imap_bind,
          socks5_proxy,
          epoch_ms
        } = request.params;
        vaultPath = vault_path;
        if (passphrase === innerPass) {
          unlocked = true;
          activeVolume = "inner";
        } else if (passphrase === outerPass) {
          unlocked = true;
          activeVolume = "outer";
        } else {
          return { kind: "error", data: { message: "Invalid passphrase for vault." } };
        }
        if (handle) handleName = handle;
        if (public_url) publicUrl = public_url;
        if (smtp_bind) {
          smtpAddr = smtp_bind;
          smtpAuthToken = "mock-smtp-session-token-0123456789abcdef";
        }
        if (imap_bind) {
          imapAddr = imap_bind;
          imapAuthToken = "mock-imap-session-token-0123456789abcdef";
        }
        if (socks5_proxy !== undefined) {
          socks5Proxy = socks5_proxy && socks5_proxy.trim() ? socks5_proxy.trim() : null;
        }
        if (epoch_ms) epochMs = epoch_ms;
        return { kind: "overview", data: buildOverview() };
      }

      case "lock_vault":
        unlocked = false;
        activeVolume = null;
        queuedChunks = 0;
        socks5Proxy = null;
        return { kind: "overview", data: buildOverview() };

      case "configure_network": {
        const { handle, public_url, smtp_bind, imap_bind, socks5_proxy, epoch_ms } = request.params;
        if (handle) {
          handleName = handle;
          if (!public_url) {
            publicUrl = `http://127.0.0.1:8080/u/${handle}`;
          }
        }
        if (public_url) publicUrl = public_url;
        if (smtp_bind !== undefined) {
          if (smtp_bind.trim() === "") {
            smtpAddr = null;
            smtpAuthToken = null;
          } else {
            smtpAddr = smtp_bind;
            smtpAuthToken = "mock-smtp-session-token-0123456789abcdef";
          }
        }
        if (imap_bind !== undefined) {
          if (imap_bind.trim() === "") {
            imapAddr = null;
            imapAuthToken = null;
          } else {
            imapAddr = imap_bind;
            imapAuthToken = "mock-imap-session-token-0123456789abcdef";
          }
        }
        if (socks5_proxy !== undefined) {
          socks5Proxy = socks5_proxy && socks5_proxy.trim() ? socks5_proxy.trim() : null;
        }
        if (epoch_ms) epochMs = epoch_ms;
        return { kind: "overview", data: buildOverview() };
      }

      case "list_messages": {
        if (!unlocked) {
          return { kind: "error", data: { message: "Vault is locked." } };
        }
        const all = currentPartition().messages;
        const folderCounts: Record<string, number> = {
          inbox: 0,
          sent: 0,
          drafts: 0,
          archive: 0,
          trash: 0
        };
        const labelSet = new Set<string>();
        for (const item of all) {
          folderCounts[item.meta.folder] = (folderCounts[item.meta.folder] ?? 0) + 1;
          for (const lbl of item.meta.labels) {
            labelSet.add(lbl);
          }
        }

        const p = request.params;
        const filtered = all
          .filter((item) => {
            const m = item.meta;
            if (p.folder && m.folder !== p.folder) return false;
            if (p.label && !m.labels.includes(p.label)) return false;
            if (p.starred_only && !m.starred) return false;
            if (p.unread_only && m.read) return false;
            if (p.burn_only && !m.burn_after_read) return false;
            if (p.has_attachment && !m.has_attachments) return false;
            if (p.query) {
              const q = p.query.toLowerCase();
              const hay = `${m.petname} ${m.subject} ${m.snippet} ${item.body_text}`.toLowerCase();
              if (!hay.includes(q)) return false;
            }
            return true;
          })
          .map((item) => item.meta);

        return {
          kind: "messages",
          data: {
            messages: filtered,
            folder_counts: folderCounts,
            labels: Array.from(labelSet).sort()
          }
        };
      }

      case "read_message": {
        const part = currentPartition();
        const idx = part.messages.findIndex((m) => m.meta.id_hex === request.params.id_hex);
        if (idx < 0) {
          return { kind: "error", data: { message: "Message not found in vault." } };
        }
        const entry = part.messages[idx];
        if (entry.meta.burn_after_read && !request.params.confirm_burn) {
          return { kind: "burn_gate_required", data: { meta: entry.meta } };
        }
        entry.meta = { ...entry.meta, read: true };
        const burnedNow = entry.meta.burn_after_read;
        if (burnedNow) {
          part.messages.splice(idx, 1);
        }
        return {
          kind: "message_detail",
          data: {
            meta: entry.meta,
            to_target: entry.to_target,
            body_text: entry.body_text,
            attachments: entry.attachments,
            burned_now: burnedNow,
            security_summary: entry.security_summary
          }
        };
      }

      case "update_messages": {
        const part = currentPartition();
        const idSet = new Set(request.params.ids);
        for (const item of part.messages) {
          if (!idSet.has(item.meta.id_hex)) continue;
          if (request.params.folder !== undefined) {
            item.meta = { ...item.meta, folder: request.params.folder };
          }
          if (request.params.starred !== undefined) {
            item.meta = { ...item.meta, starred: request.params.starred };
          }
          if (request.params.read !== undefined) {
            item.meta = { ...item.meta, read: request.params.read };
          }
          if (request.params.labels !== undefined) {
            item.meta = { ...item.meta, labels: [...request.params.labels] };
          }
        }
        return { kind: "unit", data: { ok: true } };
      }

      case "burn_messages": {
        const part = currentPartition();
        const idSet = new Set(request.params.ids);
        part.messages = part.messages.filter((m) => !idSet.has(m.meta.id_hex));
        return { kind: "unit", data: { ok: true } };
      }

      case "save_draft": {
        const part = currentPartition();
        const idHex = request.params.draft_id_hex || `draft_${++idSeq}`;
        const existingIdx = part.messages.findIndex((m) => m.meta.id_hex === idHex);
        const mappedAtts: MessageAttachmentDto[] = request.params.attachments.map((att) => ({
          filename: att.filename,
          content_type: att.content_type,
          size_bytes: Math.ceil((att.data_base64.length * 3) / 4),
          data_base64: att.data_base64,
          sanitized: att.content_type === "image/jpeg" || att.content_type === "image/png"
        }));
        const entry: StoredMessage = {
          meta: {
            id_hex: idHex,
            petname: request.params.to || "Draft recipient",
            direction: "outbound",
            folder: "drafts",
            subject: request.params.subject || "(No subject)",
            snippet: request.params.body_text.slice(0, 80),
            epoch_utc: epochNow,
            burn_after_read: request.params.burn_after_read,
            read: true,
            starred: false,
            has_attachments: mappedAtts.length > 0,
            labels: []
          },
          to_target: request.params.to,
          body_text: request.params.body_text,
          attachments: mappedAtts,
          security_summary: "Encrypted local draft"
        };
        if (existingIdx >= 0) {
          part.messages[existingIdx] = entry;
        } else {
          part.messages.unshift(entry);
        }
        return { kind: "draft_saved", data: { id_hex: idHex } };
      }

      case "scrub_attachment_preview": {
        const ct = request.params.content_type.toLowerCase();
        const isScrubbable = ct === "image/jpeg" || ct === "image/png" || ct === "text/plain";
        const rawBytes = Math.max(12, Math.floor((request.params.data_base64.length * 3) / 4));
        const cleanedBytes = isScrubbable ? Math.max(8, rawBytes - 24) : rawBytes;
        return {
          kind: "scrubbed_attachment",
          data: {
            filename: request.params.filename,
            content_type: request.params.content_type,
            data_base64: request.params.data_base64,
            original_bytes: isScrubbable ? rawBytes + 24 : rawBytes,
            cleaned_bytes: cleanedBytes,
            metadata_stripped: isScrubbable,
            sanitized: isScrubbable
          }
        };
      }

      case "send_mail": {
        const part = currentPartition();
        if (request.params.draft_id_hex) {
          part.messages = part.messages.filter((m) => m.meta.id_hex !== request.params.draft_id_hex);
        }
        const msgId = `sent_${++idSeq}`;
        const mappedAtts: MessageAttachmentDto[] = request.params.attachments.map((att) => ({
          filename: att.filename,
          content_type: att.content_type,
          size_bytes: Math.ceil((att.data_base64.length * 3) / 4),
          data_base64: att.data_base64,
          sanitized: att.content_type === "image/jpeg" || att.content_type === "image/png"
        }));
        part.messages.unshift({
          meta: {
            id_hex: msgId,
            petname: request.params.to,
            direction: "outbound",
            folder: "sent",
            subject: request.params.subject,
            snippet: request.params.body_text.slice(0, 80),
            epoch_utc: epochNow,
            burn_after_read: request.params.burn_after_read,
            read: true,
            starred: false,
            has_attachments: mappedAtts.length > 0,
            labels: []
          },
          to_target: request.params.to,
          body_text: request.params.body_text,
          attachments: mappedAtts,
          security_summary: "Queued X25519 + ML-KEM-768 PURB with dv_mac"
        });
        queuedChunks += 1;
        realTicks += 1;
        return { kind: "queued", data: { msg_id_hex: msgId, chunks: 1 } };
      }

      case "list_contacts":
        return { kind: "contacts", data: { contacts: [...currentPartition().contacts] } };

      case "remove_contact": {
        const part = currentPartition();
        const before = part.contacts.length;
        part.contacts = part.contacts.filter((c) => c.petname !== request.params.petname);
        if (part.contacts.length === before) {
          return { kind: "error", data: { message: `Contact '${request.params.petname}' not found.` } };
        }
        return { kind: "unit", data: { ok: true } };
      }

      case "rename_contact": {
        const part = currentPartition();
        const from = request.params.from.trim();
        const to = request.params.to.trim();
        if (!to) {
          return { kind: "error", data: { message: "Target petname is required." } };
        }
        const existing = part.contacts.find((c) => c.petname === from);
        if (!existing) {
          return { kind: "error", data: { message: `Contact '${from}' not found.` } };
        }
        if (part.contacts.some((c) => c.petname === to)) {
          return { kind: "error", data: { message: `Contact '${to}' already exists.` } };
        }
        existing.petname = to;
        return { kind: "unit", data: { ok: true } };
      }

      case "list_quarantined_intros":
        return {
          kind: "quarantined_intros",
          data: { intros: [...currentPartition().quarantined] }
        };

      case "approve_quarantined_intro": {
        const part = currentPartition();
        const idx = part.quarantined.findIndex(
          (i) => i.intro_id_hex === request.params.intro_id_hex
        );
        if (idx < 0) {
          return { kind: "error", data: { message: "Quarantined intro not found." } };
        }
        const [entry] = part.quarantined.splice(idx, 1);
        const petname = request.params.override_petname || entry.sender_alias;
        part.contacts.push({
          petname,
          status: "ACTIVE",
          quorum_hints: [],
          created_epoch: entry.received_epoch,
          last_sync_epoch: entry.received_epoch,
          fingerprint: entry.fingerprint
        });
        return {
          kind: "approved_contact",
          data: { petname, fingerprint: entry.fingerprint }
        };
      }

      case "reject_quarantined_intro": {
        const part = currentPartition();
        part.quarantined = part.quarantined.filter(
          (i) => i.intro_id_hex !== request.params.intro_id_hex
        );
        return { kind: "unit", data: { ok: true } };
      }

      case "create_invite": {
        const petname = request.params.petname;
        const authenticated = request.params.authenticated ?? true;
        currentPartition().contacts.push({
          petname,
          status: "PendingIntro",
          quorum_hints: ["http://127.0.0.1:9000+http://127.0.0.1:9001"],
          created_epoch: epochNow,
          last_sync_epoch: epochNow,
          fingerprint: `fp-${petname}-pending`
        });
        return {
          kind: "invite_created",
          data: {
            petname,
            uri: `nmep1:invite-${petname}-pqbundle`,
            auth_token_hex: authenticated ? "a1b2c3d4".repeat(8) : null
          }
        };
      }

      case "accept_invite": {
        currentPartition().contacts.push({
          petname: request.params.petname,
          status: "Active",
          quorum_hints: ["http://127.0.0.1:9000+http://127.0.0.1:9001"],
          created_epoch: epochNow,
          last_sync_epoch: epochNow,
          fingerprint: `fp-${request.params.petname}-active`
        });
        return { kind: "unit", data: { ok: true } };
      }

      case "verify_deniability":
        return {
          kind: "deniability_proof",
          data: {
            passed: true,
            genuine_verified: true,
            forged_verified: true,
            epoch: epochNow,
            detail: "forge_incoming_purb_as_recipient matched dv_mac and ciphertext structure."
          }
        };

      case "send_loopback_demo_drop": {
        const msgId = `loopback_${++idSeq}`;
        epochNow += 1;
        currentPartition().messages.unshift({
          meta: {
            id_hex: msgId,
            petname: request.params.sender_alias,
            direction: "inbound",
            folder: "inbox",
            subject: request.params.subject,
            snippet: request.params.body_text.slice(0, 80),
            epoch_utc: epochNow,
            burn_after_read: request.params.burn_after_read,
            read: false,
            starred: false,
            has_attachments: false,
            labels: []
          },
          to_target: "alice",
          body_text: request.params.body_text,
          attachments: [],
          security_summary: "Verified X25519 + ML-KEM-768 loopback VDPF+PIR delivery"
        });
        return { kind: "queued", data: { msg_id_hex: msgId, chunks: 1 } };
      }
    }
  };

  return {
    transport,
    calls,
    forceBackendLock: () => {
      unlocked = false;
      activeVolume = null;
    },
    pushQuarantinedIntro: (intro: QuarantinedIntroDto) => {
      currentPartition().quarantined.push(intro);
    }
  };
}

export function makeSeededMessage(
  idHex: string,
  overrides: Partial<MessageSummaryDto> = {},
  bodyText = "Decrypted message content",
  attachments: MessageAttachmentDto[] = []
): StoredMessage {
  const folder: MailFolder = overrides.folder ?? "inbox";
  return {
    meta: {
      id_hex: idHex,
      petname: overrides.petname ?? "bob",
      direction: overrides.direction ?? "inbound",
      folder,
      subject: overrides.subject ?? `Subject ${idHex}`,
      snippet: overrides.snippet ?? bodyText.slice(0, 60),
      epoch_utc: overrides.epoch_utc ?? 59_000_040,
      burn_after_read: overrides.burn_after_read ?? false,
      read: overrides.read ?? false,
      starred: overrides.starred ?? false,
      has_attachments: overrides.has_attachments ?? attachments.length > 0,
      labels: overrides.labels ?? []
    },
    to_target: "alice",
    body_text: bodyText,
    attachments,
    security_summary: "Verified bilateral ratchet dv_mac"
  };
}
