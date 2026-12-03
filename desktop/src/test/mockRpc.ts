import type {
  ContactDto,
  DesktopRpcRequest,
  DesktopRpcResponse,
  MailFolder,
  MessageAttachmentDto,
  MessageSummaryDto,
  OverviewDto,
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
}

export interface MockBackendOptions {
  preInitialized?: boolean;
  seedInnerMessages?: StoredMessage[];
  seedInnerContacts?: ContactDto[];
}

export function createMockRpcBackend(options: MockBackendOptions = {}): {
  transport: RpcTransport;
  calls: DesktopRpcRequest[];
} {
  let initialized = options.preInitialized ?? false;
  let outerPass = "decoy-pass";
  let innerPass = "real-pass";
  let vaultPath = "/tmp/test-anonmail.vault";
  let unlocked = false;
  let activePartition: "Inner (Real)" | "Outer (Decoy)" | null = null;
  let epochNow = 1042;
  let epochMs = 3000;
  let realTicks = 4;
  let chaffTicks = 12;
  let queuedChunks = 0;
  let handleName: string | null = "alice";
  let publicUrl: string | null = "http://127.0.0.1:8080/u/alice";
  let smtpAddr: string | null = "127.0.0.1:2525";
  let imapAddr: string | null = "127.0.0.1:1143";
  let idSeq = 100;

  const partitions: Record<"inner" | "outer", PartitionState> = {
    inner: {
      messages: options.seedInnerMessages ? [...options.seedInnerMessages] : [],
      contacts: options.seedInnerContacts ? [...options.seedInnerContacts] : []
    },
    outer: {
      messages: [],
      contacts: []
    }
  };

  function currentPartition(): PartitionState {
    return activePartition === "Outer (Decoy)" ? partitions.outer : partitions.inner;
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
      active_partition: activePartition,
      daemon_running: unlocked,
      epoch_now: epochNow,
      epoch_ms: epochMs,
      last_sealed_epoch: unlocked ? epochNow - 1 : null,
      real_ticks: realTicks,
      chaff_ticks: chaffTicks,
      queued_outbound_chunks: queuedChunks,
      quorum_pair_count: unlocked ? 1 : 0,
      contact_count: unlocked ? part.contacts.length : 0,
      inbox_unread_count: unread,
      clearnet_url: unlocked && handleName ? publicUrl : null,
      email_alias: unlocked && handleName ? `${handleName}@127.0.0.1:8080` : null,
      beacon_url:
        unlocked && handleName ? `http://127.0.0.1:8080/.well-known/nmep/${handleName}` : null,
      pq_fingerprint: unlocked ? "nmep-fp-9f4a21c8e0b3" : null,
      smtp_addr: unlocked ? smtpAddr : null,
      imap_addr: unlocked ? imapAddr : null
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
            data: { message: "Outer and inner passphrases must differ." }
          };
        }
        initialized = true;
        vaultPath = vault_path;
        outerPass = outer_pass;
        innerPass = inner_pass;
        unlocked = true;
        activePartition = "Inner (Real)";
        return { kind: "overview", data: buildOverview() };
      }

      case "unlock_vault": {
        if (!initialized) {
          return { kind: "error", data: { message: "Vault file not found." } };
        }
        const { vault_path, passphrase, handle, public_url, smtp_bind, imap_bind, epoch_ms } =
          request.params;
        vaultPath = vault_path;
        if (passphrase === innerPass) {
          unlocked = true;
          activePartition = "Inner (Real)";
        } else if (passphrase === outerPass) {
          unlocked = true;
          activePartition = "Outer (Decoy)";
        } else {
          return { kind: "error", data: { message: "Invalid passphrase for vault." } };
        }
        if (handle) handleName = handle;
        if (public_url) publicUrl = public_url;
        if (smtp_bind) smtpAddr = smtp_bind;
        if (imap_bind) imapAddr = imap_bind;
        if (epoch_ms) epochMs = epoch_ms;
        return { kind: "overview", data: buildOverview() };
      }

      case "lock_vault":
        unlocked = false;
        activePartition = null;
        return { kind: "overview", data: buildOverview() };

      case "configure_network": {
        const { handle, public_url, smtp_bind, imap_bind, epoch_ms } = request.params;
        if (handle) {
          handleName = handle;
          if (!public_url) {
            publicUrl = `http://127.0.0.1:8080/u/${handle}`;
          }
        }
        if (public_url) publicUrl = public_url;
        if (smtp_bind) smtpAddr = smtp_bind;
        if (imap_bind) imapAddr = imap_bind;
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
          return { kind: "error", data: { message: "Message not found in partition." } };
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
          data_base64: att.data_base64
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
        const rawBytes = Math.max(12, Math.floor((request.params.data_base64.length * 3) / 4));
        const cleanedBytes = Math.max(8, rawBytes - 24);
        return {
          kind: "scrubbed_attachment",
          data: {
            filename: request.params.filename,
            content_type: request.params.content_type,
            data_base64: request.params.data_base64,
            original_bytes: rawBytes + 24,
            cleaned_bytes: cleanedBytes,
            metadata_stripped: true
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
          data_base64: att.data_base64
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

      case "create_invite": {
        const petname = request.params.petname;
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
          data: { petname, uri: `nmep1:invite-${petname}-pqbundle` }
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

  return { transport, calls };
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
      epoch_utc: overrides.epoch_utc ?? 1040,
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
