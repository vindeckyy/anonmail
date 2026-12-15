import { invoke } from "@tauri-apps/api/core";

export type MailFolder = "inbox" | "sent" | "drafts" | "archive" | "trash";
export type MessageDirection = "inbound" | "outbound";

export interface OverviewDto {
  unlocked: boolean;
  vault_path: string;
  default_vault_path: string;
  active_partition: string | null;
  daemon_running: boolean;
  epoch_now: number;
  epoch_ms: number;
  last_sealed_epoch: number | null;
  real_ticks: number;
  chaff_ticks: number;
  queued_outbound_chunks: number;
  quorum_pair_count: number;
  quorum_collocated: boolean;
  quorum_collocation_warning: string | null;
  contact_count: number;
  quarantined_intro_count: number;
  inbox_unread_count: number;
  clearnet_url: string | null;
  email_alias: string | null;
  beacon_url: string | null;
  pq_fingerprint: string | null;
  smtp_addr: string | null;
  smtp_auth_token: string | null;
  imap_addr: string | null;
  imap_auth_token: string | null;
  socks5_proxy: string | null;
}

export interface MessageSummaryDto {
  id_hex: string;
  petname: string;
  direction: MessageDirection;
  folder: MailFolder;
  subject: string;
  snippet: string;
  epoch_utc: number;
  burn_after_read: boolean;
  read: boolean;
  starred: boolean;
  has_attachments: boolean;
  labels: string[];
}

export interface MessagesPayloadDto {
  messages: MessageSummaryDto[];
  folder_counts: Record<string, number>;
  labels: string[];
}

export interface MessageAttachmentDto {
  filename: string;
  content_type: string;
  size_bytes: number;
  data_base64: string;
  sanitized: boolean;
}

export interface MessageDetailDto {
  meta: MessageSummaryDto;
  to_target: string;
  body_text: string;
  attachments: MessageAttachmentDto[];
  burned_now: boolean;
  security_summary: string;
}

export interface AttachmentInputDto {
  filename: string;
  content_type: string;
  data_base64: string;
}

export interface ScrubbedAttachmentDto {
  filename: string;
  content_type: string;
  data_base64: string;
  original_bytes: number;
  cleaned_bytes: number;
  metadata_stripped: boolean;
  sanitized: boolean;
}

export interface QueuedDto {
  msg_id_hex: string;
  chunks: number;
}

export interface ContactDto {
  petname: string;
  status: string;
  quorum_hints: string[];
  created_epoch: number;
  last_sync_epoch: number;
  fingerprint: string;
}

export interface QuarantinedIntroDto {
  intro_id_hex: string;
  sender_alias: string;
  fingerprint: string;
  received_epoch: number;
}

export interface ApprovedContactDto {
  petname: string;
  fingerprint: string;
}

export interface InviteCreatedDto {
  petname: string;
  uri: string;
  auth_token_hex?: string | null;
}

export interface DeniabilityProofDto {
  passed: boolean;
  genuine_verified: boolean;
  forged_verified: boolean;
  epoch: number;
  detail: string;
}

export type DesktopRpcRequest =
  | { method: "get_overview"; params: Record<string, never> }
  | {
      method: "init_vault";
      params: {
        vault_path: string;
        outer_pass: string;
        inner_pass: string;
      };
    }
  | {
      method: "unlock_vault";
      params: {
        vault_path: string;
        passphrase: string;
        handle?: string;
        http_bind?: string;
        public_url?: string;
        smtp_bind?: string;
        imap_bind?: string;
        socks5_proxy?: string | null;
        epoch_ms?: number;
        quorum_pairs?: string[];
      };
    }
  | { method: "lock_vault"; params: Record<string, never> }
  | {
      method: "configure_network";
      params: {
        handle?: string;
        http_bind?: string;
        public_url?: string;
        public_quorum_urls?: string[];
        persist_beacon?: boolean;
        smtp_bind?: string;
        imap_bind?: string;
        socks5_proxy?: string | null;
        epoch_ms?: number;
        quorum_pairs?: string[];
      };
    }
  | {
      method: "list_messages";
      params: {
        folder?: MailFolder;
        label?: string;
        starred_only?: boolean;
        unread_only?: boolean;
        burn_only?: boolean;
        has_attachment?: boolean;
        query?: string;
      };
    }
  | {
      method: "read_message";
      params: {
        id_hex: string;
        confirm_burn: boolean;
      };
    }
  | {
      method: "update_messages";
      params: {
        ids: string[];
        folder?: MailFolder;
        starred?: boolean;
        read?: boolean;
        labels?: string[];
      };
    }
  | {
      method: "burn_messages";
      params: {
        ids: string[];
      };
    }
  | {
      method: "save_draft";
      params: {
        draft_id_hex?: string;
        to: string;
        subject: string;
        body_text: string;
        burn_after_read: boolean;
        attachments: AttachmentInputDto[];
      };
    }
  | {
      method: "scrub_attachment_preview";
      params: {
        filename: string;
        content_type: string;
        data_base64: string;
      };
    }
  | {
      method: "send_mail";
      params: {
        to: string;
        subject: string;
        body_text: string;
        burn_after_read: boolean;
        attachments: AttachmentInputDto[];
        draft_id_hex?: string;
      };
    }
  | { method: "list_contacts"; params: Record<string, never> }
  | { method: "remove_contact"; params: { petname: string } }
  | { method: "rename_contact"; params: { from: string; to: string } }
  | {
      method: "create_invite";
      params: { petname: string; authenticated?: boolean; expires_epochs?: number | null };
    }
  | {
      method: "accept_invite";
      params: { petname: string; uri_or_url: string; auth_token_hex?: string | null };
    }
  | { method: "list_quarantined_intros"; params: Record<string, never> }
  | {
      method: "approve_quarantined_intro";
      params: { intro_id_hex: string; override_petname?: string };
    }
  | { method: "reject_quarantined_intro"; params: { intro_id_hex: string } }
  | { method: "verify_deniability"; params: Record<string, never> }
  | {
      method: "send_loopback_demo_drop";
      params: {
        sender_alias: string;
        subject: string;
        body_text: string;
        burn_after_read: boolean;
      };
    };

export type DesktopRpcResponse =
  | { kind: "overview"; data: OverviewDto }
  | { kind: "messages"; data: MessagesPayloadDto }
  | { kind: "burn_gate_required"; data: { meta: MessageSummaryDto } }
  | { kind: "message_detail"; data: MessageDetailDto }
  | { kind: "unit"; data: { ok: boolean } }
  | { kind: "draft_saved"; data: { id_hex: string } }
  | { kind: "scrubbed_attachment"; data: ScrubbedAttachmentDto }
  | { kind: "queued"; data: QueuedDto }
  | { kind: "contacts"; data: { contacts: ContactDto[] } }
  | { kind: "quarantined_intros"; data: { intros: QuarantinedIntroDto[] } }
  | { kind: "approved_contact"; data: ApprovedContactDto }
  | { kind: "invite_created"; data: InviteCreatedDto }
  | { kind: "deniability_proof"; data: DeniabilityProofDto }
  | { kind: "error"; data: { message: string } };

export class RpcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RpcError";
  }
}

export type RpcTransport = (request: DesktopRpcRequest) => Promise<DesktopRpcResponse>;

let customTransport: RpcTransport | null = null;
let bridgeBearerToken: string | null = null;

/** Allows Vitest suites to plug in an in-memory stateful RPC backend. */
export function setRpcTransportForTests(transport: RpcTransport | null): void {
  customTransport = transport;
}

/** Resets cached headless bridge bearer token between tests. */
export function resetBridgeTokenForTests(): void {
  bridgeBearerToken = null;
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.removeItem("anonmail_bridge_token");
    }
  } catch {
    // Ignore restricted storage environments
  }
}

function resolveBridgeBearerToken(): string | null {
  if (typeof window !== "undefined") {
    const hash = window.location.hash || "";
    if (hash.startsWith("#token=")) {
      let extracted = "";
      try {
        extracted = decodeURIComponent(hash.slice("#token=".length)).trim();
      } catch {
        extracted = hash.slice("#token=".length).trim();
      }
      if (extracted) {
        bridgeBearerToken = extracted;
        try {
          sessionStorage.setItem("anonmail_bridge_token", extracted);
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        } catch {
          // Ignore restricted storage or history API environments
        }
        return bridgeBearerToken;
      }
    }
  }
  if (bridgeBearerToken) {
    return bridgeBearerToken;
  }
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const stored = sessionStorage.getItem("anonmail_bridge_token");
    if (stored) {
      bridgeBearerToken = stored;
      return bridgeBearerToken;
    }
  } catch {
    // Ignore restricted storage access
  }
  return null;
}

function hasTauriInternals(): boolean {
  return (
    typeof window !== "undefined" &&
    Boolean((window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__)
  );
}

/** Dispatches a single RPC command over Tauri IPC or authenticated loopback HTTP /api/rpc. */
export async function callDesktopRpc(request: DesktopRpcRequest): Promise<DesktopRpcResponse> {
  let response: DesktopRpcResponse;

  if (customTransport) {
    response = await customTransport(request);
  } else if (hasTauriInternals()) {
    response = await invoke<DesktopRpcResponse>("desktop_rpc", { request });
  } else {
    const headers: Record<string, string> = {
      "Content-Type": "application/json"
    };
    const token = resolveBridgeBearerToken();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    const res = await fetch("/api/rpc", {
      method: "POST",
      headers,
      body: JSON.stringify(request)
    });
    const text = await res.text();
    let parsed: DesktopRpcResponse;
    try {
      parsed = JSON.parse(text) as DesktopRpcResponse;
    } catch {
      throw new RpcError(
        res.ok
          ? "Backend returned invalid JSON response."
          : `RPC request failed with status ${res.status}.`
      );
    }
    response = parsed;
    if (!res.ok && response.kind !== "error") {
      throw new RpcError(`RPC request failed with status ${res.status}.`);
    }
  }

  if (response.kind === "error") {
    throw new RpcError(response.data.message);
  }
  return response;
}

type ResponseDataMap = {
  [R in DesktopRpcResponse as R["kind"]]: R["data"];
};

export async function rpcExpect<K extends keyof ResponseDataMap>(
  request: DesktopRpcRequest,
  kind: K
): Promise<ResponseDataMap[K]> {
  const response = await callDesktopRpc(request);
  if (response.kind !== kind) {
    throw new RpcError(`Unexpected RPC response kind "${response.kind}" (expected "${kind}").`);
  }
  return response.data as ResponseDataMap[K];
}

export const rpc = {
  getOverview: () => rpcExpect({ method: "get_overview", params: {} }, "overview"),
  initVault: (params: Extract<DesktopRpcRequest, { method: "init_vault" }>["params"]) =>
    rpcExpect({ method: "init_vault", params }, "overview"),
  unlockVault: (params: Extract<DesktopRpcRequest, { method: "unlock_vault" }>["params"]) =>
    rpcExpect({ method: "unlock_vault", params }, "overview"),
  lockVault: () => rpcExpect({ method: "lock_vault", params: {} }, "overview"),
  configureNetwork: (
    params: Extract<DesktopRpcRequest, { method: "configure_network" }>["params"]
  ) => rpcExpect({ method: "configure_network", params }, "overview"),
  listMessages: (params: Extract<DesktopRpcRequest, { method: "list_messages" }>["params"]) =>
    rpcExpect({ method: "list_messages", params }, "messages"),
  readMessage: (id_hex: string, confirm_burn: boolean) =>
    callDesktopRpc({ method: "read_message", params: { id_hex, confirm_burn } }) as Promise<
      | { kind: "burn_gate_required"; data: { meta: MessageSummaryDto } }
      | { kind: "message_detail"; data: MessageDetailDto }
    >,
  updateMessages: (params: Extract<DesktopRpcRequest, { method: "update_messages" }>["params"]) =>
    rpcExpect({ method: "update_messages", params }, "unit"),
  burnMessages: (ids: string[]) =>
    rpcExpect({ method: "burn_messages", params: { ids } }, "unit"),
  saveDraft: (params: Extract<DesktopRpcRequest, { method: "save_draft" }>["params"]) =>
    rpcExpect({ method: "save_draft", params }, "draft_saved"),
  scrubAttachmentPreview: (
    params: Extract<DesktopRpcRequest, { method: "scrub_attachment_preview" }>["params"]
  ) => rpcExpect({ method: "scrub_attachment_preview", params }, "scrubbed_attachment"),
  sendMail: (params: Extract<DesktopRpcRequest, { method: "send_mail" }>["params"]) =>
    rpcExpect({ method: "send_mail", params }, "queued"),
  listContacts: () => rpcExpect({ method: "list_contacts", params: {} }, "contacts"),
  removeContact: (petname: string) =>
    rpcExpect({ method: "remove_contact", params: { petname } }, "unit"),
  renameContact: (from_petname: string, to_petname: string) =>
    rpcExpect({ method: "rename_contact", params: { from: from_petname, to: to_petname } }, "unit"),
  createInvite: (petname: string, authenticated = true, expires_epochs?: number | null) =>
    rpcExpect(
      {
        method: "create_invite",
        params: {
          petname,
          authenticated,
          ...(expires_epochs !== undefined ? { expires_epochs } : {})
        }
      },
      "invite_created"
    ),
  acceptInvite: (petname: string, uri_or_url: string, auth_token_hex?: string | null) =>
    rpcExpect(
      { method: "accept_invite", params: { petname, uri_or_url, auth_token_hex } },
      "unit"
    ),
  listQuarantinedIntros: () =>
    rpcExpect({ method: "list_quarantined_intros", params: {} }, "quarantined_intros"),
  approveQuarantinedIntro: (intro_id_hex: string, override_petname?: string) =>
    rpcExpect(
      {
        method: "approve_quarantined_intro",
        params: { intro_id_hex, override_petname }
      },
      "approved_contact"
    ),
  rejectQuarantinedIntro: (intro_id_hex: string) =>
    rpcExpect({ method: "reject_quarantined_intro", params: { intro_id_hex } }, "unit"),
  verifyDeniability: () =>
    rpcExpect({ method: "verify_deniability", params: {} }, "deniability_proof"),
  sendLoopbackDemoDrop: (
    params: Extract<DesktopRpcRequest, { method: "send_loopback_demo_drop" }>["params"]
  ) => rpcExpect({ method: "send_loopback_demo_drop", params }, "queued")
};
