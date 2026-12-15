import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  rpc,
  type ContactDto,
  type MailFolder,
  type MessageDetailDto,
  type MessageSummaryDto,
  type OverviewDto,
  type QuarantinedIntroDto
} from "./types/rpc";
import { clearSensitiveClipboard, isEditableTarget } from "./lib/format";
import { ConfirmModal } from "./components/ConfirmModal";
import { ContactsView } from "./components/ContactsView";
import { FloatingCompose, type ComposeDraftState } from "./components/FloatingCompose";
import { Header, type ActiveView, type ThemeMode } from "./components/Header";
import {
  MessageList,
  type ListDensity,
  type ListSubFilters,
  type MailLayoutMode
} from "./components/MessageList";
import { MessageReader, type ReaderState } from "./components/MessageReader";
import { NetworkView } from "./components/NetworkView";
import { OnboardingGate } from "./components/OnboardingGate";
import { SettingsView } from "./components/SettingsView";
import { Sidebar, type MailboxFilter } from "./components/Sidebar";
import { ToastRegion, type ToastNotice } from "./components/ToastRegion";

const EMPTY_COMPOSE: ComposeDraftState = {
  to: "",
  subject: "",
  body_text: "",
  burn_after_read: false,
  attachments: []
};

function readInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem("anonmail_theme");
    if (saved === "light" || saved === "dark") {
      return saved;
    }
  } catch {
    // Ignore storage access errors in restricted contexts
  }
  return "dark";
}

export function App() {
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [overview, setOverview] = useState<OverviewDto | null>(null);
  const [initialLoading, setInitialLoading] = useState(true);
  const [bootError, setBootError] = useState<string | null>(null);

  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [locking, setLocking] = useState(false);
  const [hasLockedSession, setHasLockedSession] = useState(false);
  const [lastVaultPath, setLastVaultPath] = useState("");

  const [activeView, setActiveView] = useState<ActiveView>("mail");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [mobileShowReader, setMobileShowReader] = useState(false);

  const [mailboxFilter, setMailboxFilter] = useState<MailboxFilter>({
    kind: "folder",
    folder: "inbox"
  });
  const [subFilters, setSubFilters] = useState<ListSubFilters>({
    unreadOnly: false,
    hasAttachment: false,
    burnOnly: false
  });
  const [searchQuery, setSearchQuery] = useState("");
  const [density, setDensity] = useState<ListDensity>("comfortable");
  const [layoutMode, setLayoutMode] = useState<MailLayoutMode>("column");

  const [messages, setMessages] = useState<MessageSummaryDto[]>([]);
  const [folderCounts, setFolderCounts] = useState<Record<string, number>>({});
  const [serverLabels, setServerLabels] = useState<string[]>([]);
  const [customLabels, setCustomLabels] = useState<string[]>([]);
  const [messagesLoading, setMessagesLoading] = useState(false);
  const [messagesError, setMessagesError] = useState<string | null>(null);

  const [selectedMessageId, setSelectedMessageId] = useState<string | null>(null);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [readerState, setReaderState] = useState<ReaderState>({ kind: "empty" });

  const [contacts, setContacts] = useState<ContactDto[]>([]);
  const [quarantinedIntros, setQuarantinedIntros] = useState<QuarantinedIntroDto[]>([]);
  const [contactsLoading, setContactsLoading] = useState(false);
  const [contactsError, setContactsError] = useState<string | null>(null);

  const [composeOpen, setComposeOpen] = useState(false);
  const [composeInitial, setComposeInitial] = useState<ComposeDraftState>(EMPTY_COMPOSE);

  const [shredModalIds, setShredModalIds] = useState<string[] | null>(null);
  const [shredBusy, setShredBusy] = useState(false);
  const [lockConfirmOpen, setLockConfirmOpen] = useState(false);

  const [notices, setNotices] = useState<ToastNotice[]>([]);

  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const noticeCounter = useRef(0);
  const sessionGenRef = useRef(0);
  const listSeqRef = useRef(0);
  const contactsSeqRef = useRef(0);
  const readSeqRef = useRef(0);
  const heartbeatInFlightRef = useRef(false);
  const prevUnlockedRef = useRef(false);
  const toastTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      clearSensitiveClipboard();
      for (const timer of timers) {
        clearTimeout(timer);
      }
      timers.clear();
    };
  }, []);

  const notify = useCallback((kind: ToastNotice["kind"], message: string) => {
    noticeCounter.current += 1;
    const id = noticeCounter.current;
    setNotices((prev) => [...prev.slice(-2), { id, kind, message }]);
    const timer = setTimeout(() => {
      toastTimersRef.current.delete(timer);
      setNotices((prev) => prev.filter((item) => item.id !== id));
    }, 5000);
    toastTimersRef.current.add(timer);
  }, []);

  const clearSessionState = useCallback(() => {
    sessionGenRef.current += 1;
    listSeqRef.current += 1;
    contactsSeqRef.current += 1;
    readSeqRef.current += 1;
    clearSensitiveClipboard();
    for (const timer of toastTimersRef.current) {
      clearTimeout(timer);
    }
    toastTimersRef.current.clear();
    setMessages([]);
    setFolderCounts({});
    setServerLabels([]);
    setCustomLabels([]);
    setContacts([]);
    setQuarantinedIntros([]);
    setCheckedIds([]);
    setSelectedMessageId(null);
    setSearchQuery("");
    setLastVaultPath("");
    setShredModalIds(null);
    setLockConfirmOpen(false);
    setMobileShowReader(false);
    setMobileNavOpen(false);
    setComposeOpen(false);
    setComposeInitial({
      to: "",
      subject: "",
      body_text: "",
      burn_after_read: false,
      attachments: []
    });
    setReaderState({ kind: "empty" });
    setMessagesError(null);
    setContactsError(null);
    setAuthError(null);
    setNotices([]);
  }, []);

  const applyOverviewUpdate = useCallback(
    (next: OverviewDto) => {
      const wasUnlocked = prevUnlockedRef.current;
      prevUnlockedRef.current = next.unlocked;
      if (wasUnlocked && !next.unlocked) {
        clearSessionState();
        setHasLockedSession(true);
      }
      setOverview(next);
      if (next.unlocked && next.vault_path) {
        setLastVaultPath(next.vault_path);
      }
    },
    [clearSessionState]
  );

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("anonmail_theme", theme);
    } catch {
      // Ignore storage access errors
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }, []);

  const loadOverview = useCallback(async () => {
    const gen = sessionGenRef.current;
    try {
      const data = await rpc.getOverview();
      if (gen !== sessionGenRef.current) {
        return null;
      }
      applyOverviewUpdate(data);
      setBootError(null);
      return data;
    } catch (err) {
      if (gen !== sessionGenRef.current) {
        return null;
      }
      const msg = err instanceof Error ? err.message : "Unable to reach AnonMail backend.";
      setBootError(msg);
      return null;
    } finally {
      setInitialLoading(false);
    }
  }, [applyOverviewUpdate]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const loadMessages = useCallback(
    async (quiet = false) => {
      if (!overview?.unlocked) return;
      const gen = sessionGenRef.current;
      const seq = ++listSeqRef.current;
      if (!quiet) {
        setMessagesLoading(true);
      }
      setMessagesError(null);
      try {
        const params: Parameters<typeof rpc.listMessages>[0] = {};
        if (mailboxFilter.kind === "folder") {
          params.folder = mailboxFilter.folder;
        } else if (mailboxFilter.kind === "starred") {
          params.starred_only = true;
        } else if (mailboxFilter.kind === "burn") {
          params.burn_only = true;
        } else if (mailboxFilter.kind === "label") {
          params.label = mailboxFilter.label;
        }
        if (subFilters.unreadOnly) params.unread_only = true;
        if (subFilters.hasAttachment) params.has_attachment = true;
        if (subFilters.burnOnly) params.burn_only = true;
        if (searchQuery.trim()) params.query = searchQuery.trim();

        const payload = await rpc.listMessages(params);
        if (gen !== sessionGenRef.current || seq !== listSeqRef.current) {
          return;
        }
        setMessages(payload.messages);
        setFolderCounts(payload.folder_counts);
        setServerLabels(payload.labels);
        setCheckedIds((prev) => {
          const valid = new Set(payload.messages.map((m) => m.id_hex));
          return prev.filter((id) => valid.has(id));
        });
      } catch (err) {
        if (gen !== sessionGenRef.current || seq !== listSeqRef.current) {
          return;
        }
        setMessagesError(
          err instanceof Error ? err.message : "Could not list encrypted messages."
        );
      } finally {
        if (!quiet && gen === sessionGenRef.current && seq === listSeqRef.current) {
          setMessagesLoading(false);
        }
      }
    },
    [overview?.unlocked, mailboxFilter, subFilters, searchQuery]
  );

  const loadContacts = useCallback(async () => {
    if (!overview?.unlocked) return;
    const gen = sessionGenRef.current;
    const seq = ++contactsSeqRef.current;
    setContactsLoading(true);
    setContactsError(null);
    try {
      const data = await rpc.listContacts();
      if (gen !== sessionGenRef.current || seq !== contactsSeqRef.current) {
        return;
      }
      setContacts(data.contacts);
      try {
        const q = await rpc.listQuarantinedIntros();
        if (gen !== sessionGenRef.current || seq !== contactsSeqRef.current) {
          return;
        }
        setQuarantinedIntros(q.intros);
      } catch {
        if (gen === sessionGenRef.current && seq === contactsSeqRef.current) {
          setQuarantinedIntros([]);
        }
      }
    } catch (err) {
      if (gen !== sessionGenRef.current || seq !== contactsSeqRef.current) {
        return;
      }
      setContactsError(err instanceof Error ? err.message : "Could not load contacts.");
    } finally {
      if (gen === sessionGenRef.current && seq === contactsSeqRef.current) {
        setContactsLoading(false);
      }
    }
  }, [overview?.unlocked]);

  useEffect(() => {
    if (!overview?.unlocked) return;
    const timer = setTimeout(() => {
      void loadMessages();
    }, searchQuery ? 120 : 0);
    return () => clearTimeout(timer);
  }, [overview?.unlocked, loadMessages, searchQuery]);

  useEffect(() => {
    if (!overview?.unlocked) return;
    void loadContacts();
  }, [overview?.unlocked, loadContacts]);

  // Live Epoch Heartbeat polling while vault is unlocked
  const prevOverviewRef = useRef<OverviewDto | null>(null);
  useEffect(() => {
    prevOverviewRef.current = overview;
  }, [overview]);

  useEffect(() => {
    if (!overview?.unlocked) return;
    const interval = setInterval(async () => {
      if (heartbeatInFlightRef.current) return;
      heartbeatInFlightRef.current = true;
      const gen = sessionGenRef.current;
      try {
        const next = await rpc.getOverview();
        if (gen !== sessionGenRef.current) {
          return;
        }
        const prev = prevOverviewRef.current;
        if (!next.unlocked) {
          applyOverviewUpdate(next);
          notify("info", "Vault locked and local session state cleared.");
          return;
        }
        const messagesChanged =
          prev &&
          (prev.epoch_now !== next.epoch_now ||
            prev.inbox_unread_count !== next.inbox_unread_count ||
            prev.queued_outbound_chunks !== next.queued_outbound_chunks ||
            prev.contact_count !== next.contact_count);
        const contactsChanged =
          prev &&
          (prev.contact_count !== next.contact_count ||
            prev.quarantined_intro_count !== next.quarantined_intro_count);
        applyOverviewUpdate(next);
        if (messagesChanged) {
          void loadMessages(true);
        }
        if (contactsChanged) {
          void loadContacts();
        }
      } catch {
        // Keep last known overview on transient poll failures
      } finally {
        heartbeatInFlightRef.current = false;
      }
    }, 1500);
    return () => clearInterval(interval);
  }, [overview?.unlocked, loadMessages, loadContacts, applyOverviewUpdate, notify]);

  const allLabels = useMemo(
    () => Array.from(new Set([...serverLabels, ...customLabels])).sort(),
    [serverLabels, customLabels]
  );

  const openComposeWith = useCallback((initial: ComposeDraftState) => {
    setComposeInitial(initial);
    setComposeOpen(true);
  }, []);

  const openMessage = useCallback(
    async (msg: MessageSummaryDto, confirmBurn = false) => {
      const gen = sessionGenRef.current;
      const seq = ++readSeqRef.current;
      setSelectedMessageId(msg.id_hex);
      setMobileShowReader(true);
      setReaderState({ kind: "loading", meta: msg });
      try {
        const res = await rpc.readMessage(msg.id_hex, confirmBurn);
        if (gen !== sessionGenRef.current || seq !== readSeqRef.current) {
          return;
        }
        if (res.kind === "burn_gate_required") {
          setReaderState({ kind: "burn_gate", meta: res.data.meta });
          return;
        }
        const detail = res.data;
        setReaderState({ kind: "detail", detail });
        if (detail.meta.folder === "drafts") {
          openComposeWith({
            draft_id_hex: detail.meta.id_hex,
            to: detail.to_target || detail.meta.petname,
            subject: detail.meta.subject,
            body_text: detail.body_text,
            burn_after_read: detail.meta.burn_after_read,
            attachments: detail.attachments.map((att) => ({
              filename: att.filename,
              content_type: att.content_type,
              data_base64: att.data_base64,
              original_bytes: att.size_bytes,
              cleaned_bytes: att.size_bytes,
              metadata_stripped: false,
              sanitized: att.sanitized
            }))
          });
        }
        await loadMessages(true);
        if (gen !== sessionGenRef.current) {
          return;
        }
        await loadOverview();
      } catch (err) {
        if (gen !== sessionGenRef.current || seq !== readSeqRef.current) {
          return;
        }
        setReaderState({
          kind: "error",
          idHex: msg.id_hex,
          message: err instanceof Error ? err.message : "Failed to decrypt message."
        });
      }
    },
    [loadMessages, loadOverview, openComposeWith]
  );

  const handleConfirmBurnRead = useCallback(
    async (idHex: string) => {
      const gen = sessionGenRef.current;
      const seq = ++readSeqRef.current;
      const targetMeta =
        messages.find((m) => m.id_hex === idHex) ||
        (readerState.kind === "burn_gate" ? readerState.meta : undefined);
      setReaderState({ kind: "loading", meta: targetMeta });
      try {
        const res = await rpc.readMessage(idHex, true);
        if (gen !== sessionGenRef.current || seq !== readSeqRef.current) {
          return;
        }
        if (res.kind === "message_detail") {
          setReaderState({ kind: "detail", detail: res.data });
          await loadMessages(true);
          if (gen !== sessionGenRef.current) {
            return;
          }
          await loadOverview();
          if (gen !== sessionGenRef.current) {
            return;
          }
          notify("info", "Burn-on-read message decrypted and shredded on disk.");
        }
      } catch (err) {
        if (gen !== sessionGenRef.current || seq !== readSeqRef.current) {
          return;
        }
        setReaderState({
          kind: "error",
          idHex,
          message: err instanceof Error ? err.message : "Failed to decrypt burn message."
        });
      }
    },
    [messages, readerState, loadMessages, loadOverview, notify]
  );

  const handleInitVault = async (params: {
    vault_path: string;
    outer_pass: string;
    inner_pass: string;
  }) => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      const next = await rpc.initVault(params);
      clearSessionState();
      prevUnlockedRef.current = next.unlocked;
      setOverview(next);
      setLastVaultPath(next.vault_path || params.vault_path);
      setActiveView("mail");
      setMailboxFilter({ kind: "folder", folder: "inbox" });
      notify("success", "Vault initialized and unlocked.");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Failed to initialize vault.");
    } finally {
      setAuthBusy(false);
    }
  };

  const handleUnlockVault = async (params: Parameters<typeof rpc.unlockVault>[0]) => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      const next = await rpc.unlockVault(params);
      clearSessionState();
      prevUnlockedRef.current = next.unlocked;
      setOverview(next);
      setLastVaultPath(next.vault_path || params.vault_path);
      setActiveView("mail");
      setMailboxFilter({ kind: "folder", folder: "inbox" });
      notify("success", "Vault unlocked.");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Failed to open vault.");
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLockVault = useCallback(async () => {
    setLocking(true);
    // Invalidate all in-flight RPC responses immediately so stale plaintext cannot land post-lock.
    sessionGenRef.current += 1;
    clearSensitiveClipboard();
    try {
      const next = await rpc.lockVault();
      clearSessionState();
      prevUnlockedRef.current = next.unlocked;
      setOverview(next);
      setHasLockedSession(true);
      notify("info", "Vault locked and local session state cleared.");
    } catch (err) {
      notify("error", err instanceof Error ? err.message : "Could not lock vault.");
    } finally {
      setLocking(false);
    }
  }, [clearSessionState, notify]);

  const handleRequestLockVault = useCallback(() => {
    if (overview && overview.queued_outbound_chunks > 0) {
      setLockConfirmOpen(true);
      return;
    }
    void handleLockVault();
  }, [overview, handleLockVault]);

  const handleCloseMobileNav = useCallback(() => {
    setMobileNavOpen(false);
  }, []);

  const handleCancelShredModal = useCallback(() => {
    if (!shredBusy) {
      setShredModalIds(null);
    }
  }, [shredBusy]);

  const handleCancelLockConfirm = useCallback(() => {
    if (!locking) {
      setLockConfirmOpen(false);
    }
  }, [locking]);

  const handleToggleStar = async (meta: MessageSummaryDto) => {
    const gen = sessionGenRef.current;
    try {
      await rpc.updateMessages({ ids: [meta.id_hex], starred: !meta.starred });
      if (gen !== sessionGenRef.current) return;
      await loadMessages(true);
      if (gen !== sessionGenRef.current) return;
      setReaderState((prev) =>
        prev.kind === "detail" && prev.detail.meta.id_hex === meta.id_hex
          ? {
              kind: "detail",
              detail: {
                ...prev.detail,
                meta: { ...prev.detail.meta, starred: !meta.starred }
              }
            }
          : prev
      );
    } catch (err) {
      if (gen !== sessionGenRef.current) return;
      notify("error", err instanceof Error ? err.message : "Could not update star.");
    }
  };

  const handleMarkUnread = async (idHex: string) => {
    const gen = sessionGenRef.current;
    try {
      await rpc.updateMessages({ ids: [idHex], read: false });
      if (gen !== sessionGenRef.current) return;
      setReaderState((prev) =>
        prev.kind === "detail" && prev.detail.meta.id_hex === idHex
          ? {
              kind: "detail",
              detail: {
                ...prev.detail,
                meta: { ...prev.detail.meta, read: false }
              }
            }
          : prev
      );
      await loadMessages(true);
      if (gen !== sessionGenRef.current) return;
      await loadOverview();
      if (gen !== sessionGenRef.current) return;
      notify("info", "Marked message unread.");
    } catch (err) {
      if (gen !== sessionGenRef.current) return;
      notify("error", err instanceof Error ? err.message : "Could not mark unread.");
    }
  };

  const handleMoveFolder = async (idHex: string, folder: MailFolder) => {
    const gen = sessionGenRef.current;
    try {
      await rpc.updateMessages({ ids: [idHex], folder });
      if (gen !== sessionGenRef.current) return;
      setReaderState({ kind: "empty" });
      setSelectedMessageId(null);
      setMobileShowReader(false);
      await loadMessages(true);
      if (gen !== sessionGenRef.current) return;
      await loadOverview();
      if (gen !== sessionGenRef.current) return;
      notify("success", `Moved message to ${folder}.`);
    } catch (err) {
      if (gen !== sessionGenRef.current) return;
      notify("error", err instanceof Error ? err.message : "Could not move message.");
    }
  };

  const handleUpdateLabels = async (idHex: string, labels: string[]) => {
    const gen = sessionGenRef.current;
    try {
      await rpc.updateMessages({ ids: [idHex], labels });
      if (gen !== sessionGenRef.current) return;
      setReaderState((prev) =>
        prev.kind === "detail" && prev.detail.meta.id_hex === idHex
          ? {
              kind: "detail",
              detail: {
                ...prev.detail,
                meta: { ...prev.detail.meta, labels }
              }
            }
          : prev
      );
      await loadMessages(true);
    } catch (err) {
      if (gen !== sessionGenRef.current) return;
      notify("error", err instanceof Error ? err.message : "Could not update labels.");
    }
  };

  const handleBulkUpdate = async (patch: { folder?: MailFolder; read?: boolean }) => {
    if (checkedIds.length === 0) return;
    const gen = sessionGenRef.current;
    try {
      await rpc.updateMessages({ ids: checkedIds, ...patch });
      if (gen !== sessionGenRef.current) return;
      if (patch.folder && selectedMessageId && checkedIds.includes(selectedMessageId)) {
        setSelectedMessageId(null);
        setReaderState({ kind: "empty" });
        setMobileShowReader(false);
      }
      setCheckedIds([]);
      await loadMessages(true);
      if (gen !== sessionGenRef.current) return;
      await loadOverview();
      if (gen !== sessionGenRef.current) return;
      notify("success", "Updated selected messages.");
    } catch (err) {
      if (gen !== sessionGenRef.current) return;
      notify("error", err instanceof Error ? err.message : "Bulk update failed.");
    }
  };

  const handleConfirmShred = async () => {
    if (!shredModalIds || shredModalIds.length === 0) return;
    const gen = sessionGenRef.current;
    const targetIds = shredModalIds;
    setShredBusy(true);
    try {
      await rpc.burnMessages(targetIds);
      if (gen !== sessionGenRef.current) return;
      if (selectedMessageId && targetIds.includes(selectedMessageId)) {
        setSelectedMessageId(null);
        setReaderState({ kind: "empty" });
        setMobileShowReader(false);
      }
      setCheckedIds((prev) => prev.filter((id) => !targetIds.includes(id)));
      const count = targetIds.length;
      setShredModalIds(null);
      await loadMessages(true);
      if (gen !== sessionGenRef.current) return;
      await loadOverview();
      if (gen !== sessionGenRef.current) return;
      notify("success", `Shredded ${count} ${count === 1 ? "message" : "messages"} permanently.`);
    } catch (err) {
      if (gen !== sessionGenRef.current) return;
      notify("error", err instanceof Error ? err.message : "Could not shred message blocks.");
    } finally {
      setShredBusy(false);
    }
  };

  const handleReply = (detail: MessageDetailDto) => {
    const subj = detail.meta.subject.startsWith("Re:")
      ? detail.meta.subject
      : `Re: ${detail.meta.subject}`;
    openComposeWith({
      to: detail.meta.petname || detail.to_target,
      subject: subj,
      body_text: `\n\n--- Epoch #${detail.meta.epoch_utc} from ${detail.meta.petname} ---\n${detail.body_text}`,
      burn_after_read: detail.meta.burn_after_read,
      attachments: []
    });
  };

  const handleForward = (detail: MessageDetailDto) => {
    const subj = detail.meta.subject.startsWith("Fwd:")
      ? detail.meta.subject
      : `Fwd: ${detail.meta.subject}`;
    openComposeWith({
      to: "",
      subject: subj,
      body_text: `\n\n--- Forwarded message (Epoch #${detail.meta.epoch_utc}) ---\n${detail.body_text}`,
      burn_after_read: false,
      attachments: detail.attachments.map((att) => ({
        filename: att.filename,
        content_type: att.content_type,
        data_base64: att.data_base64,
        original_bytes: att.size_bytes,
        cleaned_bytes: att.size_bytes,
        metadata_stripped: false,
        sanitized: att.sanitized
      }))
    });
  };

  const handleResumeDraft = (detail: MessageDetailDto) => {
    openComposeWith({
      draft_id_hex: detail.meta.id_hex,
      to: detail.to_target || detail.meta.petname,
      subject: detail.meta.subject,
      body_text: detail.body_text,
      burn_after_read: detail.meta.burn_after_read,
      attachments: detail.attachments.map((att) => ({
        filename: att.filename,
        content_type: att.content_type,
        data_base64: att.data_base64,
        original_bytes: att.size_bytes,
        cleaned_bytes: att.size_bytes,
        metadata_stripped: false,
        sanitized: att.sanitized
      }))
    });
  };

  // Global keyboard shortcuts
  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }
      if (document.querySelector(".modal-backdrop")) {
        return;
      }
      if (isEditableTarget(event.target)) {
        return;
      }
      if (event.key === "t") {
        event.preventDefault();
        toggleTheme();
        return;
      }
      if (!overview?.unlocked) {
        return;
      }
      if (event.key === "c") {
        event.preventDefault();
        openComposeWith(EMPTY_COMPOSE);
        return;
      }
      if (event.key === "/") {
        event.preventDefault();
        setActiveView("mail");
        setMobileShowReader(false);
        setTimeout(() => searchInputRef.current?.focus(), 0);
        return;
      }
      if (activeView === "mail" && messages.length > 0) {
        if (event.key === "j" || event.key === "ArrowDown") {
          event.preventDefault();
          const idx = selectedMessageId
            ? messages.findIndex((m) => m.id_hex === selectedMessageId)
            : -1;
          const nextIdx = Math.min(messages.length - 1, idx + 1);
          setSelectedMessageId(messages[nextIdx].id_hex);
        } else if (event.key === "k" || event.key === "ArrowUp") {
          event.preventDefault();
          const idx = selectedMessageId
            ? messages.findIndex((m) => m.id_hex === selectedMessageId)
            : messages.length;
          const prevIdx = Math.max(0, idx - 1);
          setSelectedMessageId(messages[prevIdx].id_hex);
        } else if (event.key === "Enter" && selectedMessageId) {
          const target = event.target as HTMLElement | null;
          if (target && target.closest("button, a, input, select")) {
            return;
          }
          const msg = messages.find((m) => m.id_hex === selectedMessageId);
          if (msg) {
            event.preventDefault();
            void openMessage(msg);
          }
        }
      }
    }

    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [overview?.unlocked, activeView, messages, selectedMessageId, toggleTheme, openComposeWith, openMessage]);

  return (
    <div className="app-root">
      <Header
        theme={theme}
        onToggleTheme={toggleTheme}
        overview={overview}
        mobileNavOpen={mobileNavOpen}
        onToggleMobileNav={() => setMobileNavOpen((v) => !v)}
        menuButtonRef={menuButtonRef}
        onLockVault={handleRequestLockVault}
        locking={locking}
        onNavigateView={(view) => {
          setActiveView(view);
          setMobileNavOpen(false);
        }}
      />

      {initialLoading ? (
        <main id="main-content" tabIndex={-1} className="onboarding-shell">
          <div className="pane-state" role="status">
            <p className="state-title">Connecting to AnonMail local service...</p>
            <p className="state-detail">Checking vault status and epoch daemon readiness.</p>
          </div>
        </main>
      ) : bootError && !overview ? (
        <main id="main-content" tabIndex={-1} className="onboarding-shell">
          <div className="pane-state pane-state-error" role="alert">
            <h1 className="state-title">Backend connection unavailable</h1>
            <p className="state-detail">{bootError}</p>
            <button type="button" className="btn btn-primary" onClick={() => void loadOverview()}>
              Retry connection
            </button>
          </div>
        </main>
      ) : !overview?.unlocked ? (
        <OnboardingGate
          overview={overview}
          defaultVaultPath={lastVaultPath || overview?.vault_path || overview?.default_vault_path}
          defaultMode={hasLockedSession ? "unlock" : "init"}
          busy={authBusy}
          error={authError}
          onInitVault={handleInitVault}
          onUnlockVault={handleUnlockVault}
        />
      ) : (
        <div
          className={`app-shell ${sidebarCollapsed ? "sidebar-is-collapsed" : ""}`}
        >
          <Sidebar
            collapsed={sidebarCollapsed}
            onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
            mobileOpen={mobileNavOpen}
            onCloseMobile={handleCloseMobileNav}
            mobileTriggerRef={menuButtonRef}
            activeView={activeView}
            onSelectView={(view) => {
              setActiveView(view);
              if (view !== "mail") {
                setMobileShowReader(false);
              }
            }}
            mailboxFilter={mailboxFilter}
            onSelectMailboxFilter={(filter) => {
              setMailboxFilter(filter);
              setSelectedMessageId(null);
              setCheckedIds([]);
              setMobileShowReader(false);
              setReaderState({ kind: "empty" });
            }}
            folderCounts={folderCounts}
            labels={allLabels}
            onAddLabel={(label) =>
              setCustomLabels((prev) => (prev.includes(label) ? prev : [...prev, label]))
            }
            onOpenCompose={() => openComposeWith(EMPTY_COMPOSE)}
            overview={overview}
          />

          <main id="main-content" tabIndex={-1} className="app-main">
            {activeView === "mail" && (
              <div
                className={`mail-workspace layout-${layoutMode} ${
                  mobileShowReader ? "mobile-showing-reader" : "mobile-showing-list"
                }`}
              >
                <MessageList
                  mailboxFilter={mailboxFilter}
                  messages={messages}
                  loading={messagesLoading}
                  error={messagesError}
                  selectedMessageId={selectedMessageId}
                  checkedIds={checkedIds}
                  query={searchQuery}
                  subFilters={subFilters}
                  density={density}
                  layoutMode={layoutMode}
                  searchInputRef={searchInputRef}
                  onQueryChange={setSearchQuery}
                  onSubFilterChange={setSubFilters}
                  onDensityChange={setDensity}
                  onLayoutModeChange={setLayoutMode}
                  onRefresh={() => {
                    void loadMessages();
                    void loadOverview();
                  }}
                  onSelectMessage={(msg) => void openMessage(msg)}
                  onToggleChecked={(idHex) =>
                    setCheckedIds((prev) =>
                      prev.includes(idHex) ? prev.filter((id) => id !== idHex) : [...prev, idHex]
                    )
                  }
                  onToggleSelectAll={() =>
                    setCheckedIds((prev) =>
                      prev.length === messages.length && messages.length > 0
                        ? []
                        : messages.map((m) => m.id_hex)
                    )
                  }
                  onToggleStar={(msg) => void handleToggleStar(msg)}
                  onBulkUpdate={(patch) => void handleBulkUpdate(patch)}
                  onBulkShred={() => {
                    if (checkedIds.length > 0) {
                      setShredModalIds(checkedIds);
                    }
                  }}
                  onOpenCompose={() => openComposeWith(EMPTY_COMPOSE)}
                  onOpenNetwork={() => setActiveView("network")}
                />

                <MessageReader
                  state={readerState}
                  epochMs={overview.epoch_ms}
                  allLabels={allLabels}
                  onBackMobile={() => setMobileShowReader(false)}
                  onConfirmBurnRead={(idHex) => void handleConfirmBurnRead(idHex)}
                  onCancelBurnGate={() => {
                    setReaderState({ kind: "empty" });
                    setSelectedMessageId(null);
                    setMobileShowReader(false);
                  }}
                  onRetryRead={(idHex) => {
                    const msg = messages.find((m) => m.id_hex === idHex);
                    if (msg) {
                      void openMessage(msg);
                    }
                  }}
                  onOpenCompose={() => openComposeWith(EMPTY_COMPOSE)}
                  onReply={handleReply}
                  onForward={handleForward}
                  onResumeDraft={handleResumeDraft}
                  onToggleStar={(meta) => void handleToggleStar(meta)}
                  onMarkUnread={(idHex) => void handleMarkUnread(idHex)}
                  onMoveFolder={(idHex, folder) => void handleMoveFolder(idHex, folder)}
                  onUpdateLabels={(idHex, labels) => void handleUpdateLabels(idHex, labels)}
                  onRequestShred={(meta) => setShredModalIds([meta.id_hex])}
                />
              </div>
            )}

            {activeView === "contacts" && (
              <ContactsView
                overview={overview}
                contacts={contacts}
                quarantinedIntros={quarantinedIntros}
                loading={contactsLoading}
                error={contactsError}
                onRefresh={() => {
                  void loadContacts();
                  void loadOverview();
                }}
                onComposeTo={(petname) =>
                  openComposeWith({
                    ...EMPTY_COMPOSE,
                    to: petname
                  })
                }
                onNotify={notify}
              />
            )}

            {activeView === "network" && (
              <NetworkView
                overview={overview}
                onOverviewUpdated={applyOverviewUpdate}
                onRefreshOverview={() => void loadOverview()}
                onOpenInbox={() => {
                  setMailboxFilter({ kind: "folder", folder: "inbox" });
                  setActiveView("mail");
                  void loadMessages();
                }}
                onNotify={notify}
              />
            )}

            {activeView === "settings" && (
              <SettingsView
                overview={overview}
                theme={theme}
                onChangeTheme={setTheme}
                density={density}
                onChangeDensity={setDensity}
                layoutMode={layoutMode}
                onChangeLayoutMode={setLayoutMode}
                onLockVault={handleRequestLockVault}
                onNotify={notify}
              />
            )}
          </main>

          <FloatingCompose
            open={composeOpen}
            initialState={composeInitial}
            contacts={contacts}
            onClose={() => {
              setComposeOpen(false);
              setComposeInitial({
                to: "",
                subject: "",
                body_text: "",
                burn_after_read: false,
                attachments: []
              });
            }}
            onDraftSaved={() => {
              notify("success", "Draft saved to encrypted vault.");
              void loadMessages(true);
              void loadOverview();
            }}
            onMailQueued={(_msgId, chunks) => {
              setComposeOpen(false);
              setComposeInitial({
                to: "",
                subject: "",
                body_text: "",
                burn_after_read: false,
                attachments: []
              });
              notify(
                "success",
                `Message queued (${chunks} PURB ${chunks === 1 ? "chunk" : "chunks"}).`
              );
              void loadMessages(true);
              void loadOverview();
            }}
            onNotify={notify}
          />
        </div>
      )}

      <ConfirmModal
        open={Boolean(shredModalIds && shredModalIds.length > 0)}
        title="Shred encrypted vault blocks permanently?"
        description={
          shredModalIds && shredModalIds.length > 1
            ? `This will overwrite ${shredModalIds.length} messages on disk with CSPRNG bytes. Shredded blocks cannot be recovered.`
            : "This will overwrite the message blocks on disk with CSPRNG bytes. Shredded blocks cannot be recovered."
        }
        confirmLabel="Shred permanently"
        danger
        busy={shredBusy}
        onConfirm={() => void handleConfirmShred()}
        onCancel={handleCancelShredModal}
      />

      <ConfirmModal
        open={lockConfirmOpen}
        title="Lock vault with queued outbound messages?"
        description={`You have ${overview?.queued_outbound_chunks ?? 0} queued outbound PURB ${
          (overview?.queued_outbound_chunks ?? 0) === 1 ? "chunk" : "chunks"
        } awaiting epoch transmission. Locking now will discard unsent chunks from volatile memory.`}
        confirmLabel="Lock and discard queue"
        danger
        busy={locking}
        onConfirm={() => void handleLockVault()}
        onCancel={handleCancelLockConfirm}
      />

      <ToastRegion
        notices={notices}
        onDismiss={(id) => setNotices((prev) => prev.filter((item) => item.id !== id))}
      />
    </div>
  );
}

export default App;
