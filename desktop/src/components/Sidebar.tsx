import { useEffect, useRef, useState } from "react";
import type { MailFolder, OverviewDto } from "../types/rpc";
import { basenameFromPath } from "../lib/format";
import type { ActiveView } from "./Header";
import {
  ArchiveIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CloseIcon,
  DraftIcon,
  EditPenIcon,
  FlameShredIcon,
  InboxIcon,
  MailIcon,
  NetworkIcon,
  SendIcon,
  ShieldIcon,
  StarIcon,
  TagIcon,
  TrashIcon,
  UsersIcon
} from "./Icons";

export type MailboxFilter =
  | { kind: "folder"; folder: MailFolder }
  | { kind: "starred" }
  | { kind: "burn" }
  | { kind: "label"; label: string };

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  mobileTriggerRef: React.RefObject<HTMLButtonElement | null>;
  activeView: ActiveView;
  onSelectView: (view: ActiveView) => void;
  mailboxFilter: MailboxFilter;
  onSelectMailboxFilter: (filter: MailboxFilter) => void;
  folderCounts: Record<string, number>;
  labels: string[];
  onAddLabel: (label: string) => void;
  onOpenCompose: () => void;
  overview: OverviewDto;
}

export function Sidebar({
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  mobileTriggerRef,
  activeView,
  onSelectView,
  mailboxFilter,
  onSelectMailboxFilter,
  folderCounts,
  labels,
  onAddLabel,
  onOpenCompose,
  overview
}: SidebarProps) {
  const [addingLabel, setAddingLabel] = useState(false);
  const [newLabelValue, setNewLabelValue] = useState("");
  const drawerRef = useRef<HTMLElement>(null);
  const wasMobileOpen = useRef(false);
  const onCloseMobileRef = useRef(onCloseMobile);
  onCloseMobileRef.current = onCloseMobile;

  useEffect(() => {
    if (mobileOpen) {
      wasMobileOpen.current = true;
      const firstButton = drawerRef.current?.querySelector<HTMLElement>("button");
      firstButton?.focus();

      const onKeyDown = (event: KeyboardEvent) => {
        if (event.key === "Escape") {
          event.preventDefault();
          onCloseMobileRef.current();
        }
      };
      document.addEventListener("keydown", onKeyDown);
      return () => document.removeEventListener("keydown", onKeyDown);
    } else if (wasMobileOpen.current) {
      wasMobileOpen.current = false;
      mobileTriggerRef.current?.focus();
    }
  }, [mobileOpen, mobileTriggerRef]);

  function selectFolderOrVirtual(filter: MailboxFilter) {
    onSelectMailboxFilter(filter);
    onSelectView("mail");
    if (mobileOpen) {
      onCloseMobile();
    }
  }

  function selectView(view: ActiveView) {
    onSelectView(view);
    if (mobileOpen) {
      onCloseMobile();
    }
  }

  function handleCreateLabel(event: React.FormEvent) {
    event.preventDefault();
    const cleaned = newLabelValue.trim();
    if (!cleaned) {
      return;
    }
    onAddLabel(cleaned);
    setNewLabelValue("");
    setAddingLabel(false);
    selectFolderOrVirtual({ kind: "label", label: cleaned });
  }

  const isFolderActive = (folder: MailFolder) =>
    activeView === "mail" && mailboxFilter.kind === "folder" && mailboxFilter.folder === folder;
  const isStarredActive = activeView === "mail" && mailboxFilter.kind === "starred";
  const isBurnActive = activeView === "mail" && mailboxFilter.kind === "burn";
  const isLabelActive = (label: string) =>
    activeView === "mail" && mailboxFilter.kind === "label" && mailboxFilter.label === label;

  const inboxCount =
    overview.inbox_unread_count > 0
      ? overview.inbox_unread_count
      : folderCounts.inbox ?? 0;

  const folderItems: Array<{
    key: string;
    label: string;
    active: boolean;
    badge?: number;
    icon: React.ReactNode;
    onClick: () => void;
  }> = [
    {
      key: "inbox",
      label: "Inbox",
      active: isFolderActive("inbox"),
      badge: inboxCount > 0 ? inboxCount : undefined,
      icon: <InboxIcon size={18} />,
      onClick: () => selectFolderOrVirtual({ kind: "folder", folder: "inbox" })
    },
    {
      key: "drafts",
      label: "Drafts",
      active: isFolderActive("drafts"),
      badge: (folderCounts.drafts ?? 0) > 0 ? folderCounts.drafts : undefined,
      icon: <DraftIcon size={18} />,
      onClick: () => selectFolderOrVirtual({ kind: "folder", folder: "drafts" })
    },
    {
      key: "sent",
      label: "Sent",
      active: isFolderActive("sent"),
      badge: (folderCounts.sent ?? 0) > 0 ? folderCounts.sent : undefined,
      icon: <SendIcon size={18} />,
      onClick: () => selectFolderOrVirtual({ kind: "folder", folder: "sent" })
    },
    {
      key: "starred",
      label: "Starred",
      active: isStarredActive,
      icon: <StarIcon size={18} />,
      onClick: () => selectFolderOrVirtual({ kind: "starred" })
    },
    {
      key: "burn",
      label: "Burn-on-read",
      active: isBurnActive,
      icon: <FlameShredIcon size={18} />,
      onClick: () => selectFolderOrVirtual({ kind: "burn" })
    },
    {
      key: "archive",
      label: "Archive",
      active: isFolderActive("archive"),
      badge: (folderCounts.archive ?? 0) > 0 ? folderCounts.archive : undefined,
      icon: <ArchiveIcon size={18} />,
      onClick: () => selectFolderOrVirtual({ kind: "folder", folder: "archive" })
    },
    {
      key: "trash",
      label: "Trash",
      active: isFolderActive("trash"),
      badge: (folderCounts.trash ?? 0) > 0 ? folderCounts.trash : undefined,
      icon: <TrashIcon size={18} />,
      onClick: () => selectFolderOrVirtual({ kind: "folder", folder: "trash" })
    }
  ];

  return (
    <>
      {mobileOpen && (
        <div
          className="drawer-backdrop"
          aria-hidden="true"
          onClick={onCloseMobile}
        />
      )}

      <aside
        id="app-sidebar"
        ref={drawerRef}
        className={`app-sidebar ${collapsed ? "is-collapsed" : ""} ${
          mobileOpen ? "is-mobile-open" : ""
        }`}
        aria-label="Primary mailbox navigation"
      >
        <div className="sidebar-top-row">
          <button
            type="button"
            className="btn btn-primary compose-launch-btn"
            onClick={() => {
              onOpenCompose();
              if (mobileOpen) {
                onCloseMobile();
              }
            }}
            aria-label={collapsed && !mobileOpen ? "New message" : undefined}
            title="New message (c)"
          >
            <EditPenIcon size={18} />
            {(!collapsed || mobileOpen) && <span>New message</span>}
            {(!collapsed || mobileOpen) && <kbd className="kbd-hint" aria-hidden="true">c</kbd>}
          </button>

          {mobileOpen ? (
            <button
              type="button"
              className="icon-btn sidebar-close-mobile"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
            >
              <CloseIcon size={18} />
            </button>
          ) : (
            <button
              type="button"
              className="icon-btn sidebar-collapse-btn"
              aria-expanded={!collapsed}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              onClick={onToggleCollapse}
            >
              {collapsed ? <ChevronRightIcon size={18} /> : <ChevronLeftIcon size={18} />}
            </button>
          )}
        </div>

        <nav className="sidebar-scroll" aria-label="Folders and views">
          <div className="nav-group">
            {(!collapsed || mobileOpen) && <div className="nav-group-label">Folders</div>}
            <ul className="nav-list">
              {folderItems.map((item) => (
                <li key={item.key}>
                  <button
                    type="button"
                    className={`nav-item ${item.active ? "is-active" : ""}`}
                    aria-current={item.active ? "page" : undefined}
                    aria-label={collapsed && !mobileOpen ? item.label : undefined}
                    title={item.label}
                    onClick={item.onClick}
                  >
                    <span className="nav-icon">{item.icon}</span>
                    {(!collapsed || mobileOpen) && (
                      <>
                        <span className="nav-label">{item.label}</span>
                        {item.badge !== undefined && (
                          <span className="nav-badge">{item.badge}</span>
                        )}
                      </>
                    )}
                  </button>
                </li>
              ))}
            </ul>
          </div>

          {(!collapsed || mobileOpen) && (
            <div className="nav-group">
              <div className="nav-group-header">
                <span className="nav-group-label">Labels</span>
                <button
                  type="button"
                  className="btn-inline-link"
                  onClick={() => setAddingLabel((v) => !v)}
                  aria-expanded={addingLabel}
                >
                  {addingLabel ? "Cancel" : "+ Add label"}
                </button>
              </div>

              {addingLabel && (
                <form className="label-creator" onSubmit={handleCreateLabel}>
                  <label htmlFor="new-label-input" className="sr-only">
                    New label name
                  </label>
                  <input
                    id="new-label-input"
                    type="text"
                    className="text-input text-input-compact"
                    value={newLabelValue}
                    onChange={(e) => setNewLabelValue(e.target.value)}
                    placeholder="Label name"
                    autoFocus
                  />
                  <button type="submit" className="btn btn-secondary btn-compact">
                    Add
                  </button>
                </form>
              )}

              {labels.length === 0 ? (
                <p className="nav-empty-note">No labels created yet.</p>
              ) : (
                <ul className="nav-list">
                  {labels.map((label) => (
                    <li key={label}>
                      <button
                        type="button"
                        className={`nav-item ${isLabelActive(label) ? "is-active" : ""}`}
                        aria-current={isLabelActive(label) ? "page" : undefined}
                        onClick={() => selectFolderOrVirtual({ kind: "label", label })}
                      >
                        <span className="nav-icon">
                          <TagIcon size={17} />
                        </span>
                        <span className="nav-label">{label}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <div className="nav-group">
            {(!collapsed || mobileOpen) && <div className="nav-group-label">Workspace</div>}
            <ul className="nav-list">
              <li>
                <button
                  type="button"
                  className={`nav-item ${activeView === "mail" ? "is-active" : ""}`}
                  aria-current={activeView === "mail" ? "page" : undefined}
                  aria-label={collapsed && !mobileOpen ? "Mail" : undefined}
                  title="Mail"
                  onClick={() => selectView("mail")}
                >
                  <span className="nav-icon">
                    <MailIcon size={18} />
                  </span>
                  {(!collapsed || mobileOpen) && <span className="nav-label">Mail</span>}
                </button>
              </li>
              <li>
                <button
                  type="button"
                  className={`nav-item ${activeView === "contacts" ? "is-active" : ""}`}
                  aria-current={activeView === "contacts" ? "page" : undefined}
                  aria-label={collapsed && !mobileOpen ? "Contacts & Beacons" : undefined}
                  title="Contacts & Beacons"
                  onClick={() => selectView("contacts")}
                >
                  <span className="nav-icon">
                    <UsersIcon size={18} />
                  </span>
                  {(!collapsed || mobileOpen) && (
                    <>
                      <span className="nav-label">Contacts &amp; Beacons</span>
                      <span className="nav-badge">{overview.contact_count}</span>
                      {overview.quarantined_intro_count > 0 && (
                        <span
                          className="nav-badge"
                          title={`${overview.quarantined_intro_count} quarantined introduction(s) awaiting review`}
                        >
                          +{overview.quarantined_intro_count}
                        </span>
                      )}
                    </>
                  )}
                </button>
              </li>
              <li>
                <button
                  type="button"
                  className={`nav-item ${activeView === "network" ? "is-active" : ""}`}
                  aria-current={activeView === "network" ? "page" : undefined}
                  aria-label={collapsed && !mobileOpen ? "Network & Airlock" : undefined}
                  title="Network & Airlock"
                  onClick={() => selectView("network")}
                >
                  <span className="nav-icon">
                    <NetworkIcon size={18} />
                  </span>
                  {(!collapsed || mobileOpen) && (
                    <span className="nav-label">Network &amp; Airlock</span>
                  )}
                </button>
              </li>
              <li>
                <button
                  type="button"
                  className={`nav-item ${activeView === "settings" ? "is-active" : ""}`}
                  aria-current={activeView === "settings" ? "page" : undefined}
                  aria-label={collapsed && !mobileOpen ? "Settings & Security" : undefined}
                  title="Settings & Security"
                  onClick={() => selectView("settings")}
                >
                  <span className="nav-icon">
                    <ShieldIcon size={18} />
                  </span>
                  {(!collapsed || mobileOpen) && (
                    <span className="nav-label">Settings &amp; Security</span>
                  )}
                </button>
              </li>
            </ul>
          </div>
        </nav>

        {(!collapsed || mobileOpen) && (
          <div className="sidebar-footer">
            <div className="sidebar-vault-name" title={overview.vault_path}>
              Vault: {basenameFromPath(overview.vault_path)}
            </div>
            <div className="sidebar-vault-meta">
              {overview.quorum_pair_count} quorum{" "}
              {overview.quorum_pair_count === 1 ? "pair" : "pairs"}
            </div>
          </div>
        )}
      </aside>
    </>
  );
}
