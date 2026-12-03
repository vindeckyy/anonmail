import type { MailFolder, MessageSummaryDto } from "../types/rpc";
import { formatEpoch, initialsForName } from "../lib/format";
import type { MailboxFilter } from "./Sidebar";
import {
  ArchiveIcon,
  ClipIcon,
  ColumnsIcon,
  FlameShredIcon,
  RefreshIcon,
  RowsIcon,
  SearchIcon,
  StarIcon,
  TrashIcon,
  CloseIcon
} from "./Icons";

export type ListDensity = "comfortable" | "compact";
export type MailLayoutMode = "column" | "row";

export interface ListSubFilters {
  unreadOnly: boolean;
  hasAttachment: boolean;
  burnOnly: boolean;
}

interface MessageListProps {
  mailboxFilter: MailboxFilter;
  messages: MessageSummaryDto[];
  loading: boolean;
  error: string | null;
  selectedMessageId: string | null;
  checkedIds: string[];
  query: string;
  subFilters: ListSubFilters;
  density: ListDensity;
  layoutMode: MailLayoutMode;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
  onQueryChange: (value: string) => void;
  onSubFilterChange: (next: ListSubFilters) => void;
  onDensityChange: (density: ListDensity) => void;
  onLayoutModeChange: (mode: MailLayoutMode) => void;
  onRefresh: () => void;
  onSelectMessage: (msg: MessageSummaryDto) => void;
  onToggleChecked: (idHex: string) => void;
  onToggleSelectAll: () => void;
  onToggleStar: (msg: MessageSummaryDto) => void;
  onBulkUpdate: (patch: { folder?: MailFolder; read?: boolean }) => void;
  onBulkShred: () => void;
  onOpenCompose: () => void;
  onOpenNetwork: () => void;
}

function titleForFilter(filter: MailboxFilter): string {
  switch (filter.kind) {
    case "folder":
      return filter.folder.charAt(0).toUpperCase() + filter.folder.slice(1);
    case "starred":
      return "Starred";
    case "burn":
      return "Burn-on-read";
    case "label":
      return `Label: ${filter.label}`;
  }
}

export function MessageList({
  mailboxFilter,
  messages,
  loading,
  error,
  selectedMessageId,
  checkedIds,
  query,
  subFilters,
  density,
  layoutMode,
  searchInputRef,
  onQueryChange,
  onSubFilterChange,
  onDensityChange,
  onLayoutModeChange,
  onRefresh,
  onSelectMessage,
  onToggleChecked,
  onToggleSelectAll,
  onToggleStar,
  onBulkUpdate,
  onBulkShred,
  onOpenCompose,
  onOpenNetwork
}: MessageListProps) {
  const checkedSet = new Set(checkedIds);
  const allSelected = messages.length > 0 && messages.every((m) => checkedSet.has(m.id_hex));
  const someSelected = checkedIds.length > 0;
  const anySubFilter =
    subFilters.unreadOnly || subFilters.hasAttachment || subFilters.burnOnly || query.trim() !== "";

  function resetAllSubFilters() {
    onQueryChange("");
    onSubFilterChange({
      unreadOnly: false,
      hasAttachment: false,
      burnOnly: false
    });
  }

  return (
    <section className="message-list-pane" aria-label="Message list">
      <div className="list-header">
        <div className="list-title-row">
          <h1 className="list-heading">{titleForFilter(mailboxFilter)}</h1>
          <span className="list-count">
            {messages.length} {messages.length === 1 ? "message" : "messages"}
          </span>
        </div>

        <div className="search-field-wrap">
          <label htmlFor="mail-search" className="sr-only">
            Search messages
          </label>
          <span className="search-icon" aria-hidden="true">
            <SearchIcon size={16} />
          </span>
          <input
            ref={searchInputRef}
            id="mail-search"
            type="search"
            className="text-input search-input"
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            placeholder="Search subject, contact, or text (/)"
          />
          {query && (
            <button
              type="button"
              className="icon-btn search-clear-btn"
              aria-label="Clear search"
              onClick={() => onQueryChange("")}
            >
              <CloseIcon size={15} />
            </button>
          )}
        </div>

        <div className="filter-chips-row" role="group" aria-label="Message filters">
          <button
            type="button"
            className={`chip-btn ${
              !subFilters.unreadOnly && !subFilters.hasAttachment && !subFilters.burnOnly
                ? "is-active"
                : ""
            }`}
            aria-pressed={
              !subFilters.unreadOnly && !subFilters.hasAttachment && !subFilters.burnOnly
            }
            onClick={() =>
              onSubFilterChange({ unreadOnly: false, hasAttachment: false, burnOnly: false })
            }
          >
            All
          </button>
          <button
            type="button"
            className={`chip-btn ${subFilters.unreadOnly ? "is-active" : ""}`}
            aria-pressed={subFilters.unreadOnly}
            onClick={() =>
              onSubFilterChange({ ...subFilters, unreadOnly: !subFilters.unreadOnly })
            }
          >
            Unread
          </button>
          <button
            type="button"
            className={`chip-btn ${subFilters.hasAttachment ? "is-active" : ""}`}
            aria-pressed={subFilters.hasAttachment}
            onClick={() =>
              onSubFilterChange({ ...subFilters, hasAttachment: !subFilters.hasAttachment })
            }
          >
            Attachments
          </button>
          <button
            type="button"
            className={`chip-btn ${subFilters.burnOnly ? "is-active" : ""}`}
            aria-pressed={subFilters.burnOnly}
            onClick={() => onSubFilterChange({ ...subFilters, burnOnly: !subFilters.burnOnly })}
          >
            Burn-on-read
          </button>
        </div>

        <div className="list-toolbar-row">
          <label htmlFor="select-all-messages" className="select-all-label">
            <input
              id="select-all-messages"
              type="checkbox"
              checked={allSelected}
              onChange={onToggleSelectAll}
              disabled={messages.length === 0}
            />
            <span>Select All</span>
          </label>

          <div className="list-toolbar-actions">
            <button
              type="button"
              className="btn btn-ghost btn-compact"
              onClick={() =>
                onDensityChange(density === "comfortable" ? "compact" : "comfortable")
              }
              aria-pressed={density === "compact"}
              title="Switch message list density"
            >
              {density === "comfortable" ? "Comfortable" : "Compact"}
            </button>

            <button
              type="button"
              className="btn btn-ghost btn-compact layout-toggle-btn"
              onClick={() => onLayoutModeChange(layoutMode === "column" ? "row" : "column")}
              aria-pressed={layoutMode === "row"}
              title={
                layoutMode === "column"
                  ? "Switch to horizontal row split"
                  : "Switch to 3-pane column split"
              }
            >
              {layoutMode === "column" ? <RowsIcon size={15} /> : <ColumnsIcon size={15} />}
              <span>{layoutMode === "column" ? "Column" : "Row"}</span>
            </button>

            <button
              type="button"
              className="icon-btn"
              onClick={onRefresh}
              aria-label="Refresh messages"
              title="Refresh messages"
            >
              <RefreshIcon size={16} />
            </button>
          </div>
        </div>

        {someSelected && (
          <div className="bulk-bar" role="region" aria-label="Bulk message actions">
            <span className="bulk-count">{checkedIds.length} selected</span>
            <div className="bulk-actions">
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={() => onBulkUpdate({ read: true })}
              >
                Mark read
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={() => onBulkUpdate({ read: false })}
              >
                Mark unread
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={() => onBulkUpdate({ folder: "archive" })}
              >
                <ArchiveIcon size={14} />
                <span>Archive</span>
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={() => onBulkUpdate({ folder: "trash" })}
              >
                <TrashIcon size={14} />
                <span>Trash</span>
              </button>
              <button
                type="button"
                className="btn btn-danger btn-compact"
                onClick={onBulkShred}
              >
                <FlameShredIcon size={14} />
                <span>Shred permanently</span>
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="list-scroll">
        {error && (
          <div className="pane-state pane-state-error" role="alert">
            <p className="state-title">Could not load messages</p>
            <p className="state-detail">{error}</p>
            <button type="button" className="btn btn-secondary" onClick={onRefresh}>
              Retry
            </button>
          </div>
        )}

        {loading && messages.length === 0 && !error && (
          <div className="pane-state" role="status">
            <p className="state-title">Loading encrypted messages...</p>
            <p className="state-detail">Reading partition index from local vault.</p>
          </div>
        )}

        {!loading && !error && messages.length === 0 && (
          <div className="pane-state">
            {anySubFilter ? (
              <>
                <p className="state-title">No matching messages</p>
                <p className="state-detail">
                  No entries in {titleForFilter(mailboxFilter)} match your current search or filter.
                </p>
                <button type="button" className="btn btn-secondary" onClick={resetAllSubFilters}>
                  Clear filters
                </button>
              </>
            ) : (
              <>
                <p className="state-title">{titleForFilter(mailboxFilter)} is empty</p>
                <p className="state-detail">
                  {mailboxFilter.kind === "folder" && mailboxFilter.folder === "inbox"
                    ? "Compose a message to a contact, or run a Loopback NMEP/1 Test Drop in Network & Airlock to verify live epoch delivery."
                    : "Messages moved or saved to this view will appear here."}
                </p>
                <div className="state-actions">
                  <button type="button" className="btn btn-primary" onClick={onOpenCompose}>
                    New message
                  </button>
                  {mailboxFilter.kind === "folder" && mailboxFilter.folder === "inbox" && (
                    <button type="button" className="btn btn-secondary" onClick={onOpenNetwork}>
                      Open Network &amp; Airlock
                    </button>
                  )}
                </div>
              </>
            )}
          </div>
        )}

        {messages.length > 0 && (
          <ul className={`message-rows density-${density}`}>
            {messages.map((msg) => {
              const isSelected = msg.id_hex === selectedMessageId;
              const isChecked = checkedSet.has(msg.id_hex);
              const peerDisplay =
                msg.direction === "outbound"
                  ? `To: ${msg.petname || "Recipient"}`
                  : msg.petname || "Anonymous drop";

              return (
                <li
                  key={msg.id_hex}
                  className={`message-row ${isSelected ? "is-selected" : ""} ${
                    !msg.read ? "is-unread" : ""
                  }`}
                >
                  <div className="row-checkbox-cell">
                    <input
                      type="checkbox"
                      checked={isChecked}
                      onChange={() => onToggleChecked(msg.id_hex)}
                      aria-label={`Select message ${msg.subject || msg.petname}`}
                    />
                  </div>

                  <button
                    type="button"
                    className="row-main-btn"
                    onClick={() => onSelectMessage(msg)}
                    aria-current={isSelected ? "true" : undefined}
                  >
                    <span className="row-avatar" aria-hidden="true">
                      {initialsForName(msg.petname)}
                    </span>

                    <span className="row-content">
                      <span className="row-top-line">
                        <span className="row-peer">{peerDisplay}</span>
                        <span className="row-epoch">{formatEpoch(msg.epoch_utc)}</span>
                      </span>

                      <span className="row-subject-line">
                        <span className="row-subject">{msg.subject || "(No subject)"}</span>
                        <span className="row-flags">
                          {msg.burn_after_read && (
                            <span className="flag-burn" title="Burn after read">
                              <FlameShredIcon size={12} />
                              <span>Burn</span>
                            </span>
                          )}
                          {msg.has_attachments && (
                            <span className="flag-attach" title="Has attachments">
                              <ClipIcon size={13} />
                              <span className="sr-only">Attachment</span>
                            </span>
                          )}
                        </span>
                      </span>

                      {density === "comfortable" && (
                        <span className="row-snippet">
                          {msg.burn_after_read
                            ? "Sealed burn-on-read message (open to shred blocks)"
                            : msg.snippet || "Encrypted PURB message body"}
                        </span>
                      )}

                      {msg.labels.length > 0 && (
                        <span className="row-labels">
                          {msg.labels.slice(0, 3).map((label) => (
                            <span key={label} className="inline-label-tag">
                              {label}
                            </span>
                          ))}
                        </span>
                      )}
                    </span>
                  </button>

                  <button
                    type="button"
                    className={`icon-btn row-star-btn ${msg.starred ? "is-starred" : ""}`}
                    aria-pressed={msg.starred}
                    aria-label={msg.starred ? "Remove star" : "Star message"}
                    onClick={() => onToggleStar(msg)}
                  >
                    <StarIcon size={16} filled={msg.starred} />
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}
