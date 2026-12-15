import { useEffect, useState } from "react";
import type { MailFolder, MessageDetailDto, MessageSummaryDto } from "../types/rpc";
import {
  detectSafeImagePreviewMime,
  formatBytes,
  formatCoarseEpochUtc,
  formatEpoch,
  initialsForName,
  triggerAttachmentDownload
} from "../lib/format";
import {
  ArchiveIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ClipIcon,
  DownloadIcon,
  EditPenIcon,
  FlameShredIcon,
  ForwardIcon,
  InboxIcon,
  ReplyIcon,
  ShieldIcon,
  StarIcon,
  TagIcon,
  TrashIcon
} from "./Icons";

export type ReaderState =
  | { kind: "empty" }
  | { kind: "loading"; meta?: MessageSummaryDto }
  | { kind: "error"; message: string; idHex: string }
  | { kind: "burn_gate"; meta: MessageSummaryDto }
  | { kind: "detail"; detail: MessageDetailDto };

interface MessageReaderProps {
  state: ReaderState;
  epochMs: number;
  allLabels: string[];
  onBackMobile: () => void;
  onConfirmBurnRead: (idHex: string) => void;
  onCancelBurnGate: () => void;
  onRetryRead: (idHex: string) => void;
  onOpenCompose: () => void;
  onReply: (detail: MessageDetailDto) => void;
  onForward: (detail: MessageDetailDto) => void;
  onResumeDraft: (detail: MessageDetailDto) => void;
  onToggleStar: (meta: MessageSummaryDto) => void;
  onMarkUnread: (idHex: string) => void;
  onMoveFolder: (idHex: string, folder: MailFolder) => void;
  onUpdateLabels: (idHex: string, labels: string[]) => void;
  onRequestShred: (meta: MessageSummaryDto) => void;
}

export function MessageReader({
  state,
  epochMs,
  allLabels,
  onBackMobile,
  onConfirmBurnRead,
  onCancelBurnGate,
  onRetryRead,
  onOpenCompose,
  onReply,
  onForward,
  onResumeDraft,
  onToggleStar,
  onMarkUnread,
  onMoveFolder,
  onUpdateLabels,
  onRequestShred
}: MessageReaderProps) {
  const [cryptoOpen, setCryptoOpen] = useState(false);
  const [labelMenuOpen, setLabelMenuOpen] = useState(false);
  const [customLabel, setCustomLabel] = useState("");
  const [revealedPreviews, setRevealedPreviews] = useState<Record<number, boolean>>({});

  const activeMessageId = state.kind === "detail" ? state.detail.meta.id_hex : null;
  useEffect(() => {
    setRevealedPreviews({});
    setLabelMenuOpen(false);
  }, [activeMessageId]);

  if (state.kind === "empty") {
    return (
      <section className="reader-pane reader-empty" aria-label="Message reader">
        <div className="pane-state">
          <p className="state-title">No message selected</p>
          <p className="state-detail">
            Select a message from the list to decrypt its PURB payload, or start a new encrypted
            message.
          </p>
          <button type="button" className="btn btn-primary" onClick={onOpenCompose}>
            New message
          </button>
        </div>
      </section>
    );
  }

  if (state.kind === "loading") {
    return (
      <section className="reader-pane" aria-label="Message reader">
        <div className="reader-mobile-bar">
          <button type="button" className="btn btn-ghost" onClick={onBackMobile}>
            <ChevronLeftIcon size={17} />
            <span>Back to messages</span>
          </button>
        </div>
        <div className="pane-state" role="status">
          <p className="state-title">Decrypting vault blocks...</p>
          <p className="state-detail">
            {state.meta?.subject || "Authenticating XChaCha20-Poly1305 message payload."}
          </p>
        </div>
      </section>
    );
  }

  if (state.kind === "error") {
    return (
      <section className="reader-pane" aria-label="Message reader">
        <div className="reader-mobile-bar">
          <button type="button" className="btn btn-ghost" onClick={onBackMobile}>
            <ChevronLeftIcon size={17} />
            <span>Back to messages</span>
          </button>
        </div>
        <div className="pane-state pane-state-error" role="alert">
          <p className="state-title">Failed to decrypt message</p>
          <p className="state-detail">{state.message}</p>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => onRetryRead(state.idHex)}
          >
            Retry decryption
          </button>
        </div>
      </section>
    );
  }

  if (state.kind === "burn_gate") {
    const { meta } = state;
    return (
      <section className="reader-pane" aria-label="Burn-on-read privacy gate">
        <div className="reader-mobile-bar">
          <button type="button" className="btn btn-ghost" onClick={onBackMobile}>
            <ChevronLeftIcon size={17} />
            <span>Back to messages</span>
          </button>
        </div>

        <div className="burn-gate-card">
          <div className="burn-gate-badge">
            <FlameShredIcon size={20} />
            <span>Burn-on-read privacy gate</span>
          </div>

          <h2 className="burn-gate-title">{meta.subject || "(No subject)"}</h2>

          <dl className="burn-meta-grid">
            <div>
              <dt>Peer</dt>
              <dd>{meta.petname || "Anonymous drop"}</dd>
            </div>
            <div>
              <dt>Epoch</dt>
              <dd>{formatEpoch(meta.epoch_utc)}</dd>
            </div>
            <div>
              <dt>Direction</dt>
              <dd>{meta.direction === "inbound" ? "Inbound" : "Outbound"}</dd>
            </div>
          </dl>

          <p className="burn-gate-warning">
            Decrypting this message will immediately overwrite its encrypted vault blocks on disk
            with random bytes. Once you leave this screen or lock the vault, the message cannot be
            opened again.
          </p>

          <div className="burn-gate-actions">
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => onConfirmBurnRead(meta.id_hex)}
            >
              <FlameShredIcon size={17} />
              <span>Decrypt and Shred Vault Blocks</span>
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={onCancelBurnGate}
            >
              Keep Sealed
            </button>
          </div>
        </div>
      </section>
    );
  }

  const { detail } = state;
  const { meta } = detail;
  const isBurned = detail.burned_now;
  const coarseUtcLabel = formatCoarseEpochUtc(meta.epoch_utc, epochMs);

  function toggleLabel(label: string) {
    if (isBurned) return;
    const exists = meta.labels.includes(label);
    const next = exists ? meta.labels.filter((l) => l !== label) : [...meta.labels, label];
    onUpdateLabels(meta.id_hex, next);
  }

  function addCustomLabel(event: React.FormEvent) {
    event.preventDefault();
    if (isBurned) return;
    const cleaned = customLabel.trim();
    if (!cleaned) return;
    if (!meta.labels.includes(cleaned)) {
      onUpdateLabels(meta.id_hex, [...meta.labels, cleaned]);
    }
    setCustomLabel("");
  }

  const labelCandidates = Array.from(new Set([...allLabels, ...meta.labels])).sort();

  return (
    <section className="reader-pane" aria-label="Message reader">
      <div className="reader-mobile-bar">
        <button type="button" className="btn btn-ghost" onClick={onBackMobile}>
          <ChevronLeftIcon size={17} />
          <span>Back to messages</span>
        </button>
      </div>

      <div className="reader-toolbar" role="toolbar" aria-label="Message actions">
        <button type="button" className="btn btn-secondary btn-compact" onClick={() => onReply(detail)}>
          <ReplyIcon size={15} />
          <span>Reply</span>
        </button>
        <button
          type="button"
          className="btn btn-secondary btn-compact"
          onClick={() => onForward(detail)}
        >
          <ForwardIcon size={15} />
          <span>Forward</span>
        </button>

        {meta.folder === "drafts" && (
          <button
            type="button"
            className="btn btn-primary btn-compact"
            onClick={() => onResumeDraft(detail)}
          >
            <EditPenIcon size={15} />
            <span>Edit draft</span>
          </button>
        )}

        <div className="label-popover-wrap">
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            aria-expanded={!isBurned && labelMenuOpen}
            disabled={isBurned}
            onClick={() => setLabelMenuOpen((v) => !v)}
          >
            <TagIcon size={15} />
            <span>Label</span>
          </button>

          {!isBurned && labelMenuOpen && (
            <div className="label-popover" role="region" aria-label="Manage message labels">
              <div className="label-popover-list">
                {labelCandidates.length === 0 ? (
                  <p className="label-popover-empty">Create a label below to tag this message.</p>
                ) : (
                  labelCandidates.map((label) => (
                    <label key={label} className="checkbox-row label-check-row">
                      <input
                        type="checkbox"
                        checked={meta.labels.includes(label)}
                        onChange={() => toggleLabel(label)}
                      />
                      <span>{label}</span>
                    </label>
                  ))
                )}
              </div>
              <form className="label-popover-form" onSubmit={addCustomLabel}>
                <label htmlFor="reader-new-label" className="sr-only">
                  Apply new label
                </label>
                <input
                  id="reader-new-label"
                  type="text"
                  className="text-input text-input-compact"
                  value={customLabel}
                  onChange={(e) => setCustomLabel(e.target.value)}
                  placeholder="New label"
                />
                <button type="submit" className="btn btn-primary btn-compact">
                  Apply
                </button>
              </form>
            </div>
          )}
        </div>

        <button
          type="button"
          className="btn btn-secondary btn-compact"
          onClick={() => onToggleStar(meta)}
          aria-pressed={meta.starred}
          disabled={isBurned}
        >
          <StarIcon size={15} filled={meta.starred} />
          <span>{meta.starred ? "Starred" : "Star"}</span>
        </button>

        <button
          type="button"
          className="btn btn-secondary btn-compact"
          onClick={() => onMarkUnread(meta.id_hex)}
          disabled={isBurned}
        >
          <span>Mark unread</span>
        </button>

        {meta.folder !== "archive" ? (
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            onClick={() => onMoveFolder(meta.id_hex, "archive")}
            disabled={isBurned}
          >
            <ArchiveIcon size={15} />
            <span>Archive</span>
          </button>
        ) : (
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            onClick={() => onMoveFolder(meta.id_hex, "inbox")}
            disabled={isBurned}
          >
            <InboxIcon size={15} />
            <span>Move to Inbox</span>
          </button>
        )}

        {meta.folder !== "trash" ? (
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            onClick={() => onMoveFolder(meta.id_hex, "trash")}
            disabled={isBurned}
          >
            <TrashIcon size={15} />
            <span>Trash</span>
          </button>
        ) : (
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            onClick={() => onMoveFolder(meta.id_hex, "inbox")}
            disabled={isBurned}
          >
            <InboxIcon size={15} />
            <span>Restore to Inbox</span>
          </button>
        )}

        <button
          type="button"
          className="btn btn-danger btn-compact"
          onClick={() => onRequestShred(meta)}
          disabled={isBurned}
        >
          <FlameShredIcon size={15} />
          <span>Shred</span>
        </button>
      </div>

      {detail.burned_now && (
        <div className="inline-alert inline-alert-warn" role="status">
          Vault blocks for this burn-on-read message have been overwritten with random bytes on
          disk. It remains visible here only until you navigate away or lock the vault.
        </div>
      )}

      <article className="reader-article">
        <header className="reader-header">
          <h2 className="reader-subject">{meta.subject || "(No subject)"}</h2>

          <div className="reader-meta-row">
            <span className="row-avatar reader-avatar" aria-hidden="true">
              {initialsForName(meta.petname)}
            </span>

            <div className="reader-meta-fields">
              <div className="reader-peer-line">
                <strong>
                  {meta.direction === "outbound"
                    ? `To: ${detail.to_target || meta.petname || "Recipient"}`
                    : `From: ${meta.petname || "Anonymous drop"}`}
                </strong>
                <span className="mono-chip">
                  {formatEpoch(meta.epoch_utc)}
                  {coarseUtcLabel ? ` (${coarseUtcLabel})` : ""}
                </span>
              </div>

              <div className="reader-submeta-line">
                <span>
                  {meta.direction === "outbound" ? "Outbound PURB" : "Inbound PURB"}
                </span>
                {detail.to_target && meta.direction === "inbound" && (
                  <span>Target: {detail.to_target}</span>
                )}
                {meta.burn_after_read && (
                  <span className="flag-burn">
                    <FlameShredIcon size={12} />
                    <span>Burn-on-read</span>
                  </span>
                )}
              </div>
            </div>
          </div>

          {meta.labels.length > 0 && (
            <div className="reader-labels">
              {meta.labels.map((label) => (
                <span key={label} className="inline-label-pill">
                  <span>{label}</span>
                  {!isBurned && (
                    <button
                      type="button"
                      className="label-remove-btn"
                      aria-label={`Remove label ${label}`}
                      onClick={() =>
                        onUpdateLabels(
                          meta.id_hex,
                          meta.labels.filter((item) => item !== label)
                        )
                      }
                    >
                      x
                    </button>
                  )}
                </span>
              ))}
            </div>
          )}

          <div className="crypto-panel">
            <button
              type="button"
              className="crypto-toggle-btn"
              aria-expanded={cryptoOpen}
              onClick={() => setCryptoOpen((v) => !v)}
            >
              <span className="crypto-toggle-left">
                <ShieldIcon size={16} />
                <span>Cryptographic &amp; Deniability Details</span>
              </span>
              <ChevronDownIcon size={16} />
            </button>

            {cryptoOpen && (
              <dl className="crypto-details-grid">
                <div>
                  <dt>Verification summary</dt>
                  <dd>{detail.security_summary || "Verified bilateral session MAC"}</dd>
                </div>
                <div>
                  <dt>Message ID</dt>
                  <dd className="mono-text">{meta.id_hex}</dd>
                </div>
                <div>
                  <dt>Cipher &amp; authorship model</dt>
                  <dd>
                    X25519 + ML-KEM-768 bilateral ratchet, 4096-byte PURB chunks,
                    designated-verifier BLAKE3 MAC (no third-party signature)
                  </dd>
                </div>
                <div>
                  <dt>Vault block policy</dt>
                  <dd>
                    {meta.burn_after_read
                      ? "CSPRNG overwrite on decrypt"
                      : "Standard encrypted vault blocks"}
                  </dd>
                </div>
              </dl>
            )}
          </div>
        </header>

        <div className="reader-body">
          {detail.body_text || "(Empty message body)"}
        </div>

        {detail.attachments.length > 0 && (
          <section className="attachments-section" aria-label="Attachments">
            <h3 className="attachments-heading">
              <ClipIcon size={16} />
              <span>
                Attachments ({detail.attachments.length})
              </span>
            </h3>
            <ul className="attachment-cards">
              {detail.attachments.map((att, idx) => {
                const safePreviewMime =
                  att.sanitized && att.data_base64
                    ? detectSafeImagePreviewMime(att.data_base64)
                    : null;
                const previewVisible = Boolean(safePreviewMime && revealedPreviews[idx]);
                return (
                  <li key={`${att.filename}-${idx}`} className="attachment-card">
                    <div className="attachment-card-top">
                      <div>
                        <div className="attachment-name">
                          <span>{att.filename}</span>
                          <span
                            className={`attachment-status-badge ${
                              att.sanitized ? "is-sanitized" : "is-unscrubbed"
                            }`}
                          >
                            {att.sanitized ? "sanitized" : "unscrubbed"}
                          </span>
                        </div>
                        <div className="attachment-meta">
                          {att.content_type} | {formatBytes(att.size_bytes)}
                        </div>
                      </div>
                      <div className="attachment-card-actions">
                        {safePreviewMime && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-compact"
                            onClick={() =>
                              setRevealedPreviews((prev) => ({
                                ...prev,
                                [idx]: !prev[idx]
                              }))
                            }
                          >
                            <span>{previewVisible ? "Hide preview" : "Preview image"}</span>
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary btn-compact"
                          onClick={() => triggerAttachmentDownload(att.filename, att.data_base64)}
                        >
                          <DownloadIcon size={15} />
                          <span>Download</span>
                        </button>
                      </div>
                    </div>

                    {previewVisible && safePreviewMime && att.data_base64 && (
                      <div className="attachment-preview-wrap">
                        <img
                          src={`data:${safePreviewMime};base64,${att.data_base64}`}
                          alt={`Sanitized attachment ${att.filename}`}
                          className="attachment-preview-img"
                        />
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        )}
      </article>
    </section>
  );
}
