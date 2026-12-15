import { useEffect, useRef, useState } from "react";
import {
  rpc,
  type AttachmentInputDto,
  type ContactDto,
  type ScrubbedAttachmentDto
} from "../types/rpc";
import {
  fileToBase64,
  formatBytes,
  isActiveAttachmentFile,
  MAX_PURB_PAYLOAD_BYTES
} from "../lib/format";
import {
  ClipIcon,
  CloseIcon,
  MaximizeIcon,
  MinimizeIcon,
  SendIcon
} from "./Icons";

export interface ComposeDraftState {
  draft_id_hex?: string;
  to: string;
  subject: string;
  body_text: string;
  burn_after_read: boolean;
  attachments: Array<{
    filename: string;
    content_type: string;
    data_base64: string;
    original_bytes: number;
    cleaned_bytes: number;
    metadata_stripped: boolean;
    sanitized: boolean;
  }>;
}

interface FloatingComposeProps {
  open: boolean;
  initialState: ComposeDraftState;
  contacts: ContactDto[];
  onClose: () => void;
  onDraftSaved: (draftIdHex: string) => void;
  onMailQueued: (msgIdHex: string, chunks: number) => void;
  onNotify: (kind: "info" | "success" | "error", message: string) => void;
}

type DockSize = "normal" | "expanded" | "minimized";

export function FloatingCompose({
  open,
  initialState,
  contacts,
  onClose,
  onDraftSaved,
  onMailQueued,
  onNotify
}: FloatingComposeProps) {
  const [dockSize, setDockSize] = useState<DockSize>("normal");
  const [draftIdHex, setDraftIdHex] = useState<string | undefined>(initialState.draft_id_hex);
  const [to, setTo] = useState(initialState.to);
  const [subject, setSubject] = useState(initialState.subject);
  const [bodyText, setBodyText] = useState(initialState.body_text);
  const [burnAfterRead, setBurnAfterRead] = useState(initialState.burn_after_read);
  const [attachments, setAttachments] = useState<ScrubbedAttachmentDto[]>(
    initialState.attachments
  );
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [scrubbing, setScrubbing] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [savingDraft, setSavingDraft] = useState(false);

  const toInputRef = useRef<HTMLInputElement>(null);
  const submittingRef = useRef(false);
  const scrubbingRef = useRef(false);
  const savingDraftRef = useRef(false);

  useEffect(() => {
    if (!open) {
      setDraftIdHex(undefined);
      setTo("");
      setSubject("");
      setBodyText("");
      setBurnAfterRead(false);
      setAttachments([]);
      setValidationError(null);
      setDockSize("normal");
      return;
    }
    setDraftIdHex(initialState.draft_id_hex);
    setTo(initialState.to);
    setSubject(initialState.subject);
    setBodyText(initialState.body_text);
    setBurnAfterRead(initialState.burn_after_read);
    setAttachments(initialState.attachments);
    setValidationError(null);
    setDockSize("normal");
    setTimeout(() => toInputRef.current?.focus(), 0);
  }, [initialState, open]);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        // Defer to modal backdrop if a confirmation modal is open
        if (document.querySelector(".modal-backdrop")) {
          return;
        }
        event.preventDefault();
        onClose();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  function toInputAttachments(): AttachmentInputDto[] {
    return attachments.map((att) => ({
      filename: att.filename,
      content_type: att.content_type,
      data_base64: att.data_base64
    }));
  }

  async function handleFileSelect(event: React.ChangeEvent<HTMLInputElement>) {
    const files = event.target.files;
    if (!files || files.length === 0) return;
    if (submittingRef.current || scrubbingRef.current || submitting || scrubbing) {
      event.target.value = "";
      return;
    }

    const fileList = Array.from(files);
    for (const file of fileList) {
      if (isActiveAttachmentFile(file.name, file.type || "")) {
        setValidationError(
          `Blocked active attachment "${file.name}": HTML, SVG, XML, script, and email files cannot be attached.`
        );
        event.target.value = "";
        return;
      }
    }

    const existingBytes = attachments.reduce((acc, item) => acc + item.cleaned_bytes, 0);
    const bodyBytes = new TextEncoder().encode(subject + bodyText).length;
    const incomingBytes = fileList.reduce((acc, f) => acc + f.size, 0);
    if (bodyBytes + existingBytes + incomingBytes > MAX_PURB_PAYLOAD_BYTES) {
      setValidationError(
        `Attachment payload exceeds the ${formatBytes(MAX_PURB_PAYLOAD_BYTES)} PURB message size cap.`
      );
      event.target.value = "";
      return;
    }

    scrubbingRef.current = true;
    setScrubbing(true);
    setValidationError(null);
    try {
      const scrubbedList: ScrubbedAttachmentDto[] = [];
      let cumulativeBytes = bodyBytes + existingBytes;
      for (const file of fileList) {
        const data_base64 = await fileToBase64(file);
        const scrubbed = await rpc.scrubAttachmentPreview({
          filename: file.name,
          content_type: file.type || "application/octet-stream",
          data_base64
        });
        cumulativeBytes += scrubbed.cleaned_bytes;
        if (cumulativeBytes > MAX_PURB_PAYLOAD_BYTES) {
          throw new Error(
            `Attachments exceed the ${formatBytes(MAX_PURB_PAYLOAD_BYTES)} PURB message size cap.`
          );
        }
        scrubbedList.push(scrubbed);
      }
      setAttachments((prev) => [...prev, ...scrubbedList]);
      const strippedTotal = scrubbedList.reduce(
        (acc, item) => acc + Math.max(0, item.original_bytes - item.cleaned_bytes),
        0
      );
      const anyUnscrubbed = scrubbedList.some((item) => !item.sanitized);
      if (anyUnscrubbed) {
        onNotify(
          "info",
          "Attached file(s): unscrubbed format (metadata stripping applies only to JPEG, PNG, and plain text)."
        );
      } else if (strippedTotal > 0) {
        onNotify("info", `Attachment sanitized: ${formatBytes(strippedTotal)} metadata stripped.`);
      } else {
        onNotify("info", `Attachment sanitized (${scrubbedList.length} file ready).`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to sanitize attachment.";
      setValidationError(msg);
    } finally {
      scrubbingRef.current = false;
      setScrubbing(false);
      event.target.value = "";
    }
  }

  async function handleSaveDraft() {
    if (
      savingDraftRef.current ||
      submittingRef.current ||
      scrubbingRef.current ||
      savingDraft ||
      submitting ||
      scrubbing
    ) {
      return;
    }
    setValidationError(null);
    savingDraftRef.current = true;
    setSavingDraft(true);
    try {
      const res = await rpc.saveDraft({
        draft_id_hex: draftIdHex,
        to: to.trim(),
        subject,
        body_text: bodyText,
        burn_after_read: burnAfterRead,
        attachments: toInputAttachments()
      });
      setDraftIdHex(res.id_hex);
      onDraftSaved(res.id_hex);
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : "Failed to save draft.");
    } finally {
      savingDraftRef.current = false;
      setSavingDraft(false);
    }
  }

  async function handleSend() {
    if (submittingRef.current || scrubbingRef.current || submitting || scrubbing) {
      return;
    }
    setValidationError(null);
    const trimmedTo = to.trim();
    if (!trimmedTo) {
      setValidationError("Enter a contact petname, alias, or Clearnet URL before queueing send.");
      toInputRef.current?.focus();
      return;
    }
    if (!subject.trim() && !bodyText.trim()) {
      setValidationError("Add a subject or message body before queueing send.");
      return;
    }
    const totalPayloadBytes =
      new TextEncoder().encode(subject + bodyText).length +
      attachments.reduce((acc, att) => acc + att.cleaned_bytes, 0);
    if (totalPayloadBytes > MAX_PURB_PAYLOAD_BYTES) {
      setValidationError(
        `Message and attachments exceed the ${formatBytes(MAX_PURB_PAYLOAD_BYTES)} PURB payload limit.`
      );
      return;
    }
    submittingRef.current = true;
    setSubmitting(true);
    try {
      const res = await rpc.sendMail({
        to: trimmedTo,
        subject: subject.trim() || "(No subject)",
        body_text: bodyText,
        burn_after_read: burnAfterRead,
        attachments: toInputAttachments(),
        draft_id_hex: draftIdHex
      });
      onMailQueued(res.msg_id_hex, res.chunks);
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : "Failed to queue encrypted send.");
    } finally {
      submittingRef.current = false;
      setSubmitting(false);
    }
  }

  function handleFormKeyDown(event: React.KeyboardEvent) {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      if (submittingRef.current || scrubbingRef.current || submitting || scrubbing) {
        return;
      }
      void handleSend();
    }
  }

  const matchingContacts = contacts.filter((c) => {
    const q = to.trim().toLowerCase();
    return !q || c.petname.toLowerCase().includes(q);
  });

  return (
    <section
      className={`compose-dock size-${dockSize}`}
      role="dialog"
      aria-label="Compose encrypted message"
      onKeyDown={handleFormKeyDown}
    >
      <header className="compose-header">
        <h2 className="compose-title">
          {subject.trim() ? subject.trim() : "New encrypted message"}
        </h2>
        <div className="compose-window-actions">
          <button
            type="button"
            className="icon-btn"
            aria-label={dockSize === "minimized" ? "Restore composer" : "Minimize composer"}
            title={dockSize === "minimized" ? "Restore composer" : "Minimize composer"}
            onClick={() =>
              setDockSize((prev) => (prev === "minimized" ? "normal" : "minimized"))
            }
          >
            <MinimizeIcon size={16} />
          </button>
          <button
            type="button"
            className="icon-btn"
            aria-label={dockSize === "expanded" ? "Restore composer size" : "Expand composer"}
            title={dockSize === "expanded" ? "Restore composer size" : "Expand composer"}
            onClick={() =>
              setDockSize((prev) => (prev === "expanded" ? "normal" : "expanded"))
            }
          >
            <MaximizeIcon size={15} />
          </button>
          <button
            type="button"
            className="icon-btn"
            aria-label="Close composer (Escape)"
            title="Close composer (Esc)"
            onClick={onClose}
          >
            <CloseIcon size={16} />
          </button>
        </div>
      </header>

      {dockSize !== "minimized" && (
        <form
          className="compose-body-form"
          onSubmit={(e) => {
            e.preventDefault();
            void handleSend();
          }}
          noValidate
        >
          {validationError && (
            <div className="inline-alert inline-alert-error" role="alert">
              {validationError}
            </div>
          )}

          <div className="compose-fields">
            <div className="compose-field-row">
              <label htmlFor="compose-to" className="compose-field-label">
                To
              </label>
              <div className="compose-to-wrap">
                <input
                  ref={toInputRef}
                  id="compose-to"
                  type="text"
                  role="combobox"
                  aria-expanded={showSuggestions && matchingContacts.length > 0}
                  aria-controls="compose-contact-suggestions"
                  aria-autocomplete="list"
                  list="compose-contact-datalist"
                  className="text-input compose-input"
                  value={to}
                  onFocus={() => setShowSuggestions(true)}
                  onBlur={() => setTimeout(() => setShowSuggestions(false), 150)}
                  onChange={(e) => {
                    setTo(e.target.value);
                    setShowSuggestions(true);
                  }}
                  placeholder="Contact petname, alice@host, or https://host/u/alice"
                  disabled={submitting}
                />
                <datalist id="compose-contact-datalist">
                  {contacts.map((c) => (
                    <option key={c.petname} value={c.petname} />
                  ))}
                </datalist>

                {showSuggestions && matchingContacts.length > 0 && (
                  <ul
                    id="compose-contact-suggestions"
                    role="listbox"
                    aria-label="Matching contacts"
                    className="compose-suggestions"
                  >
                    {matchingContacts.map((c) => (
                      <li key={c.petname}>
                        <button
                          type="button"
                          role="option"
                          aria-selected={to === c.petname}
                          className="suggestion-item"
                          onMouseDown={(e) => {
                            e.preventDefault();
                            setTo(c.petname);
                            setShowSuggestions(false);
                          }}
                        >
                          <span>{c.petname}</span>
                          <span className="suggestion-status">{c.status}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <div className="compose-field-row">
              <label htmlFor="compose-subject" className="compose-field-label">
                Subject
              </label>
              <input
                id="compose-subject"
                type="text"
                className="text-input compose-input"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="Subject line"
                disabled={submitting}
              />
            </div>

            <div className="compose-textarea-group">
              <label htmlFor="compose-body" className="sr-only">
                Message body
              </label>
              <textarea
                id="compose-body"
                className="compose-textarea"
                value={bodyText}
                onChange={(e) => setBodyText(e.target.value)}
                placeholder="Write your encrypted message..."
                rows={7}
                disabled={submitting}
              />
            </div>

            <div className="compose-options-row">
              <label htmlFor="compose-burn" className="checkbox-row">
                <input
                  id="compose-burn"
                  type="checkbox"
                  checked={burnAfterRead}
                  onChange={(e) => setBurnAfterRead(e.target.checked)}
                  disabled={submitting}
                />
                <span>Burn-on-read</span>
              </label>

              <label htmlFor="compose-file-input" className="btn btn-secondary btn-compact file-picker-btn">
                <ClipIcon size={15} />
                <span>{scrubbing ? "Sanitizing..." : "Attach & scrub"}</span>
                <input
                  id="compose-file-input"
                  type="file"
                  multiple
                  className="sr-only"
                  onChange={(e) => void handleFileSelect(e)}
                  disabled={submitting || scrubbing}
                />
              </label>
            </div>

            {attachments.length > 0 && (
              <ul className="compose-attachments-list" aria-label="Attached files">
                {attachments.map((att, index) => {
                  const strippedBytes = Math.max(0, att.original_bytes - att.cleaned_bytes);
                  return (
                    <li key={`${att.filename}-${index}`} className="compose-attachment-pill">
                      <span className="compose-attachment-info">
                        <strong>{att.filename}</strong>
                        <span>
                          {formatBytes(att.cleaned_bytes)}
                          {!att.sanitized
                            ? " (unscrubbed)"
                            : att.metadata_stripped
                              ? strippedBytes > 0
                                ? ` (${formatBytes(strippedBytes)} metadata stripped)`
                                : " (metadata stripped)"
                              : " (sanitized)"}
                        </span>
                      </span>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`Remove attachment ${att.filename}`}
                        onClick={() =>
                          setAttachments((prev) => prev.filter((_, idx) => idx !== index))
                        }
                      >
                        <CloseIcon size={14} />
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <footer className="compose-footer">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => void handleSaveDraft()}
              disabled={savingDraft || submitting}
            >
              {savingDraft ? "Saving..." : "Save Draft"}
            </button>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={submitting || scrubbing}
              title="Queue Encrypted Send (Cmd/Ctrl+Enter)"
            >
              <SendIcon size={15} />
              <span>{submitting ? "Queueing..." : "Queue Encrypted Send"}</span>
            </button>
          </footer>
        </form>
      )}
    </section>
  );
}
