const MIN_REALISTIC_UNIX_MS = 1_577_836_800_000; // 2020-01-01T00:00:00Z
const MAX_REALISTIC_UNIX_MS = 4_102_444_800_000; // 2100-01-01T00:00:00Z

/** Formats an epoch index cleanly without assuming raw Unix timestamps. */
export function formatEpoch(epoch: number): string {
  return `Epoch #${epoch}`;
}

/** Formats an approximate UTC date only when epoch * epochMs lands in a plausible date window. */
export function formatCoarseEpochUtc(epoch: number, epochMs: number): string | null {
  if (!Number.isFinite(epoch) || !Number.isFinite(epochMs) || epoch <= 0 || epochMs <= 0) {
    return null;
  }
  const approxTimestampMs = epoch * epochMs;
  if (approxTimestampMs < MIN_REALISTIC_UNIX_MS || approxTimestampMs > MAX_REALISTIC_UNIX_MS) {
    return null;
  }
  return `approx. ${new Date(approxTimestampMs).toISOString().replace("T", " ").slice(0, 16)} UTC`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/** Extracts 1 to 2 deterministic initials from a contact petname or alias. */
export function initialsForName(name: string): string {
  const cleaned = name.trim();
  if (!cleaned) {
    return "AM";
  }
  const tokens = cleaned
    .replace(/@.*/, "")
    .split(/[\s._-]+/)
    .filter(Boolean);
  if (tokens.length >= 2) {
    return `${tokens[0][0]}${tokens[1][0]}`.toUpperCase();
  }
  return cleaned.slice(0, 2).toUpperCase();
}

export function basenameFromPath(filePath: string): string {
  const parts = filePath.split(/[/\\]+/).filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : filePath;
}

/**
 * Inspects decoded leading magic bytes and returns a constant literal MIME type ONLY for
 * confirmed PNG or JPEG images, never trusting sender-supplied content_type strings.
 */
export function detectSafeImagePreviewMime(
  dataBase64: string
): "image/png" | "image/jpeg" | null {
  const cleaned = dataBase64.trim();
  if (!cleaned) {
    return null;
  }
  try {
    // Decode at least the first 8 raw bytes (12 base64 chars -> up to 9 bytes).
    const prefixLen = Math.min(cleaned.length, 16);
    const padded = cleaned.slice(0, prefixLen - (prefixLen % 4));
    if (padded.length < 4) {
      return null;
    }
    const binary = atob(padded);
    if (
      binary.length >= 4 &&
      binary.charCodeAt(0) === 0x89 &&
      binary.charCodeAt(1) === 0x50 &&
      binary.charCodeAt(2) === 0x4e &&
      binary.charCodeAt(3) === 0x47
    ) {
      return "image/png";
    }
    if (
      binary.length >= 3 &&
      binary.charCodeAt(0) === 0xff &&
      binary.charCodeAt(1) === 0xd8 &&
      binary.charCodeAt(2) === 0xff
    ) {
      return "image/jpeg";
    }
    return null;
  } catch {
    return null;
  }
}

export async function fileToBase64(file: File): Promise<string> {
  let bytes: Uint8Array;
  if (typeof file.arrayBuffer === "function") {
    const buffer = await file.arrayBuffer();
    bytes = new Uint8Array(buffer);
  } else {
    const dataUrl = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("Could not read attachment bytes."));
      reader.readAsDataURL(file);
    });
    const commaIdx = dataUrl.indexOf(",");
    return commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : "";
  }
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

/** Forces application/octet-stream so downloads never render attacker-controlled HTML or SVG. */
export function triggerAttachmentDownload(filename: string, dataBase64: string): void {
  const binary = atob(dataBase64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename || "attachment.bin";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const CLIPBOARD_CLEAR_MS = 45_000;
export const MAX_PURB_PAYLOAD_BYTES = 3_800_000;

const ACTIVE_ATTACHMENT_EXTS = [
  ".html",
  ".htm",
  ".svg",
  ".svgz",
  ".xhtml",
  ".xml",
  ".js",
  ".mjs",
  ".cjs",
  ".hta",
  ".eml",
  ".mhtml",
  ".mht"
];

const ACTIVE_ATTACHMENT_MIMES = new Set([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/xml",
  "application/xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
  "text/ecmascript",
  "application/ecmascript",
  "message/rfc822"
]);

/** Returns true if a file's extension or MIME type represents an active/scriptable attachment. */
export function isActiveAttachmentFile(filename: string, mimeType: string): boolean {
  const lowerName = filename.trim().toLowerCase();
  if (ACTIVE_ATTACHMENT_EXTS.some((ext) => lowerName.endsWith(ext))) {
    return true;
  }
  const baseMime = mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
  return ACTIVE_ATTACHMENT_MIMES.has(baseMime);
}

let sensitiveClipboardTimer: ReturnType<typeof setTimeout> | null = null;
let sensitiveClipboardActive = false;

/**
 * Copies sensitive text to the clipboard and schedules an app/module-level auto-clear timer
 * that survives view unmounts and can be flushed immediately on vault lock or app teardown.
 */
export async function copySensitiveText(
  value: string,
  clearMs = CLIPBOARD_CLEAR_MS
): Promise<boolean> {
  if (typeof navigator === "undefined" || !navigator.clipboard?.writeText) {
    return false;
  }
  try {
    await navigator.clipboard.writeText(value);
    sensitiveClipboardActive = true;
    if (sensitiveClipboardTimer !== null) {
      clearTimeout(sensitiveClipboardTimer);
    }
    sensitiveClipboardTimer = setTimeout(() => {
      clearSensitiveClipboard();
    }, clearMs);
    return true;
  } catch {
    return false;
  }
}

/** Immediately wipes the clipboard if AnonMail previously copied sensitive data into it. */
export function clearSensitiveClipboard(): void {
  if (sensitiveClipboardTimer !== null) {
    clearTimeout(sensitiveClipboardTimer);
    sensitiveClipboardTimer = null;
  }
  if (!sensitiveClipboardActive) {
    return;
  }
  sensitiveClipboardActive = false;
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText("").catch(() => {});
  }
}

/** Resets clipboard tracking state for tests without touching clipboard spies unnecessarily. */
export function resetSensitiveClipboardStateForTests(): void {
  if (sensitiveClipboardTimer !== null) {
    clearTimeout(sensitiveClipboardTimer);
    sensitiveClipboardTimer = null;
  }
  sensitiveClipboardActive = false;
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || !(target instanceof HTMLElement)) {
    return false;
  }
  const tag = target.tagName.toLowerCase();
  return (
    tag === "input" ||
    tag === "textarea" ||
    tag === "select" ||
    target.isContentEditable
  );
}
