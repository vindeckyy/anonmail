/** Formats an epoch index cleanly without assuming raw Unix timestamps. */
export function formatEpoch(epoch: number): string {
  return `Epoch #${epoch}`;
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

export function isPreviewableRasterImage(contentType: string): boolean {
  const normalized = contentType.toLowerCase().split(";")[0].trim();
  return normalized === "image/png" || normalized === "image/jpeg" || normalized === "image/jpg";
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

export function triggerAttachmentDownload(
  filename: string,
  contentType: string,
  dataBase64: string
): void {
  const binary = atob(dataBase64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: contentType || "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename || "attachment.bin";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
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
