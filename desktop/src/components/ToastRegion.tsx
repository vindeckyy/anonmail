import { CloseIcon } from "./Icons";

export interface ToastNotice {
  id: number;
  kind: "info" | "success" | "error";
  message: string;
}

interface ToastRegionProps {
  notices: ToastNotice[];
  onDismiss: (id: number) => void;
}

export function ToastRegion({ notices, onDismiss }: ToastRegionProps) {
  return (
    <div className="toast-stack" aria-live="polite" aria-atomic="false">
      {notices.map((notice) => (
        <div
          key={notice.id}
          role={notice.kind === "error" ? "alert" : "status"}
          className={`toast-item toast-${notice.kind}`}
        >
          <span className="toast-text">{notice.message}</span>
          <button
            type="button"
            className="icon-btn toast-close"
            aria-label="Dismiss notification"
            onClick={() => onDismiss(notice.id)}
          >
            <CloseIcon size={16} />
          </button>
        </div>
      ))}
    </div>
  );
}
