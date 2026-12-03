import type { SVGProps } from "react";

interface IconProps extends SVGProps<SVGSVGElement> {
  size?: number;
}

function baseProps(size: number, props: SVGProps<SVGSVGElement>): SVGProps<SVGSVGElement> {
  return {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.85,
    strokeLinecap: "square",
    strokeLinejoin: "miter",
    "aria-hidden": true,
    ...props
  };
}

export function SealMarkIcon({ size = 20, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polygon points="8,2 16,2 22,8 22,16 16,22 8,22 2,16 2,8" />
      <rect x="7" y="8" width="10" height="8" />
      <polyline points="7,8 12,13 17,8" />
    </svg>
  );
}

export function MailIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="3" y="5" width="18" height="14" />
      <polyline points="3,6 12,13 21,6" />
    </svg>
  );
}

export function EditPenIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M12 20h9" />
      <polygon points="16.5,3.5 20.5,7.5 8,20 4,20 4,16" />
    </svg>
  );
}

export function InboxIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polygon points="4,4 20,4 22,14 22,20 2,20 2,14" />
      <polyline points="2,14 8,14 10,17 14,17 16,14 22,14" />
    </svg>
  );
}

export function DraftIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polygon points="5,3 15,3 19,7 19,21 5,21" />
      <polyline points="15,3 15,7 19,7" />
      <line x1="8" y1="12" x2="16" y2="12" />
      <line x1="8" y1="16" x2="14" y2="16" />
    </svg>
  );
}

export function SendIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polygon points="22,2 11,13 15,22 22,2" />
      <polygon points="22,2 2,9 11,13" />
    </svg>
  );
}

export function StarIcon({
  size = 18,
  filled = false,
  ...props
}: IconProps & { filled?: boolean }) {
  return (
    <svg
      {...baseProps(size, props)}
      fill={filled ? "currentColor" : "none"}
    >
      <polygon points="12,2.5 14.9,8.6 21.6,9.5 16.7,14.2 17.9,20.9 12,17.7 6.1,20.9 7.3,14.2 2.4,9.5 9.1,8.6" />
    </svg>
  );
}

export function FlameShredIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polygon points="12,2 19,9 19,17 12,22 5,17 5,9" />
      <line x1="9" y1="9" x2="15" y2="15" />
      <line x1="15" y1="9" x2="9" y2="15" />
    </svg>
  );
}

export function ArchiveIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="2" y="4" width="20" height="5" />
      <rect x="4" y="9" width="16" height="11" />
      <line x1="9" y1="13" x2="15" y2="13" />
    </svg>
  );
}

export function TrashIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <line x1="3" y1="6" x2="21" y2="6" />
      <polyline points="8,6 8,3 16,3 16,6" />
      <polygon points="5,6 19,6 18,21 6,21" />
      <line x1="10" y1="10" x2="10" y2="17" />
      <line x1="14" y1="10" x2="14" y2="17" />
    </svg>
  );
}

export function TagIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polygon points="3,3 12,3 21,12 12,21 3,12" />
      <rect x="7" y="7" width="2" height="2" fill="currentColor" />
    </svg>
  );
}

export function UsersIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="5" y="4" width="7" height="7" />
      <path d="M2 20v-4h13v4" />
      <rect x="15" y="6" width="5" height="5" />
      <path d="M16 14h6v6" />
    </svg>
  );
}

export function NetworkIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="9" y="2" width="6" height="6" />
      <rect x="2" y="16" width="6" height="6" />
      <rect x="16" y="16" width="6" height="6" />
      <line x1="12" y1="8" x2="12" y2="12" />
      <polyline points="5,16 5,12 19,12 19,16" />
    </svg>
  );
}

export function ShieldIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polygon points="12,2 20,5 20,13 12,22 4,13 4,5" />
      <polyline points="8.5,12 11,14.5 16,9.5" />
    </svg>
  );
}

export function SearchIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <circle cx="10.5" cy="10.5" r="6.5" />
      <line x1="15.5" y1="15.5" x2="21" y2="21" />
    </svg>
  );
}

export function ClipIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M20.5 11.5l-8.5 8.5a5 5 0 0 1-7-7l9-9a3.2 3.2 0 0 1 4.5 4.5l-9 9a1.5 1.5 0 0 1-2.1-2.1l8-8" />
    </svg>
  );
}

export function SunIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <circle cx="12" cy="12" r="4" />
      <line x1="12" y1="2" x2="12" y2="5" />
      <line x1="12" y1="19" x2="12" y2="22" />
      <line x1="2" y1="12" x2="5" y2="12" />
      <line x1="19" y1="12" x2="22" y2="12" />
      <line x1="4.9" y1="4.9" x2="7.1" y2="7.1" />
      <line x1="16.9" y1="16.9" x2="19.1" y2="19.1" />
      <line x1="4.9" y1="19.1" x2="7.1" y2="16.9" />
      <line x1="16.9" y1="7.1" x2="19.1" y2="4.9" />
    </svg>
  );
}

export function MoonIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5Z" />
    </svg>
  );
}

export function MenuIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <line x1="3" y1="6" x2="21" y2="6" />
      <line x1="3" y1="12" x2="21" y2="12" />
      <line x1="3" y1="18" x2="21" y2="18" />
    </svg>
  );
}

export function ChevronLeftIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polyline points="15,5 8,12 15,19" />
    </svg>
  );
}

export function ChevronRightIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polyline points="9,5 16,12 9,19" />
    </svg>
  );
}

export function ChevronDownIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polyline points="5,9 12,16 19,9" />
    </svg>
  );
}

export function CloseIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <line x1="5" y1="5" x2="19" y2="19" />
      <line x1="19" y1="5" x2="5" y2="19" />
    </svg>
  );
}

export function MinimizeIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <line x1="5" y1="17" x2="19" y2="17" />
    </svg>
  );
}

export function MaximizeIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="4" y="4" width="16" height="16" />
      <polyline points="14,4 20,4 20,10" />
    </svg>
  );
}

export function ColumnsIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="3" y="4" width="18" height="16" />
      <line x1="10" y1="4" x2="10" y2="20" />
    </svg>
  );
}

export function RowsIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="3" y="4" width="18" height="16" />
      <line x1="3" y1="11" x2="21" y2="11" />
    </svg>
  );
}

export function RefreshIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M20 11a8 8 0 0 0-14-4.5" />
      <polyline points="4,4 4,9 9,9" />
      <path d="M4 13a8 8 0 0 0 14 4.5" />
      <polyline points="20,20 20,15 15,15" />
    </svg>
  );
}

export function LockIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="4" y="11" width="16" height="10" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </svg>
  );
}

export function ReplyIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polyline points="9,6 4,11 9,16" />
      <path d="M4 11h11a5 5 0 0 1 5 5v3" />
    </svg>
  );
}

export function ForwardIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <polyline points="15,6 20,11 15,16" />
      <path d="M20 11H9a5 5 0 0 0-5 5v3" />
    </svg>
  );
}

export function CopyIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="8" y="8" width="12" height="12" />
      <polyline points="4,16 4,4 16,4" />
    </svg>
  );
}

export function DownloadIcon({ size = 18, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <line x1="12" y1="3" x2="12" y2="15" />
      <polyline points="7,10 12,15 17,10" />
      <polyline points="4,17 4,21 20,21 20,17" />
    </svg>
  );
}
