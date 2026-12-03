import type { OverviewDto } from "../types/rpc";
import {
  LockIcon,
  MenuIcon,
  MoonIcon,
  SealMarkIcon,
  SunIcon
} from "./Icons";

export type ThemeMode = "dark" | "light";
export type ActiveView = "mail" | "contacts" | "network" | "settings";

interface HeaderProps {
  theme: ThemeMode;
  onToggleTheme: () => void;
  overview: OverviewDto | null;
  mobileNavOpen: boolean;
  onToggleMobileNav: () => void;
  menuButtonRef: React.RefObject<HTMLButtonElement | null>;
  onLockVault: () => void;
  locking: boolean;
  onNavigateView: (view: ActiveView) => void;
}

export function Header({
  theme,
  onToggleTheme,
  overview,
  mobileNavOpen,
  onToggleMobileNav,
  menuButtonRef,
  onLockVault,
  locking,
  onNavigateView
}: HeaderProps) {
  const unlocked = Boolean(overview?.unlocked);

  return (
    <header className="app-header">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <div className="header-left">
        {unlocked && (
          <button
            ref={menuButtonRef}
            type="button"
            className="btn btn-ghost mobile-menu-btn"
            aria-expanded={mobileNavOpen}
            aria-controls="app-sidebar"
            onClick={onToggleMobileNav}
          >
            <MenuIcon size={18} />
            <span>Menu</span>
          </button>
        )}

        <div className="brand-lockup">
          <span className="brand-seal">
            <SealMarkIcon size={20} />
          </span>
          <span className="brand-title">AnonMail</span>
          {unlocked && overview?.active_partition && (
            <span className="partition-tag" title="Active decrypted partition">
              {overview.active_partition}
            </span>
          )}
        </div>
      </div>

      <div className="header-right">
        {unlocked && overview && (
          <button
            type="button"
            className="heartbeat-btn"
            onClick={() => onNavigateView("network")}
            title="Open Network and Airlock epoch status"
          >
            <span
              className={`status-dot ${overview.daemon_running ? "is-live" : "is-stopped"}`}
              aria-hidden="true"
            />
            <span className="heartbeat-label">
              {overview.daemon_running ? "Daemon active" : "Daemon stopped"}
            </span>
            <span className="mono-chip">Epoch #{overview.epoch_now}</span>
            <span className="heartbeat-queued">
              {overview.queued_outbound_chunks} queued
            </span>
          </button>
        )}

        <button
          type="button"
          className="btn btn-ghost theme-toggle-btn"
          onClick={onToggleTheme}
          aria-label={
            theme === "dark"
              ? "Theme: Obsidian dark. Switch to Archival Paper light theme"
              : "Theme: Archival Paper light. Switch to Obsidian dark theme"
          }
          title="Toggle Obsidian / Archival Paper theme (t)"
        >
          {theme === "dark" ? <SunIcon size={17} /> : <MoonIcon size={17} />}
          <span>{theme === "dark" ? "Obsidian" : "Archival Paper"}</span>
        </button>

        {unlocked && (
          <button
            type="button"
            className="btn btn-secondary lock-partition-btn"
            onClick={onLockVault}
            disabled={locking}
          >
            <LockIcon size={16} />
            <span>{locking ? "Locking..." : "Lock / Switch Partition"}</span>
          </button>
        )}
      </div>
    </header>
  );
}
