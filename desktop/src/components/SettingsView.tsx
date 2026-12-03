import { useState } from "react";
import { rpc, type DeniabilityProofDto, type OverviewDto } from "../types/rpc";
import { formatEpoch } from "../lib/format";
import type { ThemeMode } from "./Header";
import { LockIcon, ShieldIcon } from "./Icons";
import type { ListDensity, MailLayoutMode } from "./MessageList";

interface SettingsViewProps {
  overview: OverviewDto;
  theme: ThemeMode;
  onChangeTheme: (theme: ThemeMode) => void;
  density: ListDensity;
  onChangeDensity: (density: ListDensity) => void;
  layoutMode: MailLayoutMode;
  onChangeLayoutMode: (mode: MailLayoutMode) => void;
  onLockVault: () => void;
  onNotify: (kind: "info" | "success" | "error", message: string) => void;
}

export function SettingsView({
  overview,
  theme,
  onChangeTheme,
  density,
  onChangeDensity,
  layoutMode,
  onChangeLayoutMode,
  onLockVault,
  onNotify
}: SettingsViewProps) {
  const [runningProof, setRunningProof] = useState(false);
  const [proofResult, setProofResult] = useState<DeniabilityProofDto | null>(null);
  const [proofError, setProofError] = useState<string | null>(null);

  async function handleRunDeniabilityProof() {
    setProofError(null);
    setRunningProof(true);
    try {
      const res = await rpc.verifyDeniability();
      setProofResult(res);
      onNotify(
        res.passed ? "success" : "error",
        res.passed
          ? `Authorship deniability proof PASSED at Epoch #${res.epoch}.`
          : "Authorship deniability proof failed."
      );
    } catch (err) {
      setProofError(
        err instanceof Error ? err.message : "Failed to run authorship deniability proof."
      );
    } finally {
      setRunningProof(false);
    }
  }

  return (
    <section className="workspace-scroll-view" aria-labelledby="settings-heading">
      <div className="view-container">
        <header className="view-header">
          <div>
            <h1 id="settings-heading" className="view-title">
              Settings &amp; Security
            </h1>
            <p className="view-subtitle">
              Verify cryptographic authorship deniability, manage vault partitions, and adjust
              display preferences.
            </p>
          </div>
        </header>

        <section className="surface-card" aria-labelledby="deniability-heading">
          <h2 id="deniability-heading" className="card-heading">
            Authorship Deniability Proof
          </h2>
          <p className="card-description">
            NMEP/1 uses symmetric designated-verifier BLAKE3 MACs (
            <code className="mono-code">dv_mac</code>) inside XChaCha20-Poly1305 PURBs rather than
            asymmetric digital signatures. Both participants hold identical epoch secrets, so a
            recipient can execute{" "}
            <code className="mono-code">forge_incoming_purb_as_recipient</code> to construct a
            valid ciphertext locally.
          </p>

          <div className="deniability-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleRunDeniabilityProof()}
              disabled={runningProof}
            >
              <ShieldIcon size={16} />
              <span>
                {runningProof ? "Verifying PURB proof..." : "Run Authorship Deniability Proof"}
              </span>
            </button>
          </div>

          {proofError && (
            <div className="inline-alert inline-alert-error" role="alert">
              {proofError}
            </div>
          )}

          {proofResult && (
            <div
              className={`proof-result-box ${proofResult.passed ? "is-pass" : "is-fail"}`}
              role="status"
            >
              <div className="proof-verdict-row">
                <span className={`verdict-badge ${proofResult.passed ? "is-pass" : "is-fail"}`}>
                  {proofResult.passed ? "PASS" : "FAIL"}
                </span>
                <strong>
                  {proofResult.passed
                    ? "Recipient-forged PURB verified indistinguishably from genuine sender PURB"
                    : "Deniability verification failed"}
                </strong>
              </div>

              <dl className="kv-grid">
                <div className="kv-row">
                  <dt>Genuine PURB verified</dt>
                  <dd>{proofResult.genuine_verified ? "Yes" : "No"}</dd>
                </div>
                <div className="kv-row">
                  <dt>Forged recipient PURB verified</dt>
                  <dd>{proofResult.forged_verified ? "Yes" : "No"}</dd>
                </div>
                <div className="kv-row">
                  <dt>Epoch evaluated</dt>
                  <dd>{formatEpoch(proofResult.epoch)}</dd>
                </div>
                <div className="kv-row">
                  <dt>Verification detail</dt>
                  <dd>{proofResult.detail}</dd>
                </div>
              </dl>
            </div>
          )}
        </section>

        <div className="two-col-cards">
          <section className="surface-card" aria-labelledby="vault-settings-heading">
            <h2 id="vault-settings-heading" className="card-heading">
              Vault &amp; Partition State
            </h2>
            <dl className="kv-grid">
              <div className="kv-row">
                <dt>Vault file path</dt>
                <dd>
                  <code className="mono-code">{overview.vault_path}</code>
                </dd>
              </div>
              <div className="kv-row">
                <dt>Active partition</dt>
                <dd>{overview.active_partition || "Locked"}</dd>
              </div>
              <div className="kv-row">
                <dt>PQ Fingerprint</dt>
                <dd>
                  <code className="mono-code">{overview.pq_fingerprint || "Not initialized"}</code>
                </dd>
              </div>
            </dl>
            <button type="button" className="btn btn-secondary" onClick={onLockVault}>
              <LockIcon size={15} />
              <span>Lock / Switch Partition</span>
            </button>
          </section>

          <section className="surface-card" aria-labelledby="appearance-heading">
            <h2 id="appearance-heading" className="card-heading">
              Appearance &amp; Workspace
            </h2>

            <div className="settings-controls-stack">
              <div className="field-group">
                <label htmlFor="settings-theme-select" className="field-label">
                  Color theme
                </label>
                <select
                  id="settings-theme-select"
                  className="text-input"
                  value={theme}
                  onChange={(e) => onChangeTheme(e.target.value as ThemeMode)}
                >
                  <option value="dark">Obsidian (Dark)</option>
                  <option value="light">Archival Paper (Light)</option>
                </select>
              </div>

              <div className="field-group">
                <label htmlFor="settings-density-select" className="field-label">
                  Message list density
                </label>
                <select
                  id="settings-density-select"
                  className="text-input"
                  value={density}
                  onChange={(e) => onChangeDensity(e.target.value as ListDensity)}
                >
                  <option value="comfortable">Comfortable (with message snippet)</option>
                  <option value="compact">Compact (single-subject row)</option>
                </select>
              </div>

              <div className="field-group">
                <label htmlFor="settings-layout-select" className="field-label">
                  Mail reading layout (wide screens)
                </label>
                <select
                  id="settings-layout-select"
                  className="text-input"
                  value={layoutMode}
                  onChange={(e) => onChangeLayoutMode(e.target.value as MailLayoutMode)}
                >
                  <option value="column">Column split (3-pane)</option>
                  <option value="row">Row split (top list, bottom reader)</option>
                </select>
              </div>
            </div>
          </section>
        </div>

        <section className="surface-card" aria-labelledby="shortcuts-heading">
          <h2 id="shortcuts-heading" className="card-heading">
            Keyboard Shortcuts
          </h2>
          <div className="table-scroll">
            <table className="shortcuts-table">
              <thead>
                <tr>
                  <th scope="col">Key</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    <kbd className="kbd-hint">c</kbd>
                  </td>
                  <td>Open floating message composer</td>
                </tr>
                <tr>
                  <td>
                    <kbd className="kbd-hint">/</kbd>
                  </td>
                  <td>Focus mail search box</td>
                </tr>
                <tr>
                  <td>
                    <kbd className="kbd-hint">j</kbd> / <kbd className="kbd-hint">k</kbd>
                  </td>
                  <td>Move selection down or up in the message list</td>
                </tr>
                <tr>
                  <td>
                    <kbd className="kbd-hint">Enter</kbd>
                  </td>
                  <td>Decrypt and open selected message</td>
                </tr>
                <tr>
                  <td>
                    <kbd className="kbd-hint">Cmd/Ctrl+Enter</kbd>
                  </td>
                  <td>Queue encrypted send from active composer</td>
                </tr>
                <tr>
                  <td>
                    <kbd className="kbd-hint">Esc</kbd>
                  </td>
                  <td>Dismiss active modal, mobile menu, or floating composer</td>
                </tr>
                <tr>
                  <td>
                    <kbd className="kbd-hint">t</kbd>
                  </td>
                  <td>Switch live between Obsidian Dark and Archival Paper Light</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </section>
  );
}
