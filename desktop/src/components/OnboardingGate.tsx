import { useEffect, useRef, useState } from "react";
import type { OverviewDto } from "../types/rpc";
import { LockIcon, SealMarkIcon, ShieldIcon } from "./Icons";

export type OnboardingMode = "init" | "unlock";

interface OnboardingGateProps {
  overview: OverviewDto | null;
  defaultVaultPath?: string;
  defaultMode?: OnboardingMode;
  busy: boolean;
  error: string | null;
  onInitVault: (params: {
    vault_path: string;
    outer_pass: string;
    inner_pass: string;
  }) => Promise<void>;
  onUnlockVault: (params: {
    vault_path: string;
    passphrase: string;
    handle?: string;
    http_bind?: string;
    public_url?: string;
    smtp_bind?: string;
    imap_bind?: string;
    socks5_proxy?: string | null;
    epoch_ms?: number;
    quorum_pairs?: string[];
  }) => Promise<void>;
}

export function OnboardingGate({
  overview,
  defaultVaultPath,
  defaultMode = "init",
  busy,
  error,
  onInitVault,
  onUnlockVault
}: OnboardingGateProps) {
  const defaultPath =
    defaultVaultPath || overview?.vault_path || overview?.default_vault_path || "anonmail.vault";
  const [mode, setMode] = useState<OnboardingMode>(defaultMode);

  const [initVaultPath, setInitVaultPath] = useState(defaultPath);
  const [outerPass, setOuterPass] = useState("");
  const [innerPass, setInnerPass] = useState("");
  const [showOuterPass, setShowOuterPass] = useState(false);
  const [showInnerPass, setShowInnerPass] = useState(false);

  const [unlockVaultPath, setUnlockVaultPath] = useState(defaultPath);
  const [unlockPass, setUnlockPass] = useState("");
  const [showUnlockPass, setShowUnlockPass] = useState(false);

  const [optHandle, setOptHandle] = useState("");
  const [optHttpBind, setOptHttpBind] = useState("");
  const [optPublicUrl, setOptPublicUrl] = useState("");
  const [optSmtpBind, setOptSmtpBind] = useState("");
  const [optImapBind, setOptImapBind] = useState("");
  const [optSocks5Proxy, setOptSocks5Proxy] = useState("");
  const [optEpochMs, setOptEpochMs] = useState("");
  const [optQuorumPairs, setOptQuorumPairs] = useState("");

  const [validationError, setValidationError] = useState<string | null>(null);
  const initPathRef = useRef<HTMLInputElement>(null);
  const outerPassRef = useRef<HTMLInputElement>(null);
  const innerPassRef = useRef<HTMLInputElement>(null);
  const unlockPathRef = useRef<HTMLInputElement>(null);
  const unlockPassRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (defaultPath) {
      setInitVaultPath((prev) => (prev === "anonmail.vault" ? defaultPath : prev));
      setUnlockVaultPath((prev) => (prev === "anonmail.vault" ? defaultPath : prev));
    }
  }, [defaultPath]);

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, current: OnboardingMode) {
    if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
      event.preventDefault();
      const next: OnboardingMode = current === "init" ? "unlock" : "init";
      setMode(next);
      setValidationError(null);
      const nextTab = document.getElementById(next === "init" ? "tab-init" : "tab-unlock");
      nextTab?.focus();
    }
  }

  async function submitInit(event: React.FormEvent) {
    event.preventDefault();
    setValidationError(null);
    const trimmedPath = initVaultPath.trim();
    if (!trimmedPath) {
      setValidationError("Enter a vault file path before initializing.");
      initPathRef.current?.focus();
      return;
    }
    if (!outerPass) {
      setValidationError("Enter a primary vault passphrase.");
      outerPassRef.current?.focus();
      return;
    }
    if (!innerPass) {
      setValidationError("Enter a secondary vault passphrase.");
      innerPassRef.current?.focus();
      return;
    }
    if (outerPass === innerPass) {
      setValidationError("Primary and secondary passphrases must differ.");
      innerPassRef.current?.focus();
      return;
    }
    const primaryValue = outerPass;
    const secondaryValue = innerPass;
    // Clear passphrases from React component state immediately on submission.
    setOuterPass("");
    setInnerPass("");
    setShowOuterPass(false);
    setShowInnerPass(false);

    await onInitVault({
      vault_path: trimmedPath,
      outer_pass: primaryValue,
      inner_pass: secondaryValue
    });
  }

  async function submitUnlock(event: React.FormEvent) {
    event.preventDefault();
    setValidationError(null);
    const trimmedPath = unlockVaultPath.trim();
    if (!trimmedPath) {
      setValidationError("Enter the path to an existing vault file.");
      unlockPathRef.current?.focus();
      return;
    }
    if (!unlockPass) {
      setValidationError("Enter your vault passphrase.");
      unlockPassRef.current?.focus();
      return;
    }
    const parsedEpoch = optEpochMs.trim() ? Number(optEpochMs.trim()) : undefined;
    if (parsedEpoch !== undefined && (!Number.isInteger(parsedEpoch) || parsedEpoch < 50)) {
      setValidationError("Epoch interval must be a whole number of at least 50 milliseconds.");
      return;
    }
    const quorumList = optQuorumPairs
      .split(/[;\n]+/)
      .map((item) => item.trim())
      .filter(Boolean);

    const passValue = unlockPass;
    setUnlockPass("");
    setShowUnlockPass(false);

    await onUnlockVault({
      vault_path: trimmedPath,
      passphrase: passValue,
      handle: optHandle.trim() || undefined,
      http_bind: optHttpBind.trim() || undefined,
      public_url: optPublicUrl.trim() || undefined,
      smtp_bind: optSmtpBind.trim() || undefined,
      imap_bind: optImapBind.trim() || undefined,
      socks5_proxy: optSocks5Proxy.trim() || null,
      epoch_ms: parsedEpoch,
      quorum_pairs: quorumList.length > 0 ? quorumList : undefined
    });
  }

  const activeError = validationError || error;

  return (
    <main id="main-content" tabIndex={-1} className="onboarding-shell">
      <div className="onboarding-grid">
        <section className="onboarding-intro" aria-labelledby="onboarding-title">
          <div className="onboarding-mark">
            <SealMarkIcon size={28} />
          </div>
          <h1 id="onboarding-title" className="onboarding-title">
            Encrypted post-quantum mail vault
          </h1>
          <p className="onboarding-lead">
            AnonMail stores mail in fixed-size 4096-byte PURB blocks with no headers or mailbox
            accounts inside a single opaque local vault file.
          </p>

          <div className="partition-explainer">
            <div className="explainer-block">
              <div className="explainer-heading">
                <LockIcon size={16} />
                <h2>Headerless encrypted storage</h2>
              </div>
              <p>
                Every vault block is encrypted with XChaCha20-Poly1305 and derived using Argon2id
                production parameters so unopened space matches uniform random noise.
              </p>
            </div>

            <div className="explainer-block">
              <div className="explainer-heading">
                <ShieldIcon size={16} />
                <h2>Post-quantum bilateral ratchets</h2>
              </div>
              <p>
                Mail sessions combine X25519 and ML-KEM-768 keys, symmetric designated-verifier
                MACs, and burn-after-read block shredding on disk.
              </p>
            </div>
          </div>
        </section>

        <section className="onboarding-card" aria-label="Vault access">
          <div role="tablist" aria-label="Vault mode" className="segmented-tabs">
            <button
              id="tab-init"
              type="button"
              role="tab"
              aria-selected={mode === "init"}
              aria-controls="panel-init"
              tabIndex={mode === "init" ? 0 : -1}
              className={`segmented-tab ${mode === "init" ? "is-active" : ""}`}
              onClick={() => {
                setMode("init");
                setValidationError(null);
              }}
              onKeyDown={(e) => handleTabKeyDown(e, "init")}
            >
              Create New Vault
            </button>
            <button
              id="tab-unlock"
              type="button"
              role="tab"
              aria-selected={mode === "unlock"}
              aria-controls="panel-unlock"
              tabIndex={mode === "unlock" ? 0 : -1}
              className={`segmented-tab ${mode === "unlock" ? "is-active" : ""}`}
              onClick={() => {
                setMode("unlock");
                setValidationError(null);
              }}
              onKeyDown={(e) => handleTabKeyDown(e, "unlock")}
            >
              Unlock Existing Vault
            </button>
          </div>

          {activeError && (
            <div className="inline-alert inline-alert-error" role="alert">
              {activeError}
            </div>
          )}

          {mode === "init" ? (
            <form
              id="panel-init"
              role="tabpanel"
              aria-labelledby="tab-init"
              className="stack-form"
              onSubmit={submitInit}
              noValidate
            >
              <div className="field-group">
                <label htmlFor="init-vault-path" className="field-label">
                  Vault file path
                </label>
                <input
                  ref={initPathRef}
                  id="init-vault-path"
                  type="text"
                  className="text-input mono-input"
                  value={initVaultPath}
                  onChange={(e) => setInitVaultPath(e.target.value)}
                  placeholder="/path/to/anonmail.vault"
                  disabled={busy}
                />
                <p className="field-hint">
                  Creates a new 8 MiB CSPRNG-padded .vault file with Production Argon2id KDF.
                </p>
              </div>

              <div className="field-group">
                <label htmlFor="init-outer-pass" className="field-label">
                  Primary vault passphrase
                </label>
                <div className="password-row">
                  <input
                    ref={outerPassRef}
                    id="init-outer-pass"
                    type={showOuterPass ? "text" : "password"}
                    className="text-input"
                    value={outerPass}
                    onChange={(e) => setOuterPass(e.target.value)}
                    placeholder="Enter primary passphrase"
                    autoComplete="new-password"
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="btn btn-secondary reveal-btn"
                    onClick={() => setShowOuterPass((v) => !v)}
                    aria-label={showOuterPass ? "Hide primary passphrase" : "Show primary passphrase"}
                  >
                    {showOuterPass ? "Hide" : "Show"}
                  </button>
                </div>
                <p className="field-hint">Initializes the first encrypted volume inside the vault.</p>
              </div>

              <div className="field-group">
                <label htmlFor="init-inner-pass" className="field-label">
                  Secondary vault passphrase
                </label>
                <div className="password-row">
                  <input
                    ref={innerPassRef}
                    id="init-inner-pass"
                    type={showInnerPass ? "text" : "password"}
                    className="text-input"
                    value={innerPass}
                    onChange={(e) => setInnerPass(e.target.value)}
                    placeholder="Enter secondary passphrase"
                    autoComplete="new-password"
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="btn btn-secondary reveal-btn"
                    onClick={() => setShowInnerPass((v) => !v)}
                    aria-label={
                      showInnerPass ? "Hide secondary passphrase" : "Show secondary passphrase"
                    }
                  >
                    {showInnerPass ? "Hide" : "Show"}
                  </button>
                </div>
                <p className="field-hint">
                  Initializes an independent encrypted volume. Must differ from the primary
                  passphrase.
                </p>
              </div>

              <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
                {busy ? "Creating vault and starting daemon..." : "Create Vault"}
              </button>
            </form>
          ) : (
            <form
              id="panel-unlock"
              role="tabpanel"
              aria-labelledby="tab-unlock"
              className="stack-form"
              onSubmit={submitUnlock}
              noValidate
            >
              <div className="field-group">
                <label htmlFor="unlock-vault-path" className="field-label">
                  Vault file path
                </label>
                <input
                  ref={unlockPathRef}
                  id="unlock-vault-path"
                  type="text"
                  className="text-input mono-input"
                  value={unlockVaultPath}
                  onChange={(e) => setUnlockVaultPath(e.target.value)}
                  placeholder="/path/to/anonmail.vault"
                  disabled={busy}
                />
              </div>

              <div className="field-group">
                <label htmlFor="unlock-passphrase" className="field-label">
                  Vault passphrase
                </label>
                <div className="password-row">
                  <input
                    ref={unlockPassRef}
                    id="unlock-passphrase"
                    type={showUnlockPass ? "text" : "password"}
                    className="text-input"
                    value={unlockPass}
                    onChange={(e) => setUnlockPass(e.target.value)}
                    placeholder="Enter vault passphrase"
                    autoComplete="current-password"
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="btn btn-secondary reveal-btn"
                    onClick={() => setShowUnlockPass((v) => !v)}
                    aria-label={showUnlockPass ? "Hide passphrase" : "Show passphrase"}
                  >
                    {showUnlockPass ? "Hide" : "Show"}
                  </button>
                </div>
                <p className="field-hint">
                  Decrypts the local vault using Argon2id key derivation.
                </p>
              </div>

              <details className="optional-details">
                <summary className="details-summary">Optional network and daemon overrides</summary>
                <div className="details-grid">
                  <div className="field-group">
                    <label htmlFor="unlock-handle" className="field-label">
                      Clearnet handle
                    </label>
                    <input
                      id="unlock-handle"
                      type="text"
                      className="text-input"
                      value={optHandle}
                      onChange={(e) => setOptHandle(e.target.value)}
                      placeholder="alice"
                      disabled={busy}
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="unlock-epoch-ms" className="field-label">
                      Epoch interval (ms)
                    </label>
                    <input
                      id="unlock-epoch-ms"
                      type="number"
                      min={50}
                      step={1}
                      className="text-input"
                      value={optEpochMs}
                      onChange={(e) => setOptEpochMs(e.target.value)}
                      placeholder="30000"
                      disabled={busy}
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="unlock-http-bind" className="field-label">
                      HTTP bind address (opt-in)
                    </label>
                    <input
                      id="unlock-http-bind"
                      type="text"
                      className="text-input mono-input"
                      value={optHttpBind}
                      onChange={(e) => setOptHttpBind(e.target.value)}
                      placeholder="127.0.0.1:8080"
                      disabled={busy}
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="unlock-public-url" className="field-label">
                      Public URL
                    </label>
                    <input
                      id="unlock-public-url"
                      type="url"
                      className="text-input mono-input"
                      value={optPublicUrl}
                      onChange={(e) => setOptPublicUrl(e.target.value)}
                      placeholder="https://mail.example.com"
                      disabled={busy}
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="unlock-smtp-bind" className="field-label">
                      SMTP loopback bind (opt-in)
                    </label>
                    <input
                      id="unlock-smtp-bind"
                      type="text"
                      className="text-input mono-input"
                      value={optSmtpBind}
                      onChange={(e) => setOptSmtpBind(e.target.value)}
                      placeholder="127.0.0.1:2525"
                      disabled={busy}
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="unlock-imap-bind" className="field-label">
                      IMAP loopback bind (opt-in)
                    </label>
                    <input
                      id="unlock-imap-bind"
                      type="text"
                      className="text-input mono-input"
                      value={optImapBind}
                      onChange={(e) => setOptImapBind(e.target.value)}
                      placeholder="127.0.0.1:1143"
                      disabled={busy}
                    />
                  </div>
                  <div className="field-group field-span-full">
                    <label htmlFor="unlock-socks5-proxy" className="field-label">
                      SOCKS5 proxy (optional, e.g. Tor 127.0.0.1:9050)
                    </label>
                    <input
                      id="unlock-socks5-proxy"
                      type="text"
                      className="text-input mono-input"
                      value={optSocks5Proxy}
                      onChange={(e) => setOptSocks5Proxy(e.target.value)}
                      placeholder="127.0.0.1:9050"
                      disabled={busy}
                    />
                  </div>
                  <div className="field-group field-span-full">
                    <label htmlFor="unlock-quorum-pairs" className="field-label">
                      Quorum pairs (semicolon-separated: peer0#pk=...,peer1#pk=...)
                    </label>
                    <input
                      id="unlock-quorum-pairs"
                      type="text"
                      className="text-input mono-input"
                      value={optQuorumPairs}
                      onChange={(e) => setOptQuorumPairs(e.target.value)}
                      placeholder="peer0.example:9000#pk=...,peer1.example:9001#pk=..."
                      disabled={busy}
                    />
                  </div>
                </div>
              </details>

              <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
                {busy ? "Decrypting vault..." : "Unlock Existing Vault"}
              </button>
            </form>
          )}
        </section>
      </div>
    </main>
  );
}
