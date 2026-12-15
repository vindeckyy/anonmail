import { useEffect, useState } from "react";
import { rpc, type OverviewDto } from "../types/rpc";
import { InboxIcon, NetworkIcon, RefreshIcon, SendIcon } from "./Icons";

interface NetworkViewProps {
  overview: OverviewDto;
  onOverviewUpdated: (next: OverviewDto) => void;
  onRefreshOverview: () => void;
  onOpenInbox: () => void;
  onNotify: (kind: "info" | "success" | "error", message: string) => void;
}

export function NetworkView({
  overview,
  onOverviewUpdated,
  onRefreshOverview,
  onOpenInbox,
  onNotify
}: NetworkViewProps) {
  const [senderAlias, setSenderAlias] = useState("loopback-peer");
  const [dropSubject, setDropSubject] = useState("Loopback NMEP/1 test drop");
  const [dropBody, setDropBody] = useState(
    "Verified end-to-end X25519 + ML-KEM-768 encapsulation and VDPF epoch delivery."
  );
  const [dropBurn, setDropBurn] = useState(false);
  const [sendingDrop, setSendingDrop] = useState(false);
  const [dropResult, setDropResult] = useState<{ msg_id_hex: string; chunks: number } | null>(null);
  const [dropError, setDropError] = useState<string | null>(null);

  const [handle, setHandle] = useState("");
  const [httpBind, setHttpBind] = useState("");
  const [publicUrl, setPublicUrl] = useState(overview.clearnet_url ?? "");
  const [smtpBind, setSmtpBind] = useState(overview.smtp_addr ?? "");
  const [imapBind, setImapBind] = useState(overview.imap_addr ?? "");
  const [socks5Proxy, setSocks5Proxy] = useState(overview.socks5_proxy ?? "");
  const [epochMs, setEpochMs] = useState(String(overview.epoch_ms || 30000));
  const [quorumPairs, setQuorumPairs] = useState("");
  const [savingNet, setSavingNet] = useState(false);
  const [netError, setNetError] = useState<string | null>(null);

  useEffect(() => {
    setSocks5Proxy(overview.socks5_proxy ?? "");
  }, [overview.socks5_proxy]);

  async function handleLoopbackDrop(event: React.FormEvent) {
    event.preventDefault();
    setDropError(null);
    if (!senderAlias.trim() || !dropSubject.trim()) {
      setDropError("Enter both a sender alias and a test subject.");
      return;
    }
    setSendingDrop(true);
    try {
      const res = await rpc.sendLoopbackDemoDrop({
        sender_alias: senderAlias.trim(),
        subject: dropSubject.trim(),
        body_text: dropBody,
        burn_after_read: dropBurn
      });
      setDropResult(res);
      onNotify(
        "success",
        `Loopback test drop queued (${res.chunks} chunk${res.chunks === 1 ? "" : "s"}).`
      );
      onRefreshOverview();
    } catch (err) {
      setDropError(err instanceof Error ? err.message : "Failed to send loopback drop.");
    } finally {
      setSendingDrop(false);
    }
  }

  async function handleConfigureNetwork(event: React.FormEvent) {
    event.preventDefault();
    setNetError(null);
    const parsedEpoch = epochMs.trim() ? Number(epochMs.trim()) : undefined;
    if (parsedEpoch !== undefined && (!Number.isInteger(parsedEpoch) || parsedEpoch < 50)) {
      setNetError("Epoch interval must be a whole number of at least 50 milliseconds.");
      return;
    }
    const pairs = quorumPairs
      .split(/[;\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    const trimmedSmtp = smtpBind.trim();
    const trimmedImap = imapBind.trim();
    const trimmedSocks = socks5Proxy.trim();

    setSavingNet(true);
    try {
      const next = await rpc.configureNetwork({
        handle: handle.trim() || undefined,
        http_bind: httpBind.trim() || undefined,
        public_url: publicUrl.trim() || undefined,
        smtp_bind: trimmedSmtp || (overview.smtp_addr ? "" : undefined),
        imap_bind: trimmedImap || (overview.imap_addr ? "" : undefined),
        socks5_proxy: trimmedSocks || null,
        epoch_ms: parsedEpoch,
        quorum_pairs: pairs.length > 0 ? pairs : undefined
      });
      onOverviewUpdated(next);
      setSocks5Proxy(next.socks5_proxy ?? "");
      onNotify("success", "Network and daemon settings applied.");
    } catch (err) {
      setNetError(err instanceof Error ? err.message : "Failed to apply network settings.");
    } finally {
      setSavingNet(false);
    }
  }

  return (
    <section className="workspace-scroll-view" aria-labelledby="network-heading">
      <div className="view-container">
        <header className="view-header">
          <div>
            <h1 id="network-heading" className="view-title">
              Network &amp; Airlock
            </h1>
            <p className="view-subtitle">
              Monitor live constant-rate epochs, run local VDPF loopback drops, configure Clearnet
              gateways, and inspect 127.0.0.1 SMTP/IMAP endpoints.
            </p>
          </div>
          <button type="button" className="btn btn-secondary" onClick={onRefreshOverview}>
            <RefreshIcon size={16} />
            <span>Refresh telemetry</span>
          </button>
        </header>

        {overview.quorum_collocated && (
          <section
            className="collocated-quorum-banner"
            role="alert"
            aria-label="Collocated quorum security warning"
          >
            <strong className="collocated-quorum-title">
              Collocated Quorum Warning (No 2-Server Metadata Isolation)
            </strong>
            <p className="collocated-quorum-text">
              {overview.quorum_collocation_warning ||
                "Quorum Peer 0 and Peer 1 are collocated on the same host or process. A single host compromise exposes both VDPF/PIR shares and removes 2-server metadata privacy. Configure independent remote quorum peer hosts below for production use."}
            </p>
          </section>
        )}

        <section className="surface-card" aria-labelledby="heartbeat-heading">
          <div className="card-header-row">
            <h2 id="heartbeat-heading" className="card-heading">
              Live Epoch Heartbeat
            </h2>
            <span className="heartbeat-status-pill">
              <span
                className={`status-dot ${overview.daemon_running ? "is-live" : "is-stopped"}`}
                aria-hidden="true"
              />
              <span>{overview.daemon_running ? "Daemon running" : "Daemon stopped"}</span>
            </span>
          </div>

          <dl className="telemetry-grid">
            <div className="telemetry-cell">
              <dt>Current epoch</dt>
              <dd className="mono-metric">#{overview.epoch_now}</dd>
            </div>
            <div className="telemetry-cell">
              <dt>Epoch cadence</dt>
              <dd className="mono-metric">{overview.epoch_ms} ms</dd>
            </div>
            <div className="telemetry-cell">
              <dt>Last sealed epoch</dt>
              <dd className="mono-metric">
                {overview.last_sealed_epoch !== null ? `#${overview.last_sealed_epoch}` : "Pending"}
              </dd>
            </div>
            <div className="telemetry-cell">
              <dt>Real / Chaff ticks</dt>
              <dd className="mono-metric">
                {overview.real_ticks} / {overview.chaff_ticks}
              </dd>
            </div>
            <div className="telemetry-cell">
              <dt>Queued outbound chunks</dt>
              <dd className="mono-metric">{overview.queued_outbound_chunks}</dd>
            </div>
            <div className="telemetry-cell">
              <dt>Active quorum pairs</dt>
              <dd className="mono-metric">{overview.quorum_pair_count}</dd>
            </div>
          </dl>
        </section>

        <div className="two-col-cards">
          <section className="surface-card" aria-labelledby="loopback-heading">
            <h2 id="loopback-heading" className="card-heading">
              Send Loopback NMEP/1 Test Drop
            </h2>
            <p className="card-description">
              Submits a full X25519 + ML-KEM-768 and VDPF blind write to your own local beacon on
              the embedded Quorum Pair so you can observe real epoch delivery into Inbox.
            </p>

            {dropError && (
              <div className="inline-alert inline-alert-error" role="alert">
                {dropError}
              </div>
            )}

            <form className="stack-form" onSubmit={handleLoopbackDrop} noValidate>
              <div className="field-group">
                <label htmlFor="loopback-sender" className="field-label">
                  Sender alias
                </label>
                <input
                  id="loopback-sender"
                  type="text"
                  className="text-input"
                  value={senderAlias}
                  onChange={(e) => setSenderAlias(e.target.value)}
                  disabled={sendingDrop}
                />
              </div>

              <div className="field-group">
                <label htmlFor="loopback-subject" className="field-label">
                  Test drop subject
                </label>
                <input
                  id="loopback-subject"
                  type="text"
                  className="text-input"
                  value={dropSubject}
                  onChange={(e) => setDropSubject(e.target.value)}
                  disabled={sendingDrop}
                />
              </div>

              <div className="field-group">
                <label htmlFor="loopback-body" className="field-label">
                  Test drop body
                </label>
                <textarea
                  id="loopback-body"
                  rows={3}
                  className="text-input"
                  value={dropBody}
                  onChange={(e) => setDropBody(e.target.value)}
                  disabled={sendingDrop}
                />
              </div>

              <label htmlFor="loopback-burn" className="checkbox-row">
                <input
                  id="loopback-burn"
                  type="checkbox"
                  checked={dropBurn}
                  onChange={(e) => setDropBurn(e.target.checked)}
                  disabled={sendingDrop}
                />
                <span>Mark test drop as burn-after-read</span>
              </label>

              <button type="submit" className="btn btn-primary" disabled={sendingDrop}>
                <SendIcon size={15} />
                <span>
                  {sendingDrop ? "Sending loopback drop..." : "Send Loopback NMEP/1 Test Drop"}
                </span>
              </button>
            </form>

            {dropResult && (
              <div className="inline-alert inline-alert-success" role="status">
                <div>
                  <strong>Loopback drop queued.</strong> Message ID{" "}
                  <code className="mono-code">{dropResult.msg_id_hex}</code> ({dropResult.chunks}{" "}
                  {dropResult.chunks === 1 ? "chunk" : "chunks"}). Delivery completes on the next
                  sealed epoch.
                </div>
                <button type="button" className="btn btn-secondary btn-compact" onClick={onOpenInbox}>
                  <InboxIcon size={14} />
                  <span>Open Inbox</span>
                </button>
              </div>
            )}
          </section>

          <section className="surface-card" aria-labelledby="gateway-heading">
            <h2 id="gateway-heading" className="card-heading">
              Clearnet Gateway &amp; Quorum Setup
            </h2>
            <p className="card-description">
              Reconfigure your self-hosted HTTP drop endpoint, loopback airlock ports, SOCKS5
              proxy, epoch period, or remote quorum pairs.
            </p>

            {netError && (
              <div className="inline-alert inline-alert-error" role="alert">
                {netError}
              </div>
            )}

            <form className="stack-form" onSubmit={handleConfigureNetwork} noValidate>
              <div className="details-grid">
                <div className="field-group">
                  <label htmlFor="net-handle" className="field-label">
                    Clearnet handle
                  </label>
                  <input
                    id="net-handle"
                    type="text"
                    className="text-input"
                    value={handle}
                    onChange={(e) => setHandle(e.target.value)}
                    placeholder="alice"
                    disabled={savingNet}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="net-epoch-ms" className="field-label">
                    Epoch interval (ms)
                  </label>
                  <input
                    id="net-epoch-ms"
                    type="number"
                    min={50}
                    step={1}
                    className="text-input"
                    value={epochMs}
                    onChange={(e) => setEpochMs(e.target.value)}
                    disabled={savingNet}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="net-http-bind" className="field-label">
                    HTTP bind address
                  </label>
                  <input
                    id="net-http-bind"
                    type="text"
                    className="text-input mono-input"
                    value={httpBind}
                    onChange={(e) => setHttpBind(e.target.value)}
                    placeholder="127.0.0.1:8080"
                    disabled={savingNet}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="net-public-url" className="field-label">
                    Public Clearnet URL
                  </label>
                  <input
                    id="net-public-url"
                    type="url"
                    className="text-input mono-input"
                    value={publicUrl}
                    onChange={(e) => setPublicUrl(e.target.value)}
                    placeholder="https://mail.example.com"
                    disabled={savingNet}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="net-smtp-bind" className="field-label">
                    SMTP loopback bind
                  </label>
                  <input
                    id="net-smtp-bind"
                    type="text"
                    className="text-input mono-input"
                    value={smtpBind}
                    onChange={(e) => setSmtpBind(e.target.value)}
                    placeholder="127.0.0.1:2525"
                    disabled={savingNet}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="net-imap-bind" className="field-label">
                    IMAP loopback bind
                  </label>
                  <input
                    id="net-imap-bind"
                    type="text"
                    className="text-input mono-input"
                    value={imapBind}
                    onChange={(e) => setImapBind(e.target.value)}
                    placeholder="127.0.0.1:1143"
                    disabled={savingNet}
                  />
                </div>

                <div className="field-group field-span-full">
                  <label htmlFor="net-socks5" className="field-label">
                    SOCKS5 proxy (optional, such as Tor 127.0.0.1:9050)
                  </label>
                  <input
                    id="net-socks5"
                    type="text"
                    className="text-input mono-input"
                    value={socks5Proxy}
                    onChange={(e) => setSocks5Proxy(e.target.value)}
                    placeholder="127.0.0.1:9050"
                    disabled={savingNet}
                  />
                </div>

                <div className="field-group field-span-full">
                  <label htmlFor="net-quorum-pairs" className="field-label">
                    Quorum pairs (semicolon-separated: peer0#pk=...,peer1#pk=...)
                  </label>
                  <input
                    id="net-quorum-pairs"
                    type="text"
                    className="text-input mono-input"
                    value={quorumPairs}
                    onChange={(e) => setQuorumPairs(e.target.value)}
                    placeholder="peer0.example:9000#pk=...,peer1.example:9001#pk=..."
                    disabled={savingNet}
                  />
                </div>
              </div>

              <button type="submit" className="btn btn-primary" disabled={savingNet}>
                <NetworkIcon size={15} />
                <span>{savingNet ? "Restarting daemon..." : "Apply Network Configuration"}</span>
              </button>
            </form>
          </section>
        </div>

        <section className="surface-card" aria-labelledby="airlock-guide-heading">
          <h2 id="airlock-guide-heading" className="card-heading">
            Localhost 127.0.0.1 SMTP / IMAP Airlock Guide
          </h2>
          <p className="card-description">
            Connect standard mail clients (Thunderbird, Apple Mail, or Mutt) strictly on loopback
            127.0.0.1. Non-loopback bindings are rejected at startup. Outbound mail passes through
            the sanitizing airlock to strip Received, Message-ID, User-Agent, EXIF, and PNG text
            chunks before PURB chunking.
          </p>
          <dl className="kv-grid">
            <div className="kv-row">
              <dt>Outbound SMTP endpoint</dt>
              <dd>
                <code className="mono-code">
                  {overview.smtp_addr || "Disabled by default (bind 127.0.0.1:2525 above to enable)"}
                </code>
              </dd>
            </div>
            {overview.smtp_auth_token && (
              <div className="kv-row">
                <dt>SMTP session auth token</dt>
                <dd>
                  <code className="mono-code">{overview.smtp_auth_token}</code>
                </dd>
              </div>
            )}
            <div className="kv-row">
              <dt>Inbound IMAP endpoint</dt>
              <dd>
                <code className="mono-code">
                  {overview.imap_addr || "Disabled by default (bind 127.0.0.1:1143 above to enable)"}
                </code>
              </dd>
            </div>
            {overview.imap_auth_token && (
              <div className="kv-row">
                <dt>IMAP session auth token</dt>
                <dd>
                  <code className="mono-code">{overview.imap_auth_token}</code>
                </dd>
              </div>
            )}
            <div className="kv-row">
              <dt>Active SOCKS5 proxy</dt>
              <dd>
                <code className="mono-code">
                  {overview.socks5_proxy || "Direct (no SOCKS5 proxy configured)"}
                </code>
              </dd>
            </div>
            <div className="kv-row">
              <dt>Client transport security</dt>
              <dd>Authenticated loopback only (127.0.0.1) with per-session bearer token</dd>
            </div>
          </dl>
        </section>
      </div>
    </section>
  );
}
