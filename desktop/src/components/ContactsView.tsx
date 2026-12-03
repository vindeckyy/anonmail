import { useEffect, useRef, useState } from "react";
import { rpc, type ContactDto, type OverviewDto, type QuarantinedIntroDto } from "../types/rpc";
import { formatEpoch, initialsForName } from "../lib/format";
import { CopyIcon, EditPenIcon, RefreshIcon, UsersIcon } from "./Icons";

interface ContactsViewProps {
  overview: OverviewDto;
  contacts: ContactDto[];
  quarantinedIntros: QuarantinedIntroDto[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onComposeTo: (petname: string) => void;
  onNotify: (kind: "info" | "success" | "error", message: string) => void;
}

const CLIPBOARD_CLEAR_MS = 45_000;

export function ContactsView({
  overview,
  contacts,
  quarantinedIntros,
  loading,
  error,
  onRefresh,
  onComposeTo,
  onNotify
}: ContactsViewProps) {
  const [invitePetname, setInvitePetname] = useState("");
  const [creatingInvite, setCreatingInvite] = useState(false);
  const [generatedInvite, setGeneratedInvite] = useState<{ petname: string; uri: string } | null>(
    null
  );
  const [inviteError, setInviteError] = useState<string | null>(null);

  const [acceptPetname, setAcceptPetname] = useState("");
  const [acceptUri, setAcceptUri] = useState("");
  const [accepting, setAccepting] = useState(false);
  const [acceptError, setAcceptError] = useState<string | null>(null);
  const [introActionId, setIntroActionId] = useState<string | null>(null);
  const clipboardTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (clipboardTimerRef.current !== null) {
        clearTimeout(clipboardTimerRef.current);
      }
    };
  }, []);

  async function copyText(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      if (clipboardTimerRef.current !== null) {
        clearTimeout(clipboardTimerRef.current);
      }
      clipboardTimerRef.current = setTimeout(() => {
        void navigator.clipboard.writeText("").catch(() => {});
        clipboardTimerRef.current = null;
      }, CLIPBOARD_CLEAR_MS);
      onNotify("success", `Copied ${label} (clipboard clears automatically in 45s).`);
    } catch {
      onNotify("info", `Select and copy ${label} directly from the field.`);
    }
  }

  async function handleApproveIntro(introIdHex: string) {
    setIntroActionId(introIdHex);
    try {
      const approved = await rpc.approveQuarantinedIntro(introIdHex);
      onNotify("success", `Approved contact ${approved.petname}.`);
      onRefresh();
    } catch (err) {
      onNotify("error", err instanceof Error ? err.message : "Could not approve introduction.");
    } finally {
      setIntroActionId(null);
    }
  }

  async function handleRejectIntro(introIdHex: string) {
    setIntroActionId(introIdHex);
    try {
      await rpc.rejectQuarantinedIntro(introIdHex);
      onNotify("info", "Rejected quarantined introduction.");
      onRefresh();
    } catch (err) {
      onNotify("error", err instanceof Error ? err.message : "Could not reject introduction.");
    } finally {
      setIntroActionId(null);
    }
  }

  async function handleCreateInvite(event: React.FormEvent) {
    event.preventDefault();
    setInviteError(null);
    const cleaned = invitePetname.trim();
    if (!cleaned) {
      setInviteError("Enter a contact petname for this invite.");
      return;
    }
    setCreatingInvite(true);
    try {
      const res = await rpc.createInvite(cleaned);
      setGeneratedInvite(res);
      setInvitePetname("");
      onNotify("success", `Created nmep1 invite for ${res.petname}.`);
      onRefresh();
    } catch (err) {
      setInviteError(err instanceof Error ? err.message : "Could not create invite.");
    } finally {
      setCreatingInvite(false);
    }
  }

  async function handleAcceptInvite(event: React.FormEvent) {
    event.preventDefault();
    setAcceptError(null);
    const cleanedName = acceptPetname.trim();
    const cleanedUri = acceptUri.trim();
    if (!cleanedName) {
      setAcceptError("Enter a local petname for the contact.");
      return;
    }
    if (!cleanedUri) {
      setAcceptError("Paste an nmep1: invite URI, alias, or Clearnet URL.");
      return;
    }
    setAccepting(true);
    try {
      await rpc.acceptInvite(cleanedName, cleanedUri);
      setAcceptPetname("");
      setAcceptUri("");
      onNotify("success", `Added contact ${cleanedName}.`);
      onRefresh();
    } catch (err) {
      setAcceptError(err instanceof Error ? err.message : "Could not accept invite.");
    } finally {
      setAccepting(false);
    }
  }

  return (
    <section className="workspace-scroll-view" aria-labelledby="contacts-heading">
      <div className="view-container">
        <header className="view-header">
          <div>
            <h1 id="contacts-heading" className="view-title">
              Contacts &amp; Beacons
            </h1>
            <p className="view-subtitle">
              Exchange out-of-band post-quantum bundles (X25519 + ML-KEM-768) or discover reusable
              Clearnet Handle Beacons.
            </p>
          </div>
          <button type="button" className="btn btn-secondary" onClick={onRefresh}>
            <RefreshIcon size={16} />
            <span>Refresh</span>
          </button>
        </header>

        <section className="surface-card identity-card" aria-label="Your local beacon identity">
          <h2 className="card-heading">Local Post-Quantum Identity &amp; Clearnet Beacon</h2>
          <dl className="kv-grid">
            <div className="kv-row">
              <dt>PQ Fingerprint</dt>
              <dd className="kv-value-row">
                <code className="mono-code">
                  {overview.pq_fingerprint || "Not generated until beacon or keypair initializes"}
                </code>
                {overview.pq_fingerprint && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-compact"
                    onClick={() => void copyText("PQ fingerprint", overview.pq_fingerprint!)}
                  >
                    <CopyIcon size={14} />
                    <span>Copy</span>
                  </button>
                )}
              </dd>
            </div>

            <div className="kv-row">
              <dt>Clearnet URL</dt>
              <dd className="kv-value-row">
                <code className="mono-code">
                  {overview.clearnet_url || "Not configured (set a handle in Network & Airlock)"}
                </code>
                {overview.clearnet_url && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-compact"
                    onClick={() => void copyText("Clearnet URL", overview.clearnet_url!)}
                  >
                    <CopyIcon size={14} />
                    <span>Copy</span>
                  </button>
                )}
              </dd>
            </div>

            <div className="kv-row">
              <dt>Email Alias</dt>
              <dd className="kv-value-row">
                <code className="mono-code">{overview.email_alias || "Not configured"}</code>
                {overview.email_alias && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-compact"
                    onClick={() => void copyText("email alias", overview.email_alias!)}
                  >
                    <CopyIcon size={14} />
                    <span>Copy</span>
                  </button>
                )}
              </dd>
            </div>

            <div className="kv-row">
              <dt>Beacon Discovery URL</dt>
              <dd className="kv-value-row">
                <code className="mono-code">{overview.beacon_url || "Not published"}</code>
                {overview.beacon_url && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-compact"
                    onClick={() => void copyText("beacon URL", overview.beacon_url!)}
                  >
                    <CopyIcon size={14} />
                    <span>Copy</span>
                  </button>
                )}
              </dd>
            </div>
          </dl>
        </section>

        <div className="two-col-cards">
          <section className="surface-card" aria-labelledby="create-invite-heading">
            <h2 id="create-invite-heading" className="card-heading">
              Create One-Time nmep1: Invite
            </h2>
            <p className="card-description">
              Generates a single-use post-quantum invite URI for a named peer in this vault.
            </p>

            {inviteError && (
              <div className="inline-alert inline-alert-error" role="alert">
                {inviteError}
              </div>
            )}

            <form className="stack-form" onSubmit={handleCreateInvite} noValidate>
              <div className="field-group">
                <label htmlFor="invite-petname" className="field-label">
                  Contact petname
                </label>
                <input
                  id="invite-petname"
                  type="text"
                  className="text-input"
                  value={invitePetname}
                  onChange={(e) => setInvitePetname(e.target.value)}
                  placeholder="bob"
                  disabled={creatingInvite}
                />
              </div>

              <button type="submit" className="btn btn-primary" disabled={creatingInvite}>
                {creatingInvite ? "Generating invite..." : "Create Invite"}
              </button>
            </form>

            {generatedInvite && (
              <div className="invite-output-box">
                <div className="invite-output-header">
                  <strong>Invite URI for {generatedInvite.petname}</strong>
                  <button
                    type="button"
                    className="btn btn-secondary btn-compact"
                    onClick={() => void copyText("nmep1 invite URI", generatedInvite.uri)}
                  >
                    <CopyIcon size={14} />
                    <span>Copy URI</span>
                  </button>
                </div>
                <label htmlFor="generated-invite-uri" className="sr-only">
                  Generated nmep1 invite URI
                </label>
                <textarea
                  id="generated-invite-uri"
                  readOnly
                  rows={3}
                  className="text-input mono-input"
                  value={generatedInvite.uri}
                />
              </div>
            )}
          </section>

          <section className="surface-card" aria-labelledby="accept-invite-heading">
            <h2 id="accept-invite-heading" className="card-heading">
              Accept Invite or Clearnet Beacon
            </h2>
            <p className="card-description">
              Establish a bilateral ratchet using a peer&apos;s nmep1: bundle, Clearnet drop URL, or
              handle@host alias.
            </p>

            {acceptError && (
              <div className="inline-alert inline-alert-error" role="alert">
                {acceptError}
              </div>
            )}

            <form className="stack-form" onSubmit={handleAcceptInvite} noValidate>
              <div className="field-group">
                <label htmlFor="accept-petname" className="field-label">
                  Local petname
                </label>
                <input
                  id="accept-petname"
                  type="text"
                  className="text-input"
                  value={acceptPetname}
                  onChange={(e) => setAcceptPetname(e.target.value)}
                  placeholder="carol"
                  disabled={accepting}
                />
              </div>

              <div className="field-group">
                <label htmlFor="accept-uri" className="field-label">
                  Invite URI or Clearnet URL
                </label>
                <textarea
                  id="accept-uri"
                  rows={3}
                  className="text-input mono-input"
                  value={acceptUri}
                  onChange={(e) => setAcceptUri(e.target.value)}
                  placeholder="nmep1:... or https://host/u/handle"
                  disabled={accepting}
                />
              </div>

              <button type="submit" className="btn btn-primary" disabled={accepting}>
                {accepting ? "Connecting ratchet..." : "Accept Invite"}
              </button>
            </form>
          </section>
        </div>

        {quarantinedIntros.length > 0 && (
          <section className="surface-card" aria-labelledby="quarantine-heading">
            <div className="card-header-row">
              <h2 id="quarantine-heading" className="card-heading">
                Quarantined Clearnet Introductions ({quarantinedIntros.length})
              </h2>
            </div>
            <p className="card-description">
              Unsolicited clearnet handle introductions remain isolated until you verify the
              sender fingerprint and explicitly approve or reject them.
            </p>
            <ul className="contact-cards-list">
              {quarantinedIntros.map((intro) => (
                <li key={intro.intro_id_hex} className="contact-card">
                  <div className="contact-card-main">
                    <span className="row-avatar" aria-hidden="true">
                      {initialsForName(intro.sender_alias)}
                    </span>
                    <div className="contact-details">
                      <div className="contact-title-row">
                        <strong className="contact-name">{intro.sender_alias}</strong>
                        <span className="contact-status-tag">QUARANTINED</span>
                      </div>
                      <div className="contact-meta-line">
                        <span>Fingerprint: </span>
                        <code className="mono-code">{intro.fingerprint}</code>
                      </div>
                      <div className="contact-meta-line">
                        <span>Received {formatEpoch(intro.received_epoch)}</span>
                      </div>
                    </div>
                  </div>
                  <div className="attachment-card-actions">
                    <button
                      type="button"
                      className="btn btn-primary btn-compact"
                      disabled={introActionId === intro.intro_id_hex}
                      onClick={() => void handleApproveIntro(intro.intro_id_hex)}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-compact"
                      disabled={introActionId === intro.intro_id_hex}
                      onClick={() => void handleRejectIntro(intro.intro_id_hex)}
                    >
                      Reject
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}

        <section className="surface-card" aria-labelledby="contact-directory-heading">
          <div className="card-header-row">
            <h2 id="contact-directory-heading" className="card-heading">
              Contact Directory ({contacts.length})
            </h2>
          </div>

          {error && (
            <div className="pane-state pane-state-error" role="alert">
              <p className="state-title">Could not load contacts</p>
              <p className="state-detail">{error}</p>
              <button type="button" className="btn btn-secondary" onClick={onRefresh}>
                Retry
              </button>
            </div>
          )}

          {loading && contacts.length === 0 && !error && (
            <div className="pane-state" role="status">
              <p className="state-title">Loading contacts...</p>
            </div>
          )}

          {!loading && !error && contacts.length === 0 && (
            <div className="pane-state">
              <UsersIcon size={24} />
              <p className="state-title">No contacts yet</p>
              <p className="state-detail">
                Create an nmep1: invite above to share out-of-band, or accept a peer&apos;s invite
                or Clearnet beacon URL.
              </p>
            </div>
          )}

          {contacts.length > 0 && (
            <ul className="contact-cards-list">
              {contacts.map((contact) => (
                <li key={contact.petname} className="contact-card">
                  <div className="contact-card-main">
                    <span className="row-avatar" aria-hidden="true">
                      {initialsForName(contact.petname)}
                    </span>
                    <div className="contact-details">
                      <div className="contact-title-row">
                        <strong className="contact-name">{contact.petname}</strong>
                        <span className="contact-status-tag">{contact.status}</span>
                      </div>
                      <div className="contact-meta-line">
                        <span>Fingerprint: </span>
                        <code className="mono-code">{contact.fingerprint}</code>
                      </div>
                      <div className="contact-meta-line">
                        <span>Created {formatEpoch(contact.created_epoch)}</span>
                        <span>Last sync {formatEpoch(contact.last_sync_epoch)}</span>
                        {contact.quorum_hints.length > 0 && (
                          <span>Quorums: {contact.quorum_hints.join(", ")}</span>
                        )}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => onComposeTo(contact.petname)}
                  >
                    <EditPenIcon size={15} />
                    <span>Message</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </section>
  );
}
