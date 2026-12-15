import { useState } from "react";
import {
  rpc,
  type ContactDto,
  type InviteCreatedDto,
  type OverviewDto,
  type QuarantinedIntroDto
} from "../types/rpc";
import { copySensitiveText, formatEpoch, initialsForName } from "../lib/format";
import { CopyIcon, EditPenIcon, RefreshIcon, TrashIcon, UsersIcon } from "./Icons";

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
  const [inviteAuthenticated, setInviteAuthenticated] = useState(true);
  const [inviteExpiresEpochs, setInviteExpiresEpochs] = useState("");
  const [creatingInvite, setCreatingInvite] = useState(false);
  const [generatedInvite, setGeneratedInvite] = useState<InviteCreatedDto | null>(null);
  const [inviteError, setInviteError] = useState<string | null>(null);

  const [acceptPetname, setAcceptPetname] = useState("");
  const [acceptUri, setAcceptUri] = useState("");
  const [acceptAuthToken, setAcceptAuthToken] = useState("");
  const [accepting, setAccepting] = useState(false);
  const [acceptError, setAcceptError] = useState<string | null>(null);
  const [introActionId, setIntroActionId] = useState<string | null>(null);

  const [renamingPetname, setRenamingPetname] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [contactActionBusy, setContactActionBusy] = useState<string | null>(null);

  async function copyText(label: string, value: string) {
    const ok = await copySensitiveText(value);
    if (ok) {
      onNotify("success", `Copied ${label} (clipboard clears automatically in 45s).`);
    } else {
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
    const rawExpiry = inviteExpiresEpochs.trim();
    let parsedExpiry: number | null = null;
    if (rawExpiry) {
      const n = Number(rawExpiry);
      if (!Number.isInteger(n) || n < 1) {
        setInviteError("Invite expiry must be a positive whole number of epochs.");
        return;
      }
      parsedExpiry = n;
    }
    setCreatingInvite(true);
    try {
      const res = await rpc.createInvite(cleaned, inviteAuthenticated, parsedExpiry);
      setGeneratedInvite(res);
      setInvitePetname("");
      setInviteExpiresEpochs("");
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
    const cleanedToken = acceptAuthToken.trim() || null;
    if (!cleanedName) {
      setAcceptError("Enter a local petname for the contact.");
      return;
    }
    if (!cleanedUri) {
      setAcceptError("Paste an nmep1: invite URI, alias, or Clearnet URL.");
      return;
    }
    setAcceptAuthToken("");
    setAccepting(true);
    try {
      await rpc.acceptInvite(cleanedName, cleanedUri, cleanedToken);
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

  async function handleRenameContact(event: React.FormEvent, fromPetname: string) {
    event.preventDefault();
    const cleanedTo = renameValue.trim();
    if (!cleanedTo || cleanedTo === fromPetname) {
      setRenamingPetname(null);
      setRenameValue("");
      return;
    }
    setContactActionBusy(fromPetname);
    try {
      await rpc.renameContact(fromPetname, cleanedTo);
      setRenamingPetname(null);
      setRenameValue("");
      onNotify("success", `Renamed contact ${fromPetname} to ${cleanedTo}.`);
      onRefresh();
    } catch (err) {
      onNotify("error", err instanceof Error ? err.message : "Could not rename contact.");
    } finally {
      setContactActionBusy(null);
    }
  }

  async function handleRemoveContact(petname: string) {
    setContactActionBusy(petname);
    try {
      await rpc.removeContact(petname);
      if (renamingPetname === petname) {
        setRenamingPetname(null);
        setRenameValue("");
      }
      onNotify("info", `Removed contact ${petname}.`);
      onRefresh();
    } catch (err) {
      onNotify("error", err instanceof Error ? err.message : "Could not remove contact.");
    } finally {
      setContactActionBusy(null);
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

              <label htmlFor="invite-authenticated" className="checkbox-row">
                <input
                  id="invite-authenticated"
                  type="checkbox"
                  checked={inviteAuthenticated}
                  onChange={(e) => setInviteAuthenticated(e.target.checked)}
                  disabled={creatingInvite}
                />
                <span>Require out-of-band auth token (authenticated invite)</span>
              </label>

              <div className="field-group">
                <label htmlFor="invite-expires-epochs" className="field-label">
                  Invite expiry in epochs (optional)
                </label>
                <input
                  id="invite-expires-epochs"
                  type="number"
                  min={1}
                  step={1}
                  className="text-input"
                  value={inviteExpiresEpochs}
                  onChange={(e) => setInviteExpiresEpochs(e.target.value)}
                  placeholder="e.g. 240"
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

                {generatedInvite.auth_token_hex && (
                  <>
                    <div className="invite-output-header">
                      <strong>Out-of-band Auth Token</strong>
                      <button
                        type="button"
                        className="btn btn-secondary btn-compact"
                        onClick={() =>
                          void copyText("invite auth token", generatedInvite.auth_token_hex!)
                        }
                      >
                        <CopyIcon size={14} />
                        <span>Copy Token</span>
                      </button>
                    </div>
                    <label htmlFor="generated-invite-auth-token" className="sr-only">
                      Generated invite auth token
                    </label>
                    <input
                      id="generated-invite-auth-token"
                      type="text"
                      readOnly
                      className="text-input mono-input"
                      value={generatedInvite.auth_token_hex}
                    />
                  </>
                )}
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

              <div className="field-group">
                <label htmlFor="accept-auth-token" className="field-label">
                  Out-of-band auth token (optional hex)
                </label>
                <input
                  id="accept-auth-token"
                  type="text"
                  className="text-input mono-input"
                  value={acceptAuthToken}
                  onChange={(e) => setAcceptAuthToken(e.target.value)}
                  placeholder="64-char hex token if invite requires authentication"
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
                  <div className="attachment-card-actions">
                    {renamingPetname === contact.petname ? (
                      <form
                        className="label-popover-form"
                        onSubmit={(e) => void handleRenameContact(e, contact.petname)}
                      >
                        <label htmlFor={`rename-contact-${contact.petname}`} className="sr-only">
                          New petname for {contact.petname}
                        </label>
                        <input
                          id={`rename-contact-${contact.petname}`}
                          type="text"
                          className="text-input text-input-compact"
                          value={renameValue}
                          onChange={(e) => setRenameValue(e.target.value)}
                          placeholder="New petname"
                          disabled={contactActionBusy === contact.petname}
                        />
                        <button
                          type="submit"
                          className="btn btn-primary btn-compact"
                          disabled={contactActionBusy === contact.petname}
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-compact"
                          onClick={() => {
                            setRenamingPetname(null);
                            setRenameValue("");
                          }}
                          disabled={contactActionBusy === contact.petname}
                        >
                          Cancel
                        </button>
                      </form>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="btn btn-secondary btn-compact"
                          onClick={() => onComposeTo(contact.petname)}
                          disabled={contactActionBusy === contact.petname}
                        >
                          <EditPenIcon size={15} />
                          <span>Message</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-compact"
                          aria-label={`Rename contact ${contact.petname}`}
                          onClick={() => {
                            setRenamingPetname(contact.petname);
                            setRenameValue(contact.petname);
                          }}
                          disabled={contactActionBusy === contact.petname}
                        >
                          <span>Rename</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-compact"
                          aria-label={`Remove contact ${contact.petname}`}
                          onClick={() => void handleRemoveContact(contact.petname)}
                          disabled={contactActionBusy === contact.petname}
                        >
                          <TrashIcon size={14} />
                          <span>Remove</span>
                        </button>
                      </>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </section>
  );
}
