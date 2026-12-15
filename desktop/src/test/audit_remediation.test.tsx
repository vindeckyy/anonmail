import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import {
  callDesktopRpc,
  setRpcTransportForTests,
  type DesktopRpcRequest,
  type DesktopRpcResponse
} from "../types/rpc";
import { createMockRpcBackend, makeSeededMessage } from "./mockRpc";

const ONE_PIXEL_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
const HTML_PAYLOAD_BASE64 = btoa("<html><body><script>alert(1)</script></body></html>");

describe("Stage 4 Cryptographic Audit Remediation Proofs", () => {
  it("FINDING-26: renders zero Decoy, Outer, Inner, or Switch Partition labels across both vault volumes", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [makeSeededMessage("secret_1", { subject: "Confidential Dispatch" })]
    });
    setRpcTransportForTests(transport);

    const { container } = render(<App />);
    await screen.findByRole("heading", { name: /Encrypted post-quantum mail vault/i });
    expect(container.textContent).not.toMatch(/Decoy|Outer \(Decoy\)|Inner \(Real\)|Switch Partition/i);

    await user.click(screen.getByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "primary-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    expect(await screen.findByText("Unlocked Vault")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Lock Vault" })).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/Decoy|Outer \(Decoy\)|Inner \(Real\)|Switch Partition/i);

    await user.click(screen.getByRole("button", { name: /Settings & Security/i }));
    expect(container.textContent).not.toMatch(/Decoy|Outer \(Decoy\)|Inner \(Real\)|Switch Partition/i);

    await user.click(screen.getAllByRole("button", { name: "Lock Vault" })[0]);
    await user.type(await screen.findByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    expect(await screen.findByText("Confidential Dispatch")).toBeInTheDocument();
    expect(screen.getByText("Unlocked Vault")).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/Decoy|Outer \(Decoy\)|Inner \(Real\)|Switch Partition/i);
  });

  it("FINDING-29: renders non-dismissible collocated quorum warning and removes fast-KDF controls", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      quorumCollocated: true
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await screen.findByRole("heading", { name: /Encrypted post-quantum mail vault/i });
    expect(screen.queryByText(/fast-KDF/i)).not.toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: "Unlock Existing Vault" }));
    expect(screen.queryByText(/fast-KDF/i)).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    const sidebar = await screen.findByRole("complementary", {
      name: "Primary mailbox navigation"
    });
    await user.click(within(sidebar).getByRole("button", { name: "Network & Airlock" }));
    const warningBanner = await screen.findByRole("alert", {
      name: "Collocated quorum security warning"
    });
    expect(warningBanner).toBeInTheDocument();
    expect(within(warningBanner).getByText(/Collocated Quorum Warning/i)).toBeInTheDocument();
    // Must be non-dismissible (no close/dismiss button inside the alert).
    expect(within(warningBanner).queryByRole("button")).toBeNull();
  });

  it("FINDING-47: clears composeInitial, drafts, search query on Lock Vault and emits honest lock toast", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [
        makeSeededMessage(
          "sensitive_1",
          { petname: "source-x", subject: "Secret Leak Subject" },
          "Top secret body text that must never survive lock."
        )
      ]
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    // Populate search query and open Reply to seed composeInitial with sensitive plaintext.
    await user.type(await screen.findByLabelText("Search messages"), "Secret");
    await user.click(await screen.findByRole("button", { name: /Secret Leak Subject/i }));
    const reader = await screen.findByRole("region", { name: "Message reader" });
    await user.click(within(reader).getByRole("button", { name: "Reply" }));
    const compose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
    expect(within(compose).getByLabelText("Subject")).toHaveValue("Re: Secret Leak Subject");

    // Lock vault while Reply compose window is open with sensitive data.
    await user.click(screen.getByRole("button", { name: "Lock Vault" }));
    expect(
      await screen.findByText("Vault locked and local session state cleared.")
    ).toBeInTheDocument();
    expect(screen.queryByText(/memory zeroized/i)).not.toBeInTheDocument();

    // Unlock the other volume and verify zero search query or composeInitial plaintext leaked across lock.
    await user.type(screen.getByLabelText("Vault passphrase"), "primary-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));
    expect(await screen.findByText("Inbox is empty")).toBeInTheDocument();
    expect(screen.getByLabelText("Search messages")).toHaveValue("");

    await user.keyboard("c");
    const freshCompose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
    expect(within(freshCompose).getByLabelText("To")).toHaveValue("");
    expect(within(freshCompose).getByLabelText("Subject")).toHaveValue("");
    expect(within(freshCompose).getByLabelText("Message body")).toHaveValue("");
  });

  it("FINDING-48: gates image preview behind click + magic bytes + sanitized flag, forces octet-stream downloads, and labels unscrubbed files", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [
        makeSeededMessage(
          "att_msg_1",
          { subject: "Attachment Security Test" },
          "Inspect these attachments carefully.",
          [
            {
              filename: "clean-shot.png",
              // Malicious parameter injection in sender content_type must NEVER be interpolated.
              content_type: "image/png;x=evil",
              size_bytes: 68,
              data_base64: ONE_PIXEL_PNG_BASE64,
              sanitized: true
            },
            {
              filename: "spoofed-html.png",
              content_type: "image/png",
              size_bytes: 48,
              data_base64: HTML_PAYLOAD_BASE64,
              sanitized: true
            },
            {
              filename: "unscrubbed-raw.png",
              content_type: "text/html",
              size_bytes: 68,
              data_base64: ONE_PIXEL_PNG_BASE64,
              sanitized: false
            }
          ]
        )
      ]
    });
    setRpcTransportForTests(transport);

    const blobTypes: string[] = [];
    const OriginalBlob = globalThis.Blob;
    class TrackingBlob extends OriginalBlob {
      constructor(parts?: BlobPart[], options?: BlobPropertyBag) {
        super(parts, options);
        blobTypes.push(options?.type ?? "");
      }
    }
    vi.stubGlobal("Blob", TrackingBlob);
    const createUrlSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock-download");
    const revokeUrlSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});

    try {
      render(<App />);
      await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
      await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
      await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

      await user.click(await screen.findByRole("button", { name: /Attachment Security Test/i }));
      const reader = await screen.findByRole("region", { name: "Message reader" });

      // 1. Images MUST NOT auto-render on open.
      expect(within(reader).queryAllByRole("img")).toHaveLength(0);

      // 2. Truthful badges: sanitized vs unscrubbed, never "(clean)".
      expect(within(reader).getAllByText("sanitized")).toHaveLength(2);
      expect(within(reader).getAllByText("unscrubbed")).toHaveLength(1);
      expect(within(reader).queryByText(/\(clean\)/i)).not.toBeInTheDocument();

      // 3. Only the verified PNG with sanitized=true offers a Preview image button
      // (spoofed-html.png fails magic byte check; unscrubbed-raw.png has sanitized=false).
      const previewButtons = within(reader).getAllByRole("button", { name: "Preview image" });
      expect(previewButtons).toHaveLength(1);

      await user.click(previewButtons[0]);
      const img = within(reader).getByAltText("Sanitized attachment clean-shot.png");
      // Hardcoded constant "image/png" MIME literal, NOT sender's "image/png;x=evil"!
      expect(img.getAttribute("src")).toMatch(/^data:image\/png;base64,/);
      expect(img.getAttribute("src")).not.toContain("x=evil");

      // 4. Download forces application/octet-stream even when attachment content_type is text/html.
      const downloadButtons = within(reader).getAllByRole("button", { name: "Download" });
      await user.click(downloadButtons[2]);
      expect(blobTypes[blobTypes.length - 1]).toBe("application/octet-stream");

      // 5. Uploading an unsupported PDF in FloatingCompose shows "(unscrubbed)" instead of "(clean)".
      await user.keyboard("c");
      const compose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
      const pdfFile = new File(["%PDF-1.7 sample"], "brief.pdf", { type: "application/pdf" });
      const fileInput = document.getElementById("compose-file-input") as HTMLInputElement;
      await user.upload(fileInput, pdfFile);
      expect(await within(compose).findByText(/\(unscrubbed\)/i)).toBeInTheDocument();
      expect(within(compose).queryByText(/\(clean\)/i)).not.toBeInTheDocument();
    } finally {
      vi.stubGlobal("Blob", OriginalBlob);
      createUrlSpy.mockRestore();
      revokeUrlSpy.mockRestore();
    }
  });

  it("DESK-05: clears clipboard on Lock Vault, wipes state on unexpected backend lock, and drops stale in-flight RPC plaintext", async () => {
    const user = userEvent.setup();
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true
    });

    let resolveDelayedRead: ((resp: DesktopRpcResponse) => void) | null = null;
    const backend = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [
        makeSeededMessage(
          "race_msg_1",
          { subject: "Delayed Secret Dispatch" },
          "DELAYED_PLAINTEXT_MUST_NOT_LEAK"
        )
      ]
    });
    const wrappedTransport = async (req: DesktopRpcRequest): Promise<DesktopRpcResponse> => {
      if (req.method === "read_message" && req.params.id_hex === "race_msg_1") {
        const realRes = await backend.transport(req);
        return new Promise<DesktopRpcResponse>((resolvePromise) => {
          resolveDelayedRead = () => resolvePromise(realRes);
        });
      }
      return backend.transport(req);
    };
    setRpcTransportForTests(wrappedTransport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    // 1. Copy invite URI in ContactsView, navigate back to Mail, then Lock Vault -> clipboard wiped!
    await user.click(await screen.findByRole("button", { name: /Contacts & Beacons/i }));
    await user.type(screen.getByLabelText("Contact petname"), "zoe");
    await user.click(screen.getByRole("button", { name: "Create Invite" }));
    await user.click(await screen.findByRole("button", { name: /Copy URI/i }));
    expect(writeTextMock).toHaveBeenCalledWith("nmep1:invite-zoe-pqbundle");

    // Navigate back to Mail (ContactsView unmounts) and trigger a delayed read_message before locking.
    await user.click(screen.getByRole("button", { name: /^Mail$/i }));
    await user.click(await screen.findByRole("button", { name: /Delayed Secret Dispatch/i }));
    expect(resolveDelayedRead).not.toBeNull();

    // Click Lock Vault while read_message is still in flight -> clipboard wiped immediately!
    await user.click(screen.getByRole("button", { name: "Lock Vault" }));
    await screen.findByRole("heading", { name: /Encrypted post-quantum mail vault/i });
    expect(writeTextMock).toHaveBeenLastCalledWith("");

    // Resolve the stale in-flight read_message after lock -> plaintext must never appear!
    await act(async () => {
      resolveDelayedRead?.({ kind: "error", data: { message: "unused" } });
    });
    expect(screen.queryByText("DELAYED_PLAINTEXT_MUST_NOT_LEAK")).not.toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: /Encrypted post-quantum mail vault/i })
    ).toBeInTheDocument();

    // 2. Unexpected backend lock (without clicking Lock Vault) wipes search/compose before Outer unlock!
    setRpcTransportForTests(backend.transport);
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));
    await user.type(await screen.findByLabelText("Search messages"), "SecretQuery");
    const sidebar = await screen.findByRole("complementary", {
      name: "Primary mailbox navigation"
    });
    await user.click(within(sidebar).getByRole("button", { name: "New message" }));
    const compose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
    await user.type(within(compose).getByLabelText("Subject"), "Inner Unsent Subject");

    // Simulate backend locking unexpectedly (e.g., configure_network failure / other bridge client)
    backend.forceBackendLock();
    // Navigate to Network & click Refresh telemetry to observe unlocked: false transition immediately
    await user.click(within(sidebar).getByRole("button", { name: "Network & Airlock" }));
    await user.click(screen.getByRole("button", { name: /Refresh telemetry/i }));
    await screen.findByRole("heading", { name: /Encrypted post-quantum mail vault/i });

    // Unlock Outer volume -> search query and compose state from Inner must be wiped!
    await user.type(screen.getByLabelText("Vault passphrase"), "primary-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));
    expect(await screen.findByText("Inbox is empty")).toBeInTheDocument();
    expect(screen.getByLabelText("Search messages")).toHaveValue("");
    expect(screen.queryByRole("dialog", { name: "Compose encrypted message" })).not.toBeInTheDocument();
  });

  it("DESK-06: wires socks5_proxy through OnboardingGate unlock and NetworkView with explicit null on clear", async () => {
    const user = userEvent.setup();
    const { transport, calls } = createMockRpcBackend({ preInitialized: true });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByText("Optional network and daemon overrides"));
    await user.type(screen.getByLabelText(/SOCKS5 proxy/i), "127.0.0.1:9050");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    await screen.findByText("Inbox is empty");
    const unlockCall = calls.find((c) => c.method === "unlock_vault");
    expect(unlockCall).toBeDefined();
    if (unlockCall?.method === "unlock_vault") {
      expect(unlockCall.params.socks5_proxy).toBe("127.0.0.1:9050");
    }

    // Open Network & Airlock -> socks5_proxy is pre-filled and displayed in status card.
    const sidebar = await screen.findByRole("complementary", {
      name: "Primary mailbox navigation"
    });
    await user.click(within(sidebar).getByRole("button", { name: "Network & Airlock" }));
    const socksInput = await screen.findByLabelText(/SOCKS5 proxy/i);
    expect(socksInput).toHaveValue("127.0.0.1:9050");
    expect(screen.getByText("127.0.0.1:9050")).toBeInTheDocument();

    // Clear SOCKS5 input and submit -> sends explicit null (not undefined).
    await user.clear(socksInput);
    await user.click(screen.getByRole("button", { name: /Apply Network Configuration/i }));

    await waitFor(() => {
      const netCall = calls.find((c) => c.method === "configure_network");
      expect(netCall).toBeDefined();
      if (netCall?.method === "configure_network") {
        expect(netCall.params.socks5_proxy).toBeNull();
      }
    });
    expect(await screen.findByText(/Direct \(no SOCKS5 proxy configured\)/i)).toBeInTheDocument();
  });

  it("DESK-12: defaults private invites to authenticated with optional expiry and accepts auth_token_hex", async () => {
    const user = userEvent.setup();
    const { transport, calls } = createMockRpcBackend({ preInitialized: true });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    await user.click(await screen.findByRole("button", { name: /Contacts & Beacons/i }));
    const authCheckbox = await screen.findByLabelText(/Require out-of-band auth token/i);
    expect(authCheckbox).toBeChecked();

    await user.type(screen.getByLabelText("Contact petname"), "frank");
    await user.type(screen.getByLabelText(/Invite expiry in epochs/i), "240");
    await user.click(screen.getByRole("button", { name: "Create Invite" }));

    expect(await screen.findByDisplayValue("nmep1:invite-frank-pqbundle")).toBeInTheDocument();
    expect(screen.getByDisplayValue("a1b2c3d4".repeat(8))).toBeInTheDocument();
    const createCall = calls.find((c) => c.method === "create_invite");
    expect(createCall).toEqual({
      method: "create_invite",
      params: { petname: "frank", authenticated: true, expires_epochs: 240 }
    });

    await user.type(screen.getByLabelText("Local petname"), "grace");
    await user.type(screen.getByLabelText("Invite URI or Clearnet URL"), "nmep1:grace-uri");
    await user.type(
      screen.getByLabelText("Out-of-band auth token (optional hex)"),
      "ff".repeat(32)
    );
    await user.click(screen.getByRole("button", { name: "Accept Invite" }));

    const acceptCall = calls.find((c) => c.method === "accept_invite");
    expect(acceptCall).toEqual({
      method: "accept_invite",
      params: {
        petname: "grace",
        uri_or_url: "nmep1:grace-uri",
        auth_token_hex: "ff".repeat(32)
      }
    });
    expect(screen.getByLabelText("Out-of-band auth token (optional hex)")).toHaveValue("");
  });

  it("DESK-13: guards Cmd/Ctrl+Enter against duplicate sends and confirms Lock Vault when outbound chunks are queued", async () => {
    const user = userEvent.setup();
    let releaseSend: (() => void) | null = null;
    const backend = createMockRpcBackend({ preInitialized: true });
    let sendCount = 0;

    setRpcTransportForTests(async (req) => {
      if (req.method === "send_mail") {
        sendCount += 1;
        const gate = new Promise<void>((resolveGate) => {
          releaseSend = resolveGate;
        });
        const res = await backend.transport(req);
        await gate;
        return res;
      }
      return backend.transport(req);
    });

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));
    await screen.findByText("Inbox is empty");

    await user.keyboard("c");
    const compose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
    await user.type(within(compose).getByLabelText("To"), "alice@127.0.0.1:8080");
    await user.type(within(compose).getByLabelText("Subject"), "Single Queue Test");

    // Fire Ctrl+Enter twice rapidly while first send_mail is still pending.
    fireEvent.keyDown(compose, { key: "Enter", ctrlKey: true });
    fireEvent.keyDown(compose, { key: "Enter", ctrlKey: true });
    expect(sendCount).toBe(1);

    await act(async () => {
      releaseSend?.();
    });
    expect(await screen.findByText(/Message queued \(1 PURB chunk\)/i)).toBeInTheDocument();

    // Attempting to Lock Vault while 1 chunk is queued opens confirmation modal.
    await user.click(screen.getByRole("button", { name: "Lock Vault" }));
    const confirmModal = await screen.findByRole("dialog", {
      name: /Lock vault with queued outbound messages/i
    });
    await user.click(within(confirmModal).getByRole("button", { name: "Lock and discard queue" }));
    await screen.findByRole("heading", { name: /Encrypted post-quantum mail vault/i });
  });

  it("DESK-14: rejects active HTML/SVG/XML attachments and >3.8 MB payloads upfront in FloatingCompose", async () => {
    const user = userEvent.setup();
    const { transport, calls } = createMockRpcBackend({ preInitialized: true });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));
    await screen.findByText("Inbox is empty");

    await user.keyboard("c");
    const compose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
    const fileInput = document.getElementById("compose-file-input") as HTMLInputElement;

    const svgFile = new File(["<svg onload='alert(1)'/>"], "vector.svg", {
      type: "image/svg+xml"
    });
    await user.upload(fileInput, svgFile);
    expect(within(compose).getByText(/Blocked active attachment "vector.svg"/i)).toBeInTheDocument();

    const htmlFile = new File(["<html><body>hi</body></html>"], "page.html", {
      type: "text/html"
    });
    await user.upload(fileInput, htmlFile);
    expect(within(compose).getByText(/Blocked active attachment "page.html"/i)).toBeInTheDocument();

    const oversized = new File([new Uint8Array(3_900_000)], "huge.bin", {
      type: "application/octet-stream"
    });
    await user.upload(fileInput, oversized);
    expect(within(compose).getByText(/exceeds the .* PURB message size cap/i)).toBeInTheDocument();

    expect(calls.filter((c) => c.method === "scrub_attachment_preview")).toHaveLength(0);
  });

  it("DESK-15: refreshes bridge bearer token from #token= hash before cached token and tightens Tauri capabilities", async () => {
    setRpcTransportForTests(null);
    const makeOkResp = () =>
      new Response(
        JSON.stringify({
          kind: "overview",
          data: {
            unlocked: false,
            vault_path: "",
            default_vault_path: "/tmp/a.vault",
            active_partition: null,
            daemon_running: false,
            epoch_now: 0,
            epoch_ms: 30_000,
            last_sealed_epoch: null,
            real_ticks: 0,
            chaff_ticks: 0,
            queued_outbound_chunks: 0,
            quorum_pair_count: 0,
            quorum_collocated: false,
            quorum_collocation_warning: null,
            contact_count: 0,
            quarantined_intro_count: 0,
            inbox_unread_count: 0,
            clearnet_url: null,
            email_alias: null,
            beacon_url: null,
            pq_fingerprint: null,
            smtp_addr: null,
            smtp_auth_token: null,
            imap_addr: null,
            imap_auth_token: null,
            socks5_proxy: null
          }
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(makeOkResp())
      .mockResolvedValueOnce(makeOkResp());

    window.location.hash = "#token=token_first";
    await callDesktopRpc({ method: "get_overview", params: {} });
    expect(fetchSpy).toHaveBeenNthCalledWith(
      1,
      "/api/rpc",
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: "Bearer token_first" })
      })
    );

    // Navigating to a new #token= in the same SPA session must override the cached token.
    window.location.hash = "#token=token_rotated";
    await callDesktopRpc({ method: "get_overview", params: {} });
    expect(fetchSpy).toHaveBeenNthCalledWith(
      2,
      "/api/rpc",
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: "Bearer token_rotated" })
      })
    );
  });

  it("DESK-16: wires rename/remove contacts, disables toolbar on burned mail, rejects float epochMs, and refreshes quarantined intros on heartbeat", async () => {
    const user = userEvent.setup();
    const backend = createMockRpcBackend({
      preInitialized: true,
      seedInnerContacts: [
        {
          petname: "bob",
          status: "ACTIVE",
          quorum_hints: [],
          created_epoch: 59_000_000,
          last_sync_epoch: 59_000_040,
          fingerprint: "fp-bob"
        }
      ],
      seedInnerMessages: [
        makeSeededMessage(
          "burn_ui_1",
          { subject: "Burn Toolbar Check", burn_after_read: true, labels: ["ops"] },
          "Ephemeral body."
        )
      ]
    });
    setRpcTransportForTests(backend.transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));

    // 1. Float epoch_ms rejected in OnboardingGate.
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByText("Optional network and daemon overrides"));
    const unlockEpochInput = screen.getByLabelText("Epoch interval (ms)");
    await user.type(unlockEpochInput, "500.5");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));
    expect(await screen.findByText(/must be a whole number of at least 50/i)).toBeInTheDocument();
    expect(backend.calls.filter((c) => c.method === "unlock_vault")).toHaveLength(0);

    // Fix epoch and unlock (passphrase remained populated because validation blocked submission).
    await user.clear(unlockEpochInput);
    await user.type(unlockEpochInput, "500");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    // 2. Burn-on-read disables vault-mutating toolbar controls after shred while keeping Reply/Forward enabled.
    await user.click(await screen.findByRole("button", { name: /Burn Toolbar Check/i }));
    await user.click(await screen.findByRole("button", { name: /Decrypt and Shred Vault Blocks/i }));
    const reader = await screen.findByRole("region", { name: "Message reader" });
    expect(await within(reader).findByText("Ephemeral body.")).toBeInTheDocument();
    expect(within(reader).getByRole("button", { name: "Reply" })).toBeEnabled();
    expect(within(reader).getByRole("button", { name: "Forward" })).toBeEnabled();
    expect(within(reader).getByRole("button", { name: "Label" })).toBeDisabled();
    expect(within(reader).getByRole("button", { name: "Star" })).toBeDisabled();
    expect(within(reader).getByRole("button", { name: "Mark unread" })).toBeDisabled();
    expect(within(reader).getByRole("button", { name: "Archive" })).toBeDisabled();
    expect(within(reader).getByRole("button", { name: "Trash" })).toBeDisabled();
    expect(within(reader).getByRole("button", { name: "Shred" })).toBeDisabled();

    // 3. Float epoch_ms rejected in NetworkView.
    const sidebar = await screen.findByRole("complementary", {
      name: "Primary mailbox navigation"
    });
    await user.click(within(sidebar).getByRole("button", { name: "Network & Airlock" }));
    const netEpochInput = await screen.findByLabelText("Epoch interval (ms)");
    await user.clear(netEpochInput);
    await user.type(netEpochInput, "750.25");
    await user.click(screen.getByRole("button", { name: /Apply Network Configuration/i }));
    expect(await screen.findByText(/must be a whole number of at least 50/i)).toBeInTheDocument();
    expect(backend.calls.filter((c) => c.method === "configure_network")).toHaveLength(0);

    // 4. Rename and remove contact in ContactsView.
    await user.click(screen.getByRole("button", { name: /Contacts & Beacons/i }));
    await user.click(await screen.findByRole("button", { name: "Rename contact bob" }));
    const renameInput = screen.getByLabelText("New petname for bob");
    await user.clear(renameInput);
    await user.type(renameInput, "robert");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("robert")).toBeInTheDocument();
    expect(backend.calls).toContainEqual({
      method: "rename_contact",
      params: { from: "bob", to: "robert" }
    });

    await user.click(screen.getByRole("button", { name: "Remove contact robert" }));
    await waitFor(() => {
      expect(screen.queryByText("robert")).not.toBeInTheDocument();
    });
    expect(backend.calls).toContainEqual({
      method: "remove_contact",
      params: { petname: "robert" }
    });

    // 5. Heartbeat refreshes quarantined intros automatically when quarantined_intro_count changes.
    backend.pushQuarantinedIntro({
      intro_id_hex: "11".repeat(16),
      sender_alias: "whistleblower-x",
      fingerprint: "fp-whistleblower-x",
      received_epoch: 59_000_043
    });
    expect(await screen.findByText("whistleblower-x", {}, { timeout: 3500 })).toBeInTheDocument();
  });

  it("DESK-16: preserves ConfirmModal keyboard focus across App heartbeat re-renders", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [makeSeededMessage("focus_msg_1", { subject: "Focus Check Mail" })]
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    await user.click(await screen.findByRole("button", { name: /Focus Check Mail/i }));
    const reader = await screen.findByRole("region", { name: "Message reader" });
    await user.click(within(reader).getByRole("button", { name: "Shred" }));

    const modal = await screen.findByRole("dialog", {
      name: /Shred encrypted vault blocks permanently/i
    });
    const confirmBtn = within(modal).getByRole("button", { name: "Shred permanently" });
    confirmBtn.focus();
    expect(confirmBtn).toHaveFocus();

    // Wait past one 1500ms App heartbeat tick; focus MUST remain on confirmBtn (not jump to Cancel).
    await act(async () => {
      await new Promise((r) => setTimeout(r, 1750));
    });
    expect(confirmBtn).toHaveFocus();
  });
});
