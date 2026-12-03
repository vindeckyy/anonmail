import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { callDesktopRpc, setRpcTransportForTests } from "../types/rpc";
import { createMockRpcBackend, makeSeededMessage } from "./mockRpc";

const ONE_PIXEL_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

describe("AnonMail Desktop UI", () => {
  it("handles Onboarding dual-partition initialization, lock, and outer decoy isolation", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      seedInnerMessages: [makeSeededMessage("msg_real_1", { subject: "Real Vault Briefing" })]
    });
    setRpcTransportForTests(transport);

    render(<App />);

    await screen.findByRole("heading", { name: /Deniable post-quantum mail vault/i });

    await user.type(screen.getByLabelText("Outer decoy passphrase"), "same-pass");
    await user.type(screen.getByLabelText("Inner real passphrase"), "same-pass");
    await user.click(screen.getByRole("button", { name: "Create Deniable Vault" }));

    expect(
      await screen.findByText(/Outer decoy and inner real passphrases must differ/i)
    ).toBeInTheDocument();

    const innerInput = screen.getByLabelText("Inner real passphrase");
    await user.clear(innerInput);
    await user.type(innerInput, "inner-real-pass");
    await user.click(screen.getByLabelText(/Use fast-KDF preset for local evaluation/i));
    await user.click(screen.getByRole("button", { name: "Create Deniable Vault" }));

    expect(await screen.findByText("Real Vault Briefing")).toBeInTheDocument();
    expect(screen.getByText("Inner (Real)")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Lock \/ Switch Partition/i }));
    await screen.findByRole("heading", { name: /Deniable post-quantum mail vault/i });

    // Defaults back to Unlock Existing Vault after locking
    await user.type(screen.getByLabelText("Vault passphrase"), "same-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    expect(await screen.findByText("Outer (Decoy)")).toBeInTheDocument();
    expect(screen.queryByText("Real Vault Briefing")).not.toBeInTheDocument();
    expect(await screen.findByText("Inbox is empty")).toBeInTheDocument();
  });

  it("supports 3-pane triage: search, filter chips, star, bulk actions, density, layout, and custom labels", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [
        makeSeededMessage(
          "m1",
          { petname: "bob", subject: "Alpha Quarterly Audit", read: false, labels: ["finance"] },
          "First real message body",
          [
            {
              filename: "diagram.png",
              content_type: "image/png",
              size_bytes: 68,
              data_base64: ONE_PIXEL_PNG_BASE64
            }
          ]
        ),
        makeSeededMessage("m2", {
          petname: "carol",
          subject: "Beta Schedule Update",
          read: true,
          burn_after_read: false
        })
      ]
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    expect(await screen.findByText("Alpha Quarterly Audit")).toBeInTheDocument();
    expect(screen.getByText("Beta Schedule Update")).toBeInTheDocument();

    // Filter chip: Unread
    await user.click(screen.getByRole("button", { name: "Unread" }));
    expect(screen.getByText("Alpha Quarterly Audit")).toBeInTheDocument();
    expect(screen.queryByText("Beta Schedule Update")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "All" }));
    expect(await screen.findByText("Beta Schedule Update")).toBeInTheDocument();

    // Search
    await user.type(screen.getByLabelText("Search messages"), "Carol");
    await waitFor(() => {
      expect(screen.queryByText("Alpha Quarterly Audit")).not.toBeInTheDocument();
    });
    expect(screen.getByText("Beta Schedule Update")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect(await screen.findByText("Alpha Quarterly Audit")).toBeInTheDocument();

    // Star toggle
    const starBtns = screen.getAllByRole("button", { name: "Star message" });
    await user.click(starBtns[0]);
    expect(await screen.findByRole("button", { name: "Remove star" })).toHaveAttribute(
      "aria-pressed",
      "true"
    );

    // Open message with inline PNG preview & expandable crypto panel
    await user.click(screen.getByRole("button", { name: /Alpha Quarterly Audit/i }));
    const readerRegion = await screen.findByRole("region", { name: "Message reader" });
    expect(await within(readerRegion).findByText("First real message body")).toBeInTheDocument();
    expect(within(readerRegion).getByAltText("Sanitized attachment diagram.png")).toBeInTheDocument();

    await user.click(
      within(readerRegion).getByRole("button", { name: /Cryptographic & Deniability Details/i })
    );
    expect(within(readerRegion).getByText(/Verified bilateral ratchet dv_mac/i)).toBeInTheDocument();

    // Sidebar collapse & custom label creation
    const collapseBtn = screen.getByRole("button", { name: "Collapse sidebar" });
    expect(collapseBtn).toHaveAttribute("aria-expanded", "true");
    await user.click(collapseBtn);
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toHaveAttribute(
      "aria-expanded",
      "false"
    );
    await user.click(screen.getByRole("button", { name: "Expand sidebar" }));

    await user.click(screen.getByRole("button", { name: "+ Add label" }));
    await user.type(screen.getByLabelText("New label name"), "urgent");
    await user.click(screen.getByRole("button", { name: "Add" }));
    expect(await screen.findByRole("heading", { name: "Label: urgent" })).toBeInTheDocument();

    // Return to Inbox and test density + layout toggles + bulk archive
    await user.click(screen.getByRole("button", { name: /Inbox/i }));
    await user.click(await screen.findByRole("button", { name: "Comfortable" }));
    expect(screen.getByRole("button", { name: "Compact" })).toHaveAttribute(
      "aria-pressed",
      "true"
    );
    await user.click(screen.getByRole("button", { name: "Column" }));
    expect(screen.getByRole("button", { name: "Row" })).toHaveAttribute("aria-pressed", "true");

    await user.click(screen.getByLabelText("Select All"));
    const bulkRegion = await screen.findByRole("region", { name: "Bulk message actions" });
    await user.click(within(bulkRegion).getByRole("button", { name: /Archive/i }));
    expect(await screen.findByText("Inbox is empty")).toBeInTheDocument();
  });

  it("enforces Burn-on-Read Privacy Gate before decrypting and shredding vault blocks", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [
        makeSeededMessage(
          "burn_1",
          { subject: "Ephemeral Coordinates", burn_after_read: true },
          "Meet at Pier 4 at dawn."
        )
      ]
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    await user.click(await screen.findByRole("button", { name: /Ephemeral Coordinates/i }));
    expect(await screen.findByText("Burn-on-read privacy gate")).toBeInTheDocument();
    expect(screen.queryByText("Meet at Pier 4 at dawn.")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Decrypt and Shred Vault Blocks/i }));
    expect(await screen.findByText("Meet at Pier 4 at dawn.")).toBeInTheDocument();
    expect(
      screen.getByText(/Vault blocks for this burn-on-read message have been overwritten/i)
    ).toBeInTheDocument();
    expect(screen.getByText("Inbox is empty")).toBeInTheDocument();
  });

  it("supports Keep Sealed burn gate cancel, Reply/Forward prefill, and mobile drawer Escape focus return", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [
        makeSeededMessage("burn_keep", { subject: "Sealed Secret", burn_after_read: true }),
        makeSeededMessage("normal_1", { petname: "bob", subject: "Status Check" }, "All clear.")
      ]
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    // Keep Sealed cancels without shredding
    await user.click(await screen.findByRole("button", { name: /Sealed Secret/i }));
    await screen.findByText("Burn-on-read privacy gate");
    await user.click(screen.getByRole("button", { name: "Keep Sealed" }));
    expect(screen.getByText("Sealed Secret")).toBeInTheDocument();

    // Reply prefills To and Re: subject
    await user.click(screen.getByRole("button", { name: /Status Check/i }));
    const reader = await screen.findByRole("region", { name: "Message reader" });
    await user.click(within(reader).getByRole("button", { name: "Reply" }));
    const compose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
    expect(within(compose).getByLabelText("To")).toHaveValue("bob");
    expect(within(compose).getByLabelText("Subject")).toHaveValue("Re: Status Check");
    await user.keyboard("{Escape}");

    // Mobile Menu toggle and Escape focus return
    const menuBtn = screen.getByRole("button", { name: /Menu/i });
    await user.click(menuBtn);
    expect(menuBtn).toHaveAttribute("aria-expanded", "true");
    await user.keyboard("{Escape}");
    expect(menuBtn).toHaveAttribute("aria-expanded", "false");
    expect(menuBtn).toHaveFocus();
  });

  it("supports Floating Compose validation, attachment EXIF scrubbing, draft resume, and queued send", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerContacts: [
        {
          petname: "bob",
          status: "Active",
          quorum_hints: [],
          created_epoch: 1000,
          last_sync_epoch: 1040,
          fingerprint: "fp-bob"
        }
      ]
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    const sidebar = await screen.findByRole("complementary", {
      name: "Primary mailbox navigation"
    });
    await user.click(within(sidebar).getByRole("button", { name: "New message" }));
    const composeDialog = await screen.findByRole("dialog", { name: "Compose encrypted message" });

    // Validation error when To is empty
    await user.click(within(composeDialog).getByRole("button", { name: "Queue Encrypted Send" }));
    expect(
      within(composeDialog).getByText(/Enter a contact petname, alias, or Clearnet URL/i)
    ).toBeInTheDocument();

    // Fill fields and attach file to trigger scrub_attachment_preview
    await user.type(within(composeDialog).getByLabelText("To"), "bob");
    await user.type(within(composeDialog).getByLabelText("Subject"), "Field Notes");
    await user.type(within(composeDialog).getByLabelText("Message body"), "Encrypted draft text.");

    const fakeFile = new File(["exif-and-png-bytes-payload-123456"], "photo.jpg", {
      type: "image/jpeg"
    });
    const fileInput = document.getElementById("compose-file-input") as HTMLInputElement;
    await user.upload(fileInput, fakeFile);
    expect(await within(composeDialog).findByText(/metadata stripped/i)).toBeInTheDocument();

    // Save draft and close via Escape
    await user.click(within(composeDialog).getByRole("button", { name: "Save Draft" }));
    await screen.findByText(/Draft saved to encrypted vault/i);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Compose encrypted message" })).not.toBeInTheDocument();

    // Resume draft from Drafts folder and send
    await user.click(screen.getByRole("button", { name: /Drafts/i }));
    await user.click(await screen.findByRole("button", { name: /Field Notes/i }));
    const resumedCompose = await screen.findByRole("dialog", {
      name: "Compose encrypted message"
    });
    expect(within(resumedCompose).getByLabelText("Subject")).toHaveValue("Field Notes");

    await user.click(within(resumedCompose).getByRole("button", { name: "Queue Encrypted Send" }));
    expect(await screen.findByText(/Message queued \(1 PURB chunk\)/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Sent/i }));
    expect(await screen.findByText("Field Notes")).toBeInTheDocument();
  });

  it("runs Contacts invite/accept, Network loopback drop, Authorship Deniability Proof, theme toggle, and keyboard shortcuts", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({ preInitialized: true });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    // Contacts & Beacons
    await user.click(await screen.findByRole("button", { name: /Contacts & Beacons/i }));
    await user.type(screen.getByLabelText("Contact petname"), "dave");
    await user.click(screen.getByRole("button", { name: "Create Invite" }));
    expect(await screen.findByDisplayValue("nmep1:invite-dave-pqbundle")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Local petname"), "erin");
    await user.type(screen.getByLabelText("Invite URI or Clearnet URL"), "https://example.org/u/erin");
    await user.click(screen.getByRole("button", { name: "Accept Invite" }));
    expect(await screen.findByText("erin")).toBeInTheDocument();

    // Network & Airlock -> Loopback test drop -> Inbox
    await user.click(screen.getByRole("button", { name: /Network & Airlock/i }));
    await user.click(screen.getByRole("button", { name: /Send Loopback NMEP\/1 Test Drop/i }));
    expect(await screen.findByText(/Loopback drop queued\./i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open Inbox" }));
    expect(await screen.findByText("Loopback NMEP/1 test drop")).toBeInTheDocument();

    // Settings & Security -> Authorship Deniability Proof + Theme Toggle
    await user.click(screen.getByRole("button", { name: /Settings & Security/i }));
    expect(screen.queryByText(/`dv_mac`/)).not.toBeInTheDocument();
    expect(screen.getByText("dv_mac").tagName).toBe("CODE");
    await user.click(screen.getByRole("button", { name: /Run Authorship Deniability Proof/i }));
    expect(await screen.findByText("PASS")).toBeInTheDocument();
    expect(
      screen.getByText(/matched dv_mac and ciphertext structure/i)
    ).toBeInTheDocument();
    expect(document.querySelectorAll(".toast-item").length).toBeLessThanOrEqual(3);

    // Live theme toggle via Header button and keyboard 't'
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    await user.click(screen.getByRole("button", { name: /Theme: Obsidian dark/i }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    await user.keyboard("t");
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");

    // Keyboard shortcuts: 'c' opens compose, 'Esc' closes compose, '/' focuses search, 'j'/'Enter' opens message
    await user.keyboard("c");
    expect(await screen.findByRole("dialog", { name: "Compose encrypted message" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Compose encrypted message" })).not.toBeInTheDocument();

    await user.keyboard("/");
    const searchEl = screen.getByLabelText("Search messages");
    expect(searchEl).toHaveFocus();
    fireEvent.blur(searchEl);
    (document.activeElement as HTMLElement | null)?.blur?.();

    await user.keyboard("j");
    await user.keyboard("{Enter}");
    const openedReader = await screen.findByRole("region", { name: "Message reader" });
    expect(
      await within(openedReader).findByText(/Verified end-to-end X25519 \+ ML-KEM-768/i)
    ).toBeInTheDocument();
  });

  it("supports Cmd/Ctrl+Enter send and Shred permanently confirmation modal", async () => {
    const user = userEvent.setup();
    const { transport } = createMockRpcBackend({
      preInitialized: true,
      seedInnerMessages: [makeSeededMessage("shred_1", { subject: "Sensitive Archive" })]
    });
    setRpcTransportForTests(transport);

    render(<App />);
    await user.click(await screen.findByRole("tab", { name: "Unlock Existing Vault" }));
    await user.type(screen.getByLabelText("Vault passphrase"), "real-pass");
    await user.click(screen.getByRole("button", { name: "Unlock Existing Vault" }));

    await user.click(await screen.findByRole("button", { name: /Sensitive Archive/i }));
    const reader = await screen.findByRole("region", { name: "Message reader" });
    await user.click(within(reader).getByRole("button", { name: "Shred" }));

    const confirmDialog = await screen.findByRole("dialog", {
      name: /Shred encrypted vault blocks permanently/i
    });
    await user.click(within(confirmDialog).getByRole("button", { name: "Shred permanently" }));
    expect(await screen.findByText("Inbox is empty")).toBeInTheDocument();

    // Test Cmd/Ctrl+Enter inside Floating Compose
    await user.keyboard("c");
    const compose = await screen.findByRole("dialog", { name: "Compose encrypted message" });
    await user.type(within(compose).getByLabelText("To"), "alice@127.0.0.1:8080");
    await user.type(within(compose).getByLabelText("Subject"), "Ctrl Enter Test");
    await user.keyboard("{Control>}{Enter}{/Control}");
    expect(await screen.findByText(/Message queued \(1 PURB chunk\)/i)).toBeInTheDocument();
  });

  it("falls back to HTTP POST /api/rpc when __TAURI_INTERNALS__ is absent", async () => {
    setRpcTransportForTests(null);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          kind: "overview",
          data: {
            unlocked: false,
            vault_path: "/tmp/a.vault",
            default_vault_path: "/tmp/a.vault",
            active_partition: null,
            daemon_running: false,
            epoch_now: 0,
            epoch_ms: 3000,
            last_sealed_epoch: null,
            real_ticks: 0,
            chaff_ticks: 0,
            queued_outbound_chunks: 0,
            quorum_pair_count: 0,
            contact_count: 0,
            inbox_unread_count: 0,
            clearnet_url: null,
            email_alias: null,
            beacon_url: null,
            pq_fingerprint: null,
            smtp_addr: null,
            imap_addr: null
          }
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const res = await callDesktopRpc({ method: "get_overview", params: {} });
    expect(res.kind).toBe("overview");
    expect(fetchSpy).toHaveBeenCalledWith("/api/rpc", expect.objectContaining({ method: "POST" }));
  });

  it("uses Tauri invoke('desktop_rpc', { request }) when __TAURI_INTERNALS__ is present", async () => {
    setRpcTransportForTests(null);
    const invokeMock = vi.fn().mockResolvedValueOnce({
      kind: "overview",
      data: {
        unlocked: false,
        vault_path: "/tmp/tauri.vault",
        default_vault_path: "/tmp/tauri.vault",
        active_partition: null,
        daemon_running: false,
        epoch_now: 0,
        epoch_ms: 3000,
        last_sealed_epoch: null,
        real_ticks: 0,
        chaff_ticks: 0,
        queued_outbound_chunks: 0,
        quorum_pair_count: 0,
        contact_count: 0,
        inbox_unread_count: 0,
        clearnet_url: null,
        email_alias: null,
        beacon_url: null,
        pq_fingerprint: null,
        smtp_addr: null,
        imap_addr: null
      }
    });
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {
      invoke: invokeMock
    };
    try {
      const res = await callDesktopRpc({ method: "get_overview", params: {} });
      expect(res.kind).toBe("overview");
      expect(invokeMock).toHaveBeenCalledWith(
        "desktop_rpc",
        { request: { method: "get_overview", params: {} } },
        undefined
      );
    } finally {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    }
  });
});
