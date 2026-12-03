import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { setRpcTransportForTests } from "../types/rpc";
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
});
