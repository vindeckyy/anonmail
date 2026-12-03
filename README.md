<p align="center">
  <img src="assets/header.svg" alt="AnonMail NMEP/1 architecture diagram showing localhost airlock, VDPF blind writes into mlock RAM quorums, 2-server XOR-PIR reads, and dual-passphrase deniable vault" width="1200" height="320">
</p>

<p align="center">
  <a href="https://github.com/vindeckyy/anonmail/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/vindeckyy/anonmail/ci.yml?branch=main&style=flat-square&label=CI&color=D49B35&labelColor=0F1215" alt="GitHub Actions CI status" width="86" height="20"></a>
  <a href="https://github.com/vindeckyy/anonmail/releases/latest"><img src="https://img.shields.io/github/v/release/vindeckyy/anonmail?style=flat-square&label=Release&color=D49B35&labelColor=0F1215" alt="Latest GitHub Release" width="108" height="20"></a>
  <a href="SPEC.md"><img src="https://img.shields.io/badge/Protocol-NMEP%2F1-D49B35?style=flat-square&labelColor=0F1215" alt="NMEP/1 Protocol Specification" width="120" height="20"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-ECEFF4?style=flat-square&labelColor=0F1215" alt="MIT or Apache 2.0 License" width="186" height="20"></a>
</p>

# AnonMail

**AnonMail** is a locally hosted, metadata-private email protocol (**NMEP/1**: Null-Mailbox Epoch Protocol v1) and Rust reference implementation designed to eliminate server mailboxes, routing headers, traffic spikes, and third-party cryptographic proof of authorship, while still letting anyone self-host a shareable Clearnet Email URL (`https://mail.example.org/u/alice` or `alice@mail.example.org`).

Instead of storing accounts or encrypted blobs in persistent mail queues, NMEP/1 replaces delivery with fixed-size epochs: daemons submit 4096-byte encrypted slots or zero-vector chaff on a steady schedule using Verifiable Distributed Point Functions (VDPF), read their own rendezvous slots via information-theoretic 2-server XOR Private Information Retrieval (XOR-PIR), and commit received messages into a headerless dual-passphrase vault.

Read the formal wire specification in [SPEC.md](SPEC.md), the interface and contrast specification in [DESIGN.md](DESIGN.md), and the threat model in [SECURITY.md](SECURITY.md).

## Desktop App Preview and Downloads

Download prebuilt Linux, Windows, and macOS desktop installers along with standalone CLI + desktop binaries from [**GitHub Releases (v0.1.0)**](https://github.com/vindeckyy/anonmail/releases/latest).

<p align="center"><img src="assets/screenshots/02-inbox-compose-dark.png" alt="AnonMail desktop 3-pane workspace in Obsidian dark theme with Inbox, Message Reader, and Floating Compose showing EXIF-stripped evidence.jpg" width="1440" height="900"></p>

| Reading and Onboarding Views | Contacts and Proof Views |
|---|---|
| <img src="assets/screenshots/03-inbox-reader-light.png" alt="AnonMail desktop 3-pane Inbox and Message Reader switched to Archival Paper light theme with expanded cryptographic details" width="700" height="438"><br>**Archival Paper Light Mode** with three-pane Inbox triage and expanded `dv_mac` inspection. | <img src="assets/screenshots/04-contacts-beacons.png" alt="AnonMail Contacts and Beacons view displaying post-quantum fingerprint, Clearnet Beacon URLs, one-time nmep1 invite generation, and contact acceptance" width="700" height="438"><br>**Contacts and Beacons** displaying PQ fingerprint, Clearnet URLs, and `nmep1:` invite exchange. |
| <img src="assets/screenshots/01-vault-onboarding.png" alt="AnonMail dual-partition vault onboarding gate in Obsidian dark theme with vault file path set to /home/alice/.anonmail/primary.vault" width="700" height="438"><br>**Dual-Partition Vault Gate** separating the outer decoy container from the inner real partition. | <img src="assets/screenshots/06-deniability-proof.png" alt="AnonMail Settings and Security view showing a green PASS verdict after running the local Authorship Deniability Proof" width="700" height="438"><br>**Authorship Deniability Proof** confirming recipient-forged PURBs verify indistinguishably (`PASS`). |

### Prebuilt Release Downloads

All installers, standalone archives, and `SHA256SUMS.txt` checksum manifests are published on [GitHub Releases](https://github.com/vindeckyy/anonmail/releases/latest):

| Platform | Desktop Installers | Standalone CLI and Desktop Archive | Verification |
|---|---|---|---|
| **Linux (`x86_64` & `aarch64`)** | `.deb`, `.rpm`, `.AppImage` | `anonmail-v0.1.0-x86_64-unknown-linux-gnu.tar.gz`, `anonmail-v0.1.0-aarch64-unknown-linux-gnu.tar.gz` | `SHA256SUMS.txt` |
| **Windows (`x86_64`)** | `.msi`, `-setup.exe` | `anonmail-v0.1.0-x86_64-pc-windows-msvc.zip` | `SHA256SUMS.txt` |
| **macOS Apple Silicon (`aarch64`)** | `.dmg`, `.app.tar.gz` | `anonmail-v0.1.0-aarch64-apple-darwin.tar.gz` | `SHA256SUMS.txt` |
| **macOS Intel (`x86_64`)** | `.dmg`, `.app.tar.gz` | `anonmail-v0.1.0-x86_64-apple-darwin.tar.gz` | `SHA256SUMS.txt` |

## Protocol Comparison

| Property | SMTP + TLS | OpenPGP / S/MIME | Hosted Encrypted Webmail | AnonMail (`NMEP/1`) |
|---|---|---|---|---|
| Persistent account table on server | Yes | Yes | Yes | No (`0` account rows or DNS MX records) |
| Server-side disk storage of ciphertexts | Yes | Yes | Yes | No (`libc::mlock` volatile RAM slabs only) |
| Hidden send vs idle timing and size | No | No | No | Constant-rate zero-vector VDPF ticks and `4096B` PURBs |
| Byzantine slab-poisoning rejection | N/A | N/A | N/A | Eurocrypt 2022 zero-leakage `verify_cs` proof at close |
| Private recipient read index | No | No | No | 2-server XOR-PIR over fixed 4-mask batches |
| Third-party authorship deniability | No | Non-repudiable signatures | Optional PGP signatures | Symmetric designated-verifier `BLAKE3` MACs |
| Coerced device plausible deniability | No | Passphrase only | Account seizure | Fixed-size CSPRNG vault with outer decoy and inner real partitions |

## How NMEP/1 Works

Every Quorum Pair consists of two non-colluding relays holding epoch slabs strictly in locked RAM (`1024` slots of `4096` bytes each, `4 MiB` per epoch, retained for `32` epochs by default).

```mermaid
flowchart LR
  S["Sender Local Daemon / Web Drop"] -->|"4608B Noise TCP or /nmep/v1/quorum"| P0["Quorum Peer 0 (mlock RAM Slab)"]
  S -->|"4608B Padded VDPF Share 1"| P1["Quorum Peer 1 (mlock RAM Slab)"]
  P0 <-->|"Mutual (pi, cw) Seal + CSPRNG Empty Fill"| P1
  P0 -->|"16896B Padded PIR Batch 0"| R["Recipient Local Daemon"]
  P1 -->|"16896B Padded PIR Batch 1"| R
  R -->|"ML-KEM-768 + XChaCha20-Poly1305"| V["Dual-Passphrase Deniable Vault"]
```

During each epoch window, idle nodes transmit zero-vector VDPF shares serialized identically (`4608` bytes framed) to active 4096-byte PURB chunk transmissions. At `60%` through an epoch, Quorum Peer 0 and Quorum Peer 1 cross-check `verify_cs` digests to reject any multi-slot write corruption, fill unutilized zero slots with coordinated OS CSPRNG bytes so sealed RAM maintains uniform entropy (`> 7.95` bits/byte), and answer padded 2-server XOR-PIR queries on the next client tick.

```mermaid
sequenceDiagram
  participant ClientA as Sender / Idle Client
  participant Peer0 as Quorum Peer 0
  participant Peer1 as Quorum Peer 1
  participant ClientB as Recipient Daemon

  Note over ClientA,Peer1: Epoch E (10%): VDPF blind write (real PURB or zero-vector chaff)
  ClientA->>Peer0: SubmitWrite(epoch E, k0) [4608B Noise frame]
  ClientA->>Peer1: SubmitWrite(epoch E, k1) [4608B Noise frame]

  Note over Peer0,Peer1: Epoch E (60%): Mutual verify_cs seal + CSPRNG empty-slot fill
  Peer0->>Peer1: SealExchange(epoch E, peer0_proofs)
  Peer1-->>Peer0: SealExchangeResp(peer1_proofs, accum_1)
  Peer0->>Peer1: SealFinalize(epoch E, accum_0_masked)

  Note over Peer0,ClientB: Epoch E+1 (10%): Padded 4-mask 2-server XOR-PIR scan
  ClientB->>Peer0: QueryPirBatch(epoch E, q0_masks) [1024B frame]
  ClientB->>Peer1: QueryPirBatch(epoch E, q1_masks) [1024B frame]
  Peer0-->>ClientB: PirBatchResponse(R0) [16896B frame]
  Peer1-->>ClientB: PirBatchResponse(R1) [16896B frame]
```

## Clearnet Email URLs Without Central Mail Servers

Anyone can expose a clearnet address such as `https://mail.example.org/u/alice` or `alice@mail.example.org` with a single command (`anonmail host`):

1. `GET /.well-known/nmep/<handle>` serves an immutable `ClearnetBeacon` JSON containing the host's reusable `nmep1:` post-quantum identity (`X25519 + ML-KEM-768`) and reachable quorum endpoints.
2. `GET /u/<handle>` and `POST /u/<handle>/drop` serve a strict-CSP HTML5 web drop form (`default-src 'none'`, zero external scripts) that encapsulates submissions in RAM, blind-writes them into the epoch slab over VDPF, and discards HTTP metadata immediately without logging client IPs or message bodies.
3. `POST /nmep/v1/quorum` transports single-shot Noise-encrypted frames over HTTP/1.1 or HTTPS (`rustls` + `webpki-roots`), letting Caddy, Nginx, Cloudflare Tunnel, or Tailscale Funnel terminate TLS in front of any `anonmail` node.
4. Senders with local daemons can pass any Clearnet Email URL (`https://.../u/alice`) or alias (`alice@domain`) directly to `anonmail send`, the TUI Compose modal, or SMTP `RCPT TO` without a prior manual invite step.

For single-command local setup, `anonmail host` spawns an embedded Quorum Pair automatically. To keep a subpoena on your own gateway server from seeing both VDPF shares simultaneously, pass `--quorum-pair` pointing to two or more remote `anonmail quorum-node` hosts across independent jurisdictions.

## Workspace Architecture

| Crate / Document | Responsibility | Source |
|---|---|---|
| `anonmail-crypto` | `LockedEpochSlab`, BLAKE3 BGI16 VDPF with `verify_cs`, XOR-PIR, `4096B` PURBs, Merkle chunking, `X25519 + ML-KEM-768` ratchets, and designated-verifier MACs | [crates/anonmail-crypto](crates/anonmail-crypto/src/lib.rs) |
| `anonmail-vault` | Fixed-size headerless storage (`64B` salt + dual `Argon2id` partitions over `XChaCha20-Poly1305`) with OS CSPRNG block erasure on burn | [crates/anonmail-vault](crates/anonmail-vault/src/lib.rs) |
| `anonmail-airlock` | Loopback-only SMTP (`127.0.0.1:2525`) and IMAP (`127.0.0.1:1143`) bridge plus trace, timezone, tracking HTML, and JPEG/PNG EXIF scrubber | [crates/anonmail-airlock](crates/anonmail-airlock/src/lib.rs) |
| `anonmail-daemon` | Headerless Noise TCP/HTTP transport, `SOCKS5` client, volatile Quorum Peer server, Clearnet Gateway HTTP server, and constant-rate `DaemonEngine` | [crates/anonmail-daemon](crates/anonmail-daemon/src/lib.rs) |
| `anonmail-cli` | Unified `anonmail` CLI binary and Ratatui terminal UI (`Obsidian Slate` dark and `Archival Paper` light themes) | [crates/anonmail-cli](crates/anonmail-cli/src/main.rs) |
| `anonmail-desktop` | Tauri v2 desktop binary, `DesktopController` RPC bridge, and `--headless-bridge` loopback HTTP server | [crates/anonmail-desktop](crates/anonmail-desktop) |
| `desktop` | React 19 + TypeScript + Vite desktop mail client (`Obsidian` dark and `Archival Paper` light themes) | [desktop](desktop) |
| `SPEC.md` | Normative `NMEP/1` wire format, constants, cryptography, and threat limits | [SPEC.md](SPEC.md) |
| `DESIGN.md` | TUI, Clearnet Web Drop, and Desktop design rationale and verified WCAG AA contrast tables | [DESIGN.md](DESIGN.md) |
| `SECURITY.md` | Vulnerability reporting policy, primitive inventory, and explicit threat boundaries | [SECURITY.md](SECURITY.md) |

## Quick Start

Requires Rust 1.85+ (edition 2021 toolchain tested on `rustc 1.99.1` macOS and Linux).

### Build the Binary

```bash
git clone https://github.com/vindeckyy/anonmail.git
cd anonmail
cargo build --release --bin anonmail
```

The compiled executable is written to `./target/release/anonmail`.

### Self-Host a Clearnet Email URL

Initialize a fixed-size dual-passphrase vault with two distinct passphrases (`--outer-pass` for decoy mail and `--inner-pass` for real mail), then start `anonmail host`:

```bash
./target/release/anonmail init \
  --vault ~/.anonmail/alice.vault \
  --outer-pass "decoy-passphrase" \
  --inner-pass "real-inner-passphrase"

./target/release/anonmail host \
  --vault ~/.anonmail/alice.vault \
  --passphrase "real-inner-passphrase" \
  --handle alice \
  --http-bind 127.0.0.1:8080 \
  --public-url https://mail.example.org/u/alice \
  --epoch-ms 30000 \
  --smtp 127.0.0.1:2525 \
  --imap 127.0.0.1:1143 \
  --control-file ~/.anonmail/alice.ctl
```

Terminate HTTPS publicly with a reverse proxy such as Caddy:

```caddyfile
mail.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

Visitors can now open `https://mail.example.org/u/alice` in a browser to drop an encrypted message, or remote `anonmail` daemons can send directly to `https://mail.example.org/u/alice` or `alice@mail.example.org`.

### Send to a Clearnet URL or Direct Contact

```bash
# Cold-send directly to a self-hosted clearnet URL (auto-resolves /.well-known/nmep/alice)
./target/release/anonmail send \
  --to https://mail.example.org/u/alice \
  --subject "Briefing" \
  --body "Delivered across VDPF + XOR-PIR epoch ticks." \
  --burn-after-read \
  --control-file ~/.anonmail/bob.ctl

# Or generate an out-of-band 1:1 invite URI for private peer sessions
./target/release/anonmail invite --petname bob --control-file ~/.anonmail/alice.ctl
./target/release/anonmail accept --petname alice --uri "nmep1:..." --control-file ~/.anonmail/bob.ctl
```

### Run Dedicated Non-Colluding Quorum Nodes

Run Peer 0 and Peer 1 on separate hosts (exposing optional `/nmep/v1/quorum` HTTP RPC or raw Noise TCP, and optionally routing client connections through a Tor `SOCKS5` listener):

```bash
# Host A (Quorum Peer 1, volatile RAM only)
anonmail quorum-node --listen 0.0.0.0:7101 --peer-bit 1 --pair-peer 127.0.0.1:7100 --epoch-ms 30000

# Host B (Quorum Peer 0, epoch seal coordinator + HTTP quorum RPC)
anonmail quorum-node --listen 0.0.0.0:7100 --peer-bit 0 --pair-peer host-a:7101 --epoch-ms 30000 --http-bind 127.0.0.1:7200

# Local client daemon connecting through Quorum Pairs and optional SOCKS5 Tor proxy
anonmail daemon \
  --vault ~/.anonmail/alice.vault \
  --passphrase "real-inner-passphrase" \
  --quorum-pair q1,https://peer0.host-b.org/nmep/v1/quorum,host-a:7101 \
  --socks5 127.0.0.1:9050 \
  --epoch-ms 30000 \
  --control-file ~/.anonmail/alice.ctl
```

## CLI and TUI Reference

### CLI Commands

| Command | Action |
|---|---|
| `anonmail init` | Initialize a CSPRNG-padded dual-passphrase vault file |
| `anonmail host` | Run a single-command self-hosted Clearnet HTTP gateway, daemon, and optional embedded quorum pair |
| `anonmail quorum-node` | Run a standalone `mlock()`ed volatile Quorum Peer relay |
| `anonmail daemon` | Run the local constant-rate epoch daemon and optional loopback SMTP/IMAP airlock |
| `anonmail invite` | Generate a one-time `nmep1:` post-quantum contact bundle |
| `anonmail accept` | Accept an `nmep1:` bundle or Clearnet Email URL (`https://.../u/handle`) |
| `anonmail send` | Queue a plaintext or attachment-carrying email (scrubbing EXIF/PNG metadata) |
| `anonmail inbox` | List decrypted messages in the currently unlocked partition (`Outer` decoy or `Inner` real) |
| `anonmail read <id_hex>` | Read a message and shred blocks with CSPRNG bytes if marked `burn_after_read` |
| `anonmail burn <id_hex>` | Overwrite a message's vault blocks with OS CSPRNG noise immediately |
| `anonmail verify-deniability` | Run a local proof forging an incoming PURB with shared designated-verifier keys |
| `anonmail status` | Print unlocked partition, current epoch, real/chaff tick counts, and airlock addresses |
| `anonmail tui` | Launch the interactive Ratatui terminal mail client |

### TUI Keyboard Controls

| Key | Action |
|---|---|
| `Tab` / `Shift+Tab` | Move focus across Contacts, Inbox, Reader panes, and modal fields |
| `j` / `Down`, `k` / `Up` | Move list selection or scroll decrypted message body |
| `Enter` | Open selected message or submit active modal |
| `c` | Open Compose modal (`To` petname or clearnet URL, `Subject`, `Space` burn toggle, `Body`) |
| `i` / `a` | Open Create Invite (`i`) or Accept Invite (`a`) modal |
| `b` | Open Burn Confirmation modal to shred selected vault blocks |
| `r` | Refresh contacts, inbox, and epoch counters from the daemon |
| `t` | Switch live between `Obsidian Slate` (dark) and `Archival Paper` (light) palettes |
| `Esc` / `q` | Close active modal (`Esc`) or exit TUI (`q`) |

## Desktop Mail Client (Tauri v2 + React)

AnonMail includes a cross-platform desktop mail application built with Tauri v2 (`crates/anonmail-desktop`) and React 19 + TypeScript (`desktop/`). It connects directly to the local `anonmail-vault`, `anonmail-airlock`, and `anonmail-daemon` crates through `DesktopController` while keeping all cryptographic operations local on disk and in locked RAM.

### Prerequisites and Launch (Linux, Windows, macOS)

Building and running the desktop client requires Rust 1.85+ and Node.js 22+, along with the platform WebView dependencies listed below:

| Operating System | System Prerequisites | Launch Command |
|---|---|---|
| Linux (Ubuntu 22.04 / 24.04 / Debian) | `sudo apt-get update && sudo apt-get install -y libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev patchelf build-essential` | `npm --prefix desktop install && npm --prefix desktop run build && cargo run -p anonmail-desktop` |
| macOS | Xcode Command Line Tools (`xcode-select --install`) for `WKWebView` and `clang` | `npm --prefix desktop install && npm --prefix desktop run build && cargo run -p anonmail-desktop` |
| Windows | Microsoft Edge WebView2 Runtime (preinstalled on Windows 10 and Windows 11) and MSVC C++ Build Tools | `npm --prefix desktop install && npm --prefix desktop run build && cargo run -p anonmail-desktop` |

Run frontend unit tests with:

```bash
npm --prefix desktop test
```

<p align="center"><img src="assets/screenshots/05-network-airlock.png" alt="AnonMail Network and Airlock view showing live Epoch Heartbeat metrics, active quorum pairs, loopback test drop form, Clearnet Gateway setup, and 127.0.0.1 SMTP/IMAP bindings" width="1440" height="900"></p>

### Headless Bridge Inspection Mode (`--headless-bridge`)

For automated browser verification, contrast auditing, or headless inspection without launching a native WebView window, `anonmail-desktop` exposes a loopback-only HTTP/1.1 bridge:

```bash
npm --prefix desktop install && npm --prefix desktop run build
cargo build -p anonmail-desktop
./target/debug/anonmail-desktop --headless-bridge 127.0.0.1:4173 --dist-dir desktop/dist
```

The `--headless-bridge` listener validates the bind address through `anonmail_airlock::ensure_loopback` so it rejects non-loopback interfaces, serves compiled frontend assets from `--dist-dir`, and forwards `POST /api/rpc` JSON requests to the same `DesktopController` handler used by Tauri's `desktop_rpc` IPC command.

### Cross-Platform Tauri Bundling Notes

Build the frontend assets into `desktop/dist` before compiling the desktop crate (`desktop/vite.config.ts` sets `emptyOutDir: false` so Vite does not erase `desktop/dist` while Cargo compiles Tauri). Release binaries compile with `cargo build -p anonmail-desktop --release`, and native installer bundling uses identifier `org.anonmail.desktop` (`productName: "AnonMail"`, `"targets": "all"` in `crates/anonmail-desktop/tauri.conf.json`):

| Target OS | Bundle Outputs | Bundling Notes |
|---|---|---|
| Linux | AppImage, `.deb`, `.rpm` | Links WebKitGTK 4.1 (`libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libxdo-dev`, `libssl-dev`, `patchelf`, `build-essential`) and embeds PNG icons from `crates/anonmail-desktop/icons/` |
| Windows | `.msi` (WiX), `-setup.exe` (NSIS) | Targets Microsoft Edge WebView2 (`x86_64-pc-windows-msvc`) with `.ico` resources from `crates/anonmail-desktop/icons/` |
| macOS | `.app`, `.dmg` | Targets native `WKWebView` on Apple Silicon and Intel macOS with `.icns` resources from `crates/anonmail-desktop/icons/` |

Automated cross-platform desktop verification across `ubuntu-latest`, `windows-latest`, and `macos-latest` is defined in [`.github/workflows/desktop.yml`](.github/workflows/desktop.yml).

### Desktop Capabilities

| Area | Desktop Capability |
|---|---|
| Dual-partition vault gate | Initialize dual-passphrase vaults (`Create New Deniable Vault` with outer decoy and inner real passphrases plus optional fast-KDF mode), access an existing vault (`Unlock Existing Vault`), and lock or switch partitions from the header |
| Mail triage and folders | Collapsible left rail for `Inbox`, `Drafts`, `Sent`, `Starred`, `Burn-on-read`, `Archive`, and `Trash`, custom labels, instant search (`/`), filter chips (`All`, `Unread`, `Attachments`, `Burn-on-read`), bulk selection actions, and `Comfortable` / `Compact` density toggles |
| Docked floating compose | Bottom-right compose window with contact or Clearnet URL `To` selection, draft persistence and resume, `Burn-on-read` flag, attachment EXIF/PNG scrubbing preview (`scrub_attachment_preview`), and encrypted queueing (`Cmd/Ctrl+Enter`) |
| Reader and privacy gate | Burn-on-read gate (`Decrypt and Shred Vault Blocks`), expandable cryptographic and deniability metadata panel, inline PNG/JPEG attachment previews with download, and reply, forward, archive, trash, or shred actions |
| Contacts and Clearnet beacons | Create and copy `nmep1:` post-quantum contact invites, accept `nmep1:` URIs or Clearnet Email URLs (`https://.../u/handle`), and inspect contact fingerprints and sync epochs |
| Network, Airlock, and proofs | Live `Epoch Heartbeat` polling, interactive `Send Loopback NMEP/1 Test Drop` validation, Clearnet Gateway configuration, loopback SMTP/IMAP airlock details (`127.0.0.1`), and local `Run Authorship Deniability Proof` verification |
| Themes and accessibility | Live header and `t` shortcut switching between `Obsidian` dark and `Archival Paper` light themes, three-state responsive layout (`< 720px`, `720px..1100px`, `>= 1100px`), keyboard shortcuts, `3px` `:focus-visible` outlines, and `prefers-reduced-motion` support |

## Verification Suite

Execute formatting, strict Clippy lints, all workspace Rust tests, and the desktop React test suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
npm --prefix desktop test
```

Core protocol, vault, daemon, CLI, and desktop suites cover the following integration and unit test targets:

| Crate / Package | Test File / Module | Verified Invariant |
|---|---|---|
| `anonmail-crypto` | `tests/vdpf_adversarial.rs` | Real vs chaff byte-length/structural indistinguishability, point-write exactness, zero-vector chaff, and `verify_cs` slab-poisoning rejection |
| `anonmail-crypto` | `tests/pir_tests.rs` | Constant-time 2-server XOR-PIR slot recovery and uniform query independence |
| `anonmail-crypto` | `tests/ratchet_deniability.rs` | `X25519 + ML-KEM-768` intro, forward-secret epoch hopping, bounded skip window, and recipient-side PURB forgery (`forge_incoming_purb_as_recipient`) |
| `anonmail-vault` | `tests/vault_forensics.rs` | Decoy/real partition isolation, uniform CSPRNG disk entropy, and burn-on-read block overwriting |
| `anonmail-vault` | `tests/vault_extensions.rs` | Folder filtering (`Inbox`, `Sent`, `Drafts`, `Archive`, `Trash`), bulk status updates, draft block shredding on overwrite, and outbound `Sent` persistence |
| `anonmail-airlock` | `tests/sanitizer_tests.rs` | Non-loopback bind rejection, trace/HTML/JPEG EXIF/PNG chunk scrubbing, and live localhost SMTP/IMAP roundtrip |
| `anonmail-daemon` | `tests/e2e_subpoena_sim.rs` | Passive wire-tap equality across idle and multi-chunk send epochs, poisoned write rejection, post-seal uniform RAM slab entropy, and IMAP `FETCH` delivery |
| `anonmail-daemon` | `tests/clearnet_url_e2e.rs` | `.well-known/nmep/<handle>` discovery, strict-CSP HTML drop form, HTTP `/nmep/v1/quorum` RPC, and multi-sender cold clearnet delivery |
| `anonmail-cli` | `src/tui.rs` (`tui::tests`) | Wide (`120x36`) and narrow (`80x24`) responsive layout, offline/empty/waiting/burn states, modal keyboard flows, and live dark/light theme toggle |
| `anonmail-desktop` | `tests/desktop_controller_e2e.rs` | `DesktopController` dual-partition isolation, draft/send/burn lifecycle, JPEG EXIF scrubbing, live loopback VDPF + PIR delivery, deniability proof, and `--headless-bridge` loopback HTTP RPC |
| `desktop` | `src/test/app.test.tsx` | React 3-pane triage, onboarding validation, burn-on-read privacy gate, floating compose EXIF scrub, contacts/network/proof views, theme toggle, and Tauri vs HTTP RPC fallback |

## Security Boundaries

NMEP/1 removes persistent server state, client timing variance while online, and non-repudiable sender signatures, within three boundaries documented in [SECURITY.md](SECURITY.md): an unlocked host compromised by kernel malware can expose open memory; simultaneous real-time collusion across every configured Quorum Pair can correlate active transport circuits; and shutting a daemon down exposes coarse online/offline uptime windows. Independent cryptographic review is recommended prior to high-risk deployment.

## License

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
