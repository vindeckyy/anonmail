<p align="center">
  <img src="assets/header.svg" alt="AnonMail NMEP/1 architecture diagram showing localhost airlock, VDPF blind writes into mlock RAM quorums, 2-server XOR-PIR reads, and dual-passphrase deniable vault" width="1200" height="320">
</p>

<p align="center">
  <a href="https://github.com/vindeckyy/anonmail/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/vindeckyy/anonmail/ci.yml?branch=main&style=flat-square&label=CI&color=D49B35&labelColor=0F1215" alt="GitHub Actions CI status"></a>
  <a href="SPEC.md"><img src="https://img.shields.io/badge/Protocol-NMEP%2F1-D49B35?style=flat-square&labelColor=0F1215" alt="NMEP/1 Protocol Specification"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-ECEFF4?style=flat-square&labelColor=0F1215" alt="MIT or Apache 2.0 License"></a>
</p>

# AnonMail

**AnonMail** is a locally hosted, metadata-private email protocol (**NMEP/1**: Null-Mailbox Epoch Protocol v1) and Rust reference implementation designed to eliminate server mailboxes, routing headers, traffic spikes, and third-party cryptographic proof of authorship, while still letting anyone self-host a shareable Clearnet Email URL (`https://mail.example.org/u/alice` or `alice@mail.example.org`).

Instead of storing accounts or encrypted blobs in persistent mail queues, NMEP/1 replaces delivery with fixed-size epochs: daemons submit 4096-byte encrypted slots or zero-vector chaff on a steady schedule using Verifiable Distributed Point Functions (VDPF), read their own rendezvous slots via information-theoretic 2-server XOR Private Information Retrieval (XOR-PIR), and commit received messages into a headerless dual-passphrase vault.

Read the formal wire specification in [SPEC.md](SPEC.md), the interface and contrast specification in [DESIGN.md](DESIGN.md), and the threat model in [SECURITY.md](SECURITY.md).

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
| `SPEC.md` | Normative `NMEP/1` wire format, constants, cryptography, and threat limits | [SPEC.md](SPEC.md) |
| `DESIGN.md` | TUI and Clearnet Web Drop design rationale and verified WCAG AA contrast tables | [DESIGN.md](DESIGN.md) |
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

## Verification Suite

Execute formatting, strict Clippy lints, and all cryptographic/adversarial tests across the workspace:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
```

The workspace test suite covers 12 integration and unit tests across 5 crates:

| Crate | Test File / Module | Verified Invariant |
|---|---|---|
| `anonmail-crypto` | `tests/vdpf_adversarial.rs` | Real vs chaff byte-length/structural indistinguishability, point-write exactness, zero-vector chaff, and `verify_cs` slab-poisoning rejection |
| `anonmail-crypto` | `tests/pir_tests.rs` | Constant-time 2-server XOR-PIR slot recovery and uniform query independence |
| `anonmail-crypto` | `tests/ratchet_deniability.rs` | `X25519 + ML-KEM-768` intro, forward-secret epoch hopping, bounded skip window, and recipient-side PURB forgery (`forge_incoming_purb_as_recipient`) |
| `anonmail-vault` | `tests/vault_forensics.rs` | Decoy/real partition isolation, uniform CSPRNG disk entropy, and burn-on-read block overwriting |
| `anonmail-airlock` | `tests/sanitizer_tests.rs` | Non-loopback bind rejection, trace/HTML/JPEG EXIF/PNG chunk scrubbing, and live localhost SMTP/IMAP roundtrip |
| `anonmail-daemon` | `tests/e2e_subpoena_sim.rs` | Passive wire-tap equality across idle and multi-chunk send epochs, poisoned write rejection, post-seal uniform RAM slab entropy, and IMAP `FETCH` delivery |
| `anonmail-daemon` | `tests/clearnet_url_e2e.rs` | `.well-known/nmep/<handle>` discovery, strict-CSP HTML drop form, HTTP `/nmep/v1/quorum` RPC, and multi-sender cold clearnet delivery |
| `anonmail-cli` | `src/tui.rs` (`tui::tests`) | Wide (`120x36`) and narrow (`80x24`) responsive layout, offline/empty/waiting/burn states, modal keyboard flows, and live dark/light theme toggle |

## Security Boundaries

NMEP/1 removes persistent server state, client timing variance while online, and non-repudiable sender signatures, within three boundaries documented in [SECURITY.md](SECURITY.md): an unlocked host compromised by kernel malware can expose open memory; simultaneous real-time collusion across every configured Quorum Pair can correlate active transport circuits; and shutting a daemon down exposes coarse online/offline uptime windows. Independent cryptographic review is recommended prior to high-risk deployment.

## License

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
