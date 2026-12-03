<p align="center">
  <img src="assets/header.svg" alt="AnonMail NMEP/1 architecture diagram showing localhost airlock, VDPF blind writes into mlock RAM quorums, 2-server XOR-PIR reads, and dual-passphrase deniable vault" width="1200" height="320">
</p>

<p align="center">
  <a href="https://github.com/vindeckyy/anonmail/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/vindeckyy/anonmail/ci.yml?branch=main&style=flat-square&label=CI&color=D49B35&labelColor=0F1215" alt="GitHub Actions CI status" width="86" height="20"></a>
  <a href="https://github.com/vindeckyy/anonmail/releases/latest"><img src="https://img.shields.io/github/v/release/vindeckyy/anonmail?style=flat-square&label=Release&color=D49B35&labelColor=0F1215" alt="Latest GitHub Release" width="108" height="20"></a>
  <a href="https://vindeckyy.github.io/anonmail/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-D49B35?style=flat-square&labelColor=0F1215" alt="AnonMail Documentation Website" width="122" height="20"></a>
  <a href="SPEC.md"><img src="https://img.shields.io/badge/Protocol-NMEP%2F1-D49B35?style=flat-square&labelColor=0F1215" alt="NMEP/1 Protocol Specification" width="120" height="20"></a>
  <a href="paper/nmep-paper.pdf"><img src="https://img.shields.io/badge/Paper-NMEP%2F1%20PDF-D49B35?style=flat-square&label=Paper&color=D49B35&labelColor=0F1215" alt="NMEP/1 Technical Whitepaper PDF" width="120" height="20"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-ECEFF4?style=flat-square&labelColor=0F1215" alt="MIT or Apache 2.0 License" width="186" height="20"></a>
</p>

# AnonMail: Self-Hosted, Metadata-Private Email Protocol and Desktop Client

**AnonMail** is a locally hosted, metadata-private email protocol (**NMEP/1**: Null-Mailbox Epoch Protocol v1) and Rust reference implementation designed to eliminate server mailboxes, routing headers, traffic spikes, and third-party cryptographic proof of authorship, while still letting anyone self-host a shareable Clearnet Email URL (`https://mail.example.org/u/alice` or `alice@mail.example.org`).

Instead of storing accounts or encrypted blobs in persistent mail queues, NMEP/1 replaces delivery with fixed-size epochs: daemons submit 4096-byte encrypted slots or zero-vector chaff on a steady schedule using Verifiable Distributed Point Functions (VDPF), read their own rendezvous slots via information-theoretic 2-server XOR Private Information Retrieval (XOR-PIR), and commit received messages into a headerless dual-passphrase vault.

Browse the plain-English and technical [Documentation Website](https://vindeckyy.github.io/anonmail/), or read the 22-page formal technical whitepaper in [paper/nmep-paper.pdf](paper/nmep-paper.pdf) ([LaTeX source](paper/nmep-paper.tex)), the normative wire specification in [SPEC.md](SPEC.md), the interface and contrast specification in [DESIGN.md](DESIGN.md), and the threat model in [SECURITY.md](SECURITY.md).

[Documentation Website](https://vindeckyy.github.io/anonmail/) | [Who Is This For?](#who-is-this-for) | [Desktop App Preview and Downloads](#desktop-app-preview-and-downloads) | [Technical Whitepaper](#technical-whitepaper-null-mailbox-epoch-protocol-nmep1) | [How NMEP/1 Works](#how-nmep1-works) | [Quick Start](#quick-start) | [CLI and TUI Reference](#cli-and-tui-reference)

## Who Is This For?

Standard encrypted webmail and PGP overlays protect message bodies while leaving account directories, DNS MX records, send and idle timing, server mail queues, and non-repudiable sender signatures exposed. AnonMail removes server mailboxes and disk queues, pads active and idle traffic into constant-rate epochs over post-quantum ratchets, and pairs offline authorship deniability with a dual-partition local vault.

| Audience or Operator | Concrete Problem | How AnonMail Fits |
|---|---|---|
| Investigative journalists, whistleblowers, and newsroom tip lines | Receiving tips or documents where a provider subpoena, DNS MX lookup, or non-repudiable PGP signature could identify a source | Clearnet Drop URLs (`https://host/u/tips`), symmetric designated-verifier `BLAKE3` MACs (`dv_mac`) with offline recipient forgery, and JPEG/PNG EXIF attachment stripping |
| Self-hosters and homelab operators | Publishing a personal email address without running Postfix/Dovecot account databases, maintaining MX/SPF/DKIM records, or storing mail queues on a VPS disk | Single-command `anonmail host` behind Caddy, Nginx, Cloudflare Tunnel, or Tailscale Funnel (`alice@domain` and `https://domain/u/alice`) backed by `mlock` volatile RAM slabs |
| Legal, medical, and human-rights researchers | Protecting sensitive correspondence across border crossings or compelled device inspections | Fixed-size CSPRNG-initialized `DeniableVault` (`Outer` decoy vs `Inner` real `Argon2id` partitions) and `burn_after_read` block overwriting |
| Privacy-conscious desktop and terminal mail users | Triaging folders, labels, search, and attachments without cloud webmail telemetry | Native Tauri v2 + React 19 desktop app (Linux, Windows, macOS), Ratatui terminal UI (`anonmail tui`), or a `127.0.0.1` SMTP/IMAP metadata airlock for Thunderbird, Neomutt, and aerc |
| Applied cryptographers, protocol engineers, and students | Studying multi-server metadata-hiding primitives with runnable code rather than toy pseudocode | Tested-primitive Rust workspace (`BLAKE3` BGI16 VDPF + Eurocrypt 2022 `verify_cs`, branchless 2-server XOR-PIR, `X25519 + ML-KEM-768`, `4096 B` PURBs), reproducible `paper_bench.rs` suite, and 22-page LaTeX whitepaper |

For plain-English analogies, an interactive 4-step NMEP/1 protocol simulator, and step-by-step hosting manuals, open the [Documentation Website](https://vindeckyy.github.io/anonmail/).

### When to Use a Different Tool

- Standard port-25 MX federation with Gmail, Outlook, or corporate newsletters fits Proton Mail, Tuta, or standard Postfix/Dovecot servers better, because `NMEP/1` deliberately avoids plaintext SMTP relay queues.
- Sub-second interactive chat or voice calls fit real-time messengers such as Signal or SimpleX better than scheduled `30 s` epoch ticks.
- Production high-risk deployments requiring formally audited software should wait for independent review, because `v0.1.0` is an un-audited reference implementation; operators evaluating multi-host threat boundaries should configure cross-jurisdiction `--quorum-pair` relays with `--socks5` Tor routing as documented in [SECURITY.md](SECURITY.md).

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

## Technical Whitepaper: Null-Mailbox Epoch Protocol (NMEP/1)

Access the full `22`-page protocol specification and evaluation: **[Typeset Whitepaper PDF (`paper/nmep-paper.pdf`)](paper/nmep-paper.pdf)**, **[LaTeX Source (`paper/nmep-paper.tex`)](paper/nmep-paper.tex)**, and **[Benchmark Suite (`crates/anonmail-cli/examples/paper_bench.rs`)](crates/anonmail-cli/examples/paper_bench.rs)**.

<p align="center"><a href="paper/nmep-paper.pdf"><img src="assets/paper-page1.png" alt="First page of the AnonMail NMEP/1 LaTeX whitepaper showing title, abstract, and table of contents" width="760" height="984"></a></p>

### Abstract and Plain-Language Intuition

Conventional email standards (SMTP, IMAP) and encrypted overlays (OpenPGP, S/MIME, hosted encrypted webmail) protect message bodies while leaving four metadata surfaces exposed under subpoena or passive surveillance: persistent account rows and MX directories, delivery timing and ciphertext size correlation, server-retained mail stores on disk, and non-repudiable public digital signatures proving authorship. NMEP/1 eliminates server accounts, disk queues, and public sender signatures across five coordinated layers while keeping clearnet discoverability and standard mail-client workflows.

Every technical section of the whitepaper opens with a plain-language analogy before presenting exact wire encodings, security games, proof sketches, and engineering boundaries:

1. **Blind writes and anti-poisoning volatile slabs (`VDPF` + `verify_cs`)**: Picture two escrow clerks holding a `1024`-slot ledger (`4096` B per slot) strictly in locked RAM (`libc::mlock` / `VirtualLock`). Each `30`-second epoch, a client expands two `128`-bit root seeds down a `10`-level `BLAKE3` binary tree so `1023` off-path leaves cancel under XOR and only secret slot `alpha` receives a `4096`-byte Padded Uniform Random Blob (`PURB`); idle daemons send `VdpfKey::generate_chaff` targeting zero (`0^4096`) in identical `4608`-byte Noise frames. At `60%` through each epoch, Peer 0 and Peer 1 compare a `32`-byte Eurocrypt 2022 `verify_cs` digest (`pi`, `cw_digest`) to discard multi-slot Byzantine tampering without learning `alpha`, and fill empty zero slots with coordinated OS CSPRNG bytes so sealed RAM stays near `~7.99` bits/byte entropy.
2. **Information-theoretic private reads (`2-Server XOR-PIR`)**: Two librarians in separate rooms hold identical copies of the sealed slab. To fetch slot `alpha`, a client sends a coin-flip bitmask `q_0` to Peer 0 and flips only bit `alpha` in `q_1 = q_0 xor e_alpha` for Peer 1, padded into fixed `FIXED_PIR_BATCH_SIZE = 4` batches (`1024` B request, `16896` B response). Branchless `64`-bit word masking cancels all unrequested rows under `R_0 xor R_1`, yielding unconditional single-server read privacy (`I(alpha; q_b) = 0`) against unbounded quantum adversaries.
3. **Post-quantum ratchets and offline authorship deniability (`X25519 + ML-KEM-768` + `dv_mac`)**: Out-of-band `nmep1:` invites and `1`-RTT oblivious introductions pair `X25519` with NIST FIPS 203 `ML-KEM-768` (`1184` B encapsulation key, `1088` B ciphertext) against retrospective quantum decryption, advancing slot coordinates and secrets across epochs with DH ratcheting bounded to `MAX_SKIP_EPOCHS = 32`. Instead of asymmetric signatures, every `4096`-byte PURB carries a symmetric keyed `BLAKE3` designated-verifier MAC (`dv_mac`), so a recipient can run `forge_incoming_purb_as_recipient` offline to produce an identically distributed incoming PURB.
4. **Coercion-resistant storage, candid physical caveats, and Clearnet Email URLs**: Accepted mail resides in a headerless fixed-size `DeniableVault` (`64 + 2 * N * 4096` bytes, `8 MiB + 64 B` at `N = 1024`) initialized with OS CSPRNG bytes and isolating `Outer` (decoy) and `Inner` (real) `Argon2id` partitions (`65536 KiB`, `3` iterations) behind a loopback (`127.0.0.1`) airlock scrubbing trace headers, timezones, tracking HTML, and JPEG/PNG EXIF chunks. The whitepaper explicitly documents physical media caveats on APFS/ZFS/Btrfs copy-on-write snapshots, SSD FTL wear-leveling remapping, and multi-snapshot diffs, alongside self-hosted Clearnet Email URLs (`/.well-known/nmep/<handle>`, strict-CSP `/u/<handle>` browser drops, and `/nmep/v1/quorum` HTTP Noise RPC) that operate without central accounts.

### Whitepaper Section Guide

| Section | Focus Question | Formal Construction / Analysis |
|---|---|---|
| **1. Introduction: Why Encrypted Email Still Fails Under Compulsion** | Which metadata survives SMTP, IMAP, OpenPGP, S/MIME, and hosted webmail? | Four-surface leakage taxonomy, five-layer NMEP/1 overview, and paper roadmap |
| **2. Background, Intuitive Building Blocks, and Related Systems** | How do DPFs, XOR-PIR, ML-KEM-768, DV-MACs, and PURBs complement mixnets and DC-nets? | Five-primitive intuition relay and Table 1 comparing 7 systems across 8 axes |
| **3. System Architecture, Threat Model, and Impossibility Limits** | What can non-colluding volatile quorums guarantee, and where do hard boundaries sit? | TikZ Figure 1 frame lifecycle, four adversary games (`Exp^sub`, `Exp^net`, `Exp^byz`, `Exp^loc`), `2`-of-`2` vs `2k`-of-`2k` collusion, and trilemma limits |
| **4. Constant-Rate Blind Writes and Anti-Poisoning Volatile Slabs** | How do peers accept single-slot writes while rejecting slab poisoning without leaking slot indices? | Exact `BLAKE3` BGI16 construction, `verify_cs` epoch seal (Prop. 1, Thm. 1), post-seal CSPRNG fill, `mlock` discipline, and collision math |
| **5. Information-Theoretic Private Reads via Batched Two-Server XOR-PIR** | How do clients poll slots privately against unbounded quantum observers? | `q_1 = q_0 xor e_alpha`, `FIXED_PIR_BATCH_SIZE = 4` padding, branchless `u64` masking, and Thm. 2 (`I(alpha; q_b) = 0`) |
| **6. Post-Quantum Rendezvous Ratchet, PURB Geometry, and Deniability** | How are forward secrecy, quantum resistance, and non-attribution achieved together? | `1`-RTT `X25519 + ML-KEM-768` intro, `INTRO_BUCKET_SIZE = 4`, TikZ Figure 2 (`4096` B PURB + `merkle_root`), Prop. 2, and Thm. 3 (`Sim_recv`) |
| **7. Coercion-Resistant Dual-Partition Storage and the Localhost Airlock** | How does local storage isolate decoy vs real mail, and what physical limits remain? | `64 + 2*N*4096` `DeniableVault`, `burn_after_read` overwrite, APFS/ZFS CoW, SSD FTL, multi-snapshot caveats, and `127.0.0.1` scrubbing airlock |
| **8. Self-Hosted Clearnet Email URLs Without Central Mail Providers** | How can operators publish reachable web and daemon addresses without mail accounts? | `/.well-known/nmep/<handle>` `ClearnetBeacon`, strict-CSP `/u/<handle>` web drops, `/nmep/v1/quorum` HTTP Noise, and TikZ Figure 3 trust boundaries |
| **9. Reference Implementation and Reproducible Evaluation** | What latency, memory, and wire bandwidth does the Rust + Tauri v2 codebase achieve? | 6-crate LoC summary, Table 2 measured microbenchmarks, Table 3 + TikZ Figure 4 bandwidth/RAM scaling (`1.52 KB/s` at `30 s`) |
| **10. Limitations, Open Research Problems, and Conclusion** | Which open research problems remain beyond Release `v0.1.0`? | Blind VOPRF/RSA rate-limiting tokens, mobile background wake, multi-device stateless sync, and Tamarin/ProVerif verification |

### Measured Reference Microbenchmarks

Measured directly via `cargo run --release -p anonmail-cli --example paper_bench` (`rustc 1.99.1 (58cf8f9c3 2026-10-13)`) on an `Apple M4` host (`macos` / `aarch64`, macOS `27.2`, `8` CPUs) with `mlock` active (`mlocked=true`) and `KdfPreset::Production` (`Argon2id` `65536 KiB`, `3` iterations; measured whole-file Shannon entropy `7.999978 bits/byte` across `8,388,672` B). Steady-state padded wire traffic totals `45,568` B/epoch (`1.52 KB/s` at default `30 s` cadence).

| Subsystem | Operation / Parameter | Exact Size / Metric | Samples (`N`) | Median | p95 |
|---|---|---|---|---|---|
| **VDPF Write** | `VdpfKey::generate_write` (`d=10, M=1024`) | `4329 B` `k0` (`4350 B` RPC) | `100` | `15.62 us` | `15.71 us` |
| **VDPF Chaff** | `VdpfKey::generate_chaff` (`d=10, M=1024`) | `4329 B` `k0` (`4608 B` frame) | `100` | `16.19 us` | `16.29 us` |
| **VDPF Eval** | `VdpfKey::eval_and_prove` (`d=10`, `4.0 MiB` slab) | `4350 B` RPC | `50` | `4.145 ms` | `4.511 ms` |
| **VDPF Write** | `VdpfKey::generate_write` (`d=12, M=4096`) | `4365 B` `k0` (`4386 B` RPC) | `100` | `17.17 us` | `17.96 us` |
| **VDPF Eval** | `VdpfKey::eval_and_prove` (`d=12`, `16.0 MiB` slab) | `4386 B` RPC | `30` | `16.509 ms` | `17.316 ms` |
| **VDPF Write** | `VdpfKey::generate_write` (`d=14, M=16384`) | `4401 B` `k0` (`4422 B` RPC) | `100` | `15.92 us` | `16.04 us` |
| **VDPF Eval** | `VdpfKey::eval_and_prove` (`d=14`, `64.0 MiB` slab) | `4422 B` RPC | `12` | `65.941 ms` | `67.094 ms` |
| **XOR-PIR** | `PirQueryPair::generate` (`M=1024`) | `128 B` mask (`512 B` batch-4) | `200` | `1.00 us` | `1.04 us` |
| **XOR-PIR** | `eval_pir_batch` (`batch=4, M=1024`) | `16384 B` payload (`16896 B` frame) | `100` | `301.98 us` | `402.92 us` |
| **XOR-PIR** | `recombine_pir` (`M=1024`) | `4096 B` slot | `1000` | `0.12 us` | `0.17 us` |
| **XOR-PIR** | `PirQueryPair::generate` (`M=4096`) | `512 B` mask (`2048 B` batch-4) | `200` | `1.50 us` | `1.50 us` |
| **XOR-PIR** | `eval_pir_batch` (`batch=4, M=4096`) | `16384 B` payload | `60` | `1.357 ms` | `1.479 ms` |
| **PQ Invite** | `PendingContactInvite::generate` | `1252 B` bundle (`1184 B` `ek`) | `200` | `46.38 us` | `47.25 us` |
| **PQ Intro** | `BilateralRatchet::accept_invite` (`ML-KEM-768` + PURB) | `4096 B` Intro PURB | `200` | `97.71 us` | `100.38 us` |
| **PQ Decaps** | `PendingContactInvite::complete_from_intro_purb` | `168 B` `BilateralRatchet` | `200` | `82.79 us` | `93.29 us` |
| **Ratchet** | `BilateralRatchet::derive_send_for_epoch` | `2` slots + keys | `500` | `27.50 us` | `27.79 us` |
| **Ratchet** | `BilateralRatchet::peek_recv_for_epoch` (window) | `<= 4` candidates | `500` | `33.88 us` | `38.08 us` |
| **Deniable** | `forge_incoming_purb_as_recipient` (`3936 B` payload) | `4096 B` forged PURB | `200` | `50.79 us` | `56.04 us` |
| **PURB AEAD** | `seal_purb_chunk` (`3936 B` payload, `XChaCha20` + `dv_mac`) | `4096 B` PURB | `1000` | `11.96 us` | `13.50 us` |
| **PURB AEAD** | `open_purb_chunk` (`3936 B` payload, `XChaCha20` + `dv_mac`) | `4096 B` PURB | `1000` | `12.29 us` | `12.46 us` |
| **Vault** | `DeniableVault::init` (`KdfPreset::Production`) | `8388672 B` (`8 MiB + 64 B`) | `5` | `199.180 ms` | `205.751 ms` |
| **Vault** | `DeniableVault::open` (`Outer`, `Production`) | `1x` `Argon2id` (`65536 KiB`, `3` iters) | `5` | `78.302 ms` | `80.240 ms` |
| **Vault** | `DeniableVault::open` (`Inner`, `Production`) | `2x` `Argon2id` (`65536 KiB`, `3` iters) | `5` | `160.217 ms` | `162.753 ms` |

### Build the PDF and Reproduce Benchmarks

```bash
# Build paper/nmep-paper.pdf directly with Tectonic (tested on Tectonic 0.17.0)
tectonic -X compile paper/nmep-paper.tex
# Or using the Makefile inside paper/
make -C paper

# Run the reproducible microbenchmark suite in release mode
cargo run --release -p anonmail-cli --example paper_bench
```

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
%%{init: {"flowchart": {"diagramPadding": 20, "nodeSpacing": 36, "rankSpacing": 30, "wrappingWidth": 360}}}%%
flowchart TB
  S["Sender Local Daemon / Web Drop"]
  subgraph Q["Quorum Pair (mlock RAM Slabs)"]
    direction LR
    P0["Quorum Peer 0: VDPF k0 + PIR R0"]
    P1["Quorum Peer 1: VDPF k1 + PIR R1"]
    P0 <-->|"Mutual (pi, cw) Seal + CSPRNG Fill"| P1
  end
  R["Recipient Local Daemon"]
  V["Dual-Passphrase Deniable Vault"]

  S -->|"4608B Padded VDPF Shares (Noise TCP or /nmep/v1/quorum)"| Q
  Q -->|"16896B Padded 2-Server XOR-PIR Batches (R0, R1)"| R
  R -->|"ML-KEM-768 + XChaCha20-Poly1305"| V
```

During each epoch window, idle nodes transmit zero-vector VDPF shares serialized identically (`4608` bytes framed) to active 4096-byte PURB chunk transmissions. At `60%` through an epoch, Quorum Peer 0 and Quorum Peer 1 cross-check `verify_cs` digests to reject any multi-slot write corruption, fill unutilized zero slots with coordinated OS CSPRNG bytes so sealed RAM maintains uniform entropy (`> 7.95` bits/byte), and answer padded 2-server XOR-PIR queries on the next client tick.

```mermaid
%%{init: {"flowchart": {"diagramPadding": 56, "nodeSpacing": 48, "rankSpacing": 36, "wrappingWidth": 260}}}%%
flowchart TB
  subgraph P1["1. Epoch E (10%): Constant-Rate VDPF Blind Write"]
    direction TB
    CA["Sender or Idle Daemon"]
    W0["Quorum Peer 0: Eval Share k0"]
    W1["Quorum Peer 1: Eval Share k1"]
    CA -->|"SubmitWrite(E, k0) [4608B]"| W0
    CA -->|"SubmitWrite(E, k1) [4608B]"| W1
  end

  subgraph P2["2. Epoch E (60%): Mutual Anti-Poisoning Seal"]
    direction LR
    S0["Quorum Peer 0: Check (pi, cw)"] <-->|"Mutual Seal + Chaff Fill"| S1["Quorum Peer 1: Check (pi, cw)"]
  end

  subgraph P3["3. Epoch E+1 (10%): Batched 4-Mask XOR-PIR Read"]
    direction TB
    CB["Recipient Daemon: R0 xor R1 = PURB"]
    Q1["Quorum Peer 1: Eval Mask q1 [1024B]"]
    Q0["Quorum Peer 0: Eval Mask q0 [1024B]"]
    Q0 -->|"PirBatchResponse(R0) [16896B]"| CB
    Q1 -->|"PirBatchResponse(R1) [16896B]"| CB
  end

  P1 --> P2 --> P3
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
| `DESIGN.md` | TUI, Clearnet Web Drop, Desktop, and Documentation Website design rationale and verified WCAG AA contrast tables | [DESIGN.md](DESIGN.md) |
| `SECURITY.md` | Vulnerability reporting policy, primitive inventory, and explicit threat boundaries | [SECURITY.md](SECURITY.md) |
| `paper/` | `22`-page `NMEP/1` technical whitepaper (`nmep-paper.tex`, compiled `nmep-paper.pdf`, `Makefile`) | [paper/nmep-paper.pdf](paper/nmep-paper.pdf) |
| `docs/` | 7-page Obsidian/Archival Paper static documentation website ([Documentation Website](https://vindeckyy.github.io/anonmail/)) | [docs/index.html](docs/index.html) |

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
