<p align="center">
  <img src="assets/logo.svg" alt="AnonMail envelope mark on a dark rounded tile" width="96" height="96">
</p>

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

Instead of storing accounts or encrypted blobs in persistent mail queues, NMEP/1 replaces delivery with fixed-size epochs: daemons submit 4096-byte encrypted slots or zero-vector chaff on a steady schedule using Verifiable Distributed Point Functions (VDPF) with 512-bit anti-poisoning proofs, read their own rendezvous slots at a constant `pir_batches_per_epoch` rate via information-theoretic 2-server XOR Private Information Retrieval (XOR-PIR), and commit received messages into a headerless dual-passphrase vault.

Browse the plain-English and technical [Documentation Website](https://vindeckyy.github.io/anonmail/), or read the formal technical whitepaper in [paper/nmep-paper.pdf](paper/nmep-paper.pdf) ([LaTeX source](paper/nmep-paper.tex)), the normative wire specification in [SPEC.md](SPEC.md), the interface and contrast specification in [DESIGN.md](DESIGN.md), the threat model in [SECURITY.md](SECURITY.md), and the full audit and remediation report in [CRYPTOGRAPHIC_AUDIT_REPORT.md](CRYPTOGRAPHIC_AUDIT_REPORT.md).

[Documentation Website](https://vindeckyy.github.io/anonmail/) | [Who Is This For?](#who-is-this-for) | [Desktop App Preview and Downloads](#desktop-app-preview-and-downloads) | [Technical Whitepaper](#technical-whitepaper-null-mailbox-epoch-protocol-nmep1) | [How NMEP/1 Works](#how-nmep1-works) | [Quick Start](#quick-start) | [CLI and TUI Reference](#cli-and-tui-reference)

## Who Is This For?

Standard encrypted webmail and PGP overlays protect message bodies while leaving account directories, DNS MX records, send and idle timing, server mail queues, and non-repudiable sender signatures exposed. AnonMail removes server mailboxes and disk queues, pads active and idle traffic into constant-rate epochs over post-quantum ratchets, and pairs offline authorship deniability with a dual-partition local vault.

| Audience or Operator | Concrete Problem | How AnonMail Fits |
|---|---|---|
| Investigative journalists, whistleblowers, and newsroom tip lines | Receiving tips or documents where a provider subpoena, DNS MX lookup, or non-repudiable PGP signature could identify a source | Clearnet Drop URLs (`https://host/u/tips`) with strict CSP and constant-rate queueing, symmetric designated-verifier `BLAKE3` MACs (`dv_mac`) with offline recipient forgery, and strict JPEG/PNG attachment scrubbing |
| Self-hosters and homelab operators | Publishing a personal email address without running Postfix/Dovecot account databases, maintaining MX/SPF/DKIM records, or storing mail queues on a VPS disk | Single-command `anonmail host` (default loopback `127.0.0.1:8080`) behind Caddy, Nginx, Cloudflare Tunnel, or Tailscale Funnel (`alice@domain` and `https://domain/u/alice`) backed by page-aligned `mlock` volatile RAM slabs |
| Legal, medical, and human-rights researchers | Protecting sensitive correspondence across border crossings or compelled device inspections | Fixed-size CSPRNG-initialized `DeniableVault` (`Argon2id` `131_072 KiB`, equalized dual-KDF open timing, secret permuted shared block pool, partition-neutral `"Unlocked Vault"` UI) and `burn_after_read` block overwriting |
| Privacy-conscious desktop and terminal mail users | Triaging folders, labels, search, and attachments without cloud webmail telemetry | Native Tauri v2 + React 19 desktop app (Linux, Windows, macOS), Ratatui terminal UI (`anonmail tui`), or opt-in authenticated `127.0.0.1` SMTP/IMAP metadata airlocks for Thunderbird, Neomutt, and aerc |
| Applied cryptographers, protocol engineers, and students | Studying multi-server metadata-hiding primitives with runnable code rather than toy pseudocode | Tested-primitive Rust workspace (salted `BLAKE3` BGI16 VDPF + 512-bit `verify_cs`, Noise-NK/KK, hardened 2-round padded commit-then-reveal sealing, constant-time 2-server XOR-PIR, `X25519 + ML-KEM-768` Elligator2 + GGM ratchets, `4096 B` PURBs, v3 vault), reproducible `paper_bench.rs`, and LaTeX whitepaper |

For plain-English analogies, an interactive 4-step NMEP/1 protocol simulator, and step-by-step hosting manuals, open the [Documentation Website](https://vindeckyy.github.io/anonmail/).

### When to Use a Different Tool

- Standard port-25 MX federation with Gmail, Outlook, or corporate newsletters fits Proton Mail, Tuta, or standard Postfix/Dovecot servers better, because `NMEP/1` deliberately avoids plaintext SMTP relay queues.
- Sub-second interactive chat or voice calls fit real-time messengers such as Signal or SimpleX better than scheduled `30 s` epoch ticks.
- Production high-risk deployments requiring an independent external third-party audit should wait for external review; operators evaluating multi-host threat boundaries should configure cross-jurisdiction pinned `--quorum-pair` relays (`host:port#pk=<base64url>`) with `--socks5` Tor routing as documented in [SECURITY.md](SECURITY.md).

## Desktop App Preview and Downloads

Download prebuilt Linux, Windows, and macOS desktop installers along with standalone CLI + desktop binaries from [**GitHub Releases (v0.3.0)**](https://github.com/vindeckyy/anonmail/releases/latest).

<p align="center"><img src="assets/screenshots/02-inbox-compose-dark.png" alt="AnonMail desktop 3-pane workspace in Obsidian dark theme with Inbox, Message Reader, and Floating Compose showing EXIF-stripped evidence.jpg" width="1440" height="900"></p>

| Reading and Onboarding Views | Contacts and Proof Views |
|---|---|
| <img src="assets/screenshots/03-inbox-reader-light.png" alt="AnonMail desktop 3-pane Inbox and Message Reader switched to Archival Paper light theme with expanded cryptographic details" width="700" height="438"><br>**Archival Paper Light Mode** with three-pane Inbox triage and expanded `dv_mac` inspection. | <img src="assets/screenshots/04-contacts-beacons.png" alt="AnonMail Contacts and Beacons view displaying post-quantum fingerprint, Clearnet Beacon URLs, one-time nmep1 invite generation, and contact acceptance" width="700" height="438"><br>**Contacts and Beacons** displaying PQ fingerprint, rotating Clearnet URLs, quarantined intros, and `nmep1:` invite exchange. |
| <img src="assets/screenshots/01-vault-onboarding.png" alt="AnonMail vault onboarding gate in Obsidian dark theme with vault file path set to /home/alice/.anonmail/primary.vault" width="700" height="438"><br>**Partition-Neutral Vault Gate** initializing fixed-size `Argon2id` (`128 MiB`) vaults and unlocking into `"Unlocked Vault"`. | <img src="assets/screenshots/06-deniability-proof.png" alt="AnonMail Settings and Security view showing a green PASS verdict after running the local Authorship Deniability Proof" width="700" height="438"><br>**Authorship Deniability Proof** confirming recipient-forged PURBs verify indistinguishably (`PASS`). |

### Prebuilt Release Downloads

All installers, standalone archives, `SHA256SUMS.txt` checksum manifests, and Sigstore SLSA build provenance attestations (`gh attestation verify`) are published on [GitHub Releases](https://github.com/vindeckyy/anonmail/releases/latest):

| Platform | Desktop Installers | Standalone CLI and Desktop Archive | Verification |
|---|---|---|---|
| **Linux (`x86_64` & `aarch64`)** | `.deb`, `.rpm`, `.AppImage` | `anonmail-v0.3.0-x86_64-unknown-linux-gnu.tar.gz`, `anonmail-v0.3.0-aarch64-unknown-linux-gnu.tar.gz` | `SHA256SUMS.txt` + Sigstore Attestation |
| **Windows (`x86_64`)** | `.msi`, `-setup.exe` | `anonmail-v0.3.0-x86_64-pc-windows-msvc.zip` | `SHA256SUMS.txt` + Sigstore Attestation |
| **macOS Apple Silicon (`aarch64`)** | `.dmg`, `.app.tar.gz` | `anonmail-v0.3.0-aarch64-apple-darwin.tar.gz` | `SHA256SUMS.txt` + Sigstore Attestation |
| **macOS Intel (`x86_64`)** | `.dmg`, `.app.tar.gz` | `anonmail-v0.3.0-x86_64-apple-darwin.tar.gz` | `SHA256SUMS.txt` + Sigstore Attestation |

## Technical Whitepaper: Null-Mailbox Epoch Protocol (NMEP/1)

Access the full protocol specification and evaluation: **[Typeset Whitepaper PDF (`paper/nmep-paper.pdf`)](paper/nmep-paper.pdf)**, **[LaTeX Source (`paper/nmep-paper.tex`)](paper/nmep-paper.tex)**, and **[Benchmark Suite (`crates/anonmail-cli/examples/paper_bench.rs`)](crates/anonmail-cli/examples/paper_bench.rs)**.

<p align="center"><a href="paper/nmep-paper.pdf"><img src="assets/paper-page1.png" alt="First page of the AnonMail NMEP/1 LaTeX whitepaper showing title, abstract, and table of contents" width="760" height="984"></a></p>

### Abstract and Plain-Language Intuition

Conventional email standards (SMTP, IMAP) and encrypted overlays (OpenPGP, S/MIME, hosted encrypted webmail) protect message bodies while leaving four metadata surfaces exposed under subpoena or passive surveillance: persistent account rows and MX directories, delivery timing and ciphertext size correlation, server-retained mail stores on disk, and non-repudiable public digital signatures proving authorship. NMEP/1 eliminates server accounts, disk queues, and public sender signatures across five coordinated layers while keeping clearnet discoverability and standard mail-client workflows.

Every technical section of the whitepaper opens with a plain-language analogy before presenting exact wire encodings, security games, proof sketches, and engineering boundaries:

1. **Blind writes and hardened 2-round padded volatile slabs (`VDPF` + salted 512-bit `verify_cs`)**: Two independent relays hold a `1024`-slot ledger (`4096` B per slot) strictly in page-aligned locked RAM (`mmap` + `mlock` + `MADV_DONTDUMP` + `MADV_WIPEONFORK`). Each `30`-second epoch, a client expands a salted `128`-bit root seed down a `10`-level `BLAKE3` binary tree so `1023` off-path leaves cancel under XOR and only secret slot `alpha` receives a `4096`-byte PURB share; idle daemons send `VdpfKey::generate_chaff` targeting zero (`0^4096`) inside pinned Noise-NK `4608`-byte frames (`4377` B `VdpfKey` at `d = 10`, `4398` B RPC). At `60%` through each epoch, Peer 0 and Peer 1 authenticate over Noise-KK on an isolated seal listener and run a hardened 2-round padded commit-then-reveal seal (`omitted == 0`, strict cherry-pick lock, unconditional post-intersection `accum_commit`, fixed-length padded seal frames), rejecting multi-slot Byzantine tampering with 512-bit `t_bit`-bound `H_leaf` (Wagner 4-XOR complexity above `2^170`), masking exchanged accumulators under a joint cover stream, and deterministically padding empty slots via `seed_0 || seed_1` so sealed RAM stays near `~7.99` bits/byte entropy. Under this 2-server replicated-slab Riposte model, each peer sees aggregate post-seal occupancy while neither learns client-to-slot linkability or PIR read targets.
2. **Information-theoretic private reads (`2-Server XOR-PIR`) and keyed N-of-N multi-quorum striping**: Two relays hold identical copies of the sealed slab. Clients fetch slots with `ZeroizeOnDrop` `PirMask` coin-flip bitmasks `q_0` and `q_1 = q_0 xor e_alpha` in fixed `FIXED_PIR_BATCH_SIZE = 4` batches over dynamically sized frames (`pir_req_frame_bytes(d)` across `d = 3..=14`: `1024 B` at `d = 10`, `1280 B` at `d = 11`, `2304 B` at `d = 12`, `8448 B` at `d = 14`) scheduled at a constant `DEFAULT_PIR_BATCHES_PER_EPOCH = 2` round-robin rate regardless of contact count. When multiple Quorum Pairs are configured, `split_purb_xor_shares` splits every PURB into N-of-N uniform XOR shares at keyed per-pair slots so any `N - 1` colluding pairs learn zero bits.
3. **Post-quantum GGM ratchets, Elligator2 Intros, and offline authorship deniability (`X25519 + ML-KEM-768` + `dv_mac`)**: Out-of-band `nmep1:` v2 invites (authenticated with a 32-byte OOB token and TTL by default) and `1`-RTT constant-time cofactor-blinded Elligator2 + inner-AEAD oblivious introductions across `INTRO_BUCKET_SIZE = 8` slots pair `checked_x25519` with NIST FIPS 203 `ML-KEM-768` (`1184` B encapsulation key, `1088` B ciphertext) over a full-transcript combiner with 128-bit ML-KEM-bound fingerprints. Directional roots feed a 64-level forward-secure binary GGM epoch tree (`O(log delta)` jumps across `u64::MAX`, eliminating idle bricking), true skipped-key erasure within `MAX_SKIP_EPOCHS = 32`, root-key DH ratcheting, and orthogonal staged periodic `ML-KEM-768` rekeying every `128` epochs. Every `4096`-byte PURB carries a symmetric keyed `BLAKE3` designated-verifier MAC (`dv_mac`), so a recipient can run non-mutating `forge_incoming_purb_as_recipient(&self, ...)` offline to produce an indistinguishably distributed incoming PURB.
4. **Single-snapshot coercion-resistant storage (v3) and authenticated Clearnet Email URLs**: Accepted mail resides in a headerless fixed-size `DeniableVault` (`VAULT_FORMAT_VERSION = 3`, `8,388,672` B at `N = 1024`, `0o600` perms, `O_NOFOLLOW`, exclusive `File::try_lock()`) using `Argon2id` (`131_072 KiB` / `128 MiB`, `t = 3`, `p = 4`, `MIN_PASSPHRASE_LEN = 12`, `Zeroizing` working memory), equalized dual-KDF unlock timing, a secret permuted shared block pool, A/B atomic root/index commits with full AAD and crash-safe `pending_shred_blocks`, per-message ephemeral keys, monotonic `imap_uid`, and suppressed `burn_after_read` snippets and subject previews (explicitly scoped to single-snapshot plausible deniability). Opt-in authenticated loopback (`127.0.0.1`) SMTP/IMAP airlocks enforce Inbox-only access, HTTP cross-protocol rejection, and strict JPEG/PNG/active-attachment scrubbing; authenticated rotating Clearnet Beacons (`beacon_binding` + HTTPS + Tor `IsolateSOCKSAuth`), strict-CSP constant-rate chaff `/u/<handle>` drops, and pinned authenticated `POST /nmep/v1/quorum` RPCs operate without central accounts.

### Whitepaper Section Guide

| Section | Focus Question | Formal Construction / Analysis |
|---|---|---|
| **1. Introduction: Why Encrypted Email Still Fails Under Compulsion** | Which metadata survives SMTP, IMAP, OpenPGP, S/MIME, and hosted webmail? | Four-surface leakage taxonomy, five-layer NMEP/1 overview, and paper roadmap |
| **2. Background, Intuitive Building Blocks, and Related Systems** | How do DPFs, XOR-PIR, ML-KEM-768, DV-MACs, and PURBs complement mixnets and DC-nets? | Five-primitive intuition relay and Table 1 comparing 7 systems across 8 axes |
| **3. System Architecture, Threat Model, and Impossibility Limits** | What can non-colluding volatile quorums guarantee, and where do hard boundaries sit? | TikZ Figure 1 Noise-NK/KK lifecycle, four adversary games (`Exp^sub`, `Exp^net`, `Exp^byz`, `Exp^loc`), N-of-N multi-pair collusion, and trilemma limits |
| **4. Constant-Rate Blind Writes and Anti-Poisoning Volatile Slabs** | How do peers accept single-slot writes while rejecting slab poisoning and selective sealing? | Exact salted `BLAKE3` BGI16 construction, 512-bit `verify_cs` (Prop. 1, Theorem 2 with Wagner `>= 2^128` bound), hardened 2-round padded commit-then-reveal seal, `mmap`+`mlock` discipline, and collision math |
| **5. Information-Theoretic Private Reads via Batched Two-Server XOR-PIR** | How do clients poll slots privately at constant wire rate across depths `d = 3..=14`? | `q_1 = q_0 xor e_alpha`, `pir_req_frame_bytes(d)`, fixed `pir_batches_per_epoch` round-robin scheduling, N-of-N XOR sharing, and Theorem 3 (`I(alpha; q_b) = 0`) |
| **6. Post-Quantum Rendezvous Ratchet, PURB Geometry, and Deniability** | How are forward secrecy, PQ PCS, and non-attribution achieved together? | Inner-AEAD `1`-RTT `X25519 + ML-KEM-768` intro, `INTRO_BUCKET_SIZE = 8`, 64-level GGM epoch tree, root-key DH + periodic ML-KEM rekey, TikZ Figure 2 (`4096` B PURB + length-framed commitment), Prop. 4, and Theorem 5 (offline deniability vs. online beacon boundary) |
| **7. Coercion-Resistant Dual-Partition Storage and the Localhost Airlock** | How does local storage isolate partitions, and what physical limits remain? | `DeniableVault` (`128 MiB` Argon2id, equalized dual-open, permuted shared pool, A/B roots + full AAD), CoW/FTL/multi-snapshot caveats, and opt-in authenticated `127.0.0.1` airlock |
| **8. Self-Hosted Clearnet Email URLs Without Central Mail Providers** | How can operators publish reachable web and daemon addresses safely? | Rotating `/.well-known/nmep/<handle>` beacons, quarantined unsolicited intros, zero-`'unsafe-inline'` constant-rate `/u/<handle>` drops, pinned `POST /nmep/v1/quorum` with replay cache, and TikZ Figure 3 trust boundaries |
| **9. Reference Implementation and Reproducible Evaluation** | What latency, memory, and wire bandwidth does the remediated Rust + Tauri v2 codebase achieve? | 6-crate LoC summary, Table 2 measured microbenchmarks (including fresh `mlock` slab eval, equalized dual-open vault, Noise-NK/KK, and N-of-N XOR), Table 3 + TikZ Figure 4 bandwidth/RAM scaling, and complete KDF domain registry |
| **10. Limitations, Open Research Problems, and Conclusion** | Which open research problems remain beyond Release `v0.3.0`? | Blind VOPRF/RSA rate-limiting tokens, mobile background wake, multi-device stateless sync, and Tamarin/ProVerif formalization |

### Measured Reference Microbenchmarks

Measured directly via `cargo run --release -p anonmail-cli --example paper_bench` (`rustc 1.99.1 (58cf8f9c3 2026-10-13)`) on an `Apple M4` host (`macos` / `aarch64`, macOS `27.2`, `8` CPUs) with page-aligned `mlock` active (`page_aligned=true, mlocked=true`) and `KdfPreset::Production` (`Argon2id` `131072 KiB`, `t = 3`, `p = 4`; measured whole-file Shannon entropy `7.999976 bits/byte` across `8,388,672` B with 4 messages stored per partition). At default `d = 10`, `30 s` cadence, and `DEFAULT_PIR_BATCHES_PER_EPOCH = 2`, padded client traffic totals `81,408` B/epoch inner (`2.71 KB/s`) and `82,608` B/epoch total TCP wire including `6` Noise-NK connections (`2.75 KB/s`; `B = 1` batch yields `45,568` B inner / `46,368` B TCP wire, `1.55 KB/s`).

| Subsystem | Operation / Parameter | Exact Size / Metric | Samples (`N`) | Median | p95 |
|---|---|---|---|---|---|
| **VDPF Write** | `VdpfKey::generate_write` (`d=8, M=256`) | `4341 B` `k0` (`4362 B` RPC) | `100` | `14.58 us` | `14.67 us` |
| **VDPF Eval** | `eval_and_prove_for_peer` (`d=8`, fresh `mlock` slab) | `1.00 MiB` slab (reused: `1.028 ms`) | `30` | `1.110 ms` | `1.208 ms` |
| **VDPF Write** | `VdpfKey::generate_write` (`d=10, M=1024`) | `4377 B` `k0` (`4398 B` RPC) | `100` | `14.42 us` | `16.17 us` |
| **VDPF Chaff** | `VdpfKey::generate_chaff` (`d=10, M=1024`) | `4377 B` `k0` (`4608 B` frame) | `100` | `15.00 us` | `15.17 us` |
| **VDPF Eval** | `eval_and_prove_for_peer` (`d=10`, reused slab) | `4.00 MiB` slab (`4398 B` RPC) | `50` | `4.245 ms` | `5.151 ms` |
| **VDPF Eval** | `eval_and_prove_for_peer` (`d=10`, fresh `mlock` slab) | `4.00 MiB` alloc+eval+zeroize | `30` | `4.431 ms` | `4.875 ms` |
| **VDPF Write** | `VdpfKey::generate_write` (`d=12, M=4096`) | `4413 B` `k0` (`4434 B` RPC) | `100` | `18.17 us` | `18.29 us` |
| **VDPF Eval** | `eval_and_prove_for_peer` (`d=12`, fresh `mlock` slab) | `16.00 MiB` slab (reused: `16.890 ms`) | `25` | `18.047 ms` | `18.536 ms` |
| **VDPF Write** | `VdpfKey::generate_write` (`d=14, M=16384`) | `4449 B` `k0` (`4470 B` RPC) | `100` | `14.96 us` | `16.42 us` |
| **VDPF Eval** | `eval_and_prove_for_peer` (`d=14`, fresh `mlock` slab) | `64.00 MiB` slab (reused: `67.292 ms`) | `10` | `70.836 ms` | `72.340 ms` |
| **XOR-PIR** | `PirQueryPair::generate` (`d=10, M=1024`) | `128 B` mask (`1024 B` frame) | `200` | `0.75 us` | `0.79 us` |
| **XOR-PIR** | `eval_pir_batch` (`batch=4, d=10, M=1024`) | `16384 B` out (`16896 B` frame) | `100` | `418.90 us` | `450.17 us` |
| **XOR-PIR** | `recombine_pir` (`4096 B` slot) | `4096 B` slot | `1000` | `0.12 us` | `0.12 us` |
| **XOR-PIR** | `eval_pir_batch` (`batch=4, d=11, M=2048`) | `256 B` mask (`1280 B` frame) | `50` | `840.10 us` | `905.04 us` |
| **XOR-PIR** | `eval_pir_batch` (`batch=4, d=12, M=4096`) | `512 B` mask (`2304 B` frame) | `50` | `1.717 ms` | `2.052 ms` |
| **XOR-PIR** | `eval_pir_batch` (`batch=4, d=14, M=16384`) | `2048 B` mask (`8448 B` frame) | `20` | `6.968 ms` | `7.220 ms` |
| **PQ Invite** | `PendingContactInvite::generate` (`0` hints) | `1252 B` bundle (`1184 B` `ek`) | `200` | `75.23 us` | `76.00 us` |
| **PQ Invite** | `PendingContactInvite::generate` (`1` hint) | `1267 B` bundle (`1696` URI chars) | `200` | `67.79 us` | `75.92 us` |
| **PQ Intro** | `BilateralRatchet::accept_invite` (encaps + inner AEAD) | `4096 B` Intro PURB | `200` | `250.77 us` | `302.33 us` |
| **PQ Decaps** | `PendingContactInvite::complete_from_intro_purb` | `1022 B` `BilateralRatchet` | `200` | `133.08 us` | `154.58 us` |
| **GGM Ratchet** | `BilateralRatchet::derive_send_for_epoch` (`+1` epoch) | `2` slots + keys | `500` | `1.04 us` | `2.42 us` |
| **GGM Ratchet** | `BilateralRatchet::derive_send_for_epoch` (`+100k` jump) | `O(log delta)` jump | `100` | `6.60 us` | `8.38 us` |
| **GGM Ratchet** | `BilateralRatchet::peek_recv_for_epoch` (window) | non-mutating `&self` | `500` | `2.00 us` | `2.17 us` |
| **PQ PCS** | `ML-KEM-768` periodic PQ rekey roundtrip (full) | Offer + Accept + Commit | `100` | `113.44 us` | `133.17 us` |
| **Deniable** | `forge_incoming_purb_as_recipient` (`3936 B`, `&self`) | `4096 B` forged PURB | `200` | `83.12 us` | `92.25 us` |
| **PURB AEAD** | `seal_purb_chunk` (`3936 B` payload, `XChaCha20` + `dv_mac`) | `4096 B` PURB | `1000` | `13.75 us` | `13.96 us` |
| **PURB AEAD** | `open_purb_chunk` (`3936 B` payload, `XChaCha20` + `dv_mac`) | `4096 B` PURB | `1000` | `11.83 us` | `13.04 us` |
| **Vault** | `DeniableVault::init` (`Production`, `128 MiB` x 2) | `8388672 B` (`8 MiB + 64 B`) | `5` | `404.334 ms` | `408.392 ms` |
| **Vault** | `DeniableVault::open` (`Outer`, dual `Argon2id`, `4` msgs) | `2x` `131072 KiB`, `t=3, p=4` | `5` | `328.457 ms` | `335.205 ms` |
| **Vault** | `DeniableVault::open` (`Inner`, dual `Argon2id`, `4` msgs) | `2x` `131072 KiB`, `t=3, p=4` | `5` | `331.873 ms` | `335.647 ms` |
| **Multi-Pair** | `split_purb_xor_shares` (`N=2` / `N=4` Quorum Pairs) | `4096 B` N-of-N XOR shares | `500` | `13.71 us` / `36.88 us` | `13.83 us` / `38.71 us` |
| **Wire** | Noise-NK handshake + `4608 B` / `256 B` RPC (loopback) | `160 B` hello + `40 B` frame | `50` | `519.00 us` | `596.71 us` |
| **Wire** | Noise-KK mutual seal handshake (loopback) | `160 B` mutual hello | `50` | `615.37 us` | `643.38 us` |

### Build the PDF and Reproduce Benchmarks

```bash
# Build paper/nmep-paper.pdf directly with Tectonic (tested on Tectonic 0.17.0)
tectonic -X compile paper/nmep-paper.tex
# Or using the Makefile inside paper/
make -C paper && make -C paper clean

# Run the reproducible microbenchmark suite in release mode
cargo run --release -p anonmail-cli --example paper_bench
```

## Protocol Comparison

| Property | SMTP + TLS | OpenPGP / S/MIME | Hosted Encrypted Webmail | AnonMail (`NMEP/1`) |
|---|---|---|---|---|
| Persistent account table on server | Yes | Yes | Yes | No (`0` account rows or DNS MX records) |
| Server-side disk storage of ciphertexts | Yes | Yes | Yes | No (page-aligned `mmap` + `mlock` volatile RAM slabs only) |
| Hidden send vs. idle timing and size | No | No | No | Constant-rate zero-vector VDPF ticks, fixed `pir_batches_per_epoch`, `4096 B` PURBs |
| Byzantine slab-poisoning rejection | N/A | N/A | N/A | Salted 512-bit `verify_cs` leaf proof + hardened 2-round padded Noise-KK seal |
| Private recipient read index | No | No | No | 2-server XOR-PIR over fixed 4-mask `PirMask` batches (`pir_req_frame_bytes(d)`) |
| Third-party authorship deniability | No | Non-repudiable signatures | Optional PGP signatures | Symmetric designated-verifier `BLAKE3` MACs (offline deniability) |
| Coerced device plausible deniability | No | Passphrase only | Account seizure | Fixed-size v3 CSPRNG vault (single-snapshot deniability: permuted shared pool, equalized `128 MiB` Argon2id open, crash-safe burn, partition-neutral UI) |

## How NMEP/1 Works

Every Quorum Pair consists of two non-colluding relays holding epoch slabs strictly in locked RAM (`1024` slots of `4096` bytes each, `4 MiB` per epoch, retained for `32` epochs by default).

```mermaid
%%{init: {"flowchart": {"diagramPadding": 20, "nodeSpacing": 36, "rankSpacing": 30, "wrappingWidth": 360}}}%%
flowchart TB
  S["Sender Local Daemon / Web Drop"]
  subgraph Q["Quorum Pair (Page-Aligned mlock RAM Slabs)"]
    direction LR
    P0["Quorum Peer 0: VDPF k0 + PIR R0"]
    P1["Quorum Peer 1: VDPF k1 + PIR R1"]
    P0 <-->|"Noise-KK 2-Round Padded Commit/Reveal + Seeded Pad"| P1
  end
  R["Recipient Local Daemon"]
  V["Headerless Dual-Passphrase Deniable Vault"]

  S -->|"4608B Padded VDPF Shares (Pinned Noise-NK or /nmep/v1/quorum)"| Q
  Q -->|"16896B Padded 2-Server XOR-PIR Batches (R0, R1)"| R
  R -->|"ML-KEM-768 + GGM Ratchet + XChaCha20-Poly1305"| V
```

During each epoch window, idle nodes transmit zero-vector VDPF shares serialized identically (`4608` bytes framed) to active 4096-byte PURB chunk transmissions. At `60%` through an epoch, Quorum Peer 0 and Quorum Peer 1 authenticate over Noise-KK on an isolated seal port, run a hardened 2-round padded commit-then-reveal seal (`omitted == 0`, strict cherry-pick lock, unconditional post-intersection `accum_commit`, padded seal frames) verifying 512-bit `verify_cs` digests to reject multi-slot tampering or unilateral pruning, deterministically pad all-zero slots from joint `fill_seed_0 || fill_seed_1` so sealed RAM maintains uniform entropy (`> 7.95` bits/byte), and answer padded 2-server XOR-PIR queries on the next client tick. Under the 2-server replicated-slab Riposte model, each single peer observes aggregate post-seal occupancy while neither learns client-to-slot write linkability or PIR read targets.

```mermaid
%%{init: {"flowchart": {"diagramPadding": 56, "nodeSpacing": 48, "rankSpacing": 36, "wrappingWidth": 260}}}%%
flowchart TB
  subgraph P1["1. Epoch E (10%): Constant-Rate VDPF Blind Write"]
    direction TB
    CA["Sender or Idle Daemon"]
    W0["Quorum Peer 0: Eval Share k0"]
    W1["Quorum Peer 1: Eval Share k1"]
    CA -->|"SubmitWrite(E, k0) [4608B Noise-NK]"| W0
    CA -->|"SubmitWrite(E, k1) [4608B Noise-NK]"| W1
  end

  subgraph P2["2. Epoch E (60%): Noise-KK 2-Round Padded Seal"]
    direction LR
    S0["Quorum Peer 0: Commit/Reveal (pi, cw)"] <-->|"Cover-Masked Accum + Seeded Pad"| S1["Quorum Peer 1: Commit/Reveal (pi, cw)"]
  end

  subgraph P3["3. Epoch E+1 (10%): Constant-Rate XOR-PIR Read"]
    direction TB
    CB["Recipient Daemon: R0 xor R1 = PURB"]
    Q1["Quorum Peer 1: Eval Mask q1 [pir_req_frame(d)]"]
    Q0["Quorum Peer 0: Eval Mask q0 [pir_req_frame(d)]"]
    Q0 -->|"PirBatchResponse(R0) [16896B]"| CB
    Q1 -->|"PirBatchResponse(R1) [16896B]"| CB
  end

  P1 --> P2 --> P3
```

## Clearnet Email URLs Without Central Mail Servers

Anyone can expose a clearnet address such as `https://mail.example.org/u/alice` or `alice@mail.example.org` with a single command (`anonmail host`):

1. `GET /.well-known/nmep/<handle>` serves a rotating `ClearnetBeacon` JSON (rotating every `240` epochs by default, exposing `expires_epoch`, 128-bit `pq_fingerprint`, and `beacon_binding` under `"nmep-v1-clearnet-beacon-v2"`) containing the host's `nmep1:` v2 post-quantum identity (`X25519 + ML-KEM-768`) and reachable pinned quorum endpoints, verified over HTTPS + Tor `IsolateSOCKSAuth`. Unsolicited clearnet introductions land in a bounded quarantine (`32` entries) reviewed via `anonmail intros`, `approve-intro`, and `reject-intro` (with bounded retroactive epoch scanning on approval).
2. `GET /u/<handle>` and `POST /u/<handle>/drop` serve a strict-CSP HTML5 web drop form (`default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`, zero `'unsafe-inline'`) with rate-limit-first sliding-window throttling (`8/min` per bucket, `32/min` global), single-use CSRF token validation, `SanitizedEnvelope` input scrubbing, and constant-rate epoch draining with idle chaff in volatile RAM without logging client IPs or message bodies.
3. `POST /nmep/v1/quorum` transports pinned, single-shot authenticated Noise frames over TLS 1.3-only HTTPS (`rustls` + `webpki-roots`) with a `120 s` timestamp window and bounded replay cache (`4096` entries), letting Caddy, Nginx, Cloudflare Tunnel, or Tailscale Funnel terminate TLS in front of any `anonmail` node (unauthenticated HTTP `GET` key discovery and `401` key swaps are removed).
4. Senders with local daemons can pass any Clearnet Email URL (`https://.../u/alice`) or alias (`alice@domain`) directly to `anonmail send`, the TUI Compose modal, or SMTP `RCPT TO` without a prior manual invite step.

For local testing, `anonmail host` spawns an embedded collocated Quorum Pair and displays a non-dismissible collocated-quorum warning. To separate trust across jurisdictions so a gateway subpoena never sees both VDPF shares, pass pinned `--quorum-pair` entries (`<pair_id>,<peer0#pk=...>,<peer1#pk=...>`) pointing to independent remote `anonmail quorum-node` hosts.

## Workspace Architecture

| Crate / Document | Responsibility | Source |
|---|---|---|
| `anonmail-crypto` | Page-aligned `LockedEpochSlab`, BLAKE3 BGI16 VDPF with 512-bit `verify_cs`, dynamic XOR-PIR, `4096B` PURBs, length-framed chunk commitments, `X25519 + ML-KEM-768` GGM ratchets, periodic PQ rekey, and offline deniability simulator | [crates/anonmail-crypto](crates/anonmail-crypto/src/lib.rs) |
| `anonmail-vault` | Fixed-size headerless storage (`64B` salt + `131_072 KiB` Argon2id, equalized dual-open, permuted shared block pool, A/B roots with full AAD, per-message ephemeral keys, CSPRNG erasure on burn) | [crates/anonmail-vault](crates/anonmail-vault/src/lib.rs) |
| `anonmail-airlock` | Opt-in authenticated loopback SMTP (`127.0.0.1:2525`) and IMAP (`127.0.0.1:1143`) with HTTP cross-protocol rejection, strict JPEG/PNG allowlists, HTML/trace scrubbing, and inbound re-sanitization | [crates/anonmail-airlock](crates/anonmail-airlock/src/lib.rs) |
| `anonmail-daemon` | Pinned Noise-NK/KK TCP and authenticated HTTP `/nmep/v1/quorum`, IPv6 + fail-closed `.onion` + `IsolateSOCKSAuth` `SOCKS5`, hardened 2-round padded commit-then-reveal `QuorumPeerServer`, constant-rate chaff `ClearnetGatewayServer`, and keyed N-of-N multi-quorum `DaemonEngine` | [crates/anonmail-daemon](crates/anonmail-daemon/src/lib.rs) |
| `anonmail-cli` | Unified `anonmail` CLI binary (safe passphrase input via TTY/`0600` file/stdin/env), Ratatui TUI (`Obsidian Slate` dark and `Archival Paper` light themes, burn confirmation modal, RAII guard), and `paper_bench` | [crates/anonmail-cli](crates/anonmail-cli/src/lib.rs) |
| `anonmail-desktop` | Tauri v2 desktop binary (strict CSP without `'unsafe-inline'`), `DesktopController` RPC bridge, and bearer-authenticated `--headless-bridge` loopback HTTP server | [crates/anonmail-desktop](crates/anonmail-desktop) |
| `desktop` | React 19 + TypeScript + Vite desktop mail client (`Obsidian` dark and `Archival Paper` light themes, partition-neutral `"Unlocked Vault"` UI, click-to-preview attachments) | [desktop](desktop) |
| `SPEC.md` | Normative `NMEP/1` wire format, constants, cryptography, complete KDF domain registry, and threat limits | [SPEC.md](SPEC.md) |
| `DESIGN.md` | TUI, Clearnet Web Drop, Desktop, and Documentation Website design rationale and verified WCAG AA contrast tables | [DESIGN.md](DESIGN.md) |
| `SECURITY.md` | Vulnerability reporting policy, primitive inventory, and explicit threat boundaries | [SECURITY.md](SECURITY.md) |
| `CRYPTOGRAPHIC_AUDIT_REPORT.md` | Comprehensive internal cryptographic, protocol, systems, and supply-chain audit and remediation report | [CRYPTOGRAPHIC_AUDIT_REPORT.md](CRYPTOGRAPHIC_AUDIT_REPORT.md) |
| `paper/` | Formal `NMEP/1` technical whitepaper (`nmep-paper.tex`, compiled `nmep-paper.pdf`, `Makefile`) | [paper/nmep-paper.pdf](paper/nmep-paper.pdf) |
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

Passphrases are never accepted as raw command-line arguments (preventing leakage via `/proc/<pid>/cmdline` or `ps`). Supply passphrases interactively via hidden TTY prompts, via `0600`-permission files (`--outer-pass-file`, `--inner-pass-file`, `--passphrase-file`), via `--passphrase-stdin`, or via environment variables (`ANONMAIL_PASSPHRASE`, `ANONMAIL_OUTER_PASSPHRASE`, `ANONMAIL_INNER_PASSPHRASE`).

```bash
# Interactive hidden TTY prompts for primary and secondary vault passphrases
./target/release/anonmail init \
  --vault ~/.anonmail/alice.vault

# Or supply 0600-permission passphrase files for non-interactive automation
./target/release/anonmail host \
  --vault ~/.anonmail/alice.vault \
  --passphrase-file ~/.anonmail/vault.pass \
  --handle alice \
  --http-bind 127.0.0.1:8080 \
  --public-url https://mail.example.org/u/alice \
  --epoch-ms 30000 \
  --smtp 127.0.0.1:2525 \
  --imap 127.0.0.1:1143 \
  --control-file ~/.anonmail/alice.ctl

# Retrieve distinct per-session loopback SMTP Token and IMAP Token (username: anonmail)
./target/release/anonmail airlock-creds --control-file ~/.anonmail/alice.ctl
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

# Or generate an out-of-band 1:1 invite URI (authenticated with OOB token + TTL by default; pass --unauthenticated to opt out)
./target/release/anonmail invite --petname bob --control-file ~/.anonmail/alice.ctl
./target/release/anonmail accept --petname alice --uri-stdin --auth-token-stdin --control-file ~/.anonmail/bob.ctl

# Review quarantined unsolicited clearnet introductions
./target/release/anonmail intros --control-file ~/.anonmail/alice.ctl
./target/release/anonmail approve-intro <intro_id_hex> --petname carol --control-file ~/.anonmail/alice.ctl
```

### Run Dedicated Non-Colluding Quorum Nodes

Run Peer 0 and Peer 1 on separate hosts with dedicated `--seal-listen` Noise-KK ports and pinned static X25519 keys (`#pk=<base64url>` or `?pk=<base64url>`):

```bash
# Host A (Quorum Peer 1; prints its base64url static pubkey at startup)
# --key-file persists the transport key so pinned #pk= endpoints survive restarts.
# Omit it for zero-disk volatile operation. Slabs fail closed without mlock; --allow-swap opts out.
anonmail quorum-node \
  --listen 0.0.0.0:7101 \
  --seal-listen 10.0.0.2:7151 \
  --peer-bit 1 \
  --partner-pubkey <PEER0_BASE64URL_PK> \
  --key-file ~/.anonmail/quorum-peer1.key \
  --epoch-ms 30000

# Host B (Quorum Peer 0, epoch seal coordinator + optional HTTP quorum RPC)
anonmail quorum-node \
  --listen 0.0.0.0:7100 \
  --seal-listen 10.0.0.1:7150 \
  --peer-bit 0 \
  --pair-peer 10.0.0.2:7151#pk=<PEER1_BASE64URL_PK> \
  --epoch-ms 30000 \
  --http-bind 127.0.0.1:7200

# Local client daemon connecting through pinned Quorum Pairs and optional Tor SOCKS5 proxy
anonmail daemon \
  --vault ~/.anonmail/alice.vault \
  --passphrase-file ~/.anonmail/vault.pass \
  --quorum-pair "q1,https://peer0.host-b.org/nmep/v1/quorum?pk=<PEER0_PK>,host-a:7101#pk=<PEER1_PK>" \
  --socks5 127.0.0.1:9050 \
  --epoch-ms 30000 \
  --control-file ~/.anonmail/alice.ctl
```

## CLI and TUI Reference

### CLI Commands

| Command | Action |
|---|---|
| `anonmail init` | Initialize a CSPRNG-padded dual-passphrase or `--single-partition` vault (`0600` perms, TTY/`--outer-pass-file`/`--inner-pass-file`/`--passphrase-stdin`/env) |
| `anonmail host` | Run a self-hosted Clearnet HTTP gateway (default `127.0.0.1:8080`), daemon, and optional embedded quorum pair |
| `anonmail quorum-node` | Run a standalone page-aligned `mlock()`ed volatile Quorum Peer relay with isolated Noise-KK `--seal-listen` |
| `anonmail daemon` | Run the local constant-rate epoch daemon with pinned `--quorum-pair` entries and opt-in authenticated `--smtp`/`--imap` airlocks |
| `anonmail invite` | Generate a one-time `nmep1:` v2 post-quantum contact bundle (authenticated with OOB token + TTL by default; `--unauthenticated` opt-out) |
| `anonmail accept` | Accept an `nmep1:` bundle (supporting `--uri-file`/`--uri-stdin`/`--auth-token-file`/`--auth-token-stdin`/`ANONMAIL_AUTH_TOKEN`/TTY prompt) or Clearnet Email URL (`https://.../u/handle`) |
| `anonmail intros` | List quarantined unsolicited clearnet introductions awaiting review |
| `anonmail approve-intro <id>` | Approve a quarantined clearnet introduction and promote it to an active contact |
| `anonmail reject-intro <id>` | Reject and discard a quarantined clearnet introduction |
| `anonmail airlock-creds` | Display distinct generated loopback `SMTP Token` and `IMAP Token` session credentials (username `anonmail`) when airlocks are enabled |
| `anonmail send` | Queue a plaintext or attachment-carrying email (strict JPEG/PNG metadata scrubbing) |
| `anonmail inbox` | List decrypted messages stored in the unlocked vault |
| `anonmail read <id_hex>` | Read a message and shred blocks with CSPRNG bytes if marked `burn_after_read` (pass `--no-burn` to defer) |
| `anonmail burn <id_hex>` | Overwrite a message's vault blocks with OS CSPRNG noise immediately |
| `anonmail verify-deniability` | Run a local proof forging an incoming PURB with shared designated-verifier keys |
| `anonmail status` | Print partition-neutral `"Unlocked Vault"` status, current epoch, real/chaff tick counts, quarantine count, and airlock addresses |
| `anonmail tui` | Launch the interactive Ratatui terminal mail client |

### TUI Keyboard Controls

| Key | Action |
|---|---|
| `Tab` / `Shift+Tab` | Move focus across Contacts, Inbox, Reader panes, and modal fields |
| `j` / `Down`, `k` / `Up` | Move list selection or scroll decrypted message body |
| `Enter` | Open selected message (showing the `BurnReadConfirm` modal if flagged `burn_after_read`) or submit active modal |
| `c` | Open Compose modal (`To` petname or clearnet URL, `Subject`, `Space` burn toggle, `Body`) |
| `i` / `a` | Open Create Invite (`i`) or Accept Invite (`a`) modal |
| `b` | Open Burn Confirmation modal to shred selected vault blocks |
| `r` | Refresh contacts, inbox, and epoch counters from the daemon |
| `t` | Switch live between `Obsidian Slate` (dark) and `Archival Paper` (light) palettes |
| `Esc` / `q` | Close active modal (`Esc`) or exit TUI cleanly (`q`, with RAII terminal restore) |

## Desktop Mail Client (Tauri v2 + React)

AnonMail includes a cross-platform desktop mail application built with Tauri v2 (`crates/anonmail-desktop`) and React 19 + TypeScript (`desktop/`). It connects directly to the local `anonmail-vault`, `anonmail-airlock`, and `anonmail-daemon` crates through `DesktopController` while keeping all cryptographic operations local on disk and in locked RAM, defaulting to `30_000 ms` epoch cadence and strict Tauri CSP without `'unsafe-inline'`.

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

For automated browser verification, contrast auditing, or headless inspection without launching a native WebView window, `anonmail-desktop` exposes an authenticated loopback-only HTTP/1.1 bridge:

```bash
npm --prefix desktop install && npm --prefix desktop run build
cargo build -p anonmail-desktop
./target/debug/anonmail-desktop \
  --headless-bridge 127.0.0.1:4173 \
  --bridge-token-file ~/.anonmail/bridge.token \
  --dist-dir desktop/dist
```

The `--headless-bridge` listener validates the bind address through `anonmail_airlock::ensure_loopback`, serves compiled frontend assets with strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; ...; frame-ancestors 'none'`), and requires `Authorization: Bearer <token>` on every `POST /api/rpc` request (writing the per-launch token to a `0600` file when `--bridge-token-file` is passed). To open the authenticated UI in a local browser, pass the token once in the URL fragment:

```bash
open "http://127.0.0.1:4173/#token=$(cat ~/.anonmail/bridge.token)"
```

The React frontend captures `#token=...` into `sessionStorage`, removes the fragment from the browser address bar immediately via `history.replaceState`, and attaches `Authorization: Bearer <token>` to all `POST /api/rpc` calls.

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
| Partition-neutral vault gate | Initialize fixed-size vaults (`Create New Vault` under production `131_072 KiB` Argon2id; zero fast-KDF bypass), unlock an existing vault (`Unlock Existing Vault`), clear React passphrase inputs immediately on submit, and display neutral `"Unlocked Vault"` and `"Lock Vault"` controls in the header |
| Mail triage and folders | Collapsible left rail for `Inbox`, `Drafts`, `Sent`, `Starred`, `Burn-on-read`, `Archive`, and `Trash`, custom labels, instant search (`/`), filter chips (`All`, `Unread`, `Attachments`, `Burn-on-read`), bulk selection actions, and `Comfortable` / `Compact` density toggles |
| Docked floating compose | Bottom-right compose window with contact or Clearnet URL `To` selection, draft persistence and resume, `Burn-on-read` flag, attachment EXIF/PNG scrubbing preview (`scrub_attachment_preview`), and encrypted queueing (`Cmd/Ctrl+Enter`) |
| Reader and privacy gate | Burn-on-read gate (`Decrypt and Shred Vault Blocks`), expandable cryptographic and deniability metadata panel, explicit click-to-preview on sanitized PNG/JPEG attachments with safe download, and reply, forward, archive, trash, or shred actions |
| Contacts and Clearnet beacons | Create and copy `nmep1:` post-quantum contact invites, accept `nmep1:` URIs or Clearnet Email URLs (`https://.../u/handle`), review quarantined clearnet introductions, and inspect symmetric contact fingerprints and sync epochs |
| Network, Airlock, and proofs | Live `Epoch Heartbeat` polling (`30_000 ms` default), non-dismissible collocated quorum warning, interactive `Send Loopback NMEP/1 Test Drop` validation, Clearnet Gateway configuration, opt-in authenticated loopback SMTP/IMAP airlocks (`127.0.0.1`), and local `Run Authorship Deniability Proof` verification |
| Themes and accessibility | Live header and `t` shortcut switching between `Obsidian` dark and `Archival Paper` light themes, three-state responsive layout (`< 720px`, `720px..1100px`, `>= 1100px`), keyboard shortcuts, `3px` `:focus-visible` outlines, and `prefers-reduced-motion` support |

## Verification Suite

Execute formatting, strict Clippy lints, all workspace Rust tests (including adversarial remediation proofs and automated spec-consistency verification), and the desktop React test suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
npm --prefix desktop test
npm --prefix desktop run build
```

Core protocol, vault, daemon, CLI, and desktop suites cover the following integration and unit test targets:

| Crate / Package | Test File / Module | Verified Invariant |
|---|---|---|
| `anonmail-crypto` | `tests/vdpf_adversarial.rs`, `tests/audit_remediation_proofs.rs` | 512-bit `verify_cs` poisoning rejection, canonical control bits, page-aligned `LockedEpochSlab`, inner-AEAD intro encryption, `checked_x25519`, 64-level GGM epoch tree, root-key DH & ML-KEM PQ PCS, and unbiased slot hopping |
| `anonmail-crypto` | `tests/pir_tests.rs` | Constant-time 2-server XOR-PIR slot recovery, dynamic `pir_req_frame_bytes(d)` across `d = 3..=14`, and uniform query independence |
| `anonmail-crypto` | `tests/ratchet_deniability.rs` | `X25519 + ML-KEM-768` intro, irreversible consumed-epoch forward secrecy, bounded skip window, and non-mutating recipient-side PURB forgery (`forge_incoming_purb_as_recipient`) |
| `anonmail-vault` | `tests/vault_forensics.rs`, `tests/vault_extensions.rs`, `tests/audit_remediation_proofs.rs` | Permuted shared-pool layout, equalized dual-Argon2id `open()` timing, `FastTest` production rejection, A/B atomic root/index commits + full AAD, cover-block re-encryption, per-message `msg_key`, suppressed `burn_after_read` snippets, and `0o600` file perms |
| `anonmail-airlock` | `tests/sanitizer_tests.rs`, `tests/audit_remediation_proofs.rs` | Loopback enforcement, required SMTP/IMAP auth + HTTP cross-protocol rejection, strict JPEG/PNG allowlists, inbound re-sanitization, and IMAP `\Seen` / `burn_after_read` persistence |
| `anonmail-daemon` | `tests/e2e_subpoena_sim.rs`, `tests/clearnet_url_e2e.rs`, `tests/remediation_wire_quorum.rs`, `tests/remediation_clearnet_engine.rs` | Pinned Noise-NK/KK MITM defense, hardened 2-round padded commit-then-reveal sealing, `SubpoenaSnapshot` live inspection, constant `pir_batches_per_epoch` round-robin scheduling, keyed N-of-N XOR multi-quorum striping, IPv6/fail-closed `.onion`/`IsolateSOCKSAuth` SOCKS5, authenticated rotating beacons, quarantined intros, strict-CSP constant-rate chaff Web Drop, and pinned authenticated `POST /nmep/v1/quorum` |
| `anonmail-cli` | `src/tui.rs`, `tests/audit_remediation_proofs.rs`, `tests/spec_consistency_proof.rs` | Safe passphrase input (zero argv passphrases), partition-neutral `"Unlocked Vault"` CLI/TUI chrome, TUI burn confirmation modal + RAII guard, and automated KDF domain / VDPF size / doc-hygiene consistency proof (`FINDING-57`) |
| `anonmail-desktop` | `tests/desktop_controller_e2e.rs`, `tests/audit_remediation_proofs.rs` | `DesktopController` isolation, `30_000 ms` default cadence, non-dismissible collocated quorum warning, strict Tauri CSP, and bearer-authenticated `--headless-bridge` loopback HTTP RPC |
| `desktop` | `src/test/app.test.tsx`, `src/test/audit_remediation.test.tsx` | React 3-pane triage, partition-neutral `"Unlocked Vault"` UI, burn-on-read privacy gate, click-to-preview sanitized attachments, collocated quorum warning, and theme toggle |

## Security Boundaries

NMEP/1 removes persistent server state, client timing variance while online, and non-repudiable sender signatures, within explicit boundaries documented in [SECURITY.md](SECURITY.md) and [CRYPTOGRAPHIC_AUDIT_REPORT.md](CRYPTOGRAPHIC_AUDIT_REPORT.md): under the 2-server replicated-slab Riposte model, each single Quorum Peer observes aggregate post-seal slot occupancy and real-write counts while learning neither client-to-slot write linkability nor PIR read targets; simultaneous real-time collusion across all `2k` peers of every configured Quorum Pair can correlate active transport circuits; an unlocked host compromised by kernel malware can expose open memory; `DeniableVault` (v3) targets single-snapshot plausible deniability while multi-snapshot differential inspection, Copy-on-Write filesystems, OS snapshots, and SSD FTL remapping remain outside single-snapshot boundaries; and shutting a daemon down exposes coarse online/offline uptime windows. Independent external third-party cryptographic review is recommended prior to high-risk deployment.

## License

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
