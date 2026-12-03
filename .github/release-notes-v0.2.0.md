# AnonMail v0.2.0

AnonMail `v0.2.0` ships a broad cryptographic, protocol, storage, airlock, network, CLI, and Desktop hardening release across the Null-Mailbox Epoch Protocol (`NMEP/1`) workspace. This release resolves all 58 findings from our internal cryptographic security review, backed by 88 passing workspace Rust tests, 13 Desktop Vitest tests, and updated formal specifications (`SPEC.md`, `SECURITY.md`, `paper/nmep-paper.pdf`, and static docs).

AnonMail remains a reference implementation that has not undergone an external third-party cryptographic audit. Review `SPEC.md` and `SECURITY.md` before deploying in high-risk operational settings.

## Core Cryptographic and Protocol Upgrades

- Widened BGI16 VDPF leaf proof hashes `H_leaf(x, t_bit, seed)` and `verify_cs` from 256 bits to 512 bits (64 bytes), binding `t_bit`, enforcing canonical control bits, and rejecting all-zero `verify_cs` values to close all-slot and subcube slab poisoning (`4,361` bytes per `VdpfKey` at `d = 10`).
- Replaced unauthenticated ephemeral wire handshakes with pinned static-key Noise `NK` (client-to-quorum) and isolated, mutually authenticated Noise `KK` (inter-peer sealing), adding `checked_x25519` contributory/canonical validation, frame-length and sequence AEAD AAD, and checked sequence counters.
- Isolated `SealExchange` and `SealFinalize` off public client ports onto a dedicated Noise `KK` partner listener with 2-phase commit-then-reveal sealing, `Entry::Vacant` duplicate `write_id` rejection, baseline cover masking, deterministic `seed_0 || seed_1` empty-slot fill, and transactional `SealFinalizeAck` retries.
- Replaced multi-quorum ciphertext mirroring with `N`-of-`N` XOR secret sharing across Quorum Pairs so any `N - 1` colluding pairs learn zero bits about the PURB.
- Hardened the hybrid `X25519 + ML-KEM-768` handshake and `BilateralRatchet`: encrypted Intro PURB interiors under `(dh_ss, pq_ss)` with 8-slot randomized intro buckets and optional authenticated invites, bound full transcripts into `derive_root_key`, replaced linear chain stepping with a 64-level forward-secure binary GGM epoch tree, added irreversible consumed-epoch forward secrecy with a bounded 32-epoch skipped-key store, wired root-key DH and periodic `ML-KEM-768` rekeying, eliminated slot-hopping modulo bias via rejection sampling, made `forge_incoming_purb_as_recipient` non-mutating (`&self`), and made `contact_fingerprint` symmetric.
- Scaled XOR-PIR query frames dynamically via `pir_req_frame_bytes(d)` across `d = 3..=14`, enforced a constant per-epoch `pir_batches_per_epoch` round-robin schedule independent of contact count, and moved `LockedEpochSlab` onto page-aligned `mmap` / `VirtualAlloc` allocations with unconditional `MADV_DONTDUMP` on Linux and redacted `Debug`.
- Enabled `zeroize` on workspace `blake3` and `argon2`, removed TLS 1.2 from `rustls`/`tokio-rustls`, and removed `tokio/test-util` and unused `rand 0.8` from workspace production dependencies.

## Vault Storage, Metadata Airlock, and Clearnet Hardening

- Upgraded `DeniableVault` to v2 with a secret permuted shared-pool block layout and cover-block re-encryption, full-context AEAD AAD, A/B double-buffered atomic index commits, `0o600` file permissions, per-message ephemeral `msg_key` erasure with suppressed `burn_after_read` snippets, `131,072 KiB` (128 MiB) Production Argon2id (`FastTest` compiled out of non-test builds), and equalized dual-Argon2id `open()` timing.
- Made loopback SMTP and IMAP airlocks opt-in and required per-launch constant-time bearer authentication (`anonmail airlock-creds`) while rejecting HTTP cross-protocol smuggling prefixes.
- Added inbound envelope re-sanitization with randomized 128-bit MIME boundaries, strict full-scan JPEG stripping (removing `APP0..APP15`, `COM`, and post-`EOI` trailers), strict fail-closed PNG critical-chunk allowlisting with CRC32 verification, post-filter filename traversal defense, quote-aware HTML stripping without altering `text/plain`, DoS limits, and RFC 3501 `EXAMINE`, `BODY.PEEK`, and burn-after-read semantics.
- Hardened Clearnet HTTP quorum RPC (`POST /nmep/v1/quorum`) by pinning static server keys, removing `GET` key discovery and `401` key swaps, and adding timestamp plus nonce replay protection; added CSRF tokens, rate limiting, and constant-rate queueing to Web Drop; added rotating Clearnet Beacons, quarantined unsolicited introductions, strict SSRF/CRLF/chunked-overflow protections, IPv6/`IsolateSOCKSAuth` SOCKS5 support, and `0o600` Unix `.ctl` control sockets.

## CLI, TUI, and AnonMail Desktop

- Removed raw cleartext CLI argv passphrase flags (`--passphrase`, `--outer-pass`, `--inner-pass`, `--fast-kdf`) in favor of `0o600` passphrase files, `--passphrase-stdin`, environment variables, or hidden TTY prompts, and routed `anonmail accept` through the daemon's SOCKS5 proxy.
- Removed partition-identifying UI and CLI banners (`Outer (Decoy)` and `Lock / Switch Partition`) so unlocked volumes render identically as `Unlocked Vault`, and kept default `persist_beacon = false` to avoid unexpected disk writes on unlock.
- Set safer operational defaults (`127.0.0.1:8080` HTTP bind, `30,000 ms` Desktop epoch duration, opt-in authenticated airlocks) and added a non-dismissible warning banner whenever Quorum Peer 0 and Peer 1 are collocated on the same host or process.
- Locked down `--headless-bridge` with per-launch bearer tokens (`--bridge-token-file`), strict `Host`, `Origin`, `Sec-Fetch-Site`, and `application/json` checks, and overwrite protection; scrubbed React drafts and session state on lock; gated image previews behind explicit clicks with `sanitized` and magic-byte verification while forcing `application/octet-stream` downloads; tightened Tauri CSP without `'unsafe-inline'` or wildcard loopback rules; and added TUI burn confirmation modals plus RAII terminal cleanup.

## Release Downloads

| Operating System | Architecture | Installers and Portable Archives |
|---|---|---|
| Linux | `x86_64` | `.deb`, `.rpm`, `.AppImage` (when supported by runner), `anonmail-v0.2.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux | `aarch64` | `.deb`, `.rpm`, `.AppImage` (when supported by runner), `anonmail-v0.2.0-aarch64-unknown-linux-gnu.tar.gz` |
| Windows | `x86_64` | `.msi`, `-setup.exe` (NSIS), `anonmail-v0.2.0-x86_64-pc-windows-msvc.zip` |
| macOS (Apple Silicon) | `aarch64` | `AnonMail_0.2.0_aarch64.dmg`, `AnonMail_0.2.0_aarch64-apple-darwin.app.tar.gz`, `anonmail-v0.2.0-aarch64-apple-darwin.tar.gz` |
| macOS (Intel) | `x86_64` | `AnonMail_0.2.0_x64.dmg`, `AnonMail_0.2.0_x86_64-apple-darwin.app.tar.gz`, `anonmail-v0.2.0-x86_64-apple-darwin.tar.gz` |

Each `.tar.gz` or `.zip` portable archive contains `anonmail-desktop` (or `anonmail-desktop.exe`), `anonmail` (or `anonmail.exe`), `README.md`, `SPEC.md`, `LICENSE-MIT`, and `LICENSE-APACHE`.

## Checksum Verification

Download `SHA256SUMS.txt` alongside your release artifact and verify its SHA-256 checksum before installing:

```bash
# Linux
sha256sum -c SHA256SUMS.txt --ignore-missing

# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

On Windows PowerShell:

```powershell
Get-FileHash .\anonmail-v0.2.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```
