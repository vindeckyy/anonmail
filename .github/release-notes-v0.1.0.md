# AnonMail v0.1.0

AnonMail `v0.1.0` provides the first release of the Null-Mailbox Epoch Protocol (`NMEP/1`), the cross-platform `AnonMail Desktop` client, and the `anonmail` CLI, host gateway, quorum node, and terminal UI.

AnonMail is a reference implementation and has not undergone an independent third-party cryptographic audit. Review `SPEC.md` and `SECURITY.md` before relying on this software in high-risk environments.

## NMEP/1 Protocol and Vault Storage

`NMEP/1` replaces persistent mail provider accounts, routing headers, and public non-repudiable signatures with scheduled cryptographic epochs and headerless local storage:

- Constant-rate Verifiable Distributed Point Function writes (`BLAKE3` BGI16 VDPF with Eurocrypt 2022 `verify_cs` proofs) emit 4096-byte Padded Uniform Random Blobs (`PURB`) or zero-vector chaff frames of identical length on each epoch tick.
- Volatile `mlock()`ed epoch RAM slabs (`LockedEpochSlab`, 1024 slots of 4096 bytes each, retained for 32 epochs by default) hold active epoch state strictly in RAM and fill unused slots with OS CSPRNG bytes on seal.
- Information-theoretic 2-server XOR Private Information Retrieval (`XOR-PIR`) reads query inbox slots in fixed 4-mask batches padded to `16896` bytes.
- Hybrid post-quantum bilateral ratchets (`X25519` + `ML-KEM-768` via `fips203`) advance per-epoch keys and attach symmetric designated-verifier `BLAKE3` MACs so recipients can verify authenticity while preserving authorship deniability.
- Headerless fixed-size dual-passphrase vaults (`Argon2id` + `XChaCha20-Poly1305`) separate outer decoy and inner real partitions and overwrite read-once or burned blocks with OS CSPRNG noise.
- Clearnet Email URLs (`https://.../u/<handle>` and `/.well-known/nmep/<handle>`) expose a strict-CSP HTML5 drop form and `/nmep/v1/quorum` Noise HTTP RPC, alongside optional `SOCKS5` proxy support and loopback-only `127.0.0.1` SMTP/IMAP metadata scrubbing.

## AnonMail Desktop

`AnonMail Desktop` (`crates/anonmail-desktop` and `desktop/`) builds a native Tauri v2 and React 19 desktop client for Linux, Windows, and macOS over the local vault, airlock, and daemon crates:

- Dual-passphrase vault initialization (`Create New Deniable Vault`), partition switching (`Unlock Existing Vault` and `Lock / Switch Partition`), and live `Epoch Heartbeat` status polling.
- Three-pane mail triage across `Inbox`, `Drafts`, `Sent`, `Starred`, `Burn-on-read`, `Archive`, and `Trash`, custom labels, instant search, `Comfortable` and `Compact` density modes, and `Obsidian` dark plus `Archival Paper` light themes.
- Burn-on-read gate (`Decrypt and Shred Vault Blocks`), docked floating compose drawer with draft persistence and JPEG EXIF / PNG chunk scrubbing preview, `nmep1:` and Clearnet URL contact management, local loopback test drops, and local authorship deniability verification.

## CLI, Host, Quorum Node, and TUI (`anonmail`)

The unified `anonmail` binary (`crates/anonmail-cli`) runs local nodes, relays, and the terminal interface:

- `anonmail init` creates a fixed-size dual-passphrase vault file.
- `anonmail host` starts a self-hosted Clearnet Email URL HTTP gateway, local daemon, and embedded quorum pair in one command.
- `anonmail quorum-node` runs a standalone `mlock()`ed volatile RAM relay over Noise TCP and optional `/nmep/v1/quorum` HTTP RPC.
- `anonmail daemon` runs the constant-rate epoch daemon and optional `127.0.0.1` SMTP/IMAP airlock with optional `SOCKS5` proxying.
- `anonmail invite`, `anonmail accept`, `anonmail send`, `anonmail inbox`, `anonmail read`, `anonmail burn`, `anonmail verify-deniability`, `anonmail status`, and `anonmail tui` manage contacts, encrypted mail, burn-on-read shredding, deniability proofs, and the Ratatui terminal client.

## Release Downloads

| Operating System | Architecture | Installers and Portable Archives |
|---|---|---|
| Linux | `x86_64` | `.deb`, `.rpm`, `.AppImage` (when supported by runner), `anonmail-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux | `aarch64` | `.deb`, `.rpm`, `.AppImage` (when supported by runner), `anonmail-v0.1.0-aarch64-unknown-linux-gnu.tar.gz` |
| Windows | `x86_64` | `.msi`, `-setup.exe` (NSIS), `anonmail-v0.1.0-x86_64-pc-windows-msvc.zip` |
| macOS (Apple Silicon) | `aarch64` | `AnonMail_0.1.0_aarch64.dmg`, `AnonMail_0.1.0_aarch64-apple-darwin.app.tar.gz`, `anonmail-v0.1.0-aarch64-apple-darwin.tar.gz` |
| macOS (Intel) | `x86_64` | `AnonMail_0.1.0_x64.dmg`, `AnonMail_0.1.0_x86_64-apple-darwin.app.tar.gz`, `anonmail-v0.1.0-x86_64-apple-darwin.tar.gz` |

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
Get-FileHash .\anonmail-v0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```
