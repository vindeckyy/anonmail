# AnonMail v0.3.0

AnonMail `v0.3.0` hardens the post-quantum ratchet, epoch consumption, quorum memory discipline, contact lifecycle, and desktop constant-rate polling across the Null-Mailbox Epoch Protocol (`NMEP/1`) workspace, backed by passing workspace Rust tests, 13 Desktop Vitest tests, Miri on `locked_mem`, cargo-fuzz targets, and `cargo-audit`/`cargo-deny` CI gates.

AnonMail remains a reference implementation that has not undergone an external third-party cryptographic audit. Review `SPEC.md` and `SECURITY.md` before deploying in high-risk operational settings.

## Post-Quantum Ratchet and Epoch Consumption

- Staged both send and receive PQ rekey chains and promote them only after a PURB sealed under the staged generation is received, so a lost Accept or an offline peer can no longer strand the ratchet; `commit_pq_rekey` no longer erases the live send chain.
- Wired periodic `ML-KEM-768` rekeying into the daemon engine: the initiator emits `FLAG_PQ_RATCHET_CONTROL` offers, the responder accepts, a deterministic glare rule prevents simultaneous offers, and unanswered offers expire and retry.
- Store inbound messages before consuming their epoch, with a bounded retry queue (`MAX_PENDING_VAULT_STORES = 128`) when the vault is full and a `pending_vault_stores` status counter; a failed store can no longer drop a decrypted message forever.

## Quorum Memory and Identity Discipline

- Quorum slabs now fail closed without `mlock` by default (`new_strict`), with an explicit `--allow-swap` opt-out for tight `RLIMIT_MEMLOCK` environments, and the lock state is surfaced at startup and in `SubpoenaSnapshot`.
- Added opt-in `--key-file` transport key persistence (`0o600`, `O_NOFOLLOW`) so pinned `#pk=` endpoints survive restarts, while zero-disk volatile operation remains the default.
- Sending to a contact introduced on a different Quorum Pair set now fails closed with a clear error, and pair identity is compared by canonical pinned public keys rather than transport addresses.

## Vault, CLI, and Desktop

- Added contact removal and renaming across the vault, daemon control protocol, CLI (`remove-contact`, `rename-contact`), and Desktop RPC; removal also drops queued outbound work.
- Desktop PIR polling is now constant-rate and single-epoch with a fixed batch budget and round-robin passes, so wire volume no longer scales with contact or pending-intro count.
- Added `cfg(miri)` allocator routing so Miri exercises `LockedEpochSlab` pointer math and zeroization, plus `cargo-fuzz` targets for the invite URI parser and HTML sanitizer, `deny.toml`, and behavioral claim tests for staged PQ promotion and offer expiry.

## Release Downloads

| Operating System | Architecture | Installers and Portable Archives |
|---|---|---|
| Linux | `x86_64` | `.deb`, `.rpm`, `.AppImage` (when supported by runner), `anonmail-v0.3.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux | `aarch64` | `.deb`, `.rpm`, `.AppImage` (when supported by runner), `anonmail-v0.3.0-aarch64-unknown-linux-gnu.tar.gz` |
| Windows | `x86_64` | `.msi`, `-setup.exe` (NSIS), `anonmail-v0.3.0-x86_64-pc-windows-msvc.zip` |
| macOS (Apple Silicon) | `aarch64` | `AnonMail_0.3.0_aarch64.dmg`, `AnonMail_0.3.0_aarch64-apple-darwin.app.tar.gz`, `anonmail-v0.3.0-aarch64-apple-darwin.tar.gz` |
| macOS (Intel) | `x86_64` | `AnonMail_0.3.0_x64.dmg`, `AnonMail_0.3.0_x86_64-apple-darwin.app.tar.gz`, `anonmail-v0.3.0-x86_64-apple-darwin.tar.gz` |
