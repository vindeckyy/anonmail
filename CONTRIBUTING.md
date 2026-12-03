# Contributing to AnonMail

Thank you for contributing to `AnonMail`. Every change must preserve the protocol invariants defined in [SPEC.md](SPEC.md) and pass the full workspace verification pipeline before opening a pull request.

## Workspace Layout

| Crate / Package | Purpose |
|---|---|
| `crates/anonmail-crypto` | Page-aligned `LockedEpochSlab`, BGI16 VDPF with 512-bit `verify_cs` proof, dynamic 2-server XOR-PIR, 4096-byte PURBs, and hybrid `X25519 + ML-KEM-768` 64-level GGM ratchets |
| `crates/anonmail-vault` | Fixed-size headerless v2 dual-passphrase storage (`131_072 KiB` Argon2id, equalized dual-open, secret permuted shared pool, A/B roots with full AAD, per-message keys, and OS CSPRNG block erasure) |
| `crates/anonmail-airlock` | Opt-in authenticated loopback-only SMTP/IMAP airlocks with HTTP cross-protocol smuggling rejection, strict JPEG/PNG allowlists, RFC 5322/HTML scrubbing, and inbound re-sanitization |
| `crates/anonmail-daemon` | Pinned Noise-NK/KK TCP transport, TLS 1.3 authenticated `POST /nmep/v1/quorum`, IPv6 + `IsolateSOCKSAuth` SOCKS5 client, 2-phase commit-then-reveal `QuorumPeerServer`, rotating strict-CSP `ClearnetGatewayServer`, and N-of-N XOR `DaemonEngine` |
| `crates/anonmail-cli` | Unified `anonmail` CLI binary (17 subcommands, safe TTY/`0o600` file/stdin/env passphrases), Ratatui TUI client (burn modal + RAII guard), `paper_bench`, and `spec_consistency_proof` |
| `crates/anonmail-desktop` | Tauri v2 desktop binary (`org.anonmail.desktop`, strict CSP without `'unsafe-inline'`), `DesktopController` IPC bridge, and bearer-authenticated loopback `--headless-bridge` HTTP server |
| `desktop/` | React 19 + TypeScript + Vite partition-neutral three-pane desktop mail client (Obsidian dark and Archival Paper light themes, click-to-preview attachments, and Vitest test suite) |

## Required Pre-PR Checks

Run the Rust workspace and desktop checks locally after your final edit:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
npm --prefix desktop ci
npm --prefix desktop test
npm --prefix desktop run build
```

When modifying `paper/nmep-paper.tex` or protocol parameters referenced in the whitepaper, also rebuild and clean LaTeX artifacts:

```bash
make -C paper && make -C paper clean
```

## Protocol and Memory Invariants

- Wrap secret keys, nonces, and raw epoch shares in `Zeroize` / `ZeroizeOnDrop` so sensitive material never lingers in freed memory.
- Never accept raw passphrases in CLI command-line arguments, and keep the `fast-test-kdf` Cargo feature strictly scoped to `[dev-dependencies]` so production binaries always enforce `131_072 KiB` (`128 MiB`) Argon2id.
- Keep `SmtpAirlockServer`, `ImapAirlockServer`, and `--headless-bridge` opt-in, loopback-bound via `anonmail_airlock::ensure_loopback`, and protected by per-session random authentication tokens; keep Unix `.ctl` and `.sock` control files restricted to `0o600` (`O_NOFOLLOW`) inside `0o700` directories.
- Preserve constant serialized wire frame sizes (`CLIENT_WRITE_REQ_FRAME = 4608`, `CLIENT_WRITE_RESP_FRAME = 256`, dynamic `pir_req_frame_bytes(domain_bits)` across `d = 3..=14` with `CLIENT_PIR_REQ_FRAME = 1024` at `d <= 10`, `CLIENT_PIR_RESP_FRAME = 16896`), fixed PIR batch padding (`FIXED_PIR_BATCH_SIZE = 4`), and constant `pir_batches_per_epoch` round-robin scheduling so idle ticks remain indistinguishable from mail transmission.
- Preserve partition-neutral `"Unlocked Vault"` and `"Lock Vault"` UI chrome across CLI, TUI, and Desktop so unlocked partitions never advertise whether a secondary volume exists.
- Keep zero plaintext IP addresses, sender identities, or subject metadata on quorum relay logs or disk paths.
- Update [SPEC.md](SPEC.md), [DESIGN.md](DESIGN.md), [paper/nmep-paper.tex](paper/nmep-paper.tex), and `docs/` whenever modifying cryptographic parameters, KDF domain separators, wire framing, or UI behavior, and confirm `cargo test -p anonmail-cli --test spec_consistency_proof` passes.
