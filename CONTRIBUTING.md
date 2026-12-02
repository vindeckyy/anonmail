# Contributing to AnonMail

Thank you for contributing to `AnonMail`. Every change must preserve the protocol invariants defined in [SPEC.md](SPEC.md) and pass the full workspace verification pipeline before opening a pull request.

## Workspace Layout

| Crate | Purpose |
|---|---|
| `crates/anonmail-crypto` | Locked RAM slabs, BGI16 VDPF with `verify_cs` proof, 2-server XOR-PIR, 4096-byte PURBs, and hybrid `X25519 + ML-KEM-768` ratchets |
| `crates/anonmail-vault` | Fixed-size headerless dual-passphrase storage with OS CSPRNG block erasure |
| `crates/anonmail-airlock` | Loopback-only SMTP/IMAP server implementations and RFC 5322/MIME/EXIF/PNG metadata scrubber |
| `crates/anonmail-daemon` | Noise TCP/HTTP transport, volatile Quorum Peer server, zero-log Clearnet Gateway HTTP server, and constant-rate epoch scheduler |
| `crates/anonmail-cli` | Unified `anonmail` CLI binary and Ratatui TUI client |

## Required Pre-PR Checks

Run all three checks locally after your final edit:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
```

## Protocol and Memory Invariants

- Wrap secret keys, nonces, and raw epoch shares in `Zeroize` / `ZeroizeOnDrop` so keys never linger in freed memory.
- Keep `SmtpAirlockServer`, `ImapAirlockServer`, and daemon control sockets bound strictly to loopback addresses.
- Preserve constant serialized frame sizes (`CLIENT_WRITE_REQ_FRAME`, `CLIENT_WRITE_RESP_FRAME`, `CLIENT_PIR_REQ_FRAME`, `CLIENT_PIR_RESP_FRAME`) and fixed PIR batch padding (`FIXED_PIR_BATCH_SIZE`) so idle ticks remain indistinguishable from mail transmission.
- Keep zero plaintext IP addresses, sender identities, or subject metadata on quorum relay logs or disk paths.
- Update [SPEC.md](SPEC.md) and [DESIGN.md](DESIGN.md) when modifying cryptographic parameters, wire framing, or TUI/Web UI layout behavior.
