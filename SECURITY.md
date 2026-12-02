# Security Policy

## Reporting a Vulnerability

Report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/vindeckyy/anonmail/security/advisories/new) instead of opening a public issue. Include reproduction details, affected crate names, and patch suggestions where possible.

## Cryptographic Primitives

`AnonMail` (`NMEP/1`) relies on standard, peer-reviewed building blocks without custom block ciphers:

| Component | Construction | Location |
|---|---|---|
| Blind epoch writes | BGI16 2-party VDPF (`BLAKE3` XOF) with Eurocrypt 2022 `verify_cs` anti-poisoning proofs | [vdpf.rs](crates/anonmail-crypto/src/vdpf.rs) |
| Private mailbox reads | Information-theoretic 2-server XOR-PIR over fixed 4-query batches | [pir.rs](crates/anonmail-crypto/src/pir.rs) |
| Post-quantum key exchange | Hybrid `X25519` + `ML-KEM-768` (`fips203`), keyed with `BLAKE3` derive-key | [pq_ratchet.rs](crates/anonmail-crypto/src/pq_ratchet.rs) |
| Payload and vault AEAD | Headerless 4096-byte `XChaCha20-Poly1305` PURBs with designated-verifier `BLAKE3` MACs | [purb.rs](crates/anonmail-crypto/src/purb.rs) |
| Dual-passphrase vault KDF | `Argon2id` (`65536 KiB`, 3 iterations in production preset) with OS CSPRNG block wiping | [anonmail-vault](crates/anonmail-vault/src/lib.rs) |
| Volatile quorum memory | `libc::mlock` (plus `madvise(MADV_DONTDUMP)` on Linux) and `zeroize` on drop | [locked_mem.rs](crates/anonmail-crypto/src/locked_mem.rs) |
| Peer wire transport | Headerless ephemeral `X25519` + `XChaCha20-Poly1305` frames with optional `SOCKS5` proxy | [wire.rs](crates/anonmail-daemon/src/wire.rs) |

This codebase is a reference implementation and has not yet undergone an independent third-party cryptographic audit. Review [SPEC.md](SPEC.md) before relying on it in high-risk environments.

## Explicit Threat Boundaries

NMEP/1 targets server subpoena resistance, passive wire-tap indistinguishability, slab-poisoning rejection, plausible decoy vaults, and authorship deniability within explicit mathematical assumptions:

### Endpoint Compromise

If an attacker controls the host kernel, attaches debuggers, or reads live process memory on the local workstation while the real vault is unlocked, local plaintext can be read.

### Total Quorum Collusion

VDPF write privacy and 2-server XOR-PIR read privacy hold as long as at least one peer in each chosen Quorum Pair does not share raw per-client secret shares or queries with its partner during the active epoch window. Running `anonmail host` with no `--quorum-pair` flag starts an embedded local Quorum Pair for single-command convenience; to separate trust across jurisdictions, specify `--quorum-pair` pointing to independent remote `anonmail quorum-node` operators.

### Daemon Uptime Visibility

Constant-rate chaff hides send and read activity while a daemon stays online. Turning the daemon off and on creates coarse process uptime telemetry.

### Local Memory Lock Limits

`LockedEpochSlab` locks slabs into physical RAM via `libc::mlock` where `RLIMIT_MEMLOCK` permits. Check `ulimit -l` on relay hosts so `mlock` calls succeed rather than falling back to unlocked heap allocation.
