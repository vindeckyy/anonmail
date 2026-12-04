# Security Policy

## Reporting a Vulnerability

Report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/vindeckyy/anonmail/security/advisories/new) instead of opening a public issue. Include reproduction details, affected crate names, and patch suggestions where possible.

## Supported Versions

| Release Line | Security Support | Notes |
|---|---|---|
| `0.3.x` | Supported | Current reference release line with staged PQ rekey promotion, store-before-consume, strict quorum `mlock`, and contact lifecycle management |
| `0.2.x` | Supported | Previous reference release line; upgrade to `v0.3.0` for the latest hardening |
| `< 0.2.0` | Unsupported | Upgrade to `v0.3.0` or later |

## Cryptographic Primitives

`AnonMail` (`NMEP/1`) relies on standard, peer-reviewed building blocks without custom block ciphers:

| Component | Construction | Location |
|---|---|---|
| Blind epoch writes | BGI16 2-party VDPF (`BLAKE3` XOF) with 512-bit (`64 B`) `verify_cs` leaf proofs (`t_bit`-bound), canonical bit validation, and 2-phase commit-then-reveal sealing | [vdpf.rs](crates/anonmail-crypto/src/vdpf.rs), [quorum_server.rs](crates/anonmail-daemon/src/quorum_server.rs) |
| Private mailbox reads | Information-theoretic 2-server XOR-PIR over fixed 4-mask batches (`pir_req_frame_bytes(d)` across `d = 3..=14`), fixed `pir_batches_per_epoch` round-robin scheduling, and N-of-N XOR multi-quorum striping | [pir.rs](crates/anonmail-crypto/src/pir.rs), [engine.rs](crates/anonmail-daemon/src/engine.rs) |
| Post-quantum key exchange and ratchet | Hybrid `X25519` (`checked_x25519` contributory validation) + `ML-KEM-768` (`fips203`), inner-AEAD intro PURBs over 8-slot buckets, 64-level forward-secure GGM epoch tree, root-key DH + periodic ML-KEM rekeying | [pq_ratchet.rs](crates/anonmail-crypto/src/pq_ratchet.rs) |
| Payload AEAD and deniability | Headerless 4096-byte `XChaCha20-Poly1305` PURBs (epoch-bound AAD), length-framed per-chunk commitment, and symmetric designated-verifier `BLAKE3` MACs | [purb.rs](crates/anonmail-crypto/src/purb.rs) |
| Dual-passphrase vault storage | `Argon2id` (`131_072 KiB` / `128 MiB`, `t = 3`, `p = 4` in `Production`; `FastTest` disallowed outside tests), equalized dual-KDF open timing, secret permuted shared block pool, A/B roots with full AAD, per-message ephemeral keys, and CSPRNG wiping | [anonmail-vault](crates/anonmail-vault/src/lib.rs) |
| Volatile quorum memory | Dedicated page-aligned anonymous mappings (`mmap` / `VirtualAlloc`), unconditional `madvise(MADV_DONTDUMP)` / `MADV_NOCORE`, `libc::mlock` / `VirtualLock`, and `zeroize` on drop | [locked_mem.rs](crates/anonmail-crypto/src/locked_mem.rs) |
| Peer and HTTP wire transport | Pinned static-key Noise-NK (client-to-quorum) and mutually authenticated Noise-KK (isolated seal listener) with direction/sequence/length AAD, TLS 1.3-only `rustls`, pinned authenticated `POST /nmep/v1/quorum` with replay cache, and IPv6 + `IsolateSOCKSAuth` `SOCKS5` | [wire.rs](crates/anonmail-daemon/src/wire.rs), [clearnet.rs](crates/anonmail-daemon/src/clearnet.rs) |
| Localhost airlock and web drop | Opt-in authenticated loopback SMTP/IMAP with HTTP cross-protocol rejection, strict JPEG/PNG allowlists and inbound re-sanitization, strict-CSP zero-`'unsafe-inline'` Web Drop with CSRF and rate limits, and `0o600` control sockets/passphrase files | [anonmail-airlock](crates/anonmail-airlock/src/lib.rs), [clearnet.rs](crates/anonmail-daemon/src/clearnet.rs) |

This codebase has undergone an internal adversarial cryptographic review and remediation pass (verified by automated regression suites in [crates/anonmail-crypto/tests/audit_remediation_proofs.rs](crates/anonmail-crypto/tests/audit_remediation_proofs.rs), [crates/anonmail-vault/tests/audit_remediation_proofs.rs](crates/anonmail-vault/tests/audit_remediation_proofs.rs), [crates/anonmail-airlock/tests/audit_remediation_proofs.rs](crates/anonmail-airlock/tests/audit_remediation_proofs.rs), [crates/anonmail-daemon/tests/remediation_wire_quorum.rs](crates/anonmail-daemon/tests/remediation_wire_quorum.rs), [crates/anonmail-cli/tests/spec_consistency_proof.rs](crates/anonmail-cli/tests/spec_consistency_proof.rs), and [desktop/src/test/audit_remediation.test.tsx](desktop/src/test/audit_remediation.test.tsx)), but has not yet completed an independent external third-party audit. Review [SPEC.md](SPEC.md) before relying on it in high-risk environments.

## Explicit Threat Boundaries

NMEP/1 targets server subpoena resistance, passive wire-tap indistinguishability, slab-poisoning rejection, plausible decoy vaults, and offline authorship deniability within explicit mathematical and physical assumptions:

### Endpoint Compromise

If an attacker controls the host kernel, attaches debuggers, or reads live process memory on the local workstation while the vault is unlocked, local plaintext can be read.

### Total Quorum Collusion

VDPF write privacy and 2-server XOR-PIR read privacy hold as long as at least one peer in each chosen Quorum Pair does not share raw per-client secret shares or queries with its partner during the active epoch window. When `k >= 2` independent Quorum Pairs are configured, N-of-N XOR secret sharing (`split_purb_xor_shares`) prevents any `k - 1` colluding pairs from reconstructing a PURB. Running `anonmail host` with no `--quorum-pair` flag starts an embedded collocated Quorum Pair for local evaluation and prints a non-dismissible security warning; for real trust separation across jurisdictions, pass pinned `--quorum-pair` entries (`host:port#pk=<base64url>`) pointing to independent remote `anonmail quorum-node` operators.

### Physical Storage Media and Multi-Snapshot Forensics

While `DeniableVault` uses a secret permuted shared block pool, equalized dual-Argon2id unlock timing, cover-block re-encryption, and uniform single-snapshot CSPRNG entropy (`~7.99998 bits/byte`), Copy-on-Write filesystems (APFS, ZFS, Btrfs), OS snapshots (such as Time Machine), SSD FTL wear-leveling, and repeated multi-snapshot forensic captures can retain historical block revisions outside userspace file control.

### Offline vs. Online Deniability

Symmetric designated-verifier MACs (`dv_mac`) and `forge_incoming_purb_as_recipient` provide offline transcript deniability for pairwise sessions: neither a seized vault nor leaked PURBs serve as third-party cryptographic proof of authorship. Online collusion where a recipient shares live process memory with a judge during an active rotating Clearnet Beacon KEM handshake, or non-cryptographic stylometry, remain outside offline transcript deniability.

### Daemon Uptime Visibility

Constant-rate chaff and fixed `pir_batches_per_epoch` polling hide send and read activity while a daemon stays online. Turning the daemon off and on creates coarse process uptime telemetry.

### Local Memory Lock Limits

`LockedEpochSlab` allocates dedicated page-aligned anonymous memory, excludes it from core dumps unconditionally where supported (`MADV_DONTDUMP` / `MADV_NOCORE`), and pins physical RAM via `libc::mlock` / `VirtualLock` where `RLIMIT_MEMLOCK` permits. Check `ulimit -l` on relay hosts so `mlock` calls succeed rather than falling back to unlocked pages.
