# Security Policy

## Reporting a Vulnerability

Report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/vindeckyy/anonmail/security/advisories/new) instead of opening a public issue. Include reproduction details, affected crate names, and patch suggestions where possible.

## Supported Versions

| Release Line | Security Support | Notes |
|---|---|---|
| `0.3.x` | Supported | Current reference release line with hardened 2-round padded quorum sealing, Elligator2 v2 invites, orthogonal staged PQ rekeying, vault v3 crash-safe burn/locking, store-before-consume, strict quorum `mlock`, and contact lifecycle management |
| `0.2.x` | Supported | Previous reference release line; upgrade to `v0.3.0` for the latest hardening |
| `< 0.2.0` | Unsupported | Upgrade to `v0.3.0` or later |

## Cryptographic Primitives

`AnonMail` (`NMEP/1`) relies on standard, peer-reviewed building blocks without custom block ciphers:

| Component | Construction | Location |
|---|---|---|
| Blind epoch writes | Salted BGI16 2-party VDPF (`BLAKE3` XOF) with 512-bit (`64 B`) `verify_cs` leaf proofs (`t_bit`-bound), canonical bit validation, `subtle::Choice` CT selection, and hardened 2-round padded commit-then-reveal sealing | [vdpf.rs](crates/anonmail-crypto/src/vdpf.rs), [quorum_server.rs](crates/anonmail-daemon/src/quorum_server.rs) |
| Private mailbox reads | Information-theoretic 2-server XOR-PIR over fixed 4-mask `ZeroizeOnDrop` `PirMask` batches (`pir_req_frame_bytes(d)` across `d = 3..=14`, rate-limited + semaphore-gated), fixed `pir_batches_per_epoch` round-robin scheduling, and keyed N-of-N XOR multi-quorum striping | [pir.rs](crates/anonmail-crypto/src/pir.rs), [engine.rs](crates/anonmail-daemon/src/engine.rs) |
| Post-quantum key exchange and ratchet | Hybrid `X25519` (`checked_x25519` contributory validation) + `ML-KEM-768` (`fips203`), `INVITE_BUNDLE_VERSION = 2` (default authenticated + TTL invites, cofactor-blinded Elligator2 uniform Intro PURBs over 8-slot buckets, 128-bit ML-KEM-bound fingerprints), 64-level forward-secure GGM epoch tree, orthogonal root-key DH + periodic ML-KEM rekeying | [pq_ratchet.rs](crates/anonmail-crypto/src/pq_ratchet.rs), [elligator2.rs](crates/anonmail-crypto/src/elligator2.rs) |
| Payload AEAD and deniability | Headerless 4096-byte `XChaCha20-Poly1305` PURBs (epoch-bound AAD, strict flag validation), length-framed per-chunk commitment with per-scope assembler quotas, and symmetric designated-verifier `BLAKE3` MACs | [purb.rs](crates/anonmail-crypto/src/purb.rs) |
| Dual-passphrase vault storage | `VAULT_FORMAT_VERSION = 3`: `Argon2id` (`131_072 KiB` / `128 MiB`, `t = 3`, `p = 4`, `MIN_PASSPHRASE_LEN = 12`, `Zeroizing` working memory; `FastTest` rejected in release even with `--all-features`), equalized dual-KDF open timing, exclusive `File::try_lock()`, `O_NOFOLLOW` + `create_new`, secret permuted shared block pool, A/B roots with full AAD and crash-safe `pending_shred_blocks`, per-message ephemeral keys, monotonic `imap_uid`, and CSPRNG wiping | [anonmail-vault](crates/anonmail-vault/src/lib.rs) |
| Volatile quorum memory | Dedicated page-aligned anonymous mappings (`mmap` / `VirtualAlloc`), unconditional `madvise(MADV_DONTDUMP)` + `MADV_WIPEONFORK` (Linux) / `MADV_NOCORE` + `MAP_INHERIT_ZERO` (BSD), `libc::mlock` / `VirtualLock` (`new_strict` enforces core-dump exclusion), and `zeroize` on drop | [locked_mem.rs](crates/anonmail-crypto/src/locked_mem.rs) |
| Peer and HTTP wire transport | Pinned static-key Noise-NK (client-to-quorum) and mutually authenticated Noise-KK (isolated seal listener) with direction/sequence/length AAD and wall-clock deadlines, TLS 1.3-only `rustls`, authenticated Clearnet Beacons (`beacon_binding` + HTTPS enforcement), pinned authenticated `POST /nmep/v1/quorum` with server-FIFO replay cache, and IPv6 + fail-closed `.onion` + `IsolateSOCKSAuth` `SOCKS5` | [wire.rs](crates/anonmail-daemon/src/wire.rs), [clearnet.rs](crates/anonmail-daemon/src/clearnet.rs) |
| Localhost airlock and web drop | Opt-in authenticated loopback SMTP/IMAP (`MIN_AUTH_TOKEN_LEN = 16`, Inbox-only mailbox enforcement, strict `\r\n.\r\n` `8BITMIME` DATA, HTTP cross-protocol rejection), hardened HTML/JPEG/PNG/active-attachment scrubbing, strict-CSP zero-`'unsafe-inline'` constant-rate chaff Web Drop with rate-limit-first CSRF, and `0o600` control sockets/passphrase files | [anonmail-airlock](crates/anonmail-airlock/src/lib.rs), [clearnet.rs](crates/anonmail-daemon/src/clearnet.rs) |

This codebase has undergone a comprehensive internal adversarial cryptographic, protocol, systems, and supply-chain audit and full remediation pass (documented in [CRYPTOGRAPHIC_AUDIT_REPORT.md](CRYPTOGRAPHIC_AUDIT_REPORT.md) and verified by automated regression suites across all 6 Rust crates, 10 libFuzzer targets, and the desktop React suite), but has not yet completed an independent external third-party audit. Review [SPEC.md](SPEC.md) and [CRYPTOGRAPHIC_AUDIT_REPORT.md](CRYPTOGRAPHIC_AUDIT_REPORT.md) before relying on it in high-risk environments.

## Explicit Threat Boundaries

NMEP/1 targets server subpoena resistance, passive wire-tap indistinguishability, slab-poisoning rejection, plausible decoy vaults, and offline authorship deniability within explicit mathematical and physical assumptions:

### Endpoint Compromise

If an attacker controls the host kernel, attaches debuggers, or reads live process memory on the local workstation while the vault is unlocked, local plaintext can be read.

### Quorum Collusion and 2-Server Replicated-Slab Riposte Model

Because information-theoretic 2-server XOR-PIR requires both Quorum Peers in a pair to hold an identical replicated sealed slab `S^(e) = A^(0) ^ A^(1)`, each single peer observes the aggregate set of occupied post-seal slot positions and total real-write count per epoch when combining shares (after which empty slots are deterministically padded so stored RAM stays near-uniform). Under this 2-server replicated-slab Riposte model, neither single peer learns client-to-slot write linkability (which client wrote which occupied slot across the epoch's real-writer anonymity set) nor which slot any client reads via PIR, provided at least one peer in each chosen Quorum Pair does not share raw per-client shares or PIR query masks with its partner during the active epoch window. The hardened 2-round padded seal protocol prevents slab forgery, write-count leakage on the seal link, and per-client cherry-pick oracles. When `k >= 2` independent Quorum Pairs are configured, N-of-N XOR secret sharing (`split_purb_xor_shares`) with keyed per-pair slot derivation prevents any `k - 1` colluding pairs from reconstructing a PURB or predicting slots on honest pairs. Running `anonmail host` with no `--quorum-pair` flag starts an embedded collocated Quorum Pair for local evaluation and prints a non-dismissible security warning; for real trust separation across jurisdictions, pass pinned `--quorum-pair` entries (`host:port#pk=<base64url>`) pointing to independent remote `anonmail quorum-node` operators.

### Physical Storage Media and Single-Snapshot Deniability

`DeniableVault` (v3) targets **single-snapshot** plausible deniability: a single capture of a locked vault exhibits uniform CSPRNG entropy (`~7.99998 bits/byte`), equalized dual-Argon2id unlock timing, partition-neutral UI chrome, and on-disk indistinguishability from `init_single_partition`, while crash-safe `pending_shred_blocks` closes userspace burn/delete crash windows. Multi-snapshot differential forensics lies explicitly outside single-snapshot plausible deniability: because both partitions share `layout_seed` in v3 and cover re-encryption touches only free blocks of the active partition, an adversary comparing multiple disk snapshots across time (especially under a coerced outer passphrase) can localize mutations in the complement slice. Copy-on-Write filesystems (APFS, ZFS, Btrfs), OS snapshots (such as Time Machine), and SSD FTL wear-leveling also remain hardware-level limits outside userspace file control.

### HTTP Quorum vs. Native Noise-NK Forward Secrecy

Native TCP Noise-NK connections (`host:port#pk=...`) mix fresh server-ephemeral X25519 keys on every handshake and maintain transport forward secrecy against later static-key seizure. Single-shot HTTPS quorum tunneling (`POST /nmep/v1/quorum?pk=...`) relies on classical TLS 1.3 (`rustls` + `ring`) plus `DH(client_ephemeral, server_static)` without a server-ephemeral round trip; prefer native Noise-NK TCP (over Tor SOCKS5) for maximum transport forward secrecy.

### Offline vs. Online Deniability

Symmetric designated-verifier MACs (`dv_mac`) and `forge_incoming_purb_as_recipient` provide offline transcript deniability for pairwise sessions: neither a seized vault nor leaked PURBs serve as third-party cryptographic proof of authorship. Online collusion where a recipient shares live process memory with a judge during an active rotating Clearnet Beacon KEM handshake, or non-cryptographic stylometry, remain outside offline transcript deniability.

### Daemon Uptime Visibility

Constant-rate chaff and fixed `pir_batches_per_epoch` polling hide send and read activity while a daemon stays online. Turning the daemon off and on creates coarse process uptime telemetry.

### Local Memory Lock Limits

`LockedEpochSlab` allocates dedicated page-aligned anonymous memory, excludes it from core dumps and child-process forks unconditionally where supported (`MADV_DONTDUMP` + `MADV_WIPEONFORK` on Linux, `MADV_NOCORE` + `MAP_INHERIT_ZERO` on BSD), and pins physical RAM via `libc::mlock` / `VirtualLock` where `RLIMIT_MEMLOCK` permits (`new_strict` fails closed). Desktop and daemon binaries also disable core dumps process-wide (`PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0` on Unix). Check `ulimit -l` on relay hosts so `mlock` calls succeed rather than falling back to unlocked pages.
