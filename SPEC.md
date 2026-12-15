# NMEP/1: Null-Mailbox Epoch Protocol Specification (v1)

## 1. Scope and Problem Statement

Conventional email protocols (SMTP, IMAP, POP3) and existing end-to-end encrypted overlays (OpenPGP, S/MIME, DIME, hosted encrypted webmail) rely on persistent network addresses (`local@domain`), server-maintained account tables, and visible message sizes or delivery spikes. Even when message bodies are encrypted, a subpoena served on a mail provider or relay operator, or passive traffic analysis on the wire, reveals the social graph, send and receive cadence, account existence, and third-party cryptographic proof of authorship.

NMEP/1 (Null-Mailbox Epoch Protocol v1) replaces mailboxes, routing headers, and public digital signatures with five coordinated mechanisms hosted inside a local client daemon and volatile peer quorums:

1. Constant-rate Verifiable Distributed Point Function (VDPF) blind writes with zero-vector chaff into page-aligned, page-locked (`mlock`) volatile RAM matrices, guarded by salted 512-bit `verify_cs` proofs and a hardened 2-round padded commit-then-reveal sealing protocol.
2. Information-theoretic 2-server XOR Private Information Retrieval (PIR) reads scheduled at a fixed `pir_batches_per_epoch` rate across independent Quorum Pairs using N-of-N XOR secret sharing and keyed per-pair slot derivation.
3. Hybrid post-quantum bilateral rendezvous ratchets (`X25519 + ML-KEM-768`) with full-transcript key derivation, `INVITE_BUNDLE_VERSION = 2` (default authenticated + TTL invites, constant-time Elligator2 uniform Intro PURBs across 8-slot buckets, 128-bit ML-KEM-bound fingerprints), 64-level forward-secure binary GGM epoch trees, orthogonal root-key DH and periodic ML-KEM-768 rekeying, and designated-verifier symmetric MACs.
4. Headerless dual-passphrase encrypted block storage (`VAULT_FORMAT_VERSION = 3`, `Argon2id` at `131_072 KiB`, `t = 3`, `p = 4` with `Zeroizing` working memory and `MIN_PASSPHRASE_LEN = 12`, `XChaCha20-Poly1305`) using a secret permuted shared block pool, exclusive OS file locking (`File::try_lock()`), A/B double-buffered root/index commits with crash-safe `pending_shred_blocks`, per-message ephemeral keys, monotonic IMAP UIDs, and CSPRNG block erasure on read or burn.
5. Opt-in authenticated localhost RFC 5322 / MIME / EXIF / PNG metadata airlocks (`127.0.0.1` SMTP/IMAP) feeding headerless 4096-byte Padded Uniform Random Blobs (PURBs).

## 2. Threat Model and Honest Boundaries

### 2.1 Adversaries Considered

- **Subpoenaed Quorum Operator**: An agency compels a quorum peer operator to dump live RAM, inspect logs, or capture incoming and outgoing peer sockets during or after an epoch.
- **Global Passive Network Observer**: An observer records packet timings, byte lengths, and stream frequencies on links entering and leaving a local client node or quorum pair.
- **Active Network MITM / Malicious Relay**: An adversary intercepts client-to-quorum TCP or HTTP connections, injects spoofed seal messages, or attempts unilateral write-set cherry-picking during epoch sealing.
- **Compelled Local Operator**: An adversary seizes a user device and compels disclosure of a vault passphrase or inspects historical message ciphertexts to prove authorship in court.
- **Malicious Slab-Poisoning Client**: A Byzantine sender crafts malformed DPF keys attempting to corrupt multiple slots in an epoch slab simultaneously.

### 2.2 Explicit Physical, Collusion, and Deniability Limits

- **Endpoint compromise**: No network or storage protocol can protect plaintext once a user's unlocked device has active kernel malware, memory-scraping rootkits, or hardware keyloggers while composing or reading mail.
- **Quorum collusion and 2-server replicated-slab Riposte model**: Because information-theoretic 2-server XOR-PIR requires both peers in a Quorum Pair to hold an identical replicated sealed slab `S^(e) = A^(0) ^ A^(1)`, each single peer observes the aggregate set of occupied post-seal slot positions and total real-write count per epoch when combining shares (after which empty slots are deterministically padded so stored RAM stays near-uniform). Under this 2-server replicated-slab Riposte threat model, neither single peer learns client-to-slot write linkability (which client wrote which occupied slot across the epoch's real-writer anonymity set) nor which slot any client reads via PIR, provided at least one peer in the pair does not share raw per-client secret shares or PIR masks with its partner during the active epoch window. The hardened 2-round padded seal protocol prevents slab forgery and per-client cherry-pick oracles. When a client configures `k >= 2` independent Quorum Pairs, NMEP/1 splits every 4096-byte PURB into N-of-N uniform XOR shares (`split_purb_xor_shares`), raising the live collusion threshold to all `2k`-of-`2k` peers simultaneously; even then, colluding peers cannot decrypt the hybrid post-quantum PURB payload or link epoch `t` to epoch `t + 1`. Running `anonmail host` without `--quorum-pair` spawns an embedded collocated pair for local testing and surfaces a non-dismissible collocated-quorum warning.
- **Daemon uptime visibility**: Constant-rate epoch traffic hides send versus idle timing while the daemon is running. Turning a daemon off creates coarse online/offline uptime telemetry unless run continuously.
- **Physical storage media and single-snapshot deniability**: `DeniableVault` provides **single-snapshot** plausible deniability: a single capture of a locked vault exhibits uniform CSPRNG entropy (`~7.99998 bits/byte`), equalized dual-KDF unlock timing, partition-neutral UI chrome, and on-disk indistinguishability from `init_single_partition`. Multi-snapshot differential inspection is explicitly outside single-snapshot deniability: because both partitions share `layout_seed` and cover-block re-encryption touches only free blocks of the active partition, an adversary holding multiple disk snapshots (especially under a coerced outer passphrase) can detect mutations in the complement slice. Copy-on-Write (CoW) filesystems (APFS, ZFS, Btrfs), OS snapshots (Time Machine), and SSD Flash Translation Layer (FTL) wear-leveling also remain hardware-level limitations outside userspace file control.
- **Offline vs. online deniability boundary**: `BilateralRatchet::forge_incoming_purb_as_recipient` establishes offline transcript deniability for pairwise messages because both parties share every symmetric PURB and `dv_mac` key. Conversely, an online active adversary collaborating with a recipient during a live rotating Clearnet Beacon introduction can witness real-time ML-KEM-768 encapsulation against a challenge beacon; offline deniability does not protect against online live-memory collusion or non-cryptographic stylometry.

## 3. Epoch Slab Geometry and Volatile Memory Discipline

- **Slot Size (`PURB_LEN`)**: `4096` bytes (`24`-byte random XNonce + `4056`-byte inner plaintext + `16`-byte Poly1305 authentication tag).
- **Domain Depth (`DEFAULT_DOMAIN_BITS`..`MAX_DOMAIN_BITS`)**: Valid range `3..=14`, default `DEFAULT_DOMAIN_BITS = 10` (`DEFAULT_NUM_SLOTS = 1024` slots per epoch slab, `4 MiB` per sealed epoch).
- **Retention Window (`--retention`)**: Default `32` most recent sealed epochs held strictly in volatile RAM (`128 MiB` maximum sealed slab state at `d = 10`; configured via `QuorumPeerServer::bind` `retention_epochs`, default CLI `--retention 32`).
- **Page-Aligned Memory Locking (`LockedEpochSlab`)**: Allocates dedicated anonymous page-aligned mappings via `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` on Unix (or `VirtualAlloc` on Windows, enforcing `alloc_len <= isize::MAX`) so allocations never share heap pages with unrelated data. Applies `madvise(MADV_DONTDUMP)` + `MADV_WIPEONFORK` on Linux (or `MADV_NOCORE` + `minherit(MAP_INHERIT_ZERO)` on BSD) unconditionally even when `RLIMIT_MEMLOCK` blocks `mlock`, locks physical pages via `libc::mlock` / `VirtualLock` (`new_strict` fails closed if locking or platform core-dump exclusion fails, without faulting virgin pages on error), and overwrites the full `alloc_len` via `zeroize` before `munlock` and `munmap` on drop.

## 4. Verifiable Distributed Point Function (BGI16 + 512-bit `verify_cs`)

Let `M = 2^d` be the slab slot count (`d in 3..=14`, default `d = 10`), `alpha in [0, M)` be a target slot index, and `beta in {0,1}^(8 * 4096)` be a 4096-byte PURB share (or `[0u8; 4096]` for idle chaff).

### 4.1 Primitives (`crates/anonmail-crypto/src/vdpf.rs`)

Each `VdpfKey` carries a fresh random 16-byte `salt` (sampled via `OsRng::try_fill_bytes`) bound into every tree, payload, leaf-proof, and commitment derivation to prevent cross-write multi-target preimage degradation:

- `G_tree(salt, level, prefix_idx, seed: [u8; 16]) -> ([u8; 16], u8, [u8; 16], u8)`: Evaluated using `Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-bgi16-tree"))` over `salt || [level] || le_u64(prefix_idx) || seed`, extracting 34 XOF bytes for `(seed_L, t_L & 1, seed_R, t_R & 1)`.
- `G_pay(salt, leaf_idx, seed: [u8; 16]) -> [u8; 4096]`: Evaluated using `Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-bgi16-payload"))` over `salt || le_u64(leaf_idx) || seed` as a 4096-byte XOF stream.
- `H_leaf(salt, x: usize, t_bit: u8, seed: [u8; 16]) -> [u8; 64]`: Evaluated using `Zeroizing::new(blake3::Hasher::new_derive_key("nmep-v1-vdpf-leaf-v2"))` over `salt || le_u64(x) || (t_bit & 1) || seed`, producing a 512-bit (`VDPF_VERIFY_CS_LEN = 64` bytes) XOF leaf verification tag.

Binding `t_bit` into `H_leaf` prevents identical-seed multi-slot poisoning, and widening `H_leaf` and `verify_cs` to 512 bits provides `O(q^2 / 2^256 + q^4 / 2^512)` random-oracle soundness (raising Wagner 4-XOR generalized birthday collision complexity from `2^(256/3) = 2^85.3` to `2^(512/3) = 2^170.7`, well above the `2^128` symmetric security level). All secret-dependent bit selections use `subtle::Choice` and `ConditionallySelectable` with `core_hint_black_box` enabled.

### 4.2 Share Generation (`VdpfKey::generate_write`)

1. Assign fixed canonical root control bits `root_t0 = 0` for Peer 0 and `root_t1 = 1` for Peer 1 so each relay enforces `key.root_t == peer_bit` directly.
2. Sample uniform `salt <- {0,1}^128` and `s_0^(0), s_0^(1) <- {0,1}^128` via `OsRng::try_fill_bytes`.
3. For each level `l = 0 .. d - 1` with bit `a = (alpha >> (d - 1 - l)) & 1`, perform constant-time `subtle::Choice` correction-word selection:
   - Expand `(s_L^(b), t_L^(b), s_R^(b), t_R^(b)) = G_tree(salt, l, prefix_idx, s^(b))` for `b in {0, 1}`.
   - Keep branch `keep = a` and lose branch `lose = 1 - a`.
   - Set `seed_cw = s_lose^(0) ^ s_lose^(1)`.
   - Set `t_cw_left = (t_L^(0) ^ t_L^(1) ^ a ^ 1) & 1` and `t_cw_right = (t_R^(0) ^ t_R^(1) ^ a) & 1`.
   - Update each party `b`: `s^(b) = s_keep^(b) ^ (t^(b) * seed_cw)`, `t^(b) = (t_keep^(b) ^ (t^(b) & t_cw_keep)) & 1`.
4. At leaf `alpha`, compute the 64-byte zero-leakage verification seed:
   `verify_cs = H_leaf(salt, alpha, t^(0), s^(0)) ^ H_leaf(salt, alpha, t^(1), s^(1))`.
   If `verify_cs == [0u8; 64]`, resample root seeds and retry.
5. Compute the 4096-byte payload correction word:
   `payload_cw = G_pay(salt, alpha, s^(0)) ^ G_pay(salt, alpha, s^(1)) ^ beta`.

### 4.3 Canonical Validation, Serialization Size, and Chaff Invariant

`VdpfKey::validate()` rejects any key where `domain_bits` is outside `3..=14`, `tree_cws.len() != domain_bits`, `payload_cw.len() != 4096`, `root_t > 1`, any `t_cw_left > 1` or `t_cw_right > 1`, or `verify_cs == [0u8; 64]` (checked in constant time). `eval_and_prove_for_peer(peer_bit, ...)` additionally enforces `self.root_t == peer_bit` and returns `CryptoError::SlabLengthMismatch` on wrong slab lengths.

With 16-byte `salt` and 64-byte `verify_cs`, exact `postcard` serialized length of `VdpfKey` is `4197 + 18 * d` bytes:
- `d = 8`: `4341` bytes (`SubmitWrite` RPC: `4362` bytes)
- `d = 10`: `4377` bytes (`SubmitWrite` RPC: `4398` bytes)
- `d = 12`: `4413` bytes (`SubmitWrite` RPC: `4434` bytes)
- `d = 14`: `4449` bytes (`SubmitWrite` RPC: `4470` bytes)

All depths `d = 3..=14` fit inside the fixed `CLIENT_WRITE_REQ_FRAME = 4608` byte Noise frame. When a daemon has no queued chunk during epoch `t`, `generate_chaff(d)` samples uniform `alpha_rand <- [0, M)` and invokes `generate_write(alpha_rand, d, 0^4096)`, producing identical serialized length and computationally indistinguishable shares.

### 4.4 Peer Evaluation and Hardened 2-Round Padded Epoch Seal (`quorum_server.rs`)

Upon receiving `SubmitWrite(epoch, write_id, key)` for an allowed unsealed epoch (`epoch > latest_sealed_epoch`, not currently frozen by `sealing_epoch`, bounded by `MAX_PENDING_WRITES_PER_EPOCH = 256`, `MAX_PENDING_EPOCHS = 4`, `MAX_FUTURE_WRITE_EPOCHS = 4`, concurrency capped by `MAX_CONCURRENT_VDPF_EVALS = 8`, per-connection cap `64` requests / `60 s`):

1. Peer `b` validates `key` and evaluates `eval_and_prove_for_peer(peer_bit, delta)` inside a fresh `LockedEpochSlab` via `spawn_blocking` outside the server state lock:
   - `cw_digest = BLAKE3("nmep-v1-vdpf-cw-v2", domain_bits || salt || tree_cws || payload_cw || verify_cs)`
   - At each leaf `x = 0 .. M - 1`, `delta[x] = G_pay(salt, x, s_x^(b)) ^ (t_x^(b) * payload_cw)` and `pi_tilde_x = H_leaf(salt, x, t_x^(b), s_x^(b)) ^ (t_x^(b) * verify_cs)`
   - `pi^(b) = BLAKE3("nmep-v1-vdpf-pi-v2", pi_tilde_0 || ... || pi_tilde_(M-1))`
2. Admission inserts into `pending_writes[epoch]` strictly via `Entry::Vacant(write_id)` and deduplicates `(pi_digest, cw_digest)` per epoch so duplicate submissions cannot overwrite or replay an existing accepted proof.

At 60% of the epoch window, Peer 0 freezes writes for the target epoch (`sealing_epoch`), opens a mutually authenticated **Noise-KK** connection (`NoiseStream::connect_mutual`) to Peer 1's isolated `seal_listener`, and executes a **hardened 2-round padded commit-then-reveal protocol** (`QuorumSealMessage`) over fixed-length padded frames (`SEAL_CTRL_FRAME = 256 B`, `SEAL_RECONCILE_FRAME = 24 KiB`, `seal_slab_frame_len = slab + 512 B`) so passive observers on the seal link cannot infer per-epoch write counts:

1. **Round 1 Commit (`SealCommit` / `SealCommitResp`)**: Before seeing partner proofs, both Peer 0 and Peer 1 sample 32-byte `fill_seed_b` and exchange hiding commitments over their sorted write sets and fill seeds:
   - `write_set_hash = BLAKE3("nmep-v1-seal-writeset-v2", epoch || count || sorted (write_id, pi, cw))`
   - `fill_seed_commit = BLAKE3("nmep-v1-seal-fill-commit-v2", epoch || fill_seed_b)`
2. **Round 1 Reconcile (`SealReconcile` / `SealReconcileResp`)**: Both peers reveal their sorted proof vectors and `fill_seed_b` inside padded `24 KiB` frames and verify Round 1 commitments. Both peers symmetrically enforce `omitted == 0` and strict `is_asymmetric_cherry_pick` (`unmatched > 1 || (local_count >= 2 && matched <= 1)`), capping retries at `MAX_SEAL_ATTEMPTS_PER_EPOCH = 2` and locking `epoch_locked_matched_set` on any retry so a malicious partner can neither isolate a victim write (even at `N = 2`) nor mount multi-probe XOR subtraction attacks.
3. **Round 2 Accumulator Commit & Reveal (`SealAccumCommit` / `SealAccumCommitResp` -> `SealAccumReveal` / `SealAccumRevealResp`)**: Both peers evaluate the exact agreed `matched_ids` intersection into `accum_0` and `accum_1`, sample fresh `accum_nonce_b`, and exchange unconditional `accum_commit = BLAKE3("nmep-v1-seal-accum-commit-v2", epoch || accum_nonce_b || accum_b)` commitments *before* either side reveals its masked accumulator. Even when `mismatched > 0` (at most 1 filtered poison write at `N >= 3`), both peers unconditionally verify `accum_commit` before accepting the revealed accumulator masked under joint `baseline = BLAKE3_XOF("nmep-v1-seal-cover-mask-v2", fill_seed_0 || fill_seed_1 || epoch || num_slots)` (rejecting degenerate all-zero accumulators).
4. **Finalize (`SealFinalize` / `SealFinalizeAck`)**: Both peers independently compute `A^(0) ^ A^(1)`, deterministically replace every constant-time all-zero slot `slot_idx` with `BLAKE3_XOF("nmep-v1-empty-pad-v2", fill_seed_0 || fill_seed_1 || epoch || slot_idx)`, and verify `sealed_slab_hash = BLAKE3("nmep-v1-sealed-slab-hash-v2", epoch || SealedSlab)`. Peer 1 records the sealed slab before returning `SealFinalizeAck { accepted: true }`; Peer 0 commits its slab and clears pending writes only after receiving `SealFinalizeAck { accepted: true }`. Under the replicated-slab Riposte model, both peers observe aggregate post-seal occupancy while neither learns client-to-slot linkability or PIR read targets.
5. **Live Subpoena Inspection (`SubpoenaSnapshot`)**: Inspects live `state_dir` files on disk (without following symlinks), `held_user_identifiers`, `pending_write_count`, `sealed_slabs_mlocked_count`, and latest slab Shannon entropy directly rather than returning hardcoded zeros.

## 5. Information-Theoretic 2-Server XOR-PIR and Constant-Rate Multi-Quorum Scheduling

### 5.1 Dynamic Padded PIR Framing (`crates/anonmail-crypto/src/pir.rs`)

To read slot `alpha in [0, M)` from sealed epoch `t` without disclosing `alpha`:

1. Recipient calls `PirQueryPair::generate(alpha, M)` (enforcing `M <= MAX_PIR_SLOTS = 1 << MAX_DOMAIN_BITS`), drawing uniform `q_0 <- {0,1}^M` (`M / 8` bytes) and forming `q_1 = q_0 ^ e_alpha` via a constant-time full-buffer scan using `subtle::Choice` wrapped in `ZeroizeOnDrop` `PirMask` values (redacted `Debug`, transparent `postcard` wire encoding).
2. Requests always carry exactly `FIXED_PIR_BATCH_SIZE = 4` masks padded with `PirQueryPair::generate_chaff(M)`. Frame capacity scales dynamically across `domain_bits = 3..=14` via `pir_req_frame_bytes(d) = max(128 + 4 * (2^d / 8), 1024).next_multiple_of(256)`:
   - `d = 3..=10`: `1024` bytes (`mask = 128 B` at `d = 10`)
   - `d = 11`: `1280` bytes (`mask = 256 B`)
   - `d = 12`: `2304` bytes (`mask = 512 B`)
   - `d = 13`: `4352` bytes (`mask = 1024 B`)
   - `d = 14`: `8448` bytes (`mask = 2048 B`)
3. Each peer gates PIR execution behind a concurrency semaphore (`pir_eval_limit = 8`) and `PirRateLimiter` (`512/10s` per IP, `2048/10s` global), evaluates `eval_pir_mask` using `subtle::Choice` branchless 64-bit word masking (`u64::conditional_select`), and returns `CLIENT_PIR_RESP_FRAME = 16896` bytes.
4. Recipient computes `R_0 ^ R_1 = SealedSlab^(t)[alpha]`.

### 5.2 Constant-Rate Round-Robin Scheduling and N-of-N Multi-Quorum Striping (`engine.rs`)

- **Fixed batch budget**: `DaemonEngine` emits exactly `pir_batches_per_epoch` PIR batches per Quorum Pair per epoch (default `DEFAULT_PIR_BATCHES_PER_EPOCH = 2`, polling `8` slots per epoch at `81,408 B` inner / `82,608 B` Noise-NK TCP wire = `2.75 KB/s` at `30 s`; clearnet gateway nodes configured with `--handle` / `anonmail host` automatically default to `4` batches per epoch, polling `16` slots per epoch at `153,088 B` inner / `155,088 B` TCP wire = `5.17 KB/s` at `30 s` so the 8-slot beacon intro bucket and contacts poll at constant rate), scanning at most one target epoch per tick with no catch-up burst. When active contacts and intro buckets exceed `4 * pir_batches_per_epoch` slots, a persistent round-robin cursor distributes polling smoothly across ticks without altering wire frame counts, advancing only once all batches for a slice succeed across all pairs.
- **Post-transmit vault commits and collision recovery**: Outbound ticks derive send keys in memory, send VDPF shares to both peers in randomized peer order, and commit updated ratchet state to the vault only after both peers return `WriteAck { accepted: true }`. Using spare PIR batch capacity (zero extra wire traffic), senders verify written slots against XOR slot collisions and retransmit on the derived secondary slot up to `MAX_COLLISION_RETRIES = 2` while receivers poll primary and secondary slots. Inbound processing enforces store-before-consume via `pending_vault_stores` so vault pressure never silently discards decrypted messages or DH/PQ updates.
- **Keyed N-of-N XOR multi-quorum secret sharing**: When `k >= 2` Quorum Pairs are configured, `split_purb_xor_shares(&purb, k)` splits every outbound 4096-byte PURB into `k` uniform additive XOR shares and writes share `i` to Quorum Pair `i` at keyed slot `EpochSlotMaterial::derive_pair_slots(i, domain_bits)` derived directly from `epoch_secret` via `"nmep-v1-pair-slot-key-v2"` and `"nmep-v1-pair-slot-v2"` for every `i >= 0` (preventing colluding pairs from predicting slots on honest pairs). Recovering the PURB requires all `k` shares across all `k` pairs; any `k - 1` colluding pairs see only uniform random noise.

## 6. Post-Quantum Bilateral Rendezvous Ratchet and Authorship Deniability

### 6.1 Curve25519 Validation and Full-Transcript 1-RTT Oblivious Intro (`pq_ratchet.rs`)

Every X25519 operation calls `checked_x25519`, rejecting non-canonical u-coordinates (`>= 2^255 - 19` or MSB set), self-reflection (`peer == my_pub`), and low-order/non-contributory shared secrets (`!shared.was_contributory()` or all-zero).

Alice generates `PendingContactInvite` (`PendingContactInvite::generate` defaults to authenticated mode with a 32-byte out-of-band auth token blocking first-writer hijacking and explicit TTL `DEFAULT_INVITE_TTL_EPOCHS = 2880`; `generate_public_beacon` opts into unauthenticated rotating Clearnet Beacons) and encodes `InviteBundle` (`INVITE_BUNDLE_VERSION = 2`) as `nmep1:<base64url>` (`parse_invite_uri` enforces `MAX_INVITE_URI_LEN = 8192`, `MAX_QUORUM_HINTS = 16`, `MAX_QUORUM_HINT_LEN = 256`, rejects trailing bytes via `postcard::take_from_bytes`, and validates both `ML-KEM-768` `EncapsKey` and `X25519` public key):
`(version = 2, alice_x25519_pub [32B], alice_mlkem768_ek [1184B], intro_seed [32B], quorum_hints, expires_epoch: Option<u64>, requires_auth_token: bool)`.

Bob accepts at `target_epoch` via `BilateralRatchet::accept_invite_with_options` (rejecting expired invites with `EpochExpired` and missing required auth tokens with `InvalidMac`):
1. Runs `ML-KEM-768::Encaps(alice_mlkem768_ek) -> (pq_ss, pq_ct)` and generates an **Elligator2-encodable** ephemeral Curve25519 keypair (`crates/anonmail-crypto/src/elligator2.rs`, pure constant-time `GF(2^255 - 19)` arithmetic with 8-torsion cofactor blinding, random branch bit, and 2 random high bits producing a uniform 32-byte representative `bob_x25519_rep` indistinguishable from `OsRng`). Performs `checked_x25519(bob_eph_sec, alice_x25519_pub) -> dh_ss`, immediately zeroizes `bob_eph_sec`, and generates a separate initial ratchet keypair `(my_dh_sec, my_dh_pub)`.
2. Derives full-transcript hybrid keys binding both public keys, `bob_x25519_rep`, `BLAKE3(alice_mlkem768_ek)`, `BLAKE3(pq_ct)`, `dh_ss`, `pq_ss`, `intro_seed`, `bob_next_dh_pub`, `expires_epoch`, `requires_auth_token`, and `handshake_epoch`:
   - `intro_inner_key = BLAKE3("nmep-v1-intro-inner-key-v2", pq_ss || dh_ss || alice_pub || bob_pub || bob_rep || ek_hash || ct_hash || intro_seed || bundle_flags || le_u64(epoch))`
   - `intro_inner_aad = BLAKE3("nmep-v1-intro-inner-aad-v2", alice_pub || bob_pub || bob_rep || ek_hash || ct_hash || intro_seed || bundle_flags || le_u64(epoch))`
   - `root_key = BLAKE3("nmep-v1-root-v2", alice_pub || bob_pub || bob_rep || ek_hash || ct_hash || dh_ss || pq_ss || intro_seed || bob_next_dh_pub || bundle_flags || le_u64(epoch))`
   - `root_a2b = BLAKE3("nmep-v1-dir-root-a2b-v2", root_key)`, `root_b2a = BLAKE3("nmep-v1-dir-root-b2a-v2", root_key)`
   - `safety_hash = BLAKE3("nmep-v1-safety-number-v2", root_key || epoch)`
3. Builds a 4096-byte Intro PURB:
   - `nonce [24B]`: random XNonce
   - Masked outer header `[1120B]`: `(bob_x25519_rep [32B] || pq_ct [1088B])` XORed with `BLAKE3_XOF("nmep-v1-intro-outer-mask-v2", outer_mask_key || nonce)`, where `outer_mask_key = BLAKE3("nmep-v1-intro-outer-mask-key-v2", intro_seed || epoch)`. Because `bob_x25519_rep` is a uniform Elligator2 representative rather than a raw clamped Curve25519 u-coordinate, unmasking with a public Clearnet Beacon `intro_seed` yields zero statistical distinguishability from random empty-slot padding.
   - Inner AEAD ciphertext `[2936B]` + Poly1305 tag `[16B]` encrypted under `(intro_inner_key, nonce, intro_inner_aad)`: encodes `INTRO_INNER_TAG_V2 = 0xA2`, `handshake_epoch [8B]`, `bob_next_dh_pub [32B]`, `invite_auth_tag [32B]` (keyed BLAKE3 with `b"nmep-v1-invite-auth-v2"`), `alias_len [1B]`, sanitized `sender_alias` (`<= 32B`), and CSPRNG tail padding. Because inner metadata is AEAD-encrypted under `(dh_ss, pq_ss)`, third parties knowing the public `intro_seed` cannot decrypt `sender_alias`, `bob_next_dh_pub`, or tamper with the intro.
4. Derives an 8-slot epoch intro bucket (`INTRO_BUCKET_SIZE = 8`) via unbiased rejection sampling from `BLAKE3_XOF("nmep-v1-intro-slot-v2", intro_seed || epoch)` and randomly selects two distinct slots inside the bucket. Replay deduplication tracks `BLAKE3("nmep-v1-intro-replay-id-v2", unmasked_outer_header)` only after inner AEAD verification succeeds.

### 6.2 Forward-Secure GGM Epoch Tree, Root-Key DH & PQ Ratcheting, and Skipped Keys

Each directional chain replaces linear iteration with an exponential-block 64-level forward-secure binary **GGM Epoch Tree** (`EpochKeyTree`, `GGM_BLOCK0_DEPTH = 10`, `GGM_MAX_BLOCK = 54`, with `exhausted` flag preventing replay at `u64::MAX`) seeded from `BLAKE3("nmep-v1-dir-chain-seed-v2", dir_root)`:
- Spine expansion: `BLAKE3_XOF("nmep-v1-ggm-spine-v2", spine_seed || block_idx) -> (tree_root, next_spine)`
- Binary split: `BLAKE3_XOF("nmep-v1-ggm-split-v2", seed || block_idx || rel_depth || prefix) -> (left, right)`
- Leaf epoch secret: `epoch_secret_e = BLAKE3("nmep-v1-ggm-leaf-v2", leaf_seed || le_u64(e))`

Advancing to any future epoch `e <= u64::MAX` executes in `O(log delta)` hash operations with zero idle-gap chain-step bricking, while immediately pruning and zeroizing every subtree below the new frontier. All secret-absorbing `blake3::Hasher` and `OutputReader` instances are wrapped in `Zeroizing`.

From `epoch_secret_e`:
- Per-pair keyed slot coordinates (`pair_idx >= 0`): `pair_slot_key_e = BLAKE3("nmep-v1-pair-slot-key-v2", epoch_secret_e || le_u64(e))`, and `(slot_primary_{e,i}, slot_secondary_{e,i})` are derived via unbiased rejection sampling (`xof_uniform_below`) over `BLAKE3_XOF("nmep-v1-pair-slot-v2", pair_slot_key_e || le_u64(e) || le_u64(i))` with `slot_secondary_{e,i} != slot_primary_{e,i}`.
- `purb_key_e = BLAKE3("nmep-v1-purb-key-v2", epoch_secret_e || le_u64(e))`
- `dv_mac_key_e = BLAKE3("nmep-v1-dv-mac-key-v2", epoch_secret_e || le_u64(e))`

**True Orthogonal DH & PQ Post-Compromise Security**:
- On peer DH key rotation (blocked on out-of-order skipped packets so historical packets cannot roll back `peer_dh_pub`), `kdf_dir_dh_step` mixes `BLAKE3_XOF("nmep-v1-dir-dh-step-v2", dir_root || dh_ss || receiver_new_pub || sender_cur_pub)` directly into the directional root key and re-seeds `EpochKeyTree`, healing both payload keys and slot-hopping coordinates.
- Every `PQ_REKEY_EPOCH_INTERVAL = 128` epochs, the initiator exchanges authenticated `FLAG_PQ_RATCHET_CONTROL (0x04)` control PURBs (`MAX_PQ_REKEY_WIRE_LEN = 1280`) carrying a fresh `ML-KEM-768` `Offer` / `Accept { pq_gen, ek_hash, ct }` handshake, mixing `pq_ss` into both directional roots via `BLAKE3_XOF("nmep-v1-dir-pq-step-v2", dir_root || pq_ss || ek_hash || ct_hash || pq_gen || direction_tag)` and immediately erasing the one-time decapsulation key. `StagedPqOffer` records `offered_at_epoch` (expiring only after a full `PQ_REKEY_EPOCH_INTERVAL`), `complete_pq_rekey` verifies `ek_hash` in constant time before decapsulation, responders keep `accept_pq_offer` pure and defer `commit_pq_rekey` until `Accept` `WriteAck` succeeds, and non-clobbering `(current_pq / staged_pq) x (current_dh / staged_dh)` receive windows ensure simultaneous DH rotations and cross-flight PQ rekeys never desynchronize. Responders never initiate (enforced inside `BilateralRatchet`), and `promote_on_peer_ack` promotes staged chains only upon confirmed peer receipt.
- **Irreversible consumed-epoch forward secrecy and 128-bit fingerprints**: Consuming epoch `e` advances `recv_tree` and unreachable staged subtrees past `e` (pruning `<= e`), caches unreceived intermediate epochs within `[e - MAX_SKIP_EPOCHS, e)` (`MAX_SKIP_EPOCHS = 32`) in a bounded `skipped_recv_keys` map, and deletes consumed keys on receipt. `peek_recv_for_epoch` is purely non-mutating (`&self`). `contact_fingerprint()` and `safety_number()` display **128 bits** (`39`-char grouped hex), with `contact_fingerprint()` derived via `BLAKE3("nmep-v1-contact-fp-v3", ...)` symmetrically binding `alice_mlkem_ek_hash`, `pq_ct_hash`, and both X25519 public keys (while `contact_fingerprint_from_keys` preserves `"nmep-v1-contact-fp-v2"`).

### 6.3 Designated-Verifier Authorship Deniability

Messages carry no asymmetric signatures (Ed25519/ECDSA/ML-DSA). Integrity and bilateral authentication rely on `XChaCha20-Poly1305` (AAD `"nmep-v1-purb-aead" || le_u64(epoch)`) keyed with `purb_key_e` and a 32-byte designated-verifier MAC:

`dv_mac = BLAKE3::keyed_hash(dv_mac_key_e, version || epoch || msg_id || chunk_idx || total_chunks || flags || next_dh_pub || merkle_root || le_u64(payload_len) || payload)`.

Because Bob holds `purb_key_e` and `dv_mac_key_e` symmetrically with Alice, Bob can call non-mutating `forge_incoming_purb_as_recipient(&self, ..., next_dh_pub, use_staged_dh)` (sampling a fresh valid `X25519` public key when `next_dh_pub` is `None`) to synthesize an incoming PURB that is **indistinguishably distributed** from a genuine PURB sent by Alice.

## 7. PURB Chunking and Per-Chunk Commitment Reassembly (`purb.rs`)

Each `4096`-byte PURB (`PURB_LEN = 4096`) consists of:
- `24` bytes: random `XChaCha20` extended nonce (`PURB_NONCE_LEN`)
- `4056` bytes (`PURB_PLAINTEXT_LEN`): AEAD plaintext encoding version byte `PURB_INNER_VERSION = 0x02`, `msg_id [16B]`, `chunk_idx (u16)`, `total_chunks (u16)`, `flags (u8`: `FLAG_BURN_AFTER_READ = 0x01`, `FLAG_PQ_RATCHET_CONTROL = 0x04`), `next_dh_pub [32B]`, `merkle_root [32B]`, `dv_mac [32B]`, `payload_len (u16)`, `payload_slice` (`<= PURB_CHUNK_CAPACITY = 3936` bytes), and OS CSPRNG padding to `4056` bytes
- `16` bytes: `Poly1305` authentication tag (`PURB_TAG_LEN`)

Multi-chunk messages (`MAX_CHUNKS_PER_MSG = 1024`) compute a length-framed per-chunk commitment binding `msg_id`, `total_chunks`, `flags`, each `chunk_idx`, and each slice length:
- `leaf_i = BLAKE3("nmep-v1-msg-chunk-leaf-v2", msg_id || total_chunks || flags || chunk_idx || le_u64(len_i) || slice_i)`
- `merkle_root = BLAKE3("nmep-v1-msg-root-v2", msg_id || total_chunks || flags || leaf_0 || ... || leaf_(k-1))`

`ChunkAssembler` enforces both global (`DEFAULT_MAX_PENDING_MESSAGES = 64`, `DEFAULT_MAX_BUFFERED_BYTES = 16 MiB`, `DEFAULT_ASSEMBLY_TTL_EPOCHS = 64` anchored to immutable `first_seen_epoch`) and per-contact scope quotas (`DEFAULT_MAX_PENDING_PER_SCOPE = 8`, `DEFAULT_MAX_BUFFERED_BYTES_PER_SCOPE = 4 MiB`, charging `CHUNK_ENTRY_OVERHEAD_BYTES = 64` per buffered chunk), rejects reserved/conflicting PURB `flags` (`ALLOWED_PURB_FLAGS_MASK = 0x05`, forbidding `0x01 | 0x04`) and 0-byte multi-chunk pieces before eviction, enforces uniform `flags`, `total_chunks`, and `merkle_root` across chunks, and verifies the recomputed commitment in constant time.

## 8. Headerless Dual-Passphrase Deniable Vault (`anonmail-vault`, v3)

A vault file (`VAULT_FORMAT_VERSION = 3`) has fixed size `64 + 2 * N * 4096` bytes (`8,388,672` bytes = `8 MiB + 64 B` default when `N = DEFAULT_BLOCKS_PER_PARTITION = 1024`, `MIN_BLOCKS_PER_PARTITION = 32`, `MAX_BLOCKS_PER_PARTITION = 262_144`, Unix permissions `0o600` in `0o700` parent directories, opened with `O_NOFOLLOW`, `create_new(true)` on init, `0o077 == 0` permission check, parent-directory `fsync`, and exclusive non-blocking OS file lock `File::try_lock()` returning `VaultError::Locked` on contention):

- Bytes `[0..64]`: two 32-byte CSPRNG salts (`salt_outer`, `salt_inner`).
- **KDF (`KdfPreset::Production`)**: `Argon2id` v0x13 with `m = 131_072 KiB` (`128 MiB`), `t = 3` iterations, `p = 4` lanes, 32-byte output, using salt suffixes `"nmep-v2-vault-outer"` and `"nmep-v2-vault-inner"`, enforcing `MIN_PASSPHRASE_LEN = 12` (`VaultError::WeakPassphrase`), and executing via `Argon2::hash_password_into_with_memory` backed by `Zeroizing<Vec<argon2::Block>>` so all 128 MiB working memory is wiped on return or error. `KdfPreset::FastTest` (`1024 KiB`, `t = 1`, `p = 1`) is restricted to `cfg!(all(debug_assertions, any(test, feature = "fast-test-kdf")))` and rejected (`WeakKdfDisallowed`) in release binaries even under `--all-features`.
- **Equalized open timing**: `DeniableVault::open` unconditionally executes BOTH Argon2id derivations and probes all 4 derived root candidate blocks for both partitions, eliminating the 2x Outer vs. Inner unlock timing oracle. `try_load_partition` loads strictly the highest authenticated `commit_gen` root without silent fallback to older generations (`VaultError::IntegrityFailure` on corrupted newest index).
- **Secret permuted shared block pool (single-snapshot scope)**: `init` (and `init_single_partition`, indistinguishable on disk) derives disjoint secret root blocks across both halves (`b"nmep-v2-root-candidates"`) and a random `layout_seed` partitioning each half via Fisher-Yates BLAKE3 XOF permutation (`b"nmep-v2-pool-perm"`), with `COVER_BLOCKS_PER_HALF = 2` cover re-encryptions on mutation. This delivers uniform single-snapshot plausible deniability (`~7.99998 bits/byte`); as noted in Section 2.2, multi-snapshot differential forensics remains outside the single-snapshot boundary.
- **A/B atomic double-buffered roots, crash-safe burn, and full AAD**: Root blocks (`b"NMEPV2RT"`), up to `INDEX_SLOTS = 16` index blocks (`b"NMEPV2IX"`, authenticated by `b"nmep-v2-index-mac"`), and data blocks (`b"NMEPV2DB"`) bind `partition_salt`, `partition_tag`, `total_blocks`, `physical_block`, `commit_gen`, and message/chunk identifiers into XChaCha20-Poly1305 AAD. Index v3 tracks `beacons: Vec<HandleBeaconRecord>` (capped at `MAX_STORED_BEACONS = 2`), `pending_shred_blocks: Vec<u32>`, and strictly monotonic `next_imap_uid: u32` (with duplicate `msg_id` rejected via `VaultError::DuplicateMessageId`). `burn_message` and `sweep_expired` (batched into 1 atomic commit) shred message data blocks + `sync_all()` *before* publishing the new root, shred `partner_root` strictly last, and `open()` deterministically resumes any interrupted shreds before returning (clean normal opens perform zero disk writes). Index-growing commits enforce a strict post-commit burn free-block reserve so burn/sweep can never deadlock with `VaultFull`; contact mutations execute transactionally via `update_contacts` / `try_update_contacts`.
- **Per-message ephemeral keys, burn suppression, and drop zeroization**: Each message derives its block cipher key via `b"nmep-v2-msg-data-key"` from `master_key || msg_key || msg_id`, suppresses both `snippet` and `subject_preview` when `burn_after_read == true`, redacts `VaultMessageMeta`/`VaultContact`/`VaultAttachment` `Debug` output, and zeroizes all in-memory keys, `pool_blocks`, `active_index_blocks`, root indices, and `blake3` hashers on drop.

## 9. Authenticated Wire Transport, Airlock, and Clearnet Gateway

### 9.1 Noise-NK and Noise-KK Wire Transport (`wire.rs`)

- **Client-to-Quorum (`Noise-NK`)**: Clients pin every peer's static X25519 public key (`host:port#pk=<base64url>` or `https://.../nmep/v1/quorum?pk=<base64url>`). Handshake messages are 80 bytes each direction (`eph_pub [32B] || salt [16B] || tag/confirm [32B]`, prologue `"nmep-v1-noise-nk-25519-xchachapoly-blake3"`), binding `es` and `ee` (both via `checked_x25519`) into directional keys (`"nmep-v1-wire-i2r"`, `"nmep-v1-wire-r2i"`), client tag (`"nmep-v1-nk-client-tag"`), and server confirmation (`"nmep-v1-nk-server-confirm"`).
- **Inter-Peer Sealing (`Noise-KK`)**: Mutually authenticates pinned static keys (`ss, es, se, ee`, prologue `"nmep-v1-noise-kk-25519-xchachapoly-blake3"`, domains `"nmep-v1-kk-init-tag"`, `"nmep-v1-kk-resp-confirm"`) on the isolated `seal_listener` port.
- **Frame AAD, Slowloris deadlines, & overflow protection**: Every frame binds `(direction_byte || seq_u64 || ct_len_u32)` into `XChaCha20-Poly1305` AAD, reads incrementally under wall-clock `timeout_at` deadlines (`DEFAULT_WIRE_TIMEOUT = 15 s`, scaling via `quorum_seal_io_timeout(domain_bits)` for large slabs) to prevent upfront length-header OOM and Slowloris pinning, rejects conflicting `?pk=`/`#pk=` hints, zeroizes all `NoiseStream` keys and BLAKE3 hashers, and fails closed on `u64::MAX` sequence exhaustion.
- **SOCKS5 IPv6 & Tor stream isolation**: Supports IPv4 (`ATYP=0x01`), domain (`0x03`), and IPv6 (`0x04`), fails closed on `.onion` hosts when `socks5_proxy` is unset (preventing DNS leaks), and uses RFC 1929 per-purpose/per-peer randomized credentials (`nmep-<purpose>-<pair_idx>-<peer_bit>` and `nmep-beacon-*`) for Tor `IsolateSOCKSAuth`.

### 9.2 Opt-In Authenticated Loopback Airlock (`anonmail-airlock`)

- **Opt-in loopback sockets**: SMTP (`--smtp 127.0.0.1:2525`) and IMAP (`--imap 127.0.0.1:1143`) are disabled by default, require `ensure_loopback`, enforce `MIN_AUTH_TOKEN_LEN = 16` (generating 64-byte per-session `SMTP Token` and `IMAP Token` credentials paired with username `anonmail`, inspectable via `anonmail airlock-creds` or Desktop `Network & Airlock`), cap concurrency (`16`), enforce pre-auth deadlines and `60 s` idle timeouts without letting `NOOP`/`EHLO` reset auth-failure counters, propagate shutdown cleanly into active client handlers via `JoinSet`, survive transient `accept()` errors, zeroize raw auth/`DATA` buffers, and immediately disconnect HTTP method/header prefixes (`GET`, `POST`, `OPTIONS`, `HOST:`, etc.) to block cross-origin browser protocol smuggling.
- **Strict sanitization & IMAP/SMTP protocol hardening**: Strips trace headers, timezones, active attachments (`pub fn is_active_attachment` blocking BOM/UTF-16/XML/HTML/`multipart/digest` bypasses and active MIME/extensions), and HTML containers in `O(N)` time; enforces strict JPEG marker allowlists across all scans while dropping `APP0..APP15`/`COM`/post-EOI bytes; enforces strict PNG chunk allowlists (`IHDR`, `PLTE`, `tRNS`, `IDAT`, `IEND`) with duplicate/pixel-bomb rejection and IEEE CRC32 validation; preserves raw `8BITMIME` bytes under strict RFC 5321 `\r\n.\r\n` SMTP `DATA` termination (blocking bare-LF smuggling); restricts IMAP `SELECT`/`EXAMINE`/`STATUS`/`LIST` strictly to `INBOX` (`NO [TRYCREATE]` for other folders, backed by Inbox-only `VaultImapAdapter` with monotonic `meta.imap_uid` and truthful `X-AnonMail-Sanitized: true|false`); maintains stable session sequence numbers with `* <seq> EXPUNGE`; and re-runs `SanitizedEnvelope::validate_and_sanitize_inbound` on all received messages.

### 9.3 Clearnet Discovery, Rotating Beacons, Web Drop, and HTTP Quorum (`clearnet.rs`)

- **Default bind**: `DEFAULT_CLEARNET_HTTP_BIND = "127.0.0.1:8080"`.
- **Authenticated Rotating Clearnet Beacons (`GET /.well-known/nmep/<handle>`)**: Rotates active beacon keypairs every `DEFAULT_BEACON_ROTATION_EPOCHS = 240` epochs (keeping at most `MAX_STORED_BEACONS = 2` with `BEACON_GRACE_EPOCHS = 8` previous-beacon grace polling, exposing 128-bit `pq_fingerprint` and `expires_epoch`, and binding `handle`, `email_alias`, `public_url`, `expires_epoch`, and `invite_uri` via `beacon_binding` under `"nmep-v1-clearnet-beacon-v2"`). `fetch_clearnet_beacon_verified` enforces HTTPS on non-loopback targets, validates all fields/bindings/expiry, and routes over Tor `IsolateSOCKSAuth` (`nmep-beacon-*`) when SOCKS5 is configured. Unsolicited clearnet senders land in a bounded quarantine (`MAX_QUARANTINED_INTROS = 32`); approving via `anonmail approve-intro` (or Desktop UI) commits the contact before clearing quarantine and performs bounded retroactive epoch scanning so initial messages are not lost.
- **Strict-CSP Constant-Rate Web Drop (`GET /u/<handle>`, `POST /u/<handle>/drop`)**: Enforces `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` (serving stylesheet/script as static same-origin assets with zero `'unsafe-inline'`, `Secure` cookie flag on HTTPS, and security headers on `GET /` redirects), applies sliding-window rate limits (`8/min` per bucket, `32/min` global, pruning stale buckets) before verifying single-use BLAKE3 CSRF tokens (`b"nmep-v1-webdrop-csrf"`, 1-hour TTL), sanitizes form inputs through `SanitizedEnvelope`, and drains queued web drops (`MAX_DROP_QUEUE_ITEMS = 32`, `MAX_WEB_DROP_CHUNKS = 4`) through a constant-rate epoch ticker emitting idle chaff (`tick_constant_rate_drop`) with randomized pair/peer order and `"write"` Tor stream isolation.
- **Pinned Authenticated HTTP Quorum (`POST /nmep/v1/quorum`)**: Unauthenticated HTTP `GET` key discovery and `401` silent key swaps are removed. Clients pin `?pk=<base64url>` static keys, send `c_pub [32B] || timestamp_secs [8B] || nonce [16B] || ct_len [4B] || AEAD(padded_frame)` over TLS 1.3-only `rustls` (path-only AAD, strict RFC 9112 parsing, wall-clock deadlines), with `120 s` timestamp window and server-FIFO bounded replay cache (`4096` entries keyed by `"nmep-v1-http-replay-tag"`). Note that single-shot HTTP quorum relies on classical TLS 1.3 + server static X25519 keys (lacking native Noise-NK server-ephemeral forward secrecy against static-key seizure). Outbound HTTP clients enforce SSRF IP/hostname blocking (covering `0.0.0.0/8`, `::/96`, `::ffff:*`, SIIT `::ffff:0:0:0/96`, RFC 1918, NAT64, link-local, non-decimal IPv4 literals, and internal hostnames on both direct and SOCKS5 paths) and CRLF header rejection.

### 9.4 CLI, TUI, and Desktop Security Surfaces

- **Safe secret input**: CLI never accepts raw passphrases in argv or weak test KDF flags in non-test builds, and supports non-argv secret inputs (`--uri-file`/`--uri-stdin`, `--auth-token-file`/`--auth-token-stdin`/`ANONMAIL_AUTH_TOKEN`/TTY prompt, `--subject-stdin`, `--body-file`/`--body-stdin`, `O_NOFOLLOW` + `0o600` + UID + size-capped reads, safe `--save-attachments` export). Operators supply passphrases via cross-platform echo-off TTY prompt, `0o600` files (`--passphrase-file`, `--outer-pass-file`, `--inner-pass-file`), `--passphrase-stdin`, or environment variables (`ANONMAIL_PASSPHRASE`, `ANONMAIL_OUTER_PASSPHRASE`, `ANONMAIL_INNER_PASSPHRASE`).
- **Partition-neutral UI**: CLI, TUI, and Desktop display `"Unlocked Vault"` and `"Lock Vault"` without revealing Outer vs. Inner partition identity.
- **Control socket, desktop parity, & bridge isolation**: On Unix (Linux and macOS), `--control-file` binds an owner-only `0o600` Unix domain socket (`unix://<ctl_stem>.sock`, falling back to a `0o700` `/tmp/nmep-ctl-<uid>/c-<hash>.sock` directory near `SUN_LEN`) recorded inside the `0o600` (`O_NOFOLLOW`) `.ctl` token file with `8 MiB` control-line limit and compact base64 attachment encoding; `--control-bind` provides the loopback TCP fallback on Windows or when no control file path is supplied. TUI filters `KeyEventKind::Press` only, enforces an unconditional burn-on-read confirmation modal (`Enter`) regardless of `meta.read`, and installs an RAII terminal cleanup guard. Desktop sets `PR_SET_DUMPABLE = 0` / `RLIMIT_CORE = 0`, locks and zeroizes the vault immediately on `LockVault`/`SIGINT`/`SIGTERM`, maintains full PQ rekeying, post-transmit commits, store-before-consume, and `socks5_proxy` unlock parity, enforces least-privilege Tauri capabilities and strict CSP, requires click-to-preview on sanitized image attachments, displays a non-dismissible collocated quorum warning, and protects `--headless-bridge` with a per-launch bearer token (`--bridge-token-file` `0o600` with `O_NOFOLLOW`/UID checks; browser sessions bootstrap via `/#token=<bearer>`, prioritizing `#token=` over cached tokens, saving into `sessionStorage`, and scrubbing the URL hash via `history.replaceState`).

## 10. Complete Normative KDF and Domain Separator Registry

Every production `blake3::Hasher::new_derive_key(...)` context string (47 unique domains) and keyed/salt/AAD domain across `crates/` is listed below:

| Domain String | Crate / File | Purpose |
|---|---|---|
| `"nmep-v1-bgi16-tree"` | `anonmail-crypto/src/vdpf.rs` | Salted BGI16 tree PRG (`salt \|\| level \|\| prefix \|\| 16B seed` -> `34B` child seeds + control bits) |
| `"nmep-v1-bgi16-payload"` | `anonmail-crypto/src/vdpf.rs` | Salted BGI16 leaf payload PRG (`salt \|\| leaf_idx \|\| 16B seed` -> `4096B` pad) |
| `"nmep-v1-vdpf-leaf-v2"` | `anonmail-crypto/src/vdpf.rs` | 512-bit (`64B`) salted leaf verification tag `H_leaf(salt, x, t_bit, seed)` |
| `"nmep-v1-vdpf-cw-v2"` | `anonmail-crypto/src/vdpf.rs` | Salted correction-word and `verify_cs` commitment digest |
| `"nmep-v1-vdpf-pi-v2"` | `anonmail-crypto/src/vdpf.rs` | Aggregate leaf proof digest `pi` across all `M` leaves |
| `"nmep-v1-msg-root-v2"` | `anonmail-crypto/src/purb.rs` | Top-level length-framed multi-chunk message commitment |
| `"nmep-v1-msg-chunk-leaf-v2"` | `anonmail-crypto/src/purb.rs` | Per-chunk leaf hash binding `msg_id`, `flags`, `chunk_idx`, `len` |
| `"nmep-v1-ggm-spine-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Forward-secure GGM exponential-block spine advancement |
| `"nmep-v1-ggm-split-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | GGM binary subtree node split `(left, right)` |
| `"nmep-v1-ggm-leaf-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch secret derivation at GGM leaf |
| `"nmep-v1-pair-slot-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch keyed multi-pair slot root derived from `epoch_secret` |
| `"nmep-v1-pair-slot-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Keyed unbiased `(slot_primary, slot_secondary)` XOF stream per Quorum Pair `i >= 0` |
| `"nmep-v1-intro-slot-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | 8-slot intro bucket coordinate XOF stream |
| `"nmep-v1-intro-outer-mask-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch outer intro header mask key from `(intro_seed, epoch)` |
| `"nmep-v1-intro-outer-mask-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | XOF keystream masking `(bob_x25519_rep \|\| pq_ct)` |
| `"nmep-v1-intro-replay-id-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Replay deduplication ID over unmasked intro outer header |
| `"nmep-v1-intro-inner-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Inner intro AEAD key derived from hybrid `(pq_ss, dh_ss)` + transcript |
| `"nmep-v1-intro-inner-aad-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Inner intro AEAD associated data over public transcript |
| `"nmep-v1-root-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Bilateral root key from full hybrid handshake transcript |
| `"nmep-v1-dir-root-a2b-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Initial initiator-to-responder directional root key |
| `"nmep-v1-dir-root-b2a-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Initial responder-to-initiator directional root key |
| `"nmep-v1-dir-chain-seed-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Initial GGM epoch tree seed from directional root |
| `"nmep-v1-dir-dh-step-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | X25519 DH ratchet step updating directional root + GGM seed |
| `"nmep-v1-dir-pq-step-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Periodic ML-KEM-768 PQ rekey step updating directional root + GGM seed |
| `"nmep-v1-safety-number-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | 128-bit bilateral session safety number digest |
| `"nmep-v1-purb-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch PURB `XChaCha20-Poly1305` key |
| `"nmep-v1-dv-mac-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch designated-verifier `BLAKE3` keyed MAC key |
| `"nmep-v1-contact-fp-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | 128-bit symmetric key-only contact fingerprint helper |
| `"nmep-v1-contact-fp-v3"` | `anonmail-crypto/src/pq_ratchet.rs` | 128-bit symmetric ML-KEM + X25519 transcript-bound contact fingerprint |
| `"nmep-v1-nk-client-tag"` | `anonmail-daemon/src/wire.rs` | Noise-NK client authentication tag over pinned server key + `es` |
| `"nmep-v1-nk-server-confirm"` | `anonmail-daemon/src/wire.rs` | Noise-NK server handshake confirmation tag |
| `"nmep-v1-kk-init-tag"` | `anonmail-daemon/src/wire.rs` | Noise-KK mutual initiator authentication tag (`ss, es`) |
| `"nmep-v1-kk-resp-confirm"` | `anonmail-daemon/src/wire.rs` | Noise-KK mutual responder confirmation tag (`ss, es, se, ee`) |
| `"nmep-v1-wire-i2r"` | `anonmail-daemon/src/wire.rs` | Noise-NK/KK initiator-to-responder stream cipher key |
| `"nmep-v1-wire-r2i"` | `anonmail-daemon/src/wire.rs` | Noise-NK/KK responder-to-initiator stream cipher key |
| `"nmep-v1-seal-writeset-v2"` | `anonmail-daemon/src/quorum_server.rs` | Round 1 hiding commitment to sorted pending write proofs |
| `"nmep-v1-seal-fill-commit-v2"` | `anonmail-daemon/src/quorum_server.rs` | Round 1 hiding commitment to peer `fill_seed` |
| `"nmep-v1-seal-accum-commit-v2"` | `anonmail-daemon/src/quorum_server.rs` | Round 2 unconditional hiding commitment to post-intersection accumulator slab |
| `"nmep-v1-seal-cover-mask-v2"` | `anonmail-daemon/src/quorum_server.rs` | Joint baseline cover mask XORed over exchanged accumulators |
| `"nmep-v1-empty-pad-v2"` | `anonmail-daemon/src/quorum_server.rs` | Deterministic CSPRNG-equivalent pad for empty sealed slots |
| `"nmep-v1-sealed-slab-hash-v2"` | `anonmail-daemon/src/quorum_server.rs` | Final sealed slab integrity commitment verified in `SealFinalize` |
| `"nmep-v1-clearnet-beacon-v2"` | `anonmail-daemon/src/clearnet.rs` | Clearnet Beacon `beacon_binding` digest over handle, alias, URL, expiry, and invite URI |
| `"nmep-v1-http-req-v2"` | `anonmail-daemon/src/clearnet.rs` | Single-shot HTTP quorum request encryption key |
| `"nmep-v1-http-resp-v2"` | `anonmail-daemon/src/clearnet.rs` | Single-shot HTTP quorum response encryption key |
| `"nmep-v1-http-aead-aad"` | `anonmail-daemon/src/clearnet.rs` | Single-shot HTTP quorum AEAD associated data |
| `"nmep-v1-http-replay-tag"` | `anonmail-daemon/src/clearnet.rs` | Replay-cache identifier over `(c_pub, timestamp, nonce)` |
| `"nmep-v1-pending-intro-fp-v2"` | `anonmail-desktop/src/runtime.rs` | 128-bit display fingerprint for pending outbound contacts |

Additional non-`new_derive_key` protocol domain strings:
- PURB AEAD AAD prefix (`purb.rs`): `b"nmep-v1-purb-aead"`
- Authenticated invite MAC context (`pq_ratchet.rs`): `b"nmep-v1-invite-auth-v2"`
- Noise transport prologues (`wire.rs`): `b"nmep-v1-noise-nk-25519-xchachapoly-blake3"`, `b"nmep-v1-noise-kk-25519-xchachapoly-blake3"`
- Web Drop CSRF MAC context (`clearnet.rs`): `b"nmep-v1-webdrop-csrf"`
- Vault Argon2id salt suffixes and keyed subkeys (`anonmail-vault/src/lib.rs`): `"nmep-v2-vault-outer"`, `"nmep-v2-vault-inner"`, `b"nmep-v2-root-key"`, `b"nmep-v2-index-key"`, `b"nmep-v2-index-mac"`, `b"nmep-v2-msg-data-key"`, `b"nmep-v2-root-candidates"`, `b"nmep-v2-pool-perm"`, plus AAD magic prefixes `b"NMEPV2RT"`, `b"NMEPV2IX"`, `b"NMEPV2DB"`.
