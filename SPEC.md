# NMEP/1: Null-Mailbox Epoch Protocol Specification (v1)

## 1. Scope and Problem Statement

Conventional email protocols (SMTP, IMAP, POP3) and existing end-to-end encrypted overlays (OpenPGP, S/MIME, DIME, hosted encrypted webmail) rely on persistent network addresses (`local@domain`), server-maintained account tables, and visible message sizes or delivery spikes. Even when message bodies are encrypted, a subpoena served on a mail provider or relay operator, or passive traffic analysis on the wire, reveals the social graph, send and receive cadence, account existence, and third-party cryptographic proof of authorship.

NMEP/1 (Null-Mailbox Epoch Protocol v1) replaces mailboxes, routing headers, and public digital signatures with five coordinated mechanisms hosted inside a local client daemon and volatile peer quorums:

1. Constant-rate Verifiable Distributed Point Function (VDPF) blind writes with zero-vector chaff into page-aligned, page-locked (`mlock`) volatile RAM matrices, guarded by 512-bit `verify_cs` proofs and 2-phase commit-then-reveal sealing.
2. Information-theoretic 2-server XOR Private Information Retrieval (PIR) reads scheduled at a fixed `pir_batches_per_epoch` rate across independent Quorum Pairs using N-of-N XOR secret sharing.
3. Hybrid post-quantum bilateral rendezvous ratchets (`X25519 + ML-KEM-768`) with full-transcript key derivation, inner-AEAD oblivious introductions across 8-slot buckets, 64-level forward-secure binary GGM epoch trees, root-key DH and periodic ML-KEM-768 rekeying, and designated-verifier symmetric MACs.
4. Headerless dual-passphrase encrypted block storage (`Argon2id` at `131_072 KiB`, `t = 3`, `p = 4` + `XChaCha20-Poly1305`) using a secret permuted shared block pool, A/B double-buffered root/index commits, cover-block re-encryption, per-message ephemeral keys, and CSPRNG block erasure on read or burn.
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
- **Quorum collusion**: 2-server VDPF write privacy and 2-server XOR-PIR read privacy hold as long as at least one peer in a given Quorum Pair does not share raw per-client secret shares or PIR masks with its partner during the active epoch window. When a client configures `k >= 2` independent Quorum Pairs, NMEP/1 splits every 4096-byte PURB into N-of-N uniform XOR shares (`split_purb_xor_shares`), raising the live collusion threshold to all `2k`-of-`2k` peers simultaneously; even then, colluding peers cannot decrypt the hybrid post-quantum PURB payload or link epoch `t` to epoch `t + 1`. Running `anonmail host` without `--quorum-pair` spawns an embedded collocated pair for local testing and surfaces a non-dismissible collocated-quorum warning.
- **Daemon uptime visibility**: Constant-rate epoch traffic hides send versus idle timing while the daemon is running. Turning a daemon off creates coarse online/offline uptime telemetry unless run continuously.
- **Physical storage media**: Single-snapshot forensics against a locked `DeniableVault` observes uniform CSPRNG entropy (`~7.99998 bits/byte`), and shared-pool block permutation plus cover-block re-encryption removes half-of-file mutation leakage. Nevertheless, Copy-on-Write (CoW) filesystems (APFS, ZFS, Btrfs), OS snapshots (Time Machine), SSD Flash Translation Layer (FTL) wear-leveling, and multi-snapshot differential inspection remain hardware-level limitations outside userspace file control.
- **Offline vs. online deniability boundary**: `BilateralRatchet::forge_incoming_purb_as_recipient` establishes offline transcript deniability for pairwise messages because both parties share every symmetric PURB and `dv_mac` key. Conversely, an online active adversary collaborating with a recipient during a live rotating Clearnet Beacon introduction can witness real-time ML-KEM-768 encapsulation against a challenge beacon; offline deniability does not protect against online live-memory collusion or non-cryptographic stylometry.

## 3. Epoch Slab Geometry and Volatile Memory Discipline

- **Slot Size (`PURB_LEN`)**: `4096` bytes (`24`-byte random XNonce + `4056`-byte inner plaintext + `16`-byte Poly1305 authentication tag).
- **Domain Depth (`DEFAULT_DOMAIN_BITS`..`MAX_DOMAIN_BITS`)**: Valid range `3..=14`, default `DEFAULT_DOMAIN_BITS = 10` (`DEFAULT_NUM_SLOTS = 1024` slots per epoch slab, `4 MiB` per sealed epoch).
- **Retention Window (`--retention`)**: Default `32` most recent sealed epochs held strictly in volatile RAM (`128 MiB` maximum sealed slab state at `d = 10`; configured via `QuorumPeerServer::bind` `retention_epochs`, default CLI `--retention 32`).
- **Page-Aligned Memory Locking (`LockedEpochSlab`)**: Allocates dedicated anonymous page-aligned mappings via `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` on Unix (or `VirtualAlloc` on Windows) so allocations never share heap pages with unrelated data. Applies `madvise(MADV_DONTDUMP)` (Linux) or `madvise(MADV_NOCORE)` (BSD) unconditionally even when `RLIMIT_MEMLOCK` blocks `mlock`, locks physical pages via `libc::mlock` / `VirtualLock` (`new_strict` fails closed if locking fails), and overwrites the full `alloc_len` via `zeroize` before `munlock` and `munmap` on drop.

## 4. Verifiable Distributed Point Function (BGI16 + 512-bit `verify_cs`)

Let `M = 2^d` be the slab slot count (`d in 3..=14`, default `d = 10`), `alpha in [0, M)` be a target slot index, and `beta in {0,1}^(8 * 4096)` be a 4096-byte PURB share (or `[0u8; 4096]` for idle chaff).

### 4.1 Primitives (`crates/anonmail-crypto/src/vdpf.rs`)

- `G_tree(seed: [u8; 16]) -> ([u8; 16], u8, [u8; 16], u8)`: Evaluated using `blake3::Hasher::new_derive_key("nmep-v1-bgi16-tree")`, extracting 34 XOF bytes for `(seed_L, t_L & 1, seed_R, t_R & 1)`.
- `G_pay(seed: [u8; 16]) -> [u8; 4096]`: Evaluated using `blake3::Hasher::new_derive_key("nmep-v1-bgi16-payload")` as a 4096-byte XOF stream.
- `H_leaf(x: usize, t_bit: u8, seed: [u8; 16]) -> [u8; 64]`: Evaluated using `blake3::Hasher::new_derive_key("nmep-v1-vdpf-leaf-v2")` over `le_u64(x) || (t_bit & 1) || seed`, producing a 512-bit (`VDPF_VERIFY_CS_LEN = 64` bytes) XOF leaf verification tag.

Binding `t_bit` into `H_leaf` prevents identical-seed multi-slot poisoning, and widening `H_leaf` and `verify_cs` to 512 bits raises Wagner 4-XOR generalized birthday collision complexity from `2^(256/3) = 2^85.3` to `2^(512/3) = 2^170.7` (well above the `2^128` symmetric security level).

### 4.2 Share Generation (`VdpfKey::generate_write`)

1. Assign fixed canonical root control bits `root_t0 = 0` for Peer 0 and `root_t1 = 1` for Peer 1 so each relay enforces `key.root_t == peer_bit` directly.
2. Sample uniform `s_0^(0), s_0^(1) <- {0,1}^128` from `OsRng`.
3. For each level `l = 0 .. d - 1` with bit `a = (alpha >> (d - 1 - l)) & 1`, perform branchless correction-word selection:
   - Expand `(s_L^(b), t_L^(b), s_R^(b), t_R^(b)) = G_tree(s^(b))` for `b in {0, 1}`.
   - Keep branch `keep = a` and lose branch `lose = 1 - a`.
   - Set `seed_cw = s_lose^(0) ^ s_lose^(1)`.
   - Set `t_cw_left = (t_L^(0) ^ t_L^(1) ^ a ^ 1) & 1` and `t_cw_right = (t_R^(0) ^ t_R^(1) ^ a) & 1`.
   - Update each party `b`: `s^(b) = s_keep^(b) ^ (t^(b) * seed_cw)`, `t^(b) = (t_keep^(b) ^ (t^(b) & t_cw_keep)) & 1`.
4. At leaf `alpha`, compute the 64-byte zero-leakage verification seed:
   `verify_cs = H_leaf(alpha, t^(0), s^(0)) ^ H_leaf(alpha, t^(1), s^(1))`.
   If `verify_cs == [0u8; 64]`, resample root seeds and retry.
5. Compute the 4096-byte payload correction word:
   `payload_cw = G_pay(s^(0)) ^ G_pay(s^(1)) ^ beta`.

### 4.3 Canonical Validation, Serialization Size, and Chaff Invariant

`VdpfKey::validate()` rejects any key where `domain_bits` is outside `3..=14`, `tree_cws.len() != domain_bits`, `payload_cw.len() != 4096`, `root_t > 1`, any `t_cw_left > 1` or `t_cw_right > 1`, or `verify_cs == [0u8; 64]` (checked in constant time). `eval_and_prove_for_peer(peer_bit, ...)` additionally enforces `self.root_t == peer_bit`.

With 64-byte `verify_cs`, exact `postcard` serialized length of `VdpfKey` is `4181 + 18 * d` bytes:
- `d = 8`: `4325` bytes (`SubmitWrite` RPC: `4346` bytes)
- `d = 10`: `4361` bytes (`SubmitWrite` RPC: `4382` bytes)
- `d = 12`: `4397` bytes (`SubmitWrite` RPC: `4418` bytes)
- `d = 14`: `4433` bytes (`SubmitWrite` RPC: `4454` bytes)

All depths `d = 3..=14` fit inside the fixed `CLIENT_WRITE_REQ_FRAME = 4608` byte Noise frame. When a daemon has no queued chunk during epoch `t`, `generate_chaff(d)` samples uniform `alpha_rand <- [0, M)` and invokes `generate_write(alpha_rand, d, 0^4096)`, producing identical serialized length and computationally indistinguishable shares.

### 4.4 Peer Evaluation and 2-Phase Commit-Then-Reveal Epoch Seal (`quorum_server.rs`)

Upon receiving `SubmitWrite(epoch, write_id, key)` for an allowed unsealed epoch (`epoch > latest_sealed_epoch`, bounded by `MAX_PENDING_WRITES_PER_EPOCH = 256`, `MAX_PENDING_EPOCHS = 4`, `MAX_FUTURE_WRITE_EPOCHS = 4`, concurrency capped by `MAX_CONCURRENT_VDPF_EVALS = 8`):

1. Peer `b` validates `key` and evaluates `eval_and_prove_for_peer(peer_bit, delta)` inside a fresh `LockedEpochSlab`:
   - `cw_digest = BLAKE3("nmep-v1-vdpf-cw-v2", domain_bits || tree_cws || payload_cw || verify_cs)`
   - At each leaf `x = 0 .. M - 1`, `delta[x] = G_pay(s_x^(b)) ^ (t_x^(b) * payload_cw)` and `pi_tilde_x = H_leaf(x, t_x^(b), s_x^(b)) ^ (t_x^(b) * verify_cs)`
   - `pi^(b) = BLAKE3("nmep-v1-vdpf-pi-v2", pi_tilde_0 || ... || pi_tilde_(M-1))`
2. Admission inserts into `pending_writes[epoch]` strictly via `Entry::Vacant(write_id)` so duplicate `write_id` submissions cannot overwrite an existing accepted proof.

At 60% of the epoch window, Peer 0 opens a mutually authenticated **Noise-KK** connection (`NoiseStream::connect_mutual`) to Peer 1's isolated `seal_listener` and executes a 2-phase commit-then-reveal protocol (`QuorumSealMessage`):

1. **Phase A (`SealCommit` / `SealCommitResp`)**: Before seeing partner proofs, both Peer 0 and Peer 1 evaluate their full local write sets into accumulators `accum_all_0` and `accum_all_1`, sample 32-byte `fill_seed_b` and `accum_nonce_b`, and exchange hiding commitments:
   - `write_set_hash = BLAKE3("nmep-v1-seal-writeset-v2", epoch || count || sorted (write_id, pi, cw))`
   - `accum_commit = BLAKE3("nmep-v1-seal-accum-commit-v2", epoch || accum_nonce_b || accum_all_b)`
   - `fill_seed_commit = BLAKE3("nmep-v1-seal-fill-commit-v2", epoch || fill_seed_b)`
2. **Phase B (`SealExchange` / `SealExchangeResp`)**: Peer 0 and Peer 1 reveal sorted unique proof vectors, `fill_seed_b`, and `accum_nonce_b`, verifying every Phase A commitment. Both peers enforce `is_asymmetric_cherry_pick` so neither partner can unilaterally prune write sets to isolate a single victim write, and reject degenerate all-zero accumulators. Using joint `baseline = BLAKE3_XOF("nmep-v1-seal-cover-mask-v2", fill_seed_0 || fill_seed_1 || epoch || num_slots)`, Peer 1 transmits `accum_1 ^ baseline`.
3. **Phase C (`SealFinalize` / `SealFinalizeAck`)**: Peer 0 transmits `accum_0 ^ baseline` plus `sealed_slab_hash = BLAKE3("nmep-v1-sealed-slab-hash-v2", epoch || SealedSlab)`. Both peers independently form `A^(0) ^ A^(1)` and deterministically replace every constant-time all-zero slot `slot_idx` with `BLAKE3_XOF("nmep-v1-empty-pad-v2", fill_seed_0 || fill_seed_1 || epoch || slot_idx)`. Peer 1 verifies `accum_commit`, `sealed_slab_hash`, and records the slab before returning `SealFinalizeAck { accepted: true }`; Peer 0 commits its slab and clears pending writes only after receiving `SealFinalizeAck { accepted: true }`.
4. **Live Subpoena Inspection (`SubpoenaSnapshot`)**: Inspects live `state_dir` files on disk, `held_user_identifiers`, `pending_write_count`, `sealed_slabs_mlocked_count`, and latest slab Shannon entropy directly rather than returning hardcoded zeros.

## 5. Information-Theoretic 2-Server XOR-PIR and Constant-Rate Multi-Quorum Scheduling

### 5.1 Dynamic Padded PIR Framing (`crates/anonmail-crypto/src/pir.rs`)

To read slot `alpha in [0, M)` from sealed epoch `t` without disclosing `alpha`:

1. Recipient calls `PirQueryPair::generate(alpha, M)`, drawing uniform `q_0 <- {0,1}^M` (`M / 8` bytes) and setting `q_1 = q_0 ^ e_alpha`.
2. Requests always carry exactly `FIXED_PIR_BATCH_SIZE = 4` masks padded with `PirQueryPair::generate_chaff(M)`. Frame capacity scales dynamically across `domain_bits = 3..=14` via `pir_req_frame_bytes(d) = max(128 + 4 * (2^d / 8), 1024).next_multiple_of(256)`:
   - `d = 3..=10`: `1024` bytes (`mask = 128 B` at `d = 10`)
   - `d = 11`: `1280` bytes (`mask = 256 B`)
   - `d = 12`: `2304` bytes (`mask = 512 B`)
   - `d = 13`: `4352` bytes (`mask = 1024 B`)
   - `d = 14`: `8448` bytes (`mask = 2048 B`)
3. Each peer evaluates `eval_pir_mask` using branchless 64-bit word masking (`0u64.wrapping_sub(bit as u64)`) and returns `CLIENT_PIR_RESP_FRAME = 16896` bytes.
4. Recipient computes `R_0 ^ R_1 = SealedSlab^(t)[alpha]`.

### 5.2 Constant-Rate Round-Robin Scheduling and N-of-N Multi-Quorum Striping (`engine.rs`)

- **Fixed batch budget**: `DaemonEngine` emits exactly `pir_batches_per_epoch` PIR batches per Quorum Pair per epoch (default `DEFAULT_PIR_BATCHES_PER_EPOCH = 2`, polling `8` slots per epoch at `81,408 B` inner / `82,608 B` Noise-NK TCP wire = `2.75 KB/s` at `30 s`; clearnet gateway nodes configured with `--handle` / `anonmail host` automatically default to `4` batches per epoch, polling `16` slots per epoch at `153,088 B` inner / `155,088 B` TCP wire = `5.17 KB/s` at `30 s` so the 8-slot beacon intro bucket and contacts poll at constant rate), scanning at most one target epoch per tick with no catch-up burst. When active contacts and intro buckets exceed `4 * pir_batches_per_epoch` slots, a persistent round-robin cursor distributes polling smoothly across ticks without altering wire frame counts.
- **Post-transmit vault commits**: Outbound ticks derive send keys in memory, send VDPF shares to both peers in randomized peer order, and commit updated ratchet state to the vault only after both peers return `WriteAck { accepted: true }`.
- **N-of-N XOR multi-quorum secret sharing**: When `k >= 2` Quorum Pairs are configured, `split_purb_xor_shares(&purb, k)` splits every outbound 4096-byte PURB into `k` uniform additive XOR shares and writes share `i` to Quorum Pair `i` at slot `derive_pair_slot(slot_primary, slot_secondary, i, epoch, M)` (using `"nmep-v1-extra-pair-slot-v2"` for `i >= 2`). Recovering the PURB requires all `k` shares across all `k` pairs; any `k - 1` colluding pairs see only uniform random noise.

## 6. Post-Quantum Bilateral Rendezvous Ratchet and Authorship Deniability

### 6.1 Curve25519 Validation and Full-Transcript 1-RTT Oblivious Intro (`pq_ratchet.rs`)

Every X25519 operation calls `checked_x25519`, rejecting non-canonical u-coordinates (`>= 2^255 - 19` or MSB set), self-reflection (`peer == my_pub`), and low-order/non-contributory shared secrets (`!shared.was_contributory()` or all-zero).

Alice generates `PendingContactInvite` (optionally authenticated via `generate_authenticated`, issuing a 32-byte out-of-band auth token to block first-writer hijacking on private invites) and encodes `InviteBundle` as `nmep1:<base64url>` (`postcard::take_from_bytes` rejects trailing bytes and validates both `ML-KEM-768` `EncapsKey` and `X25519` public key):
`(version = 1, alice_x25519_pub [32B], alice_mlkem768_ek [1184B], intro_seed [32B], quorum_hints)`.

Bob accepts at `target_epoch` via `BilateralRatchet::accept_invite_with_options`:
1. Runs `ML-KEM-768::Encaps(alice_mlkem768_ek) -> (pq_ss, pq_ct)` and ephemeral `checked_x25519(bob_eph_sec, alice_x25519_pub) -> dh_ss`, immediately dropping `bob_eph_sec`, and generates a separate initial ratchet keypair `(my_dh_sec, my_dh_pub)`.
2. Derives full-transcript hybrid keys binding both public keys, `BLAKE3(alice_mlkem768_ek)`, `BLAKE3(pq_ct)`, `dh_ss`, `pq_ss`, `intro_seed`, `bob_next_dh_pub`, and `handshake_epoch`:
   - `intro_inner_key = BLAKE3("nmep-v1-intro-inner-key-v2", pq_ss || dh_ss || alice_pub || bob_pub || ek_hash || ct_hash || intro_seed || epoch)`
   - `intro_inner_aad = BLAKE3("nmep-v1-intro-inner-aad-v2", alice_pub || bob_pub || ek_hash || ct_hash || intro_seed || epoch)`
   - `root_key = BLAKE3("nmep-v1-root-v2", alice_pub || bob_pub || ek_hash || ct_hash || dh_ss || pq_ss || intro_seed || bob_next_dh_pub || epoch)`
   - `root_a2b = BLAKE3("nmep-v1-dir-root-a2b-v2", root_key)`, `root_b2a = BLAKE3("nmep-v1-dir-root-b2a-v2", root_key)`
   - `safety_hash = BLAKE3("nmep-v1-safety-number-v2", root_key || epoch)`
3. Builds a 4096-byte Intro PURB:
   - `nonce [24B]`: random XNonce
   - Masked outer header `[1120B]`: `(bob_x25519_pub [32B] || pq_ct [1088B])` XORed with `BLAKE3_XOF("nmep-v1-intro-outer-mask-v2", outer_mask_key || nonce)`, where `outer_mask_key = BLAKE3("nmep-v1-intro-outer-mask-key-v2", intro_seed || epoch)`
   - Inner AEAD ciphertext `[2936B]` + Poly1305 tag `[16B]` encrypted under `(intro_inner_key, nonce, intro_inner_aad)`: encodes `INTRO_INNER_TAG_V2 = 0xA2`, `handshake_epoch [8B]`, `bob_next_dh_pub [32B]`, `invite_auth_tag [32B]` (keyed BLAKE3 with `b"nmep-v1-invite-auth-v2"`), `alias_len [1B]`, sanitized `sender_alias` (`<= 32B`), and CSPRNG tail padding. Because inner metadata is AEAD-encrypted under `(dh_ss, pq_ss)`, third parties knowing the public `intro_seed` cannot decrypt `sender_alias`, `bob_next_dh_pub`, or tamper with the intro.
4. Derives an 8-slot epoch intro bucket (`INTRO_BUCKET_SIZE = 8`) via unbiased rejection sampling from `BLAKE3_XOF("nmep-v1-intro-slot-v2", intro_seed || epoch)` and randomly selects two distinct slots inside the bucket. Replay deduplication tracks `BLAKE3("nmep-v1-intro-replay-id-v2", unmasked_outer_header)`.

### 6.2 Forward-Secure GGM Epoch Tree, Root-Key DH & PQ Ratcheting, and Skipped Keys

Each directional chain replaces linear iteration with an exponential-block 64-level forward-secure binary **GGM Epoch Tree** (`EpochKeyTree`, `GGM_BLOCK0_DEPTH = 10`, `GGM_MAX_BLOCK = 54`) seeded from `BLAKE3("nmep-v1-dir-chain-seed-v2", dir_root)`:
- Spine expansion: `BLAKE3_XOF("nmep-v1-ggm-spine-v2", spine_seed || block_idx) -> (tree_root, next_spine)`
- Binary split: `BLAKE3_XOF("nmep-v1-ggm-split-v2", seed || block_idx || rel_depth || prefix) -> (left, right)`
- Leaf epoch secret: `epoch_secret_e = BLAKE3("nmep-v1-ggm-leaf-v2", leaf_seed || le_u64(e))`

Advancing to any future epoch `e <= u64::MAX` executes in `O(log delta)` hash operations with zero idle-gap chain-step bricking, while immediately pruning and zeroizing every subtree below the new frontier.

From `epoch_secret_e`:
- `(slot_primary_e, slot_secondary_e)` are derived via unbiased rejection sampling (`xof_uniform_below`) over `BLAKE3_XOF("nmep-v1-slot-coords-v2", epoch_secret_e)` with `slot_secondary_e != slot_primary_e`.
- `purb_key_e = BLAKE3("nmep-v1-purb-key-v2", epoch_secret_e || le_u64(e))`
- `dv_mac_key_e = BLAKE3("nmep-v1-dv-mac-key-v2", epoch_secret_e || le_u64(e))`

**True DH & PQ Post-Compromise Security**:
- On peer DH key rotation, `kdf_dir_dh_step` mixes `BLAKE3_XOF("nmep-v1-dir-dh-step-v2", dir_root || dh_ss || receiver_new_pub || sender_cur_pub)` directly into the directional root key and re-seeds `EpochKeyTree`, healing both payload keys and slot-hopping coordinates.
- Every `PQ_REKEY_EPOCH_INTERVAL = 128` epochs, the initiator exchanges authenticated `FLAG_PQ_RATCHET_CONTROL (0x04)` control PURBs carrying a fresh `ML-KEM-768` offer/ciphertext, mixing `pq_ss` into both directional roots via `BLAKE3_XOF("nmep-v1-dir-pq-step-v2", dir_root || pq_ss || ek_hash || ct_hash || pq_gen || direction_tag)` and immediately erasing the one-time decapsulation key. Responders never initiate (glare rule). Both sides **stage** the new send/recv chains and only promote them once a PURB sealed under the staged generation is received, so a lost Accept or offline peer cannot break the existing chain; an unanswered offer expires after one interval and is retried.
- **Irreversible consumed-epoch forward secrecy**: Consuming epoch `e` advances `recv_tree` to `e + 1` (pruning `<= e`), caches unreceived intermediate epochs within `[e - MAX_SKIP_EPOCHS, e)` (`MAX_SKIP_EPOCHS = 32`) in a bounded `skipped_recv_keys` map, and deletes consumed keys on receipt. `peek_recv_for_epoch` is purely non-mutating (`&self`), and `contact_fingerprint` sorts both initial public keys lexicographically under `BLAKE3("nmep-v1-contact-fp-v2", base_epoch || lo || hi)` so both peers observe the identical fingerprint.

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

`ChunkAssembler` bounds pending state (`DEFAULT_MAX_PENDING_MESSAGES = 64`, `DEFAULT_MAX_BUFFERED_BYTES = 16 MiB`, `DEFAULT_ASSEMBLY_TTL_EPOCHS = 64`), enforces uniform `flags`, `total_chunks`, and `merkle_root` across chunks, and verifies the recomputed commitment in constant time.

## 8. Headerless Dual-Passphrase Deniable Vault (`anonmail-vault`)

A vault file has fixed size `64 + 2 * N * 4096` bytes (`8,388,672` bytes = `8 MiB + 64 B` default when `N = DEFAULT_BLOCKS_PER_PARTITION = 1024`, `MIN_BLOCKS_PER_PARTITION = 32`, Unix permissions `0o600` in `0o700` parent directories):

- Bytes `[0..64]`: two 32-byte CSPRNG salts (`salt_outer`, `salt_inner`).
- **KDF (`KdfPreset::Production`)**: `Argon2id` v0x13 with `m = 131_072 KiB` (`128 MiB`), `t = 3` iterations, `p = 4` lanes, 32-byte output, using salt suffixes `"nmep-v2-vault-outer"` and `"nmep-v2-vault-inner"`. `KdfPreset::FastTest` (`1024 KiB`, `t = 1`, `p = 1`) is compile-time gated (`FAST_TEST_ALLOWED`) and rejected (`WeakKdfDisallowed`) in production binaries.
- **Equalized open timing**: `DeniableVault::open` unconditionally executes BOTH Argon2id derivations and probes all 4 derived root candidate blocks for both partitions, eliminating the 2x Outer vs. Inner unlock timing oracle.
- **Secret permuted shared block pool**: Instead of fixed contiguous `[0..N)` vs. `[N..2N)` halves, `init` (and `init_single_partition`, indistinguishable on disk) derives disjoint secret root blocks across both halves (`b"nmep-v2-root-candidates"`) and a random `layout_seed` partitioning each half via Fisher-Yates BLAKE3 XOF permutation (`b"nmep-v2-pool-perm"`). Every commit also re-encrypts `COVER_BLOCKS_PER_HALF = 2` cover blocks per half to blur sparse write localization.
- **A/B atomic double-buffered roots & full AAD**: Root blocks (`b"NMEPV2RT"`), up to `INDEX_SLOTS = 16` index blocks (`b"NMEPV2IX"`, authenticated by `b"nmep-v2-index-mac"`), and data blocks (`b"NMEPV2DB"`) bind `partition_salt`, `partition_tag`, `total_blocks`, `physical_block`, `commit_gen`, and message/chunk identifiers into XChaCha20-Poly1305 AAD.
- **Per-message ephemeral keys & burn suppression**: Each message derives its block cipher key via `b"nmep-v2-msg-data-key"` from `master_key || msg_key || msg_id`, suppresses `snippet` generation when `burn_after_read == true`, and shreds data blocks with `OsRng` bytes + `sync_all()` on burn or read.

## 9. Authenticated Wire Transport, Airlock, and Clearnet Gateway

### 9.1 Noise-NK and Noise-KK Wire Transport (`wire.rs`)

- **Client-to-Quorum (`Noise-NK`)**: Clients pin every peer's static X25519 public key (`host:port#pk=<base64url>` or `https://.../nmep/v1/quorum?pk=<base64url>`). Handshake messages are 80 bytes each direction (`eph_pub [32B] || salt [16B] || tag/confirm [32B]`, prologue `"nmep-v1-noise-nk-25519-xchachapoly-blake3"`), binding `es` and `ee` (both via `checked_x25519`) into directional keys (`"nmep-v1-wire-i2r"`, `"nmep-v1-wire-r2i"`), client tag (`"nmep-v1-nk-client-tag"`), and server confirmation (`"nmep-v1-nk-server-confirm"`).
- **Inter-Peer Sealing (`Noise-KK`)**: Mutually authenticates pinned static keys (`ss, es, se, ee`, prologue `"nmep-v1-noise-kk-25519-xchachapoly-blake3"`, domains `"nmep-v1-kk-init-tag"`, `"nmep-v1-kk-resp-confirm"`) on the isolated `seal_listener` port.
- **Frame AAD & overflow protection**: Every frame binds `(direction_byte || seq_u64 || ct_len_u32)` into `XChaCha20-Poly1305` AAD, reads incrementally to prevent upfront length-header OOM, enforces `DEFAULT_WIRE_TIMEOUT = 15 s`, and fails closed on `u64::MAX` sequence exhaustion.
- **SOCKS5 IPv6 & Tor stream isolation**: Supports IPv4 (`ATYP=0x01`), domain (`0x03`), and IPv6 (`0x04`), plus RFC 1929 per-purpose/per-peer randomized credentials (`nmep-<purpose>-<pair_idx>-<peer_bit>`) for Tor `IsolateSOCKSAuth`.

### 9.2 Opt-In Authenticated Loopback Airlock (`anonmail-airlock`)

- **Opt-in loopback sockets**: SMTP (`--smtp 127.0.0.1:2525`) and IMAP (`--imap 127.0.0.1:1143`) are disabled by default, require `ensure_loopback`, generate two independent per-session random authentication tokens (`SMTP Token` for `AUTH PLAIN` / `AUTH LOGIN` on SMTP, and `IMAP Token` for `LOGIN` / `AUTHENTICATE PLAIN` on IMAP, paired with username `anonmail` and inspectable via `anonmail airlock-creds` or Desktop `Network & Airlock`), cap concurrency (`16`), enforce `60 s` idle timeouts, and immediately disconnect HTTP method/header prefixes (`GET`, `POST`, `OPTIONS`, `HOST:`, etc.) to block cross-origin browser protocol smuggling.
- **Strict sanitization & inbound re-sanitization**: Strips trace headers, timezones, active attachments (`.svg`, `.html`, `.js`, etc.), and HTML containers; enforces strict JPEG marker allowlists across all scans while dropping `APP0..APP15`/`COM`/post-EOI bytes; enforces strict PNG chunk allowlists (`IHDR`, `PLTE`, `tRNS`, `IDAT`, `IEND`) with IEEE CRC32 validation (failing closed on malformed files); and re-runs `SanitizedEnvelope::validate_and_sanitize_inbound` on all received messages. IMAP `FETCH` preserves `burn_after_read` semantics and persists `\Seen` state.

### 9.3 Clearnet Discovery, Rotating Beacons, Web Drop, and HTTP Quorum (`clearnet.rs`)

- **Default bind**: `DEFAULT_CLEARNET_HTTP_BIND = "127.0.0.1:8080"`.
- **Rotating Clearnet Beacons (`GET /.well-known/nmep/<handle>`)**: Rotates active beacon keypairs every `DEFAULT_BEACON_ROTATION_EPOCHS = 240` epochs (keeping one previous beacon briefly for in-flight handshakes, exposing `expires_epoch`), and places unsolicited clearnet senders into a bounded quarantine (`MAX_QUARANTINED_INTROS = 32`) reviewed via `anonmail intros` / `approve-intro` / `reject-intro` (and Desktop UI).
- **Strict-CSP Constant-Rate Web Drop (`GET /u/<handle>`, `POST /u/<handle>/drop`)**: Enforces `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` (serving stylesheet/script as static same-origin assets with zero `'unsafe-inline'`), validates HMAC-SHA/BLAKE3 CSRF tokens (`b"nmep-v1-webdrop-csrf"`, 1-hour TTL, single-use replay cache), enforces sliding-window rate limits (`8/min` per bucket, `32/min` global), sanitizes form inputs through `SanitizedEnvelope`, and drains queued web drops (`MAX_DROP_QUEUE_ITEMS = 32`, `MAX_WEB_DROP_CHUNKS = 4`) through a constant-rate epoch ticker rather than bursting synchronous writes.
- **Pinned Authenticated HTTP Quorum (`POST /nmep/v1/quorum`)**: Unauthenticated HTTP `GET` key discovery and `401` silent key swaps are removed. Clients pin `?pk=<base64url>` static keys, send `c_pub [32B] || timestamp_secs [8B] || nonce [16B] || ct_len [4B] || AEAD(padded_frame)` over TLS 1.3-only `rustls`, with `120 s` timestamp window and bounded replay cache (`4096` entries keyed by `"nmep-v1-http-replay-tag"`). Outbound HTTP clients enforce SSRF IP blocking (rejecting link-local/metadata/private ranges unless explicitly enabled in tests) and CRLF header rejection.

### 9.4 CLI, TUI, and Desktop Security Surfaces

- **Safe passphrase input**: CLI never accepts raw passphrases in argv or weak test KDF flags in non-test builds. Operators supply passphrases via hidden TTY prompt, `0o600` files (`--passphrase-file`, `--outer-pass-file`, `--inner-pass-file`), `--passphrase-stdin`, or environment variables (`ANONMAIL_PASSPHRASE`, `ANONMAIL_OUTER_PASSPHRASE`, `ANONMAIL_INNER_PASSPHRASE`).
- **Partition-neutral UI**: CLI, TUI, and Desktop display `"Unlocked Vault"` and `"Lock Vault"` without revealing Outer vs. Inner partition identity.
- **Control socket & bridge isolation**: On Unix (Linux and macOS), `--control-file` binds an owner-only `0o600` Unix domain socket (`unix://<ctl_stem>.sock`, falling back to a `0o700` `/tmp/nmep-ctl-<uid>/c-<hash>.sock` directory near `SUN_LEN`) recorded inside the `0o600` (`O_NOFOLLOW`) `.ctl` token file; `--control-bind` provides the loopback TCP fallback on Windows or when no control file path is supplied. TUI enforces a burn-on-read confirmation modal (`Enter`) and RAII terminal cleanup guard. Desktop defaults `epoch_ms = 30_000`, restricts Tauri CSP (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'`), requires click-to-preview on sanitized image attachments, displays a non-dismissible collocated quorum warning, and protects `--headless-bridge` with a per-launch bearer token (`--bridge-token-file` `0o600`; browser sessions bootstrap via `/#token=<bearer>`, saving into `sessionStorage` and scrubbing the URL hash via `history.replaceState`).

## 10. Complete Normative KDF and Domain Separator Registry

Every production `blake3::Hasher::new_derive_key(...)` context string and keyed/salt/AAD domain across `crates/` is listed below:

| Domain String | Crate / File | Purpose |
|---|---|---|
| `"nmep-v1-bgi16-tree"` | `anonmail-crypto/src/vdpf.rs` | BGI16 tree PRG (`16B` seed -> `34B` child seeds + control bits) |
| `"nmep-v1-bgi16-payload"` | `anonmail-crypto/src/vdpf.rs` | BGI16 leaf payload PRG (`16B` seed -> `4096B` pad) |
| `"nmep-v1-vdpf-leaf-v2"` | `anonmail-crypto/src/vdpf.rs` | 512-bit (`64B`) leaf verification tag `H_leaf(x, t_bit, seed)` |
| `"nmep-v1-vdpf-cw-v2"` | `anonmail-crypto/src/vdpf.rs` | Correction-word and `verify_cs` commitment digest |
| `"nmep-v1-vdpf-pi-v2"` | `anonmail-crypto/src/vdpf.rs` | Aggregate leaf proof digest `pi` across all `M` leaves |
| `"nmep-v1-msg-root-v2"` | `anonmail-crypto/src/purb.rs` | Top-level length-framed multi-chunk message commitment |
| `"nmep-v1-msg-chunk-leaf-v2"` | `anonmail-crypto/src/purb.rs` | Per-chunk leaf hash binding `msg_id`, `flags`, `chunk_idx`, `len` |
| `"nmep-v1-ggm-spine-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Forward-secure GGM exponential-block spine advancement |
| `"nmep-v1-ggm-split-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | GGM binary subtree node split `(left, right)` |
| `"nmep-v1-ggm-leaf-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch secret derivation at GGM leaf |
| `"nmep-v1-slot-coords-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Unbiased `(slot_primary, slot_secondary)` XOF stream |
| `"nmep-v1-intro-slot-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | 8-slot intro bucket coordinate XOF stream |
| `"nmep-v1-intro-outer-mask-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch outer intro header mask key from `(intro_seed, epoch)` |
| `"nmep-v1-intro-outer-mask-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | XOF keystream masking `(bob_x25519_pub \|\| pq_ct)` |
| `"nmep-v1-intro-replay-id-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Replay deduplication ID over unmasked intro outer header |
| `"nmep-v1-intro-inner-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Inner intro AEAD key derived from hybrid `(pq_ss, dh_ss)` + transcript |
| `"nmep-v1-intro-inner-aad-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Inner intro AEAD associated data over public transcript |
| `"nmep-v1-root-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Bilateral root key from full hybrid handshake transcript |
| `"nmep-v1-dir-root-a2b-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Initial initiator-to-responder directional root key |
| `"nmep-v1-dir-root-b2a-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Initial responder-to-initiator directional root key |
| `"nmep-v1-dir-chain-seed-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Initial GGM epoch tree seed from directional root |
| `"nmep-v1-dir-dh-step-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | X25519 DH ratchet step updating directional root + GGM seed |
| `"nmep-v1-dir-pq-step-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Periodic ML-KEM-768 PQ rekey step updating directional root + GGM seed |
| `"nmep-v1-safety-number-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Bilateral session safety number digest |
| `"nmep-v1-purb-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch PURB `XChaCha20-Poly1305` key |
| `"nmep-v1-dv-mac-key-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Per-epoch designated-verifier `BLAKE3` keyed MAC key |
| `"nmep-v1-contact-fp-v2"` | `anonmail-crypto/src/pq_ratchet.rs` | Symmetric lexicographically sorted contact fingerprint |
| `"nmep-v1-nk-client-tag"` | `anonmail-daemon/src/wire.rs` | Noise-NK client authentication tag over pinned server key + `es` |
| `"nmep-v1-nk-server-confirm"` | `anonmail-daemon/src/wire.rs` | Noise-NK server handshake confirmation tag |
| `"nmep-v1-kk-init-tag"` | `anonmail-daemon/src/wire.rs` | Noise-KK mutual initiator authentication tag (`ss, es`) |
| `"nmep-v1-kk-resp-confirm"` | `anonmail-daemon/src/wire.rs` | Noise-KK mutual responder confirmation tag (`ss, es, se, ee`) |
| `"nmep-v1-wire-i2r"` | `anonmail-daemon/src/wire.rs` | Noise-NK/KK initiator-to-responder stream cipher key |
| `"nmep-v1-wire-r2i"` | `anonmail-daemon/src/wire.rs` | Noise-NK/KK responder-to-initiator stream cipher key |
| `"nmep-v1-seal-writeset-v2"` | `anonmail-daemon/src/quorum_server.rs` | Phase A hiding commitment to sorted pending write proofs |
| `"nmep-v1-seal-fill-commit-v2"` | `anonmail-daemon/src/quorum_server.rs` | Phase A hiding commitment to peer `fill_seed` |
| `"nmep-v1-seal-accum-commit-v2"` | `anonmail-daemon/src/quorum_server.rs` | Phase A hiding commitment to local accumulator slab |
| `"nmep-v1-seal-cover-mask-v2"` | `anonmail-daemon/src/quorum_server.rs` | Joint baseline cover mask XORed over exchanged accumulators |
| `"nmep-v1-empty-pad-v2"` | `anonmail-daemon/src/quorum_server.rs` | Deterministic CSPRNG-equivalent pad for empty sealed slots |
| `"nmep-v1-sealed-slab-hash-v2"` | `anonmail-daemon/src/quorum_server.rs` | Final sealed slab integrity commitment verified in `SealFinalize` |
| `"nmep-v1-extra-pair-slot-v2"` | `anonmail-daemon/src/clearnet.rs` | Deterministic slot derivation for Quorum Pair indices `>= 2` |
| `"nmep-v1-http-req-v2"` | `anonmail-daemon/src/clearnet.rs` | Single-shot HTTP quorum request encryption key |
| `"nmep-v1-http-resp-v2"` | `anonmail-daemon/src/clearnet.rs` | Single-shot HTTP quorum response encryption key |
| `"nmep-v1-http-aead-aad"` | `anonmail-daemon/src/clearnet.rs` | Single-shot HTTP quorum AEAD associated data |
| `"nmep-v1-http-replay-tag"` | `anonmail-daemon/src/clearnet.rs` | Replay-cache identifier over `(c_pub, timestamp, nonce)` |
| `"nmep-v1-pending-intro-fp"` | `anonmail-desktop/src/runtime.rs` | Display fingerprint for pending outbound contacts |

Additional non-`new_derive_key` protocol domain strings:
- PURB AEAD AAD prefix (`purb.rs`): `b"nmep-v1-purb-aead"`
- Authenticated invite MAC context (`pq_ratchet.rs`): `b"nmep-v1-invite-auth-v2"`
- Noise transport prologues (`wire.rs`): `b"nmep-v1-noise-nk-25519-xchachapoly-blake3"`, `b"nmep-v1-noise-kk-25519-xchachapoly-blake3"`
- Web Drop CSRF MAC context (`clearnet.rs`): `b"nmep-v1-webdrop-csrf"`
- Vault Argon2id salt suffixes and keyed subkeys (`anonmail-vault/src/lib.rs`): `"nmep-v2-vault-outer"`, `"nmep-v2-vault-inner"`, `b"nmep-v2-root-key"`, `b"nmep-v2-index-key"`, `b"nmep-v2-index-mac"`, `b"nmep-v2-msg-data-key"`, `b"nmep-v2-root-candidates"`, `b"nmep-v2-pool-perm"`, plus AAD magic prefixes `b"NMEPV2RT"`, `b"NMEPV2IX"`, `b"NMEPV2DB"`.
