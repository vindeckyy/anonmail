# NMEP/1: Null-Mailbox Epoch Protocol Specification (v1)

## 1. Scope and Problem Statement

Conventional email protocols (SMTP, IMAP, POP3) and existing end-to-end encrypted overlays (OpenPGP, S/MIME, DIME, hosted encrypted webmail) rely on persistent network addresses (`local@domain`), server-maintained account tables, and visible message sizes or delivery spikes. Even when message bodies are encrypted, a subpoena served on a mail provider or relay operator, or passive traffic analysis on the wire, reveals the social graph, send/receive cadence, account existence, and third-party cryptographic proof of authorship.

NMEP/1 (Null-Mailbox Epoch Protocol v1) replaces mailboxes, routing headers, and public digital signatures with five coordinated mechanisms hosted inside a local client daemon and volatile peer quorums:

1. Constant-rate Verifiable Distributed Point Function (VDPF) blind writes with zero-vector chaff into page-locked (`mlock`) volatile RAM matrices.
2. Information-theoretic 2-server XOR Private Information Retrieval (PIR) reads striped across independent Quorum Pairs.
3. Hybrid post-quantum bilateral rendezvous ratchets (`X25519 + ML-KEM-768`) with per-epoch slot hopping and designated-verifier symmetric MACs.
4. Headerless dual-passphrase encrypted block storage (`Argon2id` + `XChaCha20-Poly1305`) with CSPRNG block erasure on read or burn.
5. Localhost RFC 5322 / MIME / EXIF / PNG metadata airlock (`127.0.0.1` SMTP/IMAP) feeding headerless 4096-byte Padded Uniform Random Blobs (PURBs).

## 2. Threat Model and Honest Boundaries

### 2.1 Adversaries Considered

- **Subpoenaed Quorum Operator**: An agency compels a quorum peer operator to dump live RAM, inspect logs, or capture incoming and outgoing peer sockets during or after an epoch.
- **Global Passive Network Observer**: An observer records packet timings, byte lengths, and stream frequencies on links entering and leaving a local client node or quorum pair.
- **Compelled Local Operator**: An adversary seizes a user device and compels disclosure of a vault passphrase or inspects historical message ciphertexts to prove authorship in court.
- **Malicious Slab-Poisoning Client**: A Byzantine sender crafts malformed DPF keys attempting to corrupt multiple slots in an epoch slab simultaneously.

### 2.2 Explicit Physical and Collusion Limits

- No network or storage protocol can protect plaintext once a user's unlocked device has active kernel malware, memory-scraping rootkits, or hardware keyloggers while composing or reading mail.
- 2-server VDPF write privacy and 2-server XOR-PIR read privacy assume at least one peer in a given Quorum Pair does not actively share raw per-client secret shares with its partner during the active epoch window. If both peers in every Quorum Pair chosen by a contact pair actively collude live, they can correlate which anonymous transport circuit wrote to which ephemeral slot index, though they still cannot decrypt the post-quantum PURB payload or link epoch `t` to epoch `t + 1`. Striping chunks across multiple independent Quorum Pairs mitigates single-pair collusion.
- Constant-rate epoch traffic hides send vs. idle timing while the daemon is running. Turning a daemon off creates coarse online/offline uptime telemetry unless run continuously.

## 3. Epoch Slab Geometry and Volatile Memory Discipline

- **Slot Size (`PURB_LEN`)**: `4096` bytes (`24`-byte random XNonce + `4056`-byte inner plaintext + `16`-byte Poly1305 authentication tag).
- **Domain Depth (`DEFAULT_DOMAIN_BITS`)**: `10`, yielding `M = 2^10 = 1024` slots per epoch slab (`4 MiB` per sealed epoch).
- **Retention Window (`DEFAULT_RETENTION_EPOCHS`)**: `32` most recent sealed epochs held strictly in volatile RAM (`128 MiB` maximum slab state per quorum peer).
- **Memory Locking**: Every `LockedEpochSlab` locks its backing allocation via `libc::mlock` (and `madvise(MADV_DONTDUMP)` on Linux where supported), preventing swap-file leakage or core-dump capture, and overwrites every byte via `zeroize` before `munlock` on expiration or shutdown.

## 4. Verifiable Distributed Point Function (BGI16 + Zero-Leakage Proof)

Let `M = 2^d` be the slab slot count (`d = 10`), `alpha in [0, M)` be a target slot index, and `beta in {0,1}^(8 * 4096)` be a 4096-byte PURB (or `[0u8; 4096]` for idle chaff).

### 4.1 Primitives

- `G_tree(seed: [u8; 16]) -> ([u8; 16], u8, [u8; 16], u8)`: Evaluated using `blake3::Hasher::new_derive_key("nmep-v1-bgi16-tree")`, extracting 34 XOF bytes for `(seed_L, t_L & 1, seed_R, t_R & 1)`.
- `G_pay(seed: [u8; 16]) -> [u8; 4096]`: Evaluated using `blake3::Hasher::new_derive_key("nmep-v1-bgi16-payload")` as a 4096-byte XOF stream.
- `H_leaf(x: usize, seed: [u8; 16]) -> [u8; 32]`: Evaluated using `blake3::Hasher::new_derive_key("nmep-v1-vdpf-leaf")` over `x_le_bytes || seed`.

### 4.2 Share Generation

1. Sample uniform `s_0^(0), s_0^(1) <- {0,1}^128`, `t_0^(0) <- {0,1}`, and set `t_0^(1) = t_0^(0) ^ 1`.
2. For each level `l = 0 .. d - 1` with bit `a = (alpha >> (d - 1 - l)) & 1`:
   - Expand `(s_L^(b), t_L^(b), s_R^(b), t_R^(b)) = G_tree(s^(b))` for `b in {0, 1}`.
   - Keep branch `keep = a` and lose branch `lose = 1 - a`.
   - Set `seed_cw = s_lose^(0) ^ s_lose^(1)`.
   - Set `t_cw_L = t_L^(0) ^ t_L^(1) ^ a ^ 1` and `t_cw_R = t_R^(0) ^ t_R^(1) ^ a`.
   - Update each party `b`: `s^(b) = s_keep^(b) ^ (t^(b) * seed_cw)`, `t^(b) = t_keep^(b) ^ (t^(b) * t_cw_keep)`.
3. At leaf `alpha`, compute payload correction word:
   `payload_cw = G_pay(s^(0)) ^ G_pay(s^(1)) ^ beta`.
4. Compute the single 32-byte zero-leakage verification seed (Eurocrypt 2022 `CS` construction):
   `verify_cs = H_leaf(alpha, s^(0)) ^ H_leaf(alpha, s^(1))`.

### 4.3 Chaff Invariant

When the local daemon has no queued mail chunk during epoch tick `t`, it calls `generate_chaff(d)`, which samples a uniform random index `alpha_rand <- [0, M)` and executes the exact share generation procedure with `beta = 0^4096`. Because `s_0^(b)`, `tree_cws`, `payload_cw`, and `verify_cs` are freshly masked by pseudorandom BLAKE3 outputs, chaff writes have identical serialized length (`4337` bytes before noise framing) and computational indistinguishability from real PURB writes.

### 4.4 Peer Evaluation and Anti-Poisoning Seal

Upon receiving `VdpfKey` for epoch `t`, each peer `b in {0, 1}`:
1. Computes `cw_digest = BLAKE3("nmep-v1-vdpf-cw", domain_bits || tree_cws || payload_cw || verify_cs)`.
2. Expands the full tree across `x = 0 .. M - 1`, filling `delta[x] = G_pay(s_x^(b)) ^ (t_x^(b) * payload_cw)`.
3. Computes `pi_tilde_x = H_leaf(x, s_x^(b)) ^ (t_x^(b) * verify_cs)` and aggregates `pi^(b) = BLAKE3("nmep-v1-vdpf-pi", pi_tilde_0 || ... || pi_tilde_(M-1))`.
4. At epoch close, Peer 0 and Peer 1 compare `(pi^(0), cw_digest^(0))` against `(pi^(1), cw_digest^(1))` per `write_id`. By BGI16 invariants, every honest share satisfies `s_x^(0) == s_x^(1)` and `t_x^(0) == t_x^(1)` at `x != alpha`, and `t_alpha^(0) ^ t_alpha^(1) == 1`, forcing `pi_tilde_x^(0) == pi_tilde_x^(1)` at every leaf `x` and `pi^(0) == pi^(1)` while revealing zero bits about `alpha` or `beta`. Any malformed multi-slot share yields `pi^(0) != pi^(1)` with overwhelming probability and is discarded before XORing into the epoch accumulator.
5. Valid `delta` arrays are XORed into each peer's accumulator `A^(b)`, individual `delta` buffers are zeroized, and the two peers exchange aggregate `A^(0)` and `A^(1)` to form `SealedSlab^(t) = A^(0) ^ A^(1)`. Any unpopulated all-zero slot in `SealedSlab^(t)` is filled with coordinated `4096`-byte OS CSPRNG chaff during `SealFinalize` so both idle and active sealed RAM slabs maintain uniform `~8.0` bits/byte entropy under memory inspection while preserving identical `SealedSlab^(t)` contents across Peer 0 and Peer 1 for 2-server XOR-PIR.

## 5. Information-Theoretic 2-Server XOR-PIR

To read slot `alpha in [0, M)` from sealed epoch `t` without disclosing `alpha`:

1. Recipient samples a uniform random bitmask `r in {0,1}^M` (`128` bytes when `M = 1024`) and sets `q_0 = r`, `q_1 = r ^ e_alpha`.
2. Recipient sends `q_0` to Peer 0 and `q_1` to Peer 1 inside fixed-size `PIR_REQ_FRAME_BYTES` noise frames, always padded to a fixed batch size (`FIXED_PIR_BATCH_SIZE = 4` masks per request) using random dummy queries.
3. Each peer `b` computes `R_b = XOR_{i: q_b[i] == 1} SealedSlab^(t)[i]` (`4096` bytes) and returns the fixed-size `PIR_RESP_FRAME_BYTES` frame.
4. Recipient computes `R_0 ^ R_1 = SealedSlab^(t)[alpha]`. Each individual query `q_b` is marginally uniform over `{0,1}^M`, yielding information-theoretic single-server query privacy.

## 6. Post-Quantum Bilateral Rendezvous Ratchet and Authorship Deniability

### 6.1 Out-of-Band Invite and 1-RTT Oblivious Intro

Alice generates an invite URI `nmep1:<base64url>` containing `(version, alice_x25519_pub [32B], alice_mlkem768_ek [1184B], intro_seed [32B], quorum_hints)`. Bob accepts the invite by running `ML-KEM-768::Encaps(alice_mlkem768_ek) -> (pq_ss, pq_ct)` and `X25519(bob_x25519_sec, alice_x25519_pub) -> dh_ss`, deriving bilateral root key:

`root_key = BLAKE3("nmep-v1-root", dh_ss || pq_ss || intro_seed)`.

Bob immediately transmits a 4096-byte Intro Handshake PURB carrying `(bob_x25519_pub, pq_ct, bob_next_dh_pub, intro_dv_mac)` to the epoch slot derived deterministically from `(intro_seed, target_epoch)`. Alice monitors that deterministic Intro Slot via normal PIR batches, decapsulates `pq_ct` upon receipt, derives the identical `root_key`, and immediately destroys the pending intro keypair via `zeroize`.

### 6.2 Per-Epoch Hopping, Collision Resilience, and Forward Secrecy

From `root_key`, directional chain keys `chain_ab` and `chain_ba` advance monotonically per epoch `e`:

- `(next_chain_e, epoch_secret_e) = KDF_step(chain_(e-1), e, dh_ratchet_ss)`
- `slot_primary_e = u64_le(BLAKE3("nmep-v1-slot0", epoch_secret_e)) % M`
- `slot_secondary_e = derived != slot_primary_e` (two candidate slots per epoch allow multi-quorum striping and collision fallback when multiple users share the same slot in epoch `e`)
- `purb_key_e = BLAKE3("nmep-v1-purb-key", epoch_secret_e)`
- `dv_mac_key_e = BLAKE3("nmep-v1-dv-mac", epoch_secret_e)`

Both `chain_(e-1)` and `epoch_secret_e` are erased via `zeroize` as soon as epoch `e` is consumed or exits the bounded `MAX_SKIP_EPOCHS = 32` receive window. Compromising an endpoint at epoch `e` cannot recover keys for epochs `< e - 32` or any previously consumed epoch.

### 6.3 Designated-Verifier Authorship Deniability

Messages carry NO asymmetric signatures (Ed25519/ECDSA/ML-DSA). Integrity and sender authentication within a bilateral session rely solely on `XChaCha20-Poly1305` keyed with `purb_key_e` and an explicit 32-byte designated-verifier tag:

`dv_mac = BLAKE3::keyed_hash(dv_mac_key_e, canonical_chunk_header_and_body)`.

Because Bob possesses `purb_key_e` and `dv_mac_key_e` equally with Alice, Bob can execute `forge_incoming_purb_as_recipient` to produce a valid, byte-identical ciphertext and `dv_mac` locally. Consequently, no ciphertext, PURB, or decrypted vault entry constitutes cryptographic evidence to a third party that Alice authored the message.

## 7. PURB Chunking and Merkle Reassembly

Each `4096`-byte PURB consists of:
- `24` bytes: random `XChaCha20` extended nonce
- `4056` bytes: AEAD plaintext encoding magic-free version byte `0x01`, `msg_id [16B]`, `chunk_idx (u16)`, `total_chunks (u16)`, `flags (u8, bit 0 = burn_after_read)`, `next_dh_pub [32B]`, `merkle_root [32B]`, `dv_mac [32B]`, `payload_len (u16)`, `payload_slice`, and OS CSPRNG padding to `4056` bytes
- `16` bytes: `Poly1305` authentication tag

Multi-chunk messages compute `merkle_root = BLAKE3("nmep-v1-msg-root", full_serialized_envelope)` across all chunks so incomplete, reordered, or corrupted multi-chunk deliveries fail integrity verification deterministically.

## 8. Headerless Dual-Passphrase Deniable Vault

A vault file has fixed size `64 + 2 * N * 4096` bytes (`8 MiB + 64B` default when `N = 1024` blocks per partition):
- Bytes `[0..64]`: two 32-byte CSPRNG salts (`salt_outer`, `salt_inner`).
- Blocks `[0..N)`: Outer (decoy) partition encrypted under `Argon2id(outer_pass, salt_outer || "nmep-v1-vault-outer")`.
- Blocks `[N..2N)`: Inner (real) partition encrypted under `Argon2id(inner_pass, salt_inner || "nmep-v1-vault-inner")`.

At initialization, the entire file is written with OS CSPRNG random bytes prior to writing encrypted index blocks at block `0` and block `N`. Every encrypted block is a headerless `4096`-byte PURB (`24B nonce || 4056B ciphertext || 16B tag`). Unallocated blocks remain untouched CSPRNG noise, leaving zero statistical indicator of whether the inner partition stores encrypted mail or unused random capacity. Burning or reading a `burn_after_read` message overwrites every data block assigned to that message with fresh OS CSPRNG bytes followed by `sync_all()`.

## 9. Wire Transport and Localhost Sanitizing Airlock

- **Headerless Wire Framing**: Connections establish ephemeral `X25519` keys over a raw `48`-byte exchange (`pub [32B] || salt [16B]`) with zero TLS headers, certificates, or SNI, and optionally dial through a `SOCKS5` proxy (such as Tor). All messages are padded to fixed frame sizes (`CLIENT_WRITE_REQ_FRAME = 4608`, `CLIENT_WRITE_RESP_FRAME = 256`, `CLIENT_PIR_REQ_FRAME = 1024`, `CLIENT_PIR_RESP_FRAME = 16896`).
- **Loopback-Only SMTP/IMAP Airlock**: Binds strictly to loopback addresses (`127.0.0.1:2525` SMTP, `127.0.0.1:1143` IMAP), rejecting any non-loopback address at startup. Strips `Received`, `Message-ID`, `User-Agent`, `X-Mailer`, `DKIM-Signature`, `Originating-IP`, timezone offsets, tracking HTML elements, JPEG `APP1..APP15`/`COM` (EXIF/GPS/XMP) markers, and PNG `tEXt`/`zTXt`/`iTXt`/`eXIf`/`tIME` chunks prior to epoch queuing.

## 10. Locally Hosted Clearnet Email URLs and Zero-Log HTTP/HTTPS Gateway

Anyone can self-host an `anonmail` node (`anonmail host`) on a home server, VPS, or loopback reverse proxy (Caddy, Nginx, Cloudflare Tunnel, or Tailscale Funnel) to expose a publicly reachable Clearnet Email URL without central accounts or DNS MX records.

### 10.1 Canonical Discovery (`/.well-known/nmep/<handle>`)

- A hosted node binds an HTTP listener (`--http-bind 0.0.0.0:8080` or loopback behind TLS termination) and serves a canonical clearnet address `https://<host>/u/<handle>` (plus `http://<host>:<port>/u/<handle>` for local clearnet testing).
- Email-style addresses `<handle>@<host[:port]>` map deterministically to `https://<host[:port]>/.well-known/nmep/<handle>` (or `http://` for loopback hosts).
- `GET /.well-known/nmep/<handle>` returns a JSON `ClearnetBeacon` containing `version`, `handle`, `public_url`, `email_alias`, `invite_uri` (`nmep1:` carrying the recipient's reusable `X25519 + ML-KEM-768` public keys and `intro_seed`), `pq_fingerprint`, `quorum_urls`, `epoch_ms`, and `domain_bits`.

### 10.2 Reusable Post-Quantum Handle Beacons

Unlike one-time private `nmep1:` invites, a hosted Clearnet Beacon uses an immutable `PendingContactInvite` kept in the owner's `DeniableVault`. Each distinct clearnet sender encapsulates a fresh `X25519 + ML-KEM-768` shared secret against the beacon and places a `4096`-byte `IntroPayload` (including an optional 32-byte `sender_alias`) into the deterministic intro slot. The host daemon decapsulates unlimited independent senders into distinct active `BilateralRatchet` sessions without mutating or retiring the public beacon.

### 10.3 Zero-Log Web Drop (`/u/<handle>`) and Fixed-Frame HTTP Quorum (`/nmep/v1/quorum`)

- **Browser Clearnet Drop (`GET /u/<handle>`, `POST /u/<handle>/drop`)**: Serves a standalone, strict-CSP HTML5 drop form with zero external scripts or assets. Form submissions are encapsulated in volatile RAM against `<handle>`'s `ClearnetBeacon`, blind-written via VDPF into the active Quorum Pair, and discarded immediately with zero IP or plaintext logs stored by the HTTP server.
- **Clearnet HTTP Quorum RPC (`POST /nmep/v1/quorum`)**: Carries the exact same single-shot `X25519 + XChaCha20-Poly1305` fixed-size padded Noise frames (`4608B` write request, `1024B` PIR request, `16896B` PIR response) over standard HTTP/1.1 or HTTPS (`rustls` + `webpki-roots`, optionally routed through `SOCKS5`), allowing standard reverse proxies to front Quorum Peers.
- **Non-Collusion Guidance for Self-Hosters**: A self-hosted single-command node runs an embedded Quorum Pair locally for ease of publishing a Clearnet Email URL. For full network-level sender/receiver metadata resistance against a subpoena on the host machine itself, operators should point `--quorum-pair` to at least two independent remote Quorum Pairs across distinct jurisdictions so the clearnet gateway holds zero unblinded write or read slots.

