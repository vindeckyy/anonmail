use anonmail_crypto::{
    locked_mem::LockedEpochSlab,
    pir::{eval_pir_batch, pir_req_frame_bytes, recombine_pir, PirQueryPair},
    pq_ratchet::{
        BilateralRatchet, PendingContactInvite, INTRO_BUCKET_SIZE, MAX_SKIP_EPOCHS,
        PQ_REKEY_EPOCH_INTERVAL,
    },
    purb::{
        compute_message_merkle_root, open_purb_chunk, seal_purb_chunk, PURB_CHUNK_CAPACITY,
        PURB_HEADER_LEN, PURB_NONCE_LEN, PURB_PLAINTEXT_LEN, PURB_TAG_LEN,
    },
    vdpf::{VdpfKey, VDPF_VERIFY_CS_LEN},
    DEFAULT_NUM_SLOTS, PURB_LEN,
};
use anonmail_daemon::{
    clearnet::split_purb_xor_shares,
    engine::{DEFAULT_EPOCH_MS, DEFAULT_PIR_BATCHES_PER_EPOCH},
    quorum_server::{QuorumPeerServer, QuorumWireMessage, FIXED_PIR_BATCH_SIZE},
    wire::{
        NoiseStream, CLIENT_PIR_REQ_FRAME, CLIENT_PIR_RESP_FRAME, CLIENT_WRITE_REQ_FRAME,
        CLIENT_WRITE_RESP_FRAME,
    },
};
use anonmail_vault::{
    ActivePartition, DeniableVault, KdfPreset, MessageDirection, NewVaultMessage, VaultMessageBody,
    DEFAULT_BLOCKS_PER_PARTITION, VAULT_BLOCK_SIZE, VAULT_SALT_LEN,
};
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::Serialize;
use std::{
    fmt,
    hint::black_box,
    net::SocketAddr,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

#[derive(Debug)]
struct CounterError(String);

impl fmt::Display for CounterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CounterError {}

impl ser::Error for CounterError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

/// Counts the exact byte length produced by `postcard::to_allocvec` (LEB128 varints, raw arrays).
struct PostcardLenCounter {
    bytes: usize,
}

impl PostcardLenCounter {
    fn varint_len_u128(mut v: u128) -> usize {
        let mut n = 1usize;
        while v >= 128 {
            v >>= 7;
            n += 1;
        }
        n
    }

    fn measure<T: Serialize>(value: &T) -> Result<usize, CounterError> {
        let mut counter = Self { bytes: 0 };
        value.serialize(&mut counter)?;
        Ok(counter.bytes)
    }
}

impl ser::Serializer for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, _v: bool) -> Result<(), CounterError> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_i8(self, _v: i8) -> Result<(), CounterError> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_i16(self, v: i16) -> Result<(), CounterError> {
        let zz = ((v << 1) ^ (v >> 15)) as u16;
        self.bytes += PostcardLenCounter::varint_len_u128(zz as u128);
        Ok(())
    }

    fn serialize_i32(self, v: i32) -> Result<(), CounterError> {
        let zz = ((v << 1) ^ (v >> 31)) as u32;
        self.bytes += PostcardLenCounter::varint_len_u128(zz as u128);
        Ok(())
    }

    fn serialize_i64(self, v: i64) -> Result<(), CounterError> {
        let zz = ((v << 1) ^ (v >> 63)) as u64;
        self.bytes += PostcardLenCounter::varint_len_u128(zz as u128);
        Ok(())
    }

    fn serialize_i128(self, v: i128) -> Result<(), CounterError> {
        let zz = ((v << 1) ^ (v >> 127)) as u128;
        self.bytes += PostcardLenCounter::varint_len_u128(zz);
        Ok(())
    }

    fn serialize_u8(self, _v: u8) -> Result<(), CounterError> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_u16(self, v: u16) -> Result<(), CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(v as u128);
        Ok(())
    }

    fn serialize_u32(self, v: u32) -> Result<(), CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(v as u128);
        Ok(())
    }

    fn serialize_u64(self, v: u64) -> Result<(), CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(v as u128);
        Ok(())
    }

    fn serialize_u128(self, v: u128) -> Result<(), CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(v);
        Ok(())
    }

    fn serialize_f32(self, _v: f32) -> Result<(), CounterError> {
        self.bytes += 4;
        Ok(())
    }

    fn serialize_f64(self, _v: f64) -> Result<(), CounterError> {
        self.bytes += 8;
        Ok(())
    }

    fn serialize_char(self, v: char) -> Result<(), CounterError> {
        let len = v.len_utf8();
        self.bytes += PostcardLenCounter::varint_len_u128(len as u128) + len;
        Ok(())
    }

    fn serialize_str(self, v: &str) -> Result<(), CounterError> {
        let len = v.len();
        self.bytes += PostcardLenCounter::varint_len_u128(len as u128) + len;
        Ok(())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<(), CounterError> {
        let len = v.len();
        self.bytes += PostcardLenCounter::varint_len_u128(len as u128) + len;
        Ok(())
    }

    fn serialize_none(self) -> Result<(), CounterError> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), CounterError> {
        self.bytes += 1;
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), CounterError> {
        Ok(())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), CounterError> {
        Ok(())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
    ) -> Result<(), CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(variant_index as u128);
        Ok(())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), CounterError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<(), CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(variant_index as u128);
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, CounterError> {
        let len = len.ok_or_else(|| CounterError("sequence length must be known".to_string()))?;
        self.bytes += PostcardLenCounter::varint_len_u128(len as u128);
        Ok(self)
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, CounterError> {
        Ok(self)
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, CounterError> {
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(variant_index as u128);
        Ok(self)
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, CounterError> {
        let len = len.ok_or_else(|| CounterError("map length must be known".to_string()))?;
        self.bytes += PostcardLenCounter::varint_len_u128(len as u128);
        Ok(self)
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, CounterError> {
        Ok(self)
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, CounterError> {
        self.bytes += PostcardLenCounter::varint_len_u128(variant_index as u128);
        Ok(self)
    }
}

impl SerializeSeq for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CounterError> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), CounterError> {
        Ok(())
    }
}

impl SerializeTuple for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CounterError> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), CounterError> {
        Ok(())
    }
}

impl SerializeTupleStruct for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CounterError> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), CounterError> {
        Ok(())
    }
}

impl SerializeTupleVariant for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CounterError> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), CounterError> {
        Ok(())
    }
}

impl SerializeMap for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), CounterError> {
        key.serialize(&mut **self)
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CounterError> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), CounterError> {
        Ok(())
    }
}

impl SerializeStruct for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), CounterError> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), CounterError> {
        Ok(())
    }
}

impl SerializeStructVariant for &mut PostcardLenCounter {
    type Ok = ();
    type Error = CounterError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), CounterError> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), CounterError> {
        Ok(())
    }
}

struct LatencyStats {
    iters: usize,
    min: Duration,
    median: Duration,
    p95: Duration,
    mean: Duration,
}

fn summarize_samples(mut samples: Vec<Duration>) -> LatencyStats {
    assert!(!samples.is_empty());
    samples.sort_unstable();
    let n = samples.len();
    let median = if n.is_multiple_of(2) {
        (samples[n / 2 - 1] + samples[n / 2]) / 2
    } else {
        samples[n / 2]
    };
    let p95_idx = ((0.95 * (n as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let total: Duration = samples.iter().copied().sum();
    LatencyStats {
        iters: n,
        min: samples[0],
        median,
        p95: samples[p95_idx],
        mean: total / (n as u32),
    }
}

fn measure<T, F>(warmup: usize, iters: usize, mut op: F) -> LatencyStats
where
    F: FnMut() -> T,
{
    for _ in 0..warmup {
        black_box(op());
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let out = op();
        let dt = t0.elapsed();
        black_box(out);
        samples.push(dt);
    }
    summarize_samples(samples)
}

fn fmt_dur(d: Duration) -> String {
    let us = d.as_secs_f64() * 1_000_000.0;
    if us >= 1000.0 {
        format!("{:.3} ms ({:.1} us)", us / 1000.0, us)
    } else {
        format!("{us:.2} us")
    }
}

fn print_stats(label: &str, s: &LatencyStats) {
    println!(
        "  {label:<52} N={:<4} median={:<22} p95={:<22} min={:<20} mean={}",
        s.iters,
        fmt_dur(s.median),
        fmt_dur(s.p95),
        fmt_dur(s.min),
        fmt_dur(s.mean)
    );
}

fn fill_deterministic(buf: &mut [u8], mut seed: u64) {
    for chunk in buf.chunks_mut(8) {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = chunk.len();
        chunk.copy_from_slice(&bytes[..take]);
    }
}

fn shannon_entropy_bits_per_byte(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn base64url_nopad_decoded_len(encoded_len: usize) -> usize {
    let rem = encoded_len % 4;
    let extra = match rem {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => unreachable!("invalid unpadded base64 length"),
    };
    (encoded_len / 4) * 3 + extra
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("anonmail_{prefix}_{pid}_{nanos}.vault"));
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn bench_vdpf() {
    println!(
        "\n[1] VDPF Blind Writes (BGI16 + {}-bit verify_cs Zero-Leakage Proof)",
        VDPF_VERIFY_CS_LEN * 8
    );
    let mut payload = [0u8; PURB_LEN];
    fill_deterministic(&mut payload, 0xA11C_E001);

    for &domain_bits in &[8u8, 10u8, 12u8, 14u8] {
        let num_slots = 1usize << domain_bits;
        let alpha = num_slots / 3;

        let (k0, k1) = VdpfKey::generate_write(alpha, domain_bits, &payload).expect("write key");
        let (c0, _c1) = VdpfKey::generate_chaff(domain_bits).expect("chaff key");
        let k0_bytes = PostcardLenCounter::measure(&k0).expect("measure k0");
        let c0_bytes = PostcardLenCounter::measure(&c0).expect("measure c0");
        assert_eq!(k0_bytes, c0_bytes);

        let submit_msg = QuorumWireMessage::SubmitWrite {
            epoch: 59_000_000,
            write_id: [0x5Au8; 16],
            key: k0.clone(),
        };
        let submit_wire_bytes =
            PostcardLenCounter::measure(&submit_msg).expect("measure SubmitWrite");

        let mut slab0 = LockedEpochSlab::new(num_slots);
        let mut slab1 = LockedEpochSlab::new(num_slots);
        let (pi0, cw0) = k0
            .eval_and_prove_for_peer(0, slab0.slots_mut())
            .expect("eval k0");
        let (pi1, cw1) = k1
            .eval_and_prove_for_peer(1, slab1.slots_mut())
            .expect("eval k1");
        assert_eq!(pi0, pi1);
        assert_eq!(cw0, cw1);

        let gen_write_stats = measure(10, 100, || {
            VdpfKey::generate_write(alpha, domain_bits, &payload).expect("write key")
        });
        let gen_chaff_stats = measure(10, 100, || {
            VdpfKey::generate_chaff(domain_bits).expect("chaff key")
        });

        let (eval_warmup, eval_iters) = match domain_bits {
            8 => (10, 100),
            10 => (5, 50),
            12 => (3, 25),
            14 => (2, 10),
            _ => unreachable!(),
        };
        let eval_reused_stats = measure(eval_warmup, eval_iters, || {
            k0.eval_and_prove_for_peer(0, slab0.slots_mut())
                .expect("eval_and_prove_for_peer")
        });

        // End-to-end server path: allocate fresh page-aligned mlocked slab, evaluate, zeroize, munlock, munmap.
        let eval_fresh_stats = measure(eval_warmup.min(3), eval_iters.min(30), || {
            let mut fresh_slab = LockedEpochSlab::new(num_slots);
            let proof = k0
                .eval_and_prove_for_peer(0, fresh_slab.slots_mut())
                .expect("eval_and_prove_for_peer fresh");
            drop(fresh_slab);
            proof
        });

        let slab_mib = ((num_slots * PURB_LEN) as f64) / (1024.0 * 1024.0);
        println!(
            "  d={domain_bits} (M={num_slots} slots, slab={slab_mib:.2} MiB, page_aligned={}, mlocked={}, dump_excl={}): k0_postcard={k0_bytes} B, chaff_k0_postcard={c0_bytes} B, SubmitWrite_postcard={submit_wire_bytes} B (frame={CLIENT_WRITE_REQ_FRAME} B)",
            slab0.is_page_aligned(),
            slab0.is_mlocked(),
            slab0.is_core_dump_excluded()
        );
        print_stats(
            &format!("VdpfKey::generate_write(d={domain_bits})"),
            &gen_write_stats,
        );
        print_stats(
            &format!("VdpfKey::generate_chaff(d={domain_bits})"),
            &gen_chaff_stats,
        );
        print_stats(
            &format!("eval_and_prove_for_peer(d={domain_bits}, reused slab)"),
            &eval_reused_stats,
        );
        print_stats(
            &format!("eval_and_prove_for_peer(d={domain_bits}, fresh mlock slab)"),
            &eval_fresh_stats,
        );
    }
}

fn bench_pir() {
    println!(
        "\n[2] 2-Server XOR-PIR (Batch Size = {FIXED_PIR_BATCH_SIZE}, Slot Size = {PURB_LEN} B, Dynamic Framing)"
    );

    for &domain_bits in &[8u8, 10u8, 11u8, 12u8, 14u8] {
        let num_slots = 1usize << domain_bits;
        let target_slot = (num_slots * 7) / 11;
        let mask_bytes = PirQueryPair::mask_byte_len(num_slots);
        let req_frame = pir_req_frame_bytes(domain_bits).expect("pir_req_frame_bytes");

        let mut slab = LockedEpochSlab::new(num_slots);
        for (idx, slot) in slab.slots_mut().iter_mut().enumerate() {
            fill_deterministic(slot, (idx as u64).wrapping_add(1));
        }

        let gen_stats = measure(20, 200, || {
            PirQueryPair::generate(target_slot, num_slots).expect("pir gen")
        });

        let mut masks0 = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
        let mut masks1 = Vec::with_capacity(FIXED_PIR_BATCH_SIZE);
        for i in 0..FIXED_PIR_BATCH_SIZE {
            let slot = (target_slot + i * 17) % num_slots;
            let (q0, q1) = PirQueryPair::generate(slot, num_slots).expect("pir pair");
            masks0.push(q0);
            masks1.push(q1);
        }

        let pir_req_msg = QuorumWireMessage::QueryPirBatch {
            epoch: 59_000_000,
            masks: masks0.clone(),
        };
        let pir_req_postcard = PostcardLenCounter::measure(&pir_req_msg).expect("measure pir req");
        assert!(4 + pir_req_postcard <= req_frame);

        let r0 = eval_pir_batch(slab.slots(), &masks0).expect("r0 batch");
        let r1 = eval_pir_batch(slab.slots(), &masks1).expect("r1 batch");
        assert_eq!(recombine_pir(&r0[0], &r1[0]), slab.slots()[target_slot]);

        let (batch_warmup, batch_iters) = match domain_bits {
            8 | 10 => (10, 100),
            11 | 12 => (5, 50),
            14 => (3, 20),
            _ => unreachable!(),
        };
        let eval_batch_stats = measure(batch_warmup, batch_iters, || {
            eval_pir_batch(slab.slots(), &masks0).expect("eval_pir_batch")
        });

        let recombine_stats = measure(50, 1000, || recombine_pir(&r0[0], &r1[0]));

        let slab_mib = ((num_slots * PURB_LEN) as f64) / (1024.0 * 1024.0);
        println!(
            "  d={domain_bits} (M={num_slots} slots, slab={slab_mib:.2} MiB): single_mask={mask_bytes} B, batch4_masks={} B, QueryPirBatch_postcard={pir_req_postcard} B, pir_req_frame={req_frame} B, batch4_resp={} B",
            mask_bytes * FIXED_PIR_BATCH_SIZE,
            PURB_LEN * FIXED_PIR_BATCH_SIZE
        );
        print_stats(
            &format!("PirQueryPair::generate(d={domain_bits}, M={num_slots})"),
            &gen_stats,
        );
        print_stats(
            &format!("eval_pir_batch(batch=4, d={domain_bits}, M={num_slots})"),
            &eval_batch_stats,
        );
        if domain_bits == 10 {
            print_stats("recombine_pir(4096 B slot)", &recombine_stats);
        }
    }
}

fn bench_pq_ratchet() {
    println!("\n[3] Hybrid Post-Quantum Rendezvous, GGM Tree & Ratchet (X25519 + ML-KEM-768)");
    let hints_empty: Vec<String> = Vec::new();
    let hints_local = vec!["127.0.0.1:7100".to_string()];

    let (sample_pending_empty, sample_uri_empty) =
        PendingContactInvite::generate_public_beacon(hints_empty.clone(), None)
            .expect("invite empty");
    let bundle_empty =
        PendingContactInvite::parse_invite_uri(&sample_uri_empty).expect("parse empty");
    let bundle_empty_bytes = PostcardLenCounter::measure(&bundle_empty).expect("bundle empty len");
    assert_eq!(
        bundle_empty_bytes,
        base64url_nopad_decoded_len(sample_uri_empty.strip_prefix("nmep1:").unwrap().len())
    );

    let (sample_pending, sample_uri) =
        PendingContactInvite::generate_public_beacon(hints_local.clone(), None)
            .expect("invite local");
    let bundle_local = PendingContactInvite::parse_invite_uri(&sample_uri).expect("parse local");
    let bundle_local_bytes = PostcardLenCounter::measure(&bundle_local).expect("bundle local len");
    assert_eq!(
        bundle_local_bytes,
        base64url_nopad_decoded_len(sample_uri.strip_prefix("nmep1:").unwrap().len())
    );
    let pending_bytes = PostcardLenCounter::measure(&sample_pending).expect("pending len");

    // Measure both 0-hint and 1-hint invite generation separately so size and latency rows pair consistently.
    let gen_empty_stats = measure(20, 200, || {
        PendingContactInvite::generate_public_beacon(hints_empty.clone(), None)
            .expect("invite gen empty")
    });
    let gen_local_stats = measure(20, 200, || {
        PendingContactInvite::generate_public_beacon(hints_local.clone(), None)
            .expect("invite gen local")
    });

    let intro_epoch = 100u64;
    let accept_stats = measure(20, 200, || {
        BilateralRatchet::accept_invite(&sample_uri_empty, intro_epoch, DEFAULT_NUM_SLOTS)
            .expect("accept_invite")
    });

    let accepted_sample =
        BilateralRatchet::accept_invite(&sample_uri_empty, intro_epoch, DEFAULT_NUM_SLOTS)
            .expect("accept sample");
    let ratchet_bytes = PostcardLenCounter::measure(&accepted_sample.ratchet).expect("ratchet len");

    let total_decaps = 220usize;
    let mut decaps_inputs = Vec::with_capacity(total_decaps);
    for _ in 0..total_decaps {
        let (p, u) = PendingContactInvite::generate_public_beacon(hints_empty.clone(), None)
            .expect("invite pair");
        let a = BilateralRatchet::accept_invite(&u, intro_epoch, DEFAULT_NUM_SLOTS)
            .expect("accept pair");
        decaps_inputs.push((p, a.intro_purb));
    }
    let mut decaps_idx = 0usize;
    let complete_stats = measure(20, 200, || {
        let (ref p, ref purb) = decaps_inputs[decaps_idx];
        decaps_idx += 1;
        p.complete_from_intro_purb(purb, intro_epoch, DEFAULT_NUM_SLOTS)
            .expect("complete_from_intro_purb")
    });

    let mut alice = sample_pending_empty
        .complete_from_intro_purb(&accepted_sample.intro_purb, intro_epoch, DEFAULT_NUM_SLOTS)
        .expect("alice ratchet");
    let mut send_epoch = intro_epoch + 1;
    let send_step_stats = measure(20, 500, || {
        let mat = alice
            .derive_send_for_epoch(send_epoch, DEFAULT_NUM_SLOTS)
            .expect("derive_send_for_epoch");
        send_epoch += 1;
        mat
    });

    // Verify O(log delta) forward-secure GGM tree jump across a 100,000-epoch idle gap.
    let mut alice_jump = sample_pending_empty
        .complete_from_intro_purb(&accepted_sample.intro_purb, intro_epoch, DEFAULT_NUM_SLOTS)
        .expect("alice jump ratchet");
    let mut jump_epoch = intro_epoch + 100_000;
    let ggm_jump_stats = measure(5, 100, || {
        let mat = alice_jump
            .derive_send_for_epoch(jump_epoch, DEFAULT_NUM_SLOTS)
            .expect("ggm jump derive_send_for_epoch");
        jump_epoch += 100_000;
        mat
    });

    let bob_peek = accepted_sample.ratchet.clone();
    let mut peek_epoch = intro_epoch + 1;
    let recv_peek_stats = measure(50, 500, || {
        let mats = bob_peek
            .peek_recv_for_epoch(peek_epoch, peek_epoch, DEFAULT_NUM_SLOTS)
            .expect("peek_recv_for_epoch");
        peek_epoch += 1;
        mats
    });

    // Periodic ML-KEM-768 post-quantum PCS rekeying handshake roundtrip.
    let mut pq_a = sample_pending_empty
        .complete_from_intro_purb(&accepted_sample.intro_purb, intro_epoch, DEFAULT_NUM_SLOTS)
        .expect("pq a");
    let mut pq_b = accepted_sample.ratchet.clone();
    let mut pq_ep = intro_epoch + PQ_REKEY_EPOCH_INTERVAL;
    let pq_rekey_stats = measure(10, 100, || {
        let offer = pq_a.initiate_pq_rekey(pq_ep).expect("initiate_pq_rekey");
        let (accept, commit) = pq_b.respond_pq_rekey(&offer).expect("respond_pq_rekey");
        pq_b.commit_pq_rekey(commit, pq_ep)
            .expect("commit_pq_rekey");
        pq_a.complete_pq_rekey(&accept, pq_ep)
            .expect("complete_pq_rekey");
        // Promote responder staged PQ send by authenticating a gen-(g+1) epoch material.
        let mat_a = pq_a
            .derive_send_for_epoch(pq_ep + 1, DEFAULT_NUM_SLOTS)
            .expect("derive post-pq send");
        let cands_b = pq_b
            .peek_recv_for_epoch(pq_ep + 1, pq_ep + 1, DEFAULT_NUM_SLOTS)
            .expect("peek post-pq recv");
        let matched = cands_b
            .iter()
            .find(|c| c.purb_key == mat_a.purb_key)
            .expect("matched staged PQ candidate");
        pq_b.mark_recv_material_consumed(matched, None)
            .expect("consume post-pq");
        pq_ep += PQ_REKEY_EPOCH_INTERVAL;
        pq_a.pq_generation()
    });

    let bob_forge = accepted_sample.ratchet;
    let mut forge_epoch = intro_epoch + 1;
    let msg_id = [0x24u8; 16];
    let merkle_root = [0x99u8; 32];
    let mut forge_payload = [0u8; PURB_CHUNK_CAPACITY];
    fill_deterministic(&mut forge_payload, 0xF026_E001);
    let forge_stats = measure(40, 200, || {
        let purb = bob_forge
            .forge_incoming_purb_as_recipient(
                forge_epoch,
                DEFAULT_NUM_SLOTS,
                msg_id,
                0,
                1,
                0,
                merkle_root,
                &forge_payload,
                None,
                false,
            )
            .expect("forge_incoming_purb_as_recipient");
        forge_epoch += 1;
        purb
    });

    println!(
        "  sizes: ml_kem_ek={} B, ml_kem_dk={} B, InviteBundle(0 hints)={} B (URI={} chars), InviteBundle(1 hint)={} B (URI={} chars), PendingContactInvite={} B, BilateralRatchet={} B, intro_purb={PURB_LEN} B, INTRO_BUCKET_SIZE={INTRO_BUCKET_SIZE}, MAX_SKIP_EPOCHS={MAX_SKIP_EPOCHS}, PQ_REKEY_EPOCH_INTERVAL={PQ_REKEY_EPOCH_INTERVAL}",
        bundle_local.ml_kem_ek.len(),
        sample_pending_empty.ml_kem_dk_len(),
        bundle_empty_bytes,
        sample_uri_empty.len(),
        bundle_local_bytes,
        sample_uri.len(),
        pending_bytes,
        ratchet_bytes
    );
    print_stats(
        "PendingContactInvite::generate (0 hints, 1252 B)",
        &gen_empty_stats,
    );
    print_stats(
        "PendingContactInvite::generate (1 hint, 1267 B)",
        &gen_local_stats,
    );
    print_stats(
        "BilateralRatchet::accept_invite (encaps+inner AEAD)",
        &accept_stats,
    );
    print_stats(
        "PendingContactInvite::complete_from_intro_purb",
        &complete_stats,
    );
    print_stats(
        "BilateralRatchet::derive_send_for_epoch (+1 epoch)",
        &send_step_stats,
    );
    print_stats(
        "BilateralRatchet::derive_send_for_epoch (+100k GGM)",
        &ggm_jump_stats,
    );
    print_stats(
        "BilateralRatchet::peek_recv_for_epoch (window)",
        &recv_peek_stats,
    );
    print_stats(
        "ML-KEM-768 periodic PQ rekey roundtrip (full)",
        &pq_rekey_stats,
    );
    print_stats(
        "forge_incoming_purb_as_recipient (3936 B, &self)",
        &forge_stats,
    );
}

fn bench_purb() {
    println!("\n[4] PURB Chunk AEAD + DV-MAC (XChaCha20-Poly1305 + BLAKE3 Keyed MAC)");
    let mut purb_key = [0u8; 32];
    let mut dv_mac_key = [0u8; 32];
    let mut next_dh_pub = [0u8; 32];
    let mut msg_id = [0u8; 16];
    let mut chunk_payload = [0u8; PURB_CHUNK_CAPACITY];

    fill_deterministic(&mut purb_key, 1);
    fill_deterministic(&mut dv_mac_key, 2);
    fill_deterministic(&mut next_dh_pub, 3);
    fill_deterministic(&mut msg_id, 5);
    fill_deterministic(&mut chunk_payload, 6);

    let merkle_root = compute_message_merkle_root(&msg_id, 0, &[&chunk_payload[..]])
        .expect("compute_message_merkle_root");

    let bench_epoch = 59_000_000u64;
    let seal_stats = measure(100, 1000, || {
        seal_purb_chunk(
            &purb_key,
            &dv_mac_key,
            bench_epoch,
            msg_id,
            0,
            1,
            0,
            next_dh_pub,
            merkle_root,
            &chunk_payload,
        )
        .expect("seal_purb_chunk")
    });

    let sample_purb = seal_purb_chunk(
        &purb_key,
        &dv_mac_key,
        bench_epoch,
        msg_id,
        0,
        1,
        0,
        next_dh_pub,
        merkle_root,
        &chunk_payload,
    )
    .expect("sample purb");

    let open_stats = measure(100, 1000, || {
        open_purb_chunk(&sample_purb, &purb_key, &dv_mac_key, bench_epoch).expect("open_purb_chunk")
    });

    println!(
        "  geometry: PURB_LEN={PURB_LEN} B (nonce={PURB_NONCE_LEN} B, plaintext={PURB_PLAINTEXT_LEN} B, header={PURB_HEADER_LEN} B, max_payload={PURB_CHUNK_CAPACITY} B, tag={PURB_TAG_LEN} B)"
    );
    print_stats("seal_purb_chunk (3936 B payload)", &seal_stats);
    print_stats("open_purb_chunk (3936 B payload)", &open_stats);
}

fn bench_vault() {
    println!(
        "\n[5] Deniable Vault Storage (KdfPreset::Production: Argon2id 131072 KiB, t=3, p=4, dual-open)"
    );
    let outer_pass = "outer-decoy-benchmark-passphrase";
    let inner_pass = "inner-real-benchmark-passphrase";
    let expected_size =
        (VAULT_SALT_LEN + 2 * DEFAULT_BLOCKS_PER_PARTITION * VAULT_BLOCK_SIZE) as u64;

    let guard = TempFileGuard::new("paper_bench");
    let path = guard.path.clone();

    let init_stats = measure(1, 5, || {
        let _ = std::fs::remove_file(&path);
        DeniableVault::init(
            &path,
            outer_pass,
            inner_pass,
            DEFAULT_BLOCKS_PER_PARTITION,
            KdfPreset::Production,
        )
        .expect("DeniableVault::init");
    });

    // Populate both partitions so open() benchmarks reflect realistic encrypted index + message blocks.
    {
        let mut outer_v =
            DeniableVault::open(&path, outer_pass, KdfPreset::Production).expect("open outer seed");
        for i in 0u8..4 {
            outer_v
                .store_message(NewVaultMessage {
                    id: [i + 1; 16],
                    petname: format!("colleague-{i}"),
                    direction: MessageDirection::Inbound,
                    epoch_utc: 59_000_000 + i as u64,
                    burn_after_read: false,
                    ttl_expiry_epoch: None,
                    body: VaultMessageBody {
                        subject: format!("Weekly schedule update #{i}"),
                        body_text: "Routine status notes stored in the outer partition.".repeat(8),
                        attachments: Vec::new(),
                    },
                })
                .expect("store outer message");
        }
    }
    {
        let mut inner_v =
            DeniableVault::open(&path, inner_pass, KdfPreset::Production).expect("open inner seed");
        for i in 0u8..4 {
            inner_v
                .store_message(NewVaultMessage {
                    id: [i + 101; 16],
                    petname: format!("source-{i}"),
                    direction: MessageDirection::Inbound,
                    epoch_utc: 59_000_100 + i as u64,
                    burn_after_read: i == 0,
                    ttl_expiry_epoch: None,
                    body: VaultMessageBody {
                        subject: format!("Protected dispatch #{i}"),
                        body_text: "Encrypted record stored across permuted shared-pool blocks."
                            .repeat(8),
                        attachments: Vec::new(),
                    },
                })
                .expect("store inner message");
        }
    }

    let raw_bytes = std::fs::read(&path).expect("read vault file");
    assert_eq!(raw_bytes.len() as u64, expected_size);
    let entropy = shannon_entropy_bits_per_byte(&raw_bytes);
    drop(raw_bytes);

    let open_outer_stats = measure(1, 5, || {
        let v = DeniableVault::open(&path, outer_pass, KdfPreset::Production).expect("open outer");
        assert_eq!(v.active_partition(), ActivePartition::Outer);
        v
    });

    let open_inner_stats = measure(1, 5, || {
        let v = DeniableVault::open(&path, inner_pass, KdfPreset::Production).expect("open inner");
        assert_eq!(v.active_partition(), ActivePartition::Inner);
        v
    });

    drop(guard);
    assert!(
        !path.exists(),
        "temporary vault file must be removed immediately"
    );

    println!(
        "  vault_bytes={expected_size} B (8 MiB + 64 B, {DEFAULT_BLOCKS_PER_PARTITION} blocks/partition x {VAULT_BLOCK_SIZE} B, 4 msgs/part), whole_file_shannon_entropy={entropy:.6} bits/byte"
    );
    print_stats("DeniableVault::init (Production 128 MiB x2)", &init_stats);
    print_stats(
        "DeniableVault::open (Outer, dual Argon2id, 4 msgs)",
        &open_outer_stats,
    );
    print_stats(
        "DeniableVault::open (Inner, dual Argon2id, 4 msgs)",
        &open_inner_stats,
    );
}

fn bench_wire_and_multiquorum() {
    println!("\n[6] Noise-NK / Noise-KK Transport & N-of-N XOR Multi-Quorum Overhead");

    let mut sample_purb = [0u8; PURB_LEN];
    fill_deterministic(&mut sample_purb, 0xBEEF_0001);
    let xor2_stats = measure(50, 500, || split_purb_xor_shares(&sample_purb, 2));
    let xor4_stats = measure(50, 500, || split_purb_xor_shares(&sample_purb, 4));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (nk_stats, kk_stats) = rt.block_on(async {
        let bind_zero: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peer0 = QuorumPeerServer::bind(bind_zero, 0, String::new(), 30_000, 10, 32)
            .await
            .expect("peer0 bind");
        let peer1 = QuorumPeerServer::bind(bind_zero, 1, String::new(), 30_000, 10, 32)
            .await
            .expect("peer1 bind");
        let (sec0, pub0) = peer0.handle().transport_sec_and_pub().await;
        let (sec1, pub1) = peer1.handle().transport_sec_and_pub().await;
        drop(peer0);
        drop(peer1);

        let (k0, _k1) = VdpfKey::generate_chaff(10).expect("chaff");
        let sample_write = QuorumWireMessage::SubmitWrite {
            epoch: 59_000_000,
            write_id: [0x33u8; 16],
            key: k0,
        };
        let sample_ack = QuorumWireMessage::WriteAck {
            accepted: true,
            latest_sealed_epoch: 58_999_999,
        };

        // Measure Noise-NK handshake + 4608 B padded request + 256 B padded ack over loopback TCP.
        let nk_listener = TcpListener::bind("127.0.0.1:0").await.expect("nk listen");
        let nk_addr = nk_listener.local_addr().unwrap().to_string();
        let nk_iters = 50usize;
        let nk_warmup = 5usize;
        let nk_total = nk_warmup + nk_iters;
        let srv_sec1 = *sec1;
        let ack_for_srv = sample_ack.clone();
        let nk_srv = tokio::spawn(async move {
            for _ in 0..nk_total {
                let (sock, _) = nk_listener.accept().await.expect("nk accept");
                let mut stream = NoiseStream::accept_authenticated(sock, &srv_sec1, 4672)
                    .await
                    .expect("nk accept_authenticated");
                let _req: QuorumWireMessage = stream.recv().await.expect("nk recv");
                stream
                    .send_padded(&ack_for_srv, CLIENT_WRITE_RESP_FRAME)
                    .await
                    .expect("nk send_padded");
            }
        });

        let mut nk_samples = Vec::with_capacity(nk_iters);
        for i in 0..nk_total {
            let t0 = Instant::now();
            let mut cli = NoiseStream::connect_authenticated(&nk_addr, &pub1, None, None, None)
                .await
                .expect("nk connect");
            cli.send_padded(&sample_write, CLIENT_WRITE_REQ_FRAME)
                .await
                .expect("nk send_padded");
            let _resp: QuorumWireMessage = cli.recv().await.expect("nk recv ack");
            let dt = t0.elapsed();
            if i >= nk_warmup {
                nk_samples.push(dt);
            }
        }
        nk_srv.await.expect("nk server task");

        // Measure Noise-KK mutually authenticated inter-peer handshake over loopback TCP.
        let kk_listener = TcpListener::bind("127.0.0.1:0").await.expect("kk listen");
        let kk_addr = kk_listener.local_addr().unwrap().to_string();
        let kk_iters = 50usize;
        let kk_warmup = 5usize;
        let kk_total = kk_warmup + kk_iters;
        let kk_srv_sec = *sec1;
        let kk_srv = tokio::spawn(async move {
            for _ in 0..kk_total {
                let (sock, _) = kk_listener.accept().await.expect("kk accept");
                let stream = NoiseStream::accept_mutual(sock, &kk_srv_sec, &pub0, 4672)
                    .await
                    .expect("kk accept_mutual");
                drop(stream);
            }
        });

        let mut kk_samples = Vec::with_capacity(kk_iters);
        for i in 0..kk_total {
            let t0 = Instant::now();
            let stream = NoiseStream::connect_mutual(&kk_addr, &sec0, &pub1, None, None, 4672)
                .await
                .expect("kk connect_mutual");
            let dt = t0.elapsed();
            drop(stream);
            if i >= kk_warmup {
                kk_samples.push(dt);
            }
        }
        kk_srv.await.expect("kk server task");

        (summarize_samples(nk_samples), summarize_samples(kk_samples))
    });

    // Exact Noise-NK TCP wire accounting (80 B hello each direction + 20 B per encrypted frame).
    let pir_req_d10 = pir_req_frame_bytes(10).expect("d=10 pir frame");
    let write_pair_inner = 2 * (CLIENT_WRITE_REQ_FRAME + CLIENT_WRITE_RESP_FRAME);
    let pir_batch_pair_inner = 2 * (pir_req_d10 + CLIENT_PIR_RESP_FRAME);
    let nk_conn_overhead = 2 * 80 + 2 * 20;

    let inner_b1 = write_pair_inner + pir_batch_pair_inner;
    let wire_b1 = inner_b1 + 4 * nk_conn_overhead;
    let inner_b2 = write_pair_inner + DEFAULT_PIR_BATCHES_PER_EPOCH * pir_batch_pair_inner;
    let wire_b2 = inner_b2 + (2 + 2 * DEFAULT_PIR_BATCHES_PER_EPOCH) * nk_conn_overhead;
    let epoch_secs = (DEFAULT_EPOCH_MS as f64) / 1000.0;

    println!(
        "  wire_accounting(d=10, epoch={epoch_secs:.0}s): Noise-NK conn_overhead={nk_conn_overhead} B (160 B handshake + 40 B framing)"
    );
    println!(
        "  B=1 PIR batch/epoch (4 conns): inner={inner_b1} B/ep ({:.2} KB/s), total_tcp_wire={wire_b1} B/ep ({:.2} KB/s)",
        (inner_b1 as f64) / epoch_secs / 1000.0,
        (wire_b1 as f64) / epoch_secs / 1000.0
    );
    println!(
        "  B={DEFAULT_PIR_BATCHES_PER_EPOCH} PIR batches/epoch default ({} conns): inner={inner_b2} B/ep ({:.2} KB/s), total_tcp_wire={wire_b2} B/ep ({:.2} KB/s)",
        2 + 2 * DEFAULT_PIR_BATCHES_PER_EPOCH,
        (inner_b2 as f64) / epoch_secs / 1000.0,
        (wire_b2 as f64) / epoch_secs / 1000.0
    );
    print_stats("split_purb_xor_shares (N=2 pairs, 4096 B)", &xor2_stats);
    print_stats("split_purb_xor_shares (N=4 pairs, 4096 B)", &xor4_stats);
    print_stats("Noise-NK handshake + 4608B/256B RPC (loopback)", &nk_stats);
    print_stats("Noise-KK mutual handshake (loopback)", &kk_stats);
}

fn main() {
    println!("=== AnonMail NMEP/1 Reference Microbenchmarks ===");
    println!(
        "host: os={}, arch={}, cpus={}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    );
    println!(
        "wire_frames_bytes: write_req={CLIENT_WRITE_REQ_FRAME}, write_resp={CLIENT_WRITE_RESP_FRAME}, pir_req_d10={CLIENT_PIR_REQ_FRAME}, pir_resp={CLIENT_PIR_RESP_FRAME}, default_pir_batches={DEFAULT_PIR_BATCHES_PER_EPOCH}, default_epoch_ms={DEFAULT_EPOCH_MS}"
    );

    bench_vdpf();
    bench_pir();
    bench_pq_ratchet();
    bench_purb();
    bench_vault();
    bench_wire_and_multiquorum();
}
