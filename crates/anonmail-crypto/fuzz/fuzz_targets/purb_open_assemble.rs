#![no_main]
use anonmail_crypto::{
    purb::{
        compute_message_merkle_root, open_purb_chunk, plan_purb_chunks, seal_purb_chunk,
        ChunkAssembler, DecodedPurbChunk, ALLOWED_PURB_FLAGS_MASK, FLAG_BURN_AFTER_READ,
        FLAG_PQ_RATCHET_CONTROL, MAX_CHUNKS_PER_MSG, PURB_CHUNK_CAPACITY,
    },
    CryptoError, PURB_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Fuzz untrusted raw PURB opening.
    if data.len() >= 72 + PURB_LEN {
        let purb_key: [u8; 32] = data[0..32].try_into().unwrap();
        let dv_key: [u8; 32] = data[32..64].try_into().unwrap();
        let epoch = u64::from_le_bytes(data[64..72].try_into().unwrap());
        let purb: [u8; PURB_LEN] = data[72..72 + PURB_LEN].try_into().unwrap();
        if let Ok(chunk) = open_purb_chunk(&purb, &purb_key, &dv_key, epoch) {
            assert!(chunk.total_chunks >= 1 && (chunk.total_chunks as usize) <= MAX_CHUNKS_PER_MSG);
            assert!(chunk.chunk_idx < chunk.total_chunks);
            assert!(chunk.payload.len() <= PURB_CHUNK_CAPACITY);
            assert_eq!(chunk.flags & !ALLOWED_PURB_FLAGS_MASK, 0);
            assert!(
                !((chunk.flags & FLAG_BURN_AFTER_READ) != 0
                    && (chunk.flags & FLAG_PQ_RATCHET_CONTROL) != 0)
            );
        }
    }

    // 2. Fuzz plan/seal/open roundtrip and flag enforcement.
    let flags = data[0];
    let body = &data[1..data.len().min(8000)];
    let flags_valid = (flags & !ALLOWED_PURB_FLAGS_MASK) == 0
        && !((flags & FLAG_BURN_AFTER_READ) != 0 && (flags & FLAG_PQ_RATCHET_CONTROL) != 0);
    match plan_purb_chunks(body, flags) {
        Ok((msg_id, root, slices)) => {
            assert!(flags_valid);
            assert_eq!(
                compute_message_merkle_root(&msg_id, flags, &slices).expect("recompute root"),
                root
            );
            let pk = [0x11u8; 32];
            let dk = [0x22u8; 32];
            let dh = [0x33u8; 32];
            let epoch = u64::from(data[0]);
            let sealed = seal_purb_chunk(
                &pk,
                &dk,
                epoch,
                msg_id,
                0,
                slices.len() as u16,
                flags,
                dh,
                root,
                &slices[0],
            )
            .expect("planned chunk must seal");
            let opened = open_purb_chunk(&sealed, &pk, &dk, epoch).expect("sealed chunk must open");
            assert_eq!(opened.payload, slices[0]);
            assert_eq!(opened.flags, flags);
            assert!(open_purb_chunk(&sealed, &pk, &dk, epoch.wrapping_add(1)).is_err());
        }
        Err(CryptoError::MalformedPurb) => {
            assert!(!flags_valid);
        }
        Err(_) => {}
    }

    // 3. Fuzz ChunkAssembler state machine invariants (bounds, per-scope caps, pre-eviction checks).
    const MAX_PENDING: usize = 8;
    const MAX_BYTES: usize = 16 * 1024;
    const MAX_PER_SCOPE: usize = 3;
    const MAX_BYTES_PER_SCOPE: usize = 8 * 1024;
    let mut asm = ChunkAssembler::with_scoped_limits(
        MAX_PENDING,
        MAX_BYTES,
        MAX_PER_SCOPE,
        MAX_BYTES_PER_SCOPE,
        8,
    );
    let mut cursor = 0usize;
    while cursor + 8 <= data.len() {
        let scope = u64::from(data[cursor] % 4);
        let epoch = u64::from(data[cursor + 1]);
        let msg_byte = data[cursor + 2] % 6;
        let idx = u16::from(data[cursor + 3] % 5);
        let total = u16::from(data[cursor + 4] % 5);
        let cflags = data[cursor + 5];
        let pay_len = (data[cursor + 6] as usize).min(data.len() - (cursor + 7));
        let payload = data[cursor + 7..cursor + 7 + pay_len].to_vec();
        cursor += 7 + pay_len;

        let prev_pending = asm.pending_messages();
        let chunk = DecodedPurbChunk {
            msg_id: [msg_byte; 16],
            chunk_idx: idx,
            total_chunks: total,
            flags: cflags,
            next_dh_pub: [0x44u8; 32],
            merkle_root: [0x55u8; 32],
            dv_mac: [0x66u8; 32],
            payload,
        };
        let res = asm.push_chunk_scoped(scope, epoch, chunk);
        if total == 0 {
            assert!(matches!(res, Err(CryptoError::MalformedPurb)));
            assert_eq!(asm.pending_messages(), prev_pending);
        }
        if let Ok(Some(assembled)) = res {
            assert_eq!(assembled.flags & !ALLOWED_PURB_FLAGS_MASK, 0);
        }
        assert!(asm.pending_messages() <= MAX_PENDING);
        assert!(asm.buffered_bytes() <= MAX_BYTES);
        assert!(asm.pending_messages_for_scope(scope) <= MAX_PER_SCOPE);
        assert!(asm.buffered_bytes_for_scope(scope) <= MAX_BYTES_PER_SCOPE);
    }
});
