use anonmail_crypto::{
    pir::{pir_req_frame_bytes, FIXED_PIR_BATCH_SIZE},
    pq_ratchet::{INTRO_BUCKET_SIZE, MAX_SKIP_EPOCHS, PQ_REKEY_EPOCH_INTERVAL},
    purb::{FLAG_BURN_AFTER_READ, FLAG_PQ_RATCHET_CONTROL, PURB_CHUNK_CAPACITY},
    vdpf::{VdpfKey, VDPF_VERIFY_CS_LEN},
    DEFAULT_DOMAIN_BITS, MAX_DOMAIN_BITS, PURB_LEN,
};
use anonmail_daemon::{
    engine::{
        DEFAULT_BEACON_ROTATION_EPOCHS, DEFAULT_CLEARNET_HTTP_BIND, DEFAULT_EPOCH_MS,
        DEFAULT_PIR_BATCHES_PER_EPOCH, MAX_QUARANTINED_INTROS,
    },
    wire::{
        CLIENT_PIR_REQ_FRAME, CLIENT_PIR_RESP_FRAME, CLIENT_WRITE_REQ_FRAME,
        CLIENT_WRITE_RESP_FRAME,
    },
};
use anonmail_vault::{
    DEFAULT_BLOCKS_PER_PARTITION, INDEX_SLOTS, MIN_BLOCKS_PER_PARTITION, VAULT_BLOCK_SIZE,
    VAULT_SALT_LEN,
};
use serde::{
    ser::{
        self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
        SerializeTupleStruct, SerializeTupleVariant,
    },
    Serialize,
};
use std::{
    collections::BTreeSet,
    fmt, fs,
    path::{Path, PathBuf},
};

#[derive(Debug)]
struct LenErr(String);

impl fmt::Display for LenErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LenErr {}

impl ser::Error for LenErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct PostcardLenCounter {
    bytes: usize,
}

impl PostcardLenCounter {
    fn varint_len(mut v: u128) -> usize {
        let mut n = 1;
        while v >= 0x80 {
            v >>= 7;
            n += 1;
        }
        n
    }

    fn measure<T: Serialize>(value: &T) -> usize {
        let mut c = Self { bytes: 0 };
        value
            .serialize(&mut c)
            .expect("value must serialize cleanly");
        c.bytes
    }
}

impl ser::Serializer for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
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

    fn serialize_bool(self, _v: bool) -> Result<(), LenErr> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_i8(self, _v: i8) -> Result<(), LenErr> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_i16(self, v: i16) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(((v << 1) ^ (v >> 15)) as u16 as u128);
        Ok(())
    }

    fn serialize_i32(self, v: i32) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(((v << 1) ^ (v >> 31)) as u32 as u128);
        Ok(())
    }

    fn serialize_i64(self, v: i64) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(((v << 1) ^ (v >> 63)) as u64 as u128);
        Ok(())
    }

    fn serialize_u8(self, _v: u8) -> Result<(), LenErr> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_u16(self, v: u16) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(v as u128);
        Ok(())
    }

    fn serialize_u32(self, v: u32) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(v as u128);
        Ok(())
    }

    fn serialize_u64(self, v: u64) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(v as u128);
        Ok(())
    }

    fn serialize_f32(self, _v: f32) -> Result<(), LenErr> {
        self.bytes += 4;
        Ok(())
    }

    fn serialize_f64(self, _v: f64) -> Result<(), LenErr> {
        self.bytes += 8;
        Ok(())
    }

    fn serialize_char(self, v: char) -> Result<(), LenErr> {
        let len = v.len_utf8();
        self.bytes += PostcardLenCounter::varint_len(len as u128) + len;
        Ok(())
    }

    fn serialize_str(self, v: &str) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(v.len() as u128) + v.len();
        Ok(())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(v.len() as u128) + v.len();
        Ok(())
    }

    fn serialize_none(self) -> Result<(), LenErr> {
        self.bytes += 1;
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), LenErr> {
        self.bytes += 1;
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), LenErr> {
        Ok(())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), LenErr> {
        Ok(())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
    ) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(variant_index as u128);
        Ok(())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), LenErr> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<(), LenErr> {
        self.bytes += PostcardLenCounter::varint_len(variant_index as u128);
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, LenErr> {
        let len = len.ok_or_else(|| LenErr("sequence length required".into()))?;
        self.bytes += PostcardLenCounter::varint_len(len as u128);
        Ok(self)
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, LenErr> {
        Ok(self)
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, LenErr> {
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, LenErr> {
        self.bytes += PostcardLenCounter::varint_len(variant_index as u128);
        Ok(self)
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, LenErr> {
        let len = len.ok_or_else(|| LenErr("map length required".into()))?;
        self.bytes += PostcardLenCounter::varint_len(len as u128);
        Ok(self)
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, LenErr> {
        Ok(self)
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, LenErr> {
        self.bytes += PostcardLenCounter::varint_len(variant_index as u128);
        Ok(self)
    }
}

impl SerializeSeq for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), LenErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), LenErr> {
        Ok(())
    }
}

impl SerializeTuple for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), LenErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), LenErr> {
        Ok(())
    }
}

impl SerializeTupleStruct for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), LenErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), LenErr> {
        Ok(())
    }
}

impl SerializeTupleVariant for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), LenErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), LenErr> {
        Ok(())
    }
}

impl SerializeMap for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, k: &T) -> Result<(), LenErr> {
        k.serialize(&mut **self)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), LenErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), LenErr> {
        Ok(())
    }
}

impl SerializeStruct for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        v: &T,
    ) -> Result<(), LenErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), LenErr> {
        Ok(())
    }
}

impl SerializeStructVariant for &mut PostcardLenCounter {
    type Ok = ();
    type Error = LenErr;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        v: &T,
    ) -> Result<(), LenErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), LenErr> {
        Ok(())
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("anonmail-cli lives at <workspace>/crates/anonmail-cli")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read_dir must succeed");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn strip_cfg_test_tail(src: &str) -> &str {
    // Production KDF domains reside above the module's inline #[cfg(test)] mod tests block.
    if let Some(idx) = src.find("#[cfg(test)]\nmod tests") {
        &src[..idx]
    } else if let Some(idx) = src.find("#[cfg(test)]\r\nmod tests") {
        &src[..idx]
    } else {
        src
    }
}

fn extract_derive_key_domains(src: &str) -> Vec<String> {
    let mut domains = Vec::new();
    let needle = "new_derive_key(";
    let mut rest = src;
    while let Some(pos) = rest.find(needle) {
        let after = &rest[pos + needle.len()..];
        let trimmed = after.trim_start();
        if let Some(stripped) = trimmed.strip_prefix('"') {
            if let Some(end) = stripped.find('"') {
                let dom = &stripped[..end];
                if dom.starts_with("nmep-") {
                    domains.push(dom.to_string());
                }
            }
        }
        rest = after;
    }
    domains
}

fn all_doc_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![
        root.join("SPEC.md"),
        root.join("SECURITY.md"),
        root.join("README.md"),
        root.join("DESIGN.md"),
        root.join("paper/nmep-paper.tex"),
        root.join("docs/assets/docs.js"),
        root.join("docs/assets/search-index.js"),
    ];
    let docs_dir = root.join("docs");
    let mut html_files: Vec<PathBuf> = fs::read_dir(&docs_dir)
        .expect("docs directory must exist")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|ext| ext.to_str()) == Some("html"))
        .collect();
    html_files.sort();
    files.extend(html_files);
    files
}

fn has_standalone_flag(text: &str, flag: &str) -> bool {
    let bytes = text.as_bytes();
    let fbytes = flag.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find(flag) {
        let idx = start + rel;
        let end = idx + fbytes.len();
        let next_is_ident = end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-' || bytes[end] == b'_');
        if !next_is_ident {
            return true;
        }
        start = end;
    }
    false
}

#[test]
fn finding57_all_production_kdf_domains_match_spec_and_paper() {
    let root = workspace_root();
    let crates_dir = root.join("crates");
    let mut rs_files = Vec::new();

    for entry in fs::read_dir(&crates_dir).expect("read crates/") {
        let crate_path = entry.expect("crate entry").path();
        let src_dir = crate_path.join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, &mut rs_files);
        }
    }

    let mut live_domains = BTreeSet::new();
    for file in &rs_files {
        let src = fs::read_to_string(file).expect("read .rs source");
        let prod_src = strip_cfg_test_tail(&src);
        for dom in extract_derive_key_domains(prod_src) {
            live_domains.insert(dom);
        }
    }

    assert!(
        live_domains.len() >= 45,
        "expected at least 45 live production BLAKE3 KDF domains, found {}",
        live_domains.len()
    );

    let spec_md = fs::read_to_string(root.join("SPEC.md")).expect("read SPEC.md");
    let paper_tex_raw =
        fs::read_to_string(root.join("paper/nmep-paper.tex")).expect("read paper/nmep-paper.tex");
    let paper_tex = paper_tex_raw.replace("\\_", "_");

    let mut missing_spec = Vec::new();
    let mut missing_paper = Vec::new();
    for dom in &live_domains {
        if !spec_md.contains(dom.as_str()) {
            missing_spec.push(dom.clone());
        }
        if !paper_tex.contains(dom.as_str()) {
            missing_paper.push(dom.clone());
        }
    }

    assert!(
        missing_spec.is_empty(),
        "SPEC.md is missing live production BLAKE3 KDF domains: {missing_spec:?}"
    );
    assert!(
        missing_paper.is_empty(),
        "paper/nmep-paper.tex is missing live production BLAKE3 KDF domains: {missing_paper:?}"
    );

    let aux_domains = [
        "nmep-v2-vault-outer",
        "nmep-v2-vault-inner",
        "nmep-v2-root-candidates",
        "nmep-v2-pool-perm",
        "nmep-v2-index-mac",
        "nmep-v2-msg-data-key",
        "nmep-v1-purb-aead",
        "nmep-v1-invite-auth-v2",
        "nmep-v1-noise-nk-25519-xchachapoly-blake3",
        "nmep-v1-noise-kk-25519-xchachapoly-blake3",
        "nmep-v1-webdrop-csrf",
    ];
    for dom in aux_domains {
        assert!(
            spec_md.contains(dom),
            "SPEC.md is missing auxiliary domain separator '{dom}'"
        );
    }
}

#[test]
fn finding57_measured_vdpf_pir_and_protocol_constants_match_docs() {
    let root = workspace_root();
    let spec_md = fs::read_to_string(root.join("SPEC.md")).expect("read SPEC.md");
    let readme_md = fs::read_to_string(root.join("README.md")).expect("read README.md");
    let paper_tex =
        fs::read_to_string(root.join("paper/nmep-paper.tex")).expect("read paper/nmep-paper.tex");
    let concepts_html =
        fs::read_to_string(root.join("docs/concepts.html")).expect("read docs/concepts.html");
    let arch_html = fs::read_to_string(root.join("docs/protocol-architecture.html"))
        .expect("read docs/protocol-architecture.html");

    assert_eq!(VDPF_VERIFY_CS_LEN, 64);
    assert_eq!(PURB_LEN, 4096);
    assert_eq!(PURB_CHUNK_CAPACITY, 3936);
    assert_eq!(DEFAULT_DOMAIN_BITS, 10);
    assert_eq!(MAX_DOMAIN_BITS, 14);
    assert_eq!(FIXED_PIR_BATCH_SIZE, 4);
    assert_eq!(INTRO_BUCKET_SIZE, 8);
    assert_eq!(MAX_SKIP_EPOCHS, 32);
    assert_eq!(PQ_REKEY_EPOCH_INTERVAL, 128);
    assert_eq!(FLAG_BURN_AFTER_READ, 0x01);
    assert_eq!(FLAG_PQ_RATCHET_CONTROL, 0x04);
    assert_eq!(DEFAULT_EPOCH_MS, 30_000);
    assert_eq!(DEFAULT_CLEARNET_HTTP_BIND, "127.0.0.1:8080");
    assert_eq!(DEFAULT_PIR_BATCHES_PER_EPOCH, 2);
    assert_eq!(DEFAULT_BEACON_ROTATION_EPOCHS, 240);
    assert_eq!(MAX_QUARANTINED_INTROS, 32);
    assert_eq!(CLIENT_WRITE_REQ_FRAME, 4608);
    assert_eq!(CLIENT_WRITE_RESP_FRAME, 256);
    assert_eq!(CLIENT_PIR_REQ_FRAME, 1024);
    assert_eq!(CLIENT_PIR_RESP_FRAME, 16896);
    assert_eq!(VAULT_BLOCK_SIZE, 4096);
    assert_eq!(VAULT_SALT_LEN, 64);
    assert_eq!(DEFAULT_BLOCKS_PER_PARTITION, 1024);
    assert_eq!(MIN_BLOCKS_PER_PARTITION, 32);
    assert_eq!(INDEX_SLOTS, 16);

    let payload = [0x42u8; PURB_LEN];
    let (k0_d8, _) = VdpfKey::generate_write(17, 8, &payload).expect("vdpf d=8");
    let (k0_d10, _) = VdpfKey::generate_write(317, 10, &payload).expect("vdpf d=10");
    let (k0_d12, _) = VdpfKey::generate_write(317, 12, &payload).expect("vdpf d=12");
    let (k0_d14, _) = VdpfKey::generate_write(317, 14, &payload).expect("vdpf d=14");

    let len_d8 = PostcardLenCounter::measure(&k0_d8);
    let len_d10 = PostcardLenCounter::measure(&k0_d10);
    let len_d12 = PostcardLenCounter::measure(&k0_d12);
    let len_d14 = PostcardLenCounter::measure(&k0_d14);

    assert_eq!(len_d8, 4325);
    assert_eq!(len_d10, 4361);
    assert_eq!(len_d12, 4397);
    assert_eq!(len_d14, 4433);

    let len_d10_str = len_d10.to_string();
    assert!(
        spec_md.contains(&len_d10_str),
        "SPEC.md must state exact measured d=10 VdpfKey size {len_d10_str}"
    );
    assert!(
        readme_md.contains(&len_d10_str),
        "README.md must state exact measured d=10 VdpfKey size {len_d10_str}"
    );
    assert!(
        concepts_html.contains(&len_d10_str),
        "docs/concepts.html must state exact measured d=10 VdpfKey size {len_d10_str}"
    );
    assert!(
        arch_html.contains(&len_d10_str),
        "docs/protocol-architecture.html must state exact measured d=10 VdpfKey size {len_d10_str}"
    );
    assert!(
        paper_tex.contains("4{,}361") || paper_tex.contains(&len_d10_str),
        "paper/nmep-paper.tex must state exact measured d=10 VdpfKey size {len_d10_str}"
    );

    let expected_pir_frames = [
        (8u8, 1024usize),
        (10, 1024),
        (11, 1280),
        (12, 2304),
        (14, 8448),
    ];
    for (d, expected_bytes) in expected_pir_frames {
        let actual = pir_req_frame_bytes(d).expect("valid domain_bits");
        assert_eq!(actual, expected_bytes, "pir_req_frame_bytes({d}) mismatch");
        let s = actual.to_string();
        let latex_comma = if actual >= 1000 {
            format!("{}{{,}}{:03}", actual / 1000, actual % 1000)
        } else {
            s.clone()
        };
        assert!(
            spec_md.contains(&s),
            "SPEC.md must document pir_req_frame_bytes({d}) = {s}"
        );
        assert!(
            paper_tex.contains(&s) || paper_tex.contains(&latex_comma),
            "paper/nmep-paper.tex must document pir_req_frame_bytes({d}) = {s}"
        );
    }

    assert!(
        spec_md.contains("131_072") || spec_md.contains("131072"),
        "SPEC.md must document 131,072 KiB (128 MiB) production Argon2id"
    );
    assert!(
        paper_tex.contains("131{,}072"),
        "paper/nmep-paper.tex must document 131,072 KiB (128 MiB) production Argon2id"
    );
}

#[test]
fn finding57_docs_have_zero_em_dashes_obsolete_symbols_or_removed_unsafe_flags() {
    let root = workspace_root();
    let files = all_doc_files(&root);
    assert!(
        files.len() >= 14,
        "expected all primary docs and HTML chapters"
    );

    let forbidden_literals = [
        "\u{2014}",
        "Outer (Decoy)",
        "Lock / Switch Partition",
        "nmep-v1-slot0",
        "\"nmep-v1-dv-mac\"",
        "DEFAULT_RETENTION_EPOCHS",
        "FLAG_HAS_DH_ROTATION",
        "MAX_CHAIN_STEP_JUMP",
        "GET /nmep/v1/quorum",
        "65536 KiB",
        "65,536 KiB",
        "65{,}536",
        "script-src 'unsafe-inline'",
        "4337",
        "4329",
        "4{,}337",
        "4{,}329",
    ];
    let forbidden_standalone_flags = ["--passphrase", "--outer-pass", "--inner-pass", "--fast-kdf"];

    for path in files {
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();

        for bad in forbidden_literals {
            assert!(
                !text.contains(bad),
                "{rel} contains forbidden stale/discrepancy token '{bad}'"
            );
        }
        for flag in forbidden_standalone_flags {
            assert!(
                !has_standalone_flag(&text, flag),
                "{rel} contains removed unsafe CLI flag '{flag}'"
            );
        }
    }
}
