use crate::{
    purb::{
        compute_chunk_dv_mac, constant_time_eq_32, seal_purb_chunk, PURB_NONCE_LEN,
        PURB_PLAINTEXT_LEN, PURB_TAG_LEN,
    },
    CryptoError, PURB_LEN,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const INVITE_PREFIX: &str = "nmep1:";
pub const MAX_SKIP_EPOCHS: u64 = 32;
pub const MAX_CHAIN_STEP_JUMP: u64 = 4096;
pub const INTRO_BUCKET_SIZE: usize = 4;

const INTRO_TAG_BYTE: u8 = 0xA1;
const MAX_INTRO_ALIAS_LEN: usize = 32;
const INTRO_HEADER_MIN: usize = 1 + 8 + 32 + ml_kem_768::CT_LEN + 32 + 32 + 1 + MAX_INTRO_ALIAS_LEN; // 1226 bytes

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteBundle {
    pub version: u8,
    pub x25519_pub: [u8; 32],
    pub ml_kem_ek: Vec<u8>,
    pub intro_seed: [u8; 32],
    pub quorum_hints: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingContactInvite {
    pub x25519_sec: [u8; 32],
    pub ml_kem_dk: Vec<u8>,
    pub intro_seed: [u8; 32],
    pub quorum_hints: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct EpochSlotMaterial {
    pub epoch: u64,
    pub slot_primary: usize,
    pub slot_secondary: usize,
    pub purb_key: [u8; 32],
    pub dv_mac_key: [u8; 32],
    pub used_staged_dh: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IntroSlotMaterial {
    pub epoch: u64,
    pub slot_primary: usize,
    pub slot_secondary: usize,
    pub slots: [usize; INTRO_BUCKET_SIZE],
    pub purb_key: [u8; 32],
    pub intro_mac_key: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BilateralRatchet {
    pub is_initiator: bool,
    pub base_epoch: u64,
    pub send_chain: [u8; 32],
    pub send_chain_epoch: u64,
    pub recv_chain: [u8; 32],
    pub recv_chain_epoch: u64,
    pub my_dh_sec: [u8; 32],
    pub my_dh_pub: [u8; 32],
    pub staged_dh_sec: Option<[u8; 32]>,
    pub staged_dh_pub: Option<[u8; 32]>,
    pub peer_dh_pub: [u8; 32],
    pub prev_peer_dh_pub: Option<[u8; 32]>,
    pub consumed_recv_epochs: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct AcceptedInviteOutput {
    pub ratchet: BilateralRatchet,
    pub intro_purb: [u8; PURB_LEN],
    pub intro_slot_primary: usize,
    pub intro_slot_secondary: usize,
    pub quorum_hints: Vec<String>,
}

fn derive_distinct_slots(
    material: &[u8; 32],
    num_slots: usize,
) -> Result<(usize, usize), CryptoError> {
    if num_slots < 2 {
        return Err(CryptoError::InvalidDomainBits(0));
    }
    let s0 = (u64::from_le_bytes(material[0..8].try_into().unwrap()) as usize) % num_slots;
    let mut s1 = (u64::from_le_bytes(material[8..16].try_into().unwrap()) as usize) % num_slots;
    if s1 == s0 {
        s1 = (s0 + 1) % num_slots;
    }
    Ok((s0, s1))
}

fn derive_intro_bucket(
    material: &[u8; 32],
    num_slots: usize,
) -> Result<[usize; INTRO_BUCKET_SIZE], CryptoError> {
    if num_slots < 2 {
        return Err(CryptoError::InvalidDomainBits(0));
    }
    let mut slots = [0usize; INTRO_BUCKET_SIZE];
    for idx in 0..INTRO_BUCKET_SIZE {
        let start = idx * 8;
        let mut val = (u64::from_le_bytes(material[start..start + 8].try_into().unwrap()) as usize)
            % num_slots;
        if num_slots >= INTRO_BUCKET_SIZE {
            while slots[..idx].contains(&val) {
                val = (val + 1) % num_slots;
            }
        } else if idx == 1 && val == slots[0] {
            val = (slots[0] + 1) % num_slots;
        }
        slots[idx] = val;
    }
    Ok(slots)
}

pub fn derive_intro_slot_material(
    intro_seed: &[u8; 32],
    epoch: u64,
    num_slots: usize,
) -> Result<IntroSlotMaterial, CryptoError> {
    let mut h_slot = blake3::Hasher::new_derive_key("nmep-v1-intro-slot");
    h_slot.update(intro_seed);
    h_slot.update(&epoch.to_le_bytes());
    let slot_digest = *h_slot.finalize().as_bytes();
    let slots = derive_intro_bucket(&slot_digest, num_slots)?;

    let mut h_key = blake3::Hasher::new_derive_key("nmep-v1-intro-purb-key");
    h_key.update(intro_seed);
    h_key.update(&epoch.to_le_bytes());
    let purb_key = *h_key.finalize().as_bytes();

    let mut h_mac = blake3::Hasher::new_derive_key("nmep-v1-intro-mac-key");
    h_mac.update(intro_seed);
    h_mac.update(&epoch.to_le_bytes());
    let intro_mac_key = *h_mac.finalize().as_bytes();

    Ok(IntroSlotMaterial {
        epoch,
        slot_primary: slots[0],
        slot_secondary: slots[1],
        slots,
        purb_key,
        intro_mac_key,
    })
}

fn step_chain_kdf(chain: &[u8; 32], epoch: u64) -> ([u8; 32], [u8; 32]) {
    let mut h_next = blake3::Hasher::new_derive_key("nmep-v1-chain-next");
    h_next.update(chain);
    h_next.update(&epoch.to_le_bytes());
    let next_chain = *h_next.finalize().as_bytes();

    let mut h_sec = blake3::Hasher::new_derive_key("nmep-v1-epoch-secret");
    h_sec.update(chain);
    h_sec.update(&epoch.to_le_bytes());
    let epoch_secret = *h_sec.finalize().as_bytes();

    (next_chain, epoch_secret)
}

fn slot_material_from_secret(
    epoch: u64,
    epoch_secret: &[u8; 32],
    num_slots: usize,
) -> Result<EpochSlotMaterial, CryptoError> {
    let mut h_slot = blake3::Hasher::new_derive_key("nmep-v1-slot-coords");
    h_slot.update(epoch_secret);
    let slot_digest = *h_slot.finalize().as_bytes();
    let (slot_primary, slot_secondary) = derive_distinct_slots(&slot_digest, num_slots)?;

    let mut h_purb = blake3::Hasher::new_derive_key("nmep-v1-purb-key");
    h_purb.update(epoch_secret);
    let purb_key = *h_purb.finalize().as_bytes();

    let mut h_dv = blake3::Hasher::new_derive_key("nmep-v1-dv-mac-key");
    h_dv.update(epoch_secret);
    let dv_mac_key = *h_dv.finalize().as_bytes();

    Ok(EpochSlotMaterial {
        epoch,
        slot_primary,
        slot_secondary,
        purb_key,
        dv_mac_key,
        used_staged_dh: false,
    })
}

fn mix_dh_keys(
    base: &EpochSlotMaterial,
    my_dh_sec: &[u8; 32],
    peer_dh_pub: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let secret = X25519Secret::from(*my_dh_sec);
    let peer = X25519Public::from(*peer_dh_pub);
    let shared = secret.diffie_hellman(&peer);

    let mut h_purb = blake3::Hasher::new_derive_key("nmep-v1-dh-purb-mix");
    h_purb.update(&base.purb_key);
    h_purb.update(shared.as_bytes());

    let mut h_dv = blake3::Hasher::new_derive_key("nmep-v1-dh-dv-mix");
    h_dv.update(&base.dv_mac_key);
    h_dv.update(shared.as_bytes());

    (*h_purb.finalize().as_bytes(), *h_dv.finalize().as_bytes())
}

fn compute_intro_mac(
    intro_mac_key: &[u8; 32],
    handshake_epoch: u64,
    bob_x25519_pub: &[u8; 32],
    pq_ct: &[u8],
    bob_next_dh_pub: &[u8; 32],
    alias_bytes: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(intro_mac_key);
    hasher.update(&[INTRO_TAG_BYTE]);
    hasher.update(&handshake_epoch.to_le_bytes());
    hasher.update(bob_x25519_pub);
    hasher.update(pq_ct);
    hasher.update(bob_next_dh_pub);
    hasher.update(&[alias_bytes.len() as u8]);
    hasher.update(alias_bytes);
    *hasher.finalize().as_bytes()
}

fn derive_root_key(dh_ss: &[u8; 32], pq_ss: &[u8; 32], intro_seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nmep-v1-root");
    h.update(dh_ss);
    h.update(pq_ss);
    h.update(intro_seed);
    *h.finalize().as_bytes()
}

fn derive_directional_chains(root_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h_a2b = blake3::Hasher::new_derive_key("nmep-v1-chain-a2b");
    h_a2b.update(root_key);
    let mut h_b2a = blake3::Hasher::new_derive_key("nmep-v1-chain-b2a");
    h_b2a.update(root_key);
    (*h_a2b.finalize().as_bytes(), *h_b2a.finalize().as_bytes())
}

impl PendingContactInvite {
    pub fn generate(quorum_hints: Vec<String>) -> Result<(Self, String), CryptoError> {
        let mut x25519_sec = [0u8; 32];
        OsRng.fill_bytes(&mut x25519_sec);
        let x25519_pub = X25519Public::from(&X25519Secret::from(x25519_sec)).to_bytes();

        let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| CryptoError::Rng)?;
        let ek_bytes: [u8; ml_kem_768::EK_LEN] = ek.into_bytes();
        let dk_bytes: [u8; ml_kem_768::DK_LEN] = dk.into_bytes();

        let mut intro_seed = [0u8; 32];
        OsRng.fill_bytes(&mut intro_seed);

        let bundle = InviteBundle {
            version: 1,
            x25519_pub,
            ml_kem_ek: ek_bytes.to_vec(),
            intro_seed,
            quorum_hints: quorum_hints.clone(),
        };
        let encoded = postcard::to_stdvec(&bundle).map_err(|_| CryptoError::Serialization)?;
        let uri = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(encoded));

        let pending = Self {
            x25519_sec,
            ml_kem_dk: dk_bytes.to_vec(),
            intro_seed,
            quorum_hints,
        };
        Ok((pending, uri))
    }

    pub fn parse_invite_uri(uri: &str) -> Result<InviteBundle, CryptoError> {
        let trimmed = uri.trim();
        let payload = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or(CryptoError::InvalidInviteUri)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| CryptoError::InvalidInviteUri)?;
        let bundle: InviteBundle =
            postcard::from_bytes(&bytes).map_err(|_| CryptoError::InvalidInviteUri)?;
        if bundle.version != 1 || bundle.ml_kem_ek.len() != ml_kem_768::EK_LEN {
            return Err(CryptoError::InvalidInviteUri);
        }
        Ok(bundle)
    }

    pub fn complete_from_intro_purb(
        &self,
        purb: &[u8; PURB_LEN],
        epoch: u64,
        num_slots: usize,
    ) -> Result<BilateralRatchet, CryptoError> {
        let (ratchet, _) = self.complete_from_intro_purb_with_alias(purb, epoch, num_slots)?;
        Ok(ratchet)
    }

    pub fn complete_from_intro_purb_with_alias(
        &self,
        purb: &[u8; PURB_LEN],
        epoch: u64,
        num_slots: usize,
    ) -> Result<(BilateralRatchet, Option<String>), CryptoError> {
        let intro_mat = derive_intro_slot_material(&self.intro_seed, epoch, num_slots)?;
        let cipher = XChaCha20Poly1305::new((&intro_mat.purb_key).into());
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&purb[0..PURB_NONCE_LEN]),
                &purb[PURB_NONCE_LEN..],
            )
            .map_err(|_| CryptoError::AeadFailed)?;

        if plain.len() != PURB_PLAINTEXT_LEN || plain[0] != INTRO_TAG_BYTE {
            return Err(CryptoError::MalformedPurb);
        }

        let handshake_epoch = u64::from_le_bytes(plain[1..9].try_into().unwrap());
        let mut bob_x25519_pub = [0u8; 32];
        bob_x25519_pub.copy_from_slice(&plain[9..41]);

        let ct_start = 41;
        let ct_end = ct_start + ml_kem_768::CT_LEN;
        let pq_ct_bytes: [u8; ml_kem_768::CT_LEN] = plain[ct_start..ct_end]
            .try_into()
            .map_err(|_| CryptoError::InvalidCiphertext)?;

        let mut bob_next_dh_pub = [0u8; 32];
        bob_next_dh_pub.copy_from_slice(&plain[ct_end..ct_end + 32]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&plain[ct_end + 32..ct_end + 64]);

        let alias_len = (plain[ct_end + 64] as usize).min(MAX_INTRO_ALIAS_LEN);
        let alias_slice = &plain[ct_end + 65..ct_end + 65 + alias_len];

        let expected_mac = compute_intro_mac(
            &intro_mat.intro_mac_key,
            handshake_epoch,
            &bob_x25519_pub,
            &pq_ct_bytes,
            &bob_next_dh_pub,
            alias_slice,
        );
        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(CryptoError::InvalidMac);
        }

        let sender_alias = if alias_len > 0 {
            let raw = String::from_utf8_lossy(alias_slice);
            let clean: String = raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .collect();
            if clean.is_empty() {
                None
            } else {
                Some(clean)
            }
        } else {
            None
        };

        let dk_bytes: [u8; ml_kem_768::DK_LEN] = self
            .ml_kem_dk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        let dk =
            ml_kem_768::DecapsKey::try_from_bytes(dk_bytes).map_err(|_| CryptoError::InvalidKey)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(pq_ct_bytes)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let pq_ss = dk
            .try_decaps(&ct)
            .map_err(|_| CryptoError::DecapsFailed)?
            .into_bytes();

        let dh_ss =
            X25519Secret::from(self.x25519_sec).diffie_hellman(&X25519Public::from(bob_x25519_pub));

        let root_key = derive_root_key(dh_ss.as_bytes(), &pq_ss, &self.intro_seed);
        let (chain_a2b, chain_b2a) = derive_directional_chains(&root_key);

        let my_dh_pub = X25519Public::from(&X25519Secret::from(self.x25519_sec)).to_bytes();

        let ratchet = BilateralRatchet {
            is_initiator: true,
            base_epoch: handshake_epoch,
            send_chain: chain_a2b,
            send_chain_epoch: handshake_epoch,
            recv_chain: chain_b2a,
            recv_chain_epoch: handshake_epoch,
            my_dh_sec: self.x25519_sec,
            my_dh_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: bob_next_dh_pub,
            prev_peer_dh_pub: None,
            consumed_recv_epochs: Vec::new(),
        };
        Ok((ratchet, sender_alias))
    }
}

impl BilateralRatchet {
    pub fn accept_invite(
        invite_uri: &str,
        target_epoch: u64,
        num_slots: usize,
    ) -> Result<AcceptedInviteOutput, CryptoError> {
        Self::accept_invite_with_alias(invite_uri, target_epoch, num_slots, "")
    }

    pub fn accept_invite_with_alias(
        invite_uri: &str,
        target_epoch: u64,
        num_slots: usize,
        sender_alias: &str,
    ) -> Result<AcceptedInviteOutput, CryptoError> {
        let bundle = PendingContactInvite::parse_invite_uri(invite_uri)?;
        let ek_bytes: [u8; ml_kem_768::EK_LEN] = bundle
            .ml_kem_ek
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        let ek =
            ml_kem_768::EncapsKey::try_from_bytes(ek_bytes).map_err(|_| CryptoError::InvalidKey)?;
        let (pq_ss_obj, pq_ct_obj) = ek.try_encaps().map_err(|_| CryptoError::Rng)?;
        let pq_ss = pq_ss_obj.into_bytes();
        let pq_ct: [u8; ml_kem_768::CT_LEN] = pq_ct_obj.into_bytes();

        let mut bob_x25519_sec = [0u8; 32];
        OsRng.fill_bytes(&mut bob_x25519_sec);
        let bob_x25519_pub = X25519Public::from(&X25519Secret::from(bob_x25519_sec)).to_bytes();

        let dh_ss = X25519Secret::from(bob_x25519_sec)
            .diffie_hellman(&X25519Public::from(bundle.x25519_pub));
        bob_x25519_sec.zeroize();

        let root_key = derive_root_key(dh_ss.as_bytes(), &pq_ss, &bundle.intro_seed);
        let (chain_a2b, chain_b2a) = derive_directional_chains(&root_key);

        let mut my_dh_sec = [0u8; 32];
        OsRng.fill_bytes(&mut my_dh_sec);
        let my_dh_pub = X25519Public::from(&X25519Secret::from(my_dh_sec)).to_bytes();

        let clean_alias: Vec<u8> = sender_alias
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.')
            .take(MAX_INTRO_ALIAS_LEN)
            .collect();

        let intro_mat = derive_intro_slot_material(&bundle.intro_seed, target_epoch, num_slots)?;
        let mac = compute_intro_mac(
            &intro_mat.intro_mac_key,
            target_epoch,
            &bob_x25519_pub,
            &pq_ct,
            &my_dh_pub,
            &clean_alias,
        );

        let mut plain = [0u8; PURB_PLAINTEXT_LEN];
        OsRng.fill_bytes(&mut plain[INTRO_HEADER_MIN..]);
        plain[0] = INTRO_TAG_BYTE;
        plain[1..9].copy_from_slice(&target_epoch.to_le_bytes());
        plain[9..41].copy_from_slice(&bob_x25519_pub);
        plain[41..41 + ml_kem_768::CT_LEN].copy_from_slice(&pq_ct);
        let dh_off = 41 + ml_kem_768::CT_LEN;
        plain[dh_off..dh_off + 32].copy_from_slice(&my_dh_pub);
        plain[dh_off + 32..dh_off + 64].copy_from_slice(&mac);
        plain[dh_off + 64] = clean_alias.len() as u8;
        let mut alias_padded = [0u8; MAX_INTRO_ALIAS_LEN];
        OsRng.fill_bytes(&mut alias_padded);
        alias_padded[..clean_alias.len()].copy_from_slice(&clean_alias);
        plain[dh_off + 65..dh_off + 65 + MAX_INTRO_ALIAS_LEN].copy_from_slice(&alias_padded);

        let mut nonce = [0u8; PURB_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&intro_mat.purb_key).into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), plain.as_slice())
            .map_err(|_| CryptoError::AeadFailed)?;
        debug_assert_eq!(ct.len(), PURB_PLAINTEXT_LEN + PURB_TAG_LEN);

        let mut intro_purb = [0u8; PURB_LEN];
        intro_purb[0..PURB_NONCE_LEN].copy_from_slice(&nonce);
        intro_purb[PURB_NONCE_LEN..].copy_from_slice(&ct);

        let ratchet = BilateralRatchet {
            is_initiator: false,
            base_epoch: target_epoch,
            send_chain: chain_b2a,
            send_chain_epoch: target_epoch,
            recv_chain: chain_a2b,
            recv_chain_epoch: target_epoch,
            my_dh_sec,
            my_dh_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: bundle.x25519_pub,
            prev_peer_dh_pub: None,
            consumed_recv_epochs: Vec::new(),
        };

        let (intro_slot_primary, intro_slot_secondary) = if !clean_alias.is_empty() {
            let idx0 = (OsRng.next_u32() as usize) % INTRO_BUCKET_SIZE;
            let idx1 = (idx0 + 1 + ((OsRng.next_u32() as usize) % (INTRO_BUCKET_SIZE - 1)))
                % INTRO_BUCKET_SIZE;
            (intro_mat.slots[idx0], intro_mat.slots[idx1])
        } else {
            (intro_mat.slot_primary, intro_mat.slot_secondary)
        };

        Ok(AcceptedInviteOutput {
            ratchet,
            intro_purb,
            intro_slot_primary,
            intro_slot_secondary,
            quorum_hints: bundle.quorum_hints,
        })
    }

    pub fn new_paired_for_test(base_epoch: u64) -> (Self, Self) {
        let mut root_key = [0u8; 32];
        OsRng.fill_bytes(&mut root_key);
        let (chain_a2b, chain_b2a) = derive_directional_chains(&root_key);

        let mut alice_dh_sec = [0u8; 32];
        let mut bob_dh_sec = [0u8; 32];
        OsRng.fill_bytes(&mut alice_dh_sec);
        OsRng.fill_bytes(&mut bob_dh_sec);
        let alice_dh_pub = X25519Public::from(&X25519Secret::from(alice_dh_sec)).to_bytes();
        let bob_dh_pub = X25519Public::from(&X25519Secret::from(bob_dh_sec)).to_bytes();

        let alice = Self {
            is_initiator: true,
            base_epoch,
            send_chain: chain_a2b,
            send_chain_epoch: base_epoch,
            recv_chain: chain_b2a,
            recv_chain_epoch: base_epoch,
            my_dh_sec: alice_dh_sec,
            my_dh_pub: alice_dh_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: bob_dh_pub,
            prev_peer_dh_pub: None,
            consumed_recv_epochs: Vec::new(),
        };
        let bob = Self {
            is_initiator: false,
            base_epoch,
            send_chain: chain_b2a,
            send_chain_epoch: base_epoch,
            recv_chain: chain_a2b,
            recv_chain_epoch: base_epoch,
            my_dh_sec: bob_dh_sec,
            my_dh_pub: bob_dh_pub,
            staged_dh_sec: None,
            staged_dh_pub: None,
            peer_dh_pub: alice_dh_pub,
            prev_peer_dh_pub: None,
            consumed_recv_epochs: Vec::new(),
        };
        (alice, bob)
    }

    // Generates a staged next DH keypair to advertise inside an outgoing PURB header.
    pub fn ensure_staged_dh_pub(&mut self) -> [u8; 32] {
        if let Some(pub_k) = self.staged_dh_pub {
            return pub_k;
        }
        let mut next_sec = [0u8; 32];
        OsRng.fill_bytes(&mut next_sec);
        let next_pub = X25519Public::from(&X25519Secret::from(next_sec)).to_bytes();
        self.staged_dh_sec = Some(next_sec);
        self.staged_dh_pub = Some(next_pub);
        next_pub
    }

    pub fn derive_send_for_epoch(
        &mut self,
        epoch: u64,
        num_slots: usize,
    ) -> Result<EpochSlotMaterial, CryptoError> {
        if epoch <= self.send_chain_epoch {
            return Err(CryptoError::EpochExpired(epoch));
        }
        if epoch - self.send_chain_epoch > MAX_CHAIN_STEP_JUMP {
            return Err(CryptoError::EpochExpired(epoch));
        }

        let mut e = self.send_chain_epoch + 1;
        while e <= epoch {
            let (next_c, epoch_sec) = step_chain_kdf(&self.send_chain, e);
            self.send_chain.zeroize();
            self.send_chain = next_c;
            self.send_chain_epoch = e;
            if e == epoch {
                let mut mat = slot_material_from_secret(epoch, &epoch_sec, num_slots)?;
                let (p_mix, dv_mix) = mix_dh_keys(&mat, &self.my_dh_sec, &self.peer_dh_pub);
                mat.purb_key = p_mix;
                mat.dv_mac_key = dv_mix;
                return Ok(mat);
            }
            e += 1;
        }
        Err(CryptoError::EpochExpired(epoch))
    }

    // Derives bounded non-mutating candidate receive materials for epoch e within the active window.
    pub fn peek_recv_for_epoch(
        &mut self,
        target_epoch: u64,
        latest_epoch: u64,
        num_slots: usize,
    ) -> Result<Vec<EpochSlotMaterial>, CryptoError> {
        if target_epoch <= self.base_epoch {
            return Err(CryptoError::EpochExpired(target_epoch));
        }
        let window_floor = latest_epoch.saturating_sub(MAX_SKIP_EPOCHS);
        if target_epoch < window_floor || target_epoch < self.recv_chain_epoch {
            return Err(CryptoError::EpochExpired(target_epoch));
        }
        if self.consumed_recv_epochs.contains(&target_epoch) {
            return Err(CryptoError::EpochExpired(target_epoch));
        }
        if target_epoch - self.recv_chain_epoch > MAX_CHAIN_STEP_JUMP {
            return Err(CryptoError::EpochExpired(target_epoch));
        }

        while self.recv_chain_epoch < window_floor {
            let next_e = self.recv_chain_epoch + 1;
            let (next_c, mut sec) = step_chain_kdf(&self.recv_chain, next_e);
            sec.zeroize();
            self.recv_chain.zeroize();
            self.recv_chain = next_c;
            self.recv_chain_epoch = next_e;
        }
        self.consumed_recv_epochs.retain(|&e| e >= window_floor);

        let mut cursor = self.recv_chain;
        let mut e = self.recv_chain_epoch + 1;
        let mut found_secret = None;
        while e <= target_epoch {
            let (next_c, sec) = step_chain_kdf(&cursor, e);
            cursor.zeroize();
            cursor = next_c;
            if e == target_epoch {
                found_secret = Some(sec);
                break;
            }
            e += 1;
        }
        cursor.zeroize();

        let mut sec = found_secret.ok_or(CryptoError::EpochExpired(target_epoch))?;
        let base = slot_material_from_secret(target_epoch, &sec, num_slots)?;
        sec.zeroize();

        let mut candidates = Vec::with_capacity(4);
        let mut push_pair = |my_sec: &[u8; 32], peer_pub: &[u8; 32], is_staged: bool| {
            let (p_mix, dv_mix) = mix_dh_keys(&base, my_sec, peer_pub);
            candidates.push(EpochSlotMaterial {
                epoch: base.epoch,
                slot_primary: base.slot_primary,
                slot_secondary: base.slot_secondary,
                purb_key: p_mix,
                dv_mac_key: dv_mix,
                used_staged_dh: is_staged,
            });
        };

        if let Some(staged_sec) = &self.staged_dh_sec {
            push_pair(staged_sec, &self.peer_dh_pub, true);
            if let Some(prev_peer) = &self.prev_peer_dh_pub {
                push_pair(staged_sec, prev_peer, true);
            }
        }
        push_pair(&self.my_dh_sec, &self.peer_dh_pub, false);
        if let Some(prev_peer) = &self.prev_peer_dh_pub {
            push_pair(&self.my_dh_sec, prev_peer, false);
        }

        Ok(candidates)
    }

    pub fn mark_recv_consumed(
        &mut self,
        epoch: u64,
        used_staged_dh: bool,
        new_peer_dh_pub: Option<[u8; 32]>,
    ) {
        if !self.consumed_recv_epochs.contains(&epoch) {
            self.consumed_recv_epochs.push(epoch);
        }
        if used_staged_dh {
            if let (Some(staged_sec), Some(staged_pub)) =
                (self.staged_dh_sec.take(), self.staged_dh_pub.take())
            {
                self.my_dh_sec.zeroize();
                self.my_dh_sec = staged_sec;
                self.my_dh_pub = staged_pub;
            }
        }
        if let Some(pk) = new_peer_dh_pub {
            if pk != [0u8; 32] && pk != self.peer_dh_pub {
                self.prev_peer_dh_pub = Some(self.peer_dh_pub);
                self.peer_dh_pub = pk;
            }
        }
    }

    // Proves authorship deniability: a recipient holding the shared recv EpochSlotMaterial
    // can forge a valid PURB + designated-verifier MAC locally with zero sender involvement.
    #[allow(clippy::too_many_arguments)]
    pub fn forge_incoming_purb_as_recipient(
        &mut self,
        epoch: u64,
        num_slots: usize,
        msg_id: [u8; 16],
        chunk_idx: u16,
        total_chunks: u16,
        flags: u8,
        merkle_root: [u8; 32],
        payload: &[u8],
    ) -> Result<[u8; PURB_LEN], CryptoError> {
        let candidates = self.peek_recv_for_epoch(epoch, epoch, num_slots)?;
        let mat = candidates
            .iter()
            .find(|m| !m.used_staged_dh)
            .ok_or(CryptoError::EpochExpired(epoch))?;
        let purb = seal_purb_chunk(
            &mat.purb_key,
            &mat.dv_mac_key,
            msg_id,
            chunk_idx,
            total_chunks,
            flags,
            self.peer_dh_pub,
            merkle_root,
            payload,
        )?;
        let _ = compute_chunk_dv_mac(
            &mat.dv_mac_key,
            &msg_id,
            chunk_idx,
            total_chunks,
            flags,
            &self.peer_dh_pub,
            &merkle_root,
            payload,
        );
        Ok(purb)
    }

    pub fn current_window_slots(
        &mut self,
        sealed_epochs: &[u64],
        latest_epoch: u64,
        num_slots: usize,
    ) -> BTreeMap<u64, Vec<EpochSlotMaterial>> {
        let mut out = BTreeMap::new();
        for &ep in sealed_epochs {
            if let Ok(mats) = self.peek_recv_for_epoch(ep, latest_epoch, num_slots) {
                out.insert(ep, mats);
            }
        }
        out
    }
}
