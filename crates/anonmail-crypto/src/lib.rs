pub mod elligator2;
pub mod locked_mem;
pub mod pir;
pub mod pq_ratchet;
pub mod purb;
pub mod vdpf;

pub use pq_ratchet::checked_x25519;

use thiserror::Error;

pub const PURB_LEN: usize = 4096;
pub const MIN_DOMAIN_BITS: u8 = 3;
pub const DEFAULT_DOMAIN_BITS: u8 = 10;
pub const DEFAULT_NUM_SLOTS: usize = 1 << DEFAULT_DOMAIN_BITS;
pub const MAX_DOMAIN_BITS: u8 = 14;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OS random number generator failure")]
    Rng,
    #[error("invalid domain bits {0}: expected 3..={MAX_DOMAIN_BITS}")]
    InvalidDomainBits(u8),
    #[error("slot index {0} out of range for slab of {1} slots")]
    SlotOutOfBounds(usize, usize),
    #[error("malformed VDPF key length or structure")]
    MalformedVdpfKey,
    #[error("slab length mismatch: expected {expected} slots, got {actual}")]
    SlabLengthMismatch { expected: usize, actual: usize },
    #[error("malformed PIR query mask length")]
    InvalidPirMask,
    #[error("AEAD encryption or authentication failure")]
    AeadFailed,
    #[error("invalid cryptographic key length or encoding")]
    InvalidKey,
    #[error("invalid ML-KEM ciphertext")]
    InvalidCiphertext,
    #[error("ML-KEM decapsulation failure")]
    DecapsFailed,
    #[error("invalid invite URI format")]
    InvalidInviteUri,
    #[error("message payload exceeds maximum multi-chunk limit")]
    MessageTooLarge,
    #[error("malformed PURB chunk payload or commitment mismatch")]
    MalformedPurb,
    #[error("designated-verifier MAC check failed")]
    InvalidMac,
    #[error("requested epoch {0} is older than retained forward-secret window")]
    EpochExpired(u64),
    #[error("resource limit exceeded")]
    ResourceLimitExceeded,
    #[error("anonymous page-aligned memory allocation failed")]
    MemoryAllocation,
    #[error("strict memory lock (mlock) failed")]
    MemoryLockFailed,
    #[error("invalid post-quantum rekey message or state")]
    InvalidPqRekey,
    #[error("serialization error")]
    Serialization,
}
