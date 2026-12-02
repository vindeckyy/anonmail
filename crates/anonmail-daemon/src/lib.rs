pub mod clearnet;
pub mod engine;
pub mod quorum_server;
pub mod wire;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wire protocol error: {0}")]
    Wire(#[from] wire::WireError),
    #[error("crypto error: {0}")]
    Crypto(#[from] anonmail_crypto::CryptoError),
    #[error("vault error: {0}")]
    Vault(#[from] anonmail_vault::VaultError),
    #[error("airlock error: {0}")]
    Airlock(#[from] anonmail_airlock::AirlockError),
    #[error("contact '{0}' not found or still pending intro")]
    ContactUnavailable(String),
    #[error("invalid control address {0}: must be loopback")]
    NonLoopbackControl(std::net::SocketAddr),
    #[error("quorum configuration error: {0}")]
    Config(String),
    #[error("RPC serialization error")]
    Serialization,
}
