pub mod imap_local;
pub mod sanitizer;
pub mod smtp_local;

use std::net::SocketAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AirlockError {
    #[error("refusing non-loopback bind address {0}: airlock bridges are strictly local")]
    NonLoopbackBind(SocketAddr),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed RFC 5322 / MIME message")]
    MalformedMime,
    #[error("no recipient petname found in message")]
    MissingRecipient,
}

pub fn ensure_loopback(addr: SocketAddr) -> Result<(), AirlockError> {
    if !addr.ip().is_loopback() {
        return Err(AirlockError::NonLoopbackBind(addr));
    }
    Ok(())
}
