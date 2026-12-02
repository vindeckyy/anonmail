use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const CLIENT_WRITE_REQ_FRAME: usize = 4608;
pub const CLIENT_WRITE_RESP_FRAME: usize = 256;
pub const CLIENT_PIR_REQ_FRAME: usize = 1024;
pub const CLIENT_PIR_RESP_FRAME: usize = 16896;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireDirection {
    Send,
    Recv,
}

pub type WireTapObserver = Arc<dyn Fn(WireDirection, usize) + Send + Sync>;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("SOCKS5 handshake failure: {0}")]
    Socks5(String),
    #[error("frame exceeds target padded capacity ({0} > {1})")]
    FrameTooLarge(usize, usize),
    #[error("frame AEAD decryption failed")]
    AeadFailed,
    #[error("serialization failure")]
    Serialization,
}

pub struct NoiseStream {
    stream: TcpStream,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_seq: u64,
    recv_seq: u64,
    tap: Option<WireTapObserver>,
}

impl Drop for NoiseStream {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

fn make_seq_nonce(seq: u64) -> XNonce {
    let mut bytes = [0u8; 24];
    bytes[16..24].copy_from_slice(&seq.to_le_bytes());
    *XNonce::from_slice(&bytes)
}

fn derive_session_keys(
    is_initiator: bool,
    shared: &[u8; 32],
    salt_init: &[u8; 16],
    salt_resp: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    let mut h_i2r = blake3::Hasher::new_derive_key("nmep-v1-wire-i2r");
    h_i2r.update(shared);
    h_i2r.update(salt_init);
    h_i2r.update(salt_resp);
    let k_i2r = *h_i2r.finalize().as_bytes();

    let mut h_r2i = blake3::Hasher::new_derive_key("nmep-v1-wire-r2i");
    h_r2i.update(shared);
    h_r2i.update(salt_init);
    h_r2i.update(salt_resp);
    let k_r2i = *h_r2i.finalize().as_bytes();

    if is_initiator {
        (k_i2r, k_r2i)
    } else {
        (k_r2i, k_i2r)
    }
}

pub async fn connect_raw_or_socks5(
    target: &str,
    socks5_proxy: Option<SocketAddr>,
) -> Result<TcpStream, WireError> {
    if let Some(proxy_addr) = socks5_proxy {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        stream.set_nodelay(true)?;
        // RFC 1928 greeting: SOCKS5, 1 auth method (no auth).
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp != [0x05, 0x00] {
            return Err(WireError::Socks5("proxy rejected no-auth greeting".into()));
        }

        let (host, port_str) = target
            .rsplit_once(':')
            .ok_or_else(|| WireError::Socks5("invalid host:port target".into()))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| WireError::Socks5("invalid port".into()))?;

        let mut req = Vec::with_capacity(7 + host.len());
        req.push(0x05);
        req.push(0x01); // CONNECT
        req.push(0x00);
        if let Ok(ip4) = host.parse::<std::net::Ipv4Addr>() {
            req.push(0x01);
            req.extend_from_slice(&ip4.octets());
        } else {
            let hbytes = host.as_bytes();
            if hbytes.len() > 255 {
                return Err(WireError::Socks5("hostname too long".into()));
            }
            req.push(0x03);
            req.push(hbytes.len() as u8);
            req.extend_from_slice(hbytes);
        }
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(WireError::Socks5(format!("CONNECT failed code {}", hdr[1])));
        }
        match hdr[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut rest).await?;
            }
            _ => return Err(WireError::Socks5("unknown ATYP in SOCKS5 reply".into())),
        }
        Ok(stream)
    } else {
        let stream = TcpStream::connect(target).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

impl NoiseStream {
    pub async fn connect(
        target: &str,
        socks5_proxy: Option<SocketAddr>,
        tap: Option<WireTapObserver>,
    ) -> Result<Self, WireError> {
        let mut stream = connect_raw_or_socks5(target, socks5_proxy).await?;

        let mut sec_bytes = [0u8; 32];
        let mut my_salt = [0u8; 16];
        OsRng.fill_bytes(&mut sec_bytes);
        OsRng.fill_bytes(&mut my_salt);
        let my_sec = X25519Secret::from(sec_bytes);
        let my_pub = X25519Public::from(&my_sec).to_bytes();

        let mut hello = [0u8; 48];
        hello[0..32].copy_from_slice(&my_pub);
        hello[32..48].copy_from_slice(&my_salt);
        stream.write_all(&hello).await?;

        let mut peer_hello = [0u8; 48];
        stream.read_exact(&mut peer_hello).await?;
        let mut peer_pub_bytes = [0u8; 32];
        let mut peer_salt = [0u8; 16];
        peer_pub_bytes.copy_from_slice(&peer_hello[0..32]);
        peer_salt.copy_from_slice(&peer_hello[32..48]);

        let shared = my_sec.diffie_hellman(&X25519Public::from(peer_pub_bytes));
        sec_bytes.zeroize();
        let (send_key, recv_key) =
            derive_session_keys(true, shared.as_bytes(), &my_salt, &peer_salt);

        Ok(Self {
            stream,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
            tap,
        })
    }

    pub async fn accept(mut stream: TcpStream) -> Result<Self, WireError> {
        stream.set_nodelay(true)?;
        let mut peer_hello = [0u8; 48];
        stream.read_exact(&mut peer_hello).await?;
        let mut peer_pub_bytes = [0u8; 32];
        let mut peer_salt = [0u8; 16];
        peer_pub_bytes.copy_from_slice(&peer_hello[0..32]);
        peer_salt.copy_from_slice(&peer_hello[32..48]);

        let mut sec_bytes = [0u8; 32];
        let mut my_salt = [0u8; 16];
        OsRng.fill_bytes(&mut sec_bytes);
        OsRng.fill_bytes(&mut my_salt);
        let my_sec = X25519Secret::from(sec_bytes);
        let my_pub = X25519Public::from(&my_sec).to_bytes();

        let mut hello = [0u8; 48];
        hello[0..32].copy_from_slice(&my_pub);
        hello[32..48].copy_from_slice(&my_salt);
        stream.write_all(&hello).await?;

        let shared = my_sec.diffie_hellman(&X25519Public::from(peer_pub_bytes));
        sec_bytes.zeroize();
        let (send_key, recv_key) =
            derive_session_keys(false, shared.as_bytes(), &peer_salt, &my_salt);

        Ok(Self {
            stream,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
            tap: None,
        })
    }

    pub async fn send_padded<T: Serialize>(
        &mut self,
        msg: &T,
        padded_inner_len: usize,
    ) -> Result<(), WireError> {
        let body = postcard::to_stdvec(msg).map_err(|_| WireError::Serialization)?;
        if 4 + body.len() > padded_inner_len {
            return Err(WireError::FrameTooLarge(4 + body.len(), padded_inner_len));
        }

        let mut plain = vec![0u8; padded_inner_len];
        OsRng.fill_bytes(&mut plain[4 + body.len()..]);
        plain[0..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
        plain[4..4 + body.len()].copy_from_slice(&body);

        self.write_encrypted_frame(&plain).await
    }

    pub async fn send_var<T: Serialize>(&mut self, msg: &T) -> Result<(), WireError> {
        let body = postcard::to_stdvec(msg).map_err(|_| WireError::Serialization)?;
        let mut plain = Vec::with_capacity(4 + body.len());
        plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
        plain.extend_from_slice(&body);
        self.write_encrypted_frame(&plain).await
    }

    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<T, WireError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if !(16..=32 * 1024 * 1024).contains(&ct_len) {
            return Err(WireError::Serialization);
        }
        let mut ct = vec![0u8; ct_len];
        self.stream.read_exact(&mut ct).await?;
        if let Some(tap) = &self.tap {
            tap(WireDirection::Recv, 4 + ct.len());
        }

        let nonce = make_seq_nonce(self.recv_seq);
        self.recv_seq += 1;
        let cipher = XChaCha20Poly1305::new((&self.recv_key).into());
        let plain = cipher
            .decrypt(&nonce, ct.as_slice())
            .map_err(|_| WireError::AeadFailed)?;
        if plain.len() < 4 {
            return Err(WireError::Serialization);
        }
        let payload_len = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
        if 4 + payload_len > plain.len() {
            return Err(WireError::Serialization);
        }
        postcard::from_bytes(&plain[4..4 + payload_len]).map_err(|_| WireError::Serialization)
    }

    async fn write_encrypted_frame(&mut self, plain: &[u8]) -> Result<(), WireError> {
        let nonce = make_seq_nonce(self.send_seq);
        self.send_seq += 1;
        let cipher = XChaCha20Poly1305::new((&self.send_key).into());
        let ct = cipher
            .encrypt(&nonce, plain)
            .map_err(|_| WireError::AeadFailed)?;
        let frame_len = (ct.len() as u32).to_le_bytes();
        self.stream.write_all(&frame_len).await?;
        self.stream.write_all(&ct).await?;
        if let Some(tap) = &self.tap {
            tap(WireDirection::Send, 4 + ct.len());
        }
        Ok(())
    }
}
