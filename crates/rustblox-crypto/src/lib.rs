//! Session cryptography for the rustblox headless Roblox client.
//!
//! X25519 ephemeral keys, the BLAKE2b-512 KDF, the handshake
//! ChaCha20-Poly1305 AEAD, the post-handshake AES-256-GCM datagram framing,
//! and the AES-128 single-block ECB primitive used by the join-message seal.

pub mod session;
pub mod aes;
pub mod handshake;
pub mod datagram;

pub use session::{SessionKeys, blake2b512};
pub use aes::{aes128_ecb_encrypt_block, aes128_ecb_decrypt_block};
pub use handshake::{aead_open_buf, aead_seal_buf, HANDSHAKE_NONCE};
pub use datagram::{counter_from_hint, datagram_nonce, datagram_open, datagram_seal, DATA_COUNTER_BASE};

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Error type for the crypto crate.
#[derive(Debug)]
pub struct CryptoError;
impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "crypto error")
    }
}
impl std::error::Error for CryptoError {}
