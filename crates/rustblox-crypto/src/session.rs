//! X25519 ephemeral keys + the BLAKE2b-512 KDF that splits rx/tx keys.

use blake2::Digest;
use x25519_dalek::{PublicKey, StaticSecret};

use super::Result;

/// Our ephemeral X25519 secret and public key.
#[derive(Debug, Clone)]
pub struct SessionKeys {
    pub secret: [u8; 32],
    pub public: [u8; 32],
    /// client -> server handshake AEAD key
    pub tx: [u8; 32],
    /// server -> client handshake AEAD key
    pub rx: [u8; 32],
    /// client -> server datagram AEAD key
    pub data_tx: [u8; 32],
    /// server -> client datagram AEAD key
    pub data_rx: [u8; 32],
}

impl SessionKeys {
    /// Generate a fresh ephemeral X25519 keypair.
    pub fn generate() -> Result<Self> {
        let secret_key = StaticSecret::random();
        let public_key = PublicKey::from(&secret_key);
        Ok(Self {
            secret: secret_key.to_bytes(),
            public: public_key.to_bytes(),
            tx: [0; 32],
            rx: [0; 32],
            data_tx: [0; 32],
            data_rx: [0; 32],
        })
    }

    /// Derive the handshake rx/tx keys from the peer's public key.
    pub fn install(&mut self, peer_pub: &[u8; 32]) -> Result<()> {
        let (rx, tx) = derive_pair(&self.secret, &self.public, peer_pub)?;
        self.rx = rx;
        self.tx = tx;
        Ok(())
    }

    /// Derive the post-handshake datagram rx/tx keys from the server's
    /// data key (reconstructed from the Reply2 tail).
    pub fn install_data(&mut self, peer_pub: &[u8; 32]) -> Result<()> {
        let (rx, tx) = derive_pair(&self.secret, &self.public, peer_pub)?;
        self.data_rx = rx;
        self.data_tx = tx;
        Ok(())
    }
}

/// BLAKE2b-512(shared || our_pub || peer_pub); rx = digest[0..32],
/// tx = digest[32..64].
fn derive_pair(
    our_priv: &[u8; 32],
    our_pub: &[u8; 32],
    peer_pub: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let our_secret = StaticSecret::from(*our_priv);
    let peer_secret = StaticSecret::from(*peer_pub);
    let peer_public = PublicKey::from(&peer_secret);
    let shared = our_secret.diffie_hellman(&peer_public);
    let mut data = [0u8; 96];
    data[..32].copy_from_slice(&shared.to_bytes());
    data[32..64].copy_from_slice(our_pub);
    data[64..].copy_from_slice(peer_pub);
    let digest = blake2b512(&data)?;
    Ok((
        digest[..32].try_into().unwrap(),
        digest[32..].try_into().unwrap(),
    ))
}

pub fn blake2b512(data: &[u8]) -> Result<[u8; 64]> {
    let mut h = blake2::Blake2b512::new();
    h.update(data);
    let out = h.finalize();
    let mut o = [0u8; 64];
    o.copy_from_slice(&out);
    Ok(o)
}
