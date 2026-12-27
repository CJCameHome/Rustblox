//! AES-128 single-block ECB (the join-message seal's block primitive).

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};

/// Encrypt one 16-byte block with AES-128-ECB (no padding).
pub fn aes128_ecb_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let key = GenericArray::from(*key);
    let cipher = Aes128::new(&key);
    let mut b = GenericArray::from(*block);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    out
}

/// Decrypt one 16-byte block with AES-128-ECB (no padding).
pub fn aes128_ecb_decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let key = GenericArray::from(*key);
    let cipher = Aes128::new(&key);
    let mut b = GenericArray::from(*block);
    cipher.decrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    out
}
