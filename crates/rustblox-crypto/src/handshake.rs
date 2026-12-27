//! Handshake AEAD: IETF ChaCha20-Poly1305 with nonce "UniqueNumber".
//!
//! Buffer layout (in place):
//!   [0 .. aadlen)                  AAD
//!   [aadlen .. nonce_off)          plaintext (sealed in place)
//!   [nonce_off .. nonce_off+12)    nonce
//!   [nonce_off+12 .. nonce_off+28) tag

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};

pub const HANDSHAKE_NONCE: [u8; 12] = *b"UniqueNumber";

fn nonce() -> Nonce {
    let mut n = Nonce::default();
    n.copy_from_slice(&HANDSHAKE_NONCE);
    n
}

/// Seal `buf[0..total)` in place. Returns false on a bad buffer.
pub fn aead_seal_buf(
    key: &[u8; 32],
    buf: &mut [u8],
    total: usize,
    nonce_off: usize,
    aadlen: usize,
) -> bool {
    if total < nonce_off + 28 || nonce_off < aadlen || buf.len() < total {
        return false;
    }
    let cipher = match ChaCha20Poly1305::new_from_slice(key) { Ok(c) => c, Err(_) => return false };
    let aad = buf[..aadlen].to_vec(); let pt = buf[aadlen..nonce_off].to_vec();
    let ct = match cipher.encrypt(&nonce(), Payload { msg: &pt, aad: &aad }) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if ct.len() < 16 {
        return false;
    }
    let (ctxt, tag) = ct.split_at(ct.len() - 16);
    buf[aadlen..nonce_off].copy_from_slice(ctxt);
    buf[nonce_off..nonce_off + 12].copy_from_slice(&HANDSHAKE_NONCE);
    buf[nonce_off + 12..nonce_off + 28].copy_from_slice(tag);
    true
}


/// Verify + open the same layout into `out`. Returns plaintext length.
pub fn aead_open_buf(
    key: &[u8; 32],
    buf: &[u8],
    total: usize,
    nonce_off: usize,
    aadlen: usize,
    out: &mut [u8],
) -> Option<usize> {
    if total < nonce_off + 28 || nonce_off < aadlen || out.len() < nonce_off - aadlen {
        return None;
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let aad = &buf[..aadlen];
    let ct = &buf[aadlen..nonce_off];
    let mut sealed = ct.to_vec();
    sealed.extend_from_slice(&buf[nonce_off + 12..nonce_off + 28]);
    let pt = cipher.decrypt(&nonce(), Payload { msg: &sealed, aad }).ok()?;
    if pt.len() > out.len() {
        return None;
    }
    out[..pt.len()].copy_from_slice(&pt);
    Some(pt.len())
}
