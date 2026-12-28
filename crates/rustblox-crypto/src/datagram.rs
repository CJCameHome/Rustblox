//! Post-handshake datagram framing: AES-256-GCM, frame =
//! [ciphertext][u16 counter hint LE][tag 16], nonce = LE64(counter) || "mbeR".

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};

pub const DATA_COUNTER_BASE: u64 = 0x754E_6575_7169_6E55;

pub fn counter_from_hint(hint: u16, last: u64) -> u64 {
    let mut c = (last & !0xffffu64) | hint as u64;
    if c < last && last - c > 0x8000 {
        c += 0x10000;
    } else if c > last && c - last > 0x8000 {
        c -= 0x10000;
    }
    c
}

pub fn datagram_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n[8..].copy_from_slice(b"mbeR");
    n
}

type GcmNonce = aes_gcm::Nonce<aes_gcm::aes::cipher::consts::U12>;

fn nonce(counter: u64) -> GcmNonce {
    let mut n = GcmNonce::default();
    n.copy_from_slice(&datagram_nonce(counter));
    n
}

/// Seal into frame = ciphertext || hint_le || tag. Returns None on failure.
pub fn datagram_seal(key: &[u8; 32], counter: u64, pt: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let ct = cipher.encrypt(&nonce(counter), Payload::from(pt)).ok()?;
    if ct.len() < 16 {
        return None;
    }
    let hint = (counter & 0xffff) as u16;
    let mut frame = Vec::with_capacity(ct.len() + 2);
    frame.extend_from_slice(&ct[..ct.len() - 16]);
    frame.extend_from_slice(&hint.to_le_bytes());
    frame.extend_from_slice(&ct[ct.len() - 16..]);
    Some(frame)
}

/// Open a datagram; tries counters near the hint. Returns (plaintext, counter).
pub fn datagram_open(key: &[u8; 32], frame: &[u8], last_counter: u64) -> Option<(Vec<u8>, u64)> {
    if frame.len() < 18 {
        return None;
    }
    let ctlen = frame.len() - 18;
    let hint = u16::from_le_bytes([frame[ctlen], frame[ctlen + 1]]);
    let near = counter_from_hint(hint, last_counter);
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let mut sealed = Vec::with_capacity(ctlen + 16);
    sealed.extend_from_slice(&frame[..ctlen]);
    sealed.extend_from_slice(&frame[ctlen + 2..]);
    for i in 0..17u32 {
        let c = near.wrapping_add((i as i64 - 8) as u64);
        if let Ok(pt) = cipher.decrypt(&nonce(c), Payload::from(&sealed[..])) {
            return Some((pt, c));
        }
    }
    None
}
