//! 0x9B challenge message parsing and RSB1 blob decode.

use rustblox_protocol::bytes::compact_varint_decode;
use rustblox_protocol::xxh32::xxh32;

#[derive(Debug, Clone)]
pub struct Challenge {
    pub u1: u32,
    pub u2: u32,
    pub blob: Vec<u8>,
}

fn le32(d: &[u8]) -> u32 {
    u32::from_le_bytes([d[0], d[1], d[2], d[3]])
}

pub fn extract_challenge(msg: &[u8]) -> Result<Challenge, String> {
    if msg.len() < 13 || msg[0] != 0x9B {
        return Err("not a 0x9B message".into());
    }
    let u1 = le32(&msg[1..5]);
    let u2 = le32(&msg[5..9]);
    let ln = le32(&msg[9..13]) as usize;
    if ln > msg.len() - 13 {
        return Err("truncated 0x9B blob".into());
    }
    Ok(Challenge {
        u1,
        u2,
        blob: msg[13..13 + ln].to_vec(),
    })
}

/// Scan compactVarint-framed stream for first complete 0x9B frame.
pub fn find_challenge_frame(d: &[u8]) -> Option<(usize, usize)> {
    let mut off = 0usize;
    while off < d.len() {
        let mut v = 0u64;
        let k = compact_varint_decode(&d[off..], &mut v);
        if k == 0 {
            return None;
        }
        if v == 0 {
            off += k;
            continue;
        }
        if v > (d.len() - off - k) as u64 {
            return None;
        }
        let mlen = v as usize;
        if mlen >= 13 && d[off + k] == 0x9B {
            return Some((off + k, mlen));
        }
        off += k + mlen;
    }
    None
}

const MAGIC: [u8; 4] = *b"RSB1";
const ADD: [u8; 4] = [0x00, 0xD7, 0xAE, 0x85];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const MAX_WIRE: u32 = 64 << 20;

pub fn decode_blob(blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 13 {
        return Err("blob too short".into());
    }
    let mut key = [0u8; 4];
    for i in 0..4 {
        key[i] = (blob[i] ^ MAGIC[i]).wrapping_add(ADD[i]);
    }
    let mut dec = vec![0u8; blob.len()];
    for p in 0..blob.len() {
        let k = ((41usize.wrapping_mul(p)).wrapping_add(key[p & 3] as usize) & 0xff) as u8;
        dec[p] = blob[p] ^ k;
    }
    let want = u32::from_le_bytes(key);
    let got = xxh32(&dec, 0x2A);
    if got != want {
        return Err(format!("checksum mismatch: got 0x{:08x} want 0x{:08x}", got, want));
    }
    let mode = le32(&dec[4..8]);
    let payload = &dec[8..];
    if mode == 0 {
        return Ok(payload.to_vec());
    }
    if mode > MAX_WIRE {
        return Err("zstd output size unreasonable".into());
    }
    if payload.len() < 4 || payload[..4] != ZSTD_MAGIC {
        return Err("zstd magic missing".into());
    }
    let mut out = vec![0u8; mode as usize];
    let mut dec = ruzstd::decoding::FrameDecoder::new();
    dec.decode_all(payload, &mut out).map_err(|e| format!("zstd: {}", e))?;
    Ok(out)
}
