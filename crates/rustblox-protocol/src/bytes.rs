//! Low-level encoding helpers (ports of `common/util.h`).

/// Roblox compact varint (top-2-bit size scheme).
pub fn compact_varint_encode(out: &mut Vec<u8>, v: u64) {
    if v < 0x40 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.push(0x40 | ((v >> 8) as u8));
        out.push((v & 0xff) as u8);
    } else if v < 0x4000_0000 {
        out.push(0x80 | ((v >> 24) as u8));
        out.push(((v >> 16) & 0xff) as u8);
        out.push(((v >> 8) & 0xff) as u8);
        out.push((v & 0xff) as u8);
    } else {
        out.push(0xc0 | ((v >> 56) as u8));
        for i in (0..7).rev() {
            out.push(((v >> (8 * i)) & 0xff) as u8);
        }
    }
}

/// Decode a compact varint at `p`. Returns bytes consumed, or 0 if the
/// buffer is too short.
pub fn compact_varint_decode(p: &[u8], v: &mut u64) -> usize {
    if p.is_empty() {
        return 0;
    }
    let n = 1usize << (p[0] >> 6);
    if p.len() < n {
        return 0;
    }
    let mut val = (p[0] & 0x3f) as u64;
    for i in 1..n {
        val = (val << 8) | p[i] as u64;
    }
    *v = val;
    n
}

/// Unsigned LEB128.
pub fn leb128_encode(out: &mut Vec<u8>, v: u64) {
    let mut v = v;
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            out.push(b | 0x80);
        } else {
            out.push(b);
            break;
        }
    }
}

/// Frame payload = compactVarint(len) + payload.
pub fn frame_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    compact_varint_encode(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

/// Stream header: [06 01 app][u32 BE chan].
pub fn stream_header(app: u8, chan: u64) -> Vec<u8> {
    let mut out = vec![0x06, 0x01, app];
    out.extend_from_slice(&chan.to_be_bytes()[4..]);
    out
}

/// Percent-decode.
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = hexval(b[i + 1]);
            let lo = hexval(b[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Read a ULEB128 varint at `off`; advances `*off`.
pub fn read_uleb(
    d: &[u8],
    n: usize,
    off: &mut usize,
    err: &mut Option<String>,
) -> Result<u64, String> {
    let mut p = *off;
    let mut value: u64 = 0;
    let mut shift = 0u32;
    for _ in 0..9 {
        if p >= n {
            *off = p;
            return Err("truncated varint".into());
        }
        let b = d[p];
        p += 1;
        if shift >= 64 {
            return Err("varint overflow".into());
        }
        let part = ((b & 0x7f) as u64) << shift;
        if (part >> shift) != (b & 0x7f) as u64 {
            return Err("varint overflow".into());
        }
        value |= part;
        if (b & 0x80) == 0 {
            *off = p;
            return Ok(value);
        }
        shift += 7;
    }
    return Err("varint larger than maximum size".into());
}

/// Be32 / Le32 readers.
pub fn be32(d: &[u8]) -> u32 {
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}
pub fn le32(d: &[u8]) -> u32 {
    u32::from_le_bytes([d[0], d[1], d[2], d[3]])
}
