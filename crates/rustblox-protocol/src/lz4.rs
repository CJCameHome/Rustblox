//! LZ4 block format (port of the native `lz4_block_decompress` in
//! `client/src/raknet/protocol.cpp`).

/// Decompress one LZ4 block. `expected` is the exact output size.
/// Returns (output, bytes consumed).
pub fn lz4_block_decompress(src: &[u8], n: usize, expected: usize) -> Result<(Vec<u8>, usize), String> {
    let mut out: Vec<u8> = Vec::new();
    out.reserve(expected);
    let mut p: usize = 0;
    while out.len() < expected {
        if p >= n {
            return Err("LZ4 token truncated".into());
        }
        let token = src[p];
        p += 1;
        let mut literals = (token >> 4) as usize;
        if literals == 15 {
            loop {
                if p >= n {
                    return Err("LZ4 literal length truncated".into());
                }
                let b = src[p];
                p += 1;
                literals = literals.saturating_add(b as usize);
                if b != 255 {
                    break;
                }
            }
        }
        if literals > expected - out.len() {
            return Err("LZ4 literal run exceeds output".into());
        }
        if literals > n - p {
            return Err("LZ4 literals truncated".into());
        }
        out.extend_from_slice(&src[p..p + literals]);
        p += literals;
        if out.len() == expected {
            break;
        }
        if p + 2 > n {
            return Err("LZ4 match offset truncated".into());
        }
        let offset = ((src[p] as usize) | ((src[p + 1] as usize) << 8)) as usize;
        p += 2;
        if offset == 0 || offset > out.len() {
            return Err("LZ4 match offset out of range".into());
        }
        let mut match_len = (token & 0x0f) as usize + 4;
        if (token & 0x0f) == 15 {
            loop {
                if p >= n {
                    return Err("LZ4 match length truncated".into());
                }
                let b = src[p];
                p += 1;
                match_len = match_len.saturating_add(b as usize);
                if b != 255 {
                    break;
                }
            }
        }
        if match_len > expected - out.len() {
            return Err("LZ4 match exceeds output".into());
        }
        let from = out.len() - offset;
        for i in 0..match_len {
            let b = out[from + i];
            out.push(b);
        }
    }
    if out.len() != expected {
        return Err("LZ4 output size mismatch".into());
    }
    Ok((out, p))
}
