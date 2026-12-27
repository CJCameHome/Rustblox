//! Application-packet parsers: 0x93 network settings, 0xA9 compressed
//! (LZ4), 0x86 instance pairs, and chat 0x87/0x88/0x8b/0x8c.

use crate::bytes::read_uleb;
use crate::lz4::lz4_block_decompress;

pub const kMaxDecompressed: usize = 16 << 20;
pub const kMaxChatBody: usize = 1010;

#[derive(Debug, Clone)]
pub struct NetworkSetting {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct NetworkSettings {
    pub flags: u8,
    pub settings: Vec<NetworkSetting>,
}

pub fn parse_network_settings(d: &[u8], n: usize) -> Result<NetworkSettings, String> {
    let mut out = NetworkSettings { flags: 0, settings: Vec::new() };
    // Live callers pass the payload after the app id; offline captures and
    // the unit vector include the id.
    let p = if n >= 4 && d[0] == 0x93 { 1 } else { 0 };
    if n - p < 3 {
        return Err("truncated 0x93 settings header".into());
    }
    out.flags = d[p];
    let count = ((d[p + 1] as usize) << 8) | d[p + 2] as usize;
    let mut p = p + 3;
    for i in 0..count {
        if p + 2 > n {
            return Err(format!("truncated 0x93 name length at entry {}", i));
        }
        let nlen = ((d[p] as usize) << 8) | d[p + 1] as usize;
        p += 2;
        if p + nlen + 2 > n {
            return Err(format!("truncated 0x93 name at entry {}", i));
        }
        let name = String::from_utf8_lossy(&d[p..p + nlen]).into_owned();
        p += nlen;
        if p + 2 > n {
            return Err(format!("truncated 0x93 value length at entry {}", i));
        }
        let vlen = ((d[p] as usize) << 8) | d[p + 1] as usize;
        p += 2;
        if p + vlen > n {
            return Err(format!("truncated 0x93 value at entry {}", i));
        }
        let value = String::from_utf8_lossy(&d[p..p + vlen]).into_owned();
        p += vlen;
        out.settings.push(NetworkSetting { name, value });
    }
    if p != n {
        return Err(format!("0x93 has {} trailing bytes", n - p));
    }
    Ok(out)
}

/// Decompress a 0xA9 compressed app packet. The payload may include the
/// optional 0x1B timestamp prefix (0xA9 at byte 9).
pub fn decompress_compressed_app(d: &[u8], n: usize) -> Result<Vec<u8>, String> {
    let mut p = 0usize;
    if n >= 10 && d[0] == 0x1b {
        if d[9] != 0xa9 {
            return Err("0x1B timestamp does not contain 0xA9 at byte 9".into());
        }
        p = 9;
    }
    if p >= n || d[p] != 0xa9 {
        return Err("not a 0xA9 compressed packet".into());
    }
    p += 1;
    let mut off = p;
    let decompressed = read_uleb(d, n, &mut off, &mut None)?;
    if decompressed == 0 || decompressed > kMaxDecompressed as u64 {
        return Err("0xA9 decompressed size out of range".into());
    }
    let expected = decompressed as usize;
    let source_off = off;
    let (decoded, consumed) = lz4_block_decompress(&d[source_off..], n - source_off, expected)?;
    let trailing = (n - source_off) - consumed;
    if trailing != 0 && trailing != 2 {
        return Err(format!("0xA9 has {} trailing bytes after LZ4 block", trailing));
    }
    Ok(decoded)
}

#[derive(Debug, Clone)]
pub struct AppInstancePair {
    pub ref_a: u32,
    pub ref_kind: u8,
    pub ref_b: u32,
    pub state: u8,
    pub flag: u8,
}

pub fn parse_app_instance_pairs(d: &[u8], n: usize) -> Result<Vec<AppInstancePair>, String> {
    let mut out = Vec::new();
    let p = if n >= 2 && d[0] == 0x86 { 1 } else { 0 };
    if p >= n || d[p] != 0x01 {
        return Err("0x86 version is not 0x01".into());
    }
    let p = p + 1;
    let bytes = n - p;
    if bytes == 0 || bytes % 11 != 0 {
        return Err("0x86 body is not a whole number of 11-byte records".into());
    }
    for i in 0..bytes / 11 {
        let o = p + i * 11;
        let r = AppInstancePair {
            ref_a: ((d[o] as u32) | ((d[o + 1] as u32) << 8) | ((d[o + 2] as u32) << 16) | ((d[o + 3] as u32) << 24)),
            ref_kind: d[o + 4],
            ref_b: ((d[o + 5] as u32) | ((d[o + 6] as u32) << 8) | ((d[o + 7] as u32) << 16) | ((d[o + 8] as u32) << 24)),
            state: d[o + 9],
            flag: d[o + 10],
        };
        if r.ref_kind != 0x01 {
            return Err(format!("0x86 record {} has an unknown reference kind", i));
        }
        out.push(r);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct AppChat {
    pub id: u8,
    pub has_sender: bool,
    pub sender_low: u32,
    pub sender_high: u32,
    pub has_target: bool,
    pub target_low: u32,
    pub target_high: u32,
    pub message: String,
    pub has_flag0: bool,
    pub flag0: bool,
    pub has_flag1: bool,
    pub flag1: bool,
}

fn read_player_pair(d: &[u8], n: usize, p: &mut usize) -> Result<(u32, u32), String> {
    let mut off = *p;
    let v = read_uleb(d, n, &mut off, &mut None)?;
    if v > 0xffffffff {
        return Err("chat player low half does not fit u32".into());
    }
    if off + 4 > n {
        return Err("truncated chat player high half".into());
    }
    let low = v as u32;
    let high = ((d[off] as u32) | ((d[off + 1] as u32) << 8) | ((d[off + 2] as u32) << 16) | ((d[off + 3] as u32) << 24)) as u32;
    *p = off + 4;
    Ok((low, high))
}

pub fn parse_app_chat(d: &[u8], n: usize) -> Result<AppChat, String> {
    let mut out = AppChat {
        id: 0,
        has_sender: false,
        sender_low: 0,
        sender_high: 0,
        has_target: false,
        target_low: 0,
        target_high: 0,
        message: String::new(),
        has_flag0: false,
        flag0: false,
        has_flag1: false,
        flag1: false,
    };
    if n > kMaxChatBody {
        return Err("chat body exceeds native 1010-byte limit".into());
    }
    if n < 1 {
        return Err("truncated chat id".into());
    }
    let id = d[0];
    if id != 0x87 && id != 0x88 && id != 0x8b && id != 0x8c {
        return Err("not a 0x87/0x88/0x8b/0x8c chat message".into());
    }
    out.id = id;
    let mut p = 1usize;
    if id != 0x8b {
        out.has_sender = true;
        let (low, high) = read_player_pair(d, n, &mut p)?;
        out.sender_low = low;
        out.sender_high = high;
    }
    if id == 0x8c {
        out.has_target = true;
        let (low, high) = read_player_pair(d, n, &mut p)?;
        out.target_low = low;
        out.target_high = high;
    }
    if p + 4 > n {
        return Err("truncated chat message length".into());
    }
    let len = ((d[p] as usize) | ((d[p + 1] as usize) << 8) | ((d[p + 2] as usize) << 16) | ((d[p + 3] as usize) << 24)) as usize;
    p += 4;
    if len > n - p {
        return Err("chat message length overruns body".into());
    }
    out.message = String::from_utf8_lossy(&d[p..p + len]).into_owned();
    p += len;
    if p < n {
        out.has_flag0 = true;
        out.flag0 = d[p] != 0;
        p += 1;
    }
    if p < n {
        out.has_flag1 = true;
        out.flag1 = d[p] != 0;
        p += 1;
    }
    if p != n {
        return Err("chat has trailing bytes after two flags".into());
    }
    Ok(out)
}
