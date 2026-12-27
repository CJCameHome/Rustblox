//! Wire bytecode -> standard Luau bytecode (opcode rewrite).

use crate::tables::{OPLEN, REMAP};

#[derive(Debug, Default)]
pub struct Stats {
    pub protos: i32,
    pub starts: i32,
    pub bad_walk: bool,
    pub bad_proto: i32,
}

const MASK1: u64 = 0x8294_0000_3F02_323;
const MASK2: u64 = 0x0001_7E7B;

fn op_length(std_op: i32) -> u64 {
    let v2 = std_op - 7;
    if (0..=0x3B).contains(&v2) && ((MASK1 >> (v2 as u32)) & 1) == 1 {
        return 2;
    }
    let v4 = std_op - 74;
    if (0..=0x10).contains(&v4) && ((MASK2 >> (v4 as u32)) & 1) == 1 {
        return 2;
    }
    1
}

fn varint(buf: &[u8], off: &mut usize) -> bool {
    // returns via helper below using Option; this shim unused
    let _ = (buf, off);
    false
}

fn read_varint(buf: &[u8], off: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    let mut sh = 0u32;
    loop {
        if *off >= buf.len() {
            return None;
        }
        let b = buf[*off];
        *off += 1;
        v |= (((b & 0x7F) as u64) << sh);
        if (b & 0x80) == 0 {
            return Some(v);
        }
        sh += 7;
        if sh > 63 {
            return None;
        }
    }
}

struct Proto {
    code_off: usize,
    size_code: u64,
}

fn parse_protos(buf: &[u8]) -> Result<Vec<Proto>, String> {
    let mut off = 0usize;
    if buf.is_empty() {
        return Err("empty program".into());
    }
    off += 1; // version
    if off >= buf.len() {
        return Err("truncated header".into());
    }
    let tv = buf[off];
    off += 1;
    let n_strings = read_varint(buf, &mut off).ok_or("bad string count")?;
    for _ in 0..n_strings {
        let ln = read_varint(buf, &mut off).ok_or("bad string table")?;
        if ln > (buf.len() - off) as u64 {
            return Err("bad string table".into());
        }
        off += ln as usize;
    }
    if tv == 3 {
        if off >= buf.len() {
            return Err("truncated remap table".into());
        }
        let mut idx = buf[off];
        off += 1;
        while idx != 0 {
            if read_varint(buf, &mut off).is_none() {
                return Err("bad remap entry".into());
            }
            if off >= buf.len() {
                return Err("truncated remap table".into());
            }
            idx = buf[off];
            off += 1;
        }
    }
    let proto_count = read_varint(buf, &mut off).ok_or("bad proto count")?;
    if proto_count > (buf.len() - off) as u64 {
        return Err("proto count exceeds program".into());
    }
    let mut protos = Vec::new();
    for _ in 0..proto_count {
        let psize = read_varint(buf, &mut off).ok_or("bad proto size")?;
        let pstart = off;
        if off + 5 > buf.len() {
            return Err("truncated proto".into());
        }
        off += 5;
        if tv == 1 || tv == 2 || tv == 3 {
            let ts = read_varint(buf, &mut off).ok_or("bad proto types")?;
            if ts > (buf.len() - off) as u64 {
                return Err("bad proto types".into());
            }
            off += ts as usize;
        }
        let size_code = read_varint(buf, &mut off).ok_or("bad sizecode")?;
        let code_off = off;
        protos.push(Proto { code_off, size_code });
        if psize > (buf.len() - pstart) as u64 {
            return Err("proto overruns program".into());
        }
        off = pstart + psize as usize;
    }
    Ok(protos)
}

pub fn standardize(buf: &mut Vec<u8>) -> Result<Stats, String> {
    let protos = parse_protos(buf)?;
    let mut st = Stats {
        protos: protos.len() as i32,
        starts: 0,
        bad_walk: false,
        bad_proto: -1,
    };
    for (i, p) in protos.iter().enumerate() {
        if p.size_code > ((buf.len() - p.code_off) / 4) as u64 {
            return Err("sizecode exceeds program".into());
        }
        let mut pc: u64 = 0;
        while pc < p.size_code {
            let word_off = p.code_off + 4 * (pc as usize);
            if word_off + 4 > buf.len() {
                return Err("code overruns program".into());
            }
            let wire_word = u32::from_le_bytes([
                buf[word_off],
                buf[word_off + 1],
                buf[word_off + 2],
                buf[word_off + 3],
            ]);
            let wop = (wire_word & 0xFF) as usize;
            let internal = REMAP[wop] as usize;
            let std = OPLEN[internal] as u32;
            let new_word = (wire_word & 0xFFFF_FF00) | std;
            buf[word_off..word_off + 4].copy_from_slice(&new_word.to_le_bytes());
            pc += op_length(std as i32);
            st.starts += 1;
        }
        if pc != p.size_code {
            st.bad_walk = true;
            st.bad_proto = i as i32;
            return Err(format!(
                "proto walk failed: proto {} pc {} != sizecode {}",
                i, pc, p.size_code
            ));
        }
    }
    Ok(st)
}
