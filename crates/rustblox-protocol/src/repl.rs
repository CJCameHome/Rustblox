//! Replication parsers: 0x97 join-data schema/records, 0x83/0x16 delta
//! batches, and the 0x83 live chain walker (spawn/prop items).
//!
//! Original Rust implementation of the wire formats documented in the
//! reference client's solve/repl_* sources. Pure functions over byte
//! slices; every read is bounds-checked and fails with the byte offset.

use std::collections::HashMap;

pub type Res<T> = Result<T, String>;

const MAX_DECOMP: u32 = 64u32 << 20;

pub fn u16le(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}
pub fn u32le(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}
pub fn u64le(p: &[u8]) -> u64 {
    let mut v = 0u64;
    for i in (0..8).rev() {
        v = (v << 8) | p[i] as u64;
    }
    v
}

/// Unsigned LEB128 at `p`. Returns bytes consumed, 0 on truncation.
pub fn leb128(p: &[u8], v: &mut u64) -> usize {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    let mut i = 0usize;
    while i < p.len() {
        let b = p[i];
        i += 1;
        val |= ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            *v = val;
            return i;
        }
        if shift >= 64 {
            return 0;
        }
    }
    0
}

/// Bounds-checked cursor over a byte slice.
pub struct Cursor<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Cursor { data, pos: 0 }
    }
    pub fn off(&self) -> usize {
        self.pos
    }
    pub fn left(&self) -> usize {
        self.data.len() - self.pos
    }
    pub fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }
    pub fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.left() < n {
            return Err(format!("truncated at offset {}", self.pos));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn varint(&mut self) -> Res<u64> {
        let mut v = 0u64;
        let n = leb128(self.remaining(), &mut v);
        if n == 0 {
            return Err(format!("truncated varint at offset {}", self.pos));
        }
        self.pos += n;
        Ok(v)
    }
    pub fn bytes(&mut self) -> Res<Vec<u8>> {
        let n = self.varint()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    pub fn bytes_str(&mut self) -> Res<String> {
        let b = self.bytes()?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }
}

/// Ref lo field: a 4-byte-max varint. The fourth byte terminates the
/// form even when its high bit is set (live spawns carry such values;
/// an unbounded read desyncs the chain).
pub fn read_ref_lo(c: &mut Cursor) -> Res<u64> {
    let mut v: u64 = 0;
    for i in 0..4 {
        let b = c.u8()?;
        v |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Ok(v)
}

/// Entity/parent reference: `[lo varint][u32 id]`, lo == 0 = sentinel
/// (no u32 follows; id reported as -1).
pub fn read_ref(c: &mut Cursor) -> Res<(u64, i64)> {
    let lo = read_ref_lo(c)?;
    if lo == 0 {
        return Ok((lo, -1));
    }
    let b = c.take(4)?;
    Ok((lo, u32le(b) as i64))
}

/// GUID form: `[varint V]([u32 hi] iff V != 0 && V != 0xFFFF_FFFF)`.
pub fn read_guid(c: &mut Cursor) -> Res<(u64, i64)> {
    let lo = c.varint()?;
    if lo == 0 || lo == 0xFFFF_FFFF {
        return Ok((lo, -1));
    }
    let b = c.take(4)?;
    Ok((lo, u32le(b) as i64))
}

/// Tag 49 (Name) value. Returns the raw consumed bytes.
fn read_name_value(c: &mut Cursor) -> Res<Vec<u8>> {
    let start = c.off();
    let u = c.u8()?;
    if u & 0x80 != 0 {
        if u & 0x7f == 127 {
            return Err(format!("extended shared name at offset {start}"));
        }
        return Ok(c.data[start..c.pos].to_vec());
    }
    if u == 127 {
        let n = c.varint()? as usize;
        c.take(n)?;
        return Ok(c.data[start..c.pos].to_vec());
    }
    c.take(u as usize)?;
    Ok(c.data[start..c.pos].to_vec())
}

/// Tag 61 (Content) value. Returns raw consumed bytes.
fn read_content_value(c: &mut Cursor, prefix_mode: bool) -> Res<Vec<u8>> {
    let start = c.off();
    let form = c.varint()?;
    match form {
        0 => Ok(c.data[start..c.pos].to_vec()),
        1 => {
            if !prefix_mode {
                let n = c.varint()? as usize;
                c.take(n)?;
            } else {
                let pfx = c.u8()?;
                if pfx & 1 != 0 {
                    c.varint()?;
                } else {
                    let n = c.varint()? as usize;
                    c.take(n)?;
                }
            }
            Ok(c.data[start..c.pos].to_vec())
        }
        2 => {
            let v = c.varint()?;
            if v != 0 {
                c.take(4)?;
            }
            Ok(c.data[start..c.pos].to_vec())
        }
        _ => Err(format!("content form {form} at offset {start}")),
    }
}

/// Tuple-family values (tags 29-32): self-describing elements. Extent
/// parse only; returns the raw consumed bytes.
fn read_tuple_value(
    c: &mut Cursor,
    tag: u8,
    prefix_mode: bool,
    depth: i32,
) -> Res<Vec<u8>> {
    let start = c.off();
    if tag == 29 && depth > 0 {
        return Err(format!(
            "tuple tag 29: nested Tuple at offset {start}"
        ));
    }
    if depth > 32 {
        return Err(format!("tuple tag {tag}: nesting too deep at offset {start}"));
    }
    let n = c.varint()?;
    if n > c.left() as u64 {
        return Err(format!("tuple count {n} exceeds remaining at offset {start}"));
    }
    for _ in 0..n {
        if tag == 31 || tag == 32 {
            let klen = c.varint()? as usize;
            c.take(klen)?;
        }
        let t = c.u8()?;
        if t != 0 {
            if t == 7 {
                c.take(2)?;
            }
            if (29..=32).contains(&t) {
                read_tuple_value(c, t, prefix_mode, depth + 1)?;
            } else {
                read_tagged_value(c, t, prefix_mode, depth + 1)?;
            }
        }
    }
    Ok(c.data[start..c.pos].to_vec())
}

/// Read one tagged value by schema tag. Returns the raw wire bytes of
/// the value (typed decoding happens at apply/store time).
pub fn read_tagged_value(
    c: &mut Cursor,
    tag: u8,
    prefix_mode: bool,
    depth: i32,
) -> Res<Vec<u8>> {
    let start = c.off();
    let ctx = format!("tag {tag}");
    let fixed = |c: &mut Cursor, n: usize| -> Res<()> {
        c.take(n).map_err(|e| format!("{e} ({ctx})"))?;
        Ok(())
    };
    match tag {
        2 | 8 => {
            let n = c.varint()? as usize;
            c.take(n)?;
        }
        3 => {}
        6 | 46 | 47 => fixed(c, 16)?,
        7 | 34 | 44 => {
            c.varint()?;
        }
        9 => fixed(c, 1)?,
        10 => {
            c.varint()?;
        }
        11 | 16 | 17 => fixed(c, 4)?,
        12 | 48 | 55 | 62 => fixed(c, 8)?,
        13 | 21 | 37 => fixed(c, 8)?,
        14 | 40 | 67 => fixed(c, 16)?,
        15 => fixed(c, 24)?,
        18 => fixed(c, 2)?,
        19 | 22 | 36 => fixed(c, 12)?,
        20 => fixed(c, 3)?,
        66 => fixed(c, 3)?,
        26 => {
            c.take(12)?;
            let k = c.u8()?;
            if k == 0 {
                c.take(36)?;
            }
        }
        27 => {
            c.take(12)?;
            let k = c.u8()?;
            if k == 0 {
                c.take(6)?;
            }
        }
        24 => fixed(c, 4)?,
        25 => fixed(c, 6)?,
        28 | 69 => {
            let v = c.varint()?;
            if v != 0 {
                c.take(4)?;
            }
        }
        38 => {
            let b = c.take(4)?.to_vec();
            let n = u32le(&b);
            if n > 0x14 {
                return Err(format!("sequence too big at offset {start}"));
            }
            c.take(n as usize * 20)?;
        }
        39 => fixed(c, 20)?,
        41 => {
            let f = c.u8()?;
            if f & 1 != 0 {
                c.take(20)?;
                if f >= 2 {
                    c.take(4)?;
                }
            }
        }
        49 => return read_name_value(c),
        50 | 51 => {
            // Optional CFrame: [u8 k]; high bit set = present. Rotation
            // kind (k&0x7f)==0 carries a full 9xf32 matrix (36B) before
            // the 12B position; other kinds index a rotation table and
            // carry position only. (Empirically pinned on live
            // Model.WorldPivotData records; the reference reader's 6B
            // quat branch desyncs on k=0x80 data.) Tag 50 is
            // Model.WorldPivotData.
            let k = c.u8()?;
            if k & 0x80 != 0 {
                if k & 0x7f == 0 {
                    c.take(36)?;
                }
                c.take(12)?;
            }
        }
        52 => fixed(c, 16)?,
        54 => {
            c.take(2)?;
            c.u8()?;
            for _ in 0..2 {
                let b = c.take(4)?.to_vec();
                let n = u32le(&b) as usize;
                c.take(n)?;
            }
        }
        61 => return read_content_value(c, prefix_mode),
        65 => fixed(c, 13)?,
        68 => {
            for _ in 0..4 {
                c.varint()?;
            }
        }
        56 => {
            let comp = c.varint()? as usize;
            c.varint()?;
            c.take(comp)?;
        }
        29..=32 => {
            read_tuple_value(c, tag, prefix_mode, depth)?;
        }
        33 => {
            if !prefix_mode {
                let n = c.varint()? as usize;
                c.take(n)?;
            } else {
                let pfx = c.u8()?;
                if pfx & 1 != 0 {
                    c.varint()?;
                } else {
                    let n = c.varint()? as usize;
                    c.take(n)?;
                }
            }
        }
        35 => {
            let b = c.take(4)?.to_vec();
            let n = u32le(&b);
            if n > 0x14 {
                return Err(format!("NumberSequence too big at offset {start}"));
            }
            c.take(n as usize * 12)?;
        }
        58 => {
            c.take(7)?;
            let cc = c.u8()?;
            if cc >= 51 {
                return Err(format!("too many control values at offset {start}"));
            }
            c.take(cc as usize)?;
        }
        60 => {
            let idx = c.varint()?;
            if idx > 0xFFFF {
                return Err(format!("netasset schema out of range at offset {start}"));
            }
            if idx != 0xFFFF {
                c.take(8)?;
                c.varint()?;
                if idx != 0 {
                    c.take(7)?;
                }
            }
        }
        57 => {
            let used = decode_pv(c.remaining())?.used;
            c.take(used)?;
        }
        _ => return Err(format!("unhandled value tag {tag} at offset {start}")),
    }
    Ok(c.data[start..c.pos].to_vec())
}

// ---- ReplicationPV (tag 57) -------------------------------------------------

struct BitReader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn bits(&mut self, count: u32) -> Res<u64> {
        if count > 52 || self.pos + count as usize > self.d.len() * 8 {
            return Err("ReplicationPV truncated".into());
        }
        let mut v: u64 = 0;
        for i in 0..count {
            let byte = self.d[self.pos >> 3];
            v |= (((byte >> (self.pos & 7)) & 1) as u64) << i;
            self.pos += 1;
        }
        Ok(v)
    }
    fn signed_bits(&mut self, count: u32) -> Res<i64> {
        let v = self.bits(count)? as i128;
        if count == 0 {
            return Ok(0);
        }
        let sign = 1i128 << (count - 1);
        Ok(((v ^ sign) - sign) as i64)
    }
}

fn pv_block_bits(code: u32) -> u32 {
    let rounded = (code as f64 + 6.643856189774724).ceil();
    if rounded >= 44.0 {
        52
    } else if rounded >= 36.0 {
        44
    } else if rounded >= 28.0 {
        36
    } else if rounded >= 20.0 {
        28
    } else if rounded >= 12.0 {
        20
    } else {
        12
    }
}

fn pv_read_block(br: &mut BitReader, exponent: u32) -> Res<[f64; 3]> {
    let bits = pv_block_bits(exponent);
    let mut out = [0.0f64; 3];
    for slot in out.iter_mut() {
        let raw = br.signed_bits(bits)?;
        *slot = raw as f64 * (2.0f64).powi(exponent as i32 - bits as i32 + 1);
    }
    Ok(out)
}

pub struct PvDecoded {
    pub used: usize,
    pub position: Option<[f64; 3]>,
}

/// Decode one ReplicationPV value; returns its exact wire extent (and
/// the dequantized position block when present).
pub fn decode_pv(d: &[u8]) -> Res<PvDecoded> {
    let mut br = BitReader { d, pos: 0 };
    let flags = br.bits(8)? as u8;
    let mut position = None;
    if flags & 0x01 == 0 {
        let low = br.bits(4)? as u32;
        let exponent = (((flags & 0x06) as u32) << 3) | low;
        position = Some(pv_read_block(&mut br, exponent)?);
    }
    if flags & 0x20 == 0 {
        let low = br.bits(4)? as u32;
        pv_read_block(&mut br, low)?;
    }
    if flags & 0x40 == 0 {
        let low = br.bits(4)? as u32;
        pv_read_block(&mut br, low)?;
    }
    if br.pos & 7 != 0 {
        return Err("ReplicationPV vectors do not end on a byte".into());
    }
    let trailer = br.pos / 8;
    let kind = (flags >> 3) & 3;
    let width = [0usize, 4, 5, 6][kind as usize];
    if trailer + width > d.len() {
        return Err("ReplicationPV truncated orientation".into());
    }
    Ok(PvDecoded {
        used: trailer + width,
        position,
    })
}

// ---- zstd envelopes ---------------------------------------------------------

fn zstd_decompress(frame: &[u8], expected: usize) -> Res<Vec<u8>> {
    let mut dec = ruzstd::decoding::FrameDecoder::new();
    let mut out = vec![0u8; expected];
    let written = dec
        .decode_all(frame, &mut out)
        .map_err(|e| format!("zstd: {e}"))?;
    out.truncate(written);
    if written != expected {
        return Err(format!("zstd size mismatch {written} != {expected}"));
    }
    Ok(out)
}

/// 0x97 outer frame -> decompressed JoinDataItemV2 inner.
pub fn parse_join_outer(body: &[u8]) -> Res<Vec<u8>> {
    if body.len() < 13 || body[0] != 0x97 {
        return Err("not a 0x97 frame".into());
    }
    if body[3] != 0x00 || body[4] != 0x00 {
        return Err(format!(
            "bad 0x97 header {:02x} {:02x}",
            body[1], body[2]
        ));
    }
    let size = u32le(&body[5..9]);
    if &body[9..13] != b"\x28\xb5\x2f\xfd" {
        return Err("0x97 zstd magic missing".into());
    }
    if size > MAX_DECOMP {
        return Err("0x97 decomp too big".into());
    }
    zstd_decompress(&body[9..], size as usize)
}

/// 0x83/0x16 delta batch -> (flags byte, decompressed inner).
pub fn parse_delta_batch(body: &[u8]) -> Res<(u8, Vec<u8>)> {
    if body.len() < 15 || body[0] != 0x83 || body[1] != 0x16 {
        return Err("not a 0x83/0x16 batch".into());
    }
    if &body[11..15] != b"\x28\xb5\x2f\xfd" {
        return Err("0x16 zstd magic missing".into());
    }
    let comp = u32le(&body[3..7]) as usize;
    let decomp = u32le(&body[7..11]);
    if comp == 0 || 11 + comp > body.len() {
        return Err("0x16 comp out of range".into());
    }
    if decomp > MAX_DECOMP {
        return Err("0x16 decomp too big".into());
    }
    let inner = zstd_decompress(&body[11..11 + comp], decomp as usize)?;
    Ok((body[2], inner))
}

// ---- Join schema ------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SchemaMember {
    pub name: String,
    pub tag: u8,
    pub extra: u64,
    pub has_extra: bool,
}

#[derive(Debug, Clone)]
pub struct SchemaEvent {
    pub name: String,
    pub params: Vec<[u8; 3]>,
}

#[derive(Debug, Clone)]
pub struct SchemaClass {
    pub name: String,
    pub members: Vec<SchemaMember>,
    pub events: Vec<SchemaEvent>,
}

#[derive(Debug, Clone)]
pub struct JoinSchema {
    pub version: u8,
    pub flags: u64,
    pub enums: Vec<String>,
    pub prop_bound: u64,
    pub ev_bound: u64,
    pub classes: Vec<SchemaClass>,
    pub urls: Vec<String>,
    pub shared: Vec<String>,
    pub tail_off: usize,
    /// Per-class writer slot lists (global member ids) from the tail.
    pub slots: Vec<Vec<u32>>,
    /// (class, member) for every global member id.
    pub member_by_gid: Vec<(u16, u16)>,
}

impl JoinSchema {
    pub fn class_index(&self, name: &str) -> Option<usize> {
        self.classes.iter().position(|c| c.name == name)
    }
    /// Global event index space: (class_idx, event_idx) for a wire event id.
    pub fn event_lookup(&self, event: u16) -> Option<(usize, usize)> {
        let mut idx = 0usize;
        for (ci, cls) in self.classes.iter().enumerate() {
            if (event as usize) >= idx && (event as usize) < idx + cls.events.len() {
                return Some((ci, event as usize - idx));
            }
            idx += cls.events.len();
        }
        None
    }
}

/// Parse the 0x97 inner prefix (schema + string tables + slot tail).
pub fn parse_join_schema(d: &[u8]) -> Res<JoinSchema> {
    let mut c = Cursor::new(d);
    let version = c.varint()? as u8;
    let b = c.take(8)?.to_vec();
    let flags = u64le(&b);
    let nenum = c.varint()?;
    let mut enums = Vec::new();
    for _ in 0..nenum {
        let name = c.bytes_str()?;
        let trailer = c.u8()?;
        if trailer != 0x07 {
            return Err(format!(
                "enum trailer is not 0x07 at offset {}",
                c.off() - 1
            ));
        }
        enums.push(name);
    }
    let nclass = c.varint()?;
    let prop_bound = c.varint()?;
    let ev_bound = c.varint()?;
    let mut classes = Vec::new();
    for _ in 0..nclass {
        let name = c.bytes_str()?;
        let nmem = c.varint()?;
        let mut members = Vec::new();
        for _ in 0..nmem {
            let mname = c.bytes_str()?;
            let tag = c.u8()?;
            let mut m = SchemaMember {
                name: mname,
                tag,
                extra: 0,
                has_extra: false,
            };
            if tag == 60 {
                m.extra = c.varint()?;
                m.has_extra = true;
            } else if tag == 7 {
                let b = c.take(2)?.to_vec();
                m.extra = u16le(&b) as u64;
                m.has_extra = true;
            }
            members.push(m);
        }
        c.take(2)?;
        let nev = c.varint()?;
        let mut events = Vec::new();
        for _ in 0..nev {
            let ename = c.bytes_str()?;
            let np = c.u8()?;
            let mut params = Vec::new();
            for _ in 0..np {
                let p = c.take(3)?.to_vec();
                params.push([p[0], p[1], p[2]]);
            }
            events.push(SchemaEvent {
                name: ename,
                params,
            });
        }
        classes.push(SchemaClass {
            name,
            members,
            events,
        });
    }
    let nurl = c.varint()?;
    let mut urls = Vec::new();
    for _ in 0..nurl {
        urls.push(c.bytes_str()?);
    }
    let nshared = c.varint()?;
    let mut shared = Vec::new();
    for _ in 0..nshared {
        shared.push(c.bytes_str()?);
    }
    let tail_off = c.off();
    let mut member_by_gid = Vec::new();
    for (ci, cls) in classes.iter().enumerate() {
        for mi in 0..cls.members.len() {
            member_by_gid.push((ci as u16, mi as u16));
        }
    }
    // Slot-list tail: dense ([u32 class_count] + every class) or sparse.
    let mut slots: Vec<Vec<u32>> = Vec::new();
    let tl = d.len() - tail_off;
    if tl >= 12 {
        let t = &d[tail_off..];
        let first = u32le(&t[0..4]);
        let first_id = u32le(&t[4..8]);
        let dense = first as usize == classes.len() && first_id == 0;
        let entries = first;
        let mut q = 4usize;
        let mut cand: Vec<Vec<u32>> = vec![Vec::new(); classes.len()];
        let mut ok = (entries as usize) <= classes.len();
        for e in 0..entries {
            if !ok {
                break;
            }
            if q + 8 > tl {
                ok = false;
                break;
            }
            let cid = u32le(&t[q..q + 4]) as usize;
            let cnt = u32le(&t[q + 4..q + 8]) as usize;
            if cid >= classes.len()
                || q + 8 + cnt * 4 > tl
                || (dense && cid != e as usize)
                || !cand[cid].is_empty()
            {
                ok = false;
                break;
            }
            for k in 0..cnt {
                cand[cid].push(u32le(&t[q + 8 + k * 4..q + 12 + k * 4]));
            }
            q += 8 + cnt * 4;
        }
        if ok && q + 8 == tl {
            slots = cand;
        }
    }
    Ok(JoinSchema {
        version,
        flags,
        enums,
        prop_bound,
        ev_bound,
        classes,
        urls,
        shared,
        tail_off,
        slots,
        member_by_gid,
    })
}

// ---- Join records / spawn records -------------------------------------------

#[derive(Debug, Clone)]
pub struct JoinProp {
    pub name: String,
    pub tag: u8,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct JoinRecord {
    pub lo: u64,
    pub id: u32,
    pub cls: u16,
    pub props: Vec<JoinProp>,
    pub plo: u64,
    pub parent: i64,
}

/// One `([u8 delta][value])* [0xFF]` property loop. Deltas are absolute
/// member indexes into the class member list.
pub fn read_prop_loop(
    c: &mut Cursor,
    cls_name: &str,
    members: &[SchemaMember],
    prefix_mode: bool,
) -> Res<Vec<JoinProp>> {
    let mut out = Vec::new();
    loop {
        let delta = c.u8()?;
        if delta == 0xFF {
            break;
        }
        if delta as usize >= members.len() {
            return Err(format!(
                "prop delta {delta} out of range for class {cls_name} at offset {}",
                c.off() - 1
            ));
        }
        let m = &members[delta as usize];
        let value = read_tagged_value(c, m.tag, prefix_mode, 0)?;
        out.push(JoinProp {
            name: m.name.clone(),
            tag: m.tag,
            value,
        });
    }
    Ok(out)
}

/// One snapshot record at `[d, d+n)`. Returns (record, bytes used).
pub fn parse_join_record(d: &[u8], schema: &JoinSchema) -> Res<(JoinRecord, usize)> {
    let mut c = Cursor::new(d);
    let (lo, id) = read_ref(&mut c)?;
    let b = c.take(2)?.to_vec();
    let cls = u16le(&b);
    if cls as usize >= schema.classes.len() {
        return Err(format!("record class {cls} out of range"));
    }
    let class = &schema.classes[cls as usize];
    let props = read_prop_loop(&mut c, &class.name, &class.members, false)?;
    let (plo, parent) = read_ref(&mut c)?;
    Ok((
        JoinRecord {
            lo,
            id: id as u32,
            cls,
            props,
            plo,
            parent,
        },
        c.off(),
    ))
}

/// Chained snapshot records to EOF (0x16 batch inners).
pub fn parse_join_records(d: &[u8], schema: &JoinSchema) -> Res<Vec<JoinRecord>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < d.len() {
        let (r, used) = parse_join_record(&d[off..], schema)
            .map_err(|e| format!("record {} at offset {off}: {e}", out.len()))?;
        if used == 0 {
            return Err(format!("record {} consumed zero bytes", out.len()));
        }
        out.push(r);
        off += used;
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct BulkItem {
    pub key: Vec<u8>,
    pub key_len: usize,
    pub key_tag: u8,
    pub payload: Vec<u8>,
    pub anchor_lo: u64,
    pub anchor: i64,
}

/// `[key][00][varint len][payload][anchor ref]`.
pub fn parse_bulk_item(d: &[u8], key_len: usize) -> Res<(BulkItem, usize)> {
    if key_len != 8 && key_len != 16 {
        return Err("bulk key length must be 8 or 16".into());
    }
    let mut c = Cursor::new(d);
    let key = c.take(key_len)?.to_vec();
    let marker = c.u8()?;
    if marker != 0 {
        return Err(format!(
            "bulk marker is not 0x00 at offset {}",
            c.off() - 1
        ));
    }
    let len = c.varint()? as usize;
    let payload = c.take(len)?.to_vec();
    let (anchor_lo, anchor) = read_ref(&mut c)?;
    Ok((
        BulkItem {
            key,
            key_len,
            key_tag: 0,
            payload,
            anchor_lo,
            anchor,
        },
        c.off(),
    ))
}

#[derive(Debug, Clone)]
pub struct SpawnRecord {
    pub lo: u64,
    pub id: u32,
    pub cls: u16,
    pub props_a: Vec<JoinProp>,
    pub props_b: Vec<JoinProp>,
    pub plo: u64,
    pub parent: i64,
    pub bulk: Option<BulkItem>,
}

impl SpawnRecord {
    pub fn all_props(&self) -> impl Iterator<Item = &JoinProp> {
        self.props_a.iter().chain(self.props_b.iter())
    }
}

/// One streaming-spawn item body (0x83/0x02, type byte already consumed).
/// Returns (record, bytes used).
pub fn parse_spawn_item(
    d: &[u8],
    schema: &JoinSchema,
    has_pad: bool,
) -> Res<(SpawnRecord, usize)> {
    let mut c = Cursor::new(d);
    let (lo, id) = read_ref(&mut c)?;
    let b = c.take(2)?.to_vec();
    let cls = u16le(&b);
    if cls as usize >= schema.classes.len() {
        return Err(format!("spawn class {cls} out of range"));
    }
    if has_pad {
        c.u8()?;
    }
    let class = &schema.classes[cls as usize];
    let props_a = read_prop_loop(&mut c, &class.name, &class.members, true)?;
    let props_b = read_prop_loop(&mut c, &class.name, &class.members, false)?;
    // Inline-bulk detection: the bulk key is one of the spawn's own
    // 16-byte hashed props (tag 47 Source preferred, else first hashed).
    let mut source: Option<usize> = None;
    let mut hashed: Option<usize> = None;
    for (i, p) in props_a.iter().chain(props_b.iter()).enumerate() {
        if p.value.len() != 16 {
            continue;
        }
        if p.tag == 47 && source.is_none() {
            source = Some(i);
        }
        if hashed.is_none() {
            hashed = Some(i);
        }
    }
    let key_idx = source.or(hashed);
    if let Some(ki) = key_idx {
        let key_prop = props_a
            .iter()
            .chain(props_b.iter())
            .nth(ki)
            .expect("key prop");
        if c.left() >= 17 && c.remaining().starts_with(&key_prop.value[..]) {
            if let Ok((mut bulk, used)) = parse_bulk_item(c.remaining(), 16) {
                if used > 0 {
                    let next = if c.off() + used < c.data.len() {
                        c.data[c.off() + used]
                    } else {
                        0x00
                    };
                    if next == 0x00 || next <= 0x41 {
                        bulk.key_tag = key_prop.tag;
                        let (plo, parent) = (bulk.anchor_lo, bulk.anchor);
                        c.pos += used;
                        return Ok((
                            SpawnRecord {
                                lo,
                                id: id as u32,
                                cls,
                                props_a,
                                props_b,
                                plo,
                                parent,
                                bulk: Some(bulk),
                            },
                            c.off(),
                        ));
                    }
                }
            }
        }
    }
    let (plo, parent) = read_ref(&mut c)?;
    Ok((
        SpawnRecord {
            lo,
            id: id as u32,
            cls,
            props_a,
            props_b,
            plo,
            parent,
            bulk: None,
        },
        c.off(),
    ))
}

// ---- Prop tag table (0x03 updates) ------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct PropTagTable {
    pub tag: HashMap<u16, u8>,
    pub owner_class: HashMap<u16, u16>,
    pub member_name: HashMap<u16, String>,
    pub prefix: HashMap<u16, bool>,
    pub bound: u16,
}

impl PropTagTable {
    /// Schema-derived table: global member id space is the concatenation
    /// of per-class member lists (class order, member order). The entry
    /// at the member-count bound is the out-of-band Parent pseudo-prop
    /// (wire tag 28, ref-typed).
    pub fn for_schema(schema: &JoinSchema) -> PropTagTable {
        let mut t = PropTagTable::default();
        let mut id: u32 = 0;
        for (ci, cls) in schema.classes.iter().enumerate() {
            for m in &cls.members {
                if id <= 0xFFFF {
                    let pid = id as u16;
                    t.tag.insert(pid, m.tag);
                    t.owner_class.insert(pid, ci as u16);
                    t.member_name.insert(pid, m.name.clone());
                    if m.tag == 33 || m.tag == 61 {
                        t.prefix.insert(pid, true);
                    }
                }
                id += 1;
            }
        }
        if id <= 0xFFFF {
            t.bound = id as u16;
            t.tag.insert(t.bound, 28);
        }
        t
    }
    pub fn lookup(&self, prop: u16) -> Option<(u16, &str, u8)> {
        let cls = *self.owner_class.get(&prop)?;
        let name = self.member_name.get(&prop)?.as_str();
        let tag = *self.tag.get(&prop)?;
        Some((cls, name, tag))
    }
}

#[derive(Debug, Clone)]
pub struct PropTriple {
    pub lo: u64,
    pub id: u32,
    pub prop: u16,
    pub tag: u8,
    pub vfmt: u8,
    pub value: Vec<u8>,
}

/// One 0x03 property update: `[ref][u16 prop][u8 vfmt][value by tag]`.
pub fn parse_prop_triple(d: &[u8], table: &PropTagTable) -> Res<(PropTriple, usize)> {
    let mut c = Cursor::new(d);
    let (lo, id) = read_ref(&mut c)?;
    let b = c.take(2)?.to_vec();
    let prop = u16le(&b);
    let tag = *table
        .tag
        .get(&prop)
        .ok_or_else(|| format!("prop id {prop} not in tag table"))?;
    let vfmt = c.u8()?;
    let prefix_mode = table.prefix.get(&prop).copied().unwrap_or(false);
    let value = read_tagged_value(&mut c, tag, prefix_mode, 0)?;
    Ok((
        PropTriple {
            lo,
            id: id as u32,
            prop,
            tag,
            vfmt,
            value,
        },
        c.off(),
    ))
}

/// One 0x07 event invocation extent: `[ref][u16 event][params...]`.
/// Returns (entity, event id, bytes used).
pub fn parse_event_extent(d: &[u8], schema: &JoinSchema) -> Res<(u32, u16, usize)> {
    let mut c = Cursor::new(d);
    let (_lo, ent) = read_ref(&mut c)?;
    let b = c.take(2)?.to_vec();
    let event = u16le(&b);
    let (ci, ei) = schema
        .event_lookup(event)
        .ok_or_else(|| format!("event id {event} out of range"))?;
    let cls = &schema.classes[ci];
    let ev = &cls.events[ei];
    for p in &ev.params {
        let t = p[0];
        if (29..=32).contains(&t) {
            read_tuple_value(&mut c, t, true, 0)?;
        } else {
            read_tagged_value(&mut c, t, true, 0)?;
        }
    }
    Ok((ent as u32, event, c.off()))
}

#[derive(Debug, Clone)]
pub struct Ack0aRecord {
    pub lo: u64,
    pub id: u32,
    pub prop: u16,
    pub has_value: bool,
    pub value: u8,
    pub clock: u32,
}

/// 0x0a chain item (type byte consumed): repeated ack records plus an
/// optional closing 0x23 clock. Returns (records, clock, bytes used).
pub fn parse_item0a(d: &[u8]) -> Res<(Vec<Ack0aRecord>, Option<u32>, usize)> {
    let mut c = Cursor::new(d);
    let mut records = Vec::new();
    let mut first = true;
    loop {
        if !first {
            if c.left() == 0 || c.remaining()[0] != 0x0a {
                break;
            }
            c.pos += 1;
        }
        first = false;
        let (lo, id) = read_ref(&mut c)?;
        let b = c.take(2)?.to_vec();
        let prop = u16le(&b);
        let has = c.u8()?;
        let value = if has != 0 { c.u8()? } else { 0 };
        let clock = u32le(&c.take(4)?.to_vec());
        records.push(Ack0aRecord {
            lo,
            id: id as u32,
            prop,
            has_value: has != 0,
            value,
            clock,
        });
    }
    let mut clock = None;
    if c.left() > 0 && c.remaining()[0] == 0x23 {
        c.pos += 1;
        clock = Some(u32le(&c.take(4)?.to_vec()));
    }
    Ok((records, clock, c.off()))
}

/// 0x0e region-removal item extent (type byte consumed).
pub fn parse_item0e(d: &[u8]) -> Res<usize> {
    let mut c = Cursor::new(d);
    let mut first = true;
    loop {
        if !first {
            if c.left() == 0 || c.remaining()[0] != 0x0e {
                break;
            }
            c.pos += 1;
        }
        first = false;
        let large = c.u8()?;
        if large != 0 {
            c.take(12)?;
        } else {
            c.take(3)?;
        }
        c.take(4)?; // revision
        let b = c.take(4)?.to_vec();
        let n = u32le(&b);
        c.u8()?; // uncompressed-guid-list marker
        for _ in 0..n {
            let scope = c.u8()?;
            if scope != 0 {
                c.take(4)?;
            }
        }
    }
    Ok(c.off())
}

// ---- 0x83 chain walker --------------------------------------------------------

#[derive(Debug, Clone)]
pub enum ChainItem {
    Spawn(SpawnRecord),
    Prop(PropTriple),
    Clock(u32),
    Event { entity: u32, event: u16 },
    Ref01(u32),
    Ack0a(Vec<Ack0aRecord>),
    /// 0x20 sized blob item (a = kind word, blob = payload).
    Blob20 { kind: u32, blob: Vec<u8> },
    /// 0x0d delta entries (snapshot records from the compressed batch).
    Delta0d(Vec<JoinRecord>),
    /// 0x0b/0x25 entry batches (records: ref1/class/props/ref2).
    Batch0b(Vec<JoinRecord>),
    /// Item types consumed for extent only (04 marker, 10, 1b, 1c, 0e...).
    Skipped(u8),
}

#[derive(Debug)]
pub struct WalkResult {
    pub items: Vec<ChainItem>,
    pub complete: bool,
    pub stop_type: u8,
    pub stop_off: usize,
    pub end_off: usize,
    pub err: Option<String>,
}


fn read_triplet_extent(c: &mut Cursor) -> Res<()> {
    let f = c.u8()?;
    if f != 0 {
        c.take(12)?;
    } else {
        c.take(3)?;
    }
    Ok(())
}

/// Element run shared by 0x0d/0x25: `[u8 flags][payload?]* while flags&8`.
fn elems_run(c: &mut Cursor) -> Res<()> {
    loop {
        let flags = c.u8()?;
        if flags & 0xF7 == 0 {
            let vf = c.u8()?;
            c.take(if vf != 0 { 12 } else { 3 })?;
        }
        if flags & 8 == 0 {
            break;
        }
    }
    Ok(())
}

/// 0x05/0x06 timing item extent (walker session bits: bit11=false,
/// bit15=true; flags&8 is unmapped and fails).
fn item05_extent(c: &mut Cursor) -> Res<()> {
    let flags = c.u8()?;
    c.take(8)?;
    c.take(4)?;
    if flags & 1 != 0 {
        c.take(24)?;
    }
    c.take(4)?;
    c.take(4)?;
    let tail = c.u8()?;
    if tail > 1 {
        return Ok(()); // dropped natively, chain continues
    }
    if flags & 0x10 != 0 {
        c.take(4)?;
    }
    if flags & 8 != 0 {
        return Err("05 flags&8 unmapped".into());
    }
    Ok(())
}

/// 0x0d item: `[u32 N]([u32 comp][u32 decomp][zstd -> N records])?`
/// then the element run. Returns (records, bytes used).
fn item0d_extent(c: &mut Cursor, schema: &JoinSchema) -> Res<Vec<JoinRecord>> {
    let b = c.take(4)?.to_vec();
    let n = u32le(&b);
    let mut records = Vec::new();
    if n != 0 {
        let b = c.take(4)?.to_vec();
        let comp = u32le(&b) as usize;
        let b = c.take(4)?.to_vec();
        let decomp = u32le(&b);
        if decomp > MAX_DECOMP {
            return Err("0d decomp too big".into());
        }
        let fr = c.take(comp)?.to_vec();
        if comp < 4 || &fr[..4] != b"\x28\xb5\x2f\xfd" {
            return Err("0d zstd magic missing".into());
        }
        let inner = zstd_decompress(&fr, decomp as usize)?;
        if n as usize > inner.len() {
            return Err("0d count exceeds decomp bytes".into());
        }
        let mut off = 0usize;
        for k in 0..n {
            let (rec, used) = parse_join_record(&inner[off..], schema)
                .map_err(|e| format!("0d record {k} at offset {off}: {e}"))?;
            if used == 0 {
                return Err("0d record consumed zero bytes".into());
            }
            records.push(rec);
            off += used;
        }
    }
    elems_run(c)?;
    Ok(records)
}

/// 0x0b batch head shared by 0x0b/0x25 items (tag_rules=false entries):
/// `[u32 N]([u32 comp][u32 decomp][zstd entries])?`.
fn item0b_into(c: &mut Cursor, schema: &JoinSchema) -> Res<Vec<JoinRecord>> {
    let b = c.take(4)?.to_vec();
    let n = u32le(&b);
    if n == 0 {
        return Ok(Vec::new());
    }
    let b = c.take(4)?.to_vec();
    let comp = u32le(&b) as usize;
    let b = c.take(4)?.to_vec();
    let decomp = u32le(&b);
    if decomp > MAX_DECOMP {
        return Err("0b decomp too big".into());
    }
    let src = c.take(comp)?.to_vec();
    let inner = if decomp == 0 {
        if comp != 0 {
            return Err("0b batch payload with zero decomp".into());
        }
        Vec::new()
    } else {
        zstd_decompress(&src, decomp as usize)?
    };
    if n as usize > inner.len() {
        return Err("0b entry count exceeds payload".into());
    }
    let mut records = Vec::new();
    let mut ec = Cursor::new(&inner);
    for i in 0..n {
        let (lo, id) = read_guid(&mut ec)?;
        let b = ec.take(2)?.to_vec();
        let cls = u16le(&b);
        if cls as usize >= schema.classes.len() {
            return Err(format!("0b entry {i} class {cls} out of range"));
        }
        let class = &schema.classes[cls as usize];
        let props = read_prop_loop(&mut ec, &class.name, &class.members, false)?;
        let (plo, parent) = read_guid(&mut ec)?;
        records.push(JoinRecord {
            lo,
            id: id as u32,
            cls,
            props,
            plo,
            parent,
        });
    }
    Ok(records)
}

fn skip11_blob(c: &mut Cursor) -> Res<()> {
    let b = c.take(4)?.to_vec();
    let comp = u32le(&b) as usize;
    let b = c.take(4)?.to_vec();
    if u32le(&b) > MAX_DECOMP {
        return Err("11 blob decomp too big".into());
    }
    c.take(comp)?;
    Ok(())
}

fn skip11_str32(c: &mut Cursor) -> Res<()> {
    let b = c.take(4)?.to_vec();
    let len = u32le(&b) as usize;
    if len > (64usize << 20) {
        return Err("11 string too big".into());
    }
    c.take(len)?;
    Ok(())
}

fn skip11_str_var(c: &mut Cursor) -> Res<()> {
    let len = c.varint()? as usize;
    if len > (64usize << 20) {
        return Err("11 string too big".into());
    }
    c.take(len)?;
    Ok(())
}

/// 0x11 appearance item extent (version-gated fields; values skipped).
fn item11_extent(c: &mut Cursor) -> Res<()> {
    let b = c.take(4)?.to_vec();
    let v = u32le(&b);
    if v >= 9 {
        c.take(8)?;
    }
    let do_a = v >= 9 || v == 8;
    if do_a {
        let present = c.u8()?;
        if present != 0 {
            skip11_blob(c)?;
            skip11_str_var(c)?;
        }
    }
    if do_a || v >= 7 {
        c.take(4)?;
        skip11_blob(c)?;
        skip11_str_var(c)?;
    }
    if v >= 7 || v == 6 {
        c.take(8)?;
        let mut ns = [0u32; 4];
        for slot in ns.iter_mut() {
            let b = c.take(4)?.to_vec();
            *slot = u32le(&b);
            if *slot as usize > c.left() {
                return Err("11 count overruns".into());
            }
        }
        if ns[0] as usize > c.left() / 12 {
            return Err("11 n1 overruns".into());
        }
        for _ in 0..ns[0] {
            skip11_str32(c)?;
            c.take(8)?;
        }
        for k in 1..4 {
            if ns[k] as usize > c.left() / 9 {
                return Err("11 nK overruns".into());
            }
            for _ in 0..ns[k] {
                skip11_str_var(c)?;
                c.take(8)?;
            }
        }
    }
    if v >= 3 {
        let has_x = c.u8()?;
        if has_x != 0 {
            c.take(24)?;
        }
    }
    {
        let enter = c.u8()?;
        if enter == 0 {
            let mut guard = 0usize;
            loop {
                skip11_str32(c)?;
                c.take(12)?;
                let cont = c.u8()?;
                guard += 1;
                if guard > c.data.len() {
                    return Err("11 loop1 overruns".into());
                }
                if cont != 0 {
                    break;
                }
            }
        }
    }
    {
        let enter = c.u8()?;
        if enter == 0 {
            let mut guard = 0usize;
            loop {
                skip11_str32(c)?;
                c.take(4)?;
                c.take(4)?;
                let cont = c.u8()?;
                guard += 1;
                if guard > c.data.len() {
                    return Err("11 loop2 overruns".into());
                }
                if cont != 0 {
                    break;
                }
            }
        }
    }
    c.take(20)?;
    Ok(())
}

fn walk_at(
    body: &[u8],
    start: usize,
    schema: &JoinSchema,
    table: &PropTagTable,
    depth: i32,
    out: &mut Vec<ChainItem>,
) -> WalkResult {
    if depth > 8 {
        return WalkResult {
            items: Vec::new(),
            complete: false,
            stop_type: 0,
            stop_off: start,
            end_off: start,
            err: Some("0x1c nesting too deep".into()),
        };
    }
    let mut i = start;
    let mut err: Option<String> = None;
    let mut stop_type = 0u8;
    let mut stop_off = start;
    let mut complete = false;
    while i < body.len() {
        stop_off = i;
        let item_off = i;
        let ty = body[i];
        stop_type = ty;
        i += 1;
        macro_rules! fail {
            ($m:expr) => {{
                err = Some($m);
                break;
            }};
        }
        match ty {
            0x00 => {
                complete = true;
                break;
            }
            0x23 => {
                if body.len() - i < 4 {
                    fail!(format!("truncated clock item at offset {i}"));
                }
                out.push(ChainItem::Clock(u32le(&body[i..i + 4])));
                i += 4;
            }
            0x02 => match parse_spawn_item(&body[i..], schema, false) {
                Ok((rec, used)) => {
                    if used == 0 {
                        fail!(format!("spawn item consumed zero at {item_off}"));
                    }
                    out.push(ChainItem::Spawn(rec));
                    i += used;
                }
                Err(e) => fail!(format!("spawn item at offset {i}: {e}")),
            },
            0x03 => match parse_prop_triple(&body[i..], table) {
                Ok((triple, used)) => {
                    out.push(ChainItem::Prop(triple));
                    i += used;
                }
                Err(e) => fail!(format!("prop item at offset {i}: {e}")),
            },
            0x07 => match parse_event_extent(&body[i..], schema) {
                Ok((entity, event, used)) => {
                    out.push(ChainItem::Event { entity, event });
                    i += used;
                }
                Err(e) => fail!(format!("event item at offset {i}: {e}")),
            },
            0x01 => {
                let mut c = Cursor::new(&body[i..]);
                match read_ref(&mut c) {
                    Ok((_, id)) => {
                        out.push(ChainItem::Ref01(id as u32));
                        i += c.off();
                    }
                    Err(e) => fail!(format!("0x01 item at offset {i}: {e}")),
                }
            }
            0x04 | 0x10 => {
                if body.len() - i < 4 {
                    fail!(format!("truncated 0x{ty:02x} item at offset {i}"));
                }
                i += 4;
                out.push(ChainItem::Skipped(ty));
            }
            0x0a => match parse_item0a(&body[i..]) {
                Ok((recs, _clock, used)) => {
                    out.push(ChainItem::Ack0a(recs));
                    i += used;
                }
                Err(e) => fail!(format!("0x0a item at offset {i}: {e}")),
            },
            0x0e => match parse_item0e(&body[i..]) {
                Ok(used) => {
                    out.push(ChainItem::Skipped(ty));
                    i += used;
                }
                Err(e) => fail!(format!("0x0e item at offset {i}: {e}")),
            },
            0x1b => {
                if body.len() - i < 4 {
                    fail!(format!("truncated 0x1b item at offset {i}"));
                }
                let n = u32le(&body[i..i + 4]) as usize;
                i += 4;
                let mut c = Cursor::new(&body[i..]);
                let mut ok = true;
                for _ in 0..n {
                    if read_ref(&mut c).is_err() {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    fail!(format!("0x1b refs truncated at offset {i}"));
                }
                i += c.off();
                out.push(ChainItem::Skipped(ty));
            }
            0x1c => {
                // Client replication envelope: [flags][clock][channel]
                // then a nested chain whose 00 is the outer terminator.
                if body.len() - i < 7 {
                    fail!(format!("truncated 0x1c header at offset {i}"));
                }
                i += 7;
                let nested_start = i;
                let mut nested_items = Vec::new();
                let nested = walk_at(body, i, schema, table, depth + 1, &mut nested_items);
                if nested.complete {
                    i = nested.end_off;
                    out.push(ChainItem::Skipped(ty));
                    complete = true;
                    break;
                }
                let _ = nested_start;
                fail!(format!(
                    "0x1c nested chain stopped at 0x{:02x} (off {})",
                    nested.stop_type, nested.stop_off
                ));
            }
            0x05 | 0x06 => {
                if depth > 0 {
                    let width = if ty == 0x05 { 43 } else { 47 };
                    if body.len() - item_off < width {
                        fail!(format!("truncated client timing item at offset {item_off}"));
                    }
                    i = item_off + width;
                } else {
                    let mut c = Cursor::new(&body[i..]);
                    match item05_extent(&mut c) {
                        Ok(()) => i += c.off(),
                        Err(e) => fail!(format!("0x05 item at offset {i}: {e}")),
                    }
                }
                out.push(ChainItem::Skipped(ty));
            }
            0x0d => {
                let mut c = Cursor::new(&body[i..]);
                match item0d_extent(&mut c, schema) {
                    Ok(recs) => {
                        i += c.off();
                        out.push(ChainItem::Delta0d(recs));
                    }
                    Err(e) => fail!(format!("0x0d item at offset {i}: {e}")),
                }
            }
            0x0b => {
                let mut c = Cursor::new(&body[i..]);
                match item0b_into(&mut c, schema) {
                    Ok(recs) => {
                        i += c.off();
                        out.push(ChainItem::Batch0b(recs));
                    }
                    Err(e) => fail!(format!("0x0b item at offset {i}: {e}")),
                }
            }
            0x25 => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<Vec<JoinRecord>> {
                    let recs = item0b_into(&mut c, schema)?;
                    elems_run(&mut c)?;
                    read_guid(&mut c)?;
                    c.take(4)?;
                    c.u8()?;
                    Ok(recs)
                })();
                match step {
                    Ok(recs) => {
                        i += c.off();
                        out.push(ChainItem::Batch0b(recs));
                    }
                    Err(e) => fail!(format!("0x25 item at offset {i}: {e}")),
                }
            }
            0x11 => {
                let mut c = Cursor::new(&body[i..]);
                match item11_extent(&mut c) {
                    Ok(()) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x11 item at offset {i}: {e}")),
                }
            }
            0x20 => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<(u32, Vec<u8>)> {
                    let b = c.take(4)?.to_vec();
                    let kind = u32le(&b);
                    let b = c.take(4)?.to_vec();
                    let len = u32le(&b) as usize;
                    let blob = c.take(len)?.to_vec();
                    Ok((kind, blob))
                })();
                match step {
                    Ok((kind, blob)) => {
                        i += c.off();
                        out.push(ChainItem::Blob20 { kind, blob });
                    }
                    Err(e) => fail!(format!("0x20 item at offset {i}: {e}")),
                }
            }
            0x13 => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<()> {
                    read_guid(&mut c)?;
                    read_guid(&mut c)?;
                    Ok(())
                })();
                match step {
                    Ok(()) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x13 item at offset {i}: {e}")),
                }
            }
            0x15 => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<()> {
                    read_guid(&mut c)?;
                    c.bytes()?;
                    c.bytes()?;
                    Ok(())
                })();
                match step {
                    Ok(()) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x15 item at offset {i}: {e}")),
                }
            }
            0x29 => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<()> {
                    let b = c.take(4)?.to_vec();
                    let n = u32le(&b) as usize;
                    if n > c.left() / 2 {
                        return Err("29 count exceeds remaining".into());
                    }
                    for _ in 0..n {
                        read_guid(&mut c)?;
                        c.u8()?;
                    }
                    Ok(())
                })();
                match step {
                    Ok(()) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x29 item at offset {i}: {e}")),
                }
            }
            0x09 => {
                let mut c = Cursor::new(&body[i..]);
                match c.u8() {
                    Ok(4) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Ok(_) => {
                        stop_type = ty;
                        stop_off = item_off;
                        break;
                    }
                    Err(e) => fail!(format!("0x09 item at offset {i}: {e}")),
                }
            }
            0x14 | 0x18 => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<()> {
                    read_triplet_extent(&mut c)?;
                    c.take(4)?;
                    c.take(4)?;
                    Ok(())
                })();
                match step {
                    Ok(()) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x{:02x} item at offset {i}: {e}", ty)),
                }
            }
            0x19 => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<()> {
                    c.take(12)?;
                    c.take(8)?;
                    c.take(4)?;
                    Ok(())
                })();
                match step {
                    Ok(()) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x19 item at offset {i}: {e}")),
                }
            }
            0x1a => {
                let mut c = Cursor::new(&body[i..]);
                let step = (|| -> Res<()> {
                    c.take(4)?;
                    read_triplet_extent(&mut c)?;
                    c.take(4)?;
                    c.take(4)?;
                    c.u8()?;
                    c.u8()?;
                    if c.left() >= 4 {
                        c.take(4)?;
                    }
                    Ok(())
                })();
                match step {
                    Ok(()) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x1a item at offset {i}: {e}")),
                }
            }
            0x1d | 0x1e => {
                let mut c = Cursor::new(&body[i..]);
                match read_guid(&mut c) {
                    Ok(_) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x{:02x} item at offset {i}: {e}", ty)),
                }
            }
            0x1f => {
                let mut c = Cursor::new(&body[i..]);
                let a = c.u8().unwrap_or(0);
                let step = (|| -> Res<bool> {
                    c.u8()?;
                    if a == 1 || a == 2 {
                        return Ok(false);
                    }
                    let b = c.take(4)?.to_vec();
                    let len = u32le(&b) as usize;
                    if len > 0x40000 {
                        return Ok(true);
                    }
                    c.take(len)?;
                    Ok(false)
                })();
                match step {
                    Ok(true) => {
                        stop_type = ty;
                        stop_off = item_off;
                        break;
                    }
                    Ok(false) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x1f item at offset {i}: {e}")),
                }
            }
            0x24 | 0x28 => {
                if body.len() - i < 4 {
                    fail!(format!("truncated 0x{ty:02x} item at offset {i}"));
                }
                i += 4;
                out.push(ChainItem::Skipped(ty));
            }
            0x26 => {
                let mut c = Cursor::new(&body[i..]);
                match c.varint() {
                    Ok(_) => {
                        i += c.off();
                        out.push(ChainItem::Skipped(ty));
                    }
                    Err(e) => fail!(format!("0x26 item at offset {i}: {e}")),
                }
            }
            0x27 => {
                if body.len() - i < 64 {
                    fail!(format!("truncated 0x27 item at offset {i}"));
                }
                i += 64;
                out.push(ChainItem::Skipped(ty));
            }
            _ => {
                stop_type = ty;
                stop_off = item_off;
                break;
            }
        }
    }
    WalkResult {
        items: Vec::new(), // items appended into `out` by caller contract
        complete,
        stop_type,
        stop_off,
        end_off: i,
        err,
    }
}

/// Walk an 0x83 chain message (`[83][subtype][items][00]`). Subtype
/// 0x16 batches are handled by `parse_delta_batch` instead. Unknown
/// item types stop the walk (faithful to the native packet drop).
pub fn walk83_chain(body: &[u8], schema: &JoinSchema, table: &PropTagTable) -> WalkResult {
    // The subtype byte at [1] IS the first item's type byte.
    let start = if body.len() >= 2 && body[0] == 0x83 { 1 } else { 0 };
    let mut items = Vec::new();
    let mut r = walk_at(body, start, schema, table, 0, &mut items);
    r.items = items;
    r
}

// ---- Value decoders (typed reads over raw prop bytes) -------------------------

/// Tag 49 Name raw -> string (shared-table aware).
pub fn decode_name(raw: &[u8], schema: &JoinSchema) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let u = raw[0];
    if u & 0x80 != 0 {
        let idx = (u & 0x7f) as usize;
        return schema.shared.get(idx).cloned();
    }
    if u == 127 {
        let mut v = 0u64;
        let n = leb128(&raw[1..], &mut v);
        if n == 0 {
            return None;
        }
        let s = &raw[1 + n..];
        return Some(String::from_utf8_lossy(&s[..s.len().min(v as usize)]).into_owned());
    }
    let s = &raw[1..];
    Some(
        String::from_utf8_lossy(&s[..s.len().min(u as usize)]).into_owned(),
    )
}

/// Tag 2/8 string raw (`[varint len][bytes]`) -> string.
pub fn decode_string(raw: &[u8]) -> Option<String> {
    let mut v = 0u64;
    let n = leb128(raw, &mut v);
    if n == 0 {
        return None;
    }
    let s = &raw[n..];
    Some(String::from_utf8_lossy(&s[..s.len().min(v as usize)]).into_owned())
}

/// Ref-typed raw (`[varint lo][u32 id]`) -> id; lo == 0 is null.
pub fn decode_ref_id(raw: &[u8]) -> Option<i64> {
    let mut v = 0u64;
    let n = leb128(raw, &mut v);
    if n == 0 || v == 0 {
        return None;
    }
    if raw.len() < n + 4 {
        return None;
    }
    Some(u32le(&raw[n..n + 4]) as i64)
}

/// Varint-typed raw -> u64 (tags 7/34/44), zigzag for tag 10.
pub fn decode_varint(raw: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    if leb128(raw, &mut v) == 0 {
        None
    } else {
        Some(v)
    }
}

pub fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

/// CFrame position from a tag-27 (3xf32 + kind...) or tag-51
/// (optional) raw value.
pub fn decode_cframe_pos(raw: &[u8], tag: u8) -> Option<[f32; 3]> {
    let f32at = |p: &[u8]| f32::from_le_bytes([p[0], p[1], p[2], p[3]]);
    match tag {
        27 => {
            if raw.len() < 12 {
                return None;
            }
            Some([f32at(&raw[0..4]), f32at(&raw[4..8]), f32at(&raw[8..12])])
        }
        26 => {
            if raw.len() < 12 {
                return None;
            }
            Some([f32at(&raw[0..4]), f32at(&raw[4..8]), f32at(&raw[8..12])])
        }
        50 | 51 => {
            if raw.is_empty() {
                return None;
            }
            let k = raw[0];
            if k & 0x80 == 0 {
                return None;
            }
            let mut off = 1;
            if k & 0x7f == 0 {
                off += 36;
            }
            if raw.len() < off + 12 {
                return None;
            }
            Some([
                f32at(&raw[off..off + 4]),
                f32at(&raw[off + 4..off + 8]),
                f32at(&raw[off + 8..off + 12]),
            ])
        }
        57 => decode_pv(raw)
            .ok()
            .and_then(|pv| pv.position)
            .map(|p| [p[0] as f32, p[1] as f32, p[2] as f32]),
        _ => None,
    }
}

// ---- Instance store -----------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Inst {
    pub cls: u16,
    pub parent: i64,
    pub props: HashMap<String, (u8, Vec<u8>)>,
}

#[derive(Debug, Default)]
pub struct InstanceStore {
    pub instances: HashMap<u32, Inst>,
    pub children: HashMap<i64, Vec<u32>>,
}

impl InstanceStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn note_child(&mut self, parent: i64, id: u32) {
        let v = self.children.entry(parent).or_default();
        if !v.contains(&id) {
            v.push(id);
        }
    }

    pub fn apply_props(&mut self, id: u32, cls: u16, parent: i64, props: &[JoinProp]) {
        let inst = self.instances.entry(id).or_insert_with(|| Inst {
            cls,
            parent,
            props: HashMap::new(),
        });
        inst.cls = cls;
        if parent != inst.parent {
            inst.parent = parent;
        }
        for p in props {
            inst.props.insert(p.name.clone(), (p.tag, p.value.clone()));
        }
        let par = self.instances.get(&id).map(|i| i.parent).unwrap_or(parent);
        self.note_child(par, id);
    }

    pub fn apply_record(&mut self, r: &JoinRecord) {
        if r.lo == 0 {
            return; // sentinel record (id is (u32)-1)
        }
        self.apply_props(r.id, r.cls, r.parent, &r.props);
    }

    pub fn apply_spawn(&mut self, s: &SpawnRecord) {
        if s.lo == 0 {
            return;
        }
        let props: Vec<JoinProp> = s.all_props().cloned().collect();
        self.apply_props(s.id, s.cls, s.parent, &props);
    }

    pub fn apply_prop(&mut self, table: &PropTagTable, t: &PropTriple) {
        if t.lo == 0 {
            return;
        }
        let name = match table.member_name.get(&t.prop) {
            Some(n) => n.clone(),
            None => {
                if t.prop == table.bound {
                    // Parent pseudo-property: ref-typed re-parent.
                    if let Some(pid) = decode_ref_id(&t.value) {
                        if let Some(inst) = self.instances.get_mut(&t.id) {
                            inst.parent = pid;
                        }
                        self.note_child(pid, t.id);
                    }
                }
                return;
            }
        };
        let inst = self.instances.entry(t.id).or_insert_with(|| Inst {
            cls: table.owner_class.get(&t.prop).copied().unwrap_or(0),
            parent: -1,
            props: HashMap::new(),
        });
        inst.props.insert(name, (t.tag, t.value.clone()));
    }

    pub fn class_name<'a>(&self, schema: &'a JoinSchema, id: u32) -> Option<&'a str> {
        let cls = self.instances.get(&id)?.cls as usize;
        schema.classes.get(cls).map(|c| c.name.as_str())
    }

    pub fn prop<'a>(&'a self, id: u32, name: &str) -> Option<&'a (u8, Vec<u8>)> {
        self.instances.get(&id)?.props.get(name)
    }

    pub fn prop_name(&self, schema: &JoinSchema, id: u32) -> Option<String> {
        let (tag, raw) = self.prop(id, "Name")?;
        if *tag == 49 {
            decode_name(raw, schema)
        } else if *tag == 2 || *tag == 8 {
            decode_string(raw)
        } else {
            None
        }
    }

    pub fn prop_ref(&self, id: u32, name: &str) -> Option<i64> {
        let (_tag, raw) = self.prop(id, name)?;
        decode_ref_id(raw)
    }

    pub fn prop_i64(&self, id: u32, name: &str) -> Option<i64> {
        let (tag, raw) = self.prop(id, name)?;
        match *tag {
            // int/int64 wire varints are zigzag (joindata.cpp case 44);
            // tag 34 is the unsigned form.
            10 | 44 => decode_varint(raw).map(|v| zigzag_decode(v)),
            34 | 7 => decode_varint(raw).map(|v| v as i64),
            _ => None,
        }
    }

    pub fn prop_cframe(&self, id: u32, name: &str) -> Option<[f32; 3]> {
        let (tag, raw) = self.prop(id, name)?;
        decode_cframe_pos(raw, *tag)
    }

    pub fn children_of(&self, parent: i64) -> &[u32] {
        self.children.get(&parent).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Resolve just the local Player instance id (Players.LocalPlayer
    /// prop, else the Player-class instance whose UserId matches).
    pub fn resolve_player_id(&self, schema: &JoinSchema, user_id: u64) -> Option<u32> {
        for (id, inst) in &self.instances {
            if matches!(
                schema.classes.get(inst.cls as usize).map(|c| c.name.as_str()),
                Some("Players")
            ) {
                if let Some(lp) = self.prop_ref(*id, "LocalPlayer") {
                    return Some(lp as u32);
                }
            }
        }
        if user_id > 0 {
            for (id, inst) in &self.instances {
                let is_player = schema
                    .classes
                    .get(inst.cls as usize)
                    .map(|c| c.name.as_str())
                    == Some("Player");
                if is_player
                    && self.prop_i64(*id, "UserId").map(|v| v as u64) == Some(user_id)
                {
                    return Some(*id);
                }
            }
        }
        None
    }

    /// Resolve the local player -> character -> HumanoidRootPart chain.
    /// `user_id` is the authenticated account id (0 = name fallback only
    /// via the Players.LocalPlayer prop).
    pub fn resolve_local(
        &self,
        schema: &JoinSchema,
        user_id: u64,
    ) -> Option<ResolvedLocal> {
        // 1) Players service LocalPlayer prop.
        let mut player_id: Option<u32> = None;
        for (id, inst) in &self.instances {
            if matches!(schema.classes.get(inst.cls as usize).map(|c| c.name.as_str()), Some("Players")) {
                if let Some(lp) = self.prop_ref(*id, "LocalPlayer") {
                    player_id = Some(lp as u32);
                    break;
                }
            }
        }
        // 2) Player-class instances whose UserId matches.
        if player_id.is_none() && user_id > 0 {
            for (id, inst) in &self.instances {
                let is_player = {
                    let name = schema
                        .classes
                        .get(inst.cls as usize)
                        .map(|c| c.name.as_str())
                        .unwrap_or("");
                    name == "Player"
                };
                if is_player {
                    if self.prop_i64(*id, "UserId").map(|v| v as u64) == Some(user_id) {
                        player_id = Some(*id);
                        break;
                    }
                }
            }
        }
        let player = player_id?;
        // Character: Player.Character ref prop, else a Model child whose
        // parent is the player and that carries a Humanoid child.
        let mut character: Option<u32> = self.prop_ref(player, "Character").map(|v| v as u32);
        if character.is_none() {
            for child in self.children_of(player as i64).to_vec() {
                let cname = schema
                    .classes
                    .get(self.instances.get(&child)?.cls as usize)
                    .map(|c| c.name.as_str())
                    .unwrap_or("");
                if cname == "Model" {
                    character = Some(child);
                    break;
                }
            }
        }
        // Fallback (native spawn path): the avatar Model is a direct
        // Workspace child named after the player, carrying a Humanoid.
        // Player.Character is set by native client code, never replicated.
        let character_id = match character {
            Some(c) => c,
            None => {
                let pname = self.prop_name(schema, player);
                let mut found: Option<u32> = None;
                if let Some(pn) = pname.as_deref() {
                    for (id, inst) in &self.instances {
                        let is_model = schema
                            .classes
                            .get(inst.cls as usize)
                            .map(|c| c.name.as_str())
                            == Some("Model");
                        if !is_model {
                            continue;
                        }
                        if self.prop_name(schema, *id).as_deref() != Some(pn) {
                            continue;
                        }
                        let has_humanoid = self.children_of(*id as i64).iter().any(|ch| {
                            self.instances
                                .get(ch)
                                .and_then(|ci| schema.classes.get(ci.cls as usize))
                                .map(|c| c.name.as_str())
                                == Some("Humanoid")
                        });
                        if has_humanoid {
                            found = Some(*id);
                            break;
                        }
                    }
                }
                found?
            }
        };
        // HumanoidRootPart child by Name.
        let mut hrp: Option<u32> = None;
        for child in self.children_of(character_id as i64).to_vec() {
            if self.prop_name(schema, child).as_deref() == Some("HumanoidRootPart") {
                hrp = Some(child);
                break;
            }
        }
        let hrp_id = hrp?;
        let pos = self
            .prop_cframe(hrp_id, "CFrame")
            .or_else(|| self.prop_cframe(hrp_id, "ReplicationPV"));
        Some(ResolvedLocal {
            player_id: player,
            character_id,
            hrp_id,
            hrp_pos: pos,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedLocal {
    pub player_id: u32,
    pub character_id: u32,
    pub hrp_id: u32,
    pub hrp_pos: Option<[f32; 3]>,
}
