//! 0x83 client-state frames: 0x05 physics/liveness report, 0x06 timing record.

pub const K_DEFAULT_V: f32 = 803.5;

fn put_u24(out: &mut Vec<u8>, v: u32) {
    out.push((v & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push(((v >> 16) & 0xff) as u8);
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_f32(out: &mut Vec<u8>, f: f32) {
    out.extend_from_slice(&f.to_bits().to_le_bytes());
}

/// 45B unreliable form (50B reliable with bundled 0x23 record).
pub fn ack05(clock_ms: u32, x: f32, z: f32, v: f32, reliable: bool) -> Vec<u8> {
    let a = clock_ms & 0xff_ffff;
    let b = (clock_ms.wrapping_sub(1)) & 0xff_ffff;
    let mut out = Vec::with_capacity(50);
    out.push(0x83);
    out.push(0x05);
    out.push(0x16);
    put_u24(&mut out, a);
    put_u32(&mut out, 0);
    out.push(0x00);
    put_u24(&mut out, a);
    put_u32(&mut out, 0);
    out.push(0x00);
    put_f32(&mut out, x);
    put_f32(&mut out, z);
    put_f32(&mut out, 0.0);
    put_u32(&mut out, 0);
    out.push(0x01);
    put_u24(&mut out, b);
    out.push(0x00);
    put_f32(&mut out, v);
    if reliable {
        out.push(0x23);
        put_u24(&mut out, a);
        out.push(0x00);
    }
    out.push(0x00);
    out
}

/// 49B 0x83/0x06 timing record.
pub fn ack06(uptime_ms: u32, t0: u32, t1: u32, t2: u32, n: u32, m: u32, lag: i32) -> Vec<u8> {
    let a = uptime_ms & 0xff_ffff;
    let mut out = Vec::with_capacity(49);
    out.push(0x83);
    out.push(0x06);
    out.push(0x01);
    put_u24(&mut out, a);
    put_u32(&mut out, 0);
    out.push(0x00);
    put_u24(&mut out, a);
    out.push(0x00);
    put_u32(&mut out, t0);
    put_u32(&mut out, t1);
    put_u32(&mut out, t2);
    put_u32(&mut out, n);
    put_u32(&mut out, m);
    put_u32(&mut out, lag as u32);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0xffff_ffff);
    out.push(0x01);
    out.push(0x00);
    out
}

/// 0x83/05 physics transform (entity_batch physics_batch_clocked):
/// `83 05 16 | a | 0 | b | 0 | x y z | flags | 01 | c | f | 00` (u32 clocks).
pub fn physics_batch_clocked(
    clock_a: u32,
    clock_b: u32,
    clock_c: u32,
    x: f32,
    y: f32,
    z: f32,
    flags: u32,
    f: f32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(45);
    out.push(0x83);
    out.push(0x05);
    out.push(0x16);
    put_u32(&mut out, clock_a);
    put_u32(&mut out, 0);
    put_u32(&mut out, clock_b);
    put_u32(&mut out, 0);
    put_f32(&mut out, x);
    put_f32(&mut out, y);
    put_f32(&mut out, z);
    put_u32(&mut out, flags);
    out.push(0x01);
    put_u32(&mut out, clock_c);
    put_f32(&mut out, f);
    out.push(0x00);
    out
}

/// 0x83/04 ready marker with chained first transform (55B native shape):
/// `04 <clock> | 05 16 <clock><0><clock><pos><0><flags><0><clock+3><f> | 23 <tick> | 00`.
pub fn ready_with_transform(
    clock: u32,
    tick: u32,
    x: f32,
    y: f32,
    z: f32,
    flags: u32,
    f: f32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(55);
    out.push(0x83);
    out.push(0x04);
    put_u32(&mut out, clock);
    out.push(0x05);
    out.push(0x16);
    put_u32(&mut out, clock);
    put_u32(&mut out, 0);
    put_u32(&mut out, clock);
    put_f32(&mut out, x);
    put_f32(&mut out, y);
    put_f32(&mut out, z);
    put_u32(&mut out, 0);
    put_u32(&mut out, flags);
    out.push(0x00);
    put_u32(&mut out, clock.wrapping_add(3));
    put_f32(&mut out, f);
    out.push(0x23);
    put_u32(&mut out, tick);
    out.push(0x00);
    out
}

/// 0x83/04 ready marker (12B): `04 <clock> | 23 <tick> | 00`.
pub fn ready_batch(clock: u32, tick: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.push(0x83);
    out.push(0x04);
    put_u32(&mut out, clock);
    out.push(0x23);
    put_u32(&mut out, tick);
    out.push(0x00);
    out
}

#[derive(Debug, Clone)]
pub struct Ack0a {
    pub refr: u32,
    pub prop: u16,
    pub has_value: bool,
    pub value: u8,
    pub clock: u32,
}

/// 0x83/0a ownership claims: one record per `0a <ref> <prop> [value]
/// <clock>`, optional closing `23 <tick>`, single 0x00 terminator.
pub fn ack0a_batch(records: &[Ack0a], tick: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x83);
    for r in records {
        out.push(0x0a);
        out.push(0x01);
        put_u32(&mut out, r.refr);
        out.extend_from_slice(&r.prop.to_le_bytes());
        out.push(if r.has_value { 0x01 } else { 0x00 });
        if r.has_value {
            out.push(r.value);
        }
        put_u32(&mut out, r.clock);
    }
    if tick != 0 {
        out.push(0x23);
        put_u32(&mut out, tick);
    }
    out.push(0x00);
    out
}

/// 0xA1 instance-state empty keepalive (13B):
/// `[A1][tick u32][records=0][ack u32]`, sent unreliable.
pub fn isr_empty(tick: u32, ack: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.push(0xA1);
    put_u32(&mut out, tick);
    put_u32(&mut out, 0);
    put_u32(&mut out, ack);
    out
}

#[derive(Debug, Clone)]
pub struct IsrRecord {
    pub refr: u32,
    pub cls: u16,
    pub member_count: u16,
    pub member_index: u16,
    pub value: Vec<u8>,
}

/// 0xA1 instance-state frame with records (writer-slot mask form).
/// Returns empty on a zero member_count or oversized value.
pub fn isr_batch(tick: u32, ack: u32, records: &[IsrRecord], flags: u32) -> Vec<u8> {
    if records.is_empty() {
        return isr_empty(tick, ack);
    }
    let mut out = Vec::new();
    out.push(0xA1);
    put_u32(&mut out, tick);
    put_u32(&mut out, records.len() as u32);
    put_u32(&mut out, ack);
    put_u32(&mut out, flags);
    for r in records {
        out.push(0x01);
        put_u32(&mut out, r.refr);
        out.extend_from_slice(&r.cls.to_le_bytes());
        out.extend_from_slice(&r.member_count.to_le_bytes());
        let words = (r.member_count as usize + 63) / 64;
        if words == 0 || r.value.len() > 0xFFFF {
            return Vec::new();
        }
        for w in 0..words {
            let mut mask: u64 = 0;
            if (r.member_index as usize) / 64 == w {
                mask |= 1u64 << (r.member_index % 64);
            }
            out.extend_from_slice(&mask.to_le_bytes());
        }
        out.extend_from_slice(&(r.value.len() as u16).to_le_bytes());
        out.extend_from_slice(&r.value);
    }
    out
}

/// 0x83/08 RequestCharacterItem (16B): ask the RCC to replicate our own
/// character. `[83 08][feature_mask u32=0][name_len u32=0][peer varuint=1]
/// [player_ref u32][00]`.
pub fn request_character(player_ref: u32, peer_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.push(0x83);
    out.push(0x08);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    // peer id varuint (LEB128)
    let mut v = peer_id;
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
    put_u32(&mut out, player_ref);
    out.push(0x00);
    out
}

/// Clock-sync ping, 9B form: `[id][00*5][clock_ms u24 BE]`.
pub fn clock_ping9(id: u8, clock_ms: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(id);
    out.extend_from_slice(&[0u8; 5]);
    out.push((clock_ms >> 16) as u8);
    out.push((clock_ms >> 8) as u8);
    out.push(clock_ms as u8);
    out
}

/// Clock-sync ping, 25B form:
/// `[id][system_ms u64 BE][session_ms u64 BE][00 06 60 06][nonce u32 BE]`.
pub fn clock_ping25(id: u8, system_ms: u64, session_ms: u64, nonce: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(25);
    out.push(id);
    out.extend_from_slice(&system_ms.to_be_bytes());
    out.extend_from_slice(&session_ms.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x06, 0x60, 0x06]);
    out.extend_from_slice(&nonce.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sizes() {
        assert_eq!(ack05(1000, 0.0, 0.0, K_DEFAULT_V, false).len(), 45);
        assert_eq!(ack05(1000, 0.0, 0.0, K_DEFAULT_V, true).len(), 50);
        assert_eq!(ack06(1000, 1, 2, 3, 0, 0, -3).len(), 49);
        assert_eq!(physics_batch_clocked(1, 2, 3, 0.0, 0.0, 0.0, 0, 0.0).len(), 45);
        assert_eq!(ready_with_transform(1, 2, 0.0, 0.0, 0.0, 0, 0.0).len(), 55);
        assert_eq!(ready_batch(1, 2).len(), 12);
        let a = Ack0a { refr: 0x1234, prop: 0x1607, has_value: true, value: 0, clock: 7 };
        assert_eq!(ack0a_batch(&[a], 9).len(), 21);
        assert_eq!(request_character(0x1234, 1).len(), 16);
    }
}
