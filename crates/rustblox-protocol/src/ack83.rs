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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sizes() {
        assert_eq!(ack05(1000, 0.0, 0.0, K_DEFAULT_V, false).len(), 45);
        assert_eq!(ack05(1000, 0.0, 0.0, K_DEFAULT_V, true).len(), 50);
        assert_eq!(ack06(1000, 1, 2, 3, 0, 0, -3).len(), 49);
    }
}
