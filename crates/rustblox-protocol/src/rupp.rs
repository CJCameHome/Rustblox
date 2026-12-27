//! RUPP datagram framing (port of `common/rupp.h`).

pub const RUPP_HEADER_LEN: usize = 31;

#[derive(Debug, Clone, Copy)]
pub struct RuppHeader {
    pub token: [u8; 16],
    pub rcc_ip: [u8; 4],
    pub rcc_port: u16,
}

/// Wrap `payload` in a RUPP datagram. Returns the total wire length.
pub fn rupp_wrap(out: &mut Vec<u8>, h: &RuppHeader, payload: &[u8]) -> usize {
    out.clear();
    if out.len() + RUPP_HEADER_LEN + payload.len() > usize::MAX / 2 {
        // capacity guard (Vec grows automatically anyway)
    }
    out.push(0x01);
    out.push(0x00);
    out.push(0x00);
    out.push(0x1f); // total = 31 (prefix included)
    out.push(0x01);
    out.push(0x11);
    out.push(0x01);
    out.extend_from_slice(&h.token);
    out.push(0x02);
    out.push(0x06);
    out.extend_from_slice(&h.rcc_ip);
    out.extend_from_slice(&h.rcc_port.to_be_bytes());
    out.extend_from_slice(payload);
    RUPP_HEADER_LEN + payload.len()
}

/// Strip a RUPP datagram. Returns the QUIC payload slice, or None if the
/// datagram does not parse.
pub fn rupp_strip<'a>(pkt: &'a [u8]) -> Option<&'a [u8]> {
    if pkt.len() < 4 || pkt[0] != 0x01 {
        return None;
    }
    let total = ((pkt[2] as usize) << 8) | pkt[3] as usize;
    if total < 4 || total > pkt.len() {
        return None;
    }
    Some(&pkt[total..])
}
