//! RakNet transport vocabulary: datagram headers, message walk/build, ACK/NAK,
//! the bit stream, handshake reply1.

// --- reliability -----------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reliability {
    Unreliable = 0,
    UnreliableSequenced = 1,
    Reliable = 2,
    ReliableOrdered = 3,
    ReliableSequenced = 4,
}

impl Reliability {
    pub fn from_u8(kind: u8) -> Option<Reliability> {
        match kind {
            0 => Some(Reliability::Unreliable),
            1 => Some(Reliability::UnreliableSequenced),
            2 => Some(Reliability::Reliable),
            3 => Some(Reliability::ReliableOrdered),
            4 => Some(Reliability::ReliableSequenced),
            _ => None,
        }
    }
    pub fn is_reliable(self) -> bool {
        matches!(self, Reliability::Reliable | Reliability::ReliableOrdered | Reliability::ReliableSequenced)
    }
    pub fn has_ordering(self) -> bool {
        matches!(self, Reliability::UnreliableSequenced | Reliability::ReliableOrdered | Reliability::ReliableSequenced)
    }
}

pub fn reliability_name(r: Reliability) -> &'static str {
    match r {
        Reliability::Unreliable => "unreliable",
        Reliability::UnreliableSequenced => "unreliable-sequenced",
        Reliability::Reliable => "reliable",
        Reliability::ReliableOrdered => "reliable-ordered",
        Reliability::ReliableSequenced => "reliable-sequenced",
    }
}

// --- datagrams -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramKind {
    Invalid = 0,
    Data,
    Ack,
    Nak,
}

pub const kFlagData: u8 = 0x81;
pub const kFlagDataSplit: u8 = 0x83;
pub const kFlagAck: u8 = 0xc0;
pub const kFlagAckServer: u8 = 0xd0;
pub const kFlagNak: u8 = 0xa0;

#[derive(Debug, Clone)]
pub struct DatagramHeader {
    pub flags: u8,
    pub kind: DatagramKind,
    pub valid: bool,
    pub continuous_send: bool,
    pub datagram_id: u32,
    pub body: usize,
}

pub fn parse_datagram_header(d: &[u8], n: usize) -> Option<DatagramHeader> {
    if n < 1 {
        return None;
    }
    let flags = d[0];
    let mut h = DatagramHeader {
        flags,
        kind: DatagramKind::Invalid,
        valid: (flags & 0x80) != 0,
        continuous_send: (flags & 0x20) != 0,
        datagram_id: 0,
        body: 0,
    };
    if (flags & 0xc0) == 0xc0 {
        h.kind = DatagramKind::Ack;
        h.valid = true;
        h.body = 1;
        return Some(h);
    }
    if (flags & 0xe0) == 0xa0 {
        h.kind = DatagramKind::Nak;
        h.valid = true;
        h.body = 1;
        return Some(h);
    }
    if !h.valid {
        return None;
    }
    if n < 4 {
        return None;
    }
    h.kind = DatagramKind::Data;
    h.datagram_id = (d[1] as u32) | ((d[2] as u32) << 8) | ((d[3] as u32) << 16);
    h.body = 4;
    Some(h)
}

pub fn build_datagram_header(out: &mut Vec<u8>, flags: u8, datagram_id: u32, has_id: bool) -> usize {
    if has_id {
        out.push(flags);
        out.push(datagram_id as u8);
        out.push((datagram_id >> 8) as u8);
        out.push((datagram_id >> 16) as u8);
        return 4;
    }
    out.push(flags);
    return 1;
}

// --- messages --------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct MessageView {
    pub reliability: Reliability,
    pub reliability_byte: u8,
    pub split: bool,
    pub message_number: u32,
    pub ordering_index: u32,
    pub channel: u8,
    pub split_count: u32,
    pub split_id: u16,
    pub split_index: u32,
    pub data: std::ops::Range<usize>,
    pub size: usize,
}

pub struct WalkResult {
    pub ok: bool,
    pub messages: usize,
    pub bad_offset: usize,
    pub consumed: usize,
}

pub fn walk_messages<F: FnMut(&MessageView) -> bool>(
    d: &[u8],
    n: usize,
    mut fn_: F,
) -> WalkResult {
    let mut r = WalkResult { ok: true, messages: 0, bad_offset: 0, consumed: 0 };
    if n == 0 {
        r.ok = false;
        return r;
    }
    let mut off: usize = 0;
    while off + 3 <= n {
        let mut m = MessageView {
            reliability: Reliability::Unreliable,
            reliability_byte: 0,
            split: false,
            message_number: 0,
            ordering_index: 0,
            channel: 0,
            split_count: 0,
            split_id: 0,
            split_index: 0,
            data: 0..0,
            size: 0,
        };
        m.reliability_byte = d[off];
        match Reliability::from_u8(m.reliability_byte >> 5) {
            Some(r) => m.reliability = r,
            None => {
                r.ok = false;
                r.bad_offset = off;
                return r;
            }
        }
        if m.reliability_byte & 0x0f != 0 {
            r.ok = false;
            r.bad_offset = off;
            return r;
        }
        m.split = (m.reliability_byte & 0x10) != 0;
        let bits = ((d[off + 1] as usize) << 8) | d[off + 2] as usize;
        let dlen = (bits + 7) / 8;
        off += 3;
        if dlen > (1 << 20) {
            r.ok = false;
            r.bad_offset = off - 3;
            return r;
        }
        if m.reliability.is_reliable() {
            if off + 3 > n {
                r.ok = false;
                r.bad_offset = off;
                return r;
            }
            m.message_number = (d[off] as u32) | ((d[off + 1] as u32) << 8) | ((d[off + 2] as u32) << 16);
            off += 3;
        }
        if m.reliability.has_ordering() {
            if off + 4 > n {
                r.ok = false;
                r.bad_offset = off;
                return r;
            }
            m.ordering_index = (d[off] as u32) | ((d[off + 1] as u32) << 8) | ((d[off + 2] as u32) << 16);
            m.channel = d[off + 3];
            off += 4;
        }
        if m.split {
            if off + 10 > n {
                r.ok = false;
                r.bad_offset = off;
                return r;
            }
            m.split_count = u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]]);
            m.split_id = ((d[off + 4] as u16) << 8) | d[off + 5] as u16;
            m.split_index = u32::from_be_bytes([d[off + 6], d[off + 7], d[off + 8], d[off + 9]]);
            off += 10;
            if m.split_count == 0 || m.split_count > 1024 || m.split_index >= m.split_count {
                r.ok = false;
                r.bad_offset = off - 10;
                return r;
            }
        }
        if off + dlen > n {
            r.ok = false;
            r.bad_offset = off;
            return r;
        }
        m.data = off..off + dlen;
        m.size = dlen;
        off += dlen;
        r.messages += 1;
        if !fn_(&m) {
            r.consumed = off;
            return r;
        }
    }
    r.consumed = off;
    if off != n {
        r.ok = false;
        r.bad_offset = off;
    }
    r
}

#[derive(Debug, Clone)]
pub struct MessageSpec {
    pub reliability: Reliability,
    pub split: bool,
    pub message_number: u32,
    pub ordering_index: u32,
    pub channel: u8,
    pub split_count: u32,
    pub split_id: u16,
    pub split_index: u32,
    pub data: Vec<u8>,
}

pub fn build_message(m: &MessageSpec) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rel = (m.reliability as u8) << 5;
    if m.split {
        rel |= 0x10;
    }
    out.push(rel);
    let bits = m.data.len() * 8;
    if bits > 0xffff {
        return out; // caller must pre-truncate; native does the same
    }
    out.push((bits >> 8) as u8);
    out.push((bits & 0xff) as u8);
    if m.reliability.is_reliable() {
        out.push(m.message_number as u8);
        out.push((m.message_number >> 8) as u8);
        out.push((m.message_number >> 16) as u8);
    }
    if m.reliability.has_ordering() {
        out.push(m.ordering_index as u8);
        out.push((m.ordering_index >> 8) as u8);
        out.push((m.ordering_index >> 16) as u8);
        out.push(m.channel);
    }
    if m.split {
        out.extend_from_slice(&m.split_count.to_be_bytes());
        out.push((m.split_id >> 8) as u8);
        out.push(m.split_id as u8);
        out.extend_from_slice(&m.split_index.to_be_bytes());
    }
    out.extend_from_slice(&m.data);
    out
}

// --- ACK / NAK -------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct AckRecord {
    pub lo: u32,
    pub hi: u32,
}

impl AckRecord {
    pub fn single(self) -> bool {
        self.lo == self.hi
    }
}

pub fn build_ack_datagram(kind: DatagramKind, ids: &[u32]) -> Vec<u8> {
    let mut sorted: Vec<u32> = ids.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut ranges: Vec<AckRecord> = Vec::new();
    for id in sorted {
        if let Some(last) = ranges.last_mut() {
            if id == last.hi.wrapping_add(1) {
                last.hi = id;
                continue;
            }
        }
        ranges.push(AckRecord { lo: id, hi: id });
    }
    let mut out = Vec::new();
    out.push(if kind == DatagramKind::Nak { kFlagNak } else { kFlagAck });
    out.push((ranges.len() >> 8) as u8);
    out.push((ranges.len() & 0xff) as u8);
    for r in ranges {
        if r.single() {
            out.push(0x01);
            out.push(r.lo as u8);
            out.push((r.lo >> 8) as u8);
            out.push((r.lo >> 16) as u8);
        } else {
            out.push(0x00);
            out.push(r.lo as u8);
            out.push((r.lo >> 8) as u8);
            out.push((r.lo >> 16) as u8);
            out.push(r.hi as u8);
            out.push((r.hi >> 8) as u8);
            out.push((r.hi >> 16) as u8);
        }
    }
    out
}

pub fn parse_ack_datagram(d: &[u8], n: usize) -> Option<Vec<AckRecord>> {
    if n < 3 {
        return None;
    }
    let h = parse_datagram_header(d, n)?;
    if !matches!(h.kind, DatagramKind::Ack | DatagramKind::Nak) {
        return None;
    }
    let count = ((d[1] as usize) << 8) | d[2] as usize;
    let mut off = 3usize;
    let mut out = Vec::new();
    for _ in 0..count {
        if off + 1 > n {
            return None;
        }
        let tag = d[off];
        off += 1;
        if tag == 0x01 {
            if off + 3 > n {
                return None;
            }
            let id = (d[off] as u32) | ((d[off + 1] as u32) << 8) | ((d[off + 2] as u32) << 16);
            off += 3;
            out.push(AckRecord { lo: id, hi: id });
        } else if tag == 0x00 {
            if off + 6 > n {
                return None;
            }
            let lo = (d[off] as u32) | ((d[off + 1] as u32) << 8) | ((d[off + 2] as u32) << 16);
            let hi = (d[off + 3] as u32) | ((d[off + 4] as u32) << 8) | ((d[off + 5] as u32) << 16);
            off += 6;
            if hi < lo {
                return None;
            }
            out.push(AckRecord { lo, hi });
        } else {
            off -= 1;
            break;
        }
    }
    while off + 3 <= n {
        let id = (d[off] as u32) | ((d[off + 1] as u32) << 8) | ((d[off + 2] as u32) << 16);
        off += 3;
        out.push(AckRecord { lo: id, hi: id });
    }
    if off != n {
        return None;
    }
    Some(out)
}

pub fn expand_acks(records: &[AckRecord]) -> Vec<u32> {
    let mut out = Vec::new();
    for r in records {
        if r.lo == r.hi {
            out.push(r.lo);
            continue;
        }
        let mut id = r.lo;
        loop {
            out.push(id);
            if id == r.hi {
                break;
            }
            id += 1;
            if id - r.lo >= (1 << 24) {
                break;
            }
        }
    }
    out
}

// --- packet ids -----------------------------------------------------------

pub struct PacketInfo {
    pub id: u8,
    pub name: &'static str,
    pub note: &'static str,
}

pub const kPackets: &[PacketInfo] = &[
    PacketInfo { id: 0x00, name: "ID_CONNECTED_PING", note: "" },
    PacketInfo { id: 0x01, name: "ID_UNCONNECTED_PING", note: "" },
    PacketInfo { id: 0x02, name: "ID_UNCONNECTED_PING_OPEN_CONNECTIONS", note: "" },
    PacketInfo { id: 0x03, name: "ID_CONNECTED_PONG", note: "" },
    PacketInfo { id: 0x04, name: "ID_DETECT_LOST_CONNECTIONS", note: "" },
    PacketInfo { id: 0x05, name: "ID_OPEN_CONNECTION_REQUEST_1", note: "" },
    PacketInfo { id: 0x06, name: "ID_OPEN_CONNECTION_REPLY_1", note: "" },
    PacketInfo { id: 0x07, name: "ID_OPEN_CONNECTION_REQUEST_2", note: "" },
    PacketInfo { id: 0x08, name: "ID_OPEN_CONNECTION_REPLY_2", note: "" },
    PacketInfo { id: 0x09, name: "ID_CONNECTION_REQUEST", note: "" },
    PacketInfo { id: 0x0a, name: "ID_CONNECTION_REQUEST_ACCEPTED", note: "" },
    PacketInfo { id: 0x0b, name: "ID_NEW_INCOMING_CONNECTION", note: "" },
    PacketInfo { id: 0x0c, name: "ID_NO_FREE_INCOMING_CONNECTIONS", note: "" },
    PacketInfo { id: 0x0d, name: "ID_DISCONNECTION_NOTIFICATION", note: "" },
    PacketInfo { id: 0x0e, name: "ID_CONNECTION_LOST", note: "" },
    PacketInfo { id: 0x0f, name: "ID_CONNECTION_BANNED", note: "" },
    PacketInfo { id: 0x10, name: "ID_INVALID_PASSWORD", note: "" },
    PacketInfo { id: 0x11, name: "ID_PONG", note: "" },
    PacketInfo { id: 0x12, name: "ID_ADVERTISE_SYSTEM", note: "" },
    PacketInfo { id: 0x13, name: "ID_REMOTE_SYSTEM_REQUIRES_PUBLIC_KEY", note: "" },
    PacketInfo { id: 0x14, name: "ID_OUR_SYSTEM_REQUIRES_SECURITY", note: "" },
    PacketInfo { id: 0x15, name: "ID_PUBLIC_KEY_MISMATCH", note: "" },
    PacketInfo { id: 0x16, name: "ID_OUT_OF_BAND_INTERNAL", note: "" },
    PacketInfo { id: 0x17, name: "ID_SND_RECEIPT_ACKed", note: "" },
    PacketInfo { id: 0x18, name: "ID_SND_RECEIPT_LOSS", note: "" },
    PacketInfo { id: 0x19, name: "ID_INCOMPATIBLE_PROTOCOL_VERSION", note: "" },
    PacketInfo { id: 0x1a, name: "ID_IP_RECENTLY_CONNECTED", note: "" },
    PacketInfo { id: 0x1b, name: "ID_TIMESTAMP", note: "" },
    PacketInfo { id: 0x1c, name: "ID_UNCONNECTED_PONG", note: "" },
    PacketInfo { id: 0x51, name: "ID_CLOCK_PING_51", note: "" },
    PacketInfo { id: 0x52, name: "ID_CLOCK_PING_52", note: "" },
    PacketInfo { id: 0x53, name: "ID_CLOCK_PING_53", note: "" },
    PacketInfo { id: 0x54, name: "ID_CLOCK_PING_54", note: "" },
    PacketInfo { id: 0x55, name: "ID_CLOCK_PING_55", note: "" },
    PacketInfo { id: 0x56, name: "ID_CLOCK_PING_56", note: "" },
    PacketInfo { id: 0x78, name: "OPEN_CONNECTION_REQUEST_2", note: "" },
    PacketInfo { id: 0x7b, name: "OPEN_CONNECTION_REQUEST_1", note: "" },
    PacketInfo { id: 0x7d, name: "OPEN_CONNECTION_REPLY_2", note: "" },
    PacketInfo { id: 0x7e, name: "OPEN_CONNECTION_REPLY_1", note: "" },
];

pub fn packet_info(id: u8) -> Option<&'static PacketInfo> {
    kPackets.iter().find(|p| p.id == id)
}

pub fn is_internal_packet(id: u8) -> bool {
    if id <= 0x1c {
        return true;
    }
    if (0x51..=0x56).contains(&id) {
        return true;
    }
    matches!(id, 0x78 | 0x7b | 0x7d | 0x7e | 0xa0 | 0xc0 | 0xd0)
}

// --- bit stream ------------------------------------------------------------

pub struct BitWriter {
    buf: Vec<u8>,
    bits: usize,
}

impl BitWriter {
    pub fn new() -> BitWriter {
        BitWriter { buf: Vec::new(), bits: 0 }
    }
    pub fn put_bit(&mut self, bit: bool) {
        if (self.bits & 7) == 0 {
            self.buf.push(0);
        }
        if bit {
            let last = self.buf.len() - 1;
            self.buf[last] |= 0x80 >> (self.bits & 7);
        }
        self.bits += 1;
    }
    pub fn put_bits(&mut self, value: u64, bits: u32) {
        for i in (0..bits).rev() {
            self.put_bit(((value >> i) & 1) != 0);
        }
    }
    pub fn put_bytes(&mut self, data: &[u8]) {
        for &b in data {
            self.put_bits(b as u64, 8);
        }
    }
    pub fn put_u8(&mut self, v: u8) { self.put_bits(v as u64, 8); }
    pub fn put_u16_be(&mut self, v: u16) { self.put_bits(v as u64, 16); }
    pub fn put_u16_le(&mut self, v: u16) {
        self.put_bits(v as u64 & 0xff, 8);
        self.put_bits((v as u64) >> 8, 8);
    }
    pub fn put_u24_le(&mut self, v: u32) {
        for i in 0..3 {
            self.put_bits((((v >> (8 * i)) & 0xff) as u64), 8);
        }
    }
    pub fn put_u32_be(&mut self, v: u32) { self.put_bits(v as u64, 32); }
    pub fn put_u32_le(&mut self, v: u32) {
        for i in 0..4 {
            self.put_bits((((v >> (8 * i)) & 0xff) as u64), 8);
        }
    }
    pub fn put_u64_be(&mut self, v: u64) { self.put_bits(v, 64); }
    pub fn put_u64_le(&mut self, v: u64) {
        for i in 0..8 {
            self.put_bits((v >> (8 * i)) & 0xff, 8);
        }
    }
    pub fn put_string(&mut self, s: &str) {
        let n = s.len().min(65535) as u16;
        self.put_bits(n as u64, 16);
        self.put_bytes(s.as_bytes());
    }
    pub fn align(&mut self) {
        while self.bits & 7 != 0 {
            self.put_bit(false);
        }
    }
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }
    pub fn bit_size(&self) -> usize {
        self.bits
    }
}

pub struct BitReader<'a> {
    data: &'a [u8],
    size_bits: usize,
    bit: usize,
    ok_: bool,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> BitReader<'a> {
        BitReader { data, size_bits: data.len() * 8, bit: 0, ok_: true }
    }
    pub fn get_bit(&mut self, out: &mut bool) -> bool {
        if !self.ok_ || self.bit >= self.size_bits {
            self.ok_ = false;
            return false;
        }
        *out = ((self.data[self.bit >> 3] >> (7 - (self.bit & 7))) & 1) != 0;
        self.bit += 1;
        true
    }
    pub fn get_bits(&mut self, bits: u32, out: &mut u64) -> bool {
        if bits > 64 || self.size_bits - self.bit < bits as usize {
            self.ok_ = false;
            return false;
        }
        let mut v: u64 = 0;
        for _ in 0..bits {
            let mut b = false;
            self.get_bit(&mut b);
            v = (v << 1) | (b as u64);
        }
        *out = v;
        true
    }
    pub fn get_bytes(&mut self, out: &mut [u8]) -> bool {
        for i in 0..out.len() {
            let mut v = 0u64;
            if !self.get_bits(8, &mut v) {
                return false;
            }
            out[i] = v as u8;
        }
        true
    }
    pub fn get_u8(&mut self, out: &mut u8) -> bool {
        let mut v = 0u64;
        if !self.get_bits(8, &mut v) {
            return false;
        }
        *out = v as u8;
        true
    }
    pub fn get_u16_be(&mut self, out: &mut u16) -> bool {
        let mut v = 0u64;
        if !self.get_bits(16, &mut v) {
            return false;
        }
        *out = v as u16;
        true
    }
    pub fn get_u16_le(&mut self, out: &mut u16) -> bool {
        let mut b = [0u8; 2];
        if !self.get_bytes(&mut b) {
            return false;
        }
        *out = ((b[0] as u16) | ((b[1] as u16) << 8)) as u16;
        true
    }
    pub fn get_u24_le(&mut self, out: &mut u32) -> bool {
        let mut b = [0u8; 3];
        if !self.get_bytes(&mut b) {
            return false;
        }
        *out = ((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16)) as u32;
        true
    }
    pub fn get_u32_be(&mut self, out: &mut u32) -> bool {
        let mut v = 0u64;
        if !self.get_bits(32, &mut v) {
            return false;
        }
        *out = v as u32;
        true
    }
    pub fn get_u32_le(&mut self, out: &mut u32) -> bool {
        let mut b = [0u8; 4];
        if !self.get_bytes(&mut b) {
            return false;
        }
        *out = ((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16) | ((b[3] as u32) << 24)) as u32;
        true
    }
    pub fn get_u64_be(&mut self, out: &mut u64) -> bool {
        if !self.get_bits(64, out) {
            return false;
        }
        true
    }
    pub fn get_u64_le(&mut self, out: &mut u64) -> bool {
        let mut b = [0u8; 8];
        if !self.get_bytes(&mut b) {
            return false;
        }
        let mut v: u64 = 0;
        for i in (0..8).rev() {
            v = (v << 8) | b[i] as u64;
        }
        *out = v;
        true
    }
    pub fn get_string(&mut self, max_len: usize) -> Option<String> {
        let mut n = 0u16;
        if !self.get_u16_be(&mut n) || n as usize > max_len {
            return None;
        }
        let mut b = vec![0u8; n as usize];
        if !self.get_bytes(&mut b) {
            return None;
        }
        Some(String::from_utf8_lossy(&b).into_owned())
    }
    pub fn align(&mut self) -> bool {
        let rem = self.bit & 7;
        if rem == 0 {
            return true;
        }
        let pad = 8 - rem;
        let mut ignored = 0u64;
        self.get_bits(pad as u32, &mut ignored)
    }
    pub fn ok(&self) -> bool {
        self.ok_
    }
}

// --- handshake reply1 -------------------------------------------------------

pub struct Reply1 {
    pub ok: bool,
    pub guid: u64,
    pub mtu: u16,
    pub security: bool,
}

pub fn parse_reply1(d: &[u8], n: usize) -> Option<Reply1> {
    if n < 28 {
        return None;
    }
    const kMagic: [u8; 16] = [0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78];
    if d[0] != 0x7e || d[1..17] != kMagic {
        return None;
    }
    let guid = u64::from_le_bytes([
        d[17], d[18], d[19], d[20], d[21], d[22], d[23], d[24],
    ]);
    let security = d[25] != 0;
    let mtu = u16::from_be_bytes([d[26], d[27]]);
    if mtu == 0 {
        return None;
    }
    Some(Reply1 { ok: true, guid, mtu, security })
}
