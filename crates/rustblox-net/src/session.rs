//! Blocking-UDP RakNet/RUPP session.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use rustblox_crypto::{
    DATA_COUNTER_BASE, SessionKeys, datagram_open, datagram_seal,
};
use rustblox_protocol::raknet::{
    DatagramKind, Reliability, build_ack_datagram, parse_ack_datagram,
    parse_datagram_header, parse_reply1, walk_messages,
};
use rustblox_protocol::rupp::{RuppHeader, rupp_strip, rupp_wrap};

use crate::handshake::{
    HandshakeConfig, build_req1, build_req2, parse_reply2, ID_REPLY2,
};
use crate::rx::RxStream;

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub host: String,
    pub port: u16,
    /// TLV2 RCC address (validated on Req1).
    pub rcc_ip: [u8; 4],
    pub rcc_port: u16,
    /// TLV2 port for subtype-2 datagrams (ServerConnections[0].Port).
    pub rcc_data_port: u16,
    pub join_token: [u8; 16],
    pub peer_pub: [u8; 32],
    pub handshake: HandshakeConfig,
    pub echo_server_token: bool,
    pub force_token_sub: Option<u8>,
}

#[derive(Debug)]
pub struct AppMessage {
    pub payload: Vec<u8>,
}

struct RtxEntry {
    plain: Vec<u8>,
    due: Instant,
    dgram_id: u32,
    tries: i32,
}

pub struct Session {
    sock: UdpSocket,
    peer: SocketAddr,
    cfg: SessionConfig,
    keys: SessionKeys,
    crypto_ready: bool,
    data_ready: bool,
    stage: i32,
    guid: u64,
    mtu: u16,
    session_guid: [u8; 8],
    session_token: [u8; 16],
    own_token: [u8; 16],
    own_token_live: bool,
    have_session: bool,
    tx_ctr: u64,
    rx_ctr: u64,
    dgram_no: u32,
    rel_msg: u32,
    ord_idx: u32,
    split_seq: u16,
    rx: RxStream,
    pending_acks: Vec<u32>,
    app_started: bool,
    saw_net_settings: bool,
    answered21: bool,
    accept10_q2: [u8; 8],
    have_accept10: bool,
    pub log: Option<Box<dyn Fn(&str) + Send>>,
    pub messages_rx: u64,
    pub datagrams_tx: u64,
    rx_drops: u64,
    ack_seen: u64,
    rtx: Vec<RtxEntry>,
    rtx_budget: i32,
    dump_seq: u64,
    pad_replies: [u32; 2],
    kal_last_ms: [i64; 8],
    kal_replies: u32,
    type3_echoed: Vec<u8>,
    created: Instant,
}

fn rand16() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("getrandom");
    b
}

impl Session {
    pub fn new(cfg: SessionConfig) -> Result<Session, String> {
        let addr = format!("{}:{}", cfg.host, cfg.port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve {}: {}", cfg.host, e))?
            .next()
            .ok_or_else(|| format!("no address for {}", cfg.host))?;
        let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("bind: {}", e))?;
        sock.set_read_timeout(Some(Duration::from_millis(50))).ok();
        // Unconnected: the edge may reply from a different source address;
        // a connected socket would silently drop those datagrams.
        Ok(Session {
            sock,
            peer: addr,
            cfg,
            keys: SessionKeys::generate().map_err(|e| e.to_string())?,
            crypto_ready: false,
            data_ready: false,
            stage: 0,
            guid: 0,
            mtu: 0,
            session_guid: [0; 8],
            session_token: [0; 16],
            own_token: rand16(),
            own_token_live: false,
            have_session: false,
            tx_ctr: DATA_COUNTER_BASE,
            rx_ctr: DATA_COUNTER_BASE,
            dgram_no: 0,
            rel_msg: 0,
            ord_idx: 0,
            split_seq: 0,
            rx: RxStream::new(),
            pending_acks: Vec::new(),
            app_started: false,
            saw_net_settings: false,
            answered21: false,
            accept10_q2: [0; 8],
            have_accept10: false,
            log: None,
            messages_rx: 0,
            datagrams_tx: 0,
            rx_drops: 0,
            ack_seen: 0,
            rtx: Vec::new(),
            rtx_budget: if std::env::var("RBX_NO_RTX").is_ok() { 0 } else { 96 },
            dump_seq: 0,
            pad_replies: [0; 2],
            kal_last_ms: [-1; 8],
            kal_replies: 0,
            type3_echoed: Vec::new(),
            created: Instant::now(),
        })
    }

    pub(crate) fn say(&self, m: &str) {
        if let Some(f) = &self.log {
            f(m);
        }
    }

    fn dump_payload(&mut self, id: u8, payload: &[u8]) {
        if let Ok(dir) = std::env::var("RBX_DUMP_DIR") {
            let n = self.dump_seq;
            self.dump_seq += 1;
            let path = format!("{}/dump_{:02x}_{}.bin", dir, id, n);
            if std::fs::write(&path, payload).is_err() {
                self.say(&format!("dump write failed: {}", path));
            }
        }
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
    pub fn saw_net_settings(&self) -> bool {
        self.saw_net_settings
    }
    pub fn guid(&self) -> u64 {
        self.guid
    }
    pub fn data_ready(&self) -> bool {
        self.data_ready
    }
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.sock.local_addr().ok()
    }

    fn header(&self, sub: u8, token: &[u8; 16]) -> RuppHeader {
        RuppHeader {
            token: *token,
            rcc_ip: self.cfg.rcc_ip,
            rcc_port: self.cfg.rcc_port,
        }
    }

    fn send_wrapped(&self, sub: u8, token: &[u8; 16], payload: &[u8]) -> bool {
        let mut out = Vec::with_capacity(31 + payload.len());
        let h = RuppHeader {
            token: *token,
            rcc_ip: self.cfg.rcc_ip,
            rcc_port: if sub == 0x02 && self.cfg.rcc_data_port != 0 {
                self.cfg.rcc_data_port
            } else {
                self.cfg.rcc_port
            },
        };
        let hdr_len = {
            // build with explicit subtype
            let mut v = Vec::new();
            rupp_wrap(&mut v, &h, payload);
            // rupp_wrap writes subtype 1 always; patch byte 6 (subtype):
            // out[0..4]=prefix, out[4]=01 out[5]=11 out[6]=subtype
            if v.len() >= 7 {
                v[6] = sub;
            }
            out = v;
            31usize
        };
        let _ = hdr_len;
        self.sock.send_to(&out, self.peer).map(|n| n == out.len()).unwrap_or(false)
    }

    fn data_sub(&self) -> u8 {
        if let Some(s) = self.cfg.force_token_sub {
            return s;
        }
        if self.own_token_live { 0x02 } else { 0x01 }
    }
    fn data_token(&self, sub: u8) -> [u8; 16] {
        if sub == 0x02 {
            if self.cfg.echo_server_token && self.session_token != [0; 16] {
                self.session_token
            } else {
                self.own_token
            }
        } else {
            self.cfg.join_token
        }
    }

    // --- handshake ---------------------------------------------------------

    pub fn connect(&mut self) -> Result<(), String> {
        // Req1 x3
        for _attempt in 0..3 {
            if self.stage >= 1 {
                break;
            }
            let p = build_req1(&self.cfg.handshake);
            if !self.send_wrapped(0x01, &self.cfg.join_token, &p) {
                return Err("Req1 send failed".into());
            }
            self.pump(Duration::from_millis(2000));
        }
        if self.stage < 1 {
            return Err("no OpenConnectionReply1 from the RakNet endpoint".into());
        }
        self.say(&format!("raknet: Reply1 guid={} mtu={}", self.guid, self.mtu));
        self.keys = SessionKeys::generate().map_err(|e| e.to_string())?;
        self.keys
            .install(&self.cfg.peer_pub)
            .map_err(|e| e.to_string())?;
        self.crypto_ready = true;
        for _attempt in 0..3 {
            if self.data_ready {
                break;
            }
            let peer_ip = match self.peer {
                SocketAddr::V4(a) => a.ip().octets(),
                _ => [0; 4],
            };
            let mut guid_out = [0u8; 8];
            let p = build_req2(
                &self.cfg.handshake,
                &self.keys,
                self.mtu,
                peer_ip,
                self.peer.port(),
                &mut guid_out,
            )
            .ok_or("Req2 build failed (ticket blobs too large?)")?;
            self.session_guid = guid_out;
            self.say(&format!("raknet: Req2 sent ({}B aad={} pre={} auth={})", p.len(), 57 + self.cfg.handshake.ticket_pre.len(), self.cfg.handshake.ticket_pre.len(), self.cfg.handshake.ticket_auth.len()));
            if !self.send_wrapped(0x01, &self.cfg.join_token, &p) {
                return Err("Req2 send failed".into());
            }
            self.pump(Duration::from_millis(2000));
        }
        if !self.data_ready {
            return Err(if self.stage >= 2 {
                "Reply2 tag did not verify (rx key mismatch)".into()
            } else {
                "no OpenConnectionReply2 from the RakNet endpoint".into()
            });
        }
        self.say("raknet: encrypted handshake complete (Reply2 verified)");
        Ok(())
    }

    // --- sending -----------------------------------------------------------

    fn queue_rtx(&mut self, plain: &[u8]) {
        if self.rtx_budget <= 0 || plain.len() < 4 || plain.len() > 1200 {
            return;
        }
        self.rtx_budget -= 1;
        if self.rtx.len() > 160 {
            self.rtx.remove(0);
        }
        let dgram_id = (plain[1] as u32) | ((plain[2] as u32) << 8) | ((plain[3] as u32) << 16);
        self.rtx.push(RtxEntry {
            plain: plain.to_vec(),
            due: Instant::now() + Duration::from_millis(180),
            dgram_id,
            tries: 0,
        });
    }

    fn ack_rtx(&mut self, ids: &[u32]) {
        self.rtx.retain(|e| !ids.contains(&e.dgram_id));
    }

    fn process_rtx(&mut self) {
        if self.rtx.is_empty() || !self.data_ready {
            return;
        }
        let now = Instant::now();
        let mut i = 0;
        while i < self.rtx.len() {
            let due = self.rtx[i].due <= now && self.rtx[i].tries < 3;
            if due {
                let mut plain = self.rtx[i].plain.clone();
                plain[1] = (self.dgram_no & 0xff) as u8;
                plain[2] = ((self.dgram_no >> 8) & 0xff) as u8;
                plain[3] = ((self.dgram_no >> 16) & 0xff) as u8;
                self.rtx[i].dgram_id = self.dgram_no;
                self.rtx[i].tries += 1;
                self.rtx[i].due = now + Duration::from_millis(180);
                self.seal_send(&plain, true);
            }
            i += 1;
        }
        self.rtx.retain(|e| e.tries < 3);
    }

    fn seal_send(&mut self, plain: &[u8], advance_dgram: bool) -> bool {
        let frame = match datagram_seal(&self.keys.data_tx, self.tx_ctr, plain) {
            Some(f) => f,
            None => return false,
        };
        self.tx_ctr = self.tx_ctr.wrapping_add(1);
        if advance_dgram {
            self.dgram_no = self.dgram_no.wrapping_add(1);
        }
        self.datagrams_tx += 1;
        let sub = self.data_sub();
        let tok = self.data_token(sub);
        self.send_wrapped(sub, &tok, &frame)
    }

    fn build_msg_datagram(&mut self, data: &[u8], reliability: Reliability) -> Vec<u8> {
        let mut d = vec![0x81u8];
        d.extend_from_slice(&(self.dgram_no & 0xffffff).to_le_bytes()[..3]);
        d.push((reliability as u8) << 5);
        let bits = (data.len() * 8) as u16;
        d.extend_from_slice(&bits.to_be_bytes());
        if reliability.is_reliable() {
            d.extend_from_slice(&(self.rel_msg & 0xffffff).to_le_bytes()[..3]);
        }
        if reliability.has_ordering() {
            d.extend_from_slice(&(self.ord_idx & 0xffffff).to_le_bytes()[..3]);
            d.push(0);
        }
        d.extend_from_slice(data);
        d
    }

    fn tx_log(&self, tag: &str, data: &[u8], extra: &str) {
        if std::env::var("RBX_TX_LOG").is_ok() {
            self.say(&format!(
                "raknet: TX {tag} id=0x{:02x} len={} {extra} ord={} rel={} dgram={}",
                data.first().copied().unwrap_or(0),
                data.len(),
                self.ord_idx,
                self.rel_msg,
                self.dgram_no
            ));
        }
    }

    pub fn send_reliable(&mut self, data: &[u8], ordered: bool) -> bool {
        self.tx_log(if ordered { "rel-ord" } else { "rel" }, data, "");
        if !self.data_ready || data.is_empty() || data.len() > 1200 {
            return false;
        }
        let rel = if ordered {
            Reliability::ReliableOrdered
        } else {
            Reliability::Reliable
        };
        let d = self.build_msg_datagram(data, rel);
        self.queue_rtx(&d);
        let ok = self.seal_send(&d, true);
        if ok {
            self.rel_msg = self.rel_msg.wrapping_add(1);
            if ordered {
                self.ord_idx = self.ord_idx.wrapping_add(1);
            }
        }
        ok
    }

    pub fn send_unreliable(&mut self, data: &[u8]) -> bool {
        self.tx_log("unrel", data, "");
        if !self.data_ready || data.is_empty() || data.len() > 1200 {
            return false;
        }
        let d = self.build_msg_datagram(data, Reliability::Unreliable);
        self.seal_send(&d, true)
    }

    fn send_split_fragment(
        &mut self,
        data: &[u8],
        count: u32,
        split_id: u16,
        index: u32,
        ord: u32,
        ordered: bool,
        msgno: u32,
    ) -> bool {
        let mut d = vec![0x83u8];
        d.extend_from_slice(&(self.dgram_no & 0xffffff).to_le_bytes()[..3]);
        d.push(if ordered { 0x70 } else { 0x50 });
        let bits = (data.len() * 8) as u16;
        d.extend_from_slice(&bits.to_be_bytes());
        d.extend_from_slice(&(msgno & 0xffffff).to_le_bytes()[..3]);
        if ordered {
            d.extend_from_slice(&(ord & 0xffffff).to_le_bytes()[..3]);
            d.push(0);
        }
        d.extend_from_slice(&count.to_be_bytes());
        d.extend_from_slice(&split_id.to_be_bytes());
        d.extend_from_slice(&index.to_be_bytes());
        d.extend_from_slice(data);
        self.queue_rtx(&d);
        self.seal_send(&d, true)
    }

    /// Reliable message, fragmented at 1061B when needed. Returns datagrams sent.
    pub fn send_join_message(&mut self, msg: &[u8], ordered: bool) -> i32 {
        const FRAG: usize = 1061;
        if !self.data_ready || msg.is_empty() {
            return 0;
        }
        if msg.len() <= FRAG {
            return if self.send_reliable(msg, ordered) { 1 } else { 0 };
        }
        let count = ((msg.len() + FRAG - 1) / FRAG) as u32;
        let split_id = self.split_seq;
        self.split_seq = self.split_seq.wrapping_add(1);
        let ord = if ordered {
            let o = self.ord_idx;
            self.ord_idx = self.ord_idx.wrapping_add(1);
            o
        } else {
            0
        };
        let base_rel = self.rel_msg;
        let mut sent = 0i32;
        for i in 0..count {
            let off = i as usize * FRAG;
            let n = FRAG.min(msg.len() - off);
            if !self.send_split_fragment(&msg[off..off + n], count, split_id, i, ord, ordered, base_rel + i) {
                return 0;
            }
            sent += 1;
            if i + 1 < count {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        self.rel_msg = self.rel_msg.wrapping_add(count);
        sent
    }

    pub fn reserve_ordering(&mut self) {
        self.ord_idx = self.ord_idx.wrapping_add(1);
    }

    pub fn send_acks(&mut self) -> bool {
        if self.pending_acks.is_empty() {
            return true;
        }
        let mut ids = std::mem::take(&mut self.pending_acks);
        ids.sort();
        ids.dedup();
        let d = build_ack_datagram(DatagramKind::Ack, &ids);
        self.seal_send(&d, false)
    }

    pub fn send_connection_request(&mut self) -> bool {
        if !self.data_ready {
            return false;
        }
        let tail: [u8; 15] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0xac, 0x00, 0x37, 0x4f, 0x5e, 0x11, 0x6c, 0x45];
        let mut d = vec![0x09u8];
        d.extend_from_slice(&self.session_guid);
        d.extend_from_slice(&tail);
        let ok = self.send_reliable(&d, false);
        self.own_token_live = ok && self.cfg.force_token_sub != Some(1) && self.have_session;
        ok
    }

    pub fn send_new_incoming(&mut self) -> bool {
        if !self.data_ready {
            return false;
        }
        if self.have_session && self.cfg.force_token_sub != Some(1) {
            self.own_token_live = true;
        }
        let mut d = vec![0x13u8];
        let mut addr = |d: &mut Vec<u8>, ip: [u8; 4], port: u16| {
            d.push(0x04);
            d.extend_from_slice(&ip);
            d.extend_from_slice(&port.to_be_bytes());
        };
        let mut rnd = [0u8; 2];
        getrandom::getrandom(&mut rnd).ok();
        let adv_port = {
            let p = u16::from_le_bytes(rnd);
            if p < 1024 { p + 1024 } else { p }
        };
        addr(&mut d, [127, 139, 202, 222], adv_port);
        addr(&mut d, [128, 255, 254, 254], 0);
        for _ in 0..9 {
            addr(&mut d, [255, 255, 255, 255], 0);
        }
        let mut tail = [0u8; 24];
        // Native extension (IDA sub_447C0BC): u64 #1 = second u64 of the
        // server 0x10 extension (echoed verbatim), u64 #2 = uptime ms,
        // u64 #3 = CLOCK_REALTIME us — all big-endian on the wire.
        let echo: [u8; 8] = if self.have_accept10 {
            self.accept10_q2
        } else {
            [0; 8]
        };
        tail[..8].copy_from_slice(&echo);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let up_ms = (now.as_millis() as u64) & 0xFFFF_FFFF;
        let rt_us = now.as_micros() as u64;
        tail[8..16].copy_from_slice(&up_ms.to_be_bytes());
        tail[16..24].copy_from_slice(&rt_us.to_be_bytes());
        d.extend_from_slice(&tail);
        self.send_reliable(&d, true)
    }

    /// Pump sockets for up to `timeout`; returns completed app messages.
    pub fn pump(&mut self, timeout: Duration) -> Vec<AppMessage> {
        let mut msgs = Vec::new();
        let deadline = Instant::now() + timeout;
        let mut buf = vec![0u8; 65536];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            self.sock.set_read_timeout(Some(Duration::from_millis(remaining.as_millis().min(50) as u64 + 1))).ok();
            match self.sock.recv_from(&mut buf) {
                Ok((n, _from)) => {
                    let pkt = buf[..n].to_vec();
                    self.handle_wire(&pkt, &mut msgs);
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                Err(_) => break,
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        self.process_rtx();
        // flush acks opportunistically
        if !self.pending_acks.is_empty() && self.data_ready {
            let _ = self.send_acks();
        }
        msgs
    }

    fn rupp_view_token(&self, pkt: &[u8]) -> Option<(u8, [u8; 16])> {
        if pkt.len() < 4 || pkt[0] != 0x01 {
            return None;
        }
        let total = ((pkt[2] as usize) << 8) | pkt[3] as usize;
        if total < 4 || total > pkt.len() || total < 23 {
            return None;
        }
        let tlvs = &pkt[4..total];
        let mut p = 0usize;
        while p + 2 <= tlvs.len() {
            let t = tlvs[p];
            let l = tlvs[p + 1] as usize;
            if p + 2 + l > tlvs.len() {
                break;
            }
            if t == 1 && l == 17 && (tlvs[p + 2] == 1 || tlvs[p + 2] == 2) {
                let mut tok = [0u8; 16];
                tok.copy_from_slice(&tlvs[p + 3..p + 19]);
                return Some((tlvs[p + 2], tok));
            }
            p += 2 + l;
        }
        None
    }
    fn handle_wire(&mut self, pkt: &[u8], out: &mut Vec<AppMessage>) {
        // Offline handshake replies can arrive bare (no RUPP header): the
        // server's Reply1 is 28B = id + magic + guid + sec + mtu standalone.
        let payload = match rupp_strip(pkt) {
            Some(p) => p.to_vec(),
            None => {
                let bare = pkt.len() >= 17
                    && matches!(pkt[0], 0x7e | 0x7d)
                    && pkt[1..17] == crate::handshake::MAGIC;
                if bare {
                    pkt.to_vec()
                } else {
                    return;
                }
            }
        };
        if payload.is_empty() {
            return;
        }
        match payload[0] {
            0x7e => {
                if let Some(r) = parse_reply1(&payload, payload.len()) {
                    self.guid = r.guid;
                    self.mtu = r.mtu;
                    self.stage = 1;
                }
                return;
            }
            ID_REPLY2 => {
                self.stage = 2;
                if let Some((sub, tok)) = self.rupp_view_token(pkt) {
                    if sub == 2 {
                        self.session_token = tok;
                        self.say(&format!("raknet: captured Reply2 session token {:02x}{:02x}{:02x}{:02x}...", tok[0], tok[1], tok[2], tok[3]));
                        self.have_session = true;
                    }
                }
                if self.crypto_ready {
                    if parse_reply2(&mut self.keys, &payload).is_some() {
                        self.data_ready = true;
                        self.tx_ctr = DATA_COUNTER_BASE;
                        self.rx_ctr = DATA_COUNTER_BASE;
                        self.have_session = true;
                        self.say("raknet: Reply2 tag verified; datagram keys installed");
                    }
                }
                return;
            }
            _ => {}
        }
        if !self.data_ready {
            return;
        }
        // Capture session token from View subtype 2 as well.
        if let Some((sub, tok)) = self.rupp_view_token(pkt) {
            if sub == 2 {
                self.session_token = tok;
                self.have_session = true;
            }
        }
        let (pt, ctr) = match datagram_open(&self.keys.data_rx, &payload, self.rx_ctr) {
            Some(v) => v,
            None => {
                self.rx_drops += 1;
                if self.rx_drops <= 3 {
                    self.say(&format!("raknet: drop undecryptable datagram ({}B), total drops={}", payload.len(), self.rx_drops));
                }
                return;
            }
        };
        self.rx_ctr = ctr;
        // ACK/NAK datagrams: parse and drop (no RTX queue in this subset).
        if let Some(h) = parse_datagram_header(&pt, pt.len()) {
            match h.kind {
                DatagramKind::Ack | DatagramKind::Nak => {
                    if let Some(recs) = parse_ack_datagram(&pt, pt.len()) {
                        let ids = rustblox_protocol::raknet::expand_acks(&recs);
                        self.ack_rtx(&ids);
                        self.ack_seen += 1;
                        if self.ack_seen <= 6 {
                            self.say(&format!("raknet: ACK datagram ({} records)", recs.len()));
                        }
                    }
                    return;
                }
                DatagramKind::Data => {
                    self.pending_acks.push(h.datagram_id);
                }
                DatagramKind::Invalid => return,
            }
        }
        let completed = self.rx.on_datagram(&pt);
        for m in completed {
            self.messages_rx += 1;
            self.dump_payload(m.payload[0], &m.payload);
            if !m.payload.is_empty() {
                let id = m.payload[0];
                if id == 0x10 && m.payload.len() >= 96 {
                    self.accept10_q2.copy_from_slice(&m.payload[88..96]);
                    self.have_accept10 = true;
                }
                if id == 0x93 {
                    self.saw_net_settings = true;
                }
                if id == 0x97 || id == 0x83 {
                    self.app_started = true;
                }
                let sub = if id == 0x83 && m.payload.len() > 1 {
                    format!("/{:<2x}", m.payload[1])
                } else {
                    String::new()
                };
                let extra = if id == 0x15 || id == 0x95 {
                    format!(
                        " hex={} age={:.1}s",
                        m.payload.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
                        self.created.elapsed().as_secs_f64()
                    )
                } else {
                    String::new()
                };
                self.say(&format!("raknet: app message 0x{:02x}{} ({}B){}", id, sub, m.payload.len(), extra));
                if id == 0x81 {
                    self.say(&format!("raknet: 0x81 payload[:96]={}", m.payload[..m.payload.len().min(96)].iter().map(|b| format!("{:02x}", b)).collect::<String>()));
                }
                if id == 0x83 && m.payload.len() <= 80 {
                    self.say(&format!("raknet: 83small age={:.1}s {}", self.created.elapsed().as_secs_f64(), m.payload.iter().map(|b| format!("{:02x}", b)).collect::<String>()));
                }
                self.handle_internal(&m.payload);
                out.push(AppMessage { payload: m.payload });
            }
        }
    }

    fn mirror_keepalive(&mut self, payload: &[u8]) {
        let id = payload[0];
        let size = payload.len();
        #[derive(PartialEq)]
        enum Form {
            Small9,
            Small25,
            BigPad,
        }
        let form = if size == 9 && (id == 0x00 || (0x51..=0x53).contains(&id)) {
            Form::Small9
        } else if size == 25 && (id == 0x03 || (0x54..=0x56).contains(&id)) {
            Form::Small25
        } else if size > 64 && (id == 0x00 || id == 0x03) {
            Form::BigPad
        } else {
            return;
        };
        let out_id: u8 = match form {
            Form::Small9 if (0x51..=0x53).contains(&id) => 0x00,
            Form::Small25 if (0x54..=0x56).contains(&id) => 0x03,
            _ => id,
        };
        let ms = self.created.elapsed().as_millis() as u32;
        let clk24 = ms & 0xFF_FFFF;
        if form == Form::BigPad {
            let slot = if out_id == 0x03 { 1 } else { 0 };
            self.pad_replies[slot] += 1;
            if self.pad_replies[slot] > 3 {
                return;
            }
        } else {
            // Throttle is keyed by the PROBE id (0x00/0x03/0x51..0x56),
            // bound before the reply-id remap in the reference.
            let slot = match id {
                0x00 => 0,
                0x03 => 1,
                0x51 => 2,
                0x52 => 3,
                0x53 => 4,
                0x54 => 5,
                0x55 => 6,
                0x56 => 7,
                _ => 0,
            };
            let last = self.kal_last_ms[slot];
            if last >= 0 && (ms as i64 - last) < 20 {
                return;
            }
            self.kal_last_ms[slot] = ms as i64;
        }
        let mut r = payload.to_vec();
        if form == Form::BigPad && r.len() >= 25 {
            for b in r.iter_mut() {
                *b = 0;
            }
            r[0] = out_id;
            r[6] = (clk24 >> 16) as u8;
            r[7] = (clk24 >> 8) as u8;
            r[8] = clk24 as u8;
            if out_id == 0x03 {
                r[14] = (ms >> 24) as u8;
                r[15] = (ms >> 16) as u8;
                r[16] = (ms >> 8) as u8;
                r[17] = ms as u8;
                r[18] = 0x06;
                r[19] = 0x5f;
                let mut rnd = [0u8; 5];
                getrandom::getrandom(&mut rnd).ok();
                r[20..25].copy_from_slice(&rnd);
            }
        } else if size == 9 {
            r[0] = out_id;
            r[5] = 0;
            r[6] = 0;
            r[7] = (clk24 >> 8) as u8;
            r[8] = clk24 as u8;
        } else if size == 25 {
            r[0] = out_id;
            r[14] = (ms >> 24) as u8;
            r[15] = (ms >> 16) as u8;
            r[16] = (ms >> 8) as u8;
            r[17] = ms as u8;
        } else {
            r[0] = out_id;
        }
        self.kal_replies += 1;
        if self.kal_replies <= 40 {
            self.say(&format!("raknet: mirror tx 0x{:02x} ({}B) #{}\n", out_id, r.len(), self.kal_replies));
        }
        if form == Form::BigPad {
            let sent = self.send_join_message(&r, false);
            if sent <= 0 {
                return;
            }
            if !self.app_started && r.len() >= 9 {
                let pings: [u8; 3] = if out_id == 0x03 {
                    [0x56, 0x55, 0x54]
                } else {
                    [0x53, 0x52, 0x51]
                };
                for pid in pings {
                    let p = vec![
                        pid, 0, 0, 0, 0, 0,
                        (clk24 >> 16) as u8, (clk24 >> 8) as u8, clk24 as u8,
                    ];
                    let _ = self.send_unreliable(&p);
                }
            }
        } else {
            let _ = self.send_unreliable(&r);
        }
    }

    fn handle_internal(&mut self, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let id = payload[0];
        // Keepalive/pad mirror (port of the reference mirrorKeepalive):
        // the RCC pings with 0x00/0x51..0x53 (9B), 0x03/0x54..0x56 (25B)
        // and MTU pads; each gets a reply carrying OUR clock, never an
        // echo of the server's bytes (echoing its timestamp leaves the
        // MTU/time handshake permanently open and ends the session).
        if std::env::var("RBX_NO_MIRROR").is_err() {
            self.mirror_keepalive(payload);
        }
        // 0x83/20 type-3 sysstats attestation blob may arrive embedded in
        // a chain item (0x20 sized blob, kind=3, 48B). Echo it back at
        // once as a 0x83/21 type-3 frame (pump-time, before batching lag).
        if id == 0x83 && !(payload.len() > 1 && payload[1] == 0x16) && std::env::var("RBX_NO_TYPE3_ECHO").is_err() {
            const PAT: [u8; 9] = [0x20, 0x03, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00];
            if payload.len() >= 9 + 48 {
                if let Some(pos) = payload.windows(9).position(|w| w == PAT) {
                    let blob = &payload[pos + 9..pos + 9 + 48];
                    if blob != self.type3_echoed.as_slice() {
                        self.type3_echoed = blob.to_vec();
                        let mode = std::env::var("RBX_TYPE3_MODE").unwrap_or_default();
                        if mode == "echo" {
                            let mut f = vec![0x83u8, 0x21];
                            f.extend_from_slice(&3u32.to_le_bytes());
                            f.extend_from_slice(&48u32.to_le_bytes());
                            f.extend_from_slice(blob);
                            f.push(0x00);
                            self.send_join_message(&f, true);
                            self.say("raknet: 0x83/21 type-3 echo sent (pump-time)");
                        } else {
                            // Typed answer21: nonce = first 8 token bytes.
                            let mut nonce = [0u8; 8];
                            nonce.copy_from_slice(&blob[16..24]);
                            let f = rustblox_protocol::join::build_answer21_typed(&nonce, 3);
                            self.send_join_message(&f, true);
                            self.say("raknet: 0x83/21 type-3 answer sent (pump-time)");
                        }
                    }
                }
            }
        }
        // 0x83/20 one-shot challenge (bare or wrapped in 0x83/23 clock tick).
        if id == 0x83 && !self.answered21 {
            let challenge: Option<(&[u8], bool)> = if payload.len() >= 18 && payload[1] == 0x20 {
                Some((payload, false))
            } else if payload.len() >= 23 && payload[1] == 0x23 && payload[6] == 0x20 {
                Some((&payload[5..], true))
            } else { None };
            if let Some((ch, wrapped)) = challenge {
                let need = if wrapped { 23 } else { 18 };
                if ch.len() >= need {
                    let ctype = u32::from_le_bytes([ch[2], ch[3], ch[4], ch[5]]);
                    let clen = u32::from_le_bytes([ch[6], ch[7], ch[8], ch[9]]);
                    self.say(&format!("raknet: 0x83/20 challenge type={} len={} wrapped={} age={:.1}s payload={}", ctype, clen, wrapped, self.created.elapsed().as_secs_f64(), payload[..payload.len().min(80)].iter().map(|b| format!("{:02x}", b)).collect::<String>()));
                    if ctype == 4 && clen == 8 {
                        let mut nonce = [0u8; 8];
                        nonce.copy_from_slice(&ch[10..18]);
                        let ans = rustblox_protocol::join::build_answer21(&nonce);
                        self.send_join_message(&ans, true);
                        self.answered21 = true;
                        self.say("raknet: 0x83/21 type-4 answer sent");
                    }
                }
            }
        }
        let _ = walk_messages(&[], 0, |_| true);
    }

    pub fn mark_app_started(&mut self) {
        self.app_started = true;
    }
    pub fn session_guid(&self) -> [u8; 8] {
        self.session_guid
    }
    pub fn keys(&self) -> &SessionKeys {
        &self.keys
    }
}
