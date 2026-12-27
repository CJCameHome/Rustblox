//! Offline handshake packet builders/parsers (pure functions).

use rustblox_crypto::{HANDSHAKE_NONCE, SessionKeys, aead_open_buf, aead_seal_buf};

pub const MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];
pub const ID_REQ1: u8 = 0x7b;
pub const ID_REPLY1: u8 = 0x7e;
pub const ID_REQ2: u8 = 0x78;
pub const ID_REPLY2: u8 = 0x7d;

#[derive(Debug, Clone)]
pub struct HandshakeConfig {
    pub probe_size: usize,
    pub protocol_version: u8,
    pub encryption_mode: u8,
    pub application_id: u8,
    pub capability_word: [u8; 8],
    pub session_id: [u8; 8],
    pub ticket_pre: Vec<u8>,
    pub ticket_auth: Vec<u8>,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        HandshakeConfig {
            probe_size: 1129,
            protocol_version: 5,
            encryption_mode: 2,
            application_id: 4,
            capability_word: [0x00, 0x2d, 0xd3, 0xc7, 0x50, 0xb7, 0x08, 0x92],
            session_id: [0; 8],
            ticket_pre: Vec::new(),
            ticket_auth: Vec::new(),
        }
    }
}

pub fn build_req1(cfg: &HandshakeConfig) -> Vec<u8> {
    let mut p = vec![0u8; cfg.probe_size];
    p[0] = ID_REQ1;
    p[1..17].copy_from_slice(&MAGIC);
    p[17] = cfg.protocol_version;
    p
}

pub fn build_req2(
    cfg: &HandshakeConfig,
    keys: &SessionKeys,
    mtu: u16,
    peer_ip: [u8; 4],
    peer_port: u16,
    session_guid_out: &mut [u8; 8],
) -> Option<Vec<u8>> {
    let pre = cfg.ticket_pre.len();
    let auth = cfg.ticket_auth.len();
    if pre == 0 || pre > 250 || auth == 0 || auth > 250 {
        return None;
    }
    let aad_len = 57 + pre;
    let pt_len = 27 + auth;
    let nonce_off = aad_len + pt_len;
    if nonce_off + 28 > cfg.probe_size {
        return None;
    }
    let mut p = vec![0u8; cfg.probe_size];
    p[0] = ID_REQ2;
    p[1..17].copy_from_slice(&MAGIC);
    p[17] = 0x03;
    p[18] = aad_len as u8;
    p[19] = (pt_len >> 8) as u8;
    p[20] = (pt_len & 0xff) as u8;
    p[21] = 0x00;
    p[22] = cfg.protocol_version;
    p[23..55].copy_from_slice(&keys.public);
    p[55] = 0x11;
    p[56] = pre as u8;
    p[57..57 + pre].copy_from_slice(&cfg.ticket_pre);
    let pt = aad_len;
    p[pt..pt + 8].copy_from_slice(&cfg.capability_word);
    let mut zero_id = true;
    for i in 0..8 {
        if cfg.session_id[i] != 0 {
            zero_id = false;
        }
    }
    if zero_id {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).ok()?;
        p[pt + 8..pt + 16].copy_from_slice(&rnd);
        *session_guid_out = rnd;
    } else {
        p[pt + 8..pt + 16].copy_from_slice(&cfg.session_id);
        *session_guid_out = cfg.session_id;
    }
    p[pt + 16] = (mtu >> 8) as u8;
    p[pt + 17] = (mtu & 0xff) as u8;
    p[pt + 18] = cfg.encryption_mode;
    p[pt + 19] = cfg.application_id;
    for i in 0..4 {
        p[pt + 20 + i] = !peer_ip[i];
    }
    p[pt + 24] = (peer_port >> 8) as u8;
    p[pt + 25] = (peer_port & 0xff) as u8;
    p[pt + 26] = auth as u8;
    p[pt + 27..pt + 27 + auth].copy_from_slice(&cfg.ticket_auth);
    p[nonce_off..nonce_off + 12].copy_from_slice(&HANDSHAKE_NONCE);
    if !aead_seal_buf(&keys.tx, &mut p, nonce_off + 28, nonce_off, aad_len) {
        return None;
    }
    Some(p)
}

pub struct Reply2Info {
    pub plaintext: Vec<u8>,
    pub aad_len: usize,
}

/// Verify + open a Reply2 payload with the rx key. On success also installs
/// the datagram keys (peer key = AAD[21..44] || plaintext[0..9]).
pub fn parse_reply2(keys: &mut SessionKeys, payload: &[u8]) -> Option<Reply2Info> {
    let len = payload.len();
    if len < 18 + 28 || payload[0] != ID_REPLY2 || payload[1..17] != MAGIC {
        return None;
    }
    let aad_len = payload[18] as usize;
    if aad_len + 28 > len {
        return None;
    }
    let nonce_off = len - 28;
    let mut out = vec![0u8; len];
    let n = aead_open_buf(&keys.rx, payload, len, nonce_off, aad_len, &mut out)?;
    out.truncate(n);
    if n >= 9 && aad_len >= 44 {
        let mut peer = [0u8; 32];
        peer[..23].copy_from_slice(&payload[21..44]);
        peer[23..].copy_from_slice(&out[..9]);
        keys.install_data(&peer).ok()?;
    }
    Some(Reply2Info {
        plaintext: out,
        aad_len,
    })
}
