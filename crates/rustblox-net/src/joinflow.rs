//! The native post-handshake join burst (pads, cap frame, 0x90/0x92/0x8a/0x8f).

use serde_json::Value;

use rustblox_protocol::consts::K_KEY90;
use rustblox_protocol::join::{
    K_STATE8A, K_STATE90, build8a, build8f, build90, build92, default90_template, key8a,
    sealed_message,
};

use crate::session::Session;

pub struct JoinFlowResult {
    pub sent_90: i32,
    pub sent_8a: i32,
}

fn le32(d: &[u8]) -> u32 {
    u32::from_le_bytes([d[0], d[1], d[2], d[3]])
}

pub fn send_pre_join_probe(session: &mut Session, seq: u16) {
    for r in 0..2 {
        let ctr = seq.wrapping_add(if r == 1 { 9 } else { 0 });
        let mut pad = vec![0u8; 1160];
        pad[0] = 0x00;
        pad[7] = (ctr >> 8) as u8;
        pad[8] = (ctr & 0xff) as u8;
        session.send_join_message(&pad, false);
        for id in [0x53u8, 0x52, 0x51] {
            let ping = vec![id, 0, 0, 0, 0, 0, 0, (ctr >> 8) as u8, (ctr & 0xff) as u8];
            session.send_unreliable(&ping);
        }
    }
}

pub const CAP21: [u8; 27] = [
    0x83, 0x21, 0x03, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x39, 0x30, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x66, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00,
];

pub fn send_join_flow(
    session: &mut Session,
    join_script: &Value,
    reply: &Value,
    place_id: u32,
    template90: Option<&[u8]>,
    seq: u16,
) -> Result<JoinFlowResult, String> {
    send_pre_join_probe(session, seq);
    session.say("raknet: join burst: pre-join pads+pings sent");
    // CAP21 is reliably ordered in the reference (join_flow.cpp), immediately
    // before 0x90. RBX_CAP21_UNORDERED=1 sends it unordered for A/B.
    let cap_ordered = std::env::var("RBX_CAP21_UNORDERED").is_err();
    session.send_join_message(&CAP21, cap_ordered);
    session.say("raknet: join burst: 0x83/21 cap frame sent");

    let tmpl_owned: Vec<u8>;
    let tmpl: &[u8] = match template90 {
        Some(t) if t.len() >= 64 => t,
        _ => {
            tmpl_owned = default90_template();
            // leak-free: use owned via local binding below
            return send_with_template(session, join_script, reply, place_id, &tmpl_owned, seq);
        }
    };
    send_with_template(session, join_script, reply, place_id, tmpl, seq)
}

fn send_with_template(
    session: &mut Session,
    join_script: &Value,
    reply: &Value,
    place_id: u32,
    tmpl: &[u8],
    _seq: u16,
) -> Result<JoinFlowResult, String> {
    let j90 = build90(tmpl, join_script, reply, place_id)?;
    if let Ok(path) = std::env::var("RBX_DUMP_90") {
        let _ = std::fs::write(&path, &j90.json);
    }
    let msg90 = sealed_message(0x90, &j90.body, &K_KEY90, K_STATE90);
    let sent_90 = session.send_join_message(&msg90, true);
    session.say(&format!("raknet: join burst: 0x90 sent ({}B, {} datagrams)", msg90.len(), sent_90));

    let t2 = le32(&tmpl[tmpl.len() - 16..]);
    let t3 = le32(&tmpl[tmpl.len() - 12..]);
    let v9 = t3 ^ ((t2 & 0xFFFF) | 0x2264_0000);
    let mut rb = [0u8; 4];
    getrandom::getrandom(&mut rb).ok();
    let rng = u32::from_le_bytes(rb);
    let msg92 = build92(rng, v9);
    session.send_join_message(&msg92, true);
    session.say("raknet: join burst: 0x92 sent");

    let mut sent_8a = 0;
    let uid = join_script.get("UserId").and_then(|v| v.as_u64()).unwrap_or(0);
    let ticket = join_script
        .get("ClientTicket")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if uid != 0 && !ticket.is_empty() {
        let body8a = build8a(uid, ticket, &[], join_script, None)?;
        let key_vec = key8a(place_id, t2);
        let mut key = [0u8; 16];
        let n = key_vec.len().min(16);
        key[..n].copy_from_slice(&key_vec[..n]);
        let msg8a = sealed_message(0x8A, &body8a, &key, K_STATE8A);
        sent_8a = session.send_join_message(&msg8a, true);
    }
    session.send_acks();
    let msg8f = build8f("");
    session.send_join_message(&msg8f, true);
    session.say("raknet: join burst: 0x8f sent");
    Ok(JoinFlowResult { sent_90, sent_8a })
}
