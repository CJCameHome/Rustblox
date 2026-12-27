//! Join-target extraction (endpoints, token, session crypto inputs).

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct JoinTarget {
    pub udmux_host: String,
    pub udmux_port: u16,
    pub rcc_host: String,
    pub rcc_port: u16,
    pub netstack_port: u16,
    pub server_port: u16,
    pub has_token: bool,
    pub token: [u8; 16],
    pub client_ticket: String,
    pub has_crypto: bool,
    pub peer_pub: [u8; 32],
    pub peer_key_from: String,
    pub ticket_pre: Vec<u8>,
    pub ticket_auth: Vec<u8>,
    pub ticket_parts: usize,
}

fn port_of(v: &Value) -> u16 {
    if let Some(n) = v.as_i64() {
        n as u16
    } else if let Some(s) = v.as_str() {
        s.parse::<i64>().map(|n| n as u16).unwrap_or(0)
    } else {
        0
    }
}

pub fn b64decode_forgiving(s: &str) -> Vec<u8> {
    // Python-b64decode semantics: drop non-alphabet chars, tolerate padding.
    let clean: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=').collect();
    let rem = clean.len() % 4;
    let mut padded = clean.clone();
    if rem == 1 {
        // structural failure -> raw string bytes (early_auth_payload fallback)
        return s.as_bytes().to_vec();
    }
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    B64.decode(&padded).unwrap_or_else(|_| s.as_bytes().to_vec())
}

fn key_from_field(js: &Value, name: &str) -> Option<([u8; 32], String)> {
    let raw = js.get(name)?.as_str()?;
    let s = rustblox_protocol::bytes::percent_decode(raw);
    let mut cands: Vec<(String, String)> = Vec::new();
    if s.starts_with('{') {
        let doc: Value = serde_json::from_str(&s).ok()?;
        let apps = doc.get("applications")?.as_object()?;
        for (app, body) in apps {
            if let Some(vers) = body.get("versions").and_then(|v| v.as_array()) {
                for v in vers {
                    if let Some(val) = v.get("value").and_then(|x| x.as_str()) {
                        cands.push((app.clone(), val.to_string()));
                    }
                }
            }
        }
    } else {
        cands.push(("raw".into(), s.clone()));
    }
    for (app, b64) in &cands {
        let decoded = b64decode_forgiving(b64);
        if decoded.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return Some((out, app.clone()));
        }
    }
    None
}

pub fn read_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    for i in 0..4 {
        out[i] = parts[i].parse::<u32>().ok()? as u8;
    }
    Some(out)
}

pub fn read_join_target(js: &Value) -> Result<JoinTarget, String> {
    let mut t = JoinTarget {
        udmux_host: String::new(),
        udmux_port: 0,
        rcc_host: String::new(),
        rcc_port: 0,
        netstack_port: 0,
        server_port: 0,
        has_token: false,
        token: [0; 16],
        client_ticket: String::new(),
        has_crypto: false,
        peer_pub: [0; 32],
        peer_key_from: String::new(),
        ticket_pre: Vec::new(),
        ticket_auth: Vec::new(),
        ticket_parts: 0,
    };
    let nsp = js.get("NetStackPort").ok_or("joinScript lacks NetStackPort")?;
    t.netstack_port = port_of(nsp);
    if t.netstack_port == 0 {
        return Err("joinScript has no usable NetStackPort".into());
    }
    let udmux = js
        .get("UdmuxEndpoints")
        .and_then(|v| v.as_array())
        .ok_or("join script has no UdmuxEndpoints[]")?;
    t.udmux_host = udmux[0].get("Address").and_then(|v| v.as_str()).unwrap_or("").into();
    if t.udmux_host.is_empty() {
        return Err("join script has no UdmuxEndpoints[0].Address".into());
    }
    t.udmux_port = udmux[0].get("Port").map(port_of).unwrap_or(0);
    if t.udmux_port == 0 {
        t.udmux_port = t.netstack_port;
    }
    let conns = js
        .get("ServerConnections")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or("joinScript lacks ServerConnections[]")?;
    t.rcc_host = conns[0].get("Address").and_then(|v| v.as_str()).unwrap_or("").into();
    if t.rcc_host.is_empty() {
        return Err("joinScript lacks ServerConnections[0].Address".into());
    }
    t.rcc_port = t.netstack_port;
    if let Some(p) = conns[0].get("Port") {
        t.server_port = port_of(p);
    }
    if let Some(tok_s) = js.get("NetStackTokenValue").and_then(|v| v.as_str()) {
        let tok = b64decode_forgiving(&rustblox_protocol::bytes::percent_decode(tok_s));
        if tok.len() == 16 {
            t.token.copy_from_slice(&tok);
            t.has_token = true;
        }
    }
    if let Some(ct) = js.get("ClientTicket").and_then(|v| v.as_str()) {
        t.client_ticket = ct.to_string();
    }
    Ok(t)
}

pub fn read_session_crypto(script: &Value, t: &mut JoinTarget) -> Result<(), String> {
    let (key, which) = key_from_field(script, "EphemeralEarlyPubKey")
        .ok_or("EphemeralEarlyPubKey missing/unreadable")?;
    t.peer_pub = key;
    t.peer_key_from = which;
    let parts: Vec<&str> = t.client_ticket.split(';').collect();
    t.ticket_parts = parts.len();
    if parts.len() >= 4 {
        t.ticket_pre = b64decode_forgiving(parts[2]);
        t.ticket_auth = b64decode_forgiving(parts[3]);
        t.has_crypto = t.ticket_pre.len() >= 16 && t.ticket_auth.len() >= 32;
    }
    Ok(())
}
