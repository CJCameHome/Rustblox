//! Join-message seal and builders (0x90/0x8a/0x92/0x8f/0x96/0x99/marker/0xA1).

use crate::bytes::leb128_encode;
use crate::consts::*;
use serde_json::{Map, Value};
use rustblox_crypto::{aes128_ecb_decrypt_block, aes128_ecb_encrypt_block};

pub const K_STATE90: u64 = 0xE7DD_5C9C_5148_F144;
pub const K_STATE8A: u64 = 0xC9AA_A1F2_9BCF_8572;
pub const K_HASH_CONST: u32 = 0x7137_5635;
pub const K_TICKET_CONST: u32 = 17498;
pub const K_ITER_CONST: u32 = 1434170839; // 0x5578B7D7
pub const K_BAD_F00D: i64 = 0x0BAD_F00D;
pub const K_CONST74: &str = "2e427f51c4dab762fe9e3471c6cfa1650841723b!64d6a124222d374da86ce360982320f0.";

const MUL: u64 = 0x685F_98A2_018F_ADE9;
const ADD: u64 = 0x399D_2694_6951_29DE;
const MIX1: u32 = 0xFFFF_CE6D;
const CHECKSUM_SEED: u32 = 0xD971;

pub fn rand_byte(s: u64) -> u8 {
    let v = ((s >> 27) ^ (s >> 45)) as u32;
    let rot = ((s >> 59) & 31) as u32;
    let r = v.rotate_right(rot);
    (r & 0xff) as u8
}

fn rol32(x: u32, r: u32) -> u32 {
    let r = r & 31;
    x.rotate_left(r)
}

pub fn key8a(place_id: u32, tail2: u32) -> Vec<u8> {
    let s = format!("{}{}{}{}", place_id as i32, -1733811612i32, tail2 as i32, 594292182i32);
    s.as_bytes().iter().take(16).copied().collect()
}

fn put_leb(out: &mut Vec<u8>, v: u64) {
    leb128_encode(out, v);
}
fn put_s(out: &mut Vec<u8>, s: &[u8]) {
    put_leb(out, s.len() as u64);
    out.extend_from_slice(s);
}
fn put_s_str(out: &mut Vec<u8>, s: &str) { put_s(out, s.as_bytes()); }

pub fn seal(plain: &[u8], key: &[u8; 16], state0: u64) -> Vec<u8> {
    let len = plain.len();
    let pad = (!(len + 5)) & 0x0F;
    let outlen = len + pad + 6;
    let mut out = vec![0u8; outlen];
    let r0 = rand_byte(state0);
    let s1 = MUL.wrapping_mul(state0).wrapping_add(ADD);
    let mut state = MUL.wrapping_mul(s1).wrapping_add(ADD);
    out[4] = r0;
    out[5] = (pad + 16 * ((rand_byte(s1) & 0x0F) as usize)) as u8;
    out[pad + 6..pad + 6 + len].copy_from_slice(plain);
    for i in 0..pad {
        out[6 + i] = rand_byte(state);
        state = MUL.wrapping_mul(state).wrapping_add(ADD);
    }
    let mut h = CHECKSUM_SEED;
    let mut acc: u32 = 0;
    for i in 4..outlen {
        let v = (out[i] ^ ((h >> 8) as u8)) as u32;
        h = MIX1.wrapping_mul(h.wrapping_add(v & 0xff)).wrapping_add(22719);
        acc = acc.wrapping_add(v & 0xff);
    }
    out[0..4].copy_from_slice(&acc.to_le_bytes());

    let nblk = outlen / 16;
    let mut chain = [0u8; 16];
    {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&out[0..16]);
        chain = aes128_ecb_encrypt_block(key, &blk);
        out[0..16].copy_from_slice(&chain);
    }
    for bi in (1..nblk).rev() {
        let mut blk = [0u8; 16];
        for j in 0..16 { blk[j] = out[16 * bi + j] ^ chain[j]; }
        chain = aes128_ecb_encrypt_block(key, &blk);
        out[16 * bi..16 * bi + 16].copy_from_slice(&chain);
    }
    out
}

pub fn unseal(body: &[u8], key: &[u8; 16]) -> Option<(Vec<u8>, usize)> {
    let len = body.len();
    if len == 0 || len % 16 != 0 { return None; }
    let nblk = len / 16;
    let mut out = body.to_vec();
    let mut chain = [0u8; 16];
    chain.copy_from_slice(&body[0..16]);
    for bi in (1..nblk).rev() {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&body[16 * bi..16 * bi + 16]);
        let dec = aes128_ecb_decrypt_block(key, &blk);
        for j in 0..16 { out[16 * bi + j] = dec[j] ^ chain[j]; }
        chain.copy_from_slice(&body[16 * bi..16 * bi + 16]);
    }
    let mut first=[0u8;16]; first.copy_from_slice(&body[0..16]); let dec0 = aes128_ecb_decrypt_block(key, &first);
    out[0..16].copy_from_slice(&dec0);
    let pad = (out[5] & 0x0F) as usize;
    if pad + 6 > out.len() { return None; }
    Some((out[pad + 6..].to_vec(), pad))
}

pub fn sealed_message(id: u8, body_bytes: &[u8], key: &[u8; 16], state0: u64) -> Vec<u8> {
    let mut m = vec![id];
    m.extend_from_slice(&seal(body_bytes, key, state0));
    m
}

fn hex_to_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() { i.to_string() }
            else if let Some(u) = n.as_u64() { u.to_string() }
            else if let Some(f) = n.as_f64() { format!("{}", f) }
            else { n.to_string() }
        }
        Value::Bool(b) => if *b { "true".into() } else { "false".into() },
        _ => v.to_string(),
    }
}

fn merge_into(dst: &mut Value, src: &Value) {
    let (dst_obj, src_obj) = match (dst.as_object_mut(), src.as_object()) {
        (Some(a), Some(b)) => (a, b),
        _ => return,
    };
    let keys: Vec<String> = dst_obj.keys().cloned().collect();
    for k in keys {
        let Some(sv) = src_obj.get(&k) else { continue };
        let dv = dst_obj.get_mut(&k).unwrap();
        if dv.is_object() && sv.is_object() {
            merge_into(dv, sv);
        } else if dv.is_string() {
            *dv = Value::String(hex_to_str(sv));
        } else if dv.is_number() && sv.is_number() {
            *dv = sv.clone();
        } else if dv.is_boolean() && sv.is_boolean() {
            *dv = sv.clone();
        } else if dv.is_null() {
            *dv = sv.clone();
        }
    }
}

pub fn json_string(js: &Value, key: &str) -> String {
    match js.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(v) => hex_to_str(v),
        None => String::new(),
    }
}

fn split90(tmpl: &[u8]) -> Result<(usize, usize), String> {
    let probe = b"{\"UserId\"";
    let mut json_off = None;
    if tmpl.len() >= probe.len() {
        for i in 0..=tmpl.len() - probe.len() {
            if &tmpl[i..i + probe.len()] == probe { json_off = Some(i); break; }
        }
    }
    let json_off = json_off.ok_or("0x90 template has no {\"UserId\" JSON")?;
    let mut start = if json_off > 0 { json_off - 1 } else { 0 };
    while start > 0 && (tmpl[start - 1] & 0x80) != 0 { start -= 1; }
    let mut len: u64 = 0;
    let mut shift = 0;
    for k in start..json_off {
        len |= ((tmpl[k] & 0x7F) as u64) << shift;
        shift += 7;
    }
    if tmpl.len() < json_off + (len as usize) + 24 {
        return Err("0x90 template is too short for its own length".into());
    }
    Ok((json_off, start))
}

pub fn default90_template() -> Vec<u8> {
    let mut body = K_90_HEAD.to_vec();
    for f in K_90_FLAGS { put_s_str(&mut body, f); }
    put_s_str(&mut body, K_90_DOC);
    body.extend_from_slice(&K_90_TAIL);
    body
}

#[derive(Debug)]
pub struct Join90 { pub body: Vec<u8>, pub json: String }

pub fn build90(tmpl: &[u8], join_script: &Value, reply: &Value, place_id: u32) -> Result<Join90, String> {
    let (json_off, leb_off) = split90(tmpl)?;
    let tail_off = tmpl.len() - 24;
    if json_off > tail_off { return Err("0x90 template JSON overlaps its tail".into()); }
    let tmpl_json = std::str::from_utf8(&tmpl[json_off..tail_off]).map_err(|e| e.to_string())?;
    let mut doc: Value = serde_json::from_str(tmpl_json).map_err(|e| format!("0x90 template JSON does not parse: {}", e))?;
    merge_into(&mut doc, join_script);
    if join_script.get("UserId").is_some() && join_script.get("CharacterAppearanceId").is_none() {
        if let Some(o) = doc.as_object_mut() { o.insert("CharacterAppearanceId".into(), join_script["UserId"].clone()); }
    }
    if join_script.get("RandomSeed1").is_some() {
        let v = json_string(join_script, "RandomSeed1");
        if let Some(o) = doc.as_object_mut() { o.insert("RandomSeed1".into(), Value::String(v)); }
    }
    if join_script.get("APIsecurityToken").is_some() {
        let v = json_string(join_script, "APIsecurityToken");
        if let Some(o) = doc.as_object_mut() { o.insert("APIsecurityToken".into(), Value::String(v)); }
    }
    {
        let cc = json_string(join_script, "CountryCode");
        if !cc.is_empty() { if let Some(o)=doc.as_object_mut(){ o.insert("CountryRegionCode".into(), Value::String(cc)); } }
        let loc = json_string(join_script, "RobloxLocale");
        if !loc.is_empty() {
            if let Some(o)=doc.as_object_mut(){
                o.insert("LocaleId".into(), Value::String(loc.clone()));
                o.insert("LocaleIdInternal".into(), Value::String(loc));
            }
        }
        if place_id != 0 && join_script.get("UserId").is_some() {
            let s = format!("https://api.roblox.com/v1.1/avatar-fetch/?placeId={}&userId={}", place_id, json_string(join_script,"UserId"));
            if let Some(o)=doc.as_object_mut(){ o.insert("CharacterAppearance".into(), Value::String(s)); }
        }
        if join_script.get("LaunchData").is_some() || join_script.get("ReferredByPlayerId").is_some() {
            let mut inner = Map::new();
            inner.insert("LaunchData".into(), Value::String(json_string(join_script,"LaunchData")));
            inner.insert("ReferredByPlayerId".into(), join_script.get("ReferredByPlayerId").cloned().unwrap_or(Value::Number(0.into())));
            if let Some(o)=doc.as_object_mut(){ o.insert("ClientJoinData".into(), Value::String(Value::Object(inner).to_string())); }
        }
    }
    if let Some(jt) = reply.get("joinTicket") {
        if jt.is_object() {
            let mut inner = Map::new();
            inner.insert("SerializedClientFields".into(), Value::String(json_string(jt,"SerializedClientFields")));
            if let Some(esf) = jt.get("EncryptedServerFields").filter(|v| v.is_object()) {
                let mut o = Map::new();
                for k in ["ephPubKey","nonce","ciphertext","tag"] {
                    if let Some(v)=esf.get(k){ o.insert(k.into(), v.clone()); }
                }
                if let Some(eobj)=esf.as_object(){
                    for (k,v) in eobj { if !o.contains_key(k){ o.insert(k.clone(), v.clone()); } }
                }
                inner.insert("EncryptedServerFields".into(), Value::Object(o));
            } else {
                inner.insert("EncryptedServerFields".into(), Value::String(json_string(jt,"EncryptedServerFields")));
            }
            if let Some(o)=doc.as_object_mut(){ o.insert("__joinTicket".into(), Value::String(Value::Object(inner).to_string())); }
        }
    }
    let json = doc.to_string();
    let mut body = Vec::new();
    body.extend_from_slice(&tmpl[..leb_off]);
    put_s_str(&mut body, &json);
    body.extend_from_slice(&tmpl[tail_off..]);
    Ok(Join90{body, json})
}

pub fn merge_session_json(tmpl_text: &str, join_script: &Value) -> Result<String, String> {
    let mut doc: Value = serde_json::from_str(tmpl_text).map_err(|e| format!("session JSON template does not parse: {}", e))?;
    merge_into(&mut doc, join_script);
    Ok(doc.to_string())
}

pub fn parse8a_payload(p: &[u8]) -> Result<(u64,String,String), String> {
    let mut i = 0usize;
    let mut leb = |i: &mut usize| -> Result<u64,String> {
        let mut v: u64 = 0; let mut shift = 0;
        while *i < p.len() {
            let b = p[*i]; *i += 1;
            v |= ((b & 0x7F) as u64) << shift; shift += 7;
            if (b & 0x80) == 0 { return Ok(v); }
        }
        Err("truncated".into())
    };
    let zz = leb(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    let read_str = |i: &mut usize| -> Result<String,String> {
        let len = leb(i)? as usize;
        if *i + len > p.len() { return Err("truncated str".into()); }
        let s = String::from_utf8_lossy(&p[*i..*i+len]).into_owned();
        *i += len; Ok(s)
    };
    let ticket = read_str(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    if i + 4 > p.len() { return Err("0x8a template payload does not parse".into()); }
    i += 4; // app id
    let _c74 = read_str(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    let _android = read_str(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    let _q = read_str(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    let _v31 = leb(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    let _v31b = leb(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    let _empty = read_str(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    let session = read_str(&mut i).map_err(|_| "0x8a template payload does not parse".to_string())?;
    Ok((zz >> 1, ticket, session))
}

pub fn build8a(user_id: u64, client_ticket: &str, session_template: &[u8], join_script: &Value, platform: Option<&str>) -> Result<Vec<u8>, String> {
    let mut session_json = String::new();
    let mut have = false;
    if let Some(Value::String(raw)) = join_script.get("SessionId") {
        if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
            if parsed.is_object() { session_json = parsed.to_string(); have = true; }
        }
    }
    if !have {
        if !session_template.is_empty() {
            let (_,_,s) = parse8a_payload(session_template)?;
            session_json = s;
        }
        if !session_json.is_empty() {
            session_json = merge_session_json(&session_json, join_script)?;
        }
    }
    let zz = (user_id.wrapping_mul(2)) ^ (((user_id as i64) >> 63) as u64);
    let v31 = ticket_hash(client_ticket);
    let v8: u16 = (0u32.wrapping_sub(K_TICKET_CONST.wrapping_mul(K_HASH_CONST)) & 0xffff) as u16;
    let v36: i64 = if (v8 & 0x8000) != 0 { v31 as i64 } else { -(v31 as i64) };
    let mut body = Vec::new();
    put_leb(&mut body, zz);
    put_s_str(&mut body, client_ticket);
    body.extend_from_slice(&36u32.to_le_bytes());
    put_s_str(&mut body, K_CONST74);
    put_s_str(&mut body, platform.filter(|s| !s.is_empty()).unwrap_or("Android"));
    put_s_str(&mut body, "?");
    put_leb(&mut body, v36 as u64);
    put_leb(&mut body, v36.wrapping_sub(K_BAD_F00D) as u64);
    put_s_str(&mut body, "");
    put_s_str(&mut body, &session_json);
    body.extend_from_slice(&0xC001CAFEu32.to_le_bytes());
    Ok(body)
}

pub fn build92(rand32: u32, v9: u32) -> Vec<u8> {
    let x = ((rand32 as u64) << 32) | ((rand32 ^ v9) as u64);
    let zz = (x << 1) ^ if (rand32 & 0x80000000) != 0 { !0u64 } else { 0u64 };
    let mut out = vec![0x92u8];
    put_leb(&mut out, zz);
    out
}

pub fn build8f(server_id: &str) -> Vec<u8> {
    let mut out = vec![0x8F];
    put_s_str(&mut out, server_id);
    out
}
pub fn build96() -> Vec<u8> { vec![0x96, 0x00] }
pub fn build96f() -> Vec<u8> { vec![0x96, 0x01, 0x08, 0x00, 0x00, 0x00] }
pub fn build99() -> Vec<u8> { vec![0x99,0x02,0,0,0,0,0,0,0,0,0,0,0,0] }
pub fn build_marker_ack(marker: u32) -> Vec<u8> {
    let mut v = vec![0x04]; v.extend_from_slice(&marker.to_le_bytes()); v
}

pub fn build_a1_camera(clock: u32, refr: u32) -> Vec<u8> {
    if refr > 0xffffff { return Vec::new(); }
    const TAIL: [u8; 39] = [0x01,0x00,0x00,0x00,0x43,0x62,0xf9,0xff,0x01,0x00,0x00,0x00,0x01,0xb6,0x12,0x05,0x00,0x7e,0x01,0x09,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x80,0x3f,0x00,0x00,0x80,0x3f];
    let mut out = vec![0u8; 44];
    out[0] = 0xA1;
    out[1..5].copy_from_slice(&clock.to_le_bytes());
    out[5..44].copy_from_slice(&TAIL);
    out[5 + 13] = (refr & 0xff) as u8;
    out[5 + 14] = ((refr >> 8) & 0xff) as u8;
    out[5 + 15] = ((refr >> 16) & 0xff) as u8;
    out
}

pub fn build_hydration(player_info_json: &str, signature: &str, refr: u32, event: u16, nonce: [u8;5], flags: u32) -> Vec<u8> {
    let mut out = vec![0x83u8, 0x04];
    out.extend_from_slice(&flags.to_le_bytes());
    out.push(0x07); out.push(0x01);
    out.extend_from_slice(&refr.to_le_bytes());
    out.extend_from_slice(&event.to_le_bytes());
    out.extend_from_slice(&nonce);
    put_leb(&mut out, player_info_json.len() as u64);
    out.extend_from_slice(player_info_json.as_bytes());
    out.extend_from_slice(signature.as_bytes());
    out
}
pub fn build_hydration_default(json: &str, sig: &str) -> Vec<u8> {
    build_hydration(json, sig, 0x41EF, 0x103D, [0xE0,0xCB,0xC1,0xE8,0x1B], 0x64)
}

pub fn ticket_hash(ticket: &str) -> u32 {
    let s = K_HASH_CONST;
    let t = crate::xxh32::xxh32(ticket.as_bytes(), 1);
    let v8: u16 = (0u32.wrapping_sub(K_TICKET_CONST.wrapping_mul(s)) & 0xffff) as u16;
    let v9 = if (v8 & 2) != 0 { 7 } else { 25 };
    let v12 = if (v8 & 4) != 0 { 0u32.wrapping_sub(s) } else { 0u32.wrapping_sub(K_ITER_CONST) };
    let v13 = rol32(t.wrapping_add(K_ITER_CONST), v9).wrapping_add(v12);
    let v14 = if (v8 & 8) != 0 { s } else { K_ITER_CONST };
    let v15 = if (v8 & 0x20) != 0 { s } else { K_ITER_CONST };
    let v16 = if (v8 & 0x40) != 0 { s } else { K_ITER_CONST };
    let v17 = if (v8 & 0x4000) != 0 { s } else { K_ITER_CONST };
    let v18 = v13.wrapping_mul(v14);
    let v19 = if (v8 & 0x10) != 0 { 13 } else { 19 };
    let rot = (2 * (((v8 & 0xFF) >> 7) as u32)) + 15;
    let v20 = rol32(v16 ^ v15.wrapping_sub(rol32(v18, v19)), rot);
    let v11 = if (v8 & 0x100) != 0 { s } else { 0u32.wrapping_sub(s) };
    let v21 = v11.wrapping_add(K_ITER_CONST);
    let v22 = if (v8 & 0x200) != 0 { v21 } else { v11.wrapping_sub(K_ITER_CONST) };
    let v23 = v20.wrapping_add(v22);
    let v25 = rol32(v23, if (v8 & 0x400) != 0 { 23 } else { 9 });
    let v26 = if (v8 & 0x800) != 0 { 0u32.wrapping_sub(v25) } else { v25 };
    let v27 = s.wrapping_add(v26);
    let v28 = if (v8 & 0x1000) != 0 { 0u32.wrapping_sub(v27) } else { v27 };
    let v29 = v28.wrapping_add(K_ITER_CONST);
    v17 ^ rol32(v29, if (v8 & 0x2000) != 0 { 29 } else { 3 })
}

#[cfg(test)]
mod tests { use super::*; #[test] fn seal_roundtrip(){ for len in [0usize,1,16,100,1000]{ let p=vec![0xAAu8;len]; let s=seal(&p,&K_KEY90,K_STATE90); let (u,_)=unseal(&s,&K_KEY90).unwrap(); assert_eq!(u,p);} } }

fn mix_answer21(mut x: u64) -> u64 {
    x ^= x << 17;
    x ^= x >> 11;
    x ^= x << 7;
    x
}

/// The 0x83/21 type-4 answer to the RCC's one-shot 0x83/20 challenge.
pub fn build_answer21(nonce: &[u8; 8]) -> Vec<u8> {
    build_answer21_typed(nonce, 4)
}

/// Same construction with a caller-chosen type word (type-3 sysstats
/// attestation answer experiment).
pub fn build_answer21_typed(nonce: &[u8; 8], ty: u32) -> Vec<u8> {
    let a4 = u64::from_le_bytes(*nonce);
    let q0 = a4 ^ 0xB0D2_CD16_A458_708B;
    let q1 = (q0.wrapping_add(a4)) ^ 0xFF;
    let seed = mix_answer21(q0.wrapping_add(a4));

    let mut body = crate::consts::K_ANSWER21_BODY.to_vec();
    let mut s = seed;
    for c in body.iter_mut() {
        let p = *c;
        *c = p ^ (s as u8);
        s = mix_answer21(s.wrapping_add(p as u64));
    }
    s = seed;
    for &c in &body {
        s = mix_answer21(s ^ c as u64);
    }
    let q2 = s;

    let mut header = [0u8; 32];
    header[0..4].copy_from_slice(&ty.to_le_bytes());
    header[4..8].copy_from_slice(&578u32.to_le_bytes());
    header[8..16].copy_from_slice(&q0.to_le_bytes());
    header[16..24].copy_from_slice(&q1.to_le_bytes());
    header[24..32].copy_from_slice(&q2.to_le_bytes());
    s = seed;
    for &b in &header {
        s = mix_answer21(s ^ b as u64);
    }
    let q3 = s;

    let mut a = vec![0x83u8, 0x21];
    a.extend_from_slice(&ty.to_le_bytes());
    a.extend_from_slice(&578u32.to_le_bytes());
    for v in [q0, q1, q2, q3] {
        a.extend_from_slice(&v.to_le_bytes());
    }
    a.extend_from_slice(&body);
    a.push(0x00);
    a
}
