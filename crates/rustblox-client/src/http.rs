//! HTTPS join/hydration/universe calls (ureq), port of `client/src/join/join.cpp`.

use serde_json::{Map, Value};

pub fn join_user_agent() -> String {
    std::env::var("RBX_JOIN_UA").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "Roblox/Android/2.743.1136".into())
}

pub fn join_platform() -> String {
    if let Ok(p) = std::env::var("RBX_JOIN_PLATFORM") {
        if !p.is_empty() {
            return p;
        }
    }
    let ua = join_user_agent();
    if ua.contains("WinInet") || ua.contains("WinPCGDK") {
        "Windows".into()
    } else if ua.contains("XboxOne") {
        "XboxOne".into()
    } else {
        "Android".into()
    }
}

pub fn uuid4() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).unwrap_or_default();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn cookie_header(cookie_raw: &str) -> String {
    let cookie = cookie_raw.trim();
    if cookie.is_empty() {
        return String::new();
    }
    let first = cookie.split(';').next().unwrap_or(cookie);
    if first.contains('=') {
        cookie.to_string()
    } else {
        format!(".ROBLOSECURITY={}", cookie)
    }
}

pub fn normalize_private_server_code(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    for key in ["privateServerLinkCode=", "code="] {
        if let Some(pos) = s.find(key) {
            let start = pos + key.len();
            let rest = &s[start..];
            let end = rest.find(|c: char| c == '&' || c == '#' || c == ' ' || c == '\t' || c == '\r' || c == '\n').unwrap_or(rest.len());
            return rest[..end].to_string();
        }
    }
    s.to_string()
}

#[derive(Debug, Clone)]
pub struct JoinResult {
    pub join_script: Value,
    pub reply: Value,
}

pub struct HttpClient {
    agent: ureq::Agent,
}

impl HttpClient {
    pub fn new() -> HttpClient {
        let agent = ureq::AgentBuilder::new().timeout_connect(std::time::Duration::from_secs(20)).build();
        HttpClient { agent }
    }

    fn post_json(&self, url: &str, body: &Value, cookie: &str) -> Result<(u16, String), String> {
        let mut req = self.agent.post(url).set("User-Agent", &join_user_agent()).set("Content-Type", "application/json; charset=utf-8");
        if !cookie.is_empty() {
            req = req.set("Cookie", cookie);
        }
        let resp = req.send_string(&body.to_string()).map_err(|e| format!("POST {}: {}", url, e))?;
        let status = resp.status();
        let text = resp.into_string().unwrap_or_default();
        Ok((status, text))
    }

    fn get_text(&self, url: &str, cookie: &str, accept: &str) -> Result<(u16, String), String> {
        let mut req = self.agent.get(url).set("User-Agent", &join_user_agent());
        if !cookie.is_empty() {
            req = req.set("Cookie", cookie);
        }
        if !accept.is_empty() {
            req = req.set("Accept", accept);
        }
        let resp = req.call().map_err(|e| format!("GET {}: {}", url, e))?;
        let status = resp.status();
        let text = resp.into_string().unwrap_or_default();
        Ok((status, text))
    }

    pub fn join_game(
        &self,
        place: i64,
        cookie_raw: &str,
        job_id: &str,
        follow_user: i64,
        universe_id: i64,
        is_teleport: bool,
        teleport_data: Option<&Value>,
        spawn_name: &str,
        private_server: &str,
    ) -> Result<JoinResult, String> {
        let cookie = cookie_header(cookie_raw);
        let ps_code = normalize_private_server_code(private_server);
        if !ps_code.is_empty() {
            let mut priv_map = Map::new();
            priv_map.insert("placeId".into(), Value::Number(place.into()));
            priv_map.insert("linkCode".into(), Value::String(ps_code));
            priv_map.insert("gameJoinAttemptId".into(), Value::String(uuid4()));
            priv_map.insert("playSessionId".into(), Value::String(uuid4()));
            priv_map.insert("isTeleport".into(), Value::Bool(is_teleport));
            if let Some(td) = teleport_data {
                if !td.is_null() {
                    priv_map.insert("teleportData".into(), td.clone());
                }
            }
            if !spawn_name.is_empty() {
                priv_map.insert("spawnName".into(), Value::String(spawn_name.into()));
            }
            priv_map.insert("browserTrackerId".into(), Value::Number(0.into()));
            priv_map.insert("joinAttemptOrigin".into(), Value::String("PrivateServerLink".into()));
            let priv_body = Value::Object(priv_map);
            let mut last_err = String::new();
            for poll in 0..8 {
                let (st, resp) = self.post_json("https://gamejoin.roblox.com/v1/join-private-game", &priv_body, &cookie)?;
                let r: Value = serde_json::from_str(&resp).map_err(|_| "join-private-game: bad json")?;
                let jst = r.get("status").and_then(|v| v.as_i64()).unwrap_or(-1);
                if jst == 2 {
                    if let Some(js) = r.get("joinScript").filter(|v| v.is_object()) {
                        return Ok(JoinResult { join_script: js.clone(), reply: r });
                    }
                }
                if (jst == 0 || jst == 1) && poll < 7 {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    continue;
                }
                last_err = format!("join-private-game HTTP {} (status={:?} message={:?})", st, r.get("status"), r.get("message"));
                break;
            }
            return Err(last_err);
        }

        if !job_id.is_empty() {
            let mut pinned = Map::new();
        pinned.insert("placeId".to_string(), Value::Number(place.into()));
        pinned.insert("gameId".to_string(), Value::String(job_id.into()));
        pinned.insert("gameJoinAttemptId".to_string(), Value::String(uuid4()));
        pinned.insert("playSessionId".to_string(), Value::String(uuid4()));
        pinned.insert("isTeleport".to_string(), Value::Bool(is_teleport));
            if let Some(td) = teleport_data {
                if !td.is_null() {
        pinned.insert("teleportData".to_string(), td.clone());
                }
            }
            if !spawn_name.is_empty() {
        pinned.insert("spawnName".to_string(), Value::String(spawn_name.into()));
            }
        pinned.insert("browserTrackerId".to_string(), Value::Number(0.into()));
        pinned.insert("joinAttemptOrigin".to_string(), Value::String("PlayButton".into()));
            let pinned_body = Value::Object(pinned);
            if let Ok((_, resp)) = self.post_json("https://gamejoin.roblox.com/v1/join-game-instance", &pinned_body, &cookie) {
                if let Ok(r) = serde_json::from_str::<Value>(&resp) {
                    if r.get("status").and_then(|v| v.as_i64()) == Some(2) {
                        if let Some(js) = r.get("joinScript").filter(|v| v.is_object()) {
                            return Ok(JoinResult { join_script: js.clone(), reply: r });
                        }
                    }
                }
            }
        }

        let mut body = Map::new();
        body.insert("placeId".to_string(), Value::Number(place.into()));
        body.insert("isTeleport".to_string(), Value::Bool(is_teleport));
        if let Some(td) = teleport_data {
            if !td.is_null() {
        body.insert("teleportData".to_string(), td.clone());
            }
        }
        if !spawn_name.is_empty() {
        body.insert("spawnName".to_string(), Value::String(spawn_name.into()));
        }
        body.insert("gameJoinAttemptId".to_string(), Value::String(uuid4()));
        body.insert("browserTrackerId".to_string(), Value::Number(0.into()));
        body.insert("playSessionId".to_string(), Value::String(uuid4()));
        body.insert("eventId".to_string(), Value::String(uuid4()));
        body.insert("launchData".to_string(), Value::String(String::new()));
        body.insert("joinAttemptOrigin".to_string(), Value::String("PlayButton".into()));
        if !job_id.is_empty() {
        body.insert("jobId".to_string(), Value::String(job_id.into()));
        body.insert("gameId".to_string(), Value::String(job_id.into()));
        }
        if follow_user > 0 {
        body.insert("followUserId".to_string(), Value::Number(follow_user.into()));
        }
        if universe_id > 0 && job_id.is_empty() {
        body.insert("gameId".to_string(), Value::Number(universe_id.into()));
        }
        let payload = Value::Object(body);

        let mut last_status = 0u16;
        let mut last_resp = String::new();
        let mut reply = Value::Null;
        for poll in 0..8 {
            let (st, resp) = self.post_json("https://gamejoin.roblox.com/v1/join-game", &payload, &cookie)?;
            last_status = st;
            last_resp = resp.clone();
            reply = serde_json::from_str(&resp).map_err(|_| "v1: bad json")?;
            let jst = reply.get("status").and_then(|v| v.as_i64()).unwrap_or(-1);
            if jst == 2 {
                if let Some(js) = reply.get("joinScript").filter(|v| v.is_object()) {
                    return Ok(JoinResult { join_script: js.clone(), reply });
                }
                if let Some(url) = reply.get("joinScriptUrl").and_then(|v| v.as_str()) {
                    let (_st2, resp2) = self.get_text(url, &cookie, "")?;
                    let js_doc: Value = serde_json::from_str(&resp2).map_err(|_| "joinScriptUrl: bad json")?;
                    let js = js_doc.get("joinScript").cloned().unwrap_or(js_doc);
                    if !js.is_object() {
                        return Err("joinScriptUrl: script is not an object".into());
                    }
                    return Ok(JoinResult { join_script: js, reply });
                }
            }
            if (jst == 0 || jst == 1) && poll < 7 {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                continue;
            }
            break;
        }
        let st_disp = reply
            .get("status")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "?".into());
        let msg_disp = reply
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let mut err = format!(
            "join-game HTTP {} (status={} message={})",
            last_status, st_disp, msg_disp
        );
        if last_status == 401 || last_status == 403 {
            err.push_str(" — the cookie was rejected; sign in again and update the file");
        } else if reply.get("status").is_none() {
            err.push_str(&format!(" body={}", &last_resp.chars().take(160).collect::<String>()));
        } else if st_disp == "12" {
            err.push_str(" — status 12: the join service refused this place/account before issuing a ticket (invalid/private place, or the account cannot join it). the same response is returned for a missing/bogus cookie, so first run: rustblox check-auth (verifies the cookie is recognized); also try a known-public place such as 1818 and make sure RBX_JOIN_UA is unset");
        }
        Err(err)
    }
    /// GET users.roblox.com/v1/users/authenticated — is this cookie recognized?
    pub fn authenticated_user(&self, cookie_raw: &str) -> Result<Value, String> {
        let cookie = cookie_header(cookie_raw);
        if cookie.is_empty() {
            return Err("empty cookie".into());
        }
        let (status, resp) = self.get_text("https://users.roblox.com/v1/users/authenticated", &cookie, "")?;
        if status != 200 {
            return Err(format!("authenticated check HTTP {}: {}", status, resp));
        }
        serde_json::from_str(&resp).map_err(|_| format!("bad json: {}", resp))
    }


    pub fn resolve_universe(&self, place: i64) -> Result<i64, String> {
        let url = format!("https://apis.roblox.com/universes/v1/places/{}/universe", place);
        let (status, resp) = self.get_text(&url, "", "")?;
        let j: Value = serde_json::from_str(&resp).map_err(|_| format!("universe lookup: HTTP {} {}", status, resp))?;
        match j.get("universeId") {
            Some(v) if v.is_number() => Ok(v.as_i64().unwrap_or(0)),
            _ => Err(format!("universe lookup: HTTP {} {}", status, resp)),
        }
    }

    pub fn fetch_player_hydration(&self, user_id: i64, cookie_raw: &str) -> Result<Value, String> {
        let url = format!("https://apis.roblox.com/player-hydration-service/v1/players/signed?userId={}", user_id);
        let (status, resp) = self.get_text(&url, &cookie_header(cookie_raw), "application/json")?;
        let j: Value = serde_json::from_str(&resp).map_err(|_| format!("player hydration: HTTP {} {}", status, resp))?;
        let p = j.get("playerInfo").filter(|v| v.is_object()).ok_or_else(|| format!("player hydration: HTTP {} {}", status, resp))?;
        let mut out = Map::new();
        for (from, to) in [
            ("ageBracket", "AgeBracket"),
            ("gender", "Gender"),
            ("platform", "Platform"),
            ("os", "Os"),
            ("isOriginalUser", "IsOriginalUser"),
        ] {
            if let Some(v) = p.get(from) {
                out.insert(to.into(), v.clone());
            }
        }
        if let Some(v) = p.get("originalAccountCreationTimestampMs") {
            if let Some(s) = v.as_str() {
                if let Ok(n) = s.parse::<i64>() {
                    out.insert("OriginalAccountCreationTimestampMs".into(), Value::Number(n.into()));
                }
            } else if v.is_number() {
                out.insert("OriginalAccountCreationTimestampMs".into(), v.clone());
            }
        }
        Ok(Value::Object(out))
    }

    pub fn fetch_player_hydration_raw(&self, user_id: i64, cookie_raw: &str) -> Result<(String, String), String> {
        let url = format!("https://apis.roblox.com/player-hydration-service/v1/players/signed?userId={}", user_id);
        let (status, resp) = self.get_text(&url, &cookie_header(cookie_raw), "application/json")?;
        let j: Value = serde_json::from_str(&resp).map_err(|_| format!("player hydration: HTTP {} {}", status, resp))?;
        let info = j.get("playerInfo").ok_or_else(|| format!("player hydration: HTTP {} {}", status, resp))?;
        let sig = j.get("signature").and_then(|v| v.as_str()).ok_or_else(|| format!("player hydration: HTTP {} {}", status, resp))?;
        Ok((info.to_string(), sig.to_string()))
    }
}

pub fn save_join(path: &str, j: &JoinResult) -> Result<(), String> {
    let mut o = Map::new();
    o.insert("joinScript".into(), j.join_script.clone());
    o.insert("reply".into(), j.reply.clone());
    let text = Value::Object(o).to_string();
    std::fs::write(path, text).map_err(|e| format!("cannot write {}: {}", path, e))
}

pub fn load_join(path: &str) -> Result<JoinResult, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot open {}: {}", path, e))?;
    let j: Value = serde_json::from_str(&text).map_err(|_| format!("bad json: {}", path))?;
    if let Some(js) = j.get("joinScript") {
        Ok(JoinResult {
            join_script: js.clone(),
            reply: j.get("reply").cloned().unwrap_or(Value::Null),
        })
    } else {
        Ok(JoinResult {
            join_script: j,
            reply: Value::Null,
        })
    }
}
