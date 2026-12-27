//! JSON HTTP control plane.
//!
//! Routes:
//!   GET  /health                     -> {"ok":true}
//!   GET  /state                      -> session/world snapshot
//!   GET  /messages?limit=N           -> recent app messages (hex + id)
//!   POST /join {placeId, cookie, jobId?, seconds?}  start background run (202)
//!   POST /input {slots, values?}     hold a ControlState slot mask
//!   POST /release                    release held input
//!   POST /stop                       stop the run loop
//!   POST /chat {message}             501 (chat send shape not recovered)

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use rustblox_client::{Client, ClientConfig, SharedState};
use serde_json::{Value, json};

pub struct ControlServer {
    pub addr: String,
    shared: Arc<SharedState>,
    running: Arc<AtomicBool>,
}

pub fn serve(addr: &str) -> Result<ControlServer, String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind {}: {}", addr, e))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?.to_string();
    let shared = Arc::new(SharedState::default());
    let running = Arc::new(AtomicBool::new(false));
    let srv = ControlServer {
        addr: local,
        shared: shared.clone(),
        running: running.clone(),
    };
    let sh = shared.clone();
    let rn = running.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let sh2 = sh.clone();
                    let rn2 = rn.clone();
                    thread::spawn(move || handle_conn(s, sh2, rn2));
                }
                Err(_) => break,
            }
        }
    });
    Ok(srv)
}

impl ControlServer {
    pub fn shared(&self) -> Arc<SharedState> {
        self.shared.clone()
    }
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

fn hex_lower(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn state_json(shared: &SharedState, running: &AtomicBool) -> Value {
    json!({
        "running": running.load(Ordering::SeqCst),
        "connected": shared.connected.load(Ordering::SeqCst),
        "sawSettings": shared.saw_settings.load(Ordering::SeqCst),
        "placeId": shared.place_id.load(Ordering::SeqCst),
        "messagesRx": shared.messages_rx.load(Ordering::SeqCst),
        "challengesSolved": shared.challenges_solved.load(Ordering::SeqCst),
        "holdMask": shared.hold_mask.load(Ordering::SeqCst),
    })
}

fn handle_conn(mut stream: TcpStream, shared: Arc<SharedState>, running: Arc<AtomicBool>) {
    let mut reader = match stream.try_clone() {
        Ok(s) => BufReader::new(s),
        Err(_) => return,
    };
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() {
        return;
    }
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let (code, payload): (u16, Value) = route(&method, &path, &query, &body, &shared, &running);
    let text = payload.to_string();
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code,
        if code == 200 { "OK" } else if code == 202 { "Accepted" } else if code == 404 { "Not Found" } else if code == 409 { "Conflict" } else if code == 501 { "Not Implemented" } else { "Bad Request" },
        text.len(),
        text
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn route(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    shared: &Arc<SharedState>,
    running: &Arc<AtomicBool>,
) -> (u16, Value) {
    match (method, path) {
        ("GET", "/health") => (200, json!({"ok": true})),
        ("GET", "/state") => (200, state_json(shared, running)),
        ("GET", "/messages") => {
            let limit: usize = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("limit="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(50)
                .min(256);
            let q = shared.recent.lock().unwrap();
            let skip = q.len().saturating_sub(limit);
            let items: Vec<Value> = q
                .iter()
                .skip(skip)
                .map(|m| {
                    json!({
                        "id": if m.is_empty() { null_compare() } else { m[0] as u32 },
                        "len": m.len(),
                        "hex": hex_lower(m),
                    })
                })
                .collect();
            (200, json!({"messages": items}))
        }
        ("POST", "/join") => {
            if running.load(Ordering::SeqCst) {
                return (409, json!({"error": "already running"}));
            }
            let v: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({"error": format!("bad json: {}", e)})),
            };
            let place_id = v.get("placeId").and_then(|x| x.as_i64()).unwrap_or(0);
            let cookie = v.get("cookie").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if place_id == 0 || cookie.is_empty() {
                return (400, json!({"error": "placeId and cookie are required"}));
            }
            let job_id = v.get("jobId").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let seconds = v.get("seconds").and_then(|x| x.as_u64()).unwrap_or(300);
            shared.stop.store(false, Ordering::SeqCst);
            shared.connected.store(false, Ordering::SeqCst);
            shared.saw_settings.store(false, Ordering::SeqCst);
            shared.messages_rx.store(0, Ordering::SeqCst);
            shared.challenges_solved.store(0, Ordering::SeqCst);
            shared.place_id.store(place_id as u32, Ordering::SeqCst);
            running.store(true, Ordering::SeqCst);
            let sh = shared.clone();
            let rn = running.clone();
            thread::spawn(move || {
                let cfg = ClientConfig {
                    place_id,
                    cookie,
                    job_id,
                    seconds,
                    capability_word: [0; 8],
                    session_id: [0; 8],
                };
                let mut client = Client::new(cfg);
                client.shared = sh.clone();
                let r = client.run();
                if let Err(e) = r {
                    eprintln!("control: client run failed: {}", e);
                }
                sh.connected.store(false, Ordering::SeqCst);
                rn.store(false, Ordering::SeqCst);
            });
            (202, json!({"ok": true, "placeId": place_id}))
        }
        ("POST", "/input") => {
            let v: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return (400, json!({"error": "bad json"})),
            };
            let mask = v.get("slots").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
            let values = v.get("values").and_then(|x| x.as_u64()).unwrap_or(0xFF) as u8;
            shared.hold_mask.store(mask, Ordering::SeqCst);
            shared.hold_values.store(values, Ordering::SeqCst);
            (200, json!({"ok": true, "holdMask": mask}))
        }
        ("POST", "/release") => {
            shared.hold_mask.store(0, Ordering::SeqCst);
            (200, json!({"ok": true}))
        }
        ("POST", "/stop") => {
            shared.stop.store(true, Ordering::SeqCst);
            (200, json!({"ok": true}))
        }
        ("POST", "/chat") => (
            501,
            json!({"error": "chat send shape not recovered in reference client; receive is decoded"}),
        ),
        _ => (404, json!({"error": "not found"})),
    }
}

fn null_compare() -> u32 {
    0
}
