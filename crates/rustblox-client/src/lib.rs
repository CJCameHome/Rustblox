//! Headless Roblox client: auth cookie -> join -> RakNet handshake -> join
//! burst -> replication pump with anti-cheat challenge solving, marker ACKs,
//! hydration push, and 0xA6 input streaming.

pub mod http;
pub mod target;

use std::time::{Duration, Instant};

use serde_json::Value;

pub use http::{HttpClient, JoinResult, join_platform};
pub use target::{JoinTarget, read_join_target, read_session_crypto};

use rustblox_net::handshake::HandshakeConfig;
use rustblox_net::joinflow;
use rustblox_net::session::Session;
use rustblox_protocol::input::{StreamState, next_frame};

pub mod shared;
pub use shared::SharedState;
use rustblox_protocol::join::build_hydration_default;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub place_id: i64,
    pub cookie: String,
    pub job_id: String,
    pub seconds: u64,
    pub capability_word: [u8; 8],
    pub session_id: [u8; 8],
}

#[derive(Debug, Default)]
pub struct RunStats {
    pub messages_rx: u64,
    pub challenges_solved: u64,
    pub app_messages: Vec<Vec<u8>>,
}

pub struct Client {
    pub cfg: ClientConfig,
    pub http: HttpClient,
    pub join: Option<JoinResult>,
    pub target: Option<JoinTarget>,
    pub session: Option<Session>,
    pub stats: RunStats,
    stream: StreamState,
    peer_refs: Vec<u32>,
    next_input: Instant,
    pub shared: std::sync::Arc<SharedState>,


}

impl Client {
    pub fn new(cfg: ClientConfig) -> Client {
        Client {
            cfg,
            http: HttpClient::new(),
            join: None,
            target: None,
            session: None,
            stats: RunStats::default(),
            stream: StreamState::default(),
            peer_refs: Vec::new(),
            next_input: Instant::now(),


            shared: std::sync::Arc::new(SharedState::default()),
        }
    }

    pub fn acquire_join(&mut self) -> Result<(), String> {
        // Reference flow: resolve place -> universe and send it as gameId
        // (v1/join-game wants the universe there when no job is pinned).
        let universe_id = if self.cfg.job_id.is_empty() {
            self.http.resolve_universe(self.cfg.place_id).unwrap_or(0)
        } else {
            0
        };
        let jr = self.http.join_game(
            self.cfg.place_id,
            &self.cfg.cookie,
            &self.cfg.job_id,
            0,
            universe_id,
            false,
            None,
            "",
            "",
        )?;
        let mut t = read_join_target(&jr.join_script)?;
        read_session_crypto(&jr.join_script, &mut t)?;
        self.join = Some(jr);
        self.target = Some(t);
        Ok(())
    }

    pub fn connect(&mut self) -> Result<(), String> {
        let jr = self.join.as_ref().ok_or("no join acquired")?;
        let t = self.target.as_ref().ok_or("no target")?;
        if !t.has_crypto {
            return Err("join script lacks session crypto blobs".into());
        }
        if !t.has_token {
            return Err("join script lacks NetStackTokenValue".into());
        }
        let rcc_ip = target::read_ipv4(&t.rcc_host).ok_or("ServerConnections[0].Address is not IPv4")?;
        let hs = HandshakeConfig {
            ticket_pre: t.ticket_pre.clone(),
            ticket_auth: t.ticket_auth.clone(),
            capability_word: if self.cfg.capability_word == [0; 8] { [0x00, 0x2d, 0xd3, 0xc7, 0x50, 0xb7, 0x08, 0x92] } else { self.cfg.capability_word },
            session_id: self.cfg.session_id,
            ..Default::default()
        };
        let scfg = rustblox_net::SessionConfig {
            host: t.udmux_host.clone(),
            port: t.udmux_port,
            rcc_ip,
            rcc_port: t.rcc_port,
            rcc_data_port: t.server_port,
            join_token: t.token,
            peer_pub: t.peer_pub,
            handshake: hs,
            echo_server_token: true,
            force_token_sub: None,
        };
        let mut s = Session::new(scfg)?;
        s.log = Some(Box::new(|m: &str| eprintln!("{}", m)));
        s.connect()?;
        self.shared.connected.store(true, std::sync::atomic::Ordering::SeqCst);
        self.shared.place_id.store(self.cfg.place_id as u32, std::sync::atomic::Ordering::SeqCst);
        self.session = Some(s);
        let _ = jr;
        Ok(())
    }

    pub fn send_join_burst(&mut self) -> Result<(), String> {
        let seq = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u16)
            .unwrap_or(0));
        // Native sequence: 0x09, pump ~600ms (the server's 0x10 lands in
        // this window and is stored for the 0x13 echo), ACKs, 0x13, then the
        // join burst immediately (no 0x93 wait by default).
        {
            let s = self.session.as_mut().ok_or("no session")?;
            s.send_connection_request();
        }
        {
            let msgs = {
                let s = self.session.as_mut().ok_or("no session")?;
                s.pump(Duration::from_millis(600))
            };
            self.handle_messages(msgs, &Value::Null);
        }
        {
            let s = self.session.as_mut().ok_or("no session")?;
            s.send_acks();
            s.send_new_incoming();
        }
        let jr = self.join.as_ref().ok_or("no join")?;
        let (js, reply) = (jr.join_script.clone(), jr.reply.clone());
        let s = self.session.as_mut().ok_or("no session")?;
        joinflow::send_join_flow(s, &js, &reply, self.cfg.place_id as u32, None, seq)?;
        Ok(())
    }

    fn handle_messages(&mut self, msgs: Vec<rustblox_net::AppMessage>, _script: &Value) {
        for m in msgs {
            let p = m.payload;
            if p.is_empty() {
                continue;
            }
            if p[0] == 0x81 {
                // Collect candidate instance refs (u32le in 0x1000..0x100000) for RBX_A6_TRY_REF experiments.
                let mut refs: Vec<u32> = Vec::new();
                let mut i = 0;
                while i + 4 <= p.len() {
                    let v = u32::from_le_bytes([p[i], p[i+1], p[i+2], p[i+3]]);
                    if (0x1000..0x100000).contains(&v) && !refs.contains(&v) {
                        refs.push(v);
                    }
                    i += 1;
                }
                self.peer_refs = refs;
                eprintln!("raknet: 0x81 refs {:?} ", self.peer_refs.iter().take(12).map(|r| format!("0x{:x}", r)).collect::<Vec<_>>());
            }
            match p[0] {
                0x84 => {
                    if p.len() >= 5 {
                        let marker = u32::from_le_bytes([p[1], p[2], p[3], p[4]]);
                        let ack = rustblox_protocol::join::build_marker_ack(marker);
                        if let Some(s) = self.session.as_mut() {
                            s.send_join_message(&ack, true);
                        }
                    }
                }
                0x9B => {
                    let job = self.cfg.job_id.clone();
                    match rustblox_challenge::solve_message(&p, &job) {
                        Ok(ans) => {
                            self.stats.challenges_solved += 1;
                            self.shared.challenges_solved.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let ch = rustblox_challenge::extract_challenge(&p).ok();
                            let u2 = ch.map(|c| c.u2).unwrap_or(0);
                            let resp = rustblox_challenge::build_response(u2, ans);
                            if let Some(s) = self.session.as_mut() {
                                s.send_join_message(&resp, true);
                            }
                        }
                        Err(e) => {
                            if let Some(s) = self.session.as_mut() {
                                let _ = &s;
                            }
                            eprintln!("challenge solve failed: {}", e);
                        }
                    }
                }
                _ => {}
            }
            self.shared.note_message(&p);
            self.stats.app_messages.push(p);
        }
    }

    pub fn hold(&self, mask: u8, values: u8) { self.shared.hold_mask.store(mask, std::sync::atomic::Ordering::SeqCst); self.shared.hold_values.store(values, std::sync::atomic::Ordering::SeqCst); }
    pub fn release(&self) { self.shared.hold_mask.store(0, std::sync::atomic::Ordering::SeqCst); }
    pub fn request_stop(&self) { self.shared.stop.store(true, std::sync::atomic::Ordering::SeqCst); }

    pub fn run(&mut self) -> Result<RunStats, String> {
        let clock_origin = Instant::now();
        self.acquire_join()?;
        self.connect()?;
        // Hydration fields merge into the join script for the 0x90 document.
        if let Some(jr) = self.join.as_mut() {
            let uid = jr
                .join_script
                .get("UserId")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if uid != 0 && !self.cfg.cookie.is_empty() && std::env::var("RBX_SEND_HYDRATION").map(|v| v == "1").unwrap_or(false) {
                if let Ok(fields) = self.http.fetch_player_hydration(uid, &self.cfg.cookie) {
                    if let (Some(dst), Some(src)) = (
                        jr.join_script.as_object_mut(),
                        fields.as_object(),
                    ) {
                        for (k, v) in src {
                            dst.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
        self.send_join_burst()?;
        // Hydration push (0x83/0x04): the legacy default shape carries
        // another account's instance ref/event/nonce, which can get the
        // session disconnected; only send it when explicitly enabled.
        if let Some(jr) = self.join.as_ref() {
            let uid = jr
                .join_script
                .get("UserId")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if uid != 0 && !self.cfg.cookie.is_empty() && std::env::var("RBX_SEND_HYDRATION").map(|v| v == "1").unwrap_or(false) {
                if let Ok((info, sig)) = self.http.fetch_player_hydration_raw(uid, &self.cfg.cookie) {
                    let msg = build_hydration_default(&info, &sig);
                    if let Some(s) = self.session.as_mut() {
                        s.send_join_message(&msg, true);
                    }
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(self.cfg.seconds);
        let script = self
            .join
            .as_ref()
            .map(|j| j.join_script.clone())
            .unwrap_or(Value::Null);
        let t0 = clock_origin;
        let mut next_clock = Instant::now();
        let mut next_ack05 = Instant::now();
        let mut next_ack05_pair = Instant::now();
        let mut next_ack06 = Instant::now();
        while Instant::now() < deadline && !self.shared.stop.load(std::sync::atomic::Ordering::SeqCst) {
            let msgs = {
                let s = self.session.as_mut().ok_or("session gone")?;
                s.pump(Duration::from_millis(75))
            };
            self.stats.messages_rx += msgs.len() as u64;
            self.handle_messages(msgs, &script);
            if Instant::now() >= self.next_input && std::env::var("RBX_NO_INPUT").is_err() {
                let mut frame = next_frame(&mut self.stream);
                if let Ok(idx_s) = std::env::var("RBX_A6_TRY_REF") {
                    if let Ok(idx) = idx_s.parse::<usize>() {
                        if let Some(&r) = self.peer_refs.get(idx) {
                            let tick = ((t0.elapsed().as_millis() as u64 * 240) / 1000) as u32;
                            let dirs = [[0.0f64; 3]; 4];
                            frame = rustblox_protocol::input::long_frame(tick, tick, r, &dirs, None);
                        }
                    }
                }
                if self.shared.hold_mask.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                    let blk = rustblox_protocol::input::control_block(self.shared.hold_mask.load(std::sync::atomic::Ordering::SeqCst), self.shared.hold_values.load(std::sync::atomic::Ordering::SeqCst), 0, 0);
                    let f2 = rustblox_protocol::input::with_control(&frame, &blk);
                    if !f2.is_empty() { frame = f2; }
                }
                if let Some(s) = self.session.as_mut() {
                    s.send_unreliable(&frame);
                }
                self.next_input = Instant::now() + Duration::from_millis(75);
            }
            // 0x83/23 clock frame: session-relative 240 Hz tick, ~33ms gate.
            if Instant::now() >= next_clock && std::env::var("RBX_NO_CLOCK").is_err() {
                let tick = ((t0.elapsed().as_millis() as u64 * 240) / 1000) as u32;
                let mut f = vec![0x83u8, 0x23];
                f.extend_from_slice(&tick.to_le_bytes());
                f.push(0x00);
                if let Some(s) = self.session.as_mut() {
                    s.send_join_message(&f, true);
                }
                next_clock = Instant::now() + Duration::from_millis(33);
            }
            // 0x83/05 liveness (450ms unreliable; paired reliable copy 900ms).
            if Instant::now() >= next_ack05 && std::env::var("RBX_NO_ACK05").is_err() {
                let pair = Instant::now() >= next_ack05_pair;
                next_ack05 = Instant::now() + Duration::from_millis(450);
                if pair {
                    next_ack05_pair = Instant::now() + Duration::from_millis(900);
                }
                let ms = t0.elapsed().as_millis() as u32;
                let unrel = rustblox_protocol::ack83::ack05(ms, 0.0, 0.0, rustblox_protocol::ack83::K_DEFAULT_V, false);
                if let Some(s) = self.session.as_mut() {
                    s.send_unreliable(&unrel);
                    if pair {
                        let rel = rustblox_protocol::ack83::ack05(ms, 0.0, 0.0, rustblox_protocol::ack83::K_DEFAULT_V, true);
                        s.send_join_message(&rel, true);
                    }
                }
            }
            // 0x83/06 timing record (~263ms, reliable unordered).
            if Instant::now() >= next_ack06 && std::env::var("RBX_NO_ACK06").is_err() {
                next_ack06 = Instant::now() + Duration::from_millis(263);
                let uptime = t0.elapsed().as_millis() as u32;
                let sess = uptime & 0xff_ffff;
                let rec = rustblox_protocol::ack83::ack06(uptime, sess.wrapping_sub(2), sess.wrapping_sub(1), sess, 0, 0, -(sess as i32));
                if let Some(s) = self.session.as_mut() {
                    s.send_reliable(&rec, false);
                }
            }
        }
        Ok(std::mem::take(&mut self.stats))
    }
}
