//! rustblox CLI driver.
//!
//! Subcommands:
//!   rustblox join --place-id N (--cookie-file PATH | --cookie STR) [--job-id ID] [--seconds N]
//!   rustblox join-json --file join.json [--seconds N]
//!   rustblox solve --file challenge.bin [--job-id ID]
//!   rustblox serve --addr 127.0.0.1:8080
//!   rustblox check-auth (--cookie-file PATH|--cookie STR)\n  rustblox version

use std::process::exit;

fn arg(args: &[String], name: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == name {
            return it.next().cloned();
        }
        if let Some(v) = a.strip_prefix(&format!("{}=", name)) {
            return Some(v.to_string());
        }
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn usage() {
    eprintln!(
        "usage:\n  rustblox join --place-id N (--cookie-file PATH|--cookie STR) [--job-id ID] [--seconds N]\n  rustblox join-json --file join.json [--seconds N]\n  rustblox solve --file challenge.bin [--job-id ID]\n  rustblox serve --addr 127.0.0.1:8080\n  rustblox check-auth (--cookie-file PATH|--cookie STR)\n  rustblox version"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        exit(2);
    }
    match args[0].as_str() {
        "check-auth" => {
            let cookie = if let Some(f) = arg(&args, "--cookie-file") {
                match std::fs::read_to_string(&f) { Ok(c) => c, Err(e) => { eprintln!("read cookie file: {}", e); exit(1); } }
            } else if let Some(c) = arg(&args, "--cookie") { c } else if let Ok(c) = std::env::var("ROBLOSECURITY") { c } else { eprintln!("missing --cookie-file/--cookie/ROBLOSECURITY"); exit(2); };
            let http = rustblox_client::HttpClient::new();
            match http.authenticated_user(&cookie) {
                Ok(v) => println!("authenticated: {}", v),
                Err(e) => { eprintln!("check-auth failed: {}", e); exit(1); }
            }
        }
        "version" => {
            println!("rustblox {}", env!("CARGO_PKG_VERSION"));
        }
        "solve" => {
            let file = match arg(&args, "--file") {
                Some(f) => f,
                None => {
                    usage();
                    exit(2);
                }
            };
            let job = arg(&args, "--job-id").unwrap_or_default();
            let msg = match std::fs::read(&file) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("read {}: {}", file, e);
                    exit(1);
                }
            };
            match rustblox_challenge::solve_message(&msg, &job) {
                Ok(ans) => println!("{}", ans),
                Err(e) => {
                    eprintln!("solve failed: {}", e);
                    exit(1);
                }
            }
        }
        "join" => {
            let place_id: i64 = match arg(&args, "--place-id").and_then(|s| s.parse().ok()) {
                Some(n) => n,
                None => {
                    usage();
                    exit(2);
                }
            };
            let cookie = if let Some(f) = arg(&args, "--cookie-file") {
                match std::fs::read_to_string(&f) {
                    Ok(c) => c.trim().to_string(),
                    Err(e) => {
                        eprintln!("read cookie file: {}", e);
                        exit(1);
                    }
                }
            } else if let Some(c) = arg(&args, "--cookie") {
                c
            } else if let Ok(c) = std::env::var("ROBLOSECURITY") {
                c
            } else {
                eprintln!("missing --cookie-file/--cookie/ROBLOSECURITY");
                exit(2);
            };
            let job_id = arg(&args, "--job-id").unwrap_or_default();
            let seconds: u64 = arg(&args, "--seconds").and_then(|s| s.parse().ok()).unwrap_or(30);
            let cfg = rustblox_client::ClientConfig {
                place_id,
                cookie,
                job_id,
                seconds,
                capability_word: [0; 8],
                session_id: [0; 8],
            };
            let mut client = rustblox_client::Client::new(cfg);
            match client.run() {
                Ok(stats) => {
                    println!(
                        "done: messages={} challenges={}",
                        stats.messages_rx, stats.challenges_solved
                    );
                }
                Err(e) => {
                    eprintln!("join failed: {}", e);
                    exit(1);
                }
            }
        }
        "join-json" => {
            let file = match arg(&args, "--file") {
                Some(f) => f,
                None => {
                    usage();
                    exit(2);
                }
            };
            let seconds: u64 = arg(&args, "--seconds").and_then(|s| s.parse().ok()).unwrap_or(30);
            let jr = match rustblox_client::http::load_join(&file) {
                Ok(j) => j,
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            };
            let place_id = jr
                .join_script
                .get("PlaceId")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let mut client = rustblox_client::Client::new(rustblox_client::ClientConfig {
                place_id,
                cookie: String::new(),
                job_id: String::new(),
                seconds,
                capability_word: [0; 8],
                session_id: [0; 8],
            });
            client.join = Some(jr.clone());
            match rustblox_client::read_join_target(&jr.join_script) {
                Ok(mut t) => {
                    if let Err(e) = rustblox_client::read_session_crypto(&jr.join_script, &mut t) {
                        eprintln!("{}", e);
                        exit(1);
                    }
                    client.target = Some(t);
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
            if let Err(e) = client.connect() {
                eprintln!("connect failed: {}", e);
                exit(1);
            }
            if let Err(e) = client.send_join_burst() {
                eprintln!("join burst failed: {}", e);
                exit(1);
            }
            println!("join-json: handshake + burst sent; pumping {}s", seconds);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
            while std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        "serve" => {
            let addr = arg(&args, "--addr").unwrap_or_else(|| "127.0.0.1:8080".into());
            match rustblox_control::serve(&addr) {
                Ok(srv) => {
                    println!("control listening on {}", srv.addr);
                    if has_flag(&args, "--wait") {
                        loop {
                            std::thread::sleep(std::time::Duration::from_secs(3600));
                        }
                    } else {
                        loop {
                            std::thread::sleep(std::time::Duration::from_secs(3600));
                        }
                    }
                }
                Err(e) => {
                    eprintln!("serve failed: {}", e);
                    exit(1);
                }
            }
        }
        _ => {
            usage();
            exit(2);
        }
    }
}
