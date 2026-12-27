//! Minimal headless join/action example.
//!
//! Usage:
//!   ROBLOSECURITY='...' cargo run -p rustblox-client --example headless_join -- 1818 30
//!
//! Args: <place_id> [seconds]. Holds ControlState slot 0 for the run.

use rustblox_client::{Client, ClientConfig};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let place_id: i64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(1818);
    let seconds: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30);
    let cookie = std::env::var("ROBLOSECURITY").unwrap_or_default();
    if cookie.is_empty() {
        eprintln!("set ROBLOSECURITY in the environment (use a throwaway account)");
        std::process::exit(2);
    }
    let mut client = Client::new(ClientConfig {
        place_id,
        cookie,
        job_id: String::new(),
        seconds,
        capability_word: [0; 8],
        session_id: [0; 8],
    });
    // Example action: hold slot 0 once the run loop starts pumping input.
    client.hold(0x01, 0xFF);
    match client.run() {
        Ok(stats) => println!(
            "joined place {}: {} messages, {} challenges solved",
            place_id, stats.messages_rx, stats.challenges_solved
        ),
        Err(e) => {
            eprintln!("failed: {}", e);
            std::process::exit(1);
        }
    }
}
