//! Thread-shared client state manipulated by the control plane.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;

#[derive(Debug)]
pub struct SharedState {
    pub stop: AtomicBool,
    pub hold_mask: AtomicU8,
    pub hold_values: AtomicU8,
    pub connected: AtomicBool,
    pub saw_settings: AtomicBool,
    pub messages_rx: AtomicU64,
    pub challenges_solved: AtomicU64,
    pub place_id: AtomicU32,
    pub recent: Mutex<VecDeque<Vec<u8>>>,
}

impl Default for SharedState {
    fn default() -> Self {
        SharedState {
            stop: AtomicBool::new(false),
            hold_mask: AtomicU8::new(0),
            hold_values: AtomicU8::new(0xFF),
            connected: AtomicBool::new(false),
            saw_settings: AtomicBool::new(false),
            messages_rx: AtomicU64::new(0),
            challenges_solved: AtomicU64::new(0),
            place_id: AtomicU32::new(0),
            recent: Mutex::new(VecDeque::new()),
        }
    }
}

impl SharedState {
    pub fn push_recent(&self, msg: Vec<u8>) {
        if let Ok(mut q) = self.recent.lock() {
            q.push_back(msg);
            while q.len() > 256 {
                q.pop_front();
            }
        }
    }
    pub fn note_message(&self, msg: &[u8]) {
        self.messages_rx.fetch_add(1, Ordering::SeqCst);
        if !msg.is_empty() && msg[0] == 0x93 {
            self.saw_settings.store(true, Ordering::SeqCst);
        }
        self.push_recent(msg.to_vec());
    }
}
