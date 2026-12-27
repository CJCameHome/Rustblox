//! Datagram -> complete application messages (split reassembly + ordered delivery).

use std::collections::{BTreeMap, HashMap};
use rustblox_protocol::raknet::{DatagramKind, Reliability, parse_datagram_header, walk_messages};

#[derive(Debug, Clone)]
pub struct AppMessage {
    pub payload: Vec<u8>,
    pub reliability: Reliability,
}

#[derive(Debug, Default)]
struct SplitBuffer {
    count: u32,
    parts: BTreeMap<u32, Vec<u8>>,
}

#[derive(Debug, Default)]
pub struct RxStream {
    splits: HashMap<u16, SplitBuffer>,
    // channel -> (next expected ordering index, buffered)
    ordered_next: HashMap<u8, u32>,
    ordered_buf: HashMap<u8, BTreeMap<u32, Vec<u8>>>,
    pub datagram_ids: Vec<u32>,
}

impl RxStream {
    pub fn new() -> RxStream {
        RxStream::default()
    }

    /// Feed one decrypted datagram plaintext. Returns completed app messages
    /// in delivery order, and records the datagram id for ACKs.
    pub fn on_datagram(&mut self, d: &[u8]) -> Vec<AppMessage> {
        let mut out = Vec::new();
        let header = match parse_datagram_header(d, d.len()) {
            Some(h) => h,
            None => return out,
        };
        if header.kind != DatagramKind::Data {
            return out;
        }
        self.datagram_ids.push(header.datagram_id);
        let body = &d[header.body..];
        let mut completed: Vec<(Reliability, u8, Option<u32>, Vec<u8>)> = Vec::new();
        walk_messages(body, body.len(), |m| {
            let data = &body[m.data.clone()];
            if m.split {
                let buf = self.splits.entry(m.split_id).or_insert_with(|| SplitBuffer {
                    count: m.split_count,
                    parts: BTreeMap::new(),
                });
                buf.parts.entry(m.split_index).or_insert_with(|| data.to_vec());
                if buf.parts.len() as u32 == buf.count {
                    let mut full = Vec::new();
                    for i in 0..buf.count {
                        if let Some(part) = buf.parts.get(&i) {
                            full.extend_from_slice(part);
                        }
                    }
                    self.splits.remove(&m.split_id);
                    completed.push((m.reliability, m.channel, Some(m.ordering_index), full));
                }
            } else {
                completed.push((m.reliability, m.channel, Some(m.ordering_index), data.to_vec()));
            }
            true
        });
        for (rel, channel, ord, payload) in completed {
            if rel.has_ordering() {
                let idx = ord.unwrap_or(0);
                let next = self.ordered_next.entry(channel).or_insert(idx);
                if idx < *next {
                    continue; // duplicate
                }
                if idx == *next {
                    out.push(AppMessage { payload, reliability: rel });
                    *next += 1;
                    // drain buffered
                    loop {
                        let buf = self.ordered_buf.entry(channel).or_default();
                        if let Some(p) = buf.remove(next) {
                            out.push(AppMessage { payload: p, reliability: rel });
                            *next += 1;
                        } else {
                            break;
                        }
                    }
                } else {
                    self.ordered_buf
                        .entry(channel)
                        .or_default()
                        .insert(idx, payload);
                }
            } else {
                out.push(AppMessage { payload, reliability: rel });
            }
        }
        out
    }
}
