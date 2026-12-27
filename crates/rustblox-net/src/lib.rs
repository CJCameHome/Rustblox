//! Blocking-UDP Roblox RakNet/RUPP session: offline handshake, datagram
//! layer, receive reassembly, keepalive mirror, and the join burst.

pub mod handshake;
pub mod rx;
pub mod session;
pub mod joinflow;

pub use handshake::{
    HandshakeConfig, build_req1, build_req2, parse_reply2, MAGIC as HANDSHAKE_MAGIC,
};
pub use session::{AppMessage, Session, SessionConfig};
pub use rx::{AppMessage as RxAppMessage, RxStream};
