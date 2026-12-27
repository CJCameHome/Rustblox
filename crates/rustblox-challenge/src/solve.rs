//! Full 0x9B path: message -> answer.

use crate::blob::{decode_blob, extract_challenge};
use crate::sandbox;
use crate::standardize::standardize;

pub fn solve_message(msg: &[u8], job: &str) -> Result<u32, String> {
    let ch = extract_challenge(msg)?;
    let mut wire = decode_blob(&ch.blob)?;
    standardize(&mut wire)?;
    let mut opts = sandbox::Options::production();
    opts.job = job.to_string();
    opts.u1 = ch.u2;
    opts.u2 = ch.u1;
    let signed = std::env::var("RBX_ARGS_SIGNED").is_ok();
    let r = sandbox::run_bytecode_signed(&wire, &opts, signed);
    match r.status {
        sandbox::Status::Ok => Ok(r.answer),
        sandbox::Status::LoadFailed => Err(format!("load failed: {}", r.error)),
        sandbox::Status::RuntimeError => Err(format!("runtime error: {}", r.error)),
    }
}

pub fn build_response(u2: u32, answer: u32) -> Vec<u8> {
    let mut r = vec![0x9Bu8];
    r.extend_from_slice(&u2.to_le_bytes());
    r.extend_from_slice(&answer.to_le_bytes());
    r
}
