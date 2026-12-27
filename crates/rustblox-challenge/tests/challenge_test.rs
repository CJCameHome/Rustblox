use rustblox_challenge::{Options, Status, decode_blob, extract_challenge, run_source, solve_message, standardize};
use std::fs;

fn run(src: &str, opts: &Options) -> u32 {
    let r = run_source(src, opts);
    assert_eq!(r.status, Status::Ok, "error: {}", r.error);
    r.answer
}

#[test]
fn random_kat() {
    let o = Options::default();
    assert_eq!(run("local r = Random.new(12345) return r:NextInteger(0, 1000000)", &o), 903147);
}
#[test]
fn basic_and_args() {
    assert_eq!(run("return 40 + 2", &Options::default()), 42);
    let mut o = Options::default(); o.u1 = 7; o.u2 = 3;
    assert_eq!(run("local a, b = ...; return a * 100 + b", &o), 703);
}
#[test]
fn jobid_and_studio() {
    let mut o = Options::default(); o.job = "job-1234".into();
    assert_eq!(run("return #game.JobId", &o), 8);
    assert_eq!(run("return game:GetService(\"RunService\"):IsStudio() and 1 or 0", &o), 0);
}
#[test]
fn getservice_identity() {
    let o = Options::default();
    assert_eq!(run("local rs = game:GetService(\"RunService\") return rs == game:GetService(\"RunService\") and 1 or 0", &o), 1);
    assert_eq!(run("return game:GetService(\"NoSuchService\") == game:GetService(\"NoSuchService\") and 1 or 0", &o), 0);
}
#[test]
fn usersettings_profile() {
    let mut o = Options::production();
    assert_eq!(run("return #tostring(UserSettings())", &o), 20);
    o.usersettings = "error".into();
    assert_eq!(run("return UserSettings == nil and 1 or 0", &o), 1);
}
#[test]
fn os_exit_missing() {
    let r = run_source("os.exit() return 1", &Options::production());
    assert_eq!(r.status, Status::RuntimeError);
}
#[test]
fn newproxy_namecall() {
    let o = Options::production();
    let v = run("local p = newproxy(true) getmetatable(p).__namecall = function(self, x) return 42 + x end return p:Foo(10)", &o);
    assert_eq!(v, 52);
}
#[test]
fn standardize_vectors() {
    for name in ["comb1.wire.bin", "comb2.wire.bin", "comb3.wire.bin", "full.wire.bin"] {
        let path = format!("../../tests/vectors/{}", name);
        let mut buf = fs::read(&path).unwrap_or_else(|e| panic!("{}: {}", path, e));
        let st = standardize(&mut buf).unwrap_or_else(|e| panic!("{}: {}", name, e));
        assert!(st.protos > 0, "{}", name);
    }
}
#[test]
fn oracle_blob_decodes_and_solves() {
    let msg = fs::read("../../tests/fixtures/oracle_challenge.bin").unwrap();
    let ch = extract_challenge(&msg).unwrap();
    let wire = decode_blob(&ch.blob).unwrap();
    assert!(!wire.is_empty());
    let ans = solve_message(&msg, "00000000-0000-0000-0000-000000000000").unwrap();
    // Native answer for this fixture is not in-tree; just require Ok path.
    let _ = ans;
}
#[test]
fn forged_blob_rejected() {
    let forged: [u8; 13] = [0xbf,0xcc,0xac,0xba,0x6e,0xbc,0x6d,0xd0,0x35,0xe7,0x36,0xd3,0xd9];
    let e = decode_blob(&forged).unwrap_err();
    assert_eq!(e, "zstd output size unreasonable");
}
