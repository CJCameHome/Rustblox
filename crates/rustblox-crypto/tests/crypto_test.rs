use x25519_dalek::StaticSecret;
use rustblox_crypto::*;

#[test]
fn handshake_seal_open_roundtrip() {
    let key = [7u8; 32];
    let mut buf = vec![0u8; 4 + 5 + 12 + 16];
    buf[..4].copy_from_slice(b"AAD!");
    buf[4..9].copy_from_slice(b"hello");
    let total = buf.len(); assert!(aead_seal_buf(&key, &mut buf, total, 9, 4));
    assert_eq!(&buf[9..21], HANDSHAKE_NONCE.as_slice());
    let mut out = vec![0u8; 64];
    let n = aead_open_buf(&key, &buf, buf.len(), 9, 4, &mut out).unwrap();
    assert_eq!(&out[..n], b"hello");
    // tamper
    let mut bad = buf.clone(); bad[5] ^= 1;
    assert!(aead_open_buf(&key, &bad, bad.len(), 9, 4, &mut out).is_none());
}
#[test]
fn datagram_roundtrip() {
    let key = [3u8; 32];
    let frame = datagram_seal(&key, DATA_COUNTER_BASE + 5, b"payload!").unwrap();
    assert_eq!(frame.len(), 8 + 18);
    let (pt, ctr) = datagram_open(&key, &frame, DATA_COUNTER_BASE).unwrap();
    assert_eq!(pt, b"payload!");
    assert_eq!(ctr, DATA_COUNTER_BASE + 5);
}
#[test]
#[test]
fn session_keypair_and_kdf() {
    let a = SessionKeys::generate().unwrap();
    let peer = SessionKeys::generate().unwrap();
    let mut a1 = a.clone();
    a1.install(&peer.public).unwrap();
    let mut a2 = a.clone();
    a2.install(&peer.public).unwrap();
    assert_eq!(a1.tx, a2.tx);
    assert_eq!(a1.rx, a2.rx);
    assert_ne!(a1.tx, a1.rx);
    // data keys derive from the same KDF over the Reply2 peer key
    let mut a3 = a.clone();
    a3.install_data(&peer.public).unwrap();
    assert_eq!(a3.data_tx, a1.tx);
    assert_eq!(a3.data_rx, a1.rx);
}

#[test]
fn two_party_dh_agrees() {
    // Client installs server pub; server (knowing its secret) computes the
    // same digest with initiator-first ordering: shared||client_pub||server_pub.
    let client = SessionKeys::generate().unwrap();
    let server_secret = StaticSecret::from([9u8; 32]);
    let server_pub = x25519_dalek::PublicKey::from(&server_secret);
    let sp = server_pub.to_bytes();
    let mut c = client.clone();
    c.install(&sp).unwrap();
    // Server side:
    let client_pub = x25519_dalek::PublicKey::from(client.public);
    let shared = server_secret.diffie_hellman(&client_pub).to_bytes();
    let mut data = Vec::new();
    data.extend_from_slice(&shared);
    data.extend_from_slice(&client.public);
    data.extend_from_slice(&sp);
    let digest = blake2b512(&data).unwrap();
    assert_eq!(c.rx, digest[..32]);
    assert_eq!(c.tx, digest[32..]);
}
