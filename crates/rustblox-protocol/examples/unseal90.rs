use rustblox_protocol::consts::*;
use rustblox_protocol::join::key8a;
use rustblox_protocol::join::unseal;

fn leb(d: &[u8], i: &mut usize) -> u64 {
    let mut v = 0u64;
    let mut sh = 0;
    loop {
        let b = d[*i];
        *i += 1;
        v |= ((b & 0x7f) as u64) << sh;
        sh += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    v
}

fn unseal_file(path: &str, key: &[u8; 16]) -> Vec<u8> {
    let data = std::fs::read(path).unwrap();
    let (plain, _n) = unseal(&data[1..], key).expect("unseal");
    plain
}

fn flags_of(plain: &[u8]) -> Vec<String> {
    // flags between head(9) and the LEB json length: strings back-to-back;
    // find json probe, back up over the length LEB, then walk strings from 9.
    let probe = b"{\"UserId\"";
    let mut json_off = None;
    for i in 0..plain.len() - probe.len() {
        if &plain[i..i + probe.len()] == probe {
            json_off = Some(i);
            break;
        }
    }
    let json_off = json_off.unwrap();
    let mut start = json_off - 1;
    while start > 0 && (plain[start - 1] & 0x80) != 0 {
        start -= 1;
    }
    let mut out = Vec::new();
    let mut i = 9usize;
    while i < start {
        let n = leb(plain, &mut i) as usize;
        out.push(String::from_utf8_lossy(&plain[i..i + n]).into_owned());
        i += n;
    }
    assert_eq!(i, start);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = &args[1];
    if mode == "flags" {
        let o = unseal_file(&args[2], &K_KEY90);
        let u = unseal_file(&args[3], &K_KEY90);
        let of = flags_of(&o);
        let uf = flags_of(&u);
        println!("oracle flags {} ours {}", of.len(), uf.len());
        for (i, (a, b)) in of.iter().zip(uf.iter()).enumerate() {
            if a != b {
                println!("{i}: oracle={a} ours={b}");
            }
        }
        if of.len() != uf.len() {
            println!("oracle tail: {:?}", &of[uf.len().min(of.len())..]);
            println!("ours tail: {:?}", &uf[of.len().min(uf.len())..]);
        }
    } else if mode == "8a" {
        let place: u32 = args[4].parse().unwrap();
        let tail2: u32 = u32::from_str_radix(args[5].trim_start_matches("0x"), 16).unwrap();
        let keyv = key8a(place, tail2);
        let mut key = [0u8; 16];
        key[..keyv.len()].copy_from_slice(&keyv);
        let o = unseal_file(&args[2], &key);
        let u = unseal_file(&args[3], &key);
        println!("oracle 8a plain len {} ours {}", o.len(), u.len());
        println!("oracle: {}", String::from_utf8_lossy(&o));
        println!("ours: {}", String::from_utf8_lossy(&u));
    }
}
