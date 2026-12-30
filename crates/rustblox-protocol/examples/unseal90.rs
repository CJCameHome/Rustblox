use rustblox_protocol::consts::K_KEY90;
use rustblox_protocol::join::unseal;
use serde_json::Value;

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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    assert_eq!(data[0], 0x90);
    let (plain, _n) = unseal(&data[1..], &K_KEY90).expect("unseal");
    let probe = b"{\"UserId\"";
    let mut json_off = None;
    for i in 0..plain.len() - probe.len() {
        if &plain[i..i + probe.len()] == probe {
            json_off = Some(i);
            break;
        }
    }
    let json_off = json_off.expect("json probe");
    let mut start = json_off - 1;
    while start > 0 && (plain[start - 1] & 0x80) != 0 {
        start -= 1;
    }
    let mut i = start;
    let jlen = leb(&plain, &mut i) as usize;
    assert_eq!(i, json_off);
    let json = &plain[json_off..json_off + jlen];
    println!("head: {:02x?}", &plain[..9]);
    println!("tail: {:02x?}", &plain[plain.len() - 24..]);
    println!("jsonlen: {}", jlen);
    println!("pre-json bytes [9..{}]: {}", start, plain[9..start].len());
    let v: Value = serde_json::from_slice(json).unwrap();
    let p = args.get(2).map(|s| s.as_str()).unwrap_or("");
    if !p.is_empty() {
        let obj = v.as_object().unwrap();
        let mut keys: Vec<&String> = obj.keys().collect();
        keys.sort();
        let mut sorted = serde_json::Map::new();
        for k in keys {
            sorted.insert(k.clone(), obj[k].clone());
        }
        let nk = sorted.len();
        std::fs::write(p, serde_json::to_string_pretty(&Value::Object(sorted)).unwrap()).unwrap();
        eprintln!("wrote sorted json to {p}, keys={nk}");
    } else {
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    }
}
