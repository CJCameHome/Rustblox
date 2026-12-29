//! Offline probe: parse a captured dump dir (dump_<id>_<seq>.bin files
//! written by RBX_DUMP_DIR) and resolve the local character chain.

use rustblox_protocol::repl::*;

fn seq_of(name: &str) -> u64 {
    name.rsplit('_')
        .next()
        .and_then(|s| s.strip_suffix(".bin"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(u64::MAX)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = args.get(1).map(|s| s.as_str()).unwrap_or("/data/data/com.termux/files/usr/tmp/opencode/live_dump");
    let user_id: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(12219805493);
    let mut files: Vec<(u64, String, std::path::PathBuf)> = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with("dump_") {
            files.push((seq_of(&name), name, p));
        }
    }
    files.sort();
    let mut schema: Option<JoinSchema> = None;
    let mut store = InstanceStore::new();
    let mut table = PropTagTable::default();
    for (_seq, name, path) in &files {
        let data = std::fs::read(path).unwrap();
        if data.is_empty() {
            continue;
        }
        match data[0] {
            0x97 => match parse_join_outer(&data) {
                Ok(inner) => match parse_join_schema(&inner) {
                    Ok(s) => {
                        println!(
                            "[{name}] schema: classes={} enums={} prop_bound={} ev_bound={} shared={} slots_nonempty={}",
                            s.classes.len(),
                            s.enums.len(),
                            s.prop_bound,
                            s.ev_bound,
                            s.shared.len(),
                            s.slots.iter().filter(|v| !v.is_empty()).count()
                        );
                        for cn in ["Players", "Player", "Model", "Humanoid", "HumanoidRootPart", "BasePart", "SpawnLocation", "Part", "MeshPart"] {
                            println!("  class {cn}: {:?}", s.class_index(cn));
                        }
                        for (ci, cls) in s.classes.iter().enumerate() {
                            for m in &cls.members {
                                if m.tag == 50 || m.tag == 4 || m.tag == 5 || m.tag == 45 {
                                    println!("  tag{} member {}.{} extra={}", m.tag, cls.name, m.name, m.extra);
                                }
                            }
                            let _ = ci;
                        }
                        if let Ok(mi) = s.class_index("Model").ok_or(()) {
                            for (i, m) in s.classes[mi].members.iter().enumerate() {
                                println!("  Model[{i}] {} tag={}", m.name, m.tag);
                            }
                        }
                        if let Some((ci, ei)) = s.event_lookup(0x13) {
                            let cls = &s.classes[ci];
                            let ev = &cls.events[ei];
                            println!("  event 0x13 = {}.{} params={:?}", cls.name, ev.name, ev.params);
                        }
                        if let Some(pi) = s.class_index("Player") {
                            let cls = &s.classes[pi];
                            for m in &cls.members {
                                if matches!(m.name.as_str(), "UserId" | "Character" | "Name" | "LocalPlayer") {
                                    println!("  Player.{} tag={}", m.name, m.tag);
                                }
                            }
                        }
                        table = PropTagTable::for_schema(&s);
                        schema = Some(s);
                    }
                    Err(e) => println!("[{name}] schema err: {e}"),
                },
                Err(e) => println!("[{name}] outer err: {e}"),
            },
            0x83 if data.len() >= 2 && data[1] == 0x16 => {
                let Some(s) = schema.as_ref() else { continue };
                match parse_delta_batch(&data) {
                    Ok((flags, inner)) => {
                        if flags == 1 {
                            println!("[{name}] 0x16 flags=1 (shared strings) inner={}B", inner.len());
                            continue;
                        }
                        match parse_join_records(&inner, s) {
                            Ok(recs) => {
                                println!("[{name}] 0x16 flags={flags} records={}", recs.len());
                                for r in &recs {
                                    store.apply_record(r);
                                }
                            }
                            Err(e) => {
                                println!("[{name}] 0x16 flags={flags} records err: {e}");
                                // Incremental reparse to find the failing record + hex.
                                let mut off = 0usize;
                                let mut idx = 0usize;
                                while off < inner.len() {
                                    match parse_join_record(&inner[off..], s) {
                                        Ok((r, used)) => { off += used; idx += 1; }
                                        Err(e2) => {
                                            let cn = s.classes.get(0).map(|_| "");
                                            let _ = cn;
                                            // record head: ref + class
                                            let mut c = Cursor::new(&inner[off..]);
                                            let head = read_ref(&mut c).map(|(lo, id)| format!("lo={lo} id=0x{:x}", id as u32));
                                            let cls = c.take(2).map(|b| u16le(b));
                                            println!("  FAIL rec#{idx} off={off} head={head:?} cls={cls:?} class={:?}", cls.as_ref().ok().and_then(|ci| s.classes.get(*ci as usize)).map(|c| c.name.clone()));
                                            if let Ok(ci) = cls {
                                                let class = &s.classes[ci as usize];
                                                // walk deltas manually to tag50
                                                let mut cc = Cursor { data: &inner[off..], pos: c.off() };
                                                loop {
                                                    let d = cc.u8().unwrap_or(0xff);
                                                    if d == 0xff { println!("  (loop end)"); break; }
                                                    let m = &class.members[d as usize];
                                                    println!("  delta[{d}] {}.{} tag={} at rec-off={}", class.name, m.name, m.tag, cc.off());
                                                    if m.tag == 50 {
                                                        let from = off + cc.off();
                                                        let hex: String = inner[from..(from+64).min(inner.len())].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                                                        println!("  tag50 bytes@{from}: {hex}");
                                                        break;
                                                    }
                                                    let _ = read_tagged_value(&mut cc, m.tag, false, 0);
                                                }
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => println!("[{name}] 0x16 err: {e}"),
                }
            }
            0x83 => {
                let Some(s) = schema.as_ref() else { continue };
                let w = walk83_chain(&data, s, &table);
                let (mut spawns, mut props, mut clocks) = (0, 0, 0);
                for it in &w.items {
                    match it {
                        ChainItem::Spawn(sp) => {
                            spawns += 1;
                            store.apply_spawn(sp);
                        }
                        ChainItem::Prop(p) => {
                            props += 1;
                            store.apply_prop(&table, p);
                        }
                        ChainItem::Delta0d(recs) | ChainItem::Batch0b(recs) => {
                            for r in recs { store.apply_record(r); }
                        }
                        ChainItem::Clock(_) => clocks += 1,
                        _ => {}
                    }
                }
                println!(
                    "[{name}] 0x83/{:02x} items={} spawns={spawns} props={props} clocks={clocks} complete={} stop=0x{:02x}@{} err={:?}",
                    data[1],
                    w.items.len(),
                    w.complete,
                    w.stop_type,
                    w.stop_off,
                    w.err
                );
            }
            _ => {}
        }
    }
    println!("store instances={}", store.instances.len());
    if let Some(s) = schema.as_ref() {
        let n = store.instances.values().filter(|i| s.classes.get(i.cls as usize).map(|c| c.name.as_str()) == Some("SpawnLocation")).count();
        println!("SpawnLocation instances: {n}");
        for (id, inst) in &store.instances {
            if s.classes.get(inst.cls as usize).map(|c| c.name.as_str()) == Some("SpawnLocation") {
                println!("  SL 0x{id:x} name={:?} cframe={:?}", store.prop_name(s, *id), store.prop_cframe(*id, "CFrame"));
            }
        }
    }
    if let Some(s) = schema.as_ref() {
        match store.resolve_local(s, user_id) {
            Some(r) => println!(
                "RESOLVED player=0x{:x} character=0x{:x} hrp=0x{:x} pos={:?}",
                r.player_id, r.character_id, r.hrp_id, r.hrp_pos
            ),
            None => {
                println!("resolve_local: FAILED");
                // Diagnostics: list Player-class instances.
                if let Some(pl) = store.instances.iter().find(|(_, i)| s.classes.get(i.cls as usize).map(|c| c.name.as_str()) == Some("Player")) {
                    let pid = *pl.0;
                    println!("  player children of 0x{pid:x}:");
                    for ch in store.children_of(pid as i64).to_vec() {
                        println!("    0x{ch:x} class={:?} name={:?}", store.class_name(s, ch), store.prop_name(s, ch));
                        for gc in store.children_of(ch as i64).to_vec() {
                            println!("      0x{gc:x} class={:?} name={:?}", store.class_name(s, gc), store.prop_name(s, gc));
                        }
                    }
                }
                println!("  Models with Humanoid child:");
                for (id, inst) in &store.instances {
                    let cn = s.classes.get(inst.cls as usize).map(|c| c.name.as_str()).unwrap_or("?");
                    if cn != "Model" { continue; }
                    let has_hum = store.children_of(*id as i64).iter().any(|ch| store.class_name(s, *ch) == Some("Humanoid"));
                    if has_hum {
                        println!("    Model 0x{id:x} name={:?} parent={} parentcls={:?}", store.prop_name(s, *id), inst.parent, if inst.parent>=0 { store.class_name(s, inst.parent as u32) } else { None });
                    }
                }
                for (id, inst) in &store.instances {
                    let cn = s.classes.get(inst.cls as usize).map(|c| c.name.as_str()).unwrap_or("?");
                    if cn == "Player" || cn == "Players" {
                        println!(
                            "  {cn} id=0x{id:x} name={:?} userid={:?} character={:?} localplayer={:?} parent={}",
                            store.prop_name(s, *id),
                            store.prop_i64(*id, "UserId"),
                            store.prop_ref(*id, "Character"),
                            store.prop_ref(*id, "LocalPlayer"),
                            inst.parent
                        );
                    }
                }
            }
        }
    }
}
