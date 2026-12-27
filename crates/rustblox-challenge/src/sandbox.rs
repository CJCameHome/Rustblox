//! Luau sandbox mirroring the production challenge environment.

use std::cell::RefCell;
use std::rc::Rc;

use luau::{Error as LuaError, Lua, Table};


#[derive(Debug, Clone)]
pub struct Options {
    pub u1: u32,
    pub u2: u32,
    pub job: String,
    pub usersettings: String,
    pub us_string: String,
    pub os_exit: String,
    pub studio: String,
    pub newproxy: String,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            u1: 0,
            u2: 0,
            job: "00000000-0000-0000-0000-000000000000".into(),
            usersettings: "error".into(),
            us_string: "UserSettings".into(),
            os_exit: "missing".into(),
            studio: "false".into(),
            newproxy: "ok".into(),
        }
    }
}

impl Options {
    pub fn production() -> Options {
        Options {
            usersettings: "ok".into(),
            us_string: "aaaaaaaaaaaaaaaaaaaQ".into(),
            os_exit: "missing".into(),
            studio: "false".into(),
            newproxy: "ok".into(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Ok,
    LoadFailed,
    RuntimeError,
}

#[derive(Debug)]
pub struct RunResult {
    pub status: Status,
    pub answer: u32,
    pub raw: f64,
    pub error: String,
}

pub fn d2ans(v: f64) -> u32 {
    if !(v >= -9007199254740992.0 && v <= 9007199254740992.0) {
        return 0x8000_0000;
    }
    (v as i64) as u32
}

const KMUL: u64 = 0x5851_F42D_4C95_7F2D;
const KINC: u64 = 105;
const KSEEDADD: u64 = 0x399D_2694_6951_29DE;

fn out32(s: u64) -> u32 {
    let v = ((s >> 27) ^ (s >> 45)) as u32;
    let rot = ((s >> 59) & 31) as u32;
    v.rotate_right(rot)
}

fn seed_from_double(v: f64) -> u64 {
    (v as i64) as u64
}

fn d2i32(v: f64) -> i32 {
    if !(v >= -2147483648.0 && v < 2147483648.0) {
        return (v as i64) as i32;
    }
    v as i32
}

fn next_integer(state: &mut u64, lo_in: i32, hi_in: i32) -> i32 {
    let mut a2 = lo_in as i64;
    let mut a3 = hi_in as i64;
    let mut v3: u64 = (a2 - a3) as u64;
    if a2 <= a3 {
        v3 = (a3 - a2) as u64;
    }
    if a2 < a3 {
        a3 = a2;
    }
    let s = *state;
    let v4 = KMUL.wrapping_mul(s).wrapping_add(KINC);
    let v5 = out32(s);
    if (v3 >> 1) > 0x7FFF_FFFE {
        let v7 = out32(v4);
        *state = KMUL.wrapping_mul(v4).wrapping_add(KINC);
        let v8 = v3.wrapping_add(1);
        if v8 != 0 {
            let res = (((v7 as u64) * (v8 as u32 as u64)) >> 32)
                + (v7 as u64) * (v8 >> 32)
                + (a3 as u64)
                + (((v5 as u64) * (v8 >> 32)) >> 32);
            return res as i32;
        }
        return (v5 as u64 | ((v7 as u64) << 32)) as i32;
    }
    *state = v4;
    ((a3 as u32).wrapping_add((((v5 as u64) * (v3 + 1)) >> 32) as u32)) as i32
}

fn setup(lua: &Lua, opts: &Options) -> Result<(), LuaError> {
    let globals = lua.globals()?;

    // services table (shared via a Lua global table __rbx_services)
    let services: Table = lua.create_table()?;
    globals.set("__rbx_services", &services)?;

    // --- Random ---
    let random_table: Table = lua.create_table()?;
    {
        let new_fn = lua.create_function(luau::callback!(move |lua2, seed: Option<f64>| {
            let state_val: u64 = match seed {
                Some(s) if s.abs() <= 9007199254740992.0 => KMUL.wrapping_mul(seed_from_double(s)).wrapping_add(KSEEDADD),
                _ => KSEEDADD,
            };
            let cell = Rc::new(RefCell::new(state_val));
            let obj: Table = lua2.create_table()?;
            let c1 = cell.clone();
            let next_int = lua2.create_function(luau::callback!(move |_l, _self: luau::Table<'_>, lo: f64, hi: f64| {
                let mut st = c1.borrow_mut();
                let v = next_integer(&mut st, d2i32(lo), d2i32(hi));
                Ok(v as f64)
            }))?;
            obj.set("NextInteger", &next_int)?;
            let c2 = cell.clone();
            let next_num = lua2.create_function(luau::callback!(move |_l, _self: luau::Table<'_>, ..rest| {
                let mut st = c2.borrow_mut();
                let s = *st;
                let v8 = KMUL.wrapping_mul(s).wrapping_add(KINC);
                let a = out32(s);
                let b = out32(v8);
                *st = KMUL.wrapping_mul(v8).wrapping_add(KINC);
                let frac = ((a as u64 + ((b as u64) << 32)) as f64) / 18446744073709551616.0;
                let (lo, hi) = if rest.len() >= 2 {
                    let lo: f64 = rest.get(0).ok().flatten().unwrap_or(0.0);
                    let hi: f64 = rest.get(1).ok().flatten().unwrap_or(1.0);
                    (lo, hi)
                } else if rest.len() == 0 {
                    (0.0, 1.0)
                } else {
                    return Err(LuaError::runtime("Random:NextNumber requires 0 or 2 arguments"));
                };
                Ok(lo + frac * (hi - lo))
            }))?;
            obj.set("NextNumber", &next_num)?;
            let c3 = cell.clone();
            let do_clone = lua2.create_function(luau::callback!(move |lua3, _self: luau::Table<'_>| {
                let st = *c3.borrow();
                let cell2 = Rc::new(RefCell::new(st));
                let obj2: Table = lua3.create_table()?;
                let cc = cell2.clone();
                let ni = lua3.create_function(luau::callback!(move |_l, _s: luau::Table<'_>, lo: f64, hi: f64| {
                    let mut s2 = cc.borrow_mut();
                    Ok(next_integer(&mut s2, d2i32(lo), d2i32(hi)) as f64)
                }))?;
                obj2.set("NextInteger", &ni)?;
                let cc2 = cell2.clone();
                let nn = lua3.create_function(luau::callback!(move |_l, _s: luau::Table<'_>, ..rest| {
                    let mut s2 = cc2.borrow_mut();
                    let s = *s2;
                    let v8 = KMUL.wrapping_mul(s).wrapping_add(KINC);
                    let a = out32(s); let b = out32(v8);
                    *s2 = KMUL.wrapping_mul(v8).wrapping_add(KINC);
                    let frac = ((a as u64 + ((b as u64) << 32)) as f64) / 18446744073709551616.0;
                    let (lo, hi) = if rest.len() >= 2 {
                        (rest.get::<f64>(0).ok().flatten().unwrap_or(0.0), rest.get::<f64>(1).ok().flatten().unwrap_or(1.0))
                    } else { (0.0, 1.0) };
                    Ok(lo + frac * (hi - lo))
                }))?;
                obj2.set("NextNumber", &nn)?;
                let cc3 = cell2.clone();
                let cl = lua3.create_function(luau::callback!(move |lua4, _s: luau::Table<'_>| {
                    let st2 = *cc3.borrow();
                    let o3: Table = lua4.create_table()?;
                    let _ = st2;
                    Ok(o3)
                }))?;
                obj2.set("Clone", &cl)?;
                Ok(obj2)
            }))?;
            obj.set("Clone", &do_clone)?;
            Ok(obj)
        }))?;
        random_table.set("new", &new_fn)?;
    }
    globals.set("Random", &random_table)?;

    // --- RunService ---
    let studio_mode = Rc::new(opts.studio.clone());
    let is_studio = {
        let m = studio_mode.clone();
        lua.create_function(luau::callback!(move |_lua, _self: luau::Table<'_>| {
            if m.as_str() == "error" {
                Err(LuaError::runtime("IsStudio unavailable"))
            } else {
                Ok(m.as_str() == "true")
            }
        }))?
    };
    let runservice: Table = lua.create_table()?;
    runservice.set("IsStudio", &is_studio)?;
    services.set("RunService", &runservice)?;

    // --- game ---
    let game: Table = lua.create_table()?;
    game.set("JobId", opts.job.clone())?;
    let get_service = lua.create_function(luau::callback!(move |lua2, _self: Table<'_>, name: String| {
        let g = lua2.globals()?;
        let svcs: Table = g.get("__rbx_services")?;
        let v: luau::Value = svcs.get(name.clone())?;
        match v {
            luau::Value::Nil => {
                let t: Table = lua2.create_table()?;
                Ok(luau::Value::Table(t))
            }
            other => Ok(other),
        }
    }))?;
    game.set("GetService", &get_service)?;
    globals.set("game", &game)?;

    // --- UserSettings ---
    if opts.usersettings == "error" {
        globals.set("UserSettings", luau::Value::Nil)?;
    } else {
        let us = Rc::new(opts.us_string.clone());
        let us_fn = lua.create_function(luau::callback!(move |lua2| {
            let obj: Table = lua2.create_table()?;
            let mt: Table = lua2.create_table()?;
            let s = us.clone();
            let ts = lua2.create_function(luau::callback!(move |_l, _o: luau::Table<'_>| {
                Ok(s.as_str().to_string())
            }))?;
            mt.set("__tostring", &ts)?;
            obj.set_metatable(Some(&mt))?;
            Ok(obj)
        }))?;
        globals.set("UserSettings", &us_fn)?;
    }

    // --- os.exit ---
    {
        let os_table: Table = globals.get("os")?;
        let mode = Rc::new(opts.os_exit.clone());
        let exit_fn = lua.create_function(luau::callback!(move |_lua| {
            if mode.as_str() == "missing" {
                Err(LuaError::runtime("os.exit unavailable"))
            } else if mode.as_str() == "exit" {
                std::process::exit(0);
            } else {
                Ok(())
            }
        }))?;
        os_table.set("exit", &exit_fn)?;
    }

    // --- newproxy ---
    {
        let mode = Rc::new(opts.newproxy.clone());
        let np_fn = lua.create_function(luau::callback!(move |lua2, with_mt: Option<bool>| {
            if mode.as_str() == "error" {
                return Err(LuaError::runtime("newproxy unavailable"));
            }
            let obj: Table = lua2.create_table()?;
            if with_mt.unwrap_or(false) {
                let mt: Table = lua2.create_table()?;
                let dispatcher: luau::Function<'_> = lua2
                    .load("return function(self, key) return function(self2, ...) local m = getmetatable(self2) if m and m.__namecall then return m.__namecall(self2, ...) end error(\"attempt to call missing method \" .. key) end end")
                    .call(())?;
                mt.set("__index", &dispatcher)?;
                obj.set_metatable(Some(&mt))?;
            }
            Ok(obj)
        }))?;
        globals.set("newproxy", &np_fn)?;
    }

    Ok(())
}

fn run_with<F>(opts: &Options, make: F) -> RunResult
where
    F: FnOnce(&Lua) -> Result<f64, LuaError>,
{
    let lua = match Lua::new() {
        Ok(l) => l,
        Err(e) => {
            return RunResult {
                status: Status::RuntimeError,
                answer: 0,
                raw: 0.0,
                error: format!("{}", e),
            }
        }
    };
    if let Err(e) = setup(&lua, opts) {
        return RunResult {
            status: Status::RuntimeError,
            answer: 0,
            raw: 0.0,
            error: format!("{}", e),
        };
    }
    match make(&lua) {
        Ok(v) => RunResult {
            status: Status::Ok,
            answer: d2ans(v),
            raw: v,
            error: String::new(),
        },
        Err(e) => RunResult {
            status: Status::RuntimeError,
            answer: 0,
            raw: 0.0,
            error: format!("{}", e),
        },
    }
}

pub fn run_bytecode(code: &[u8], opts: &Options) -> RunResult {
    run_bytecode_signed(code, opts, false)
}

pub fn run_bytecode_signed(code: &[u8], opts: &Options, signed: bool) -> RunResult {
    let (a1, a2) = if signed {
        ((opts.u1 as i32) as f64, (opts.u2 as i32) as f64)
    } else {
        (opts.u1 as f64, opts.u2 as f64)
    };
    let code_vec = code.to_vec();
    run_with(opts, move |lua| {
        let bc = unsafe { luau::Bytecode::from_bytes_unchecked(code_vec.clone()) };
        lua.load_bytecode(bc).call::<f64>((a1, a2))
    })
}

pub fn run_source(src: &str, opts: &Options) -> RunResult {
    let (a1, a2) = (opts.u1 as f64, opts.u2 as f64);
    let src_owned = src.to_string();
    run_with(opts, move |lua| lua.load(src_owned.as_str()).call::<f64>((a1, a2)))
}
