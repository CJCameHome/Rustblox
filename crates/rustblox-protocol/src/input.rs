//! 0xA6 input frames (ControlState + route frames).

use crate::consts::{K_CAMERA_BLOB, K_STEADY_ROUTE};

fn hex_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes(); let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (b[i+1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi<<4)|lo); i+=2;
    }
    out
}
fn put_empty(out: &mut Vec<u8>, count: i32){ for _ in 1..count { out.extend_from_slice(&[4,4,0]); } }
fn put_u32le(out: &mut Vec<u8>, v: u32){ out.extend_from_slice(&v.to_le_bytes()); }
fn put_u24le(out: &mut Vec<u8>, v: u32){ out.push((v&0xff)as u8); out.push(((v>>8)&0xff)as u8); out.push(((v>>16)&0xff)as u8); }
fn put_i16le(out: &mut Vec<u8>, v: i16){ out.extend_from_slice(&v.to_le_bytes()); }
fn quantize(v: f64) -> i16 { let q = (v*32767.0).round() as i64; q.clamp(-32767,32767) as i16 }
fn put_long_action(out: &mut Vec<u8>, id: u8, r: u32, x:i16,y:i16,z:i16){ out.push(id); put_u24le(out,r); out.push(4); out.push(0); put_i16le(out,x); put_i16le(out,y); put_i16le(out,z); out.push(0x43); }

pub fn steady_frame(step: u32, server: u32) -> Vec<u8> {
    let mut out = vec![0xA6,0x04,0x01,0x00];
    out.extend_from_slice(&K_STEADY_ROUTE);
    put_u32le(&mut out, step); put_u32le(&mut out, server);
    out.push(0); out.push(0);
    for _ in 0..3 { out.extend_from_slice(&[4,4,0]); }
    out
}
pub fn long_frame_quantized(step: u32, server: u32, r: u32, directions: &[[i16;3];4], route: Option<&[u8;14]>) -> Vec<u8> {
    let rt = route.unwrap_or(&K_STEADY_ROUTE);
    let mut out = vec![0xA6,0x04,0x01,0x00];
    out.extend_from_slice(rt); put_u32le(&mut out,step); put_u32le(&mut out,server); out.push(0x0C);
    for i in 0..4 {
        out.push(0x02);
        put_long_action(&mut out,0x7F,r,directions[i][0],directions[i][1],directions[i][2]);
        put_long_action(&mut out,0x11,r,directions[i][0],directions[i][1],directions[i][2]);
        if i<3 { out.push(4); out.push(4); }
    }
    out
}
pub fn long_frame(step: u32, server: u32, r: u32, directions: &[[f64;3];4], route: Option<&[u8;14]>) -> Vec<u8> {
    let mut q = [[0i16;3];4];
    for i in 0..4 { for k in 0..3 { q[i][k]=quantize(directions[i][k]); } }
    long_frame_quantized(step,server,r,&q,route)
}
pub fn route_frame(idx: i32, step: u32) -> Vec<u8> {
    const FRAMES: [&str;4] = ["a6010100014c0100004c0100000000","a6020100014c0100004c0100000000040400","a6030100014c0100004c0100000000040400040400","a604010010030064d0b7e6d7ff03e058010000580100000000040400040400040400"];
    if idx<0||idx>3 { return Vec::new(); }
    let mut v = hex_decode(FRAMES[idx as usize]);
    if v.len() < 13 { return Vec::new(); }
    let o = if idx==3 {15} else {5};
    if v.len() >= o+8 {
        v[o..o+4].copy_from_slice(&step.to_le_bytes());
        v[o+4..o+8].copy_from_slice(&step.to_le_bytes());
    }
    v
}
pub fn build_frame(step: u32, mut count: i32, control: &[u8], camera: bool) -> Vec<u8> {
    if count<1{count=1;} if count>4{count=4;}
    let mut out = vec![0xA6, count as u8, 0x01, 0x00];
    if camera { out.extend_from_slice(&K_CAMERA_BLOB); } else { out.push(1); }
    put_u32le(&mut out, step); put_u32le(&mut out, step);
    out.push(0); out.push(0);
    put_empty(&mut out, count);
    if !control.is_empty() { out.pop(); out.extend_from_slice(control); }
    out
}
pub fn control_block(slots: u8, values: u8, a: u32, b: u32) -> Vec<u8> {
    if slots==0 { return Vec::new(); }
    let mut out = vec![0x01];
    put_u32le(&mut out,a); put_u32le(&mut out,b);
    let mut vals = Vec::new();
    for i in 0..8 { if slots & (1<<i) != 0 { vals.push(((values>>i)&1) as u8); } }
    let inner = (1 + vals.len()) as u16;
    out.extend_from_slice(&inner.to_le_bytes());
    out.push(slots); out.extend_from_slice(&vals); out
}
pub fn with_control(frame: &[u8], block: &[u8]) -> Vec<u8> {
    if frame.is_empty()||block.is_empty(){return Vec::new();}
    let mut v = frame[..frame.len()-1].to_vec(); v.extend_from_slice(block); v
}
#[derive(Debug,Clone,Copy)] pub struct ControlSample{pub x:f64,pub y:f64,pub z:f64}
#[derive(Debug)] pub struct ControlSampleRing{ samples:[ControlSample;4], next:usize, count:usize }
impl ControlSampleRing{
    pub fn new()->Self{Self{samples:[ControlSample{x:0.0,y:0.0,z:0.0};4],next:0,count:0}}
    pub fn push(&mut self,x:f64,y:f64,z:f64){ self.samples[self.next]=ControlSample{x,y,z}; self.next=(self.next+1)&3; if self.count<4{self.count+=1;} }
    pub fn clear(&mut self){self.next=0;self.count=0;}
    pub fn ready(&self)->bool{self.count==4}
    pub fn size(&self)->usize{self.count}
    pub fn fill_four(&self,out:&mut [[f64;3];4]){
        if self.count==0{ for i in 0..4{out[i]=[0.0,0.0,0.0];} return; }
        if self.count<4{ let l=self.samples[self.count-1]; for i in 0..4{out[i]=[l.x,l.y,l.z];} return; }
        for i in 0..4{ let s=self.samples[(self.next+i)&3]; out[i]=[s.x,s.y,s.z]; }
    }
}
#[derive(Debug)] pub struct StreamState{pub step:u32, pub frame_index:i32}
impl Default for StreamState{ fn default()->Self{Self{step:0x14c,frame_index:0}} }
pub fn next_frame(s:&mut StreamState)->Vec<u8>{
    let idx = if s.frame_index<3{s.frame_index}else{3};
    let f = route_frame(idx,s.step);
    s.step = s.step.wrapping_add(4);
    if s.frame_index<3{s.frame_index+=1;}
    f
}
