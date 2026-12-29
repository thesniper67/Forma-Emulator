#![allow(dead_code)]


mod forma_data;
mod forma_signatures;
mod forma_structs;

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use forma_data::*;
use forma_signatures::*;
use forma_structs::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

#[inline]
fn decode_at(img: &[u8], rva: u64) -> Option<Instruction> {
    let off = usize::try_from(rva).ok()?;
    if off >= img.len() {
        return None;
    }
    let mut dec = Decoder::with_ip(64, &img[off..], rva, DecoderOptions::NONE);
    let ins = dec.decode();
    if ins.is_invalid() {
        None
    } else {
        Some(ins)
    }
}

#[inline]
fn instruction_length(img: &[u8], rva: u64) -> usize {
    decode_at(img, rva).map(|i| i.len()).unwrap_or(0)
}

fn mem_rank(base: Register) -> i32 {
    if base == Register::RIP {
        0
    } else if base == Register::RSP {
        1
    } else if base == Register::RBP {
        2
    } else if base != Register::None {
        3
    } else {
        1
    }
}

fn get_displacement(ins: &Instruction) -> Option<(i64, Register)> {
    let mut best_rank = -1i32;
    let mut best: Option<(i64, Register)> = None;
    for k in 0..ins.op_count() {
        if ins.op_kind(k) != OpKind::Memory {
            continue;
        }
        let base = ins.memory_base();
        let rank = mem_rank(base);
        if rank > best_rank {
            best_rank = rank;
            best = Some((ins.memory_displacement64() as i64, base));
        }
    }
    best
}

fn get_data(img: &[u8], va: u64) -> Option<i64> {
    let ins = decode_at(img, va)?;
    for k in 0..ins.op_count() {
        if let Ok(v) = ins.try_immediate(k) {
            return Some(v as i64);
        }
    }
    None
}

fn call_target(img: &[u8], va: u64) -> u64 {
    let ins = match decode_at(img, va) {
        Some(i) => i,
        None => return 0,
    };
    if ins.mnemonic() != Mnemonic::Call || ins.op_count() < 1 {
        return 0;
    }
    match ins.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {}
        _ => return 0,
    }
    let abs = ins.near_branch_target();
    if abs < img.len() as u64 {
        abs
    } else {
        0
    }
}

struct Progress {
    total: u64,
    start: Instant,
    last: Instant,
    enabled: bool,
}

impl Progress {
    fn new(total: u64, enabled: bool) -> Self {
        let now = Instant::now();
        Progress {
            total: total.max(1),
            start: now,
            last: now,
            enabled,
        }
    }

    fn tick(&mut self, cur: u64, suffix: &str) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.last).as_millis() < 80 {
            return;
        }
        self.last = now;
        self.draw(cur, suffix, false);
    }

    fn finish(&mut self, cur: u64, suffix: &str) {
        if self.enabled {
            self.draw(cur, suffix, true);
        }
    }

    fn draw(&self, cur: u64, suffix: &str, done: bool) {
        let cur = cur.min(self.total);
        let pct = if self.total > 0 {
            (cur as f64 * 100.0) / self.total as f64
        } else {
            100.0
        };
        let width = 28usize;
        let filled = ((pct / 100.0) * width as f64).round() as usize;
        let filled = filled.min(width);
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(width - filled));
        let mb = 1024.0 * 1024.0;
        let line = format!(
            "  [{}] {:5.1}% {:>7.1}/{:>7.1} MB {:>5.1}s {}",
            bar,
            pct,
            cur as f64 / mb,
            self.total as f64 / mb,
            self.start.elapsed().as_secs_f64(),
            suffix
        );
        print!("\r{:<140}", line);
        let _ = io::stdout().flush();
        if done {
            println!();
        }
    }
}

struct Stage {
    num: usize,
    total: usize,
    title: &'static str,
    start: Instant,
}

impl Stage {
    fn begin(num: usize, total: usize, title: &'static str) -> Self {
        println!();
        println!("[{}/{}] {}", num, total, title);
        Stage {
            num,
            total,
            title,
            start: Instant::now(),
        }
    }

    fn elapsed(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn done(self, detail: &str) {
        let _ = self.num;
        let _ = self.total;
        let _ = self.title;
        println!("  done in {:.2}s  {}", self.elapsed(), detail);
    }
}

fn fmt_bytes(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{} B", n)
    }
}

#[derive(Clone, Copy, Default)]
struct Slot {
    rva: u64,
    refs: i32,
    distinct: i32,
    confirmed: bool,
    src: &'static str,
}

#[derive(Clone, Copy, Default)]
struct Resolved {
    rva: u64,
    refs: i32,
    distinct: i32,
    confirmed: bool,
}

struct Dumper {
    img: Vec<u8>,
    rdata: Vec<u8>,
    rdata_rva: u64,
    code_lo: u64,
    code_hi: u64,
    func_table: Vec<(u64, u64)>,
    data_refs: HashMap<u64, Vec<u64>>,
    anchored: HashMap<u64, Vec<u64>>,
    str_cache: HashMap<String, Vec<u64>>,
}

impl Dumper {
    fn function_range(&self, va: u64) -> Option<(u64, u64)> {
        if self.func_table.is_empty() || va >= self.img.len() as u64 {
            return None;
        }
        let rva = va;
        let mut lo = 0usize;
        let mut hi = self.func_table.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.func_table[mid].0 <= rva {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        let (b, e) = self.func_table[lo - 1];
        if rva >= e {
            None
        } else {
            Some((b, e))
        }
    }

    fn function_start(&self, va: u64, max_back: u64) -> u64 {
        if va >= self.img.len() as u64 {
            return 0;
        }
        if let Some((b, _)) = self.function_range(va) {
            return b;
        }
        let lowest = if va >= max_back { va - max_back } else { 0 };
        let mut e = va & !0xFu64;
        while e > lowest {
            let i = e as usize;
            if i >= 2
                && i < self.img.len()
                && self.img[i - 1] == 0xCC
                && self.img[i - 2] == 0xCC
                && self.img[i] != 0xCC
            {
                return e;
            }
            e -= 0x10;
        }
        0
    }

    fn function_size(&self, entry: u64, max_len: u64) -> u64 {
        if entry >= self.img.len() as u64 {
            return 0;
        }
        if let Some((b, e)) = self.function_range(entry) {
            if b == entry {
                return e - b;
            }
        }
        let mut e = (entry + 0x10) & !0xFu64;
        let limit = entry.saturating_add(max_len);
        while e < limit {
            let i = e as usize;
            if i >= self.img.len() || i < 2 {
                break;
            }
            if self.img[i - 1] == 0xCC && self.img[i - 2] == 0xCC && self.img[i] != 0xCC {
                return e - entry;
            }
            e += 0x10;
        }
        0
    }

    fn find_next_call(&self, start: u64, max_scan: u64) -> u64 {
        let mut cur = start;
        let stop = start.saturating_add(max_scan);
        while cur < stop {
            match decode_at(&self.img, cur) {
                None => {
                    cur += 1;
                }
                Some(ins) => {
                    if ins.mnemonic() == Mnemonic::Call {
                        return cur;
                    }
                    let len = ins.len();
                    cur += if len > 0 { len as u64 } else { 1 };
                }
            }
        }
        0
    }

    fn call_target(&self, va: u64) -> u64 {
        call_target(&self.img, va)
    }

    fn find_string_rvas(&self, text: &str) -> Vec<u64> {
        if let Some(v) = self.str_cache.get(text) {
            return v.clone();
        }
        let mut out = Vec::new();
        if self.rdata.is_empty() || text.is_empty() {
            return out;
        }
        let t = text.as_bytes();
        let n = t.len();
        if n + 1 > self.rdata.len() {
            return out;
        }
        for i in 0..=(self.rdata.len() - n - 1) {
            if self.rdata[i] != t[0] {
                continue;
            }
            if &self.rdata[i..i + n] == t && self.rdata[i + n] == 0 {
                out.push(self.rdata_rva + i as u64);
                if out.len() >= 16 {
                    break;
                }
            }
        }
        out
    }

    fn prime_string_rvas(&mut self, texts: &[String], progress: &mut Progress) {
        if self.rdata.is_empty() || texts.is_empty() {
            return;
        }
        let size = self.rdata.len();
        let np = texts.len();
        let mut next: Vec<[i32; 256]> = Vec::new();
        next.push([-1i32; 256]);
        let mut fail: Vec<i32> = vec![0];
        let mut term: Vec<i32> = vec![-1];
        let mut term_next: Vec<i32> = vec![-1; np];
        let mut lens: Vec<usize> = vec![0; np];
        let mut remaining = 0usize;

        for (i, t) in texts.iter().enumerate() {
            if t.is_empty() {
                continue;
            }
            remaining += 1;
            lens[i] = t.len();
            let mut v = 0i32;
            for &c in t.as_bytes() {
                let ci = c as usize;
                let mut u = next[v as usize][ci];
                if u < 0 {
                    u = next.len() as i32;
                    next[v as usize][ci] = u;
                    next.push([-1i32; 256]);
                    fail.push(0);
                    term.push(-1);
                }
                v = u;
            }
            term_next[i] = term[v as usize];
            term[v as usize] = i as i32;
        }
        if remaining == 0 {
            return;
        }

        let mut order: Vec<i32> = Vec::with_capacity(next.len());
        for c in 0..256 {
            let u = next[0][c];
            if u < 0 {
                next[0][c] = 0;
            } else {
                fail[u as usize] = 0;
                order.push(u);
            }
        }
        let mut oi = 0usize;
        while oi < order.len() {
            let v = order[oi] as usize;
            for c in 0..256 {
                let u = next[v][c];
                if u < 0 {
                    next[v][c] = next[fail[v] as usize][c];
                } else {
                    fail[u as usize] = next[fail[v] as usize][c];
                    order.push(u);
                }
            }
            oi += 1;
        }

        let mut res: Vec<Vec<u64>> = vec![Vec::new(); np];
        let mut done = vec![false; np];
        let data = &self.rdata;
        let mut state = 0i32;
        let mut i = 0usize;
        while i < size && remaining > 0 {
            if (i & 0x1FFFF) == 0 {
                progress.tick(i as u64, &format!("pending: {}", remaining));
            }
            state = next[state as usize][data[i] as usize];
            let mut t = term[state as usize];
            while t >= 0 {
                let ti = t as usize;
                if !done[ti] {
                    let len = lens[ti];
                    if len <= i + 1 {
                        let start = i + 1 - len;
                        if !(start + len < size && data[start + len] != 0) {
                            res[ti].push(self.rdata_rva + start as u64);
                            if res[ti].len() >= 16 {
                                done[ti] = true;
                                remaining -= 1;
                            }
                        }
                    }
                }
                t = term_next[ti];
            }
            i += 1;
        }
        for (i, t) in texts.iter().enumerate() {
            if !t.is_empty() {
                self.str_cache.insert(t.clone(), res[i].clone());
            }
        }
        progress.finish(size as u64, &format!("texts: {}", texts.len()));
    }

    fn build_data_refs(&mut self, data_lo: u64, data_hi: u64, progress: &mut Progress) {
        self.data_refs.clear();
        let img = &self.img;
        let from = (self.code_lo as usize).min(img.len());
        let to = (self.code_hi as usize).min(img.len());
        if to < 4 || from >= to {
            return;
        }
        let total = (to - from) as u64;
        let last = to - 4;
        let threads = scan_threads();
        let chunk = ((last - from) / threads) + 1;
        let mut parts: Vec<HashMap<u64, Vec<u64>>> = Vec::new();
        let mut done = 0u64;
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for t in 0..threads {
                let start = from + t * chunk;
                if start > last {
                    break;
                }
                let end = (start + chunk).min(last + 1);
                handles.push(s.spawn(move || {
                    let mut refs: HashMap<u64, Vec<u64>> = HashMap::new();
                    let mut i = start;
                    while i < end {
                        let disp = i32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]);
                        let target = (i as i64 + 4 + disp as i64) as u64;
                        if target >= data_lo && target < data_hi {
                            let mut back = 3usize;
                            while back <= 10 && back <= i {
                                let cand = (i - back) as u64;
                                if let Some(ins) = decode_at(img, cand) {
                                    if cand as usize + ins.len() != i + 4 {
                                        back += 1;
                                        continue;
                                    }
                                    let rip = get_displacement(&ins)
                                        .map(|(_, b)| b == Register::RIP)
                                        .unwrap_or(false);
                                    if rip {
                                        refs.entry(target).or_default().push(cand);
                                    }
                                    break;
                                }
                                back += 1;
                            }
                        }
                        i += 1;
                    }
                    (refs, end - start)
                }));
            }
            for h in handles {
                if let Ok((m, n)) = h.join() {
                    done += n as u64;
                    progress.tick(done, &format!("targets: {}", m.len()));
                    parts.push(m);
                }
            }
        });
        let mut refs: HashMap<u64, Vec<u64>> = HashMap::new();
        for p in parts {
            for (k, mut v) in p {
                refs.entry(k).or_default().append(&mut v);
            }
        }
        self.data_refs = refs;
        progress.finish(
            total,
            &format!("targets: {}", self.data_refs.len()),
        );
    }

    fn build_anchored(&mut self, rdata_lo: u64, rdata_hi: u64, progress: &mut Progress) {
        self.anchored.clear();
        let img = &self.img;
        let from = (self.code_lo as usize).min(img.len());
        let to = (self.code_hi as usize).min(img.len());
        if to < 8 || from >= to {
            return;
        }
        let total = (to - from) as u64;
        let last = to - 4;
        let threads = scan_threads();
        let chunk = ((last - from) / threads) + 1;
        let mut parts: Vec<HashMap<u64, Vec<u64>>> = Vec::new();
        let mut done = 0u64;
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for t in 0..threads {
                let start = from + t * chunk;
                if start > last {
                    break;
                }
                let end = (start + chunk).min(last + 1);
                handles.push(s.spawn(move || {
                    let mut anchored: HashMap<u64, Vec<u64>> = HashMap::new();
                    let mut i = start;
                    while i < end {
                        let disp = i32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]);
                        let anchor_rva = (i as i64 + 4 + disp as i64) as u64;
                        if anchor_rva < rdata_lo || anchor_rva >= rdata_hi {
                            i += 1;
                            continue;
                        }
                        let mut insn = 0u64;
                        let mut back = 3usize;
                        while back <= 10 && back <= i {
                            let cand = (i - back) as u64;
                            if let Some(ins) = decode_at(img, cand) {
                                if cand as usize + ins.len() == i + 4 {
                                    let rip = get_displacement(&ins)
                                        .map(|(_, b)| b == Register::RIP)
                                        .unwrap_or(false);
                                    if rip {
                                        insn = cand;
                                        break;
                                    }
                                }
                            }
                            back += 1;
                        }
                        if insn != 0 {
                            let mut cur = insn + instruction_length(img, insn) as u64;
                            for _ in 0..12 {
                                let len = instruction_length(img, cur) as u64;
                                if len == 0 {
                                    break;
                                }
                                if let Some(imm) = get_data(img, cur) {
                                    if imm != 0 {
                                        let minus = (anchor_rva as i64 - imm) as u64;
                                        if minus >= rdata_lo && minus < rdata_hi {
                                            anchored.entry(minus).or_default().push(insn);
                                        }
                                        let plus = (anchor_rva as i64 + imm) as u64;
                                        if plus >= rdata_lo && plus < rdata_hi {
                                            anchored.entry(plus).or_default().push(insn);
                                        }
                                    }
                                }
                                cur += len;
                            }
                        }
                        i += 1;
                    }
                    (anchored, end - start)
                }));
            }
            for h in handles {
                if let Ok((m, n)) = h.join() {
                    done += n as u64;
                    progress.tick(done, &format!("strings: {}", m.len()));
                    parts.push(m);
                }
            }
        });
        let mut anchored: HashMap<u64, Vec<u64>> = HashMap::new();
        for p in parts {
            for (k, mut v) in p {
                anchored.entry(k).or_default().append(&mut v);
            }
        }
        self.anchored = anchored;
        progress.finish(
            total,
            &format!("strings: {}", self.anchored.len()),
        );
    }
}

fn scan_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16)
}

fn resolve_offsets(d: &Dumper, rows: &[(&str, Mode)]) -> Vec<Resolved> {
    let mut out = Vec::with_capacity(rows.len());
    for &(text, mode) in rows {
        let mut r = Resolved::default();
        let str_rvas = d.find_string_rvas(text);
        if str_rvas.is_empty() {
            out.push(r);
            continue;
        }
        let mut refs: Vec<u64> = Vec::new();
        for &cand in &str_rvas {
            if let Some(got) = d.data_refs.get(&cand) {
                if !got.is_empty() {
                    refs = got.clone();
                    break;
                }
            }
        }
        if refs.is_empty() {
            for &cand in &str_rvas {
                if let Some(got) = d.anchored.get(&cand) {
                    if !got.is_empty() {
                        refs = got.clone();
                        break;
                    }
                }
            }
        }
        r.refs = refs.len() as i32;
        if refs.is_empty() {
            out.push(r);
            continue;
        }

        let mut encl: BTreeSet<u64> = BTreeSet::new();
        let mut callee: BTreeSet<u64> = BTreeSet::new();
        let mut biggest = 0u64;
        let mut biggest_size = 0u64;
        let mut biggest_ties = 0usize;

        for &rf in &refs {
            let e = d.function_start(rf, 0x3000);
            if e != 0 {
                encl.insert(e);
                if mode == Mode::Largest {
                    let sz = d.function_size(e, 0x60000);
                    if sz > biggest_size {
                        biggest_size = sz;
                        biggest = e;
                        biggest_ties = 0;
                    } else if sz == biggest_size && e != biggest {
                        biggest_ties += 1;
                    }
                }
            }
            let site = d.find_next_call(rf, 0x80);
            if site != 0 {
                let c = d.call_target(site);
                if c != 0 {
                    callee.insert(c);
                }
            }
        }

        if mode == Mode::Largest && biggest != 0 {
            r.rva = biggest;
            r.distinct = 1;
            r.confirmed = biggest_ties == 0 && r.refs > 0;
            out.push(r);
            continue;
        }
        let hits = if mode == Mode::CallAfter {
            &callee
        } else {
            &encl
        };
        r.distinct = hits.len() as i32;
        if let Some(&first) = hits.iter().next() {
            r.rva = first;
        }
        r.confirmed = r.distinct == 1 && r.refs > 0;
        out.push(r);
    }
    out
}

fn nth_site(d: &Dumper, fn_rva: u64, kind: ChainKind, want: u32) -> Option<u64> {
    let (b, e) = match d.function_range(fn_rva) {
        Some(x) => x,
        None => {
            let b = fn_rva;
            let e = fn_rva + d.function_size(fn_rva, 0x60000);
            (b, e)
        }
    };
    if e <= b {
        return None;
    }
    let mut idx = 0u32;
    let mut cur = b;
    while cur < e {
        let ins = match decode_at(&d.img, cur) {
            Some(i) => i,
            None => {
                cur += 1;
                continue;
            }
        };
        match kind {
            ChainKind::Call => {
                if ins.mnemonic() == Mnemonic::Call {
                    let t = d.call_target(cur);
                    if t != 0 {
                        if idx == want {
                            return Some(t);
                        }
                        idx += 1;
                    }
                }
            }
            ChainKind::Ref => {
                let mut has = false;
                let mut tgt = 0u64;
                for k in 0..ins.op_count() {
                    if ins.op_kind(k) == OpKind::Memory && ins.memory_base() == Register::RIP {
                        has = true;
                        tgt = ins.memory_displacement64();
                        break;
                    }
                }
                if has {
                    if idx == want {
                        return Some(tgt);
                    }
                    idx += 1;
                }
            }
        }
        let len = ins.len();
        cur += if len > 0 { len as u64 } else { 1 };
    }
    None
}

fn walk_path(d: &Dumper, fn_rva: u64, r: &ChainRow) -> u64 {
    let mut cur = fn_rva;
    for i in 0..r.count as usize {
        let s = &K_CHAIN_STEPS[r.first as usize + i];
        match nth_site(d, cur, s.kind, s.k) {
            Some(next) if next != 0 && next < d.img.len() as u64 => cur = next,
            _ => return 0,
        }
    }
    cur
}

struct MultiPat {
    next: Vec<[i32; 256]>,
    fail: Vec<i32>,
    term: Vec<i32>,
    term_next: Vec<i32>,
    len: Vec<usize>,
    first: Vec<i64>,
    count: Vec<u16>,
}

impl MultiPat {
    fn with_capacity(total_len: usize, npat: usize) -> Self {
        let mut next = Vec::with_capacity(total_len + 1);
        next.push([-1i32; 256]);
        let mut fail = Vec::with_capacity(total_len + 1);
        fail.push(0);
        let mut term = Vec::with_capacity(total_len + 1);
        term.push(-1);
        MultiPat {
            next,
            fail,
            term,
            term_next: vec![-1; npat],
            len: vec![0; npat],
            first: vec![-1; npat],
            count: vec![0; npat],
        }
    }

    fn add(&mut self, id: usize, p: &[u8]) {
        self.len[id] = p.len();
        if p.is_empty() {
            return;
        }
        let mut v = 0i32;
        for &c in p {
            let ci = c as usize;
            let mut u = self.next[v as usize][ci];
            if u < 0 {
                u = self.next.len() as i32;
                self.next[v as usize][ci] = u;
                self.next.push([-1i32; 256]);
                self.fail.push(0);
                self.term.push(-1);
            }
            v = u;
        }
        self.term_next[id] = self.term[v as usize];
        self.term[v as usize] = id as i32;
    }

    fn build(&mut self) {
        let mut order: Vec<i32> = Vec::with_capacity(self.next.len());
        for c in 0..256 {
            let u = self.next[0][c];
            if u < 0 {
                self.next[0][c] = 0;
            } else {
                self.fail[u as usize] = 0;
                order.push(u);
            }
        }
        let mut oi = 0usize;
        while oi < order.len() {
            let v = order[oi] as usize;
            for c in 0..256 {
                let u = self.next[v][c];
                if u < 0 {
                    self.next[v][c] = self.next[self.fail[v] as usize][c];
                } else {
                    self.fail[u as usize] = self.next[self.fail[v] as usize][c];
                    order.push(u);
                }
            }
            oi += 1;
        }
    }

    fn scan(&mut self, img: &[u8], progress: &mut Progress) {
        let total = img.len() as u64;
        let npat = self.len.len();
        let maxlen = self.len.iter().copied().max().unwrap_or(0);
        if img.is_empty() || npat == 0 || maxlen == 0 {
            progress.finish(total, "found: 0");
            return;
        }
        let threads = scan_threads();
        let chunk = (img.len() / threads) + 1;
        let next = &self.next;
        let term = &self.term;
        let term_next = &self.term_next;
        let len = &self.len;
        let mut parts: Vec<(Vec<i64>, Vec<u16>)> = Vec::new();
        let mut done = 0usize;
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for t in 0..threads {
                let start = t * chunk;
                if start >= img.len() {
                    break;
                }
                let end = (start + chunk).min(img.len());
                handles.push(s.spawn(move || {
                    let mut local = vec![-1i64; npat];
                    let mut counts = vec![0u16; npat];
                    let scan_start = start.saturating_sub(maxlen - 1);
                    let mut state = 0i32;
                    for i in scan_start..end {
                        state = next[state as usize][img[i] as usize];
                        let mut t = term[state as usize];
                        while t >= 0 {
                            let ti = t as usize;
                            let l = len[ti];
                            if i + 1 >= l {
                                let pos = i + 1 - l;
                                if pos >= start {
                                    if local[ti] < 0 {
                                        local[ti] = pos as i64;
                                    }
                                    counts[ti] = counts[ti].saturating_add(1).min(2);
                                }
                            }
                            t = term_next[ti];
                        }
                    }
                    (local, counts, end - start)
                }));
            }
            for h in handles {
                if let Ok((v, c, n)) = h.join() {
                    done += n;
                    progress.tick(done as u64, &format!("found: {}", parts.len()));
                    parts.push((v, c));
                }
            }
        });
        let mut first = vec![-1i64; npat];
        let mut count = vec![0u16; npat];
        for (p, c) in parts {
            for i in 0..npat {
                if p[i] >= 0 && (first[i] < 0 || p[i] < first[i]) {
                    first[i] = p[i];
                }
                count[i] = count[i].saturating_add(c[i]).min(2);
            }
        }
        self.first = first;
        self.count = count;
        let found = self.first.iter().filter(|&&p| p >= 0).count();
        progress.finish(total, &format!("found: {}", found));
    }
}

fn find_sorted_table(img: &[u8], rdata_lo: u64, rdata_hi: u64, code_hi: u64) -> Option<(u64, usize)> {
    let lo = rdata_lo as usize;
    let hi = (rdata_hi as usize).min(img.len());
    if hi <= lo {
        return None;
    }
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    for r in 0..5usize {
        let mut off = lo + r;
        let mut cur_start = 0usize;
        let mut cur_len = 0usize;
        let mut prev = 0u32;
        while off + 4 <= hi {
            let v = u32::from_le_bytes([img[off], img[off + 1], img[off + 2], img[off + 3]]);
            let valid = v >= 0x1000 && (v as u64) < code_hi;
            if valid {
                if cur_len > 0 && v > prev {
                    cur_len += 1;
                } else {
                    cur_start = off;
                    cur_len = 1;
                }
                prev = v;
                if cur_len > best_len {
                    best_len = cur_len;
                    best_start = cur_start;
                }
            } else {
                cur_len = 0;
            }
            off += 5;
        }
    }
    if best_len >= 1000 {
        Some((best_start as u64, best_len))
    } else {
        None
    }
}

struct MaskScan {
    r_val: Vec<Option<u64>>,
    r_hit: Vec<u16>,
    r_conf: Vec<bool>,
    l_val: Vec<Option<u64>>,
    l_hit: Vec<u16>,
    l_conf: Vec<bool>,
}

fn scan_masked(d: &Dumper, progress: &mut Progress) -> MaskScan {
    let img = &d.img;
    let nr = K_SIG_ROWS.len();
    let nl = K_LAY_SIG_ROWS.len();
    let n = nr + nl;
    let mut next: Vec<[i32; 256]> = Vec::new();
    next.push([-1i32; 256]);
    let mut fail: Vec<i32> = vec![0];
    let mut term: Vec<i32> = vec![-1];
    let mut term_next: Vec<i32> = vec![-1; n];
    let mut aoff = vec![0usize; n];
    let mut alen = vec![0usize; n];
    for id in 0..n {
        let row = if id < nr { &K_SIG_ROWS[id] } else { &K_LAY_SIG_ROWS[id - nr] };
        let ao = row.anchor_off as usize;
        let al = row.anchor_len as usize;
        aoff[id] = ao;
        alen[id] = al;
        let anchor = &K_SIG_BYTES[row.off as usize + ao..row.off as usize + ao + al];
        let mut v = 0i32;
        for &c in anchor {
            let ci = c as usize;
            let mut u = next[v as usize][ci];
            if u < 0 {
                u = next.len() as i32;
                next[v as usize][ci] = u;
                next.push([-1i32; 256]);
                fail.push(0);
                term.push(-1);
            }
            v = u;
        }
        term_next[id] = term[v as usize];
        term[v as usize] = id as i32;
    }
    let mut order: Vec<i32> = Vec::new();
    for c in 0..256 {
        let u = next[0][c];
        if u < 0 {
            next[0][c] = 0;
        } else {
            fail[u as usize] = 0;
            order.push(u);
        }
    }
    let mut oi = 0usize;
    while oi < order.len() {
        let v = order[oi] as usize;
        for c in 0..256 {
            let u = next[v][c];
            if u < 0 {
                next[v][c] = next[fail[v] as usize][c];
            } else {
                fail[u as usize] = next[fail[v] as usize][c];
                order.push(u);
            }
        }
        oi += 1;
    }

    let max_al = alen.iter().copied().max().unwrap_or(0);
    let threads = scan_threads();
    let chunk = (img.len() / threads) + 1;
    let mut parts: Vec<MaskPart> = Vec::new();
    let mut done_bytes = 0usize;
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for t in 0..threads {
            let start = t * chunk;
            if start >= img.len() {
                break;
            }
            let end = (start + chunk).min(img.len());
            let next = &next;
            let term = &term;
            let term_next = &term_next;
            let aoff = &aoff;
            let alen = &alen;
            handles.push(s.spawn(move || {
                let mut part = MaskPart {
                    r_val: vec![None; nr],
                    r_hit: vec![0u16; nr],
                    r_conf: vec![false; nr],
                    l_val: vec![None; nl],
                    l_hit: vec![0u16; nl],
                    l_conf: vec![false; nl],
                };
                let scan_start = start.saturating_sub(max_al.saturating_sub(1));
                let mut state = 0i32;
                for i in scan_start..end {
                    state = next[state as usize][img[i] as usize];
                    let mut t = term[state as usize];
                    while t >= 0 {
                        let ti = t as usize;
                        let is_r = ti < nr;
                        let idx = if is_r { ti } else { ti - nr };
                        let row = if is_r { &K_SIG_ROWS[idx] } else { &K_LAY_SIG_ROWS[idx] };
                        let al = alen[ti];
                        let ao = aoff[ti];
                        let endp = i + 1;
                        if endp >= al {
                            let apos = endp - al;
                            if apos >= ao && apos >= start {
                                let cand = apos - ao;
                                let off = row.off as usize;
                                let len = row.len as usize;
                                let ce = cand + len;
                                if ce <= img.len() {
                                    let mut ok = true;
                                    let seg = &img[cand..ce];
                                    let bytes = &K_SIG_BYTES[off..off + len];
                                    let mask = &K_SIG_MASK[off..off + len];
                                    for j in 0..len {
                                        if mask[j] == 1 && seg[j] != bytes[j] {
                                            ok = false;
                                            break;
                                        }
                                    }
                                    if ok {
                                        if let Some(val) = eval_sig(d, cand, row) {
                                            let (vals, hits, conf) = if is_r {
                                                (&mut part.r_val, &mut part.r_hit, &mut part.r_conf)
                                            } else {
                                                (&mut part.l_val, &mut part.l_hit, &mut part.l_conf)
                                            };
                                            if !conf[idx] {
                                                if hits[idx] == 0 {
                                                    vals[idx] = Some(val);
                                                } else if vals[idx] != Some(val) {
                                                    conf[idx] = true;
                                                    vals[idx] = None;
                                                }
                                            }
                                            hits[idx] = hits[idx].saturating_add(1);
                                        }
                                    }
                                }
                            }
                        }
                        t = term_next[ti];
                    }
                }
                (part, end - start)
            }));
        }
        for h in handles {
            if let Ok((p, nbytes)) = h.join() {
                done_bytes += nbytes;
                progress.tick(done_bytes as u64, &format!("matched: {}", parts.len()));
                parts.push(p);
            }
        }
    });
    let mut r_val: Vec<Option<u64>> = vec![None; nr];
    let mut r_hit = vec![0u16; nr];
    let mut r_conf = vec![false; nr];
    let mut l_val: Vec<Option<u64>> = vec![None; nl];
    let mut l_hit = vec![0u16; nl];
    let mut l_conf = vec![false; nl];
    for p in &parts {
        for i in 0..nr {
            r_hit[i] = r_hit[i].saturating_add(p.r_hit[i]);
            if p.r_conf[i] {
                r_conf[i] = true;
            }
            if let Some(v) = p.r_val[i] {
                match r_val[i] {
                    None => r_val[i] = Some(v),
                    Some(prev) if prev != v => r_conf[i] = true,
                    _ => {}
                }
            }
        }
        for i in 0..nl {
            l_hit[i] = l_hit[i].saturating_add(p.l_hit[i]);
            if p.l_conf[i] {
                l_conf[i] = true;
            }
            if let Some(v) = p.l_val[i] {
                match l_val[i] {
                    None => l_val[i] = Some(v),
                    Some(prev) if prev != v => l_conf[i] = true,
                    _ => {}
                }
            }
        }
    }
    for i in 0..nr {
        if r_conf[i] {
            r_val[i] = None;
        }
    }
    for i in 0..nl {
        if l_conf[i] {
            l_val[i] = None;
        }
    }
    let done = r_val
        .iter()
        .zip(r_conf.iter())
        .filter(|(v, c)| v.is_some() && !**c)
        .count()
        + l_val
            .iter()
            .zip(l_conf.iter())
            .filter(|(v, c)| v.is_some() && !**c)
            .count();
    progress.finish(img.len() as u64, &format!("resolved: {}/{}", done, n));
    MaskScan { r_val, r_hit, r_conf, l_val, l_hit, l_conf }
}

struct MaskPart {
    r_val: Vec<Option<u64>>,
    r_hit: Vec<u16>,
    r_conf: Vec<bool>,
    l_val: Vec<Option<u64>>,
    l_hit: Vec<u16>,
    l_conf: Vec<bool>,
}

fn eval_sig(d: &Dumper, cand: usize, row: &SigRow) -> Option<u64> {
    let img = &d.img;
    let eff = cand as i64 + row.delta as i64;
    if eff < 0 {
        return None;
    }
    let addr = eff as u64;
    if addr as usize >= img.len() {
        return None;
    }
    match row.kind {
        0 => Some(addr),
        1 => {
            let ins = decode_at(img, addr)?;
            for k in 0..ins.op_count() {
                if ins.op_kind(k) == OpKind::Memory && ins.memory_base() == Register::RIP {
                    let t = (ins.memory_displacement64() as i64) + row.bias as i64;
                    if t >= 0 && (t as u64) < img.len() as u64 {
                        return Some(t as u64);
                    }
                }
            }
            None
        }
        2 => {
            let ins = decode_at(img, addr)?;
            for k in 0..ins.op_count() {
                if ins.op_kind(k) == OpKind::Memory && ins.memory_base() != Register::RIP {
                    return Some(ins.memory_displacement64());
                }
            }
            None
        }
        3 => {
            let ins = decode_at(img, addr)?;
            for k in 0..ins.op_count() {
                if let Ok(v) = ins.try_immediate(k) {
                    return Some(v);
                }
            }
            None
        }
        4 => match d.function_range(addr) {
            Some((b, _)) if b != 0 => Some(b),
            _ => None,
        },
        _ => None,
    }
}

fn find_rtti_locator(img: &[u8], name: &[u8]) -> Option<u64> {
    for name_pos in memchr::memmem::find_iter(img, name) {
        if name_pos < 16 {
            continue;
        }
        let td_rva = (name_pos - 16) as u32;
        let pat = td_rva.to_le_bytes();
        for pos in memchr::memmem::find_iter(img, &pat) {
            if pos < 12 || pos + 12 > img.len() {
                continue;
            }
            let loc = pos - 12;
            if loc + 24 > img.len() {
                continue;
            }
            if rd32(img, loc) == 1
                && rd32(img, loc + 4) == 0
                && rd32(img, loc + 8) == 0
                && rd32(img, loc + 20) as usize == loc
            {
                return Some(loc as u64);
            }
        }
    }
    None
}

fn rd16(b: &[u8], off: usize) -> u16 {
    if off + 2 <= b.len() {
        u16::from_le_bytes([b[off], b[off + 1]])
    } else {
        0
    }
}
fn rd32(b: &[u8], off: usize) -> u32 {
    if off + 4 <= b.len() {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    } else {
        0
    }
}

fn rd64(b: &[u8], off: usize) -> u64 {
    if off + 8 <= b.len() {
        u64::from_le_bytes([
            b[off],
            b[off + 1],
            b[off + 2],
            b[off + 3],
            b[off + 4],
            b[off + 5],
            b[off + 6],
            b[off + 7],
        ])
    } else {
        0
    }
}

fn pe_image_base(b: &[u8]) -> u64 {
    if rd16(b, 0) == 0x5A4D {
        let pe_off = rd32(b, 0x3C) as usize;
        if pe_off + 24 + 32 <= b.len() && rd32(b, pe_off) == 0x0000_4550 {
            return rd64(b, pe_off + 24 + 24);
        }
    }
    0x1_4000_0000
}

fn valid_flag_name(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let c0 = s[0];
    if !(c0.is_ascii_alphabetic() || c0 == b'_') {
        return false;
    }
    s[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

fn load_image(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    if file.len() >= 64 && rd16(&file, 0) == 0x5A4D {
        let pe_off = rd32(&file, 0x3C) as usize;
        if pe_off + 24 <= file.len() && rd32(&file, pe_off) == 0x0000_4550 {
            let section_count = rd16(&file, pe_off + 6) as usize;
            let optional_size = rd16(&file, pe_off + 20) as usize;
            let optional = pe_off + 24;
            let section_table = optional + optional_size;
            if section_count > 0
                && section_count <= 96
                && optional_size >= 64
                && section_table + section_count * 40 <= file.len()
            {
                let size_of_image = rd32(&file, optional + 56) as usize;
                let size_of_headers = rd32(&file, optional + 60) as usize;
                let mut raw_layout = false;
                for i in 0..section_count {
                    let e = section_table + i * 40;
                    let va = rd32(&file, e + 12) as usize;
                    let raw = rd32(&file, e + 20) as usize;
                    let raw_size = rd32(&file, e + 16) as usize;
                    if raw_size != 0 && raw != 0 && raw != va {
                        raw_layout = true;
                        break;
                    }
                }
                if raw_layout && size_of_image >= size_of_headers && size_of_image <= 0x8000_0000 {
                    let mut img = vec![0u8; size_of_image];
                    let header_bytes = size_of_headers.min(file.len()).min(img.len());
                    img[..header_bytes].copy_from_slice(&file[..header_bytes]);
                    for i in 0..section_count {
                        let e = section_table + i * 40;
                        let va = rd32(&file, e + 12) as usize;
                        let raw = rd32(&file, e + 20) as usize;
                        let raw_size = rd32(&file, e + 16) as usize;
                        if raw_size == 0
                            || raw + raw_size > file.len()
                            || va >= img.len()
                        {
                            continue;
                        }
                        let copy_size = raw_size.min(img.len() - va);
                        img[va..va + copy_size].copy_from_slice(&file[raw..raw + copy_size]);
                    }
                    return Ok(img);
                }
            }
        }
    }
    Ok(file)
}

struct Bounds {
    text_lo: u64,
    text_hi: u64,
    rdata_lo: u64,
    rdata_hi: u64,
    data_lo: u64,
    data_hi: u64,
    pdata_lo: u64,
    pdata_hi: u64,
}

fn parse_section_bounds(b: &[u8]) -> Option<Bounds> {
    if rd16(b, 0) != 0x5A4D {
        return None;
    }
    let pe_off = rd32(b, 0x3C) as usize;
    if rd32(b, pe_off) != 0x0000_4550 {
        return None;
    }
    let section_count = rd16(b, pe_off + 6) as usize;
    let optional_size = rd16(b, pe_off + 20) as usize;
    let section_table = pe_off + 24 + optional_size;
    if section_count == 0 || section_count > 96 {
        return None;
    }
    let mut out = Bounds {
        text_lo: 0,
        text_hi: 0,
        rdata_lo: 0,
        rdata_hi: 0,
        data_lo: 0,
        data_hi: 0,
        pdata_lo: 0,
        pdata_hi: 0,
    };
    for i in 0..section_count {
        let e = section_table + i * 40;
        if e + 40 > b.len() {
            break;
        }
        let mut name_bytes = [0u8; 8];
        name_bytes.copy_from_slice(&b[e..e + 8]);
        let name_len = name_bytes.iter().position(|&c| c == 0).unwrap_or(8);
        let name = &name_bytes[..name_len];
        let virtual_size = rd32(b, e + 8) as u64;
        let va = rd32(b, e + 12) as u64;
        let raw_size = rd32(b, e + 16) as u64;
        if name == b".text" {
            out.text_lo = va;
            out.text_hi = va + virtual_size;
        } else if name == b".rdata" {
            out.rdata_lo = va;
            out.rdata_hi = va + virtual_size;
        } else if name == b".data" {
            out.data_lo = va;
            out.data_hi = va + if virtual_size != 0 { virtual_size } else { raw_size };
        } else if name == b".pdata" {
            out.pdata_lo = va;
            out.pdata_hi = va + if raw_size != 0 { raw_size } else { virtual_size };
        }
    }
    if out.pdata_lo == 0 {
        let optional = pe_off + 24;
        if optional + 240 <= b.len() {
            let num_rva = rd32(b, optional + 108);
            if num_rva > 3 {
                let dir = optional + 112 + 3 * 8;
                let addr = rd32(b, dir) as u64;
                let size = rd32(b, dir + 4) as u64;
                if addr != 0 && size != 0 && size <= 0x0400_0000 {
                    out.pdata_lo = addr;
                    out.pdata_hi = addr + size;
                }
            }
        }
    }
    if out.text_lo != 0 && out.text_hi > out.text_lo {
        Some(out)
    } else {
        None
    }
}

fn build_function_table(img: &[u8], pdata_lo: u64, pdata_hi: u64, code_lo: u64, code_hi: u64) -> Vec<(u64, u64)> {
    if pdata_hi <= pdata_lo {
        return Vec::new();
    }
    let lo = pdata_lo as usize;
    let hi = (pdata_hi as usize).min(img.len());
    if hi <= lo || hi - lo < 12 {
        return Vec::new();
    }
    let size = (hi - lo) - ((hi - lo) % 12);
    let mut entries: Vec<(u64, u64)> = Vec::new();
    let mut off = 0usize;
    while off + 12 <= size {
        let p = lo + off;
        let begin = rd32(img, p) as u64;
        let end = rd32(img, p + 4) as u64;
        off += 12;
        if begin == 0 || end <= begin {
            continue;
        }
        if code_hi > code_lo && (begin < code_lo || begin >= code_hi || end > code_hi) {
            continue;
        }
        entries.push((begin, end));
    }
    entries.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
    for (b, e) in entries {
        if let Some(last) = merged.last_mut() {
            if last.0 == b {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((b, e));
    }
    merged
}

fn hex_run_16(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let st = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - st >= 16 {
                return Some(s[st..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

fn version_tag(exe_path: &Path) -> String {
    if let Some(name) = exe_path.file_name().and_then(|s| s.to_str()) {
        if let Some(t) = hex_run_16(name) {
            return t;
        }
    }
    if let Some(parent) = exe_path.parent() {
        if let Some(name) = parent.file_name().and_then(|s| s.to_str()) {
            let stripped = name.strip_prefix("version-").unwrap_or(name);
            if let Some(t) = hex_run_16(stripped) {
                return t;
            }
        }
    }
    "unknown".to_string()
}

// Finds the newest decrypted client image when no path is given: checks the
// current directory, the dumper's own folder, Downloads and Desktop for an
// .exe whose name mentions "decrypted" (or a large RobloxPlayerBeta*.exe).
fn find_newest_decrypted() -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            dirs.push(p.to_path_buf());
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(profile);
        dirs.push(base.join("Downloads"));
        dirs.push(base.join("Desktop"));
    }
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for dir in dirs {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = match path.file_name().and_then(|s| s.to_str()) {
                Some(n) => n.to_ascii_lowercase(),
                None => continue,
            };
            if !name.ends_with(".exe") {
                continue;
            }
            let looks_decrypted = name.contains("decrypted");
            let looks_client = name.starts_with("robloxplayerbeta") && !name.contains("installer");
            if !looks_decrypted && !looks_client {
                continue;
            }
            let meta = match fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.len() < 32 * 1024 * 1024 {
                continue;
            }
            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            if best.as_ref().map(|(t, _)| modified > *t).unwrap_or(true) {
                best = Some((modified, path));
            }
        }
    }
    best.map(|(_, p)| p)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum STag {
    None,
    Base,
    Stored,
    Addr,
    PtrAddr,
    BaseMinusS,
    IdxMinusS,
    AddrMinusV,
    AddrPlusV,
    AddrXorV,
}

fn gpr_idx(r: Register) -> i32 {
    let n = r as u32;
    match n {
        1..=4 => (n - 1) as i32,
        5..=20 => (n - 5) as i32,
        21..=36 => (n - 21) as i32,
        37..=52 => (n - 37) as i32,
        53..=68 => (n - 53) as i32,
        _ => -1,
    }
}

fn tag_of(tags: &[STag; 16], r: Register) -> STag {
    let i = gpr_idx(r);
    if i >= 0 {
        tags[i as usize]
    } else {
        STag::None
    }
}

fn set_tag(tags: &mut [STag; 16], r: Register, t: STag) {
    let i = gpr_idx(r);
    if i >= 0 {
        tags[i as usize] = t;
    }
}

fn enc_operand(tags: &[STag; 16], ins: &Instruction, k: u32, d: i64) -> (u8, STag, i64) {
    let kind = ins.op_kind(k);
    if kind == OpKind::Register {
        return (0, tag_of(tags, ins.op_register(k)), 0);
    }
    if kind == OpKind::Memory {
        let base = ins.memory_base();
        let index = ins.memory_index();
        let disp = ins.memory_displacement64() as i32 as i64;
        if base == Register::RIP {
            return (1, STag::None, 0);
        }
        let bt = if base != Register::None { tag_of(tags, base) } else { STag::None };
        let it = if index != Register::None { tag_of(tags, index) } else { STag::None };
        if disp == d && (it == STag::IdxMinusS || bt == STag::IdxMinusS) {
            return (2, STag::IdxMinusS, 0);
        }
        if disp == d && base != Register::None {
            return (1, STag::Stored, 0);
        }
        if disp == 0 && matches!(bt, STag::Addr | STag::PtrAddr) && index == Register::None {
            return (1, STag::Stored, 0);
        }
        return (1, STag::None, 0);
    }
    if let Ok(v) = ins.try_immediate(k) {
        return (3, STag::None, v as i64);
    }
    (4, STag::None, 0)
}

fn enc_mark_base(tags: &mut [STag; 16], ins: &Instruction, k: u32, d: i64) {
    if ins.op_kind(k) != OpKind::Memory {
        return;
    }
    let base = ins.memory_base();
    if base == Register::None || base == Register::RIP {
        return;
    }
    let disp = ins.memory_displacement64() as i32 as i64;
    if disp == d && tag_of(tags, base) == STag::None {
        set_tag(tags, base, STag::Base);
    }
}

fn classify_enc(insns: &[Instruction], d: i64) -> Vec<u8> {
    let mut tags = [STag::None; 16];
    let mut modes: Vec<u8> = Vec::new();
    for ins in insns {
        let m = ins.mnemonic();
        let oc = ins.op_count();
        if m == Mnemonic::Lea
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Memory
        {
            let dst = ins.op_register(0);
            let base = ins.memory_base();
            let index = ins.memory_index();
            let disp = ins.memory_displacement64() as i32 as i64;
            if base == Register::RIP {
                set_tag(&mut tags, dst, STag::None);
                continue;
            }
            let bi = if base != Register::None { gpr_idx(base) } else { -1 };
            let ii = if index != Register::None { gpr_idx(index) } else { -1 };
            let bt = if bi >= 0 { tags[bi as usize] } else { STag::None };
            let it = if ii >= 0 { tags[ii as usize] } else { STag::None };
            if base != Register::None && disp == d && ii < 0 {
                if bi >= 0 && tags[bi as usize] == STag::None {
                    tags[bi as usize] = STag::Base;
                }
                set_tag(&mut tags, dst, STag::Addr);
            } else if matches!(bt, STag::Addr | STag::PtrAddr)
                || matches!(it, STag::Addr | STag::PtrAddr)
            {
                set_tag(&mut tags, dst, STag::AddrPlusV);
            } else {
                set_tag(&mut tags, dst, STag::None);
            }
            continue;
        }
        if matches!(
            m,
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd | Mnemonic::Movsx
        ) && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Memory
        {
            enc_mark_base(&mut tags, ins, 1, d);
            let (kind, t, _) = enc_operand(&tags, ins, 1, d);
            if kind == 2 {
                modes.push(2);
            }
            let dst = ins.op_register(0);
            set_tag(&mut tags, dst, if kind == 1 { t } else { STag::None });
            continue;
        }
        if m == Mnemonic::Mov
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Register
        {
            let dst = ins.op_register(0);
            let src = ins.op_register(1);
            if gpr_idx(dst) == gpr_idx(src) {
                set_tag(&mut tags, dst, STag::None);
            } else {
                let t = tag_of(&tags, src);
                set_tag(&mut tags, dst, t);
            }
            continue;
        }
        if m == Mnemonic::Mov
            && oc == 2
            && ins.op_kind(0) == OpKind::Memory
            && ins.op_kind(1) == OpKind::Register
        {
            let base = ins.memory_base();
            let index = ins.memory_index();
            let disp = ins.memory_displacement64() as i32 as i64;
            let st = tag_of(&tags, ins.op_register(1));
            if base != Register::None && base != Register::RIP {
                let bt = tag_of(&tags, base);
                let addr_is_field = disp == d
                    || (disp == 0
                        && index == Register::None
                        && matches!(bt, STag::Addr | STag::PtrAddr));
                if addr_is_field {
                    match st {
                        STag::AddrMinusV => modes.push(2),
                        STag::AddrPlusV => modes.push(1),
                        STag::AddrXorV => modes.push(3),
                        _ => {}
                    }
                }
            }
            continue;
        }
        if m == Mnemonic::Xor
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Register
            && gpr_idx(ins.op_register(0)) == gpr_idx(ins.op_register(1))
        {
            set_tag(&mut tags, ins.op_register(0), STag::None);
            continue;
        }
        if matches!(m, Mnemonic::Sub | Mnemonic::Add | Mnemonic::Xor)
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
        {
            let dst = ins.op_register(0);
            let dt = tag_of(&tags, dst);
            let (sk, st, imm) = enc_operand(&tags, ins, 1, d);
            if sk == 2 {
                modes.push(2);
                set_tag(&mut tags, dst, STag::None);
                continue;
            }
            if sk == 3 {
                if m == Mnemonic::Add && dt == STag::BaseMinusS && imm == d {
                    set_tag(&mut tags, dst, STag::AddrMinusV);
                    modes.push(2);
                } else if m == Mnemonic::Add && dt == STag::None && imm == d {
                    set_tag(&mut tags, dst, STag::PtrAddr);
                } else if dt != STag::None {
                    set_tag(&mut tags, dst, STag::None);
                }
                continue;
            }
            match m {
                Mnemonic::Sub => {
                    if dt == STag::Stored && matches!(st, STag::Addr | STag::PtrAddr) {
                        modes.push(1);
                        set_tag(&mut tags, dst, STag::None);
                    } else if matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::Stored {
                        modes.push(2);
                        set_tag(&mut tags, dst, STag::None);
                    } else if dt == STag::Base && st == STag::Stored {
                        set_tag(&mut tags, dst, STag::BaseMinusS);
                    } else if matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::None {
                        set_tag(&mut tags, dst, STag::AddrMinusV);
                    } else if matches!(
                        dt,
                        STag::None | STag::Base | STag::Stored | STag::Addr | STag::PtrAddr
                    ) && st == STag::Stored
                    {
                        if dt == STag::Base {
                            set_tag(&mut tags, dst, STag::BaseMinusS);
                        } else {
                            set_tag(&mut tags, dst, STag::IdxMinusS);
                            if dt == STag::Stored {
                                set_tag(&mut tags, dst, STag::None);
                            }
                        }
                    } else {
                        set_tag(&mut tags, dst, STag::None);
                    }
                }
                Mnemonic::Add => {
                    let da = matches!(dt, STag::Addr | STag::PtrAddr);
                    let sa = matches!(st, STag::Addr | STag::PtrAddr);
                    if (da || dt == STag::Stored) && (sa || st == STag::Stored) && dt != st {
                        if (da && st == STag::Stored) || (dt == STag::Stored && sa) {
                            modes.push(4);
                        }
                        set_tag(&mut tags, dst, STag::None);
                    } else if da && st == STag::None {
                        set_tag(&mut tags, dst, STag::AddrPlusV);
                    } else {
                        set_tag(&mut tags, dst, STag::None);
                    }
                }
                Mnemonic::Xor => {
                    if (matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::Stored)
                        || (dt == STag::Stored && matches!(st, STag::Addr | STag::PtrAddr))
                    {
                        modes.push(3);
                        set_tag(&mut tags, dst, STag::None);
                    } else if matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::None {
                        set_tag(&mut tags, dst, STag::AddrXorV);
                    } else {
                        set_tag(&mut tags, dst, STag::None);
                    }
                }
                _ => {}
            }
        }
    }
    modes
}

fn classify_enc_at(img: &[u8], site: u64, row: &EncRow) -> Option<u8> {
    let plen = row.len as usize;
    let s = usize::try_from(site).ok()?;
    if s + plen > img.len() {
        return None;
    }
    let mut insns: Vec<Instruction> = Vec::new();
    let mut dec = Decoder::with_ip(64, &img[s..s + plen], site, DecoderOptions::NONE);
    let mut used = 0usize;
    while used < plen {
        let ins = dec.decode();
        if ins.is_invalid() || ins.len() == 0 {
            return None;
        }
        used += ins.len() as usize;
        insns.push(ins);
        if insns.len() > 64 {
            return None;
        }
    }
    if used != plen {
        return None;
    }
    let di = *insns.get(row.d_insn as usize)?;
    let d: i64 = if row.d_kind == 0 {
        let mut dv = None;
        for k in 0..di.op_count() {
            if di.op_kind(k) == OpKind::Memory {
                dv = Some(di.memory_displacement64() as i32 as i64);
                break;
            }
        }
        dv?
    } else {
        let mut dv = None;
        for k in 0..di.op_count() {
            if let Ok(v) = di.try_immediate(k) {
                dv = Some(v as i32 as i64);
                break;
            }
        }
        dv?
    };
    classify_enc(&insns, d).into_iter().next()
}

fn decode_witness_disp(img: &[u8], off: usize) -> Option<u32> {
    let ins = decode_at(img, off as u64)?;
    for k in 0..ins.op_count() {
        if ins.op_kind(k) == OpKind::Memory {
            let base = ins.memory_base();
            if base != Register::None && base != Register::RIP {
                return Some((ins.memory_displacement64() & 0xFFFF_FFFF) as u32);
            }
        }
    }
    None
}

fn masked_eq(seg: &[u8], pat: &[u8], mask: &[u8]) -> bool {
    for i in 0..seg.len() {
        if mask[i] == 1 && seg[i] != pat[i] {
            return false;
        }
    }
    true
}

fn substitute_structs(
    locals: &[Option<i64>],
    enc_by_tok: &[Option<u8>],
) -> (String, usize, usize) {
    let tmpl = K_STRUCT_TMPL;
    let mut out = String::with_capacity(tmpl.len() + 1024);
    let mut i = 0usize;
    let mut fok = 0usize;
    let mut eok = 0usize;
    while i < tmpl.len() {
        let rest = &tmpl[i..];
        let bytes = rest.as_bytes();
        if bytes.len() >= 4
            && bytes[0] == b'@'
            && bytes[1] == b'@'
            && (bytes[2] == b'F' || bytes[2] == b'E')
        {
            let kind = bytes[2];
            let mut j = 3usize;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > 3
                && j + 1 < bytes.len()
                && bytes[j] == b'@'
                && bytes[j + 1] == b'@'
            {
                let id: usize = rest[3..j].parse().unwrap_or(usize::MAX);
                if kind == b'F' {
                    match locals.get(id).copied().flatten() {
                        Some(v) => {
                            out.push_str(&format!("// +0x{:X}", v));
                            fok += 1;
                        }
                        None => out.push_str("// +0x?"),
                    }
                } else {
                    match enc_by_tok.get(id).copied().flatten() {
                        Some(m) => {
                            out.push_str(&format!("vmval{}", m));
                            eok += 1;
                        }
                        None => out.push_str("vmval0"),
                    }
                }
                i += j + 2;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, fok, eok)
}

struct StructRes {
    body: String,
    fields_ok: usize,
    fields_total: usize,
    enc_ok: usize,
    enc_total: usize,
}

struct StructPart {
    wraw: Vec<Option<u32>>,
    wbad: Vec<bool>,
    esite: Vec<Option<u64>>,
    ebad: Vec<bool>,
}

fn resolve_structs(d: &Dumper, progress: &mut Progress) -> StructRes {
    let img = &d.img;
    let nw = K_WIT_ROWS.len();
    let ne = K_ENC_ROWS.len();
    let n = nw + ne;
    let mut next: Vec<[i32; 256]> = Vec::new();
    next.push([-1i32; 256]);
    let mut fail: Vec<i32> = vec![0];
    let mut term: Vec<i32> = vec![-1];
    let mut term_next: Vec<i32> = vec![-1; n];
    let mut aoff = vec![0usize; n];
    let mut alen = vec![0usize; n];
    for id in 0..n {
        let anchor: &[u8] = if id < nw {
            let r = &K_WIT_ROWS[id];
            if r.kind != 1 && r.kind != 2 {
                continue;
            }
            aoff[id] = r.ao as usize;
            alen[id] = r.al as usize;
            let o = r.off as usize + r.ao as usize;
            &K_WIT_BYTES[o..o + r.al as usize]
        } else {
            let r = &K_ENC_ROWS[id - nw];
            aoff[id] = r.ao as usize;
            alen[id] = r.al as usize;
            let o = r.off as usize + r.ao as usize;
            &K_ENC_BYTES[o..o + r.al as usize]
        };
        let mut v = 0i32;
        for &c in anchor {
            let ci = c as usize;
            let mut u = next[v as usize][ci];
            if u < 0 {
                u = next.len() as i32;
                next[v as usize][ci] = u;
                next.push([-1i32; 256]);
                fail.push(0);
                term.push(-1);
            }
            v = u;
        }
        term_next[id] = term[v as usize];
        term[v as usize] = id as i32;
    }
    let mut order: Vec<i32> = Vec::new();
    for c in 0..256 {
        let u = next[0][c];
        if u < 0 {
            next[0][c] = 0;
        } else {
            fail[u as usize] = 0;
            order.push(u);
        }
    }
    let mut oi = 0usize;
    while oi < order.len() {
        let v = order[oi] as usize;
        for c in 0..256 {
            let u = next[v][c];
            if u < 0 {
                next[v][c] = next[fail[v] as usize][c];
            } else {
                fail[u as usize] = next[fail[v] as usize][c];
                order.push(u);
            }
        }
        oi += 1;
    }

    let max_al = alen.iter().copied().max().unwrap_or(0);
    let threads = scan_threads();
    let chunk = (img.len() / threads) + 1;
    let mut parts: Vec<StructPart> = Vec::new();
    let mut done_bytes = 0usize;
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for t in 0..threads {
            let start = t * chunk;
            if start >= img.len() {
                break;
            }
            let end = (start + chunk).min(img.len());
            let next = &next;
            let term = &term;
            let term_next = &term_next;
            let aoff = &aoff;
            let alen = &alen;
            handles.push(s.spawn(move || {
                let mut part = StructPart {
                    wraw: vec![None; nw],
                    wbad: vec![false; nw],
                    esite: vec![None; ne],
                    ebad: vec![false; ne],
                };
                let scan_start = start.saturating_sub(max_al.saturating_sub(1));
                let mut state = 0i32;
                for i in scan_start..end {
                    state = next[state as usize][img[i] as usize];
                    let mut t = term[state as usize];
                    while t >= 0 {
                        let ti = t as usize;
                        let al = alen[ti];
                        let ao = aoff[ti];
                        let endp = i + 1;
                        if al > 0 && endp >= al {
                            let apos = endp - al;
                            if apos >= ao && apos >= start {
                                let cand = apos - ao;
                                if ti < nw {
                                    let r = &K_WIT_ROWS[ti];
                                    let plen = r.len as usize;
                                    if !part.wbad[ti] && cand + plen <= img.len() {
                                        let off = r.off as usize;
                                        if masked_eq(
                                            &img[cand..cand + plen],
                                            &K_WIT_BYTES[off..off + plen],
                                            &K_WIT_MASK[off..off + plen],
                                        ) {
                                            match decode_witness_disp(img, cand) {
                                                Some(v) => {
                                                    if let Some(prev) = part.wraw[ti] {
                                                        if prev != v {
                                                            part.wbad[ti] = true;
                                                            part.wraw[ti] = None;
                                                        }
                                                    } else {
                                                        part.wraw[ti] = Some(v);
                                                    }
                                                }
                                                None => {
                                                    part.wbad[ti] = true;
                                                    part.wraw[ti] = None;
                                                }
                                            }
                                        }
                                    }
                                } else if !part.ebad[ti - nw] {
                                    let j = ti - nw;
                                    let r = &K_ENC_ROWS[j];
                                    let plen = r.len as usize;
                                    if cand + plen <= img.len() {
                                        let off = r.off as usize;
                                        if masked_eq(
                                            &img[cand..cand + plen],
                                            &K_ENC_BYTES[off..off + plen],
                                            &K_ENC_MASK[off..off + plen],
                                        ) {
                                            if part.esite[j].is_none() {
                                                part.esite[j] = Some(cand as u64);
                                            } else {
                                                part.ebad[j] = true;
                                                part.esite[j] = None;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        t = term_next[ti];
                    }
                }
                (part, end - start)
            }));
        }
        for h in handles {
            if let Ok((p, nbytes)) = h.join() {
                done_bytes += nbytes;
                progress.tick(done_bytes as u64, "struct witnesses");
                parts.push(p);
            }
        }
    });
    let mut wraw: Vec<Option<u32>> = vec![None; nw];
    let mut wbad: Vec<bool> = vec![false; nw];
    let mut esite: Vec<Option<u64>> = vec![None; ne];
    let mut ebad: Vec<bool> = vec![false; ne];
    for p in &parts {
        for i in 0..nw {
            if p.wbad[i] {
                wbad[i] = true;
            }
            if let Some(v) = p.wraw[i] {
                match wraw[i] {
                    None => wraw[i] = Some(v),
                    Some(prev) if prev != v => wbad[i] = true,
                    _ => {}
                }
            }
        }
        for j in 0..ne {
            if p.ebad[j] {
                ebad[j] = true;
            }
            if let Some(v) = p.esite[j] {
                match esite[j] {
                    None => esite[j] = Some(v),
                    Some(prev) if prev != v => ebad[j] = true,
                    _ => {}
                }
            }
        }
    }
    for i in 0..nw {
        if wbad[i] {
            wraw[i] = None;
        }
    }
    for j in 0..ne {
        if ebad[j] {
            esite[j] = None;
        }
    }
    progress.finish(img.len() as u64, "struct witnesses");

    let mut locals: Vec<Option<i64>> = vec![None; nw];
    for i in 0..nw {
        let r = &K_WIT_ROWS[i];
        let mut base: Option<i64> = None;
        if r.kind == 0 {
            base = Some(0);
        } else if r.kind == 1 {
            base = wraw[i].map(|v| v as i64);
        }
        locals[i] = base;
    }
    for _ in 0..nw {
        let mut changed = false;
        for i in 0..nw {
            if locals[i].is_some() {
                continue;
            }
            let r = &K_WIT_ROWS[i];
            let v = if r.kind == 2 {
                match (
                    wraw[i],
                    if r.parent >= 0 { locals[r.parent as usize] } else { None },
                ) {
                    (Some(uv), Some(pl)) => Some(uv as i64 - pl),
                    _ => None,
                }
            } else if r.kind == 3 {
                if r.parent >= 0 {
                    locals[r.parent as usize].map(|b| b + r.delta as i64)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(x) = v {
                if x >= 0 {
                    locals[i] = Some(x);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut enc_by_tok: Vec<Option<u8>> = vec![None; nw];
    for j in 0..ne {
        if ebad[j] {
            continue;
        }
        if let Some(site) = esite[j] {
            let r = &K_ENC_ROWS[j];
            if let Some(m) = classify_enc_at(img, site, r) {
                if let Some(slot) = enc_by_tok.get_mut(r.tok as usize) {
                    *slot = Some(m);
                }
            }
        }
    }
    let (body, fsub, esub) = substitute_structs(&locals, &enc_by_tok);
    StructRes {
        body,
        fields_ok: fsub,
        fields_total: nw,
        enc_ok: esub,
        enc_total: ne,
    }
}

fn scan_fflags(img: &[u8], b: &Bounds) -> Vec<(String, u64)> {
    let base = pe_image_base(img);
    let r_lo = b.rdata_lo.min(img.len() as u64);
    let r_hi = b.rdata_hi.min(img.len() as u64);
    let d_lo = b.data_lo.min(img.len() as u64);
    let d_hi = b.data_hi.min(img.len() as u64);
    if r_hi <= r_lo || d_hi <= d_lo {
        return Vec::new();
    }
    let mut flags: HashMap<String, u64> = HashMap::new();
    let mut a = (r_lo + 7) & !7u64;
    while a + 32 <= r_hi {
        let off = a as usize;
        let nptr = rd64(img, off);
        if nptr >= base + r_lo && nptr < base + r_hi {
            let nr = (nptr - base) as usize;
            let end = (nr + 129).min(r_hi as usize);
            if nr < end {
                if let Some(nul) = img[nr..end].iter().position(|&c| c == 0) {
                    let name_bytes = &img[nr..nr + nul];
                    if valid_flag_name(name_bytes) {
                        let qlen = rd64(img, off + 8);
                        if qlen == nul as u64 {
                            let vptr = rd64(img, off + 16);
                            if vptr >= base + d_lo && vptr < base + d_hi {
                                let meta = rd64(img, off + 24);
                                let lo = meta & 0xFFFF_FFFF;
                                let hi = meta >> 32;
                                if lo != 0 && lo <= 0x100 && hi <= 0x100 {
                                    if let Ok(name) = std::str::from_utf8(name_bytes) {
                                        flags.entry(name.to_string()).or_insert(vptr - base);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        a += 8;
    }
    let mut t_lo = b.text_lo.min(img.len() as u64) as usize;
    let t_hi = (b.text_hi.min(img.len() as u64) as usize).min(img.len());
    let pat = [
        0x48, 0x8B, 0x05, 0, 0, 0, 0, 0x48, 0x89, 0x05, 0, 0, 0, 0, 0x48, 0x8D, 0x05, 0, 0, 0,
        0, 0x48, 0x89, 0x05, 0, 0, 0, 0, 0xC3,
    ];
    while t_lo + pat.len() <= t_hi {
        if img[t_lo] != 0x48 {
            t_lo += 1;
            continue;
        }
        let mut match_ok = true;
        for k in [0usize, 1, 2, 7, 8, 9, 14, 15, 16, 21, 22, 23, 28] {
            if img[t_lo + k] != pat[k] {
                match_ok = false;
                break;
            }
        }
        if !match_ok {
            t_lo += 1;
            continue;
        }
        let i = t_lo;
        let d1 = rd32(img, i + 3) as i32 as i64;
        let d2 = rd32(img, i + 10) as i32 as i64;
        let d3 = rd32(img, i + 17) as i32 as i64;
        let d4 = rd32(img, i + 24) as i32 as i64;
        let g1 = (i as i64 + 7 + d1) as u64;
        let g2 = (i as i64 + 14 + d2) as u64;
        let obj = (i as i64 + 21 + d3) as u64;
        let g3 = (i as i64 + 28 + d4) as u64;
        let targets_ok = [g1, g2, g3].iter().all(|&x| x >= d_lo && x < d_hi);
        if targets_ok
            && obj >= d_lo
            && obj + 0x18 <= d_hi
            && obj % 8 == 0
            && img.get(i + 28).copied() == Some(0xC3)
        {
            let nptr = rd64(img, (obj + 8) as usize);
            if nptr >= base + r_lo && nptr < base + r_hi {
                let nr = (nptr - base) as usize;
                let end = (nr + 129).min(r_hi as usize);
                if nr < end {
                    if let Some(nul) = img[nr..end].iter().position(|&c| c == 0) {
                        let name_bytes = &img[nr..nr + nul];
                        if valid_flag_name(name_bytes) {
                            if let Ok(name) = std::str::from_utf8(name_bytes) {
                                flags.entry(name.to_string()).or_insert(obj);
                            }
                        }
                    }
                }
            }
        }
        t_lo += 1;
    }
    let mut out: Vec<(String, u64)> = flags.into_iter().collect();
    out.sort_by(|x, y| x.0.cmp(&y.0));
    out
}

fn write_outputs(
    out_dir: &str,
    names: &[String],
    slots: &[Slot],
    lay_have: &[bool],
    lay_val: &[u64],
    lay_conf: &[bool],
    lay_src: &[&'static str],
    version: &str,
    elapsed_s: f64,
    struct_body: &str,
    enc_total: usize,
    fflags: &[(String, u64)],
    json_only: bool,
) -> std::io::Result<()> {
    fs::create_dir_all(out_dir)?;

    let mut j = String::new();
    j.push_str("[\n");
    let mut first = true;
    let mut resolved = 0usize;
    let mut confirmed = 0usize;
    for i in 0..names.len() {
        if slots[i].rva != 0 {
            resolved += 1;
        }
        if slots[i].confirmed {
            confirmed += 1;
        }
        if !first {
            j.push_str(",\n");
        }
        first = false;
        j.push_str(&format!(
            "  {{\"qual\": \"{}\", \"rva\": {}, \"refs\": {}, \"distinct\": {}, \"confirmed\": {}, \"source\": \"{}\"}}",
            json_escape(&names[i]),
            slots[i].rva,
            slots[i].refs,
            slots[i].distinct,
            if slots[i].confirmed { "true" } else { "false" },
            slots[i].src
        ));
    }
    let mut lay_resolved = 0usize;
    for i in 0..K_LAY_ROWS.len() {
        if !lay_have[i] {
            continue;
        }
        lay_resolved += 1;
        if !first {
            j.push_str(",\n");
        }
        first = false;
        j.push_str(&format!(
            "  {{\"qual\": \"{}\", \"offset\": {}, \"kind\": \"offset\", \"refs\": 1, \"distinct\": 1, \"confirmed\": {}, \"source\": \"{}\"}}",
            json_escape(K_LAY_ROWS[i].qual),
            lay_val[i],
            if lay_conf[i] { "true" } else { "false" },
            lay_src[i]
        ));
    }
    j.push_str("\n]\n");
    fs::write(Path::new(out_dir).join("forma.json"), j)?;
    if json_only {
        return Ok(());
    }

    let mut value_by_qual: HashMap<&str, u64> = HashMap::new();
    for i in 0..names.len() {
        if slots[i].rva != 0 {
            value_by_qual.insert(names[i].as_str(), slots[i].rva);
        }
    }
    for i in 0..K_LAY_ROWS.len() {
        if lay_have[i] {
            value_by_qual.insert(K_LAY_ROWS[i].qual, lay_val[i]);
        }
    }

    fn last_seg(q: &str) -> &str {
        q.rsplit("::").next().unwrap_or(q)
    }
    fn ns_of(q: &str) -> String {
        let s = q.strip_prefix("Forma::").unwrap_or(q);
        match s.rfind("::") {
            Some(p) => s[..p].to_string(),
            None => String::new(),
        }
    }
    let mut width = 0usize;
    for q in K_HPP_QUALS {
        width = width.max(last_seg(q).len());
    }
    for a in K_HPP_ALIASES {
        width = width.max(a.name.len());
    }

    let mut body = String::new();
    body.push_str("#pragma once\n#include <cstdint>\n#include <windows.h>\n\n");
    body.push_str("namespace Forma\n{\n");
    body.push_str("    inline const std::uintptr_t ModuleBase = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));\n\n");
    body.push_str("    inline std::uintptr_t Address(std::uintptr_t Rva) noexcept\n    {\n        return ModuleBase + Rva;\n    }\n\n");
    let mut last_ns = String::new();
    let mut have_ns = false;
    let mut ind = String::new();
    let mut written = 0usize;
    let mut alias_written = 0usize;
    for &qual in K_HPP_QUALS {
        let ns = ns_of(qual);
        let member = last_seg(qual);
        if !have_ns || ns != last_ns {
            if have_ns {
                if !last_ns.is_empty() {
                    body.push_str("    }\n");
                }
                body.push('\n');
            }
            if !ns.is_empty() {
                body.push_str(&format!("    namespace {}\n    {{\n", ns));
                ind = "        ".to_string();
            } else {
                ind = "    ".to_string();
            }
            last_ns = ns;
            have_ns = true;
        }
        let v = value_by_qual.get(qual).copied().unwrap_or(0);
        let pad = " ".repeat(width.saturating_sub(member.len()));
        let note = if v == 0 { " // unresolved" } else { "" };
        body.push_str(&format!(
            "{}inline constexpr std::uintptr_t {}{} = 0x{:X};{}\n",
            ind, member, pad, v, note
        ));
        written += 1;
        for a in K_HPP_ALIASES {
            if a.qual != qual {
                continue;
            }
            let apad = " ".repeat(width.saturating_sub(a.name.len()));
            body.push_str(&format!(
                "{}inline constexpr std::uintptr_t {}{} = {}; // alias\n",
                ind, a.name, apad, member
            ));
            alias_written += 1;
        }
    }
    if have_ns && !last_ns.is_empty() {
        body.push_str("    }\n");
    }
    body.push_str("}\n");
    let banner = format!(
        "// Forma Dumper - {} - {} (+{} aliases) - {:.2}s | {}\n",
        version,
        value_by_qual.len(),
        alias_written,
        elapsed_s,
        K_HPP_LINK
    );
    let mut h = String::with_capacity(banner.len() + 64 + body.len());
    h.push_str(&banner);
    h.push_str(&body);
    fs::write(Path::new(out_dir).join("offsets.hpp"), h)?;

    let (struct_count, field_count, enc_count) = struct_stats(struct_body);
    let struct_banner = format!(
        "// Forma Dumper - {} - {} offsets ({} structs) - {}/{} enc - {:.2}s | {}\n",
        version,
        field_count,
        struct_count,
        enc_count,
        enc_total,
        elapsed_s,
        K_HPP_LINK
    );
    let mut s = String::new();
    s.push_str(&struct_banner);
    s.push('\n');
    s.push_str(struct_body);
    fs::write(Path::new(out_dir).join("structs.hpp"), s)?;

    let mut registry_rva = 0u64;
    for i in 0..names.len() {
        if names[i] == "Forma::Log::DataBank" && slots[i].rva != 0 {
            registry_rva = slots[i].rva;
            break;
        }
    }
    let mut ff = String::new();
    ff.push_str(&format!(
        "// Forma Dumper - {} - {} fflags - {:.2}s | {}\n",
        version,
        fflags.len(),
        elapsed_s,
        K_HPP_LINK
    ));
    ff.push_str("#pragma once\n#include \"core/roblox/offsets/client.hpp\"\n\n#include <cstdint>\n#include <string>\n\n");
    ff.push_str("namespace FFlagOffsets\n{\n");
    ff.push_str(&format!(
        "inline std::string ClientVersion = \"version-{}\";\n\n",
        version
    ));
    ff.push_str("namespace FFlagList\n{\n");
    ff.push_str(&format!(
        "inline const uintptr_t Pointer = REBASE(0x{:X});\n",
        registry_rva
    ));
    ff.push_str("inline constexpr uintptr_t ToFlag = 0x30;\n");
    ff.push_str("inline constexpr uintptr_t ToValue = 0x20;\n");
    ff.push_str("} // namespace FFlagList\n\n");
    ff.push_str("namespace FFlags\n{\n");
    for (name, rva) in fflags {
        ff.push_str(&format!(
            "inline const uintptr_t {} = REBASE(0x{:x});\n",
            name, rva
        ));
    }
    ff.push_str("} // namespace FFlags\n\n");
    ff.push_str("} // namespace FFlagOffsets\n");
    fs::write(Path::new(out_dir).join("fflags.hpp"), ff)?;

    let _ = (written, resolved, confirmed, lay_resolved, struct_count);
    Ok(())
}

fn struct_stats(body: &str) -> (usize, usize, usize) {
    let mut structs = 0usize;
    let mut fields = 0usize;
    let mut encs = 0usize;
    for line in body.lines() {
        if line.starts_with("struct ") && line.ends_with('{') {
            structs += 1;
        }
        if let Some(rest) = line.strip_prefix("#define ") {
            if rest.split_whitespace().next().is_some_and(|n| n.ends_with("_ENC")) {
                encs += 1;
            }
        }
        if let Some(pos) = line.find("// +0x") {
            let decl = line[..pos].trim();
            if decl.is_empty() || decl.starts_with('}') {
                continue;
            }
            if decl == "CommonHeader;" {
                fields += 3;
            } else {
                fields += 1;
            }
        }
    }
    (structs, fields, encs)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(windows)]
fn pause_if_standalone() {
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
    }
    let mut pids = [0u32; 4];
    let n = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    if n == 1 {
        print!("\nPress Enter to close...");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }
}

#[cfg(not(windows))]
fn pause_if_standalone() {}

fn write_report(
    out_dir: &str,
    exe_path: &Path,
    version: &str,
    names: &[String],
    slots: &[Slot],
    lay_have: &[bool],
    lay_val: &[u64],
    lay_conf: &[bool],
    lay_src: &[&'static str],
    struct_res: &StructRes,
    fflags: &[(String, u64)],
    elapsed_s: f64,
    img_len: u64,
    b: &Bounds,
) -> std::io::Result<()> {
    let mut r = String::new();
    r.push_str("forma_dumper report\n");
    r.push_str(&format!("image: {}\n", exe_path.display()));
    r.push_str(&format!("version: {}\n", version));
    r.push_str(&format!("elapsed: {:.2}s\n", elapsed_s));
    r.push_str(&format!("image size: {}\n", fmt_bytes(img_len)));
    r.push_str(&format!(
        ".text {:#x}..{:#x}  .rdata {:#x}..{:#x}  .pdata {:#x}..{:#x}\n",
        b.text_lo, b.text_hi, b.rdata_lo, b.rdata_hi, b.pdata_lo, b.pdata_hi
    ));
    let mut resolved = 0usize;
    let mut confirmed = 0usize;
    let mut by_src: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut unres: Vec<&str> = Vec::new();
    let mut unconf: Vec<(&str, &str)> = Vec::new();
    for i in 0..names.len() {
        if slots[i].rva != 0 {
            resolved += 1;
            if slots[i].confirmed {
                confirmed += 1;
            } else {
                unconf.push((names[i].as_str(), slots[i].src));
            }
            let e = by_src.entry(slots[i].src).or_default();
            e.0 += 1;
            if slots[i].confirmed {
                e.1 += 1;
            }
        } else {
            unres.push(names[i].as_str());
        }
    }
    r.push_str(&format!(
        "targets: {} rva + {} layout\n",
        names.len(),
        K_LAY_ROWS.len()
    ));
    r.push_str(&format!(
        "rva resolved: {}/{} ({} confirmed)\n",
        resolved,
        names.len(),
        confirmed
    ));
    let out_of_image = slots
        .iter()
        .filter(|s| s.rva != 0 && s.rva >= img_len)
        .count();
    r.push_str(&format!("out of image: {}\n", out_of_image));
    r.push_str("by source:\n");
    for (src, (n, c)) in &by_src {
        r.push_str(&format!("  {:<12} {:>4}  confirmed {}\n", src, n, c));
    }
    let mut lay_ok = 0usize;
    let mut lay_confirmed = 0usize;
    let mut lay_by_src: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lay_unres: Vec<&str> = Vec::new();
    let mut lay_unconf: Vec<&str> = Vec::new();
    for i in 0..K_LAY_ROWS.len() {
        if lay_have[i] {
            lay_ok += 1;
            if lay_conf[i] {
                lay_confirmed += 1;
            } else {
                lay_unconf.push(K_LAY_ROWS[i].qual);
            }
            *lay_by_src.entry(lay_src[i]).or_default() += 1;
        } else {
            lay_unres.push(K_LAY_ROWS[i].qual);
        }
    }
    r.push_str(&format!(
        "layout resolved: {}/{} ({} confirmed)\n",
        lay_ok,
        K_LAY_ROWS.len(),
        lay_confirmed
    ));
    for (src, n) in &lay_by_src {
        r.push_str(&format!("  {:<12} {:>4}\n", src, n));
    }
    let (struct_count, field_count, enc_count) = struct_stats(&struct_res.body);
    r.push_str(&format!(
        "structs: {} structs, {} offsets, {}/{} enc\n",
        struct_count, field_count, enc_count, struct_res.enc_total
    ));
    r.push_str(&format!("fflags: {}\n", fflags.len()));
    r.push_str(&format!("\nunresolved rva ({}):\n", unres.len()));
    for q in &unres {
        r.push_str(&format!("  {}\n", q));
    }
    r.push_str(&format!("\nunconfirmed rva ({}):\n", unconf.len()));
    for (q, src) in &unconf {
        r.push_str(&format!("  {}  [{}]\n", q, src));
    }
    r.push_str(&format!("\nunresolved layout ({}):\n", lay_unres.len()));
    for q in &lay_unres {
        r.push_str(&format!("  {}\n", q));
    }
    r.push_str(&format!("\nunconfirmed layout ({}):\n", lay_unconf.len()));
    for q in &lay_unconf {
        r.push_str(&format!("  {}\n", q));
    }
    let _ = lay_val;
    fs::write(Path::new(out_dir).join("report.txt"), r)
}

fn extract_json_string(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let kp = obj.find(&pat)?;
    let rest = &obj[kp + pat.len()..];
    let colon = rest.find(':')?;
    let rest = &rest[colon + 1..];
    let bytes = rest.as_bytes();
    let q = bytes.iter().position(|&c| c == b'"')?;
    let mut out = String::new();
    let mut i = q + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some(out),
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'u' => {
                        if i + 4 < bytes.len() {
                            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 5]) {
                                if let Ok(v) = u32::from_str_radix(hex, 16) {
                                    if let Some(c) = char::from_u32(v) {
                                        out.push(c);
                                    }
                                }
                            }
                            i += 4;
                        }
                    }
                    c => out.push(c as char),
                }
            }
            c => out.push(c as char),
        }
        i += 1;
    }
    None
}

fn extract_json_u64(obj: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let kp = obj.find(&pat)?;
    let rest = &obj[kp + pat.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}

fn parse_prev_forma(text: &str) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let mut i = 0usize;
    while let Some(open) = text[i..].find('{') {
        let start = i + open;
        let close = match text[start..].find('}') {
            Some(c) => start + c,
            None => break,
        };
        let obj = &text[start..close];
        if let Some(q) = extract_json_string(obj, "qual") {
            if let Some(v) = extract_json_u64(obj, "rva") {
                if v != 0 {
                    out.insert(q, v);
                }
            } else if let Some(v) = extract_json_u64(obj, "offset") {
                // A layout offset of 0 is a real field offset, not unresolved.
                out.insert(q, v);
            }
        }
        i = close + 1;
    }
    out
}

fn write_diff(
    out_dir: &str,
    prev_path: &Path,
    version: &str,
    names: &[String],
    slots: &[Slot],
    lay_have: &[bool],
    lay_val: &[u64],
) -> std::io::Result<(usize, usize, usize, usize)> {
    let prev_text = fs::read_to_string(prev_path)?;
    let prev = parse_prev_forma(&prev_text);
    let mut cur: Vec<(String, u64)> = Vec::new();
    for i in 0..names.len() {
        if slots[i].rva != 0 {
            cur.push((names[i].clone(), slots[i].rva));
        }
    }
    for i in 0..K_LAY_ROWS.len() {
        if lay_have[i] {
            cur.push((K_LAY_ROWS[i].qual.to_string(), lay_val[i]));
        }
    }
    let mut changed: Vec<(String, u64, u64)> = Vec::new();
    let mut added: Vec<(String, u64)> = Vec::new();
    let mut same = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (q, v) in &cur {
        seen.insert(q.clone());
        match prev.get(q) {
            Some(&p) if p == *v => same += 1,
            Some(&p) => changed.push((q.clone(), p, *v)),
            None => added.push((q.clone(), *v)),
        }
    }
    let mut removed: Vec<(String, u64)> = Vec::new();
    for (q, v) in &prev {
        if !seen.contains(q) {
            removed.push((q.clone(), *v));
        }
    }
    changed.sort();
    added.sort();
    removed.sort();
    let mut d = String::new();
    d.push_str("forma_dumper diff\n");
    d.push_str(&format!("previous: {}\n", prev_path.display()));
    d.push_str(&format!("current: {}\n", version));
    d.push_str(&format!(
        "changed: {}  added: {}  removed: {}  unchanged: {}\n",
        changed.len(),
        added.len(),
        removed.len(),
        same
    ));
    d.push_str("\nchanged:\n");
    for (q, p, v) in &changed {
        d.push_str(&format!("  {:<48} 0x{:X} -> 0x{:X}\n", q, p, v));
    }
    d.push_str("\nadded:\n");
    for (q, v) in &added {
        d.push_str(&format!("  {:<48} 0x{:X}\n", q, v));
    }
    d.push_str("\nremoved:\n");
    for (q, v) in &removed {
        d.push_str(&format!("  {:<48} 0x{:X}\n", q, v));
    }
    fs::write(Path::new(out_dir).join("diff.txt"), d)?;
    Ok((changed.len(), added.len(), removed.len(), same))
}

fn section_ranges(img: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if rd16(img, 0) != 0x5A4D {
        return out;
    }
    let pe_off = rd32(img, 0x3C) as usize;
    if pe_off + 24 > img.len() || rd32(img, pe_off) != 0x0000_4550 {
        return out;
    }
    let section_count = rd16(img, pe_off + 6) as usize;
    let optional_size = rd16(img, pe_off + 20) as usize;
    let table = pe_off + 24 + optional_size;
    for i in 0..section_count.min(96) {
        let e = table + i * 40;
        if e + 40 > img.len() {
            break;
        }
        let virtual_size = rd32(img, e + 8) as u64;
        let va = rd32(img, e + 12) as u64;
        let raw_size = rd32(img, e + 16) as u64;
        let size = if virtual_size != 0 { virtual_size } else { raw_size };
        if va != 0 && size != 0 {
            out.push((va, va + size));
        }
    }
    out
}

fn verify_targets(img: &[u8], names: &[String], slots: &[Slot], b: &Bounds) -> (usize, Vec<String>) {
    let ranges = section_ranges(img);
    let mut ok = 0usize;
    let mut bad = Vec::new();
    for i in 0..names.len() {
        let r = slots[i].rva;
        if r == 0 {
            continue;
        }
        if r >= img.len() as u64 {
            bad.push(format!("{} 0x{:X} out of image", names[i], r));
            continue;
        }
        if r < 0x1000 {
            bad.push(format!("{} 0x{:X} inside PE headers", names[i], r));
            continue;
        }
        if !ranges.is_empty() && !ranges.iter().any(|&(lo, hi)| r >= lo && r < hi) {
            bad.push(format!("{} 0x{:X} not in any section", names[i], r));
            continue;
        }
        if r >= b.text_lo && r < b.text_hi && decode_at(img, r).is_none() {
            bad.push(format!("{} 0x{:X} not decodable", names[i], r));
            continue;
        }
        ok += 1;
    }
    (ok, bad)
}

fn print_list() {
    for r in K_STR_ROWS {
        println!("rva     {}\tstring", r.qual);
    }
    for r in K_TABLE_ROWS {
        println!("rva     {}\ttable", r.qual);
    }
    for r in K_CHAIN_ROWS {
        println!("rva     {}\tchain", r.qual);
    }
    for r in K_PAT_ROWS {
        println!("rva     {}\tpattern", r.qual);
    }
    for r in K_LAY_ROWS {
        println!("layout  {}\tlayout", r.qual);
    }
    println!(
        "# {} rva + {} layout",
        K_STR_ROWS.len() + K_TABLE_ROWS.len() + K_CHAIN_ROWS.len() + K_PAT_ROWS.len(),
        K_LAY_ROWS.len()
    );
}

fn usage(prog: &str) {
    eprintln!("forma_dumper - offline Forma offset resolver");
    eprintln!();
    eprintln!("usage: {} [options] <decrypted.exe> [outDir]", prog);
    eprintln!();
    eprintln!("  -h, --help             show this help");
    eprintln!("  -V, --version          show version");
    eprintln!("  -q, --quiet            suppress progress bars");
    eprintln!("      --strict           exit 1 if any target stays unresolved");
    eprintln!("      --out <dir>        write outputs straight into <dir> (no build subfolder)");
    eprintln!("      --tag <build>      override the build tag (default: from exe or folder name)");
    eprintln!("      --diff <forma.json> compare against a previous build's forma.json");
    eprintln!("      --json-only        write forma.json and report.txt only");
    eprintln!("      --verify           sanity-check resolved RVAs against the image");
    eprintln!("  -v, --verbose          print every target with its source and status");
    eprintln!("      --list             list every target and exit");
    eprintln!();
    eprintln!("with no <decrypted.exe>, the newest decrypted client in the current");
    eprintln!("folder, the dumper folder, Downloads or Desktop is used.");
    eprintln!("with no outDir, writes to <exe folder>\\forma_out\\<build>\\");
    eprintln!("writes forma.json, offsets.hpp, structs.hpp, fflags.hpp and report.txt");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("forma_dumper");
    let mut pos: Vec<String> = Vec::new();
    let mut quiet = false;
    let mut strict = false;
    let mut json_only = false;
    let mut verify = false;
    let mut verbose = false;
    let mut list = false;
    let mut out_opt: Option<String> = None;
    let mut tag_opt: Option<String> = None;
    let mut diff_opt: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                usage(prog);
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("forma_dumper {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "-q" | "--quiet" => quiet = true,
            "--strict" => strict = true,
            "--json-only" => json_only = true,
            "--verify" => verify = true,
            "-v" | "--verbose" => verbose = true,
            "--list" => list = true,
            "--out" | "--tag" | "--diff" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("{} needs a value", a);
                    std::process::exit(2);
                }
                let v = args[i].clone();
                match a {
                    "--out" => out_opt = Some(v),
                    "--tag" => tag_opt = Some(v),
                    _ => diff_opt = Some(v),
                }
            }
            _ if a.starts_with('-') => {
                eprintln!("unknown option: {}", a);
                usage(prog);
                std::process::exit(2);
            }
            _ => pos.push(args[i].clone()),
        }
        i += 1;
    }
    if list {
        print_list();
        std::process::exit(0);
    }
    if pos.is_empty() {
        match find_newest_decrypted() {
            Some(p) => {
                println!("auto: {}", p.display());
                pos.push(p.to_string_lossy().into_owned());
            }
            None => {
                usage(prog);
                std::process::exit(2);
            }
        }
    }
    let fail = |msg: &str| -> ! {
        eprintln!("{}", msg);
        pause_if_standalone();
        std::process::exit(1);
    };
    let exe_path = Path::new(pos[0].as_str());
    let version = tag_opt.clone().unwrap_or_else(|| version_tag(exe_path));
    let out_dir_owned = if let Some(ref o) = out_opt {
        o.clone()
    } else if pos.len() >= 2 {
        Path::new(pos[1].as_str())
            .join(&version)
            .to_string_lossy()
            .into_owned()
    } else {
        let base = exe_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        base.join("forma_out")
            .join(&version)
            .to_string_lossy()
            .into_owned()
    };
    let out_dir = out_dir_owned.as_str();
    let progress_on = io::stdout().is_terminal() && !quiet;
    let wall = Instant::now();
    const STAGES: usize = 9;

    println!("forma_dumper  -  offline offset resolver");
    println!("  image : {}", exe_path.display());
    println!("  build : {}", version);
    println!("  output: {}", out_dir);
    println!(
        "  targets: {} rva + {} layout = {}",
        K_STR_ROWS.len() + K_TABLE_ROWS.len() + K_CHAIN_ROWS.len() + K_PAT_ROWS.len(),
        K_LAY_ROWS.len(),
        K_STR_ROWS.len() + K_TABLE_ROWS.len() + K_CHAIN_ROWS.len() + K_PAT_ROWS.len() + K_LAY_ROWS.len()
    );

    let st = Stage::begin(1, STAGES, "Loading image & parsing PE sections");
    let img = match load_image(exe_path) {
        Ok(v) => v,
        Err(e) => fail(&e),
    };
    let b = match parse_section_bounds(&img) {
        Some(v) => v,
        None => fail("could not locate a valid .text section in the image"),
    };
    let code_lo = b.text_lo;
    let code_hi = b.text_hi.min(img.len() as u64);
    if b.rdata_lo == 0 || b.rdata_hi <= b.rdata_lo {
        fail("no .rdata section; structural string anchors are unavailable");
    }
    st.done(&format!(
        "{}  .text {:#x}..{:#x}  .rdata {:#x}..{:#x}  .pdata {:#x}..{:#x}",
        fmt_bytes(img.len() as u64),
        code_lo,
        code_hi,
        b.rdata_lo,
        b.rdata_hi,
        b.pdata_lo,
        b.pdata_hi
    ));

    let st = Stage::begin(2, STAGES, "Building function table from .pdata");
    let func_table = if b.pdata_lo != 0 && b.pdata_hi > b.pdata_lo {
        build_function_table(&img, b.pdata_lo, b.pdata_hi, code_lo, code_hi)
    } else {
        Vec::new()
    };
    st.done(&format!("{} entries", func_table.len()));

    let rd_lo = b.rdata_lo as usize;
    let rd_hi = (b.rdata_hi as usize).min(img.len());
    if rd_lo >= rd_hi || rd_lo >= img.len() {
        fail("no .rdata section; structural string anchors are unavailable");
    }
    let rdata = img[rd_lo..rd_hi].to_vec();
    let mut d = Dumper {
        img,
        rdata,
        rdata_rva: b.rdata_lo,
        code_lo,
        code_hi,
        func_table,
        data_refs: HashMap::new(),
        anchored: HashMap::new(),
        str_cache: HashMap::new(),
    };

    let st = Stage::begin(3, STAGES, "Indexing code -> data references");
    let mut pb = Progress::new(code_hi.saturating_sub(code_lo), progress_on);
    d.build_data_refs(b.rdata_lo, d.img.len() as u64, &mut pb);
    st.done(&format!("{} targets referenced", d.data_refs.len()));

    let st = Stage::begin(4, STAGES, "Indexing anchored string references");
    let mut pb = Progress::new(code_hi.saturating_sub(code_lo), progress_on);
    d.build_anchored(b.rdata_lo, b.rdata_hi, &mut pb);
    st.done(&format!("{} anchors reachable", d.anchored.len()));

    let mut texts: Vec<String> = Vec::new();
    for r in K_STR_ROWS {
        if !r.text.is_empty() {
            texts.push(r.text.to_string());
        }
    }
    for r in K_CHAIN_ROWS {
        if !r.anchor_is_qual && !r.anchor.is_empty() {
            texts.push(r.anchor.to_string());
        }
    }
    let st = Stage::begin(5, STAGES, "Priming string anchors");
    let mut pb = Progress::new(d.rdata.len() as u64, progress_on);
    d.prime_string_rvas(&texts, &mut pb);
    st.done(&format!(
        "{} anchor texts -> {} string copies",
        texts.len(),
        d.str_cache.values().map(|v| v.len()).sum::<usize>()
    ));

    let st = Stage::begin(6, STAGES, "Scanning byte fingerprints");
    let total_len: usize = K_PAT_ROWS.iter().map(|r| r.len as usize).sum::<usize>()
        + K_LAY_ROWS.iter().map(|r| r.pat_len as usize).sum::<usize>();
    let mut mp = MultiPat::with_capacity(total_len, K_PAT_ROWS.len() + K_LAY_ROWS.len());
    for i in 0..K_PAT_ROWS.len() {
        let r = &K_PAT_ROWS[i];
        mp.add(i, &K_PAT_BYTES[r.off as usize..r.off as usize + r.len as usize]);
    }
    for i in 0..K_LAY_ROWS.len() {
        let r = &K_LAY_ROWS[i];
        mp.add(
            K_PAT_ROWS.len() + i,
            &K_LAY_BYTES[r.off as usize..r.off as usize + r.pat_len as usize],
        );
    }
    mp.build();
    let mut pb = Progress::new(d.img.len() as u64, progress_on);
    mp.scan(&d.img, &mut pb);
    let found = mp.first.iter().filter(|&&p| p >= 0).count();
    st.done(&format!(
        "{} fingerprints across {}",
        found,
        fmt_bytes(d.img.len() as u64)
    ));

    let st = Stage::begin(7, STAGES, "Scanning masked signatures");
    let mut pb = Progress::new(d.img.len() as u64, progress_on);
    let mscan = scan_masked(&d, &mut pb);
    let sig_r_hits = mscan
        .r_val
        .iter()
        .zip(mscan.r_conf.iter())
        .filter(|(v, c)| v.is_some() && !**c)
        .count();
    let sig_l_hits = mscan
        .l_val
        .iter()
        .zip(mscan.l_conf.iter())
        .filter(|(v, c)| v.is_some() && !**c)
        .count();
    let mut sp = Progress::new(d.img.len() as u64, progress_on);
    let struct_res = resolve_structs(&d, &mut sp);
    st.done(&format!(
        "rva recipes {}/{}  layout recipes {}/{}  fields {}/{}  enc {}/{}",
        sig_r_hits,
        K_SIG_ROWS.len(),
        sig_l_hits,
        K_LAY_SIG_ROWS.len(),
        struct_res.fields_ok,
        struct_res.fields_total,
        struct_res.enc_ok,
        struct_res.enc_total
    ));

    let st = Stage::begin(8, STAGES, "Resolving targets (waves A-F + chains)");
    let mut names: Vec<String> = Vec::new();
    let mut by_qual: HashMap<String, usize> = HashMap::new();
    for r in K_STR_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    for r in K_TABLE_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    for r in K_CHAIN_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    for r in K_PAT_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    let n = names.len();
    let mut slots = vec![Slot::default(); n];

    let a_rows: Vec<(&str, Mode)> = K_STR_ROWS.iter().map(|r| (r.text, r.mode)).collect();
    let got = resolve_offsets(&d, &a_rows);
    let mut wave_a = 0usize;
    for i in 0..K_STR_ROWS.len() {
        let at = by_qual[K_STR_ROWS[i].qual];
        slots[at].rva = if got[i].distinct == 1 { got[i].rva } else { 0 };
        slots[at].refs = got[i].refs;
        slots[at].distinct = got[i].distinct;
        slots[at].confirmed = got[i].confirmed;
        if slots[at].rva != 0 {
            slots[at].src = "string";
            wave_a += 1;
        }
    }
    let table = find_sorted_table(&d.img, b.rdata_lo, b.rdata_hi, code_hi);
    let table_exact = table.map(|(s, c)| s == TSTART && c == TCOUNT).unwrap_or(false);
    let table_use = table.map(|(s, c)| (s, c)).or(Some((TSTART, TCOUNT)));
    let mut wave_b = 0usize;
    if let Some((tstart, tcount)) = table_use {
        for r in K_TABLE_ROWS {
            if r.index as usize >= tcount {
                continue;
            }
            let pos = tstart as usize + r.index as usize * 5;
            if pos + 5 > d.img.len() {
                continue;
            }
            let v = u32::from_le_bytes([d.img[pos], d.img[pos + 1], d.img[pos + 2], d.img[pos + 3]]);
            if v < 0x1000 || (v as u64) >= code_hi {
                continue;
            }
            let at = by_qual[r.qual];
            slots[at].rva = v as u64;
            slots[at].refs = 1;
            slots[at].distinct = 1;
            slots[at].confirmed = table_exact;
            slots[at].src = "table";
            wave_b += 1;
        }
    }
    let n_pat = K_PAT_ROWS.len();
    let mut wave_e = 0usize;
    for i in 0..n_pat {
        let r = &K_PAT_ROWS[i];
        let at = by_qual[r.qual];
        if slots[at].rva != 0 || r.len == 0 || d.img.len() <= r.len as usize {
            continue;
        }
        let pos = mp.first[i];
        if pos < 0 {
            continue;
        }
        let t = pos + r.delta as i64;
        if t <= 0 || (t as usize) >= d.img.len() {
            continue;
        }
        slots[at].rva = t as u64;
        slots[at].refs = mp.count[i] as i32;
        slots[at].distinct = mp.count[i] as i32;
        slots[at].confirmed = mp.count[i] == 1;
        slots[at].src = "pattern";
        wave_e += 1;
    }
    let mut sig_rtti_ok = 0usize;
    for row in K_RTTI_ROWS {
        let at = match by_qual.get(row.qual) {
            Some(&i) => i,
            None => continue,
        };
        if slots[at].rva != 0 {
            continue;
        }
        if let Some(v) = find_rtti_locator(&d.img, row.name) {
            slots[at].rva = v;
            slots[at].refs = 1;
            slots[at].distinct = 1;
            slots[at].confirmed = false;
            slots[at].src = "rtti";
            sig_rtti_ok += 1;
        }
    }
    let mut sig_r_ok = 0usize;
    for (ri, val) in mscan.r_val.iter().enumerate() {
        if mscan.r_conf[ri] {
            continue;
        }
        let v = match *val {
            Some(v) if v > 0 && (v as usize) < d.img.len() => v,
            _ => continue,
        };
        let row = &K_SIG_ROWS[ri];
        let at = match by_qual.get(row.qual) {
            Some(&i) => i,
            None => continue,
        };
        if slots[at].rva != 0 {
            continue;
        }
        slots[at].rva = v;
        slots[at].refs = mscan.r_hit[ri] as i32;
        slots[at].distinct = mscan.r_hit[ri] as i32;
        slots[at].confirmed = mscan.r_hit[ri] == 1;
        slots[at].src = "sig";
        sig_r_ok += 1;
    }
    let n_lay = K_LAY_ROWS.len();
    let mut lay_val = vec![0u64; n_lay];
    let mut lay_have = vec![false; n_lay];
    let mut lay_conf = vec![false; n_lay];
    let mut lay_src: Vec<&'static str> = vec![""; n_lay];
    for i in 0..n_lay {
        let r = &K_LAY_ROWS[i];
        if r.pat_len == 0 || d.img.len() <= r.pat_len as usize {
            continue;
        }
        let at = mp.first[n_pat + i];
        if at < 0 {
            continue;
        }
        let unique = mp.count[n_pat + i] == 1;
        if r.kind == 2 {
            let t = at + r.delta as i64;
            if t > 0 && (t as usize) < d.img.len() {
                lay_val[i] = t as u64;
                lay_have[i] = true;
                lay_conf[i] = unique;
                lay_src[i] = "layout-pat";
            }
            continue;
        }
        let ins_rva = at + r.delta as i64;
        if ins_rva <= 0 || ins_rva as usize >= d.img.len() {
            continue;
        }
        let ins = match decode_at(&d.img, ins_rva as u64) {
            Some(v) => v,
            None => continue,
        };
        for k in 0..ins.op_count() {
            if r.kind == 0 && ins.op_kind(k) == OpKind::Memory && ins.memory_base() != Register::RIP {
                lay_val[i] = ins.memory_displacement64();
                lay_have[i] = true;
                lay_conf[i] = unique;
                lay_src[i] = "layout-pat";
                break;
            }
            if r.kind == 1 {
                if let Ok(v) = ins.try_immediate(k) {
                    lay_val[i] = v;
                    lay_have[i] = true;
                    lay_conf[i] = unique;
                    lay_src[i] = "layout-pat";
                    break;
                }
            }
        }
    }
    let mut lay_idx: HashMap<&str, usize> = HashMap::new();
    for (i, r) in K_LAY_ROWS.iter().enumerate() {
        lay_idx.insert(r.qual, i);
    }
    let mut sig_l_ok = 0usize;
    for (li, val) in mscan.l_val.iter().enumerate() {
        if mscan.l_conf[li] {
            continue;
        }
        let v = match *val {
            Some(v) => v,
            None => continue,
        };
        let row = &K_LAY_SIG_ROWS[li];
        let idx = match lay_idx.get(row.qual) {
            Some(&i) => i,
            None => continue,
        };
        if lay_have[idx] {
            continue;
        }
        lay_val[idx] = v;
        lay_have[idx] = true;
        lay_conf[idx] = mscan.l_hit[li] == 1;
        lay_src[idx] = "layout-sig";
        sig_l_ok += 1;
    }
    let lay_ok = lay_have.iter().filter(|&&h| h).count();

    let mut text_fn: HashMap<&str, u64> = HashMap::new();
    let mut cd_texts: Vec<&str> = Vec::new();
    for r in K_CHAIN_ROWS {
        if !r.anchor_is_qual && !text_fn.contains_key(r.anchor) {
            text_fn.insert(r.anchor, 0);
            cd_texts.push(r.anchor);
        }
    }
    let cd_rows: Vec<(&str, Mode)> = cd_texts.iter().map(|&t| (t, Mode::Enclosing)).collect();
    let got = resolve_offsets(&d, &cd_rows);
    for i in 0..cd_texts.len() {
        text_fn.insert(cd_texts[i], got[i].rva);
    }
    for _pass in 0..64 {
        let mut changed = false;
        for r in K_CHAIN_ROWS {
            let at = by_qual[r.qual];
            if slots[at].rva != 0 {
                continue;
            }
            let fn_rva = if r.anchor_is_qual {
                match by_qual.get(r.anchor) {
                    Some(&idx) if slots[idx].rva != 0 => slots[idx].rva,
                    _ => continue,
                }
            } else {
                match text_fn.get(r.anchor) {
                    Some(&v) if v != 0 => v,
                    _ => continue,
                }
            };
            let target = walk_path(&d, fn_rva, r);
            if target == 0 {
                continue;
            }
            slots[at].rva = target;
            slots[at].refs = 1;
            slots[at].distinct = 1;
            slots[at].confirmed = false;
            slots[at].src = "chain";
            changed = true;
        }
        if !changed {
            break;
        }
    }
    let mut chain_ok = 0usize;
    for r in K_CHAIN_ROWS {
        if slots[by_qual[r.qual]].rva != 0 {
            chain_ok += 1;
        }
    }
    // Cross-reference confirmation: a target that is an exact function start
    // in .pdata, or is referenced by code or an anchored string, is confirmed
    // even when its resolving wave could not prove uniqueness on its own.
    let mut xref_confirmed = 0usize;
    for i in 0..names.len() {
        if slots[i].rva == 0 || slots[i].confirmed {
            continue;
        }
        let rva = slots[i].rva;
        let is_fn = d.func_table.binary_search_by_key(&rva, |&(b, _)| b).is_ok();
        let referenced = d.data_refs.contains_key(&rva) || d.anchored.contains_key(&rva);
        if is_fn || referenced {
            slots[i].confirmed = true;
            xref_confirmed += 1;
        }
    }
    // Chain targets inherit confirmation from a confirmed anchor function.
    for r in K_CHAIN_ROWS {
        let at = by_qual[r.qual];
        if slots[at].rva == 0 || slots[at].confirmed {
            continue;
        }
        let anchor_conf = if r.anchor_is_qual {
            by_qual
                .get(r.anchor)
                .map(|&idx| slots[idx].confirmed)
                .unwrap_or(false)
        } else {
            false
        };
        if anchor_conf {
            slots[at].confirmed = true;
            xref_confirmed += 1;
        }
    }
    st.done(&format!(
        "strings {}/{}  table {}/{}  pattern {}/{}  rtti {}  sig-rva {}  chain {}/{}  sig-lay {}  layouts {}/{}  xref +{}",
        wave_a,
        K_STR_ROWS.len(),
        wave_b,
        K_TABLE_ROWS.len(),
        wave_e,
        K_PAT_ROWS.len(),
        sig_rtti_ok,
        sig_r_ok,
        chain_ok,
        K_CHAIN_ROWS.len(),
        sig_l_ok,
        lay_ok,
        K_LAY_ROWS.len(),
        xref_confirmed
    ));

    let fflags = scan_fflags(&d.img, &b);
    let st = Stage::begin(9, STAGES, "Writing outputs");
    let elapsed_s = wall.elapsed().as_secs_f64();
    if let Err(e) = write_outputs(
        out_dir,
        &names,
        &slots,
        &lay_have,
        &lay_val,
        &lay_conf,
        &lay_src,
        &version,
        elapsed_s,
        &struct_res.body,
        struct_res.enc_total,
        &fflags,
        json_only,
    ) {
        fail(&format!("cannot write outputs: {}", e));
    }
    if let Err(e) = write_report(
        out_dir,
        exe_path,
        &version,
        &names,
        &slots,
        &lay_have,
        &lay_val,
        &lay_conf,
        &lay_src,
        &struct_res,
        &fflags,
        elapsed_s,
        d.img.len() as u64,
        &b,
    ) {
        fail(&format!("cannot write report: {}", e));
    }
    let (struct_count, field_count, enc_count) = struct_stats(&struct_res.body);
    if json_only {
        st.done(&format!(
            "forma.json ({}) + report.txt -> {}",
            names.len() + lay_ok,
            out_dir
        ));
    } else {
        st.done(&format!(
            "forma.json ({}) + offsets.hpp ({}) + structs.hpp ({} structs, {} offsets, {}/{} enc) + fflags.hpp ({}) + report.txt -> {}",
            names.len() + lay_ok,
            K_HPP_QUALS.len(),
            struct_count,
            field_count,
            enc_count,
            struct_res.enc_total,
            fflags.len(),
            out_dir
        ));
    }

    let mut resolved = 0usize;
    let mut confirmed = 0usize;
    for s in &slots {
        if s.rva != 0 {
            resolved += 1;
        }
        if s.confirmed {
            confirmed += 1;
        }
    }
    let mut unres_rva: Vec<&str> = Vec::new();
    for i in 0..names.len() {
        if slots[i].rva == 0 {
            unres_rva.push(names[i].as_str());
        }
    }
    let mut unres_lay: Vec<&str> = Vec::new();
    for i in 0..K_LAY_ROWS.len() {
        if !lay_have[i] {
            unres_lay.push(K_LAY_ROWS[i].qual);
        }
    }

    if verbose {
        println!();
        for i in 0..names.len() {
            let s = &slots[i];
            println!(
                "  {:<44} rva=0x{:<10X} src={:<10} refs={:<3} distinct={:<3} confirmed={}",
                names[i],
                s.rva,
                if s.src.is_empty() { "-" } else { s.src },
                s.refs,
                s.distinct,
                s.confirmed
            );
        }
        for i in 0..K_LAY_ROWS.len() {
            println!(
                "  {:<44} off=0x{:<10X} src={:<10} resolved={}",
                K_LAY_ROWS[i].qual,
                lay_val[i],
                if lay_src[i].is_empty() { "-" } else { lay_src[i] },
                lay_have[i]
            );
        }
    }

    let mut diff_summary: Option<(usize, usize, usize, usize)> = None;
    if let Some(ref dp) = diff_opt {
        match write_diff(
            out_dir,
            Path::new(dp.as_str()),
            &version,
            &names,
            &slots,
            &lay_have,
            &lay_val,
        ) {
            Ok(v) => diff_summary = Some(v),
            Err(e) => fail(&format!("cannot diff against {}: {}", dp, e)),
        }
    }

    let mut verify_bad: Vec<String> = Vec::new();
    if verify {
        let (ok, bad) = verify_targets(&d.img, &names, &slots, &b);
        println!();
        println!("verify: {} ok, {} suspicious", ok, bad.len());
        for line in bad.iter().take(25) {
            println!("  {}", line);
        }
        if bad.len() > 25 {
            println!("  ... and {} more", bad.len() - 25);
        }
        verify_bad = bad;
    }

    println!();
    println!(
        "completed in {:.2}s  |  rva {}/{} resolved, {} confirmed  |  layouts {}/{}  |  total {}/{}",
        wall.elapsed().as_secs_f64(),
        resolved,
        names.len(),
        confirmed,
        lay_ok,
        K_LAY_ROWS.len(),
        resolved + lay_ok,
        names.len() + K_LAY_ROWS.len()
    );
    if !unres_rva.is_empty() {
        let show = unres_rva.len().min(25);
        println!(
            "unresolved rva ({}): {}",
            unres_rva.len(),
            unres_rva[..show].join(", ")
        );
        if unres_rva.len() > show {
            println!("  ... and {} more (see report.txt)", unres_rva.len() - show);
        }
    }
    if !unres_lay.is_empty() {
        let show = unres_lay.len().min(25);
        println!(
            "unresolved layout ({}): {}",
            unres_lay.len(),
            unres_lay[..show].join(", ")
        );
        if unres_lay.len() > show {
            println!("  ... and {} more (see report.txt)", unres_lay.len() - show);
        }
    }
    if let Some((ch, ad, rm, same)) = diff_summary {
        println!(
            "diff: {} changed, {} added, {} removed, {} unchanged -> {}",
            ch,
            ad,
            rm,
            same,
            Path::new(out_dir).join("diff.txt").display()
        );
    }
    println!("report: {}", Path::new(out_dir).join("report.txt").display());
    if strict && (resolved < names.len() || lay_ok < K_LAY_ROWS.len() || !verify_bad.is_empty()) {
        eprintln!(
            "strict: {} unresolved rva, {} unresolved layout, {} verify failures",
            names.len() - resolved,
            K_LAY_ROWS.len() - lay_ok,
            verify_bad.len()
        );
        pause_if_standalone();
        std::process::exit(1);
    }
    pause_if_standalone();
}
