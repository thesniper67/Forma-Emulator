use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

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

fn rip_target_of(ins: &Instruction) -> u64 {
    for k in 0..ins.op_count() {
        if ins.op_kind(k) == OpKind::Memory && ins.memory_base() == Register::RIP {
            return ins.memory_displacement64();
        }
    }
    0
}

fn first_non_rip_disp(ins: &Instruction) -> Option<u64> {
    for k in 0..ins.op_count() {
        if ins.op_kind(k) == OpKind::Memory && ins.memory_base() != Register::RIP {
            return Some(ins.memory_displacement64());
        }
    }
    None
}

fn first_imm(ins: &Instruction) -> Option<u64> {
    for k in 0..ins.op_count() {
        if let Ok(v) = ins.try_immediate(k) {
            return Some(v);
        }
    }
    None
}

fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn section_bounds(img: &[u8]) -> (u64, u64, u64, u64, u64, u64) {
    if img.len() < 64 || rd16(img, 0) != 0x5A4D {
        return (0x1000, img.len() as u64, 0, 0, 0, 0);
    }
    let pe = rd32(img, 0x3C) as usize;
    if pe + 24 > img.len() || rd32(img, pe) != 0x0000_4550 {
        return (0x1000, img.len() as u64, 0, 0, 0, 0);
    }
    let n = rd16(img, pe + 6) as usize;
    let osz = rd16(img, pe + 20) as usize;
    let table = pe + 24 + osz;
    let mut text_lo = 0u64;
    let mut text_hi = 0u64;
    let mut rdata_lo = 0u64;
    let mut rdata_hi = 0u64;
    let mut pdata_lo = 0u64;
    let mut pdata_hi = 0u64;
    for i in 0..n {
        let e = table + i * 40;
        if e + 40 > img.len() {
            break;
        }
        let mut nb = [0u8; 8];
        nb.copy_from_slice(&img[e..e + 8]);
        let nl = nb.iter().position(|&c| c == 0).unwrap_or(8);
        let name = &nb[..nl];
        let vs = rd32(img, e + 8) as u64;
        let va = rd32(img, e + 12) as u64;
        let raw_size = rd32(img, e + 16) as u64;
        if name == b".text" {
            text_lo = va;
            text_hi = va + vs;
        } else if name == b".rdata" {
            rdata_lo = va;
            rdata_hi = va + vs;
        } else if name == b".pdata" {
            pdata_lo = va;
            pdata_hi = va + if raw_size != 0 { raw_size } else { vs };
        }
    }
    if pdata_lo == 0 {
        let optional = pe + 24;
        if optional + 240 <= img.len() {
            let num = rd32(img, optional + 108);
            if num > 3 {
                let dir = optional + 112 + 24;
                let a = rd32(img, dir) as u64;
                let s = rd32(img, dir + 4) as u64;
                if a != 0 && s != 0 && s <= 0x0400_0000 {
                    pdata_lo = a;
                    pdata_hi = a + s;
                }
            }
        }
    }
    if text_lo == 0 {
        text_lo = 0x1000;
        text_hi = img.len() as u64;
    }
    (text_lo, text_hi, rdata_lo, rdata_hi, pdata_lo, pdata_hi)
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
    let mut entries: Vec<(u64, u64)> = Vec::new();
    let mut off = 0usize;
    while lo + off + 12 <= hi {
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

fn fn_range(table: &[(u64, u64)], va: u64) -> Option<(u64, u64)> {
    if table.is_empty() {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = table.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if table[mid].0 <= va {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return None;
    }
    let (b, e) = table[lo - 1];
    if va >= e {
        None
    } else {
        Some((b, e))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Special {
    Disp,
    Imm,
}

struct Sig {
    bytes: Vec<u8>,
    mask: Vec<u8>,
    lead_trim: usize,
}

fn nop_span(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut dec = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
    let mut total = 0usize;
    loop {
        let ins = dec.decode();
        if ins.is_invalid() || ins.len() == 0 {
            return false;
        }
        if ins.mnemonic() != Mnemonic::Nop {
            return false;
        }
        total += ins.len();
        if total >= bytes.len() {
            return total == bytes.len();
        }
    }
}

impl Sig {
    fn anchor(&self) -> Option<(usize, usize)> {
        let mut best_off = 0usize;
        let mut best_len = 0usize;
        let mut any_off = 0usize;
        let mut any_len = 0usize;
        let mut i = 0usize;
        while i < self.mask.len() {
            if self.mask[i] == 1 {
                let st = i;
                while i < self.mask.len() && self.mask[i] == 1 {
                    i += 1;
                }
                let ln = i - st;
                if ln > any_len {
                    any_len = ln;
                    any_off = st;
                }
                if !nop_span(&self.bytes[st..i]) && ln > best_len {
                    best_len = ln;
                    best_off = st;
                }
            } else {
                i += 1;
            }
        }
        if best_len >= 3 {
            Some((best_off, best_len))
        } else if any_len >= 3 {
            Some((any_off, any_len))
        } else {
            None
        }
    }
}

fn mask_region(imask: &mut [u8], off: usize, size: usize) {
    let end = (off + size).min(imask.len());
    if off < end {
        for b in &mut imask[off..end] {
            *b = 0;
        }
    }
}

fn image_base(img: &[u8]) -> u64 {
    if img.len() < 64 || rd16(img, 0) != 0x5A4D {
        return 0x1_4000_0000;
    }
    let pe = rd32(img, 0x3C) as usize;
    if pe + 24 + 32 > img.len() || rd32(img, pe) != 0x0000_4550 {
        return 0x1_4000_0000;
    }
    let opt = pe + 24;
    let magic = rd16(img, opt) as u32;
    if magic == 0x20B {
        let lo = rd32(img, opt + 24) as u64;
        let hi = rd32(img, opt + 28) as u64;
        (hi << 32) | lo
    } else {
        0x1_4000_0000
    }
}

fn build_sig(
    img: &[u8],
    start: u64,
    min_bytes: usize,
    max_bytes: usize,
    special: Option<(u64, Special)>,
) -> Option<Sig> {
    let off = usize::try_from(start).ok()?;
    if off >= img.len() {
        return None;
    }
    let mut dec = Decoder::with_ip(64, &img[off..], start, DecoderOptions::NONE);
    let base = image_base(img);
    let mut cur = start;
    let mut bytes = Vec::with_capacity(max_bytes + 16);
    let mut mask = Vec::with_capacity(max_bytes + 16);
    let mut meta: Vec<(usize, usize, bool)> = Vec::with_capacity(max_bytes);
    while bytes.len() < min_bytes && bytes.len() < max_bytes {
        let ins = dec.decode();
        if ins.is_invalid() || ins.len() == 0 {
            break;
        }
        let len = ins.len();
        let ins_start = bytes.len();
        let ins_nop = ins.mnemonic() == Mnemonic::Nop;
        let co = dec.get_constant_offsets(&ins);
        let mut imask = vec![1u8; len];
        if ins_nop {
            for b in &mut imask {
                *b = 0;
            }
        }

        let mut has_rip = false;
        let mut has_branch = false;
        let mut imm_val: Option<u64> = None;
        for k in 0..ins.op_count() {
            match ins.op_kind(k) {
                OpKind::Memory => {
                    if ins.memory_base() == Register::RIP {
                        has_rip = true;
                    }
                }
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    has_branch = true;
                }
                _ => {
                    if imm_val.is_none() {
                        if let Ok(v) = ins.try_immediate(k) {
                            imm_val = Some(v);
                        }
                    }
                }
            }
        }
        if has_rip && co.displacement_size() > 0 {
            mask_region(&mut imask, co.displacement_offset(), co.displacement_size());
        }
        if has_branch && co.immediate_size() > 0 {
            mask_region(&mut imask, co.immediate_offset(), co.immediate_size());
        }
        if let Some(v) = imm_val {
            let address_like =
                (v >= base && v < base.saturating_add(img.len() as u64)) || v == u64::MAX;
            if address_like && co.immediate_size() > 0 {
                mask_region(&mut imask, co.immediate_offset(), co.immediate_size());
            }
        }
        if let Some((saddr, sp)) = special {
            if cur == saddr {
                match sp {
                    Special::Disp => {
                        if co.displacement_size() > 0 {
                            mask_region(&mut imask, co.displacement_offset(), co.displacement_size());
                        }
                    }
                    Special::Imm => {
                        if co.immediate_size() > 0 {
                            mask_region(&mut imask, co.immediate_offset(), co.immediate_size());
                        }
                    }
                }
            }
        }
        let end = (off + bytes.len() + len).min(img.len());
        let take = end.saturating_sub(off + bytes.len());
        if take < len {
            return None;
        }
        bytes.extend_from_slice(&img[off + bytes.len()..off + bytes.len() + len]);
        mask.extend_from_slice(&imask);
        meta.push((ins_start, len, ins_nop));
        cur += len as u64;
    }
    if bytes.len() > max_bytes {
        bytes.truncate(max_bytes);
        mask.truncate(max_bytes);
    }
    let mut lead = 0usize;
    for &(st, ln, is_nop) in meta.iter() {
        if !is_nop || st != lead {
            break;
        }
        lead = st + ln;
    }
    if lead > 0 && lead < bytes.len() {
        bytes.drain(..lead);
        mask.drain(..lead);
    } else {
        lead = 0;
    }
    let sig = Sig { bytes, mask, lead_trim: lead };
    sig.anchor()?;
    Some(sig)
}

struct AnchorAC {
    next: Vec<[i32; 256]>,
    fail: Vec<i32>,
    term: Vec<i32>,
    term_next: Vec<i32>,
    alen: Vec<usize>,
    aoff: Vec<usize>,
}

impl AnchorAC {
    fn new(npat: usize) -> Self {
        AnchorAC {
            next: vec![[-1i32; 256]],
            fail: vec![0],
            term: vec![-1],
            term_next: vec![-1; npat],
            alen: vec![0; npat],
            aoff: vec![0; npat],
        }
    }

    fn add(&mut self, id: usize, aoff: usize, anchor: &[u8]) {
        self.aoff[id] = aoff;
        self.alen[id] = anchor.len();
        let mut v = 0i32;
        for &c in anchor {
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
        let mut order: Vec<i32> = Vec::new();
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

    fn scan(
        &self,
        img: &[u8],
        sigs: &[&Sig],
        positions: &mut [Vec<usize>],
        overflow: &mut [bool],
    ) {
        let mut state = 0i32;
        for (i, &b) in img.iter().enumerate() {
            state = self.next[state as usize][b as usize];
            let mut t = self.term[state as usize];
            while t >= 0 {
                let ti = t as usize;
                let al = self.alen[ti];
                let ao = self.aoff[ti];
                let end = i + 1;
                if end >= al {
                    let apos = end - al;
                    if apos >= ao {
                        let cand = apos - ao;
                        let sg = sigs[ti];
                        let ce = cand + sg.bytes.len();
                        if ce <= img.len() {
                            let mut ok = true;
                            let seg = &img[cand..ce];
                            for j in 0..sg.bytes.len() {
                                if sg.mask[j] == 1 && seg[j] != sg.bytes[j] {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                if positions[ti].len() < 64 {
                                    positions[ti].push(cand);
                                } else {
                                    overflow[ti] = true;
                                }
                            }
                        }
                    }
                }
                t = self.term_next[ti];
            }
        }
    }
}

struct Task {
    qual: String,
    kind: u8,
    delta: i32,
    bias: i32,
    start: u64,
    target: u64,
    special: Option<(u64, Special)>,
    raw_data: bool,
    lengths: &'static [usize],
    idx: usize,
    sig: Option<Sig>,
    anchor: Option<(usize, usize)>,
    first: Option<usize>,
    count: u16,
}

fn eval_recipe(
    img: &[u8],
    func_table: &[(u64, u64)],
    cand: usize,
    kind: u8,
    bias: i32,
    delta: i32,
) -> Option<u64> {
    let eff_i = cand as i64 + delta as i64;
    if eff_i < 0 {
        return None;
    }
    let addr = eff_i as u64;
    if addr as usize >= img.len() {
        return None;
    }
    match kind {
        0 => Some(addr),
        1 => {
            let ins = decode_at(img, addr)?;
            let t = (rip_target_of(&ins) as i64) + bias as i64;
            if t >= 0 && (t as u64) < img.len() as u64 {
                Some(t as u64)
            } else {
                None
            }
        }
        2 => {
            let ins = decode_at(img, addr)?;
            first_non_rip_disp(&ins)
        }
        3 => {
            let ins = decode_at(img, addr)?;
            first_imm(&ins)
        }
        4 => match fn_range(func_table, addr) {
            Some((b, _)) if b != 0 => Some(b),
            _ => None,
        },
        _ => None,
    }
}

fn build_data_sig(img: &[u8], start: u64, min_bytes: usize, max_bytes: usize) -> Option<Sig> {
    let off = usize::try_from(start).ok()?;
    if off >= img.len() {
        return None;
    }
    let end = (off + min_bytes.min(max_bytes)).min(img.len());
    if end - off < 8 {
        return None;
    }
    let mut bytes = img[off..end].to_vec();
    let mut mask = vec![1u8; bytes.len()];
    let ilen = img.len() as u64;
    let mut p = 0usize;
    while p + 4 <= bytes.len() {
        let v = u32::from_le_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]) as u64;
        if v >= 0x1000 && v < ilen {
            for b in &mut mask[p..p + 4] {
                *b = 0;
            }
        }
        p += 4;
    }
    let mut p = 0usize;
    while p + 8 <= bytes.len() {
        let v = u64::from_le_bytes([
            bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3], bytes[p + 4], bytes[p + 5], bytes[p + 6], bytes[p + 7],
        ]);
        if (v >= 0x1000 && v < ilen) || v >= 0x0001_0000_0000 {
            for b in &mut mask[p..p + 8] {
                *b = 0;
            }
        }
        p += 8;
    }
    let sig = Sig { bytes: bytes.drain(..).collect(), mask, lead_trim: 0 };
    sig.anchor()?;
    Some(sig)
}

const CODE_LENGTHS: &[usize] = &[32, 48, 64, 96, 128, 160, 224];
const REF_LENGTHS: &[usize] = &[24, 32, 48, 64, 96, 128, 192];
const LAY_LENGTHS: &[usize] = &[24, 32, 48, 64, 96, 128, 160, 224, 320];
const PREPEND_LENGTHS: &[usize] = &[32, 48, 64, 96, 128, 160, 224, 320];

fn add_ref_tasks(
    tasks_r: &mut Vec<Task>,
    img: &[u8],
    refs: &HashMap<u64, Vec<(u64, i64)>>,
    qual: &str,
    value: u64,
) -> bool {
    let mut list = refs.get(&value).cloned().unwrap_or_default();
    list.sort_by_key(|&(ins, bias)| (bias.abs(), ins));
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut added = false;
    for (r, bias) in list.into_iter().take(6) {
        if !seen.insert(r) {
            continue;
        }
        let ins = match decode_at(img, r) {
            Some(v) => v,
            None => continue,
        };
        let rt = rip_target_of(&ins);
        if rt == 0 || (rt as i64 + bias) != value as i64 {
            continue;
        }
        tasks_r.push(Task {
            qual: qual.to_string(),
            kind: 1,
            delta: 0,
            bias: bias as i32,
            start: r,
            target: value,
            special: None,
            raw_data: false,
            lengths: REF_LENGTHS,
            idx: 0,
            sig: None,
            anchor: None,
            first: None,
            count: 0,
        });
        added = true;
        if tasks_r.iter().filter(|t| t.qual == qual).count() >= 4 {
            break;
        }
    }
    added
}

fn add_code_tasks(tasks: &mut Vec<Task>, qual: &str, value: u64, _include_alt: bool) {
    tasks.push(Task {
        qual: qual.to_string(),
        kind: 0,
        delta: 0,
        bias: 0,
        start: value,
        target: value,
        special: None,
        raw_data: false,
        lengths: CODE_LENGTHS,
        idx: 0,
        sig: None,
        anchor: None,
        first: None,
        count: 0,
    });
}

fn solve_tasks(
    img: &[u8],
    func_table: &[(u64, u64)],
    tasks: &mut Vec<Task>,
    label: &str,
    consensus: bool,
) {
    loop {
        let mut active: Vec<usize> = Vec::new();
        let mut sigs: Vec<Sig> = Vec::new();
        let mut anchors: Vec<(usize, usize)> = Vec::new();
        for (ti, t) in tasks.iter_mut().enumerate() {
            if t.sig.is_some() || t.idx >= t.lengths.len() {
                continue;
            }
            let min_b = t.lengths[t.idx];
            let built = if t.raw_data {
                build_data_sig(img, t.start, min_b, min_b + 32)
            } else {
                build_sig(img, t.start, min_b, min_b + 32, t.special)
            };
            match built {
                Some(s) => {
                    let a = s.anchor().unwrap();
                    anchors.push(a);
                    sigs.push(s);
                    active.push(ti);
                }
                None => {
                    if t.count == 0 {
                        t.count = 65535;
                    }
                    t.idx = t.lengths.len();
                }
            }
        }
        if active.is_empty() {
            break;
        }
        let mut ac = AnchorAC::new(sigs.len());
        for (k, s) in sigs.iter().enumerate() {
            let (ao, al) = anchors[k];
            ac.add(k, ao, &s.bytes[ao..ao + al]);
        }
        ac.build();
        let sig_refs: Vec<&Sig> = sigs.iter().collect();
        let mut positions: Vec<Vec<usize>> = vec![Vec::new(); sigs.len()];
        let mut overflow = vec![false; sigs.len()];
        ac.scan(img, &sig_refs, &mut positions, &mut overflow);
        let mut accepted = 0usize;
        let mut amb = 0usize;
        for (k, &ti) in active.iter().enumerate() {
            let t = &mut tasks[ti];
            let poslist = &positions[k];
            let edelta = t.delta - sigs[k].lead_trim as i32;
            let unique_ok = !overflow[k]
                && poslist.len() == 1
                && eval_recipe(img, func_table, poslist[0], t.kind, t.bias, edelta)
                    == Some(t.target);
            let consensus_ok = !overflow[k]
                && !poslist.is_empty()
                && poslist.iter().all(|&p| {
                    eval_recipe(img, func_table, p, t.kind, t.bias, edelta) == Some(t.target)
                });
            let accept = if consensus { consensus_ok } else { unique_ok };
            if accept {
                t.first = poslist.first().copied();
                t.count = poslist.len() as u16;
                t.anchor = Some(anchors[k]);
                t.delta = edelta;
                t.sig = Some(std::mem::replace(
                    &mut sigs[k],
                    Sig { bytes: Vec::new(), mask: Vec::new(), lead_trim: 0 },
                ));
                accepted += 1;
            } else {
                if poslist.len() > 1 || overflow[k] {
                    amb += 1;
                }
                t.count = poslist.len() as u16;
                if t.first.is_none() {
                    t.first = poslist.first().copied();
                }
                t.idx += 1;
            }
        }
        let pending = tasks
            .iter()
            .filter(|t| t.sig.is_none() && t.idx < t.lengths.len())
            .count();
        let _ = label;
        if pending == 0 {
            break;
        }
        if accepted == 0 && amb == 0 {
            break;
        }
    }
    if !consensus {
        return;
    }
    for t in tasks.iter() {
        if t.sig.is_none() {
            eprintln!(
                "{} FAIL qual={} start={:#x} kind={} delta={} idx={}/{} count={} first={} special={}",
                label,
                t.qual,
                t.start,
                t.kind,
                t.delta,
                t.idx,
                t.lengths.len(),
                t.count,
                t.first.map(|v| format!("{:#x}", v)).unwrap_or_else(|| "-".to_string()),
                if t.special.is_some() { "y" } else { "n" }
            );
        }
    }
}

fn solve_two_pass(
    img: &[u8],
    func_table: &[(u64, u64)],
    tasks: &mut Vec<Task>,
    label: &str,
) {
    solve_tasks(img, func_table, tasks, label, false);
    for t in tasks.iter_mut() {
        if t.sig.is_none() {
            t.idx = 0;
            t.first = None;
            t.count = 0;
        }
    }
    solve_tasks(img, func_table, tasks, label, true);
}

fn rs_str(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: gen_recipes <image.exe> <spec.tsv> <out.rs>");
        std::process::exit(2);
    }
    let img_path = &args[1];
    let spec_path = &args[2];
    let out_path = &args[3];
    let img = fs::read(img_path).expect("read image");
    let (code_lo, code_hi, rdata_lo, rdata_hi, pdata_lo, pdata_hi) = section_bounds(&img);
    let func_table = build_function_table(&img, pdata_lo, pdata_hi, code_lo, code_hi);
    let spec = fs::read_to_string(spec_path).expect("read spec");

    let mut r_rows: Vec<(String, u64)> = Vec::new();
    let mut l_rows: Vec<(String, u64, String, u64, u64)> = Vec::new();
    for line in spec.lines() {
        let p: Vec<&str> = line.split('\t').collect();
        if p.is_empty() {
            continue;
        }
        if p[0] == "R" && p.len() >= 3 {
            let v = p[2].parse::<u64>().unwrap_or(0);
            r_rows.push((p[1].to_string(), v));
        } else if p[0] == "L" && p.len() >= 6 {
            let v = p[2].parse::<u64>().unwrap_or(0);
            let fn_rva = p[4].parse::<u64>().unwrap_or(0);
            let insn = p[5].parse::<u64>().unwrap_or(0);
            l_rows.push((p[1].to_string(), v, p[3].to_string(), fn_rva, insn));
        }
    }
    eprintln!(
        "loaded {} image bytes, code {:#x}..{:#x}, rdata {:#x}..{:#x}, funcs={}, spec R={} L={}",
        img.len(),
        code_lo,
        code_hi,
        rdata_lo,
        rdata_hi,
        func_table.len(),
        r_rows.len(),
        l_rows.len()
    );

    let mut data_values: Vec<u64> = Vec::new();
    for &(_, v) in &r_rows {
        if v != 0 && !(v >= code_lo && v < code_hi && decode_at(&img, v).is_some()) {
            data_values.push(v);
        }
    }
    data_values.sort_unstable();
    data_values.dedup();
    let mut probe: HashMap<u64, Vec<(u64, i64)>> = HashMap::new();
    for &v in &data_values {
        let mut d: i64 = -0x400;
        while d <= 0x400 {
            let addr = (v as i64 + d) as u64;
            if addr >= 0x1000 && addr < img.len() as u64 {
                probe.entry(addr).or_default().push((v, -d));
            }
            d += 8;
        }
    }
    let mut refs: HashMap<u64, Vec<(u64, i64)>> = HashMap::new();
    {
        let from = code_lo as usize;
        let to = (code_hi as usize).min(img.len());
        let mut i = from;
        while i + 4 <= to {
            let disp = i32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]);
            let target = (i as i64 + 4 + disp as i64) as u64;
            if target >= 0x1000 && target < img.len() as u64 {
                if let Some(vals) = probe.get(&target) {
                    let mut back = 3usize;
                    while back <= 10 && back <= i {
                        let cand = (i - back) as u64;
                        if let Some(ins) = decode_at(&img, cand) {
                            if cand as usize + ins.len() == i + 4 {
                                let rip = get_displacement(&ins)
                                    .map(|(_, b)| b == Register::RIP)
                                    .unwrap_or(false);
                                if rip {
                                    for &(orig, bias) in vals {
                                        refs.entry(orig).or_default().push((cand, bias));
                                    }
                                }
                                break;
                            }
                        }
                        back += 1;
                    }
                }
            }
            i += 1;
        }
    }
    eprintln!(
        "ref index for data targets: {} targets (of {} data targets)",
        refs.len(),
        data_values.len()
    );

    let mut tasks_r: Vec<Task> = Vec::new();
    let mut r_code_count = 0usize;
    let mut r_ref_count = 0usize;
    let mut r_data_count = 0usize;
    let mut r_fail_candidates = 0usize;
    for (qual, value) in &r_rows {
        let v = *value;
        let is_code = v >= code_lo && v < code_hi && decode_at(&img, v).is_some();
        if is_code {
            add_code_tasks(&mut tasks_r, qual, v, false);
            r_code_count += 1;
        } else {
            let before = tasks_r.len();
            if add_ref_tasks(&mut tasks_r, &img, &refs, qual, v) {
                r_ref_count += 1;
            } else if v < img.len() as u64 {
                tasks_r.push(Task {
                    qual: qual.to_string(),
                    kind: 0,
                    delta: 0,
                    bias: 0,
                    start: v,
                    target: v,
                    special: None,
                    raw_data: true,
                    lengths: CODE_LENGTHS,
                    idx: 0,
                    sig: None,
                    anchor: None,
                    first: None,
                    count: 0,
                });
                r_data_count += 1;
            }
            if tasks_r.len() == before {
                r_fail_candidates += 1;
            }
        }
    }
    eprintln!(
        "R tasks: code={} data-ref={} data-content={} no-candidate={} total-tasks={}",
        r_code_count,
        r_ref_count,
        r_data_count,
        r_fail_candidates,
        tasks_r.len()
    );
    solve_two_pass(&img, &func_table, &mut tasks_r, "R");

    let solved_r: BTreeSet<String> = tasks_r
        .iter()
        .filter(|t| t.sig.is_some())
        .map(|t| t.qual.clone())
        .collect();
    let mut fb_r: Vec<Task> = Vec::new();
    for (qual, value) in &r_rows {
        if solved_r.contains(qual) {
            continue;
        }
        let v = *value;
        if !(v >= code_lo && v < code_hi && decode_at(&img, v).is_some()) {
            continue;
        }
        let (fb, fe) = fn_range(&func_table, v).unwrap_or((v, (v + 0x800).min(code_hi)));
        let end = fe.min(fb.saturating_add(0x800)).min(img.len() as u64);
        let mut boundaries: Vec<u64> = Vec::new();
        let mut cur = v;
        while cur < end {
            match decode_at(&img, cur) {
                Some(ins) => {
                    let l = ins.len();
                    if l == 0 {
                        break;
                    }
                    if cur > v && cur - v >= 16 {
                        boundaries.push(cur);
                    }
                    cur += l as u64;
                }
                None => break,
            }
        }
        if boundaries.is_empty() {
            continue;
        }
        let step = (boundaries.len() / 8).max(1);
        let mut idx = 0usize;
        let mut added = 0usize;
        while idx < boundaries.len() && added < 8 {
            fb_r.push(Task {
                qual: qual.clone(),
                kind: 4,
                delta: 0,
                bias: 0,
                start: boundaries[idx],
                target: fb,
                special: None,
                raw_data: false,
                lengths: CODE_LENGTHS,
                idx: 0,
                sig: None,
                anchor: None,
                first: None,
                count: 0,
            });
            added += 1;
            idx += step;
        }
    }
    eprintln!("R fallback interior tasks: {}", fb_r.len());
    solve_two_pass(&img, &func_table, &mut fb_r, "RF");
    tasks_r.extend(fb_r);

    let mut tasks_l: Vec<Task> = Vec::new();
    let mut l_kind_counts = [0usize; 4];
    for (qual, value, kind, fn_rva, insn) in &l_rows {
        let v = *value;
        if kind == "pat" {
            let is_code = v >= code_lo && v < code_hi && decode_at(&img, v).is_some();
            if is_code {
                tasks_l.push(Task {
                    qual: qual.clone(),
                    kind: 0,
                    delta: 0,
                    bias: 0,
                    start: v,
                    target: v,
                    special: None,
                    raw_data: false,
                    lengths: CODE_LENGTHS,
                    idx: 0,
                    sig: None,
                    anchor: None,
                    first: None,
                    count: 0,
                });
                l_kind_counts[0] += 1;
            }
            continue;
        }
        let ins = match decode_at(&img, *insn) {
            Some(x) => x,
            None => continue,
        };
        let sp = if kind == "disp" {
            if first_non_rip_disp(&ins) != Some(v) {
                continue;
            }
            Special::Disp
        } else {
            if first_imm(&ins) != Some(v) {
                continue;
            }
            Special::Imm
        };
        let lk = if kind == "disp" { 2u8 } else { 3u8 };
        tasks_l.push(Task {
            qual: qual.clone(),
            kind: lk,
            delta: 0,
            bias: 0,
            start: *insn,
            target: v,
            special: Some((*insn, sp)),
            raw_data: false,
            lengths: LAY_LENGTHS,
            idx: 0,
            sig: None,
            anchor: None,
            first: None,
            count: 0,
        });
        l_kind_counts[lk as usize] += 1;
        let _ = fn_rva;
    }
    eprintln!(
        "L tasks: direct={} disp={} imm={} total={}",
        l_kind_counts[0],
        l_kind_counts[2],
        l_kind_counts[3],
        tasks_l.len()
    );
    solve_two_pass(&img, &func_table, &mut tasks_l, "L");

    let solved_l: BTreeSet<String> = tasks_l
        .iter()
        .filter(|t| t.sig.is_some())
        .map(|t| t.qual.clone())
        .collect();
    let mut fb_l: Vec<Task> = Vec::new();
    for (qual, value, kind, fn_rva, insn) in &l_rows {
        if solved_l.contains(qual) || kind == "pat" {
            continue;
        }
        let v = *value;
        let ins = match decode_at(&img, *insn) {
            Some(x) => x,
            None => continue,
        };
        let sp = if kind == "disp" {
            if first_non_rip_disp(&ins) != Some(v) {
                continue;
            }
            Special::Disp
        } else {
            if first_imm(&ins) != Some(v) {
                continue;
            }
            Special::Imm
        };
        let lk = if kind == "disp" { 2u8 } else { 3u8 };
        if *fn_rva >= *insn || *fn_rva < code_lo || *fn_rva >= code_hi {
            continue;
        }
        let mut prevs: Vec<u64> = Vec::new();
        let mut cur = *fn_rva;
        let mut reached = false;
        while cur <= *insn {
            if cur == *insn {
                reached = true;
                break;
            }
            match decode_at(&img, cur) {
                Some(x) => {
                    let l = x.len();
                    if l == 0 {
                        break;
                    }
                    if *insn - cur >= 4 && *insn - cur <= 640 {
                        prevs.push(cur);
                    }
                    cur += l as u64;
                }
                None => break,
            }
        }
        if !reached {
            continue;
        }
        let thresholds: [u64; 9] = [0, 16, 48, 96, 140, 200, 280, 380, 520];
        let mut picked_starts: Vec<u64> = Vec::new();
        let mut ri = 0usize;
        for &th in &thresholds {
            while ri < prevs.len() && *insn - prevs[prevs.len() - 1 - ri] < th {
                ri += 1;
            }
            if ri < prevs.len() {
                let st = prevs[prevs.len() - 1 - ri];
                if !picked_starts.contains(&st) {
                    picked_starts.push(st);
                }
                ri += 1;
            }
        }
        for st in picked_starts {
            fb_l.push(Task {
                qual: qual.clone(),
                kind: lk,
                delta: (*insn - st) as i32,
                bias: 0,
                start: st,
                target: v,
                special: Some((*insn, sp)),
                raw_data: false,
                lengths: PREPEND_LENGTHS,
                idx: 0,
                sig: None,
                anchor: None,
                first: None,
                count: 0,
            });
        }
    }
    eprintln!("L fallback prepend tasks: {}", fb_l.len());
    solve_two_pass(&img, &func_table, &mut fb_l, "LF");
    tasks_l.extend(fb_l);

    let mut blob_bytes: Vec<u8> = Vec::new();
    let mut blob_mask: Vec<u8> = Vec::new();
    let mut rows_r: Vec<String> = Vec::new();
    let mut rows_l: Vec<String> = Vec::new();
    let mut ok_r_quals: BTreeSet<String> = BTreeSet::new();
    let mut ok_l_quals: BTreeSet<String> = BTreeSet::new();
    let mut task_order_r = Vec::new();
    for (i, t) in tasks_r.iter().enumerate() {
        if t.sig.is_some() {
            task_order_r.push(i);
        }
    }
    for &i in &task_order_r {
        let t = &tasks_r[i];
        let s = t.sig.as_ref().unwrap();
        let (ao, al) = t.anchor.unwrap();
        let off = blob_bytes.len();
        blob_bytes.extend_from_slice(&s.bytes);
        blob_mask.extend_from_slice(&s.mask);
        rows_r.push(format!(
            "    SigRow {{ qual: {}, off: {}, len: {}, anchor_off: {}, anchor_len: {}, kind: {}, delta: {}, bias: {} }},",
            rs_str(&t.qual),
            off,
            s.bytes.len(),
            ao,
            al,
            t.kind,
            t.delta,
            t.bias
        ));
        ok_r_quals.insert(t.qual.clone());
    }
    let mut task_order_l = Vec::new();
    for (i, t) in tasks_l.iter().enumerate() {
        if t.sig.is_some() {
            task_order_l.push(i);
        }
    }
    for &i in &task_order_l {
        let t = &tasks_l[i];
        let s = t.sig.as_ref().unwrap();
        let (ao, al) = t.anchor.unwrap();
        let off = blob_bytes.len();
        blob_bytes.extend_from_slice(&s.bytes);
        blob_mask.extend_from_slice(&s.mask);
        rows_l.push(format!(
            "    SigRow {{ qual: {}, off: {}, len: {}, anchor_off: {}, anchor_len: {}, kind: {}, delta: {}, bias: {} }},",
            rs_str(&t.qual),
            off,
            s.bytes.len(),
            ao,
            al,
            t.kind,
            t.delta,
            t.bias
        ));
        ok_l_quals.insert(t.qual.clone());
    }

    let mut rtti_rows: Vec<(String, Vec<u8>)> = Vec::new();
    for (qual, value) in &r_rows {
        if ok_r_quals.contains(qual) {
            continue;
        }
        let v = *value as usize;
        if v + 24 > img.len() {
            continue;
        }
        if rd32(&img, v) != 1
            || rd32(&img, v + 4) != 0
            || rd32(&img, v + 8) != 0
            || rd32(&img, v + 20) as usize != v
        {
            continue;
        }
        let td = rd32(&img, v + 12) as usize;
        if td + 16 >= img.len() {
            continue;
        }
        let mut end = td + 16;
        while end < img.len() && img[end] != 0 {
            end += 1;
        }
        if end >= img.len() {
            continue;
        }
        let name = &img[td + 16..=end];
        if name.len() < 4 || &name[..3] != b".?A" {
            continue;
        }
        rtti_rows.push((qual.clone(), name.to_vec()));
    }
    eprintln!("RTTI rows: {}", rtti_rows.len());

    for (qual, _) in &r_rows {
        if !ok_r_quals.contains(qual) && !rtti_rows.iter().any(|(q, _)| q == qual) {
            eprintln!("R MISS {}", qual);
        }
    }
    for (qual, _, _, _, _) in &l_rows {
        if !ok_l_quals.contains(qual) {
            eprintln!("L MISS {}", qual);
        }
    }

    let mut out = String::new();
    out.push_str("#[derive(Clone, Copy)]\n");
    out.push_str("pub struct SigRow { pub qual: &'static str, pub off: u32, pub len: u16, pub anchor_off: u16, pub anchor_len: u16, pub kind: u8, pub delta: i32, pub bias: i32 }\n\n");
    out.push_str("pub static K_SIG_BYTES: &[u8] = &[\n");
    for chunk in blob_bytes.chunks(32) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{:02X},", b));
        }
        out.push('\n');
    }
    out.push_str("];\n\n");
    out.push_str("pub static K_SIG_MASK: &[u8] = &[\n");
    for chunk in blob_mask.chunks(32) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{:02X},", b));
        }
        out.push('\n');
    }
    out.push_str("];\n\n");
    out.push_str("pub static K_SIG_ROWS: &[SigRow] = &[\n");
    for r in &rows_r {
        out.push_str(r);
        out.push('\n');
    }
    out.push_str("];\n\n");
    out.push_str("pub static K_LAY_SIG_ROWS: &[SigRow] = &[\n");
    for r in &rows_l {
        out.push_str(r);
        out.push('\n');
    }
    out.push_str("];\n\n");
    out.push_str("#[derive(Clone, Copy)]\n");
    out.push_str("pub struct RttiRow { pub qual: &'static str, pub name: &'static [u8] }\n\n");
    out.push_str("pub static K_RTTI_ROWS: &[RttiRow] = &[\n");
    for (qual, name) in &rtti_rows {
        out.push_str(&format!(
            "    RttiRow {{ qual: {}, name: b\"{}\" }},\n",
            rs_str(qual),
            name.iter()
                .map(|&b| {
                    if b == b'"' || b == b'\\' {
                        format!("\\{}", b as char)
                    } else if (0x20..0x7f).contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("\\x{:02x}", b)
                    }
                })
                .collect::<String>()
        ));
    }
    out.push_str("];\n");
    fs::write(Path::new(out_path), out).expect("write out");
    eprintln!(
        "wrote {} rowsR={} uniqueR={} rowsL={} uniqueL={} blob={}b",
        out_path,
        task_order_r.len(),
        ok_r_quals.len(),
        task_order_l.len(),
        ok_l_quals.len(),
        blob_bytes.len()
    );
    let _ = std::io::stdout().flush();
}
