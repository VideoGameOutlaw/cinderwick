//! Per-instruction abstract semantics: ALU and pointer arithmetic, memory
//! access checks, helper calls, BPF-to-BPF calls and branch refinement.

use super::cfg::helper_args;
use super::state::*;
use super::{Flow, MAX_CALL_FRAMES, Verifier};
use crate::insn::*;
use crate::scalar::{self, Scalar};
use crate::vm::{CTX_DATA, CTX_DATA_END, CTX_IFINDEX, CTX_MARK, CTX_RX_QUEUE, STACK_SIZE};

type R<T> = Result<T, String>;

/// Largest fixed or variable offset allowed on a pointer.
const MAX_OFF: i64 = 1 << 29;
const MAX_PACKET_OFF: u64 = 0xffff;

enum Acc {
    Read,
    Write(Reg),
    Atomic,
}

fn read(st: &State, r: u8) -> R<Reg> {
    let reg = st.cur().regs[r as usize];
    if reg.ty == RegType::NotInit { Err(format!("R{r} !read_ok")) } else { Ok(reg) }
}

fn writable(r: u8) -> R<()> {
    if r == 10 { Err("frame pointer is read only".into()) } else { Ok(()) }
}

fn set(st: &mut State, r: u8, reg: Reg) {
    st.cur_mut().regs[r as usize] = reg;
}

pub(crate) fn step(v: &mut Verifier, st: &mut State, pc: usize, i: Insn) -> R<Flow> {
    match i.class() {
        CLS_ALU | CLS_ALU64 => alu(v, st, i).map(|_| Flow::Next(pc + 1)),
        CLS_LD => {
            writable(i.dst)?;
            if i.src == PSEUDO_MAP {
                if i.imm < 0 || i.imm as usize >= v.prog.maps.len() {
                    return Err(format!("fd {} is not pointing to valid bpf_map", i.imm));
                }
                set(st, i.dst, Reg::ptr(RegType::MapPtr(i.imm as u16), 0));
            } else {
                let hi = v.prog.insns[pc + 1].imm;
                set(st, i.dst, Reg::scalar(Scalar::constant(((hi as u32 as u64) << 32) | i.imm as u32 as u64)));
            }
            Ok(Flow::Next(pc + 2))
        }
        CLS_LDX => {
            writable(i.dst)?;
            let r = mem_access(v, st, i.src, i.off as i64, size_bytes(i.size()), Acc::Read)?;
            set(st, i.dst, r.unwrap());
            Ok(Flow::Next(pc + 1))
        }
        CLS_ST => {
            let val = Reg::scalar(Scalar::constant(i.imm as i64 as u64));
            mem_access(v, st, i.dst, i.off as i64, size_bytes(i.size()), Acc::Write(val))?;
            Ok(Flow::Next(pc + 1))
        }
        CLS_STX if i.mode() == MODE_ATOMIC => atomic(v, st, i).map(|_| Flow::Next(pc + 1)),
        CLS_STX => {
            let val = read(st, i.src)?;
            mem_access(v, st, i.dst, i.off as i64, size_bytes(i.size()), Acc::Write(val))?;
            Ok(Flow::Next(pc + 1))
        }
        _ => jump(v, st, pc, i),
    }
}

fn alu(v: &mut Verifier, st: &mut State, i: Insn) -> R<()> {
    let w32 = i.class() == CLS_ALU;
    let op = i.op();
    let bugs = v.opts.bugs.scalar();
    writable(i.dst)?;
    if op == END || op == NEG {
        let d = read(st, i.dst)?;
        if d.ty.is_ptr() {
            return Err(format!("R{} pointer arithmetic with {} prohibited", i.dst, if op == END { "byte swap" } else { "neg" }));
        }
        let r = if op == END { scalar::endian(&d.s, i.is_x(), i.imm as u32) } else { scalar::alu(NEG, &d.s, &d.s, w32, bugs) };
        set(st, i.dst, Reg::scalar(r));
        return Ok(());
    }
    let width = if w32 { 32 } else { 64 };
    let src = if i.is_x() {
        read(st, i.src)?
    } else {
        if (op == DIV || op == MOD) && i.imm == 0 {
            return Err("div by zero".into());
        }
        if matches!(op, LSH | RSH | ARSH) && i.imm as u32 >= width {
            return Err(format!("invalid shift {}", i.imm));
        }
        Reg::scalar(Scalar::constant(i.imm as i64 as u64))
    };
    if op == MOV {
        if w32 {
            let s = if src.ty.is_ptr() { Scalar::of_size(4) } else { scalar::alu(MOV, &Scalar::unknown(), &src.s, true, bugs) };
            set(st, i.dst, Reg::scalar(s));
        } else {
            let mut s = src;
            // Copies of an unknown scalar share an id so a later branch refines both.
            if i.is_x() && s.ty == RegType::Scalar && !s.s.is_const() {
                if s.id == 0 {
                    s.id = v.fresh_id();
                    st.cur_mut().regs[i.src as usize].id = s.id;
                }
            } else if s.ty == RegType::Scalar {
                s.id = 0;
            }
            set(st, i.dst, s);
        }
        return Ok(());
    }
    let d = read(st, i.dst)?;
    if d.ty.is_ptr() || src.ty.is_ptr() {
        let r = ptr_alu(v, i, d, src, w32)?;
        set(st, i.dst, r);
        return Ok(());
    }
    set(st, i.dst, Reg::scalar(scalar::alu(op, &d.s, &src.s, w32, bugs)));
    Ok(())
}

fn op_name(op: u8) -> &'static str {
    match op {
        ADD => "+",
        SUB => "-",
        MUL => "*",
        DIV => "/",
        OR => "|",
        AND => "&",
        LSH => "<<",
        RSH => ">>",
        MOD => "%",
        XOR => "^",
        ARSH => "s>>",
        _ => "?",
    }
}

fn ptr_alu(v: &mut Verifier, i: Insn, d: Reg, s: Reg, w32: bool) -> R<Reg> {
    let op = i.op();
    let dst = i.dst;
    if w32 {
        return Err(format!("R{dst} 32-bit pointer arithmetic prohibited"));
    }
    match (d.ty.is_ptr(), s.ty.is_ptr()) {
        (true, true) => {
            if op == SUB && d.ty == s.ty && !matches!(d.ty, RegType::MapValueOrNull(_)) {
                Ok(Reg::scalar(Scalar::unknown()))
            } else {
                Err(format!("R{dst} pointer arithmetic with {} of two pointers prohibited", op_name(op)))
            }
        }
        (false, true) => {
            if op == ADD {
                adjust_ptr(v, dst, s, &d.s, ADD)
            } else {
                Err(format!("R{dst} tried to {} pointer from scalar", if op == SUB { "subtract" } else { "combine" }))
            }
        }
        _ => {
            if op == ADD || op == SUB {
                adjust_ptr(v, dst, d, &s.s, op)
            } else {
                Err(format!("R{dst} pointer arithmetic with {} operator prohibited", op_name(op)))
            }
        }
    }
}

/// Pointer plus or minus a scalar (kernel `adjust_ptr_min_max_vals`).
fn adjust_ptr(v: &mut Verifier, dst: u8, mut p: Reg, s: &Scalar, op: u8) -> R<Reg> {
    match p.ty {
        RegType::MapValueOrNull(_) => {
            return Err(format!("R{dst} pointer arithmetic on map_value_or_null prohibited, null-check it first"));
        }
        RegType::PacketEnd => return Err(format!("R{dst} pointer arithmetic on pkt_end prohibited")),
        RegType::MapPtr(_) => return Err(format!("R{dst} pointer arithmetic on map_ptr prohibited")),
        RegType::Ctx if !s.is_const() => return Err(format!("R{dst} variable ctx access var_off={} disallowed", s.var_off)),
        _ => {}
    }
    if s.is_const() {
        let c = s.value() as i64 as i128;
        let off = if op == ADD { p.off as i128 + c } else { p.off as i128 - c };
        if off.abs() >= MAX_OFF as i128 {
            return Err(format!("R{dst} pointer offset {off} is out of bounds"));
        }
        p.off = off as i64;
        return Ok(p);
    }
    // Kernel `check_reg_sane_offset`: the variable part must stay within
    // +-2^29, so a pointer can never leave its region or wrap around.
    let name = p.ty.name();
    if s.b64.smin == i64::MIN {
        return Err(format!("R{dst} math between {name} pointer and register with unbounded min value is not allowed"));
    }
    p.s = scalar::alu(op, &p.s, s, false, v.opts.bugs.scalar());
    let b = p.s.b64;
    if b.smin <= -MAX_OFF || b.smax >= MAX_OFF {
        let bad = if b.smin <= -MAX_OFF { b.smin } else { b.smax };
        return Err(format!("R{dst} value {bad} makes {name} pointer be out of bounds"));
    }
    if p.ty == RegType::Packet {
        p.id = v.fresh_id();
        p.range = 0;
    }
    Ok(p)
}

/// Stack byte `o` (negative) lives in slot `(-o-1)/8` at byte `o + 8(k+1)`.
fn slot_of(o: i64) -> (usize, u32) {
    let k = ((-o - 1) / 8) as usize;
    (k, (o + 8 * (k as i64 + 1)) as u32)
}

fn stack_read(fr: &Frame, o: i64, size: usize) -> R<Reg> {
    if size == 8
        && o % 8 == 0
        && let Some(r) = fr.slot(slot_of(o).0).spill
    {
        return Ok(r);
    }
    for j in 0..size as i64 {
        let (k, b) = slot_of(o + j);
        let s = fr.slot(k);
        match s.spill {
            Some(r) if r.ty.is_ptr() => {
                return Err(format!("invalid size of register fill at fp{}: partial read of a spilled pointer", o + j));
            }
            Some(_) => {}
            None if s.init & (1 << b) == 0 => return Err(format!("invalid read from stack off {o}+{j} size {size}")),
            None => {}
        }
    }
    Ok(Reg::scalar(Scalar::of_size(size)))
}

fn stack_write(fr: &mut Frame, o: i64, size: usize, val: Option<Reg>) {
    if size == 8 && o % 8 == 0 {
        *fr.slot_mut(slot_of(o).0) = Slot { spill: val, init: 0xff };
        return;
    }
    for j in 0..size as i64 {
        let (k, b) = slot_of(o + j);
        let s = fr.slot_mut(k);
        if s.spill.take().is_some() {
            s.init = 0xff;
        }
        s.init |= 1 << b;
    }
}

fn mem_access(v: &mut Verifier, st: &mut State, regno: u8, insn_off: i64, size: usize, acc: Acc) -> R<Option<Reg>> {
    let p = read(st, regno)?;
    let off = p.off + insn_off;
    let leak = |what: &str| -> R<()> {
        if let Acc::Write(val) = &acc
            && val.ty.is_ptr()
        {
            return Err(format!("storing a pointer through R{regno} leaks addr into {what}"));
        }
        Ok(())
    };
    let scalar = Some(Reg::scalar(Scalar::of_size(size)));
    match p.ty {
        RegType::Ctx => {
            leak("ctx")?;
            let bad = || format!("invalid bpf_context access off={off} size={size}");
            match acc {
                Acc::Read => Ok(Some(match (off as usize, size) {
                    _ if off < 0 => return Err(bad()),
                    (CTX_DATA, 8) => Reg::ptr(RegType::Packet, 0),
                    (CTX_DATA_END, 8) => Reg::ptr(RegType::PacketEnd, 0),
                    (CTX_IFINDEX, 4) | (CTX_RX_QUEUE, 4) | (CTX_MARK, 4) | (28, 4) => Reg::scalar(Scalar::of_size(4)),
                    (CTX_MARK, 8) => Reg::scalar(Scalar::unknown()),
                    _ => return Err(bad()),
                })),
                Acc::Write(_) => match (off, size) {
                    (24, 8) | (24, 4) | (28, 4) => Ok(None),
                    _ => Err(bad()),
                },
                Acc::Atomic => Err(format!("BPF_ATOMIC stores into R{regno} ctx is not allowed")),
            }
        }
        RegType::Stack(f) => {
            if !p.s.is_const() {
                return Err(format!("R{regno} variable stack access prohibited, var_off={}", p.s.var_off));
            }
            let o = off + p.s.value() as i64;
            if o < -(STACK_SIZE as i64) || o + size as i64 > 0 {
                return Err(format!("invalid stack off={o} size={size}"));
            }
            let fr = &mut st.frames[f as usize];
            match acc {
                Acc::Read => stack_read(fr, o, size).map(Some),
                Acc::Write(val) => {
                    if val.ty.is_ptr() {
                        if size != 8 || o % 8 != 0 {
                            return Err(format!("invalid size of register spill: R{regno} off={o} size={size}"));
                        }
                        if let RegType::Stack(vf) = val.ty
                            && vf > f
                        {
                            return Err("cannot spill pointers to stack into stack frame of the caller".into());
                        }
                    }
                    let keep = val.ty.is_ptr() || size == 8;
                    stack_write(fr, o, size, keep.then_some(val));
                    Ok(None)
                }
                Acc::Atomic => {
                    if size == 8
                        && o % 8 == 0
                        && let Some(r) = fr.slot(slot_of(o).0).spill
                        && r.ty.is_ptr()
                    {
                        return Err(format!("attempt to do an atomic operation on a spilled pointer at fp{o}"));
                    }
                    stack_read(fr, o, size)?;
                    stack_write(fr, o, size, None);
                    if size == 8 && o % 8 == 0 {
                        fr.slot_mut(slot_of(o).0).spill = None;
                    }
                    Ok(None)
                }
            }
        }
        RegType::MapValue(m) => {
            leak("map")?;
            let vs = v.prog.maps[m as usize].value_size as i128;
            let b = p.s.b64;
            if (off as i128 + b.smin as i128) < 0 {
                return Err(format!("R{regno} min value is negative, either use unsigned index or do a if (index >=0) check."));
            }
            if b.umax > MAX_OFF as u64 {
                return Err(format!("R{regno} unbounded memory access, make sure to bounds check any such access"));
            }
            let hi = off as i128 + b.umax as i128 + size as i128;
            if hi > vs {
                return Err(format!("invalid access to map value, value_size={vs} off={} size={size}", hi - size as i128));
            }
            Ok(if matches!(acc, Acc::Read) { scalar } else { None })
        }
        RegType::Packet => {
            leak("packet")?;
            if matches!(acc, Acc::Atomic) {
                return Err(format!("BPF_ATOMIC stores into R{regno} pkt is not allowed"));
            }
            let b = p.s.b64;
            if b.smin < 0 {
                return Err(format!("R{regno} min value is negative, either use unsigned index or do a if (index >=0) check."));
            }
            if b.umax > MAX_PACKET_OFF {
                return Err(format!("R{regno} unbounded memory access, make sure to bounds check any such access"));
            }
            if off < 0 || off + size as i64 > p.range {
                return Err(format!("invalid access to packet, off={off} size={size}, R{regno}(id={},off={},r={})", p.id, p.off, p.range));
            }
            Ok(if matches!(acc, Acc::Read) { scalar } else { None })
        }
        t => Err(format!("R{regno} invalid mem access '{}'", t.name())),
    }
}

fn atomic(v: &mut Verifier, st: &mut State, i: Insn) -> R<()> {
    let size = size_bytes(i.size());
    let src = read(st, i.src)?;
    if src.ty.is_ptr() {
        return Err(format!("R{} leaks addr into mem", i.src));
    }
    let cmp = i.imm == ATOMIC_CMPXCHG;
    if cmp && read(st, 0)?.ty.is_ptr() {
        return Err("R0 leaks addr into mem".into());
    }
    let fetch = i.imm & ATOMIC_FETCH != 0;
    if fetch && !cmp {
        writable(i.src)?;
    }
    mem_access(v, st, i.dst, i.off as i64, size, Acc::Atomic)?;
    if cmp {
        set(st, 0, Reg::scalar(Scalar::of_size(size)));
    } else if fetch {
        set(st, i.src, Reg::scalar(Scalar::of_size(size)));
    }
    Ok(())
}

fn check_mem_arg(v: &mut Verifier, st: &mut State, regno: u8, size: usize) -> R<()> {
    let r = st.cur().regs[regno as usize];
    if !matches!(r.ty, RegType::Stack(_) | RegType::MapValue(_) | RegType::Packet) {
        return Err(format!("R{regno} type={} expected=fp, pkt, map_value", r.ty.name()));
    }
    mem_access(v, st, regno, 0, size, Acc::Read).map(|_| ())
}

fn helper(v: &mut Verifier, st: &mut State, id: i32) -> R<()> {
    let nargs = helper_args(id).ok_or(format!("invalid func unknown#{id}"))?;
    for r in 1..=nargs as u8 {
        read(st, r)?;
    }
    let regs = st.cur().regs;
    let expect_scalar =
        |r: usize| -> R<()> { if regs[r].ty.is_ptr() { Err(format!("R{r} type={} expected=scalar", regs[r].ty.name())) } else { Ok(()) } };
    let ret = match id {
        HELPER_MAP_LOOKUP | HELPER_MAP_UPDATE | HELPER_MAP_DELETE => {
            let RegType::MapPtr(m) = regs[1].ty else {
                return Err(format!("R1 type={} expected=map_ptr", regs[1].ty.name()));
            };
            let def = v.prog.maps[m as usize].clone();
            check_mem_arg(v, st, 2, def.key_size as usize)?;
            if id == HELPER_MAP_UPDATE {
                check_mem_arg(v, st, 3, def.value_size as usize)?;
                expect_scalar(4)?;
            }
            if id == HELPER_MAP_LOOKUP {
                Reg { ty: RegType::MapValueOrNull(m), off: 0, s: Scalar::constant(0), id: v.fresh_id(), range: 0 }
            } else {
                Reg::scalar(Scalar::unknown())
            }
        }
        HELPER_KTIME => Reg::scalar(Scalar::unknown()),
        HELPER_TRACE => {
            let sz = regs[2];
            if sz.ty != RegType::Scalar || !sz.s.is_const() || sz.s.value() == 0 || sz.s.value() > 128 {
                return Err(format!("R2 type={} expected=const size 1..128, got {sz}", sz.ty.name()));
            }
            check_mem_arg(v, st, 1, sz.s.value() as usize)?;
            for r in 3..=5 {
                expect_scalar(r)?;
            }
            Reg::scalar(Scalar::unknown())
        }
        _ => {
            if regs[1].ty != RegType::Ctx || regs[1].off != 0 {
                return Err(format!("R1 type={} expected=ctx(off=0)", regs[1]));
            }
            expect_scalar(2)?;
            if !v.opts.bugs.pkt_not_invalidated {
                // The packet may have moved: every packet pointer is now unusable.
                st.for_each_reg(|r| {
                    if matches!(r.ty, RegType::Packet | RegType::PacketEnd) {
                        *r = Reg::scalar(Scalar::unknown());
                    }
                });
            }
            Reg::scalar(Scalar::unknown())
        }
    };
    let fr = st.cur_mut();
    for r in 1..=5 {
        fr.regs[r] = Reg::not_init();
    }
    fr.regs[0] = ret;
    Ok(())
}

fn jump(v: &mut Verifier, st: &mut State, pc: usize, i: Insn) -> R<Flow> {
    let target = (pc as i64 + 1 + i.off as i64) as usize;
    let fall = pc + 1;
    match i.op() {
        JA => return Ok(Flow::Next(target)),
        EXIT => {
            let r0 = read(st, 0)?;
            if r0.ty.is_ptr() {
                return Err("R0 leaks addr as return value".into());
            }
            return Ok(Flow::Exit);
        }
        CALL if i.src == PSEUDO_CALL => {
            if st.frames.len() >= MAX_CALL_FRAMES {
                return Err(format!("the call stack of {MAX_CALL_FRAMES} frames is too deep"));
            }
            let caller = st.cur().regs;
            let mut fr = Frame::new(pc, st.frames.len() as u8);
            fr.regs[1..6].copy_from_slice(&caller[1..6]);
            st.frames.push(fr);
            return Ok(Flow::Next((pc as i64 + 1 + i.imm as i64) as usize));
        }
        CALL => {
            helper(v, st, i.imm)?;
            return Ok(Flow::Next(pc + 1));
        }
        _ => {}
    }
    let w32 = i.class() == CLS_JMP32;
    let op = i.op();
    let a = read(st, i.dst)?;
    let b = if i.is_x() { read(st, i.src)? } else { Reg::scalar(Scalar::constant(i.imm as i64 as u64)) };
    if a.ty == RegType::Scalar && b.ty == RegType::Scalar {
        if let Some(t) = scalar::branch_taken(op, &a.s, &b.s, w32) {
            return Ok(Flow::Next(if t { target } else { fall }));
        }
        let (mut ta, mut tb, mut fa, mut fb) = (a.s, b.s, a.s, b.s);
        let mut tok = scalar::refine(op, &mut ta, &mut tb, w32);
        let mut fok = scalar::refine_false(op, &mut fa, &mut fb, w32);
        if v.opts.bugs.branch_wrong_side && matches!(op, JGT | JGE | JLT | JLE) {
            std::mem::swap(&mut tok, &mut fok);
            std::mem::swap(&mut ta, &mut fa);
            std::mem::swap(&mut tb, &mut fb);
        }
        let src_reg = i.is_x().then_some(i.src);
        let apply = |s: &mut State, x: Scalar, y: Scalar| {
            set_scalar(s, i.dst, a.id, x);
            if let Some(r) = src_reg {
                set_scalar(s, r, b.id, y);
            }
        };
        return Ok(match (tok, fok) {
            (true, true) => {
                let mut ts = st.clone();
                apply(&mut ts, ta, tb);
                apply(st, fa, fb);
                Flow::Branch(fall, target, Box::new(ts))
            }
            (true, false) => {
                apply(st, ta, tb);
                Flow::Next(target)
            }
            (false, true) => {
                apply(st, fa, fb);
                Flow::Next(fall)
            }
            // Both outcomes impossible: the incoming state is already empty.
            (false, false) => Flow::Next(fall),
        });
    }
    if !w32 && matches!(op, JGT | JGE | JLT | JLE) {
        let pair = match (a.ty, b.ty) {
            (RegType::Packet, RegType::PacketEnd) => Some((a, true)),
            (RegType::PacketEnd, RegType::Packet) => Some((b, false)),
            _ => None,
        };
        if let Some((p, pkt_is_dst)) = pair {
            // Which outcome proves `pkt <= end` (strict: `pkt < end`).
            let (on_true, strict) = match (pkt_is_dst, op) {
                (true, JGT) => (false, false),
                (true, JGE) => (false, true),
                (true, JLT) => (true, true),
                (true, JLE) => (true, false),
                (false, JGT) => (true, true),
                (false, JGE) => (true, false),
                (false, JLT) => (false, false),
                _ => (false, true),
            };
            let range = p.off + strict as i64;
            let mut ts = st.clone();
            mark_pkt_range(if on_true { &mut ts } else { st }, p.id, range);
            return Ok(Flow::Branch(fall, target, Box::new(ts)));
        }
    }
    if !w32 && matches!(op, JEQ | JNE) {
        let zero = |r: &Reg| r.ty == RegType::Scalar && r.s.is_const() && r.s.value() == 0;
        let nullable = match (a.ty, b.ty) {
            (RegType::MapValueOrNull(_), _) if zero(&b) => Some(a.id),
            (_, RegType::MapValueOrNull(_)) if zero(&a) => Some(b.id),
            _ => None,
        };
        if let Some(id) = nullable {
            let mut ts = st.clone();
            let both = v.opts.bugs.null_check_both_branches;
            let (null_side, other) = if op == JEQ { (&mut ts, st) } else { (st, &mut ts) };
            mark_null(null_side, id, !both);
            mark_null(other, id, false);
            return Ok(Flow::Branch(fall, target, Box::new(ts)));
        }
        let never_null = |r: &Reg| r.ty.is_ptr() && !matches!(r.ty, RegType::MapValueOrNull(_));
        if (never_null(&a) && zero(&b)) || (never_null(&b) && zero(&a)) {
            return Ok(Flow::Next(if op == JEQ { fall } else { target }));
        }
    }
    Ok(Flow::Branch(fall, target, Box::new(st.clone())))
}

/// Writes a refined scalar to `r` and to every scalar sharing its id.
fn set_scalar(st: &mut State, r: u8, id: u32, s: Scalar) {
    st.cur_mut().regs[r as usize].s = s;
    if id != 0 {
        st.for_each_reg(|x| {
            if x.ty == RegType::Scalar && x.id == id {
                x.s = s;
            }
        });
    }
}

fn mark_pkt_range(st: &mut State, id: u32, range: i64) {
    st.for_each_reg(|r| {
        if r.ty == RegType::Packet && r.id == id {
            r.range = r.range.max(range);
        }
    });
}

fn mark_null(st: &mut State, id: u32, is_null: bool) {
    st.for_each_reg(|r| {
        if let RegType::MapValueOrNull(m) = r.ty
            && r.id == id
        {
            *r = if is_null { Reg::scalar(Scalar::constant(0)) } else { Reg { ty: RegType::MapValue(m), id: 0, ..*r } };
        }
    });
}
