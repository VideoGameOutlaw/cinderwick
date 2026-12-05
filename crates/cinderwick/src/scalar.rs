//! Abstract scalars: a tnum plus signed and unsigned ranges for the full 64
//! bits and for the low 32-bit subregister, kept consistent with each other
//! the way the kernel's `reg_bounds_sync` does.

use crate::insn::*;
use crate::tnum::Tnum;

/// Unsigned and signed bounds at one width. For the 32-bit subregister the
/// values are stored widened: `umin..umax` within `0..=u32::MAX` and
/// `smin..smax` within the `i32` range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bounds {
    pub umin: u64,
    pub umax: u64,
    pub smin: i64,
    pub smax: i64,
}

impl Bounds {
    pub fn full(bits: u32) -> Bounds {
        if bits == 32 {
            Bounds { umin: 0, umax: u32::MAX as u64, smin: i32::MIN as i64, smax: i32::MAX as i64 }
        } else {
            Bounds { umin: 0, umax: u64::MAX, smin: i64::MIN, smax: i64::MAX }
        }
    }
    fn umax_w(bits: u32) -> u128 {
        if bits == 32 { u32::MAX as u128 } else { u64::MAX as u128 }
    }
    fn srange(bits: u32) -> (i128, i128) {
        if bits == 32 { (i32::MIN as i128, i32::MAX as i128) } else { (i64::MIN as i128, i64::MAX as i128) }
    }
    fn with_u(self, lo: u128, hi: u128, bits: u32) -> Bounds {
        if hi <= Self::umax_w(bits) && lo <= hi {
            Bounds { umin: lo as u64, umax: hi as u64, ..self }
        } else {
            let f = Bounds::full(bits);
            Bounds { umin: f.umin, umax: f.umax, ..self }
        }
    }
    fn with_s(self, lo: i128, hi: i128, bits: u32) -> Bounds {
        let (mn, mx) = Self::srange(bits);
        if lo >= mn && hi <= mx && lo <= hi {
            Bounds { smin: lo as i64, smax: hi as i64, ..self }
        } else {
            let f = Bounds::full(bits);
            Bounds { smin: f.smin, smax: f.smax, ..self }
        }
    }
    pub fn is_empty(&self) -> bool {
        self.umin > self.umax || self.smin > self.smax
    }
    pub fn contains(&self, o: &Bounds) -> bool {
        self.umin <= o.umin && o.umax <= self.umax && self.smin <= o.smin && o.smax <= self.smax
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Scalar {
    pub var_off: Tnum,
    pub b64: Bounds,
    pub b32: Bounds,
}

/// The planted bugs that live in scalar tracking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScalarBugs {
    pub tnum_add_carry: bool,
    pub alu32_keeps_64bit_bounds: bool,
}

impl Scalar {
    pub fn unknown() -> Scalar {
        Scalar { var_off: Tnum::UNKNOWN, b64: Bounds::full(64), b32: Bounds::full(32) }
    }
    pub fn constant(v: u64) -> Scalar {
        let lo = v as u32 as u64;
        Scalar {
            var_off: Tnum::constant(v),
            b64: Bounds { umin: v, umax: v, smin: v as i64, smax: v as i64 },
            b32: Bounds { umin: lo, umax: lo, smin: v as u32 as i32 as i64, smax: v as u32 as i32 as i64 },
        }
    }
    /// An unknown value that fits in `bytes` bytes (zero-extended load).
    pub fn of_size(bytes: usize) -> Scalar {
        if bytes >= 8 {
            return Scalar::unknown();
        }
        let max = (1u64 << (8 * bytes)) - 1;
        let mut s = Scalar::unknown();
        s.var_off = Tnum::new(0, max);
        s.sync();
        s
    }
    pub fn is_const(&self) -> bool {
        self.var_off.is_const()
    }
    pub fn value(&self) -> u64 {
        self.var_off.value
    }
    /// Whether the 32-bit (if `is32`) or 64-bit view is a single known value.
    fn view(&self, is32: bool) -> (Tnum, Bounds) {
        if is32 { (self.var_off.subreg(), self.b32) } else { (self.var_off, self.b64) }
    }

    fn update_bounds(&mut self) {
        let t = self.var_off.subreg();
        let w = &mut self.b32;
        w.smin = w.smin.max((t.value | (t.mask & 0x8000_0000)) as u32 as i32 as i64);
        w.smax = w.smax.min((t.value | (t.mask & 0x7fff_ffff)) as u32 as i32 as i64);
        w.umin = w.umin.max(t.value);
        w.umax = w.umax.min(t.value | t.mask);
        let t = self.var_off;
        let b = &mut self.b64;
        b.smin = b.smin.max((t.value | (t.mask & (1 << 63))) as i64);
        b.smax = b.smax.min((t.value | (t.mask & !(1 << 63))) as i64);
        b.umin = b.umin.max(t.value);
        b.umax = b.umax.min(t.value | t.mask);
    }

    fn deduce_bounds(&mut self) {
        let w = &mut self.b32;
        // 32-bit: unsigned range not crossing the sign boundary gives signed bounds, and back.
        if (w.umin as u32 as i32) <= (w.umax as u32 as i32) {
            w.smin = w.smin.max(w.umin as u32 as i32 as i64);
            w.smax = w.smax.min(w.umax as u32 as i32 as i64);
        }
        if w.smin >= 0 || w.smax < 0 {
            w.umin = w.umin.max(w.smin as u32 as u64);
            w.umax = w.umax.min(w.smax as u32 as u64);
        }
        // 64 to 32: when the upper halves agree, the low halves form a range.
        let b = self.b64;
        for (lo, hi) in [(b.umin, b.umax), (b.smin as u64, b.smax as u64)] {
            if lo >> 32 == hi >> 32 {
                w.umin = w.umin.max(lo as u32 as u64);
                w.umax = w.umax.min(hi as u32 as u64);
                if (lo as u32 as i32) <= (hi as u32 as i32) {
                    w.smin = w.smin.max(lo as u32 as i32 as i64);
                    w.smax = w.smax.min(hi as u32 as i32 as i64);
                }
            }
        }
        let w = self.b32;
        let b = &mut self.b64;
        if (b.umin as i64) <= (b.umax as i64) {
            b.smin = b.smin.max(b.umin as i64);
            b.smax = b.smax.min(b.umax as i64);
        }
        if b.smin >= 0 || b.smax < 0 {
            b.umin = b.umin.max(b.smin as u64);
            b.umax = b.umax.min(b.smax as u64);
        }
        // 32 to 64: a value below 2^32 equals its subregister; one in the
        // i32 range equals the sign extension of its subregister.
        if b.umax <= u32::MAX as u64 {
            b.umin = b.umin.max(w.umin);
            b.umax = b.umax.min(w.umax);
        }
        if b.smin >= i32::MIN as i64 && b.smax <= i32::MAX as i64 {
            b.smin = b.smin.max(w.smin);
            b.smax = b.smax.min(w.smax);
        }
    }

    fn bound_offset(&mut self) {
        let t = self.var_off.intersect(Tnum::range(self.b64.umin, self.b64.umax));
        let t32 = t.subreg().intersect(Tnum::range(self.b32.umin, self.b32.umax));
        self.var_off = t.with_subreg(t32);
    }

    /// Brings tnum and all four ranges into agreement (kernel `reg_bounds_sync`).
    pub fn sync(&mut self) {
        self.update_bounds();
        self.deduce_bounds();
        self.deduce_bounds();
        self.bound_offset();
        self.update_bounds();
        self.deduce_bounds();
    }

    /// True when no concrete value fits: only possible after branch refinement.
    pub fn is_empty(&self) -> bool {
        self.b64.is_empty() || self.b32.is_empty() || self.var_off.value & self.var_off.mask != 0
    }

    /// Whether every value of `o` is a value of `self` (range and tnum containment).
    pub fn includes(&self, o: &Scalar) -> bool {
        self.b64.contains(&o.b64) && self.b32.contains(&o.b32) && self.var_off.includes(o.var_off)
    }

    /// Whether `x` is a possible concrete value.
    pub fn contains(&self, x: u64) -> bool {
        let lo = x as u32 as u64;
        self.var_off.contains(x)
            && (self.b64.umin..=self.b64.umax).contains(&x)
            && (self.b64.smin..=self.b64.smax).contains(&(x as i64))
            && (self.b32.umin..=self.b32.umax).contains(&lo)
            && (self.b32.smin..=self.b32.smax).contains(&(x as u32 as i32 as i64))
    }
}

/// Range arithmetic for add, sub and mul at one width, exact in i128.
fn arith(op: u8, a: Bounds, b: Bounds, bits: u32) -> Bounds {
    let f = Bounds::full(bits);
    let (au, bu) = ((a.umin as u128, a.umax as u128), (b.umin as u128, b.umax as u128));
    let (as_, bs) = ((a.smin as i128, a.smax as i128), (b.smin as i128, b.smax as i128));
    match op {
        ADD => f.with_u(au.0 + bu.0, au.1 + bu.1, bits).with_s(as_.0 + bs.0, as_.1 + bs.1, bits),
        SUB => {
            let u = if au.0 >= bu.1 { f.with_u(au.0 - bu.1, au.1 - bu.0, bits) } else { f };
            u.with_s(as_.0 - bs.1, as_.1 - bs.0, bits)
        }
        MUL => {
            let u = f.with_u(au.0 * bu.0, au.1 * bu.1, bits);
            let c = [as_.0 * bs.0, as_.0 * bs.1, as_.1 * bs.0, as_.1 * bs.1];
            u.with_s(*c.iter().min().unwrap(), *c.iter().max().unwrap(), bits)
        }
        _ => f,
    }
}

/// One ALU operation at one width on (tnum, bounds) pairs already
/// truncated to that width. Returns the result's tnum and bounds.
fn op_width(op: u8, ta: Tnum, tb: Tnum, a: Bounds, b: Bounds, bits: u32, bugs: ScalarBugs) -> (Tnum, Bounds) {
    let full = Bounds::full(bits);
    let unknown = Tnum::UNKNOWN.trunc(bits);
    match op {
        ADD => (ta.add_with(tb, bugs.tnum_add_carry).trunc(bits), arith(ADD, a, b, bits)),
        SUB => (ta.sub(tb).trunc(bits), arith(SUB, a, b, bits)),
        MUL => (ta.mul(tb).trunc(bits), arith(MUL, a, b, bits)),
        AND => (ta.and(tb), Bounds { umin: 0, umax: a.umax.min(b.umax), ..full }),
        OR => (ta.or(tb), Bounds { umin: a.umin.max(b.umin), ..full }),
        XOR => (ta.xor(tb), full),
        LSH | RSH | ARSH => {
            if !tb.is_const() {
                return (unknown, full);
            }
            let k = (tb.value & (bits as u64 - 1)) as u32;
            match op {
                LSH => {
                    let hi = (a.umax as u128) << k;
                    let bnd = full.with_u((a.umin as u128) << k, hi, bits);
                    (ta.lshift(k).trunc(bits), bnd)
                }
                RSH => (ta.rshift(k), Bounds { umin: a.umin >> k, umax: a.umax >> k, ..full }),
                _ => (ta.arshift(k, bits), Bounds { smin: a.smin >> k, smax: a.smax >> k, ..full }),
            }
        }
        DIV => {
            if tb.is_const() && tb.value != 0 {
                (unknown, Bounds { umin: a.umin / tb.value, umax: a.umax / tb.value, ..full })
            } else {
                (unknown, Bounds { umin: 0, umax: a.umax, ..full })
            }
        }
        MOD => {
            if tb.is_const() && tb.value != 0 {
                (unknown, Bounds { umin: 0, umax: a.umax.min(tb.value - 1), ..full })
            } else {
                (unknown, Bounds { umin: 0, umax: a.umax, ..full })
            }
        }
        MOV => (tb, b),
        NEG => {
            if ta.is_const() {
                let v = ta.value.wrapping_neg();
                let t = Tnum::constant(v).trunc(bits);
                let s = if bits == 32 { t.value as u32 as i32 as i64 } else { t.value as i64 };
                (t, Bounds { umin: t.value, umax: t.value, smin: s, smax: s })
            } else {
                (unknown, full)
            }
        }
        _ => (unknown, full),
    }
}

/// `dst = dst op src` on scalars, at 64 bits or as an ALU32 operation whose
/// result is zero-extended.
pub fn alu(op: u8, dst: &Scalar, src: &Scalar, alu32: bool, bugs: ScalarBugs) -> Scalar {
    let mut r = if alu32 {
        let (t, b32) = op_width(op, dst.var_off.subreg(), src.var_off.subreg(), dst.b32, src.b32, 32, bugs);
        let b64 = if bugs.alu32_keeps_64bit_bounds {
            dst.b64
        } else {
            Bounds { umin: b32.umin, umax: b32.umax, smin: b32.umin as i64, smax: b32.umax as i64 }
        };
        Scalar { var_off: t.subreg(), b64, b32 }
    } else {
        let (t, b64) = op_width(op, dst.var_off, src.var_off, dst.b64, src.b64, 64, bugs);
        // The low 32 bits of these results depend only on the low 32 bits of the inputs.
        let b32 = if matches!(op, ADD | SUB | MUL | AND | OR | XOR | MOV | NEG) || (op == LSH && src.is_const() && src.value() & 63 < 32) {
            op_width(op, dst.var_off.subreg(), src.var_off.subreg(), dst.b32, src.b32, 32, bugs).1
        } else {
            Bounds::full(32)
        };
        Scalar { var_off: t, b64, b32 }
    };
    r.sync();
    r
}

/// Byte swap / truncation (`BPF_END`). `to_be` selects the big-endian form.
pub fn endian(s: &Scalar, to_be: bool, bits: u32) -> Scalar {
    if s.is_const() {
        let v = s.value();
        let r = match (to_be, bits) {
            (false, 16) => v as u16 as u64,
            (false, 32) => v as u32 as u64,
            (false, _) => v,
            (true, 16) => (v as u16).swap_bytes() as u64,
            (true, 32) => (v as u32).swap_bytes() as u64,
            (true, _) => v.swap_bytes(),
        };
        return Scalar::constant(r);
    }
    match (to_be, bits) {
        (false, 64) => *s,
        (_, 16) => Scalar::of_size(2),
        (_, 32) => Scalar::of_size(4),
        _ => Scalar::unknown(),
    }
}

/// Comparison kinds after normalising operand order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    Eq,
    Ne,
    Gt,
    Ge,
    Sgt,
    Sge,
    Set,
    NotSet,
}

/// Maps a jump opcode to (comparison, swap operands).
pub fn cmp_of(op: u8) -> (Cmp, bool) {
    match op {
        JEQ => (Cmp::Eq, false),
        JNE => (Cmp::Ne, false),
        JGT => (Cmp::Gt, false),
        JGE => (Cmp::Ge, false),
        JLT => (Cmp::Gt, true),
        JLE => (Cmp::Ge, true),
        JSGT => (Cmp::Sgt, false),
        JSGE => (Cmp::Sge, false),
        JSLT => (Cmp::Sgt, true),
        JSLE => (Cmp::Sge, true),
        _ => (Cmp::Set, false),
    }
}

/// The opcode whose truth is the negation of `op`.
pub fn negate_op(op: u8) -> u8 {
    match op {
        JEQ => JNE,
        JNE => JEQ,
        JGT => JLE,
        JLE => JGT,
        JGE => JLT,
        JLT => JGE,
        JSGT => JSLE,
        JSLE => JSGT,
        JSGE => JSLT,
        JSLT => JSGE,
        _ => op,
    }
}

/// Decides the branch when ranges allow (kernel `is_branch_taken`).
pub fn branch_taken(op: u8, a: &Scalar, b: &Scalar, is32: bool) -> Option<bool> {
    let (cmp, swap) = cmp_of(op);
    let (a, b) = if swap { (b, a) } else { (a, b) };
    let (ta, ba) = a.view(is32);
    let (tb, bb) = b.view(is32);
    match cmp {
        Cmp::Eq | Cmp::Ne => {
            let eq = if ta.is_const() && tb.is_const() {
                Some(ta.value == tb.value)
            } else if ba.umin > bb.umax || ba.umax < bb.umin || ba.smin > bb.smax || ba.smax < bb.smin || ta.conflicts(tb) {
                Some(false)
            } else {
                None
            };
            if cmp == Cmp::Eq { eq } else { eq.map(|e| !e) }
        }
        Cmp::Gt => {
            if ba.umin > bb.umax {
                Some(true)
            } else if ba.umax <= bb.umin {
                Some(false)
            } else {
                None
            }
        }
        Cmp::Ge => {
            if ba.umin >= bb.umax {
                Some(true)
            } else if ba.umax < bb.umin {
                Some(false)
            } else {
                None
            }
        }
        Cmp::Sgt => {
            if ba.smin > bb.smax {
                Some(true)
            } else if ba.smax <= bb.smin {
                Some(false)
            } else {
                None
            }
        }
        Cmp::Sge => {
            if ba.smin >= bb.smax {
                Some(true)
            } else if ba.smax < bb.smin {
                Some(false)
            } else {
                None
            }
        }
        Cmp::Set | Cmp::NotSet => {
            if !tb.is_const() {
                return None;
            }
            let set = if ta.value & tb.value != 0 {
                Some(true)
            } else if (ta.value | ta.mask) & tb.value == 0 {
                Some(false)
            } else {
                None
            };
            if cmp == Cmp::Set { set } else { set.map(|s| !s) }
        }
    }
}

fn put_view(s: &mut Scalar, is32: bool, t: Tnum, b: Bounds) {
    if is32 {
        s.var_off = s.var_off.with_subreg(t);
        s.b32 = b;
    } else {
        s.var_off = t;
        s.b64 = b;
    }
}

/// Refines `a` and `b` assuming `a op b` holds (kernel `reg_set_min_max`).
/// Returns false if that is impossible.
pub fn refine(op: u8, a: &mut Scalar, b: &mut Scalar, is32: bool) -> bool {
    let (cmp, swap) = if op == JSET { (Cmp::Set, false) } else { cmp_of(op) };
    let (a, b) = if swap { (b, a) } else { (a, b) };
    let (mut ta, mut ba) = a.view(is32);
    let (mut tb, mut bb) = b.view(is32);
    let wmax = if is32 { u32::MAX as u64 } else { u64::MAX };
    let (smin_w, smax_w) = if is32 { (i32::MIN as i64, i32::MAX as i64) } else { (i64::MIN, i64::MAX) };
    match cmp {
        Cmp::Eq => {
            if ta.conflicts(tb) {
                return false;
            }
            let t = ta.intersect(tb);
            let r =
                Bounds { umin: ba.umin.max(bb.umin), umax: ba.umax.min(bb.umax), smin: ba.smin.max(bb.smin), smax: ba.smax.min(bb.smax) };
            (ta, tb, ba, bb) = (t, t, r, r);
        }
        Cmp::Ne => {
            if tb.is_const() && !ne_adjust(tb.value, &mut ba, is32) {
                return false;
            }
            if ta.is_const() && !ne_adjust(ta.value, &mut bb, is32) {
                return false;
            }
        }
        Cmp::Gt => {
            if bb.umin == wmax || ba.umax == 0 {
                return false;
            }
            ba.umin = ba.umin.max(bb.umin + 1);
            bb.umax = bb.umax.min(ba.umax - 1);
        }
        Cmp::Ge => {
            ba.umin = ba.umin.max(bb.umin);
            bb.umax = bb.umax.min(ba.umax);
        }
        Cmp::Sgt => {
            if bb.smin == smax_w || ba.smax == smin_w {
                return false;
            }
            ba.smin = ba.smin.max(bb.smin + 1);
            bb.smax = bb.smax.min(ba.smax - 1);
        }
        Cmp::Sge => {
            ba.smin = ba.smin.max(bb.smin);
            bb.smax = bb.smax.min(ba.smax);
        }
        Cmp::Set => {
            if tb.is_const() && tb.value.is_power_of_two() {
                if ta.conflicts(Tnum::new(tb.value, !tb.value)) {
                    return false;
                }
                ta = ta.intersect(Tnum::new(tb.value, !tb.value));
            }
        }
        Cmp::NotSet => {
            if tb.is_const() {
                let c = tb.value;
                if ta.value & c != 0 {
                    return false;
                }
                ta = Tnum::new(ta.value & !c, ta.mask & !c);
            }
        }
    }
    put_view(a, is32, ta, ba);
    put_view(b, is32, tb, bb);
    a.sync();
    b.sync();
    !a.is_empty() && !b.is_empty()
}

/// Shrinks `x` when the excluded constant `c` sits on one of its edges.
fn ne_adjust(c: u64, x: &mut Bounds, is32: bool) -> bool {
    let wmax = if is32 { u32::MAX as u64 } else { u64::MAX };
    let (smin_w, smax_w) = if is32 { (i32::MIN as i64, i32::MAX as i64) } else { (i64::MIN, i64::MAX) };
    if x.umin == c {
        if c == wmax {
            return false;
        }
        x.umin += 1;
    }
    if x.umax == c {
        if c == 0 {
            return false;
        }
        x.umax -= 1;
    }
    let cs = if is32 { c as u32 as i32 as i64 } else { c as i64 };
    if x.smin == cs {
        if cs == smax_w {
            return false;
        }
        x.smin += 1;
    }
    if x.smax == cs {
        if cs == smin_w {
            return false;
        }
        x.smax -= 1;
    }
    true
}

/// Refinement for the false outcome of `op`.
pub fn refine_false(op: u8, a: &mut Scalar, b: &mut Scalar, is32: bool) -> bool {
    if op == JSET {
        let (mut ta, ba) = a.view(is32);
        let (tb, _) = b.view(is32);
        if tb.is_const() {
            if ta.value & tb.value != 0 {
                return false;
            }
            ta = Tnum::new(ta.value & !tb.value, ta.mask & !tb.value);
            put_view(a, is32, ta, ba);
            a.sync();
        }
        return !a.is_empty();
    }
    refine(negate_op(op), a, b, is32)
}

impl std::fmt::Display for Scalar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_const() {
            return write!(f, "{}", self.value() as i64);
        }
        let mut parts = Vec::new();
        let (b, w) = (self.b64, self.b32);
        if b.smin != i64::MIN {
            parts.push(format!("smin={}", b.smin));
        }
        if b.smax != i64::MAX {
            parts.push(format!("smax={}", b.smax));
        }
        if b.umin != 0 {
            parts.push(format!("umin={}", b.umin));
        }
        if b.umax != u64::MAX {
            parts.push(format!("umax={}", b.umax));
        }
        if (w.smin, w.smax) != (b.smin, b.smax) && (w.smin, w.smax) != (i32::MIN as i64, i32::MAX as i64) {
            parts.push(format!("smin32={},smax32={}", w.smin, w.smax));
        }
        if (w.umin, w.umax) != (b.umin, b.umax) && (w.umin, w.umax) != (0, u32::MAX as u64) {
            parts.push(format!("umin32={},umax32={}", w.umin, w.umax));
        }
        if self.var_off != Tnum::UNKNOWN {
            parts.push(format!("var_off={}", self.var_off));
        }
        write!(f, "scalar({})", parts.join(","))
    }
}
