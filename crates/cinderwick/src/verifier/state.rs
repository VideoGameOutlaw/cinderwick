//! Abstract register and stack state, the state-equivalence checks used for
//! pruning (`regsafe` / `stacksafe` in the kernel), and log formatting.

use crate::scalar::Scalar;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegType {
    NotInit,
    Scalar,
    Ctx,
    /// Pointer into the stack of the given frame.
    Stack(u8),
    MapValue(u16),
    MapValueOrNull(u16),
    Packet,
    PacketEnd,
    MapPtr(u16),
}

impl RegType {
    pub fn is_ptr(&self) -> bool {
        !matches!(self, RegType::NotInit | RegType::Scalar)
    }
    pub fn name(&self) -> &'static str {
        match self {
            RegType::NotInit => "not_init",
            RegType::Scalar => "scalar",
            RegType::Ctx => "ctx",
            RegType::Stack(_) => "fp",
            RegType::MapValue(_) => "map_value",
            RegType::MapValueOrNull(_) => "map_value_or_null",
            RegType::Packet => "pkt",
            RegType::PacketEnd => "pkt_end",
            RegType::MapPtr(_) => "map_ptr",
        }
    }
}

/// A register. For scalars `s` is the value; for pointers `s` is the
/// variable part of the offset and `off` the fixed part. `range` is the
/// number of packet bytes known to be in bounds past the pointer's base.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reg {
    pub ty: RegType,
    pub off: i64,
    pub s: Scalar,
    pub id: u32,
    pub range: i64,
}

impl Reg {
    pub fn not_init() -> Reg {
        Reg { ty: RegType::NotInit, off: 0, s: Scalar::constant(0), id: 0, range: 0 }
    }
    pub fn scalar(s: Scalar) -> Reg {
        Reg { ty: RegType::Scalar, off: 0, s, id: 0, range: 0 }
    }
    pub fn ptr(ty: RegType, off: i64) -> Reg {
        Reg { ty, off, s: Scalar::constant(0), id: 0, range: 0 }
    }
}

/// One 8-byte stack slot: a spilled register, or a mask of initialised bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Slot {
    pub spill: Option<Reg>,
    pub init: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Frame {
    pub regs: [Reg; 11],
    pub stack: Vec<Slot>,
    /// Index of the call instruction that created this frame (`usize::MAX` for main).
    pub callsite: usize,
}

impl Frame {
    pub fn new(callsite: usize, frameno: u8) -> Frame {
        let mut regs = [Reg::not_init(); 11];
        regs[10] = Reg::ptr(RegType::Stack(frameno), 0);
        Frame { regs, stack: Vec::new(), callsite }
    }
    /// Slot `k` covers bytes fp-8(k+1) .. fp-8k; the vector grows on demand.
    pub fn slot_mut(&mut self, k: usize) -> &mut Slot {
        if self.stack.len() <= k {
            self.stack.resize(k + 1, EMPTY_SLOT);
        }
        &mut self.stack[k]
    }
    pub fn slot(&self, k: usize) -> Slot {
        self.stack.get(k).copied().unwrap_or(EMPTY_SLOT)
    }
}

pub const EMPTY_SLOT: Slot = Slot { spill: None, init: 0 };

#[derive(Clone, Debug)]
pub struct State {
    pub frames: Vec<Frame>,
    /// Most recent checkpoint on this path (index into the explored-state arena).
    pub parent: Option<usize>,
}

impl State {
    pub fn cur(&self) -> &Frame {
        self.frames.last().unwrap()
    }
    pub fn cur_mut(&mut self) -> &mut Frame {
        self.frames.last_mut().unwrap()
    }
    /// Every register and spilled register in every frame.
    pub fn for_each_reg(&mut self, mut f: impl FnMut(&mut Reg)) {
        for fr in &mut self.frames {
            for r in fr.regs.iter_mut() {
                f(r);
            }
            for s in fr.stack.iter_mut() {
                if let Some(r) = s.spill.as_mut() {
                    f(r);
                }
            }
        }
    }
}

/// Consistent renaming of ids between an old and a current state.
#[derive(Default)]
pub struct IdMap(Vec<(u32, u32)>);

impl IdMap {
    pub fn check(&mut self, old: u32, cur: u32) -> bool {
        if old == 0 {
            return true;
        }
        if cur == 0 {
            return false;
        }
        for &(o, c) in &self.0 {
            if o == old || c == cur {
                return o == old && c == cur;
            }
        }
        self.0.push((old, cur));
        true
    }
}

/// Whether `cur` is covered by `old`: every concrete register value allowed
/// by `cur` is allowed by `old`. With `exact`, they must be identical up to ids.
/// With `wider_bug`, scalar containment is checked the wrong way round.
pub fn regsafe(old: &Reg, cur: &Reg, exact: bool, ids: &mut IdMap, wider_bug: bool) -> bool {
    if old.ty == RegType::NotInit && !exact {
        return true;
    }
    if old.ty != cur.ty {
        return false;
    }
    match old.ty {
        RegType::NotInit => true,
        RegType::Scalar => {
            let covered = if exact {
                old.s == cur.s
            } else if wider_bug {
                cur.s.includes(&old.s)
            } else {
                old.s.includes(&cur.s)
            };
            covered && ids.check(old.id, cur.id)
        }
        RegType::Ctx | RegType::PacketEnd | RegType::MapPtr(_) => old.off == cur.off,
        RegType::Stack(_) | RegType::MapValue(_) => old.off == cur.off && if exact { old.s == cur.s } else { old.s.includes(&cur.s) },
        RegType::MapValueOrNull(_) => {
            old.off == cur.off && (if exact { old.s == cur.s } else { old.s.includes(&cur.s) }) && ids.check(old.id, cur.id)
        }
        RegType::Packet => {
            let range_ok = if exact { old.range == cur.range } else { old.range <= cur.range };
            old.off == cur.off && range_ok && (if exact { old.s == cur.s } else { old.s.includes(&cur.s) }) && ids.check(old.id, cur.id)
        }
    }
}

/// With `misc_bug`, plain initialised bytes cover a spilled pointer.
pub fn stacksafe(old: &[Slot], cur: &[Slot], exact: bool, ids: &mut IdMap, wider_bug: bool, misc_bug: bool) -> bool {
    for k in 0..old.len().max(cur.len()) {
        let o = &old.get(k).copied().unwrap_or(EMPTY_SLOT);
        let c = &cur.get(k).copied().unwrap_or(EMPTY_SLOT);
        if exact && (o.init != c.init || o.spill.is_some() != c.spill.is_some()) {
            return false;
        }
        match (&o.spill, &c.spill) {
            (Some(or), Some(cr)) => {
                if !regsafe(or, cr, exact, ids, wider_bug) {
                    return false;
                }
            }
            (Some(_), None) => return false,
            (None, _) => {
                // Plain bytes the old path may have read as a scalar cannot
                // stand for a spilled pointer (kernel: STACK_MISC != STACK_SPILL).
                if !misc_bug && o.init != 0 && c.spill.is_some_and(|r| r.ty.is_ptr()) {
                    return false;
                }
                let cur_init = if c.spill.is_some() { 0xff } else { c.init };
                if o.init & !cur_init != 0 {
                    return false;
                }
            }
        }
    }
    true
}

impl std::fmt::Display for Reg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let var = if self.s.is_const() && self.s.value() == 0 { String::new() } else { format!(",var={}", self.s) };
        let id = if self.id != 0 { format!("id={},", self.id) } else { String::new() };
        match self.ty {
            RegType::NotInit => write!(f, "?"),
            RegType::Scalar => {
                if self.id != 0 && !self.s.is_const() {
                    let t = self.s.to_string();
                    write!(f, "scalar(id={},{}", self.id, t.strip_prefix("scalar(").unwrap_or(&t))
                } else {
                    write!(f, "{}", self.s)
                }
            }
            RegType::Ctx => write!(f, "ctx(off={})", self.off),
            RegType::Stack(fr) => {
                if var.is_empty() {
                    write!(f, "fp{}{}", if fr > 0 { format!("[{fr}]") } else { String::new() }, self.off)
                } else {
                    write!(f, "fp(off={}{var})", self.off)
                }
            }
            RegType::MapValue(m) => write!(f, "map_value(map={m},off={}{var})", self.off),
            RegType::MapValueOrNull(m) => write!(f, "map_value_or_null({id}map={m},off={}{var})", self.off),
            RegType::Packet => write!(f, "pkt({id}off={},r={}{var})", self.off, self.range),
            RegType::PacketEnd => write!(f, "pkt_end()"),
            RegType::MapPtr(m) => write!(f, "map_ptr({m})"),
        }
    }
}

/// Kernel-style register summary of the top frame, e.g. `R1=ctx(off=0) R10=fp0`.
pub fn fmt_regs(st: &State) -> String {
    let fr = st.cur();
    let mut out = Vec::new();
    for (i, r) in fr.regs.iter().enumerate() {
        if r.ty != RegType::NotInit {
            out.push(format!("R{i}={r}"));
        }
    }
    for (k, s) in fr.stack.iter().enumerate() {
        let off = -(k as i64 + 1) * 8;
        if let Some(r) = &s.spill {
            out.push(format!("fp{off}={r}"));
        } else if s.init != 0 {
            out.push(format!("fp{off}=init:{:08b}", s.init));
        }
    }
    out.join(" ")
}
