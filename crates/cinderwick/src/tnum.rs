//! Tristate numbers: each bit is known 0, known 1 or unknown. A tnum
//! `(value, mask)` stands for every `x` with `x & !mask == value`. The
//! operations follow the kernel's `kernel/bpf/tnum.c`.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tnum {
    pub value: u64,
    pub mask: u64,
}

#[allow(clippy::should_implement_trait)]
impl Tnum {
    pub const UNKNOWN: Tnum = Tnum { value: 0, mask: u64::MAX };

    pub const fn new(value: u64, mask: u64) -> Tnum {
        Tnum { value, mask }
    }
    pub const fn constant(v: u64) -> Tnum {
        Tnum { value: v, mask: 0 }
    }
    /// The smallest tnum containing every value in `[min, max]`.
    pub fn range(min: u64, max: u64) -> Tnum {
        let chi = min ^ max;
        let bits = 64 - chi.leading_zeros();
        if bits > 63 {
            return Tnum::UNKNOWN;
        }
        let delta = (1u64 << bits) - 1;
        Tnum { value: min & !delta, mask: delta }
    }
    pub fn is_const(&self) -> bool {
        self.mask == 0
    }
    pub fn contains(&self, x: u64) -> bool {
        x & !self.mask == self.value
    }
    /// Whether every value of `b` is also a value of `self`.
    pub fn includes(&self, b: Tnum) -> bool {
        if b.mask & !self.mask != 0 {
            return false;
        }
        b.value & !self.mask == self.value
    }
    pub fn lshift(self, s: u32) -> Tnum {
        Tnum { value: self.value << s, mask: self.mask << s }
    }
    pub fn rshift(self, s: u32) -> Tnum {
        Tnum { value: self.value >> s, mask: self.mask >> s }
    }
    /// Arithmetic right shift at the given bit width (32 or 64).
    pub fn arshift(self, s: u32, bits: u32) -> Tnum {
        if bits == 32 {
            Tnum { value: ((self.value as u32 as i32) >> s) as u32 as u64, mask: ((self.mask as u32 as i32) >> s) as u32 as u64 }
        } else {
            Tnum { value: ((self.value as i64) >> s) as u64, mask: ((self.mask as i64) >> s) as u64 }
        }
    }
    /// Addition. With `carry_bug`, the carry chain is dropped from the mask:
    /// one of the planted bugs.
    pub fn add_with(self, b: Tnum, carry_bug: bool) -> Tnum {
        let sm = self.mask.wrapping_add(b.mask);
        let sv = self.value.wrapping_add(b.value);
        let sigma = sm.wrapping_add(sv);
        let chi = sigma ^ sv;
        let mu = if carry_bug { self.mask | b.mask } else { chi | self.mask | b.mask };
        Tnum { value: sv & !mu, mask: mu }
    }
    pub fn add(self, b: Tnum) -> Tnum {
        self.add_with(b, false)
    }
    pub fn sub(self, b: Tnum) -> Tnum {
        let dv = self.value.wrapping_sub(b.value);
        let alpha = dv.wrapping_add(self.mask);
        let beta = dv.wrapping_sub(b.mask);
        let chi = alpha ^ beta;
        let mu = chi | self.mask | b.mask;
        Tnum { value: dv & !mu, mask: mu }
    }
    pub fn and(self, b: Tnum) -> Tnum {
        let alpha = self.value | self.mask;
        let beta = b.value | b.mask;
        let v = self.value & b.value;
        Tnum { value: v, mask: alpha & beta & !v }
    }
    pub fn or(self, b: Tnum) -> Tnum {
        let v = self.value | b.value;
        let mu = self.mask | b.mask;
        Tnum { value: v, mask: mu & !v }
    }
    pub fn xor(self, b: Tnum) -> Tnum {
        let v = self.value ^ b.value;
        let mu = self.mask | b.mask;
        Tnum { value: v & !mu, mask: mu }
    }
    /// Multiplication as in the kernel since 5.19 (sum of shifted partial products).
    pub fn mul(self, b: Tnum) -> Tnum {
        let mut a = self;
        let mut b = b;
        let acc_v = a.value.wrapping_mul(b.value);
        let mut acc_m = Tnum::constant(0);
        while a.value != 0 || a.mask != 0 {
            if a.value & 1 != 0 {
                acc_m = acc_m.add(Tnum::new(0, b.mask));
            } else if a.mask & 1 != 0 {
                acc_m = acc_m.add(Tnum::new(0, b.value | b.mask));
            }
            a = a.rshift(1);
            b = b.lshift(1);
        }
        Tnum::constant(acc_v).add(acc_m)
    }
    /// Values known to both; the caller must make sure they do not conflict.
    pub fn intersect(self, b: Tnum) -> Tnum {
        let v = self.value | b.value;
        let mu = self.mask & b.mask;
        Tnum { value: v & !mu, mask: mu }
    }
    /// Whether some bit is known 1 in one tnum and known 0 in the other.
    pub fn conflicts(self, b: Tnum) -> bool {
        (self.value ^ b.value) & !self.mask & !b.mask != 0
    }
    /// The low 32 bits, zero-extended.
    pub fn subreg(self) -> Tnum {
        Tnum { value: self.value as u32 as u64, mask: self.mask as u32 as u64 }
    }
    /// `self` with its low 32 bits replaced by those of `low`.
    pub fn with_subreg(self, low: Tnum) -> Tnum {
        let hi = Tnum { value: self.value & !0xffff_ffff, mask: self.mask & !0xffff_ffff };
        hi.or(low.subreg())
    }
    /// Truncates to the low `bits` bits (32 or 64).
    pub fn trunc(self, bits: u32) -> Tnum {
        if bits == 32 { self.subreg() } else { self }
    }
}

impl std::fmt::Display for Tnum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "({:#x}; {:#x})", self.value, self.mask)
    }
}
