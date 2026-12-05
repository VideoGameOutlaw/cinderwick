//! Random program generator for soundness fuzzing. Programs are built from
//! fragments that resemble real eBPF code (bounds checks, map lookups,
//! scalar arithmetic, conditional skips, diamonds, loops, spills, helper
//! calls) with random parameters, so a good share of them pass the verifier
//! and exercise its edge cases.

use crate::insn::*;

/// SplitMix64: small, fast and identical on every platform.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
    pub fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

const SIZES: [u8; 4] = [SZ_B, SZ_H, SZ_W, SZ_DW];
const ALU_OPS: [u8; 12] = [ADD, SUB, MUL, DIV, OR, AND, LSH, RSH, MOD, XOR, ARSH, MOV];
const JMP_OPS: [u8; 11] = [JEQ, JNE, JGT, JGE, JLT, JLE, JSGT, JSGE, JSLT, JSLE, JSET];
const IMMS: [i32; 22] = [0, 1, 2, 3, 4, 5, 7, 8, 12, 15, 16, 31, 32, 63, 100, 255, -1, -4, -8, 0x7fff_ffff, i32::MIN, 0xff00];

struct B<'r> {
    rng: &'r mut Rng,
    insns: Vec<Insn>,
    exit_fixups: Vec<usize>,
    /// `(call instruction, subprogram number)` pairs patched at the end.
    call_fixups: Vec<(usize, usize)>,
    /// Subprograms the function being generated may call (numbered from `next_sub`).
    next_sub: usize,
    subs: usize,
    vs: i32,
    k: i32,
}

fn alu(w32: bool, op: u8, d: u8, imm: i32) -> Insn {
    Insn::new(if w32 { CLS_ALU } else { CLS_ALU64 } | op | SRC_K, d, 0, 0, imm)
}
fn alu_x(w32: bool, op: u8, d: u8, s: u8) -> Insn {
    Insn::new(if w32 { CLS_ALU } else { CLS_ALU64 } | op | SRC_X, d, s, 0, 0)
}
fn mov(d: u8, imm: i32) -> Insn {
    alu(false, MOV, d, imm)
}
fn movx(d: u8, s: u8) -> Insn {
    alu_x(false, MOV, d, s)
}
fn ldx(sz: u8, d: u8, s: u8, off: i16) -> Insn {
    Insn::new(CLS_LDX | MODE_MEM | sz, d, s, off, 0)
}
fn stx(sz: u8, d: u8, s: u8, off: i16) -> Insn {
    Insn::new(CLS_STX | MODE_MEM | sz, d, s, off, 0)
}
fn st(sz: u8, d: u8, off: i16, imm: i32) -> Insn {
    Insn::new(CLS_ST | MODE_MEM | sz, d, 0, off, imm)
}
fn jmp(w32: bool, op: u8, d: u8, imm: i32, off: i16) -> Insn {
    Insn::new(if w32 { CLS_JMP32 } else { CLS_JMP } | op | SRC_K, d, 0, off, imm)
}
fn call(id: i32) -> Insn {
    Insn::new(CLS_JMP | CALL, 0, 0, 0, id)
}

impl B<'_> {
    fn emit(&mut self, i: Insn) -> usize {
        self.insns.push(i);
        self.insns.len() - 1
    }
    fn ld_map(&mut self, d: u8, m: i32) {
        self.emit(Insn::new(LD_IMM64, d, PSEUDO_MAP, 0, m));
        self.emit(Insn::default());
    }
    fn jump_to_exit(&mut self, i: Insn) {
        let at = self.emit(i);
        self.exit_fixups.push(at);
    }
    fn patch(&mut self, at: usize) {
        self.insns[at].off = (self.insns.len() - at - 1) as i16;
    }
    fn scalar_reg(&mut self) -> u8 {
        self.rng.pick(&[3, 4, 5])
    }
    fn imm(&mut self) -> i32 {
        if self.rng.chance(20) {
            let v = self.rng.next_u64() as i32;
            let sh = self.rng.below(31);
            v >> sh
        } else {
            self.rng.pick(&IMMS)
        }
    }
    fn reset_scalars(&mut self) {
        for r in 3..=5 {
            if self.rng.chance(95) {
                self.emit(mov(r, 0));
            }
        }
    }

    fn frag_load(&mut self) {
        let x = self.scalar_reg();
        let sz = self.rng.pick(&SIZES);
        let n = size_bytes(sz) as i32;
        match self.rng.below(4) {
            0 => {
                let off = self.rng.below((self.k + 2) as u64) as i32 - n.min(self.k);
                self.emit(ldx(sz, x, 7, off.max(0) as i16));
            }
            1 | 2 => {
                let off = self.rng.below((self.vs + 1) as u64) as i32;
                let off = if self.rng.chance(80) { (off - n).max(0) } else { off };
                self.emit(ldx(sz, x, 9, off as i16));
            }
            _ => {
                let off = self.rng.pick(&[16, 20]);
                self.emit(ldx(SZ_W, x, 6, off));
            }
        }
    }

    fn frag_alu(&mut self) {
        let x = self.scalar_reg();
        let w32 = self.rng.chance(30);
        if self.rng.chance(12) {
            match self.rng.below(3) {
                0 => {
                    self.emit(alu(w32, NEG, x, 0));
                }
                1 => {
                    let bits = self.rng.pick(&[16, 32, 64]);
                    let be = self.rng.chance(50);
                    self.emit(Insn::new(CLS_ALU | END | if be { SRC_X } else { SRC_K }, x, 0, 0, bits));
                }
                _ => {
                    let v = self.rng.pick(&[0u64, 1, u64::MAX, 1 << 63, (1 << 63) - 1, 0xffff_ffff, 1 << 32, 0x8000_0000]);
                    let v = if self.rng.chance(30) { self.rng.next_u64() } else { v };
                    self.emit(Insn::new(LD_IMM64, x, 0, 0, v as u32 as i32));
                    self.emit(Insn::new(0, 0, 0, 0, (v >> 32) as u32 as i32));
                }
            }
            return;
        }
        let op = self.rng.pick(&ALU_OPS);
        if self.rng.chance(20) {
            let y = self.scalar_reg();
            self.emit(alu_x(w32, op, x, y));
            return;
        }
        let imm = match op {
            LSH | RSH | ARSH => self.rng.below(if w32 { 32 } else { 64 }) as i32,
            DIV | MOD => self.rng.pick(&[1, 2, 3, 4, 8, 16, 255]),
            _ => self.imm(),
        };
        self.emit(alu(w32, op, x, imm));
    }

    fn frag_use(&mut self) {
        let x = self.scalar_reg();
        let sz = self.rng.pick(&SIZES);
        let n = size_bytes(sz) as i32;
        let packet = self.rng.chance(35);
        self.emit(movx(1, if packet { 7 } else { 9 }));
        self.emit(alu_x(false, ADD, 1, x));
        let off = if packet { self.rng.below(4) as i32 } else { self.rng.below(self.vs as u64) as i32 };
        if packet {
            let short = self.rng.below(2) as i32;
            let by = self.rng.below(3) as i32;
            let need = off + n - short * by;
            self.emit(movx(2, 1));
            self.emit(alu(false, ADD, 2, need));
            self.jump_to_exit(Insn::new(CLS_JMP | JGT | SRC_X, 2, 8, 0, 0));
        }
        let y = self.scalar_reg();
        if self.rng.chance(70) {
            self.emit(ldx(sz, y, 1, off as i16));
        } else {
            self.emit(stx(sz, 1, y, off as i16));
        }
    }

    fn frag_simple(&mut self) {
        match self.rng.below(10) {
            0..=3 => self.frag_alu(),
            4..=6 => self.frag_load(),
            _ => self.frag_use(),
        }
    }

    fn frag_cond(&mut self) {
        let x = self.scalar_reg();
        let w32 = self.rng.chance(20);
        let op = self.rng.pick(&JMP_OPS);
        let imm = self.imm();
        let at = if self.rng.chance(15) {
            let y = self.scalar_reg();
            self.emit(Insn::new(if w32 { CLS_JMP32 } else { CLS_JMP } | op | SRC_X, x, y, 0, 0))
        } else {
            self.emit(jmp(w32, op, x, imm, 0))
        };
        let n = 1 + self.rng.below(2);
        for _ in 0..n {
            self.frag_simple();
        }
        self.patch(at);
    }

    fn frag_diamond(&mut self) {
        let x = self.scalar_reg();
        let op = self.rng.pick(&JMP_OPS);
        let imm = self.imm();
        let w32 = self.rng.chance(20);
        let at = self.emit(jmp(w32, op, x, imm, 0));
        self.frag_simple();
        let skip = self.emit(Insn::new(CLS_JMP | JA, 0, 0, 0, 0));
        self.patch(at);
        self.frag_simple();
        self.patch(skip);
    }

    fn frag_spill(&mut self) {
        let x = self.scalar_reg();
        let y = self.scalar_reg();
        let off = self.rng.pick(&[-16i16, -24, -32]);
        match self.rng.below(4) {
            0 => {
                self.emit(stx(SZ_DW, 10, x, off));
                self.emit(ldx(SZ_DW, y, 10, off));
            }
            1 => {
                self.emit(stx(SZ_W, 10, x, off));
                let sz = self.rng.pick(&SIZES);
                self.emit(ldx(sz, y, 10, off));
            }
            2 => {
                let sz = self.rng.pick(&SIZES);
                let imm = self.rng.pick(&IMMS);
                self.emit(st(sz, 10, off, imm));
                let sz2 = self.rng.pick(&SIZES);
                let shift = self.rng.below(4) as i16;
                self.emit(ldx(sz2, y, 10, off + shift));
            }
            _ => {
                self.emit(stx(SZ_DW, 10, 9, off));
                self.emit(ldx(SZ_DW, 9, 10, off));
            }
        }
    }

    fn frag_adjust(&mut self) {
        self.emit(movx(1, 6));
        let d = self.rng.pick(&[-8, -4, 2, 4, 8, 14]);
        self.emit(mov(2, d));
        self.emit(call(HELPER_ADJUST_HEAD));
        self.reset_scalars();
        if self.rng.chance(40) {
            self.emit(ldx(SZ_DW, 7, 6, 0));
            self.emit(ldx(SZ_DW, 8, 6, 8));
            self.emit(movx(2, 7));
            self.emit(alu(false, ADD, 2, self.k));
            self.jump_to_exit(Insn::new(CLS_JMP | JGT | SRC_X, 2, 8, 0, 0));
        }
    }

    fn frag_loop(&mut self) {
        let n = self.rng.below(12) as i32;
        self.emit(mov(4, 0));
        let op = self.rng.pick(&[JGE, JGT, JEQ]);
        let head = self.emit(jmp(false, op, 4, n, 0));
        let body = 1 + self.rng.below(2);
        for _ in 0..body {
            if self.rng.chance(50) {
                self.emit(movx(1, 9));
                self.emit(alu_x(false, ADD, 1, 4));
                self.emit(ldx(SZ_B, 3, 1, 0));
            } else {
                self.emit(alu_x(false, ADD, 3, 4));
            }
        }
        let step = self.rng.pick(&[1, 1, 2]);
        self.emit(alu(false, ADD, 4, step));
        let back = self.insns.len();
        self.emit(Insn::new(CLS_JMP | JA, 0, 0, (head as i64 - back as i64 - 1) as i16, 0));
        self.patch(head);
    }

    fn frag_atomic(&mut self) {
        let x = self.scalar_reg();
        self.emit(movx(1, 9));
        if self.rng.chance(40) {
            let y = self.scalar_reg();
            self.emit(alu_x(false, ADD, 1, y));
        }
        let sz = self.rng.pick(&[SZ_W, SZ_DW]);
        let off = self.rng.below(self.vs as u64) as i16;
        let imm = self.rng.pick(&[ATOMIC_ADD, ATOMIC_ADD | ATOMIC_FETCH, ATOMIC_XCHG, ATOMIC_CMPXCHG]);
        if imm == ATOMIC_CMPXCHG && self.rng.chance(85) {
            let r0 = self.imm();
            self.emit(mov(0, r0));
        }
        self.emit(Insn::new(CLS_STX | MODE_ATOMIC | sz, 1, x, off, imm));
    }

    fn frag_helper(&mut self) {
        let key = self.rng.below(6) as i32;
        self.emit(st(SZ_W, 10, -8, key));
        let val = self.imm();
        self.emit(st(SZ_DW, 10, -40, val));
        self.ld_map(1, 1);
        self.emit(movx(2, 10));
        self.emit(alu(false, ADD, 2, -8));
        if self.rng.chance(60) {
            self.emit(movx(3, 10));
            self.emit(alu(false, ADD, 3, -40));
            let flags = self.rng.below(3) as i32;
            self.emit(mov(4, flags));
            self.emit(call(HELPER_MAP_UPDATE));
        } else {
            self.emit(call(HELPER_MAP_DELETE));
        }
        self.reset_scalars();
    }

    /// Loads an unknown byte into `x` from the map value or the packet.
    fn load_byte(&mut self, x: u8) {
        if self.rng.chance(60) {
            let off = self.rng.below(self.vs as u64) as i16;
            self.emit(ldx(SZ_B, x, 9, off));
        } else {
            let off = self.rng.below(self.k as u64) as i16;
            self.emit(ldx(SZ_B, x, 7, off));
        }
    }

    /// Reads the map value at index `x` with an offset that is exactly in
    /// bounds when `x <= max`, or slightly beyond it.
    fn use_index(&mut self, x: u8, max: i32) {
        let delta = self.rng.pick(&[0, 0, 1, 2]);
        let off = (self.vs - 1 - max + delta).max(0);
        self.emit(movx(1, 9));
        self.emit(alu_x(false, ADD, 1, x));
        let y = if x == 3 { 4 } else { 3 };
        self.emit(ldx(SZ_B, y, 1, off as i16));
    }

    /// `x = byte & mask; x += c; value[x]`.
    fn frag_masked_index(&mut self) {
        let x = self.scalar_reg();
        self.load_byte(x);
        let mask = self.rng.pick(&[1, 3, 7]);
        let c = 1 + self.rng.below(6) as i32;
        let w32 = self.rng.below(4) == 0;
        self.emit(alu(w32, AND, x, mask));
        self.emit(alu(false, ADD, x, c));
        self.use_index(x, mask + c);
    }

    /// `if x <op> K` guarding an index, with the use on either side.
    fn frag_guarded_index(&mut self) {
        let x = self.scalar_reg();
        self.load_byte(x);
        let kk = 1 + self.rng.below(self.vs as u64 - 1) as i32;
        let op = self.rng.pick(&[JGT, JGE, JLT, JLE]);
        // Largest value that can reach the use under the correct reading.
        let use_on_target = self.rng.chance(50);
        let reach_max = match (op, use_on_target) {
            (JGT, false) | (JLE, true) => kk,
            (JGE, false) | (JLT, true) => kk - 1,
            _ => 255,
        };
        if use_on_target {
            self.emit(jmp(false, op, x, kk, 1));
            let skip = self.emit(Insn::new(CLS_JMP | JA, 0, 0, 0, 0));
            self.use_index(x, reach_max);
            self.patch(skip);
        } else {
            let at = self.emit(jmp(false, op, x, kk, 0));
            self.use_index(x, reach_max);
            self.patch(at);
        }
    }

    /// Two paths mask `x` differently, then join and use it as an index.
    fn frag_join_index(&mut self) {
        let x = self.scalar_reg();
        self.load_byte(x);
        let y = if x == 5 { 4 } else { 5 };
        let narrow = self.rng.pick(&[1, 3]);
        let wide = self.rng.pick(&[7, 15, 255]);
        let op = self.rng.pick(&JMP_OPS);
        let at = self.emit(jmp(false, op, y, 1, 0));
        self.emit(alu(false, AND, x, narrow));
        let skip = self.emit(Insn::new(CLS_JMP | JA, 0, 0, 0, 0));
        self.patch(at);
        self.emit(alu(false, AND, x, wide));
        self.patch(skip);
        self.use_index(x, narrow);
    }

    /// A value of the given kind written to the 8 bytes at `fp+off`.
    fn stack_put(&mut self, off: i16, kind: u64) {
        let x = self.scalar_reg();
        match kind {
            0 => {
                self.emit(st(SZ_W, 10, off, 0));
                self.emit(st(SZ_W, 10, off + 4, -1));
            }
            1 => {
                let imm = self.imm();
                self.emit(st(SZ_DW, 10, off, imm));
            }
            2 => {
                self.emit(stx(SZ_DW, 10, x, off));
            }
            3 => {
                let p = self.rng.pick(&[6, 7, 9, 10]);
                self.emit(stx(SZ_DW, 10, p, off));
            }
            _ => {
                let sz = self.rng.pick(&[SZ_B, SZ_H, SZ_W]);
                self.emit(stx(sz, 10, x, off));
            }
        }
    }

    /// Two paths leave different kinds of data in one stack slot; after the
    /// join (a prune point) the slot is read back and used as a scalar.
    fn frag_stack_join(&mut self) {
        let off = self.rng.pick(&[-104i16, -112]);
        let c = self.scalar_reg();
        if self.rng.chance(70) {
            self.load_byte(c);
        }
        let op = self.rng.pick(&JMP_OPS);
        let imm = self.rng.pick(&[0, 1, 2, 3, 7, 100, -1]);
        let at = self.emit(jmp(false, op, c, imm, 0));
        let mut kinds = [self.rng.pick(&[0, 0, 1, 2, 4]), self.rng.pick(&[3, 3, 0, 1, 4])];
        if self.rng.chance(30) {
            kinds.swap(0, 1);
        }
        self.stack_put(off, kinds[0]);
        let skip = self.emit(Insn::new(CLS_JMP | JA, 0, 0, 0, 0));
        self.patch(at);
        self.stack_put(off, kinds[1]);
        self.patch(skip);
        let y = self.read_back(off);
        if self.rng.chance(50) {
            // Fine for a scalar, forbidden for a pointer.
            let op = self.rng.pick(&[XOR, MUL, OR]);
            self.emit(alu(false, op, y, 0));
        }
    }

    /// Reads the slot at `off` into a scalar register (returned), or into r1
    /// and dereferences it as if it held a map value pointer.
    fn read_back(&mut self, off: i16) -> u8 {
        let y = self.scalar_reg();
        if self.rng.chance(10) {
            self.emit(ldx(SZ_DW, 1, 10, off));
            self.emit(ldx(SZ_B, y, 1, 0));
        } else if self.rng.chance(50) {
            self.emit(ldx(SZ_DW, y, 10, off));
        } else {
            let sz = self.rng.pick(&SIZES);
            let shift = if self.rng.chance(70) { 0 } else { self.rng.below(8) as i16 };
            self.emit(ldx(sz, y, 10, off + shift));
        }
        y
    }

    /// A spilled pointer partly overwritten by a narrower store, then read.
    fn frag_partial_spill(&mut self) {
        let off = -120i16;
        let p = self.rng.pick(&[6, 7, 9, 10]);
        self.emit(stx(SZ_DW, 10, p, off));
        if self.rng.chance(80) {
            let sz = self.rng.pick(&[SZ_B, SZ_H, SZ_W]);
            let n = size_bytes(sz) as u64;
            let at = off + self.rng.below(9 - n) as i16;
            if self.rng.chance(50) {
                self.emit(st(sz, 10, at, 0));
            } else {
                let x = self.scalar_reg();
                self.emit(stx(sz, 10, x, at));
            }
        }
        let _ = self.read_back(off);
    }

    /// Unaligned stores and loads that straddle 8-byte slots.
    fn frag_stack_cross(&mut self) {
        let off = -144 + self.rng.below(16) as i16;
        let sz = self.rng.pick(&SIZES);
        if self.rng.chance(50) {
            let imm = self.imm();
            self.emit(st(sz, 10, off, imm));
        } else {
            let x = self.scalar_reg();
            self.emit(stx(sz, 10, x, off));
        }
        let y = self.scalar_reg();
        let sz2 = self.rng.pick(&SIZES);
        let at = off + self.rng.below(12) as i16 - 4;
        self.emit(ldx(sz2, y, 10, at.min(-(size_bytes(sz2) as i16))));
    }

    /// Atomic operations on a stack slot, including cmpxchg's use of r0.
    fn frag_atomic_stack(&mut self) {
        let off = self.rng.pick(&[-88i16, -96]);
        if self.rng.chance(85) {
            let kind = self.rng.below(4);
            self.stack_put(off, kind);
        }
        let x = self.scalar_reg();
        let sz = self.rng.pick(&[SZ_W, SZ_DW]);
        let at = if sz == SZ_W && self.rng.chance(40) { off + 4 } else { off };
        let imm = self.rng.pick(&[ATOMIC_ADD, ATOMIC_ADD | ATOMIC_FETCH, ATOMIC_XCHG, ATOMIC_CMPXCHG]);
        if imm == ATOMIC_CMPXCHG && self.rng.chance(85) {
            let r0 = self.imm();
            self.emit(mov(0, r0));
        }
        self.emit(Insn::new(CLS_STX | MODE_ATOMIC | sz, 10, x, at, imm));
        if self.rng.chance(50) {
            let _ = self.read_back(off);
        }
    }

    /// A packet bounds check written in any of the eight operand orders,
    /// then an access that fits exactly or overshoots by one or two bytes.
    fn frag_pkt_cmp(&mut self) {
        let need = 1 + self.rng.below(24) as i32;
        self.emit(movx(2, 7));
        self.emit(alu(false, ADD, 2, need));
        // (op, pkt is dst, exit when the jump is taken)
        let (op, pkt_dst, exit_on_jump) = self.rng.pick(&[
            (JGT, true, true),
            (JLT, false, true),
            (JGE, true, true),
            (JLE, false, true),
            (JLE, true, false),
            (JGE, false, false),
            (JLT, true, false),
            (JGT, false, false),
        ]);
        let (d, s) = if pkt_dst { (2, 8) } else { (8, 2) };
        let cmp = Insn::new(CLS_JMP | op | SRC_X, d, s, if exit_on_jump { 0 } else { 1 }, 0);
        if exit_on_jump {
            self.jump_to_exit(cmp);
        } else {
            self.emit(cmp);
            self.jump_to_exit(Insn::new(CLS_JMP | JA, 0, 0, 0, 0));
        }
        let sz = self.rng.pick(&SIZES);
        let n = size_bytes(sz) as i32;
        let over = self.rng.pick(&[0, 0, 0, 1, 2]);
        let off = (need - n + over).max(0);
        let y = self.scalar_reg();
        self.emit(ldx(sz, y, 7, off as i16));
    }

    /// A loop counting down with a signed (sometimes 32-bit) exit test.
    fn frag_loop_signed(&mut self) {
        let n = self.rng.below(10) as i32;
        self.emit(mov(4, n));
        let w32 = self.rng.chance(30);
        let (op, lim) = self.rng.pick(&[(JSLT, 0), (JSLE, 0), (JSLT, 1), (JSLE, -1)]);
        let head = self.emit(jmp(w32, op, 4, lim, 0));
        self.emit(movx(1, 9));
        self.emit(alu_x(false, ADD, 1, 4));
        self.emit(ldx(SZ_B, 3, 1, 0));
        self.emit(alu(false, SUB, 4, 1));
        let back = self.insns.len();
        self.emit(Insn::new(CLS_JMP | JA, 0, 0, (head as i64 - back as i64 - 1) as i16, 0));
        self.patch(head);
    }

    /// Calls the next subprogram with the context, the map value, a scalar,
    /// a pointer into this frame's stack and the packet pointer.
    fn frag_call(&mut self) {
        let off = self.rng.pick(&[-48i16, -56, -64]);
        if self.rng.chance(80) {
            let imm = self.imm();
            self.emit(st(SZ_DW, 10, off, imm));
        }
        self.emit(movx(1, 6));
        self.emit(movx(2, 9));
        self.emit(movx(4, 10));
        self.emit(alu(false, ADD, 4, off as i32));
        self.emit(movx(5, 7));
        let at = self.emit(Insn::new(CLS_JMP | CALL, 0, PSEUDO_CALL, 0, 0));
        self.call_fixups.push((at, self.next_sub));
        // r1-r5 are clobbered: usually re-initialise the scalars, sometimes not.
        if self.rng.chance(70) {
            self.emit(movx(3, 0));
        }
        self.reset_scalars();
        if self.rng.chance(60) {
            let _ = self.read_back(off);
        }
    }

    /// Body of subprogram `n`: it takes the arguments `frag_call` passes.
    fn subprogram(&mut self, n: usize) {
        self.next_sub = n + 1;
        self.emit(movx(6, 1));
        self.emit(movx(9, 2));
        self.emit(movx(7, 5));
        self.emit(ldx(SZ_DW, 8, 6, 8));
        self.emit(stx(SZ_DW, 10, 4, -72));
        if self.rng.chance(80) {
            self.reset_scalars();
        }
        let n = 1 + self.rng.below(4);
        self.fragments(n);
        // Use the caller's stack through the saved pointer.
        self.emit(ldx(SZ_DW, 1, 10, -72));
        let x = self.scalar_reg();
        match self.rng.below(7) {
            0 | 1 => {
                self.emit(stx(SZ_DW, 1, x, 0));
            }
            2 => {
                let imm = self.imm();
                let at = self.rng.pick(&[0, 4]);
                self.emit(st(SZ_W, 1, at, imm));
            }
            3 => {
                let p = self.rng.pick(&[7, 9, 9, 10]);
                self.emit(stx(SZ_DW, 1, p, 0));
            }
            4 => {
                self.emit(ldx(SZ_DW, x, 1, 0));
            }
            _ => {}
        }
        let r = self.scalar_reg();
        if self.rng.chance(85) {
            self.emit(movx(0, r));
        } else {
            self.emit(mov(0, 0));
        }
        self.emit(Insn::new(CLS_JMP | EXIT, 0, 0, 0, 0));
    }

    /// `n` fragments; if there is a subprogram to call, one of them is a call
    /// so that every subprogram is reachable.
    fn fragments(&mut self, n: u64) {
        let call_at = (self.next_sub < self.subs).then(|| self.rng.below(n));
        for i in 0..n {
            if call_at == Some(i) {
                self.frag_call();
            } else {
                self.fragment();
            }
        }
    }

    fn fragment(&mut self) {
        if self.rng.chance(12) {
            match self.rng.below(3) {
                0 => self.frag_masked_index(),
                1 => self.frag_guarded_index(),
                _ => self.frag_join_index(),
            }
            return;
        }
        if self.next_sub < self.subs && self.rng.chance(12) {
            self.frag_call();
            return;
        }
        if self.rng.chance(18) {
            match self.rng.below(7) {
                0 => self.frag_stack_join(),
                1 => self.frag_partial_spill(),
                2 => self.frag_stack_cross(),
                3 => self.frag_atomic_stack(),
                4 | 5 => self.frag_pkt_cmp(),
                _ => self.frag_loop_signed(),
            }
            return;
        }
        match self.rng.below(100) {
            0..=19 => self.frag_load(),
            20..=41 => self.frag_alu(),
            42..=57 => self.frag_cond(),
            58..=72 => self.frag_use(),
            73..=80 => self.frag_diamond(),
            81..=85 => self.frag_spill(),
            86..=89 => self.frag_adjust(),
            90..=92 => self.frag_loop(),
            93..=95 => self.frag_atomic(),
            96..=97 => self.frag_helper(),
            _ => self.frag_raw(),
        }
    }

    /// Ends the current function: its early exits, if any, jump to a `r0 = 0; exit` stub.
    fn exit_stub(&mut self) {
        if self.exit_fixups.is_empty() {
            return;
        }
        let exit_at = self.insns.len();
        self.emit(mov(0, 0));
        self.emit(Insn::new(CLS_JMP | EXIT, 0, 0, 0, 0));
        for at in std::mem::take(&mut self.exit_fixups) {
            self.insns[at].off = (exit_at - at - 1) as i16;
        }
    }

    fn frag_raw(&mut self) {
        let v = self.rng.next_u64();
        self.emit(Insn::new(v as u8, (v >> 8) as u8 % 11, (v >> 12) as u8 % 11, (v >> 16) as i16 % 4, (v >> 32) as i32));
    }
}

/// Generates one random program from `seed`.
pub fn generate(seed: u64) -> Program {
    let mut rng = Rng::new(seed);
    let vs = rng.pick(&[8, 12, 16, 24, 32]);
    let k = rng.pick(&[8, 14, 16, 20, 32, 40]);
    let subs = if rng.chance(30) { 1 + rng.below(2) as usize } else { 0 };
    let mut b = B { rng: &mut rng, insns: Vec::new(), exit_fixups: Vec::new(), call_fixups: Vec::new(), next_sub: 0, subs, vs, k };
    b.emit(movx(6, 1));
    b.emit(ldx(SZ_DW, 7, 6, 0));
    b.emit(ldx(SZ_DW, 8, 6, 8));
    if b.rng.chance(92) {
        b.emit(movx(2, 7));
        b.emit(alu(false, ADD, 2, k));
        b.jump_to_exit(Insn::new(CLS_JMP | JGT | SRC_X, 2, 8, 0, 0));
    }
    let key = b.rng.below(6) as i32;
    b.emit(st(SZ_W, 10, -4, key));
    b.emit(movx(2, 10));
    b.emit(alu(false, ADD, 2, -4));
    b.ld_map(1, 0);
    b.emit(call(HELPER_MAP_LOOKUP));
    match b.rng.below(100) {
        0..=84 => b.jump_to_exit(jmp(false, JEQ, 0, 0, 0)),
        85..=89 => {}
        _ => {
            // Dereference on the null side of the check.
            b.emit(jmp(false, JNE, 0, 0, 2));
            b.emit(ldx(SZ_B, 3, 0, 0));
            b.jump_to_exit(Insn::new(CLS_JMP | JA, 0, 0, 0, 0));
        }
    }
    b.emit(movx(9, 0));
    b.reset_scalars();
    let n = 2 + b.rng.below(7);
    b.fragments(n);
    let r = b.scalar_reg();
    if b.rng.chance(80) {
        b.emit(movx(0, r));
    } else {
        b.emit(mov(0, 0));
    }
    b.emit(Insn::new(CLS_JMP | EXIT, 0, 0, 0, 0));
    b.exit_stub();
    let mut starts = Vec::new();
    for n in 0..subs {
        starts.push(b.insns.len());
        b.subprogram(n);
        b.exit_stub();
    }
    for (at, n) in std::mem::take(&mut b.call_fixups) {
        b.insns[at].imm = (starts[n] - at - 1) as i32;
    }
    let maps = vec![
        MapDef { name: "values".into(), kind: MapKind::Array, key_size: 4, value_size: vs as u32, max_entries: 4 },
        MapDef { name: "table".into(), kind: MapKind::Hash, key_size: 4, value_size: 8, max_entries: 8 },
    ];
    Program { insns: b.insns, maps }
}
