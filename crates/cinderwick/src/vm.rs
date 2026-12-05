//! The interpreter. Every memory access is checked against the region it
//! falls in, registers and stack bytes carry "initialised" bits, and values
//! carry a pointer tag, so the interpreter can act as an oracle: a program
//! the verifier accepted must never fault here.

use crate::insn::*;

pub const CTX_BASE: u64 = 0x1000_0000_0000;
pub const CTX_SIZE: usize = 32;
pub const STACK_BASE: u64 = 0x2000_0000_0000;
pub const FRAME_STRIDE: u64 = 0x1000;
pub const STACK_SIZE: usize = 512;
pub const MAX_FRAMES: usize = 8;
pub const PKT_BASE: u64 = 0x3000_0000_0000;
pub const HEADROOM: usize = 64;
pub const MAP_BASE: u64 = 0x4000_0000_0000;
pub const MAPPTR_BASE: u64 = 0x5000_0000_0000;
const SLOT_SHIFT: u32 = 16;

/// Context layout (XDP-like): data, data_end, ifindex, rx_queue, mark.
pub const CTX_DATA: usize = 0;
pub const CTX_DATA_END: usize = 8;
pub const CTX_IFINDEX: usize = 16;
pub const CTX_RX_QUEUE: usize = 20;
pub const CTX_MARK: usize = 24;

#[derive(Clone, Debug)]
pub struct MapState {
    pub def: MapDef,
    pub values: Vec<Vec<u8>>,
    /// For hash maps, the key stored in each slot (None = free).
    pub keys: Vec<Option<Vec<u8>>>,
}

impl MapState {
    pub fn new(def: &MapDef) -> MapState {
        let n = def.max_entries as usize;
        let live = def.kind == MapKind::Array;
        MapState { def: def.clone(), values: vec![vec![0; def.value_size as usize]; if live { n } else { 0 }], keys: Vec::new() }
    }
    fn find(&self, key: &[u8]) -> Option<usize> {
        match self.def.kind {
            MapKind::Array => {
                let i = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as usize;
                (i < self.values.len()).then_some(i)
            }
            MapKind::Hash => self.keys.iter().position(|k| k.as_deref() == Some(key)),
        }
    }
    pub fn lookup(&self, key: &[u8]) -> Option<&[u8]> {
        self.find(key).map(|i| &self.values[i][..])
    }
    /// Returns 0 or a negative errno like the kernel.
    pub fn update(&mut self, key: &[u8], value: &[u8], flags: u64) -> i64 {
        let existing = self.find(key);
        match self.def.kind {
            MapKind::Array => {
                let Some(i) = existing else { return -7 };
                if flags == 1 {
                    return -17;
                }
                self.values[i].copy_from_slice(value);
                0
            }
            MapKind::Hash => match existing {
                Some(i) => {
                    if flags == 1 {
                        return -17;
                    }
                    self.values[i].copy_from_slice(value);
                    0
                }
                None => {
                    if flags == 2 {
                        return -2;
                    }
                    if self.keys.iter().filter(|k| k.is_some()).count() >= self.def.max_entries as usize {
                        return -7;
                    }
                    let slot = match self.keys.iter().position(|k| k.is_none()) {
                        Some(s) => s,
                        None => {
                            self.keys.push(None);
                            self.values.push(vec![0; self.def.value_size as usize]);
                            self.keys.len() - 1
                        }
                    };
                    self.keys[slot] = Some(key.to_vec());
                    self.values[slot].copy_from_slice(value);
                    0
                }
            },
        }
    }
    pub fn delete(&mut self, key: &[u8]) -> i64 {
        if self.def.kind == MapKind::Array {
            return -22;
        }
        match self.find(key) {
            Some(i) => {
                // The slot memory stays valid for pointers already handed out.
                self.keys[i] = None;
                0
            }
            None => -2,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Input {
    pub packet: Vec<u8>,
    pub ifindex: u32,
    pub rx_queue: u32,
    pub mark: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    pub r0: u64,
    pub steps: u64,
    pub mark: u64,
    pub packet: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub pc: usize,
    pub msg: String,
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fault at insn {}: {}", self.pc, self.msg)
    }
}

#[derive(Clone)]
struct Frame {
    regs: [u64; 11],
    init: u16,
    ptr: u16,
    ret_pc: usize,
}

enum Loc {
    Ctx(usize),
    Stack(usize),
    Pkt(usize),
    Map(usize, usize, usize),
}

/// Persistent machine state: maps, trace buffer and the ktime counter.
pub struct Vm {
    pub maps: Vec<MapState>,
    pub trace: String,
    pub ktime: u64,
    pub step_limit: u64,
    /// Stack, shadow and packet buffers, kept between runs to avoid allocating.
    buf: Buffers,
}

#[derive(Default)]
struct Buffers {
    frames: Vec<Frame>,
    stack: Vec<u8>,
    stack_init: Vec<bool>,
    slot_ptr: Vec<bool>,
    pkt: Vec<u8>,
}

struct Run<'a> {
    vm: &'a mut Vm,
    frames: Vec<Frame>,
    stack: Vec<u8>,
    stack_init: Vec<bool>,
    slot_ptr: Vec<bool>,
    ctx: [u8; CTX_SIZE],
    pkt: Vec<u8>,
    data: usize,
    end: usize,
}

type R<T> = Result<T, String>;

impl Vm {
    pub fn new(prog: &Program) -> Vm {
        Vm {
            maps: prog.maps.iter().map(MapState::new).collect(),
            trace: String::new(),
            ktime: 1_000_000,
            step_limit: 1_000_000,
            buf: Buffers::default(),
        }
    }

    /// Runs `prog` once on `input`. Map contents persist across runs.
    pub fn run(&mut self, prog: &Program, input: &Input) -> Result<RunResult, Fault> {
        let mut b = std::mem::take(&mut self.buf);
        b.frames.clear();
        b.stack.clear();
        b.stack.resize(STACK_SIZE * MAX_FRAMES, 0);
        b.stack_init.clear();
        b.stack_init.resize(STACK_SIZE * MAX_FRAMES, false);
        b.slot_ptr.clear();
        b.slot_ptr.resize(STACK_SIZE * MAX_FRAMES / 8, false);
        b.pkt.clear();
        b.pkt.resize(HEADROOM, 0);
        b.pkt.extend_from_slice(&input.packet);
        let mut r = Run {
            vm: self,
            frames: b.frames,
            stack: b.stack,
            stack_init: b.stack_init,
            slot_ptr: b.slot_ptr,
            ctx: [0; CTX_SIZE],
            data: HEADROOM,
            end: b.pkt.len(),
            pkt: b.pkt,
        };
        let result = r.exec(prog, input);
        let Run { frames, stack, stack_init, slot_ptr, pkt, .. } = r;
        self.buf = Buffers { frames, stack, stack_init, slot_ptr, pkt };
        result
    }
}

impl Run<'_> {
    fn exec(&mut self, prog: &Program, input: &Input) -> Result<RunResult, Fault> {
        let r = self;
        r.sync_ctx();
        r.ctx[CTX_IFINDEX..CTX_IFINDEX + 4].copy_from_slice(&input.ifindex.to_le_bytes());
        r.ctx[CTX_RX_QUEUE..CTX_RX_QUEUE + 4].copy_from_slice(&input.rx_queue.to_le_bytes());
        r.ctx[CTX_MARK..CTX_MARK + 8].copy_from_slice(&input.mark.to_le_bytes());
        let mut f = Frame { regs: [0; 11], init: 0, ptr: 0, ret_pc: 0 };
        f.regs[1] = CTX_BASE;
        f.regs[10] = STACK_BASE + STACK_SIZE as u64;
        f.init = (1 << 1) | (1 << 10);
        f.ptr = f.init;
        r.frames.push(f);
        let mut pc = 0usize;
        let mut steps = 0u64;
        loop {
            steps += 1;
            if steps > r.vm.step_limit {
                return Err(Fault { pc, msg: "step limit exceeded (program did not terminate)".into() });
            }
            match r.step(prog, pc) {
                Ok(Some(next)) => pc = next,
                Ok(None) => {
                    let mark = u64::from_le_bytes(r.ctx[CTX_MARK..CTX_MARK + 8].try_into().unwrap());
                    let packet = r.pkt[r.data..r.end].to_vec();
                    return Ok(RunResult { r0: r.frames[0].regs[0], steps, mark, packet });
                }
                Err(msg) => return Err(Fault { pc, msg }),
            }
        }
    }

    fn sync_ctx(&mut self) {
        let d = PKT_BASE + self.data as u64;
        let e = PKT_BASE + self.end as u64;
        self.ctx[CTX_DATA..CTX_DATA + 8].copy_from_slice(&d.to_le_bytes());
        self.ctx[CTX_DATA_END..CTX_DATA_END + 8].copy_from_slice(&e.to_le_bytes());
    }
    fn top(&mut self) -> &mut Frame {
        self.frames.last_mut().unwrap()
    }
    fn get(&self, r: u8) -> R<(u64, bool)> {
        let f = self.frames.last().unwrap();
        if f.init & (1 << r) == 0 {
            return Err(format!("read of uninitialised r{r}"));
        }
        Ok((f.regs[r as usize], f.ptr & (1 << r) != 0))
    }
    fn set(&mut self, r: u8, v: u64, ptr: bool) -> R<()> {
        if r == 10 {
            return Err("write to r10".into());
        }
        let f = self.top();
        f.regs[r as usize] = v;
        f.init |= 1 << r;
        if ptr {
            f.ptr |= 1 << r;
        } else {
            f.ptr &= !(1 << r);
        }
        Ok(())
    }
    fn clobber(&mut self, r: u8) {
        let f = self.top();
        f.init &= !(1 << r);
        f.ptr &= !(1 << r);
    }

    fn resolve(&self, addr: u64, size: usize, write: bool) -> R<Loc> {
        let oob = || format!("out-of-bounds {} of {size} bytes at {addr:#x}", if write { "write" } else { "read" });
        if (CTX_BASE..CTX_BASE + CTX_SIZE as u64).contains(&addr) {
            let off = (addr - CTX_BASE) as usize;
            if off + size > CTX_SIZE {
                return Err(oob());
            }
            if write && off < CTX_MARK {
                return Err(format!("write to read-only context field at offset {off}"));
            }
            return Ok(Loc::Ctx(off));
        }
        if (STACK_BASE..STACK_BASE + FRAME_STRIDE * MAX_FRAMES as u64).contains(&addr) {
            let f = ((addr - STACK_BASE) / FRAME_STRIDE) as usize;
            let within = ((addr - STACK_BASE) % FRAME_STRIDE) as usize;
            if f >= self.frames.len() {
                return Err(format!("access to the stack of a returned frame at {addr:#x}"));
            }
            if within + size > STACK_SIZE {
                return Err(oob());
            }
            return Ok(Loc::Stack(f * STACK_SIZE + within));
        }
        if (PKT_BASE..PKT_BASE + 0x1_0000_0000).contains(&addr) {
            let off = (addr - PKT_BASE) as usize;
            if off < self.data || off + size > self.end {
                return Err(format!("{} (packet is {:#x}..{:#x})", oob(), PKT_BASE + self.data as u64, PKT_BASE + self.end as u64));
            }
            return Ok(Loc::Pkt(off));
        }
        if (MAP_BASE..MAPPTR_BASE).contains(&addr) {
            let m = ((addr - MAP_BASE) >> 32) as usize;
            let rest = (addr - MAP_BASE) as u32;
            let (slot, off) = ((rest >> SLOT_SHIFT) as usize, (rest & 0xffff) as usize);
            if let Some(ms) = self.vm.maps.get(m)
                && slot < ms.values.len()
                && off + size <= ms.def.value_size as usize
            {
                return Ok(Loc::Map(m, slot, off));
            }
            return Err(oob());
        }
        Err(oob())
    }

    fn bytes(&mut self, loc: &Loc, size: usize) -> &mut [u8] {
        match *loc {
            Loc::Ctx(o) => &mut self.ctx[o..o + size],
            Loc::Stack(o) => &mut self.stack[o..o + size],
            Loc::Pkt(o) => &mut self.pkt[o..o + size],
            Loc::Map(m, s, o) => &mut self.vm.maps[m].values[s][o..o + size],
        }
    }

    /// Reads `size` bytes through a tagged pointer value.
    fn read_mem(&mut self, addr: u64, size: usize) -> R<Vec<u8>> {
        let loc = self.readable(addr, size)?;
        Ok(self.bytes(&loc, size).to_vec())
    }

    /// Resolves a read and checks that stack bytes are initialised.
    fn readable(&self, addr: u64, size: usize) -> R<Loc> {
        let loc = self.resolve(addr, size, false)?;
        if let Loc::Stack(o) = loc
            && let Some(k) = (o..o + size).find(|&k| !self.stack_init[k])
        {
            return Err(format!("read of uninitialised stack byte at fp{}", (k % STACK_SIZE) as i64 - STACK_SIZE as i64));
        }
        Ok(loc)
    }

    /// Reads up to 8 bytes at `addr`, zero-extended, without allocating.
    fn read_word(&mut self, addr: u64, size: usize) -> R<(u64, Loc)> {
        let loc = self.readable(addr, size)?;
        let mut v = [0u8; 8];
        v[..size].copy_from_slice(self.bytes(&loc, size));
        Ok((u64::from_le_bytes(v), loc))
    }

    fn load(&mut self, base: u8, off: i16, size: usize) -> R<(u64, bool)> {
        let (b, isptr) = self.get(base)?;
        if !isptr {
            return Err(format!("memory access through r{base}, which holds a scalar"));
        }
        let addr = b.wrapping_add(off as i64 as u64);
        let (val, loc) = self.read_word(addr, size)?;
        let tag = match loc {
            Loc::Stack(o) => size == 8 && o % 8 == 0 && self.slot_ptr[o / 8],
            Loc::Ctx(o) => size == 8 && (o == CTX_DATA || o == CTX_DATA_END),
            _ => false,
        };
        Ok((val, tag))
    }

    fn store(&mut self, base: u8, off: i16, size: usize, val: u64, ptr: bool) -> R<()> {
        let (b, isptr) = self.get(base)?;
        if !isptr {
            return Err(format!("memory access through r{base}, which holds a scalar"));
        }
        let addr = b.wrapping_add(off as i64 as u64);
        let loc = self.resolve(addr, size, true)?;
        self.bytes(&loc, size).copy_from_slice(&val.to_le_bytes()[..size]);
        if let Loc::Stack(o) = loc {
            for k in o..o + size {
                self.stack_init[k] = true;
            }
            for s in o / 8..=(o + size - 1) / 8 {
                self.slot_ptr[s] = false;
            }
            if size == 8 && o % 8 == 0 {
                self.slot_ptr[o / 8] = ptr;
            }
        }
        Ok(())
    }

    fn step(&mut self, prog: &Program, pc: usize) -> R<Option<usize>> {
        let Some(&i) = prog.insns.get(pc) else { return Err("fell off the end of the program".into()) };
        match i.class() {
            CLS_ALU | CLS_ALU64 => self.alu(i)?,
            CLS_LD if i.is_ld_imm64() => {
                let hi = prog.insns.get(pc + 1).ok_or("truncated ld_imm64")?.imm;
                if i.src == PSEUDO_MAP {
                    self.set(i.dst, MAPPTR_BASE + i.imm as u32 as u64, true)?;
                } else {
                    self.set(i.dst, ((hi as u32 as u64) << 32) | i.imm as u32 as u64, false)?;
                }
                return Ok(Some(pc + 2));
            }
            CLS_LDX if i.mode() == MODE_MEM => {
                let (v, t) = self.load(i.src, i.off, size_bytes(i.size()))?;
                self.set(i.dst, v, t)?;
            }
            CLS_ST if i.mode() == MODE_MEM => self.store(i.dst, i.off, size_bytes(i.size()), i.imm as i64 as u64, false)?,
            CLS_STX if i.mode() == MODE_MEM => {
                let (v, t) = self.get(i.src)?;
                self.store(i.dst, i.off, size_bytes(i.size()), v, t)?;
            }
            CLS_STX if i.mode() == MODE_ATOMIC => self.atomic(i)?,
            CLS_JMP | CLS_JMP32 => return self.jump(prog, pc, i),
            _ => return Err(format!("invalid opcode {:#04x}", i.code)),
        }
        Ok(Some(pc + 1))
    }

    fn alu(&mut self, i: Insn) -> R<()> {
        let w32 = i.class() == CLS_ALU;
        let op = i.op();
        if op == END {
            let (v, p) = self.get(i.dst)?;
            if p {
                return Err("byte swap of a pointer".into());
            }
            let r = match (i.is_x(), i.imm) {
                (false, 16) => v as u16 as u64,
                (false, 32) => v as u32 as u64,
                (false, _) => v,
                (true, 16) => (v as u16).swap_bytes() as u64,
                (true, 32) => (v as u32).swap_bytes() as u64,
                (true, _) => v.swap_bytes(),
            };
            return self.set(i.dst, r, false);
        }
        let (s, sp) = if op == NEG {
            (0, false)
        } else if i.is_x() {
            self.get(i.src)?
        } else {
            (i.imm as i64 as u64, false)
        };
        if op == MOV {
            return if w32 { self.set(i.dst, s as u32 as u64, false) } else { self.set(i.dst, s, sp) };
        }
        let (d, dp) = self.get(i.dst)?;
        if dp || sp {
            let ok = !w32
                && match op {
                    ADD => !(dp && sp),
                    SUB => dp,
                    _ => false,
                };
            if !ok {
                return Err("pointer arithmetic that the rules forbid".into());
            }
        }
        let r = if w32 {
            let (a, b) = (d as u32, s as u32);
            let k = b & 31;
            (match op {
                ADD => a.wrapping_add(b),
                SUB => a.wrapping_sub(b),
                MUL => a.wrapping_mul(b),
                DIV => a.checked_div(b).unwrap_or(0),
                MOD => a.checked_rem(b).unwrap_or(a),
                OR => a | b,
                AND => a & b,
                XOR => a ^ b,
                LSH => a << k,
                RSH => a >> k,
                ARSH => ((a as i32) >> k) as u32,
                NEG => (a as i32).wrapping_neg() as u32,
                _ => return Err(format!("invalid ALU opcode {:#04x}", i.code)),
            }) as u64
        } else {
            let k = (s & 63) as u32;
            match op {
                ADD => d.wrapping_add(s),
                SUB => d.wrapping_sub(s),
                MUL => d.wrapping_mul(s),
                DIV => d.checked_div(s).unwrap_or(0),
                MOD => d.checked_rem(s).unwrap_or(d),
                OR => d | s,
                AND => d & s,
                XOR => d ^ s,
                LSH => d << k,
                RSH => d >> k,
                ARSH => ((d as i64) >> k) as u64,
                NEG => (d as i64).wrapping_neg() as u64,
                _ => return Err(format!("invalid ALU opcode {:#04x}", i.code)),
            }
        };
        let ptr = (dp || sp) && !(dp && sp);
        self.set(i.dst, r, ptr)
    }

    fn atomic(&mut self, i: Insn) -> R<()> {
        let size = size_bytes(i.size());
        let (base, bp) = self.get(i.dst)?;
        if !bp {
            return Err(format!("memory access through r{}, which holds a scalar", i.dst));
        }
        let addr = base.wrapping_add(i.off as i64 as u64);
        let (old, _) = self.read_word(addr, size)?;
        let (src, _) = self.get(i.src)?;
        let mask = if size == 4 { u32::MAX as u64 } else { u64::MAX };
        let new = match i.imm {
            ATOMIC_ADD | 0x01 => old.wrapping_add(src) & mask,
            ATOMIC_XCHG => src & mask,
            ATOMIC_CMPXCHG => {
                let (r0, _) = self.get(0)?;
                if old == r0 & mask { src & mask } else { old }
            }
            x => return Err(format!("invalid atomic operation {x:#x}")),
        };
        self.store(i.dst, i.off, size, new, false)?;
        match i.imm {
            0x01 | ATOMIC_XCHG => self.set(i.src, old, false)?,
            ATOMIC_CMPXCHG => self.set(0, old, false)?,
            _ => {}
        }
        Ok(())
    }

    fn jump(&mut self, prog: &Program, pc: usize, i: Insn) -> R<Option<usize>> {
        let target = (pc as i64 + 1 + i.off as i64) as usize;
        match i.op() {
            JA => return Ok(Some(target)),
            EXIT => {
                let (r0, p) = self.get(0)?;
                if p {
                    return Err("pointer leaked through r0".into());
                }
                if self.frames.len() == 1 {
                    return Ok(None);
                }
                let f = self.frames.pop().unwrap();
                let base = self.frames.len() * STACK_SIZE;
                for k in base..base + STACK_SIZE {
                    self.stack_init[k] = false;
                }
                self.set(0, r0, false)?;
                for r in 1..=5 {
                    self.clobber(r);
                }
                return Ok(Some(f.ret_pc));
            }
            CALL if i.src == PSEUDO_CALL => {
                if self.frames.len() >= MAX_FRAMES {
                    return Err("call stack too deep".into());
                }
                let caller = self.frames.last().unwrap().clone();
                let depth = self.frames.len();
                let mut f = Frame { regs: [0; 11], init: caller.init & 0b11_1110, ptr: caller.ptr & 0b11_1110, ret_pc: pc + 1 };
                f.regs[1..6].copy_from_slice(&caller.regs[1..6]);
                f.regs[10] = STACK_BASE + depth as u64 * FRAME_STRIDE + STACK_SIZE as u64;
                f.init |= 1 << 10;
                f.ptr |= 1 << 10;
                let base = depth * STACK_SIZE;
                for k in base..base + STACK_SIZE {
                    self.stack_init[k] = false;
                }
                for s in base / 8..(base + STACK_SIZE) / 8 {
                    self.slot_ptr[s] = false;
                }
                self.frames.push(f);
                return Ok(Some((pc as i64 + 1 + i.imm as i64) as usize));
            }
            CALL => {
                self.helper(prog, i.imm)?;
                return Ok(Some(pc + 1));
            }
            _ => {}
        }
        let w32 = i.class() == CLS_JMP32;
        let (a, _) = self.get(i.dst)?;
        let b = if i.is_x() { self.get(i.src)?.0 } else { i.imm as i64 as u64 };
        let (a, b, sa, sb) = if w32 {
            (a as u32 as u64, b as u32 as u64, a as u32 as i32 as i64, b as u32 as i32 as i64)
        } else {
            (a, b, a as i64, b as i64)
        };
        let taken = match i.op() {
            JEQ => a == b,
            JNE => a != b,
            JGT => a > b,
            JGE => a >= b,
            JLT => a < b,
            JLE => a <= b,
            JSGT => sa > sb,
            JSGE => sa >= sb,
            JSLT => sa < sb,
            JSLE => sa <= sb,
            JSET => a & b != 0,
            _ => return Err(format!("invalid jump opcode {:#04x}", i.code)),
        };
        Ok(Some(if taken { target } else { pc + 1 }))
    }

    fn map_arg(&self, r: u8) -> R<usize> {
        let (v, p) = self.get(r)?;
        let m = v.wrapping_sub(MAPPTR_BASE) as usize;
        if !p || m >= self.vm.maps.len() {
            return Err(format!("r{r} is not a map reference"));
        }
        Ok(m)
    }

    fn mem_arg(&mut self, r: u8, size: usize) -> R<Vec<u8>> {
        let (v, p) = self.get(r)?;
        if !p {
            return Err(format!("helper memory argument r{r} holds a scalar"));
        }
        self.read_mem(v, size)
    }

    fn helper(&mut self, _prog: &Program, id: i32) -> R<()> {
        let (r0, ptr) = match id {
            HELPER_MAP_LOOKUP => {
                let m = self.map_arg(1)?;
                let key = self.mem_arg(2, self.vm.maps[m].def.key_size as usize)?;
                match self.vm.maps[m].find(&key) {
                    Some(slot) => (MAP_BASE + ((m as u64) << 32) + ((slot as u64) << SLOT_SHIFT), true),
                    None => (0, false),
                }
            }
            HELPER_MAP_UPDATE => {
                let m = self.map_arg(1)?;
                let def = self.vm.maps[m].def.clone();
                let key = self.mem_arg(2, def.key_size as usize)?;
                let val = self.mem_arg(3, def.value_size as usize)?;
                let (flags, _) = self.get(4)?;
                (self.vm.maps[m].update(&key, &val, flags) as u64, false)
            }
            HELPER_MAP_DELETE => {
                let m = self.map_arg(1)?;
                let key = self.mem_arg(2, self.vm.maps[m].def.key_size as usize)?;
                (self.vm.maps[m].delete(&key) as u64, false)
            }
            HELPER_KTIME => {
                self.vm.ktime += 1000;
                (self.vm.ktime, false)
            }
            HELPER_TRACE => {
                let (n, _) = self.get(2)?;
                if n == 0 || n > 128 {
                    return Err(format!("trace_printk size {n} out of range"));
                }
                let fmt = self.mem_arg(1, n as usize)?;
                let args = [self.get(3)?.0, self.get(4)?.0, self.get(5)?.0];
                let text = format_trace(&fmt, &args);
                let len = text.len() as u64;
                self.vm.trace.push_str(&text);
                self.vm.trace.push('\n');
                (len, false)
            }
            HELPER_ADJUST_HEAD => {
                let (c, p) = self.get(1)?;
                if !p || c != CTX_BASE {
                    return Err("bpf_xdp_adjust_head needs the context in r1".into());
                }
                let delta = self.get(2)?.0 as i32 as i64;
                let new = self.data as i64 + delta;
                // Like the verifier, old packet pointers become plain
                // numbers whether or not the call succeeds.
                self.untag_packet_pointers();
                if new < 0 || new + 14 > self.end as i64 {
                    (-22i64 as u64, false)
                } else {
                    self.data = new as usize;
                    self.sync_ctx();
                    (0, false)
                }
            }
            _ => return Err(format!("unknown helper {id}")),
        };
        self.set(0, r0, ptr)?;
        for r in 1..=5 {
            self.clobber(r);
        }
        Ok(())
    }

    /// After the packet moves, old packet pointers stop being pointers.
    fn untag_packet_pointers(&mut self) {
        // Packet pointers stay within 2^30 of the packet (the verifier bounds
        // fixed and variable offsets by 2^29 each); regions are 2^44 apart.
        let in_pkt = |v: u64| (PKT_BASE - (1 << 31)..PKT_BASE + (1 << 33)).contains(&v);
        for f in &mut self.frames {
            for r in 0..11 {
                if f.ptr & (1 << r) != 0 && in_pkt(f.regs[r]) {
                    f.ptr &= !(1 << r);
                }
            }
        }
        for s in 0..self.slot_ptr.len() {
            if self.slot_ptr[s] {
                let v = u64::from_le_bytes(self.stack[s * 8..s * 8 + 8].try_into().unwrap());
                if in_pkt(v) {
                    self.slot_ptr[s] = false;
                }
            }
        }
    }
}

/// A small printf: %d %u %x and their l/ll forms, %%; text stops at NUL.
pub fn format_trace(fmt: &[u8], args: &[u64; 3]) -> String {
    let end = fmt.iter().position(|&b| b == 0).unwrap_or(fmt.len());
    let s = String::from_utf8_lossy(&fmt[..end]);
    let mut out = String::new();
    let mut it = s.chars().peekable();
    let mut next = 0;
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut long = 0;
        while it.peek() == Some(&'l') {
            it.next();
            long += 1;
        }
        let v = args.get(next).copied().unwrap_or(0);
        match it.next() {
            Some('%') => out.push('%'),
            Some('d') => {
                next += 1;
                if long > 0 { out.push_str(&(v as i64).to_string()) } else { out.push_str(&(v as i32).to_string()) }
            }
            Some('u') => {
                next += 1;
                if long > 0 { out.push_str(&v.to_string()) } else { out.push_str(&(v as u32).to_string()) }
            }
            Some('x') => {
                next += 1;
                if long > 0 { out.push_str(&format!("{v:x}")) } else { out.push_str(&format!("{:x}", v as u32)) }
            }
            Some(o) => {
                out.push('%');
                out.push(o);
            }
            None => out.push('%'),
        }
    }
    out
}
