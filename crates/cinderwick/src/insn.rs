//! The eBPF instruction encoding, programs with their map definitions, and
//! the ELF-free binary file format.

pub const CLS_LD: u8 = 0x00;
pub const CLS_LDX: u8 = 0x01;
pub const CLS_ST: u8 = 0x02;
pub const CLS_STX: u8 = 0x03;
pub const CLS_ALU: u8 = 0x04;
pub const CLS_JMP: u8 = 0x05;
pub const CLS_JMP32: u8 = 0x06;
pub const CLS_ALU64: u8 = 0x07;

pub const SZ_W: u8 = 0x00;
pub const SZ_H: u8 = 0x08;
pub const SZ_B: u8 = 0x10;
pub const SZ_DW: u8 = 0x18;

pub const MODE_IMM: u8 = 0x00;
pub const MODE_MEM: u8 = 0x60;
pub const MODE_ATOMIC: u8 = 0xc0;

pub const SRC_K: u8 = 0x00;
pub const SRC_X: u8 = 0x08;

pub const ADD: u8 = 0x00;
pub const SUB: u8 = 0x10;
pub const MUL: u8 = 0x20;
pub const DIV: u8 = 0x30;
pub const OR: u8 = 0x40;
pub const AND: u8 = 0x50;
pub const LSH: u8 = 0x60;
pub const RSH: u8 = 0x70;
pub const NEG: u8 = 0x80;
pub const MOD: u8 = 0x90;
pub const XOR: u8 = 0xa0;
pub const MOV: u8 = 0xb0;
pub const ARSH: u8 = 0xc0;
pub const END: u8 = 0xd0;

pub const JA: u8 = 0x00;
pub const JEQ: u8 = 0x10;
pub const JGT: u8 = 0x20;
pub const JGE: u8 = 0x30;
pub const JSET: u8 = 0x40;
pub const JNE: u8 = 0x50;
pub const JSGT: u8 = 0x60;
pub const JSGE: u8 = 0x70;
pub const CALL: u8 = 0x80;
pub const EXIT: u8 = 0x90;
pub const JLT: u8 = 0xa0;
pub const JLE: u8 = 0xb0;
pub const JSLT: u8 = 0xc0;
pub const JSLE: u8 = 0xd0;

/// Atomic operation codes carried in the immediate of a `BPF_ATOMIC` store.
pub const ATOMIC_ADD: i32 = 0x00;
pub const ATOMIC_FETCH: i32 = 0x01;
pub const ATOMIC_XCHG: i32 = 0xe1;
pub const ATOMIC_CMPXCHG: i32 = 0xf1;

/// `src` value of a `LD_IMM64` that loads a map reference.
pub const PSEUDO_MAP: u8 = 1;
/// `src` value of a `CALL` that calls another BPF function.
pub const PSEUDO_CALL: u8 = 1;

pub const LD_IMM64: u8 = CLS_LD | MODE_IMM | SZ_DW;

pub const HELPER_MAP_LOOKUP: i32 = 1;
pub const HELPER_MAP_UPDATE: i32 = 2;
pub const HELPER_MAP_DELETE: i32 = 3;
pub const HELPER_KTIME: i32 = 5;
pub const HELPER_TRACE: i32 = 6;
pub const HELPER_ADJUST_HEAD: i32 = 44;

pub const HELPERS: [(i32, &str); 6] = [
    (HELPER_MAP_LOOKUP, "bpf_map_lookup_elem"),
    (HELPER_MAP_UPDATE, "bpf_map_update_elem"),
    (HELPER_MAP_DELETE, "bpf_map_delete_elem"),
    (HELPER_KTIME, "bpf_ktime_get_ns"),
    (HELPER_TRACE, "bpf_trace_printk"),
    (HELPER_ADJUST_HEAD, "bpf_xdp_adjust_head"),
];

pub fn helper_name(id: i32) -> Option<&'static str> {
    HELPERS.iter().find(|h| h.0 == id).map(|h| h.1)
}

/// One 8-byte eBPF instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Insn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
        Insn { code, dst, src, off, imm }
    }
    pub fn class(&self) -> u8 {
        self.code & 0x07
    }
    pub fn op(&self) -> u8 {
        self.code & 0xf0
    }
    pub fn is_x(&self) -> bool {
        self.code & SRC_X != 0
    }
    pub fn size(&self) -> u8 {
        self.code & 0x18
    }
    pub fn mode(&self) -> u8 {
        self.code & 0xe0
    }
    pub fn is_ld_imm64(&self) -> bool {
        self.code == LD_IMM64
    }
    pub fn is_exit(&self) -> bool {
        self.code == CLS_JMP | EXIT
    }
    pub fn is_ja(&self) -> bool {
        self.code == CLS_JMP | JA
    }
    pub fn is_call(&self) -> bool {
        self.code == CLS_JMP | CALL
    }
    pub fn is_pseudo_call(&self) -> bool {
        self.is_call() && self.src == PSEUDO_CALL
    }
    /// Conditional jump (JMP or JMP32 class, not JA/CALL/EXIT).
    pub fn is_cond_jump(&self) -> bool {
        let c = self.class();
        (c == CLS_JMP || c == CLS_JMP32) && !matches!(self.op(), JA | CALL | EXIT)
    }
    pub fn encode(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.code;
        b[1] = (self.src << 4) | (self.dst & 0x0f);
        b[2..4].copy_from_slice(&self.off.to_le_bytes());
        b[4..8].copy_from_slice(&self.imm.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Insn {
        Insn {
            code: b[0],
            dst: b[1] & 0x0f,
            src: b[1] >> 4,
            off: i16::from_le_bytes([b[2], b[3]]),
            imm: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

/// Size in bytes of a load/store size field.
pub fn size_bytes(sz: u8) -> usize {
    match sz {
        SZ_B => 1,
        SZ_H => 2,
        SZ_W => 4,
        _ => 8,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKind {
    Hash,
    Array,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapDef {
    pub name: String,
    pub kind: MapKind,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

/// A program: instructions plus the maps it references by index.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Program {
    pub insns: Vec<Insn>,
    pub maps: Vec<MapDef>,
}

const MAGIC: &[u8; 4] = b"CWK1";

impl Program {
    /// Serialises to the binary format: magic, maps, then raw instructions.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(self.maps.len() as u32).to_le_bytes());
        for m in &self.maps {
            let kind: u32 = match m.kind {
                MapKind::Hash => 1,
                MapKind::Array => 2,
            };
            for v in [kind, m.key_size, m.value_size, m.max_entries] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.push(m.name.len() as u8);
            out.extend_from_slice(m.name.as_bytes());
        }
        out.extend_from_slice(&(self.insns.len() as u32).to_le_bytes());
        for i in &self.insns {
            out.extend_from_slice(&i.encode());
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Program, String> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Result<&[u8], String> {
            if pos + n > b.len() {
                return Err(format!("truncated file at byte {pos}"));
            }
            let s = &b[pos..pos + n];
            pos += n;
            Ok(s)
        };
        if take(4)? != MAGIC {
            return Err("not a cinderwick binary (bad magic)".into());
        }
        let u32_at = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        let nmaps = u32_at(take(4)?) as usize;
        if nmaps > 64 {
            return Err(format!("too many maps: {nmaps}"));
        }
        let mut maps = Vec::new();
        for _ in 0..nmaps {
            let kind = match u32_at(take(4)?) {
                1 => MapKind::Hash,
                2 => MapKind::Array,
                k => return Err(format!("unknown map kind {k}")),
            };
            let key_size = u32_at(take(4)?);
            let value_size = u32_at(take(4)?);
            let max_entries = u32_at(take(4)?);
            let n = take(1)?[0] as usize;
            let name = String::from_utf8(take(n)?.to_vec()).map_err(|_| "map name is not UTF-8".to_string())?;
            maps.push(MapDef { name, kind, key_size, value_size, max_entries });
        }
        let n = u32_at(take(4)?) as usize;
        if n > 1 << 20 {
            return Err(format!("too many instructions: {n}"));
        }
        let mut insns = Vec::with_capacity(n);
        for _ in 0..n {
            insns.push(Insn::decode(take(8)?));
        }
        Ok(Program { insns, maps })
    }
}
