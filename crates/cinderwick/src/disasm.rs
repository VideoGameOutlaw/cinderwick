//! Disassembler producing the same text syntax the assembler reads.

use crate::insn::*;

fn sz_name(sz: u8) -> &'static str {
    match sz {
        SZ_B => "u8",
        SZ_H => "u16",
        SZ_W => "u32",
        _ => "u64",
    }
}

fn mem(base: u8, off: i16) -> String {
    if off < 0 { format!("(r{base} - {})", -(off as i32)) } else { format!("(r{base} + {off})") }
}

fn alu_op(op: u8) -> &'static str {
    match op {
        ADD => "+=",
        SUB => "-=",
        MUL => "*=",
        DIV => "/=",
        OR => "|=",
        AND => "&=",
        LSH => "<<=",
        RSH => ">>=",
        MOD => "%=",
        XOR => "^=",
        ARSH => "s>>=",
        _ => "?=",
    }
}

pub fn jmp_op(op: u8) -> &'static str {
    match op {
        JEQ => "==",
        JGT => ">",
        JGE => ">=",
        JSET => "&",
        JNE => "!=",
        JSGT => "s>",
        JSGE => "s>=",
        JLT => "<",
        JLE => "<=",
        JSLT => "s<",
        JSLE => "s<=",
        _ => "?",
    }
}

fn rel(off: i32) -> String {
    if off < 0 { format!("{off}") } else { format!("+{off}") }
}

/// Whether the fields the text syntax does not show are all zero, so the
/// instruction survives a text round trip.
fn canonical(i: &Insn) -> bool {
    let k = !i.is_x();
    match i.class() {
        CLS_ALU | CLS_ALU64 => {
            i.off == 0
                && match i.op() {
                    NEG => k && i.src == 0 && i.imm == 0,
                    END => i.src == 0 && i.class() == CLS_ALU && matches!(i.imm, 16 | 32 | 64),
                    op => op <= ARSH && if k { i.src == 0 } else { i.imm == 0 },
                }
        }
        CLS_LD => i.is_ld_imm64() && i.off == 0 && i.src <= PSEUDO_MAP,
        CLS_LDX => i.mode() == MODE_MEM && i.imm == 0,
        CLS_ST => i.mode() == MODE_MEM && i.src == 0,
        CLS_STX => match i.mode() {
            MODE_MEM => i.imm == 0,
            MODE_ATOMIC => matches!(i.size(), SZ_W | SZ_DW) && matches!(i.imm, ATOMIC_ADD | 0x01 | ATOMIC_XCHG | ATOMIC_CMPXCHG),
            _ => false,
        },
        _ => match i.op() {
            JA => i.code == CLS_JMP | JA && i.dst == 0 && i.src == 0 && i.imm == 0,
            EXIT => i.code == CLS_JMP | EXIT && i.dst == 0 && i.src == 0 && i.off == 0 && i.imm == 0,
            CALL => i.code == CLS_JMP | CALL && i.dst == 0 && i.off == 0 && i.src <= PSEUDO_CALL,
            op => op <= JSLE && if k { i.src == 0 } else { i.imm == 0 },
        },
    }
}

fn raw(i: &Insn) -> String {
    format!(".raw {:#04x} {} {} {} {}", i.code, i.dst, i.src, i.off, i.imm)
}

/// Disassembles instruction `pc` of `prog`. For `LD_IMM64`, the next slot is
/// read too; its own slot disassembles to a placeholder.
pub fn disasm_insn(prog: &Program, pc: usize) -> String {
    let i = prog.insns[pc];
    if !canonical(&i) || (i.is_ld_imm64() && !prints_pair(prog, pc)) {
        return raw(&i);
    }
    let r = |n: u8, w: bool| if w { format!("w{n}") } else { format!("r{n}") };
    match i.class() {
        CLS_ALU | CLS_ALU64 => {
            let w = i.class() == CLS_ALU;
            let d = r(i.dst, w);
            let s = if i.is_x() { r(i.src, w) } else { format!("{}", i.imm) };
            match i.op() {
                MOV => format!("{d} = {s}"),
                NEG => format!("{d} = -{d}"),
                END => {
                    let kind = if i.is_x() { "be" } else { "le" };
                    format!("r{} = {kind}{} r{}", i.dst, i.imm, i.dst)
                }
                op => format!("{d} {} {s}", alu_op(op)),
            }
        }
        CLS_LD if i.is_ld_imm64() => {
            if i.src == PSEUDO_MAP {
                let name = prog.maps.get(i.imm as usize).map(|m| m.name.clone()).unwrap_or_else(|| format!("{}", i.imm));
                format!("r{} = map[{name}] ll", i.dst)
            } else {
                let hi = prog.insns.get(pc + 1).map(|n| n.imm).unwrap_or(0);
                let v = ((hi as u32 as u64) << 32) | (i.imm as u32 as u64);
                format!("r{} = {:#x} ll", i.dst, v)
            }
        }
        CLS_LDX => format!("r{} = *({} *){}", i.dst, sz_name(i.size()), mem(i.src, i.off)),
        CLS_ST => format!("*({} *){} = {}", sz_name(i.size()), mem(i.dst, i.off), i.imm),
        CLS_STX if i.mode() == MODE_ATOMIC => {
            let w = i.size() == SZ_W;
            let (s, dw) = (r(i.src, w), if w { "32_32" } else { "_64" });
            let m = mem(i.dst, i.off);
            match i.imm {
                ATOMIC_ADD => format!("lock *({} *){m} += {s}", sz_name(i.size())),
                x if x == ATOMIC_ADD | ATOMIC_FETCH => format!("{s} = atomic_fetch_add(({} *){m}, {s})", sz_name(i.size())),
                ATOMIC_XCHG => format!("{s} = xchg{dw}({}, {s})", &m[1..m.len() - 1]),
                ATOMIC_CMPXCHG => {
                    let r0 = r(0, w);
                    format!("{r0} = cmpxchg{dw}({}, {r0}, {s})", &m[1..m.len() - 1])
                }
                x => format!("atomic?{x}"),
            }
        }
        CLS_STX => format!("*({} *){} = r{}", sz_name(i.size()), mem(i.dst, i.off), i.src),
        CLS_JMP | CLS_JMP32 => {
            let w = i.class() == CLS_JMP32;
            match i.op() {
                JA => format!("goto {}", rel(i.off as i32)),
                EXIT => "exit".into(),
                CALL if i.src == PSEUDO_CALL => format!("call pc{}", rel(i.imm)),
                CALL => match helper_name(i.imm) {
                    Some(n) => format!("call {n}"),
                    None => format!("call {}", i.imm),
                },
                op => {
                    let s = if i.is_x() { r(i.src, w) } else { format!("{}", i.imm) };
                    format!("if {} {} {s} goto {}", r(i.dst, w), jmp_op(op), rel(i.off as i32))
                }
            }
        }
        _ => raw(&i),
    }
}

/// A `LD_IMM64` prints as one line only if its second slot is plain.
fn ld_pair_ok(prog: &Program, pc: usize) -> bool {
    match prog.insns.get(pc + 1) {
        Some(n) => n.code == 0 && n.dst == 0 && n.src == 0 && n.off == 0 && (prog.insns[pc].src == 0 || n.imm == 0),
        None => false,
    }
}

fn prints_pair(prog: &Program, pc: usize) -> bool {
    canonical(&prog.insns[pc]) && ld_pair_ok(prog, pc)
}

/// For each slot, whether it is the second half of an `LD_IMM64`.
pub fn ld_hi_mask(insns: &[Insn]) -> Vec<bool> {
    let mut hi = vec![false; insns.len()];
    let mut pc = 0;
    while pc < insns.len() {
        if insns[pc].is_ld_imm64() && pc + 1 < insns.len() {
            hi[pc + 1] = true;
            pc += 2;
        } else {
            pc += 1;
        }
    }
    hi
}

/// Full listing. Map directives first, then one instruction per line; with
/// `numbered`, each line is prefixed by its index (not re-assemblable).
pub fn disasm(prog: &Program, numbered: bool) -> String {
    let mut out = String::new();
    for m in &prog.maps {
        let kind = match m.kind {
            MapKind::Hash => "hash",
            MapKind::Array => "array",
        };
        out.push_str(&format!(".map {} {kind} key={} value={} entries={}\n", m.name, m.key_size, m.value_size, m.max_entries));
    }
    let hi = ld_hi_mask(&prog.insns);
    for (pc, &is_hi) in hi.iter().enumerate() {
        if is_hi && prints_pair(prog, pc - 1) {
            continue;
        }
        if numbered {
            out.push_str(&format!("{pc:4}: "));
        }
        out.push_str(&if is_hi { raw(&prog.insns[pc]) } else { disasm_insn(prog, pc) });
        out.push('\n');
    }
    out
}
