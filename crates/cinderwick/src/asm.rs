//! Assembler for the common eBPF text syntax, e.g.
//! `r1 = *(u32 *)(r2 + 4)` and `if r1 > 10 goto +3`.

use crate::insn::*;
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Id(String),
    Num(i128),
    P(&'static str),
}

const PUNCTS: [&str; 26] = [
    "s>>=", "<<=", ">>=", "s>=", "s<=", "+=", "-=", "*=", "/=", "|=", "&=", "%=", "^=", "==", "!=", ">=", "<=", "s>", "s<", "=", "<", ">",
    "&", "*", "(", ")",
];
const SINGLE: [&str; 5] = ["+", "-", "[", "]", ","];

fn tokenize(line: &str) -> Result<Vec<Tok>, String> {
    let b = line.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    'outer: while i < b.len() {
        let c = b[i] as char;
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Signed operators start with 's', which could also begin an identifier.
        for p in PUNCTS {
            if line[i..].starts_with(p) && (!p.starts_with('s') || !line[i + 1..].starts_with(|c: char| c.is_alphanumeric())) {
                out.push(Tok::P(p));
                i += p.len();
                continue 'outer;
            }
        }
        for p in SINGLE {
            if line[i..].starts_with(p) {
                out.push(Tok::P(p));
                i += 1;
                continue 'outer;
            }
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i] as char).is_ascii_alphanumeric() {
                i += 1;
            }
            let s = &line[start..i];
            let v = if let Some(h) = s.strip_prefix("0x") { i128::from_str_radix(h, 16) } else { s.parse::<i128>() };
            out.push(Tok::Num(v.map_err(|_| format!("bad number '{s}'"))?));
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' || c == '.' {
            let start = i;
            while i < b.len() && ((b[i] as char).is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                i += 1;
            }
            out.push(Tok::Id(line[start..i].to_string()));
            continue;
        }
        return Err(format!("unexpected character '{c}'"));
    }
    Ok(out)
}

struct P<'a> {
    t: &'a [Tok],
    i: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.t.get(self.i)
    }
    fn next(&mut self) -> Result<&'a Tok, String> {
        let t = self.t.get(self.i).ok_or("unexpected end of line")?;
        self.i += 1;
        Ok(t)
    }
    fn eat(&mut self, p: &str) -> bool {
        if matches!(self.peek(), Some(Tok::P(x)) if *x == p) || matches!(self.peek(), Some(Tok::Id(x)) if x == p) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, p: &str) -> Result<(), String> {
        if self.eat(p) { Ok(()) } else { Err(format!("expected '{p}' near {:?}", self.peek())) }
    }
    fn done(&self) -> Result<(), String> {
        match self.peek() {
            None => Ok(()),
            Some(t) => Err(format!("unexpected trailing token {t:?}")),
        }
    }
    fn num(&mut self) -> Result<i128, String> {
        let neg = self.eat("-");
        if !neg {
            self.eat("+");
        }
        match self.next()? {
            Tok::Num(n) => Ok(if neg { -n } else { *n }),
            t => Err(format!("expected a number, found {t:?}")),
        }
    }
    fn is_num(&self) -> bool {
        matches!(self.peek(), Some(Tok::Num(_)))
            || matches!((self.peek(), self.t.get(self.i + 1)), (Some(Tok::P("-" | "+")), Some(Tok::Num(_))))
    }
}

/// Parses a register name; returns (number, is 32-bit `w` form).
fn reg_of(t: &Tok) -> Option<(u8, bool)> {
    if let Tok::Id(s) = t {
        let (w, rest) = match s.as_bytes().first() {
            Some(b'r') => (false, &s[1..]),
            Some(b'w') => (true, &s[1..]),
            _ => return None,
        };
        let n: u8 = rest.parse().ok()?;
        if n <= 10 {
            return Some((n, w));
        }
    }
    None
}

fn imm32(v: i128) -> Result<i32, String> {
    if (-(1i128 << 31)..(1i128 << 32)).contains(&v) {
        Ok(v as i64 as u32 as i32)
    } else {
        Err(format!("immediate {v} does not fit in 32 bits"))
    }
}

fn size_of(name: &str) -> Result<u8, String> {
    Ok(match name {
        "u8" => SZ_B,
        "u16" => SZ_H,
        "u32" => SZ_W,
        "u64" => SZ_DW,
        _ => return Err(format!("unknown size '{name}'")),
    })
}

enum Target {
    Rel(i32),
    Label(String),
}

struct Pending {
    insn: Insn,
    target: Option<(Target, bool)>, // (target, is call)
    line: usize,
}

/// Memory operand `(rN + off)` or `(rN - off)`; with `typed`, a leading `*(uN *)`.
fn mem_operand(p: &mut P) -> Result<(u8, i16), String> {
    p.expect("(")?;
    let (r, _) = reg_of(p.next()?).ok_or("expected a base register")?;
    let off = if p.eat(")") {
        return Ok((r, 0));
    } else {
        p.num()?
    };
    p.expect(")")?;
    let off = i16::try_from(off).map_err(|_| format!("offset {off} does not fit in 16 bits"))?;
    Ok((r, off))
}

fn typed_mem(p: &mut P) -> Result<(u8, u8, i16), String> {
    p.expect("(")?;
    let sz = match p.next()? {
        Tok::Id(s) => size_of(s)?,
        t => return Err(format!("expected a size, found {t:?}")),
    };
    p.expect("*")?;
    p.expect(")")?;
    let (r, off) = mem_operand(p)?;
    Ok((sz, r, off))
}

fn target(p: &mut P) -> Result<Target, String> {
    if p.is_num() {
        let v = p.num()?;
        return i32::try_from(v).map(Target::Rel).map_err(|_| "jump offset too large".into());
    }
    match p.next()? {
        Tok::Id(s) => Ok(Target::Label(s.clone())),
        t => Err(format!("expected a jump target, found {t:?}")),
    }
}

fn alu_code(op: &str) -> Option<u8> {
    Some(match op {
        "+=" => ADD,
        "-=" => SUB,
        "*=" => MUL,
        "/=" => DIV,
        "|=" => OR,
        "&=" => AND,
        "<<=" => LSH,
        ">>=" => RSH,
        "%=" => MOD,
        "^=" => XOR,
        "s>>=" => ARSH,
        _ => return None,
    })
}

fn jmp_code(op: &str) -> Option<u8> {
    Some(match op {
        "==" => JEQ,
        ">" => JGT,
        ">=" => JGE,
        "&" => JSET,
        "!=" => JNE,
        "s>" => JSGT,
        "s>=" => JSGE,
        "<" => JLT,
        "<=" => JLE,
        "s<" => JSLT,
        "s<=" => JSLE,
        _ => return None,
    })
}

fn parse_map(t: &[Tok]) -> Result<MapDef, String> {
    let name = match t.first() {
        Some(Tok::Id(n)) => n.clone(),
        _ => return Err(".map needs a name".into()),
    };
    let kind = match t.get(1) {
        Some(Tok::Id(k)) if k == "hash" => MapKind::Hash,
        Some(Tok::Id(k)) if k == "array" => MapKind::Array,
        _ => return Err(".map kind must be hash or array".into()),
    };
    let mut vals: HashMap<&str, u32> = HashMap::new();
    let mut i = 2;
    while i + 2 < t.len() + 1 {
        match (&t[i], t.get(i + 1), t.get(i + 2)) {
            (Tok::Id(k), Some(Tok::P("=")), Some(Tok::Num(v))) => {
                vals.insert(k.as_str(), u32::try_from(*v).map_err(|_| "map parameter out of range")?);
                i += 3;
            }
            _ => return Err("expected key=N value=N entries=N".into()),
        }
    }
    let get = |k: &str| vals.get(k).copied().ok_or(format!(".map is missing {k}="));
    Ok(MapDef { name, kind, key_size: get("key")?, value_size: get("value")?, max_entries: get("entries")? })
}

/// Assembles source text into a program.
pub fn assemble(src: &str) -> Result<Program, String> {
    let mut maps: Vec<MapDef> = Vec::new();
    let mut pend: Vec<Pending> = Vec::new();
    let mut labels: HashMap<String, usize> = HashMap::new();
    let mut map_refs: Vec<(usize, String, usize)> = Vec::new();
    for (ln, raw) in src.lines().enumerate() {
        let line = ln + 1;
        let mut text = raw;
        for c in [";", "#", "//"] {
            if let Some(i) = text.find(c) {
                text = &text[..i];
            }
        }
        let err = |e: String| format!("line {line}: {e}");
        // "name:" defines a label; a leading "N:" from numbered listings is ignored.
        loop {
            let t = text.trim_start();
            let word = t.split_whitespace().next().unwrap_or("");
            match word.find(':') {
                Some(k) if k > 0 => {
                    let name = &word[..k];
                    if !name.bytes().all(|b| b.is_ascii_digit()) {
                        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                            return Err(err(format!("bad label '{name}'")));
                        }
                        if labels.insert(name.to_string(), pend.len()).is_some() {
                            return Err(err(format!("duplicate label '{name}'")));
                        }
                    }
                    text = &t[k + 1..];
                }
                _ => break,
            }
        }
        let toks = tokenize(text).map_err(err)?;
        if toks.is_empty() {
            continue;
        }
        if toks[0] == Tok::Id(".map".into()) {
            let m = parse_map(&toks[1..]).map_err(err)?;
            if maps.iter().any(|x| x.name == m.name) {
                return Err(err(format!("duplicate map '{}'", m.name)));
            }
            maps.push(m);
            continue;
        }
        let mut p = P { t: &toks, i: 0 };
        let (insn, tgt, mref, wide) = parse_insn(&mut p).map_err(err)?;
        p.done().map_err(err)?;
        if let Some(name) = mref {
            map_refs.push((pend.len(), name, line));
        }
        let is_wide = insn.is_ld_imm64() && toks[0] != Tok::Id(".raw".into());
        pend.push(Pending { insn, target: tgt, line });
        if is_wide {
            let hi = (wide.unwrap_or(0) >> 32) as u32 as i32;
            pend.push(Pending { insn: Insn::new(0, 0, 0, 0, hi), target: None, line });
        }
    }
    // Pending already holds one entry per slot.
    let mut insns: Vec<Insn> = pend.iter().map(|p| p.insn).collect();
    for (idx, name, line) in map_refs {
        let m = maps.iter().position(|m| m.name == name).ok_or(format!("line {line}: unknown map '{name}'"))?;
        insns[idx].imm = m as i32;
    }
    for (pc, p) in pend.iter().enumerate() {
        if let Some((t, is_call)) = &p.target {
            let rel = match t {
                Target::Rel(r) => *r,
                Target::Label(l) => {
                    if *is_call
                        && !labels.contains_key(l)
                        && let Some(h) = HELPERS.iter().find(|h| h.1 == l)
                    {
                        {
                            insns[pc].imm = h.0;
                            insns[pc].src = 0;
                            continue;
                        }
                    }
                    let at = *labels.get(l).ok_or(format!("line {}: unknown label '{l}'", p.line))?;
                    at as i32 - pc as i32 - 1
                }
            };
            if *is_call {
                insns[pc].imm = rel;
            } else {
                insns[pc].off = i16::try_from(rel).map_err(|_| format!("line {}: jump too far", p.line))?;
            }
        }
    }
    Ok(Program { insns, maps })
}

type Parsed = (Insn, Option<(Target, bool)>, Option<String>, Option<u64>);

fn parse_insn(p: &mut P) -> Result<Parsed, String> {
    let first = p.next()?.clone();
    if let Tok::Id(w) = &first {
        match w.as_str() {
            "exit" => return Ok((Insn::new(CLS_JMP | EXIT, 0, 0, 0, 0), None, None, None)),
            "goto" => {
                let t = target(p)?;
                return Ok((Insn::new(CLS_JMP | JA, 0, 0, 0, 0), Some((t, false)), None, None));
            }
            "call" => {
                if let Some(Tok::Id(s)) = p.peek()
                    && s == "pc"
                {
                    p.next()?;
                    let v = p.num()?;
                    let rel = i32::try_from(v).map_err(|_| "call offset too large")?;
                    return Ok((Insn::new(CLS_JMP | CALL, 0, PSEUDO_CALL, 0, 0), Some((Target::Rel(rel), true)), None, None));
                }
                if p.is_num() {
                    let v = imm32(p.num()?)?;
                    return Ok((Insn::new(CLS_JMP | CALL, 0, 0, 0, v), None, None, None));
                }
                let t = target(p)?;
                return Ok((Insn::new(CLS_JMP | CALL, 0, PSEUDO_CALL, 0, 0), Some((t, true)), None, None));
            }
            "if" => {
                let (d, w) = reg_of(p.next()?).ok_or("expected a register after 'if'")?;
                let op = match p.next()? {
                    Tok::P(o) => jmp_code(o).ok_or(format!("unknown comparison '{o}'"))?,
                    t => return Err(format!("expected a comparison, found {t:?}")),
                };
                let cls = if w { CLS_JMP32 } else { CLS_JMP };
                let insn = if p.is_num() {
                    Insn::new(cls | op | SRC_K, d, 0, 0, imm32(p.num()?)?)
                } else {
                    let (s, w2) = reg_of(p.next()?).ok_or("expected a register or number")?;
                    if w2 != w {
                        return Err("mixed r and w registers in comparison".into());
                    }
                    Insn::new(cls | op | SRC_X, d, s, 0, 0)
                };
                p.expect("goto")?;
                let t = target(p)?;
                return Ok((insn, Some((t, false)), None, None));
            }
            "lock" => {
                p.expect("*")?;
                let (sz, d, off) = typed_mem(p)?;
                p.expect("+=")?;
                let (s, _) = reg_of(p.next()?).ok_or("expected a source register")?;
                atomic_size(sz)?;
                return Ok((Insn::new(CLS_STX | MODE_ATOMIC | sz, d, s, off, ATOMIC_ADD), None, None, None));
            }
            ".raw" => {
                let code = p.num()? as u8;
                let dst = p.num()? as u8;
                let src = p.num()? as u8;
                let off = p.num()? as i16;
                let imm = imm32(p.num()?)?;
                return Ok((Insn::new(code, dst & 15, src & 15, off, imm), None, None, None));
            }
            _ => {}
        }
    }
    if first == Tok::P("*") {
        let (sz, d, off) = typed_mem(p)?;
        p.expect("=")?;
        if p.is_num() {
            return Ok((Insn::new(CLS_ST | MODE_MEM | sz, d, 0, off, imm32(p.num()?)?), None, None, None));
        }
        let (s, _) = reg_of(p.next()?).ok_or("expected a source register or number")?;
        return Ok((Insn::new(CLS_STX | MODE_MEM | sz, d, s, off, 0), None, None, None));
    }
    let (d, w) = reg_of(&first).ok_or(format!("cannot parse instruction starting with {first:?}"))?;
    let cls = if w { CLS_ALU } else { CLS_ALU64 };
    let op = match p.next()? {
        Tok::P(o) => *o,
        t => return Err(format!("expected an operator, found {t:?}")),
    };
    if let Some(code) = alu_code(op) {
        if p.is_num() {
            return Ok((Insn::new(cls | code | SRC_K, d, 0, 0, imm32(p.num()?)?), None, None, None));
        }
        let (s, w2) = reg_of(p.next()?).ok_or("expected a register or number")?;
        if w2 != w {
            return Err("mixed r and w registers".into());
        }
        return Ok((Insn::new(cls | code | SRC_X, d, s, 0, 0), None, None, None));
    }
    if op != "=" {
        return Err(format!("unknown operator '{op}'"));
    }
    // Right-hand sides of '='.
    if p.eat("*") {
        let (sz, s, off) = typed_mem(p)?;
        return Ok((Insn::new(CLS_LDX | MODE_MEM | sz, d, s, off, 0), None, None, None));
    }
    if let Some(Tok::Id(name)) = p.peek() {
        let name = name.clone();
        match name.as_str() {
            "map" => {
                p.next()?;
                p.expect("[")?;
                let m = match p.next()? {
                    Tok::Id(m) => m.clone(),
                    Tok::Num(n) => format!("{n}"),
                    t => return Err(format!("expected a map name, found {t:?}")),
                };
                p.expect("]")?;
                p.eat("ll");
                return Ok((Insn::new(LD_IMM64, d, PSEUDO_MAP, 0, 0), None, Some(m), None));
            }
            "atomic_fetch_add" => {
                p.next()?;
                p.expect("(")?;
                let (sz, base, off) = typed_mem(p)?;
                p.expect(",")?;
                let (s, _) = reg_of(p.next()?).ok_or("expected a register")?;
                p.expect(")")?;
                if s != d {
                    return Err("atomic_fetch_add must load into its source register".into());
                }
                atomic_size(sz)?;
                return Ok((Insn::new(CLS_STX | MODE_ATOMIC | sz, base, s, off, ATOMIC_ADD | ATOMIC_FETCH), None, None, None));
            }
            "xchg_64" | "xchg32_32" | "cmpxchg_64" | "cmpxchg32_32" => {
                p.next()?;
                let sz = if name.contains("32_32") { SZ_W } else { SZ_DW };
                p.expect("(")?;
                let (base, _) = reg_of(p.next()?).ok_or("expected a base register")?;
                let off = if p.is_num() { p.num()? } else { 0 };
                let off = i16::try_from(off).map_err(|_| "offset too large")?;
                p.expect(",")?;
                let cmp = name.starts_with("cmp");
                if cmp {
                    let (z, _) = reg_of(p.next()?).ok_or("expected r0")?;
                    if z != 0 || d != 0 {
                        return Err("cmpxchg compares and loads r0".into());
                    }
                    p.expect(",")?;
                }
                let (s, _) = reg_of(p.next()?).ok_or("expected a register")?;
                p.expect(")")?;
                if !cmp && s != d {
                    return Err("xchg must load into its source register".into());
                }
                let imm = if cmp { ATOMIC_CMPXCHG } else { ATOMIC_XCHG };
                return Ok((Insn::new(CLS_STX | MODE_ATOMIC | sz, base, s, off, imm), None, None, None));
            }
            "be16" | "be32" | "be64" | "le16" | "le32" | "le64" => {
                p.next()?;
                let (s, _) = reg_of(p.next()?).ok_or("expected a register")?;
                if s != d {
                    return Err("byte swap works in place".into());
                }
                let src = if name.starts_with("be") { SRC_X } else { SRC_K };
                let bits: i32 = name[2..].parse().unwrap();
                return Ok((Insn::new(CLS_ALU | END | src, d, 0, 0, bits), None, None, None));
            }
            _ => {}
        }
    }
    if p.eat("-")
        && let Some(t) = p.peek()
        && let Some((s, w2)) = reg_of(t)
    {
        p.next()?;
        if s != d || w2 != w {
            return Err("negation works in place".into());
        }
        return Ok((Insn::new(cls | NEG, d, 0, 0, 0), None, None, None));
    } else if p.i > 0 && p.t[p.i - 1] == Tok::P("-") {
        p.i -= 1;
    }
    if p.is_num() {
        let v = p.num()?;
        if p.eat("ll") {
            if w {
                return Err("64-bit immediate needs an r register".into());
            }
            if !(-(1i128 << 63)..(1i128 << 64)).contains(&v) {
                return Err("immediate does not fit in 64 bits".into());
            }
            let v = v as i64 as u64;
            return Ok((Insn::new(LD_IMM64, d, 0, 0, v as u32 as i32), None, None, Some(v)));
        }
        return Ok((Insn::new(cls | MOV | SRC_K, d, 0, 0, imm32(v)?), None, None, None));
    }
    let (s, w2) = reg_of(p.next()?).ok_or("expected a register, number or memory operand")?;
    if w2 != w {
        return Err("mixed r and w registers".into());
    }
    Ok((Insn::new(cls | MOV | SRC_X, d, s, 0, 0), None, None, None))
}

fn atomic_size(sz: u8) -> Result<(), String> {
    if sz == SZ_W || sz == SZ_DW { Ok(()) } else { Err("atomic operations need u32 or u64".into()) }
}
