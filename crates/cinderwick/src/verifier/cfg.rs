//! Control-flow checks (kernel `check_cfg`), subprogram boundaries, prune
//! points and a static register-liveness analysis used by pruning.

use super::MAX_INSNS;
use crate::disasm::ld_hi_mask;
use crate::insn::*;

pub struct CfgInfo {
    pub prune_points: Vec<bool>,
    pub loop_heads: Vec<bool>,
    /// Registers live on entry to each instruction (bit n = rn).
    pub live: Vec<u16>,
}

type E = (usize, String);

fn valid_opcode(i: &Insn) -> bool {
    if i.dst > 10 || i.src > 10 {
        return false;
    }
    match i.class() {
        CLS_ALU | CLS_ALU64 => match i.op() {
            END => i.class() == CLS_ALU && matches!(i.imm, 16 | 32 | 64),
            NEG => !i.is_x(),
            op => op <= ARSH,
        },
        CLS_LD => i.is_ld_imm64() && i.src <= PSEUDO_MAP,
        CLS_LDX => i.mode() == MODE_MEM,
        CLS_ST => i.mode() == MODE_MEM,
        CLS_STX => {
            i.mode() == MODE_MEM
                || (i.mode() == MODE_ATOMIC
                    && matches!(i.size(), SZ_W | SZ_DW)
                    && matches!(i.imm, ATOMIC_ADD | 0x01 | ATOMIC_XCHG | ATOMIC_CMPXCHG))
        }
        CLS_JMP => match i.op() {
            JA | EXIT => !i.is_x(),
            CALL => !i.is_x() && i.src <= PSEUDO_CALL,
            op => op <= JSLE,
        },
        CLS_JMP32 => i.op() <= JSLE && !matches!(i.op(), JA | CALL | EXIT),
        _ => false,
    }
}

pub fn helper_args(id: i32) -> Option<usize> {
    Some(match id {
        HELPER_MAP_LOOKUP | HELPER_MAP_DELETE | HELPER_ADJUST_HEAD => 2,
        HELPER_MAP_UPDATE => 4,
        HELPER_KTIME => 0,
        HELPER_TRACE => 5,
        _ => return None,
    })
}

fn use_def(i: &Insn) -> (u16, u16) {
    let d = 1u16 << i.dst;
    let s = 1u16 << i.src;
    match i.class() {
        CLS_ALU | CLS_ALU64 => match i.op() {
            MOV => (if i.is_x() { s } else { 0 }, d),
            NEG | END => (d, d),
            _ => (d | if i.is_x() { s } else { 0 }, d),
        },
        CLS_LD => (0, d),
        CLS_LDX => (s, d),
        CLS_ST => (d, 0),
        CLS_STX if i.mode() == MODE_ATOMIC => match i.imm {
            ATOMIC_CMPXCHG => (d | s | 1, 1),
            0x01 | ATOMIC_XCHG => (d | s, s),
            _ => (d | s, 0),
        },
        CLS_STX => (d | s, 0),
        _ => match i.op() {
            JA => (0, 0),
            EXIT => (1, 0),
            CALL if i.src == PSEUDO_CALL => (0b11_1110, 0b11_1111),
            CALL => {
                let n = helper_args(i.imm).unwrap_or(5);
                (((1u16 << (n + 1)) - 2), 0b11_1111)
            }
            _ => (d | if i.is_x() { s } else { 0 }, 0),
        },
    }
}

pub fn check_cfg(prog: &Program, allow_loops: bool) -> Result<CfgInfo, E> {
    let insns = &prog.insns;
    let n = insns.len();
    if n == 0 {
        return Err((0, "empty program".into()));
    }
    if n > MAX_INSNS {
        return Err((0, format!("program has {n} insns, more than the limit of {MAX_INSNS}")));
    }
    let hi = ld_hi_mask(insns);
    for pc in 0..n {
        if hi[pc] {
            continue;
        }
        let i = &insns[pc];
        if !valid_opcode(i) {
            return Err((pc, format!("unknown opcode {:#04x}", i.code)));
        }
        if i.is_ld_imm64() && pc + 1 >= n {
            return Err((pc, "invalid ld_imm64: missing second half".into()));
        }
        if i.is_ld_imm64() && insns[pc + 1].code != 0 {
            return Err((pc, "invalid ld_imm64: second half must have code 0".into()));
        }
    }
    // Subprograms start at 0 and at every BPF-to-BPF call target.
    let mut starts = vec![0usize];
    for pc in 0..n {
        let i = &insns[pc];
        if !hi[pc] && i.is_pseudo_call() {
            let t = pc as i64 + 1 + i.imm as i64;
            if t < 0 || t >= n as i64 || hi[t as usize] {
                return Err((pc, format!("call to invalid destination {t}")));
            }
            starts.push(t as usize);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let sub_of = |pc: usize| starts.partition_point(|&s| s <= pc) - 1;
    let sub_end = |k: usize| starts.get(k + 1).copied().unwrap_or(n);
    for k in 0..starts.len() {
        let last = sub_end(k) - 1;
        let li = &insns[last];
        if hi[last] || !(li.is_exit() || li.is_ja()) {
            return Err((last, "last insn is not an exit or jmp".into()));
        }
    }
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut prune = vec![false; n];
    for &s in &starts {
        prune[s] = true;
    }
    for pc in 0..n {
        if hi[pc] {
            continue;
        }
        let i = &insns[pc];
        let next = if i.is_ld_imm64() { pc + 2 } else { pc + 1 };
        if i.is_exit() {
            continue;
        }
        if i.is_ja() || i.is_cond_jump() {
            let t = pc as i64 + 1 + i.off as i64;
            if t < 0 || t >= n as i64 || sub_of(t as usize) != sub_of(pc) {
                return Err((pc, format!("jump out of range from insn {pc} to {t}")));
            }
            if hi[t as usize] {
                return Err((pc, format!("jump into the middle of ldimm64 insn {t}")));
            }
            succ[pc].push(t as usize);
            prune[t as usize] = true;
            if i.is_ja() {
                continue;
            }
        }
        if next < n {
            succ[pc].push(next);
            if i.is_cond_jump() || i.is_call() {
                prune[next] = true;
            }
        }
    }
    // Depth-first search: reachability, back edges, recursion.
    let mut color = vec![0u8; n];
    let mut loop_heads = vec![false; n];
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    color[0] = 1;
    while let Some(&(pc, k)) = stack.last() {
        let top = stack.len() - 1;
        let i = &insns[pc];
        let call_target = if i.is_pseudo_call() { Some((pc as i64 + 1 + i.imm as i64) as usize) } else { None };
        let edges: Vec<(usize, bool)> = succ[pc].iter().map(|&t| (t, false)).chain(call_target.map(|t| (t, true))).collect();
        if k < edges.len() {
            let (t, is_call) = edges[k];
            stack[top].1 += 1;
            match color[t] {
                0 => {
                    color[t] = 1;
                    stack.push((t, 0));
                }
                1 if is_call => return Err((pc, format!("recursive call from insn {pc}"))),
                1 => {
                    if !allow_loops {
                        return Err((pc, format!("back-edge from insn {pc} to {t}")));
                    }
                    loop_heads[t] = true;
                }
                _ => {}
            }
        } else {
            color[pc] = 2;
            stack.pop();
        }
    }
    if let Some(pc) = (0..n).find(|&pc| !hi[pc] && color[pc] == 0) {
        return Err((pc, format!("unreachable insn {pc}")));
    }
    // Backward liveness to a fixed point.
    let ud: Vec<(u16, u16)> = insns.iter().map(use_def).collect();
    let mut live = vec![0u16; n];
    let mut changed = true;
    while changed {
        changed = false;
        for pc in (0..n).rev() {
            if hi[pc] {
                continue;
            }
            let out = succ[pc].iter().fold(0u16, |a, &t| a | live[t]);
            let (u, d) = ud[pc];
            let inn = u | (out & !d);
            if inn != live[pc] {
                live[pc] = inn;
                changed = true;
            }
        }
    }
    Ok(CfgInfo { prune_points: prune, loop_heads, live })
}
