//! The static verifier: a CFG check, then abstract interpretation of every
//! path with state pruning, in the style of the Linux `kernel/bpf/verifier.c`.

mod cfg;
mod check;
pub mod state;

use crate::disasm::disasm_insn;
use crate::insn::*;
use crate::scalar::ScalarBugs;
use state::*;

pub const MAX_INSNS: usize = 4096;
pub const MAX_CALL_FRAMES: usize = 8;

/// Deliberate verifier bugs, used to show that the soundness fuzzer finds them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bugs {
    pub tnum_add_carry: bool,
    pub alu32_keeps_64bit_bounds: bool,
    pub branch_wrong_side: bool,
    pub prune_wider_range: bool,
    pub pkt_not_invalidated: bool,
    pub null_check_both_branches: bool,
    pub prune_misc_covers_spill: bool,
}

pub const BUG_NAMES: [&str; 7] = [
    "tnum-add-carry",
    "alu32-bounds",
    "branch-wrong-side",
    "prune-wider-range",
    "pkt-not-invalidated",
    "null-check-both",
    "prune-misc-spill",
];

impl Bugs {
    pub fn by_name(name: &str) -> Option<Bugs> {
        let mut b = Bugs::default();
        match name {
            "tnum-add-carry" => b.tnum_add_carry = true,
            "alu32-bounds" => b.alu32_keeps_64bit_bounds = true,
            "branch-wrong-side" => b.branch_wrong_side = true,
            "prune-wider-range" => b.prune_wider_range = true,
            "pkt-not-invalidated" => b.pkt_not_invalidated = true,
            "null-check-both" => b.null_check_both_branches = true,
            "prune-misc-spill" => b.prune_misc_covers_spill = true,
            _ => return None,
        }
        Some(b)
    }
    pub fn scalar(&self) -> ScalarBugs {
        ScalarBugs { tnum_add_carry: self.tnum_add_carry, alu32_keeps_64bit_bounds: self.alu32_keeps_64bit_bounds }
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    /// Prune paths whose state is covered by an already verified state.
    pub prune: bool,
    /// Give up after this many processed instructions (the kernel uses 1M).
    pub max_processed: usize,
    /// Produce a kernel-style text log.
    pub log: bool,
    /// Record per-step register snapshots (for the browser page), up to this many.
    pub trace_limit: usize,
    pub allow_loops: bool,
    pub bugs: Bugs,
}

impl Default for Options {
    fn default() -> Options {
        Options { prune: true, max_processed: 1_000_000, log: false, trace_limit: 0, allow_loops: true, bugs: Bugs::default() }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Instructions processed, summed over all paths.
    pub processed: usize,
    /// Checkpoint states stored.
    pub states: usize,
    /// Paths cut short because a stored state covered them.
    pub prunes: usize,
    /// Most pending branches at once.
    pub peak_pending: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyError {
    pub pc: usize,
    pub msg: String,
    pub regs: String,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "insn {}: {}", self.pc, self.msg)?;
        if !self.regs.is_empty() {
            write!(f, "\n  state: {}", self.regs)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// State after executing the instruction.
    Insn,
    /// The path stopped here: a stored state covers this one.
    Prune,
    /// A conditional jump pushed its taken side for later.
    Branch,
    /// The verifier resumed a pushed branch.
    Resume,
    Exit,
    Error,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub pc: usize,
    pub kind: StepKind,
    pub frame: usize,
    pub regs: Vec<(u8, Reg)>,
    pub note: String,
}

pub struct Verdict {
    pub result: Result<(), VerifyError>,
    pub stats: Stats,
    pub log: Vec<String>,
    pub steps: Vec<Step>,
}

pub(crate) struct Explored {
    state: State,
    branches: u32,
    hits: u32,
    misses: u32,
}

pub(crate) enum Flow {
    Next(usize),
    /// Continue at the first pc; push the second pc with its state.
    Branch(usize, usize, Box<State>),
    Exit,
}

pub(crate) struct Verifier<'a> {
    pub prog: &'a Program,
    pub opts: Options,
    pub prune_point: Vec<bool>,
    pub live: Vec<u16>,
    arena: Vec<Explored>,
    explored: Vec<Vec<usize>>,
    next_id: u32,
    pub stats: Stats,
    pub log: Vec<String>,
    pub steps: Vec<Step>,
}

/// Verifies `prog`. On success every path was shown safe.
pub fn verify(prog: &Program, opts: &Options) -> Verdict {
    let mut v = Verifier {
        prog,
        opts: opts.clone(),
        prune_point: Vec::new(),
        live: Vec::new(),
        arena: Vec::new(),
        explored: vec![Vec::new(); prog.insns.len()],
        next_id: 0,
        stats: Stats::default(),
        log: Vec::new(),
        steps: Vec::new(),
    };
    let result = v.run();
    if let Err(e) = &result {
        if v.opts.log {
            v.log.push(format!("{}: {}", e.pc, e.msg));
        }
        if v.steps.len() < v.opts.trace_limit.max(1) && v.opts.trace_limit > 0 {
            v.steps.push(Step { pc: e.pc, kind: StepKind::Error, frame: 0, regs: Vec::new(), note: e.msg.clone() });
        }
    }
    v.stats.states = v.arena.len();
    Verdict { result, stats: v.stats, log: v.log, steps: v.steps }
}

impl Verifier<'_> {
    pub fn fresh_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    fn check_maps(&self) -> Result<(), VerifyError> {
        for (i, m) in self.prog.maps.iter().enumerate() {
            let bad = m.key_size == 0
                || m.key_size > 64
                || m.value_size == 0
                || m.value_size > 4096
                || m.max_entries == 0
                || m.max_entries > 4096
                || (m.kind == MapKind::Array && m.key_size != 4);
            if bad {
                return Err(VerifyError { pc: 0, msg: format!("map {i} ({}) has invalid attributes", m.name), regs: String::new() });
            }
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), VerifyError> {
        self.check_maps()?;
        let info = cfg::check_cfg(self.prog, self.opts.allow_loops).map_err(|(pc, msg)| VerifyError { pc, msg, regs: String::new() })?;
        self.live = info.live;
        self.prune_point = if self.opts.prune { info.prune_points } else { info.loop_heads };
        let mut init = State { frames: vec![Frame::new(usize::MAX, 0)], parent: None };
        init.frames[0].regs[1] = Reg::ptr(RegType::Ctx, 0);
        let mut pending: Vec<(usize, State)> = vec![(0, init)];
        let mut resumed = false;
        while let Some((mut pc, mut st)) = pending.pop() {
            if resumed {
                self.trace(pc, StepKind::Resume, &st, "resume pushed branch".into());
            }
            resumed = true;
            loop {
                self.stats.processed += 1;
                if self.stats.processed > self.opts.max_processed {
                    return Err(self.err(pc, &st, format!("BPF program is too large. Processed {} insn", self.opts.max_processed)));
                }
                if self.prune_point[pc] {
                    match self.is_state_visited(pc, &mut st) {
                        Visit::Pruned(by) => {
                            self.stats.prunes += 1;
                            if self.opts.log {
                                self.log.push(format!("{pc}: safe (pruned: covered by state #{by})"));
                            }
                            self.trace(pc, StepKind::Prune, &st, format!("pruned: covered by stored state #{by}"));
                            self.update_branch_counts(st.parent);
                            break;
                        }
                        Visit::InfiniteLoop => return Err(self.err(pc, &st, format!("infinite loop detected at insn {pc}"))),
                        Visit::Continue => {}
                    }
                }
                let insn = self.prog.insns[pc];
                let flow = check::step(self, &mut st, pc, insn).map_err(|m| self.err(pc, &st, m))?;
                if self.opts.log {
                    self.log.push(format!("{pc}: ({:02x}) {} ; {}", insn.code, disasm_insn(self.prog, pc), fmt_regs(&st)));
                }
                match flow {
                    Flow::Next(n) => {
                        self.trace(pc, StepKind::Insn, &st, String::new());
                        pc = n;
                    }
                    Flow::Branch(fall, taken, tstate) => {
                        self.trace(pc, StepKind::Branch, &st, format!("taken side pushed: continues at insn {taken}"));
                        if let Some(p) = tstate.parent {
                            self.arena[p].branches += 1;
                        }
                        pending.push((taken, *tstate));
                        self.stats.peak_pending = self.stats.peak_pending.max(pending.len());
                        pc = fall;
                    }
                    Flow::Exit => {
                        if st.frames.len() > 1 {
                            let callee = st.frames.pop().unwrap();
                            let r0 = callee.regs[0];
                            let fr = st.cur_mut();
                            fr.regs[0] = r0;
                            for r in 1..=5 {
                                fr.regs[r] = Reg::not_init();
                            }
                            self.trace(pc, StepKind::Exit, &st, format!("return to insn {}", callee.callsite + 1));
                            pc = callee.callsite + 1;
                        } else {
                            self.trace(pc, StepKind::Exit, &st, "path verified".into());
                            self.update_branch_counts(st.parent);
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn err(&self, pc: usize, st: &State, msg: String) -> VerifyError {
        VerifyError { pc, msg, regs: fmt_regs(st) }
    }

    fn trace(&mut self, pc: usize, kind: StepKind, st: &State, note: String) {
        if self.steps.len() >= self.opts.trace_limit {
            return;
        }
        let fr = st.cur();
        let regs = fr.regs.iter().enumerate().filter(|(_, r)| r.ty != RegType::NotInit).map(|(i, r)| (i as u8, *r)).collect();
        self.steps.push(Step { pc, kind, frame: st.frames.len() - 1, regs, note });
    }

    fn update_branch_counts(&mut self, mut p: Option<usize>) {
        while let Some(i) = p {
            let e = &mut self.arena[i];
            e.branches -= 1;
            if e.branches > 0 {
                break;
            }
            p = e.state.parent;
        }
    }

    fn is_ancestor(&self, idx: usize, mut p: Option<usize>) -> bool {
        while let Some(i) = p {
            if i == idx {
                return true;
            }
            p = self.arena[i].state.parent;
        }
        false
    }

    fn is_state_visited(&mut self, pc: usize, cur: &mut State) -> Visit {
        let list = std::mem::take(&mut self.explored[pc]);
        let mut keep = Vec::with_capacity(list.len() + 1);
        let mut verdict = Visit::Continue;
        for (n, &idx) in list.iter().enumerate() {
            if !matches!(verdict, Visit::Continue) {
                keep.extend_from_slice(&list[n..]);
                break;
            }
            let old = &self.arena[idx];
            if old.branches > 0 {
                // Still being explored: only an exact repeat on our own path matters.
                if self.states_equal(pc, &old.state, cur, true) && self.is_ancestor(idx, cur.parent) {
                    verdict = Visit::InfiniteLoop;
                    keep.push(idx);
                    continue;
                }
            } else if self.opts.prune && self.states_equal(pc, &old.state, cur, false) {
                self.arena[idx].hits += 1;
                verdict = Visit::Pruned(idx);
                keep.push(idx);
                continue;
            }
            // Like the kernel, forget stored states that keep failing to match.
            let e = &mut self.arena[idx];
            e.misses += 1;
            if e.misses <= e.hits * 3 + 3 {
                keep.push(idx);
            }
        }
        self.explored[pc] = keep;
        if !matches!(verdict, Visit::Continue) {
            return verdict;
        }
        let idx = self.arena.len();
        self.arena.push(Explored { state: State { frames: cur.frames.clone(), parent: cur.parent }, branches: 1, hits: 0, misses: 0 });
        self.explored[pc].push(idx);
        cur.parent = Some(idx);
        Visit::Continue
    }

    /// Kernel `states_equal`: frame by frame, live registers and the stack.
    fn states_equal(&self, pc: usize, old: &State, cur: &State, exact: bool) -> bool {
        if old.frames.len() != cur.frames.len() {
            return false;
        }
        let wider = self.opts.bugs.prune_wider_range;
        let mut ids = IdMap::default();
        let top = old.frames.len() - 1;
        for (fi, (of, cf)) in old.frames.iter().zip(&cur.frames).enumerate() {
            if of.callsite != cf.callsite {
                return false;
            }
            // Live registers: at `pc` for the top frame; r6-r9 at the return site for callers.
            let live = if fi == top { self.live[pc] } else { self.live[cur.frames[fi + 1].callsite + 1] & 0x3c0 };
            for r in 0..10 {
                if live & (1 << r) != 0 && !regsafe(&of.regs[r], &cf.regs[r], exact, &mut ids, wider) {
                    return false;
                }
            }
            if !stacksafe(&of.stack, &cf.stack, exact, &mut ids, wider, self.opts.bugs.prune_misc_covers_spill) {
                return false;
            }
        }
        true
    }
}

enum Visit {
    Continue,
    Pruned(usize),
    InfiniteLoop,
}
