//! Soundness fuzzing: generate random programs, verify them, and run every
//! accepted one in the interpreter on many random inputs. Any fault in an
//! accepted program is a soundness violation of the verifier.

use crate::disasm::disasm;
use crate::insn::{MapKind, Program};
use crate::progen::{Rng, generate};
use crate::verifier::{Bugs, Options, verify};
use crate::vm::{Input, Vm};
use std::collections::BTreeMap;

pub struct Config {
    pub programs: usize,
    pub inputs: usize,
    pub seed: u64,
    pub bugs: Bugs,
    pub stop_at_first: bool,
}

pub struct Violation {
    pub program: usize,
    pub fault: String,
    pub asm: String,
}

#[derive(Default)]
pub struct Report {
    pub programs: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub runs: usize,
    pub insns_executed: u64,
    pub violations: Vec<Violation>,
    /// Rejection messages with numbers stripped, most common first.
    pub reasons: BTreeMap<String, usize>,
}

impl Report {
    pub fn summary(&self) -> String {
        let mut top: Vec<_> = self.reasons.iter().collect();
        top.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let reasons: Vec<String> = top.iter().take(6).map(|(m, n)| format!("  {n:6}  {m}")).collect();
        format!(
            "{} programs: {} accepted, {} rejected; {} runs of accepted programs ({} instructions); {} soundness violations\ncommon rejections:\n{}",
            self.programs,
            self.accepted,
            self.rejected,
            self.runs,
            self.insns_executed,
            self.violations.len(),
            reasons.join("\n")
        )
    }
}

fn byte(rng: &mut Rng) -> u8 {
    match rng.below(6) {
        0 => 0,
        1 => 0xff,
        2 => rng.below(8) as u8,
        _ => rng.next_u64() as u8,
    }
}

/// A random packet, context and map contents for one run.
pub fn random_input(prog: &Program, rng: &mut Rng) -> (Input, Vm) {
    let len = if rng.chance(30) { rng.below(24) } else { rng.below(100) } as usize;
    let packet = (0..len).map(|_| byte(rng)).collect();
    let input = Input { packet, ifindex: rng.below(16) as u32, rx_queue: rng.below(4) as u32, mark: rng.next_u64() };
    let mut vm = Vm::new(prog);
    vm.ktime = rng.below(1 << 40);
    for m in &mut vm.maps {
        let vs = m.def.value_size as usize;
        match m.def.kind {
            MapKind::Array => {
                for v in &mut m.values {
                    for b in v.iter_mut() {
                        *b = byte(rng);
                    }
                }
            }
            MapKind::Hash => {
                for _ in 0..rng.below(6) {
                    let mut key = vec![0u8; m.def.key_size as usize];
                    key[0] = rng.below(6) as u8;
                    let val: Vec<u8> = (0..vs).map(|_| byte(rng)).collect();
                    m.update(&key, &val, 0);
                }
            }
        }
    }
    (input, vm)
}

fn normalise(msg: &str) -> String {
    let mut out = String::new();
    let mut last_digit = false;
    for c in msg.chars() {
        if c.is_ascii_digit() || (c == '-' && !last_digit) {
            if !last_digit {
                out.push('N');
            }
            last_digit = true;
        } else {
            last_digit = false;
            out.push(c);
        }
    }
    out
}

pub fn run(cfg: &Config) -> Report {
    let mut rep = Report::default();
    let opts = Options { bugs: cfg.bugs, max_processed: 20_000, ..Options::default() };
    for p in 0..cfg.programs {
        let seed = cfg.seed.wrapping_mul(0x1000_0000_01b3).wrapping_add(p as u64);
        let prog = generate(seed);
        rep.programs += 1;
        let v = verify(&prog, &opts);
        if let Err(e) = v.result {
            rep.rejected += 1;
            *rep.reasons.entry(normalise(&e.msg)).or_default() += 1;
            continue;
        }
        rep.accepted += 1;
        let mut rng = Rng::new(seed ^ 0x5eed);
        for _ in 0..cfg.inputs {
            let (input, mut vm) = random_input(&prog, &mut rng);
            rep.runs += 1;
            match vm.run(&prog, &input) {
                Ok(r) => rep.insns_executed += r.steps,
                Err(f) => {
                    rep.violations.push(Violation { program: p, fault: f.to_string(), asm: disasm(&prog, true) });
                    break;
                }
            }
        }
        if cfg.stop_at_first && !rep.violations.is_empty() {
            break;
        }
    }
    rep
}
