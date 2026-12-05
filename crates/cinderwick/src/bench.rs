//! Benchmarks: verification time and states explored with and without
//! pruning, and interpreter speed. Timings are wall-clock on this machine.

use crate::asm::assemble;
use crate::programs::{EXAMPLES, example, sample_packet};
use crate::verifier::{Options, verify};
use crate::vm::{Input, Vm};
use std::time::Instant;

fn time_verify(src: &str, prune: bool) -> (f64, String) {
    let prog = assemble(src).expect("example assembles");
    let opts = Options { prune, ..Options::default() };
    let mut best = f64::MAX;
    let mut line = String::new();
    let mut runs = 0;
    let start = Instant::now();
    while runs < 3 || (start.elapsed().as_secs_f64() < 0.3 && runs < 200) {
        let t = Instant::now();
        let v = verify(&prog, &opts);
        best = best.min(t.elapsed().as_secs_f64());
        let s = v.stats;
        let res = match v.result {
            Ok(()) => "accepted".to_string(),
            Err(e) => format!("rejected ({})", e.msg),
        };
        line = format!("{:>9} insns {:>7} states {:>6} pruned  {res}", s.processed, s.states, s.prunes);
        runs += 1;
        if best > 1.0 {
            break;
        }
    }
    (best, line)
}

pub fn report() -> String {
    let mut out = String::from("verification (best of several runs)\n");
    for (name, src) in EXAMPLES {
        for prune in [true, false] {
            let (t, line) = time_verify(src, prune);
            let mode = if prune { "pruning" } else { "no pruning" };
            out.push_str(&format!("  {name:15} {mode:11} {:>10.3} ms  {line}\n", t * 1e3));
        }
    }
    out.push_str("growth: n independent byte checks (2^n paths)\n");
    for n in [8, 12, 16] {
        let src = diamonds(n);
        for prune in [true, false] {
            let (t, line) = time_verify(&src, prune);
            let mode = if prune { "pruning" } else { "no pruning" };
            out.push_str(&format!("  n={n:<13} {mode:11} {:>10.3} ms  {line}\n", t * 1e3));
        }
    }
    let prog = assemble(example("loop_sum").unwrap()).unwrap();
    let mut vm = Vm::new(&prog);
    let input = Input::default();
    let (mut steps, t) = (0u64, Instant::now());
    while t.elapsed().as_secs_f64() < 0.5 {
        for _ in 0..1000 {
            steps += vm.run(&prog, &input).expect("loop_sum runs").steps;
        }
    }
    let rate = steps as f64 / t.elapsed().as_secs_f64();
    out.push_str(&format!("interpreter: loop_sum, {:.1} million instructions/s\n", rate / 1e6));
    let prog = assemble(example("packet_parser").unwrap()).unwrap();
    let mut vm = Vm::new(&prog);
    let input = Input { packet: sample_packet(), ..Input::default() };
    let (mut runs, t) = (0u64, Instant::now());
    while t.elapsed().as_secs_f64() < 0.5 {
        for _ in 0..1000 {
            vm.run(&prog, &input).expect("parser runs");
            runs += 1;
        }
    }
    out.push_str(&format!(
        "interpreter: packet_parser on a UDP frame, {:.2} million packets/s\n",
        runs as f64 / t.elapsed().as_secs_f64() / 1e6
    ));
    out
}

/// The `prune_heavy` example with `n` checks instead of 24.
pub fn diamonds(n: usize) -> String {
    let mut s = String::from("r2 = *(u64 *)(r1 + 0)\nr3 = *(u64 *)(r1 + 8)\nr4 = r2\nr4 += 32\nif r4 > r3 goto out\nr6 = 0\n");
    for k in 0..n {
        s.push_str(&format!("r5 = *(u8 *)(r2 + {k})\nif r5 > 100 goto +1\nr4 = r5\n"));
    }
    s.push_str("r6 += 1\nr0 = r6\nexit\nout:\nr0 = 0\nexit\n");
    s
}
