//! Property tests for scalar range tracking: abstractions of random value
//! sets must still contain every value after `sync`, ALU operations and
//! branch refinement, at both 64 and 32 bits.

use cinderwick::insn::*;
use cinderwick::progen::Rng;
use cinderwick::scalar::{self, Bounds, Scalar, ScalarBugs};
use cinderwick::tnum::Tnum;

fn edge(rng: &mut Rng) -> u64 {
    let base: u64 = rng.pick(&[0, 1, 0x7f, 0xff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 1 << 32, i64::MAX as u64, 1 << 63, u64::MAX]);
    let d = rng.below(5);
    match rng.below(4) {
        0 => base.wrapping_add(d),
        1 => base.wrapping_sub(d),
        2 => {
            let v = rng.next_u64();
            let sh = rng.below(64);
            v >> sh
        }
        _ => rng.below(64),
    }
}

/// A random small set of values with something in common, often.
fn value_set(rng: &mut Rng) -> Vec<u64> {
    let n = 1 + rng.below(5) as usize;
    let first = edge(rng);
    let spread = rng.pick(&[1u64, 3, 15, 255, 0xffff, u64::MAX]);
    (0..n).map(|i| if i == 0 { first } else { first.wrapping_add(rng.next_u64() & spread) }).collect()
}

/// The exact abstraction of a set, then synced.
fn abstract_of(xs: &[u64]) -> Scalar {
    let and = xs.iter().fold(u64::MAX, |a, &x| a & x);
    let or = xs.iter().fold(0, |a, &x| a | x);
    let b64 = Bounds {
        umin: *xs.iter().min().unwrap(),
        umax: *xs.iter().max().unwrap(),
        smin: xs.iter().map(|&x| x as i64).min().unwrap(),
        smax: xs.iter().map(|&x| x as i64).max().unwrap(),
    };
    let lo: Vec<u64> = xs.iter().map(|&x| x as u32 as u64).collect();
    let b32 = Bounds {
        umin: *lo.iter().min().unwrap(),
        umax: *lo.iter().max().unwrap(),
        smin: lo.iter().map(|&x| x as u32 as i32 as i64).min().unwrap(),
        smax: lo.iter().map(|&x| x as u32 as i32 as i64).max().unwrap(),
    };
    let mut s = Scalar { var_off: Tnum::new(and, or ^ and), b64, b32 };
    s.sync();
    s
}

fn concrete(op: u8, a: u64, b: u64, w32: bool) -> u64 {
    if w32 {
        let (x, y) = (a as u32, b as u32);
        (match op {
            ADD => x.wrapping_add(y),
            SUB => x.wrapping_sub(y),
            MUL => x.wrapping_mul(y),
            DIV => x.checked_div(y).unwrap_or(0),
            MOD => x.checked_rem(y).unwrap_or(x),
            OR => x | y,
            AND => x & y,
            XOR => x ^ y,
            LSH => x << (y & 31),
            RSH => x >> (y & 31),
            ARSH => ((x as i32) >> (y & 31)) as u32,
            NEG => (x as i32).wrapping_neg() as u32,
            _ => y,
        }) as u64
    } else {
        match op {
            ADD => a.wrapping_add(b),
            SUB => a.wrapping_sub(b),
            MUL => a.wrapping_mul(b),
            DIV => a.checked_div(b).unwrap_or(0),
            MOD => a.checked_rem(b).unwrap_or(a),
            OR => a | b,
            AND => a & b,
            XOR => a ^ b,
            LSH => a << (b & 63),
            RSH => a >> (b & 63),
            ARSH => ((a as i64) >> (b & 63)) as u64,
            NEG => (a as i64).wrapping_neg() as u64,
            _ => b,
        }
    }
}

const OPS: [u8; 13] = [ADD, SUB, MUL, DIV, OR, AND, LSH, RSH, NEG, MOD, XOR, MOV, ARSH];

#[test]
fn sync_keeps_every_member_and_is_stable() {
    let mut rng = Rng::new(11);
    for _ in 0..20_000 {
        let xs = value_set(&mut rng);
        let s = abstract_of(&xs);
        for &x in &xs {
            assert!(s.contains(x), "{s} lost {x:#x} from {xs:x?}");
        }
        let mut again = s;
        again.sync();
        assert!(s.includes(&again) && again.includes(&s), "sync not idempotent: {s} vs {again}");
        assert!(!s.is_empty());
    }
}

/// Runs the ALU property; returns the first counterexample.
fn alu_counterexample(bugs: ScalarBugs, rounds: usize) -> Option<String> {
    let mut rng = Rng::new(12);
    for _ in 0..rounds {
        let xs = value_set(&mut rng);
        let ys = value_set(&mut rng);
        let (a, b) = (abstract_of(&xs), abstract_of(&ys));
        let op = rng.pick(&OPS);
        let w32 = rng.chance(40);
        // Shift amounts that are not constant give an unknown result anyway;
        // the verifier only reaches shifts with masked semantics.
        let r = scalar::alu(op, &a, &b, w32, bugs);
        for &x in &xs {
            for &y in &ys {
                let z = concrete(op, x, y, w32);
                if !r.contains(z) {
                    return Some(format!("op {op:#x} w32={w32}: {a} , {b} -> {r} misses {x:#x},{y:#x} -> {z:#x}"));
                }
            }
        }
    }
    None
}

#[test]
fn alu_results_contain_every_concrete_result() {
    if let Some(c) = alu_counterexample(ScalarBugs::default(), 60_000) {
        panic!("{c}");
    }
}

#[test]
fn planted_alu32_bug_breaks_the_alu_property() {
    let bug = ScalarBugs { alu32_keeps_64bit_bounds: true, ..Default::default() };
    assert!(alu_counterexample(bug, 60_000).is_some());
    let bug = ScalarBugs { tnum_add_carry: true, ..Default::default() };
    assert!(alu_counterexample(bug, 60_000).is_some());
}

fn holds(op: u8, a: u64, b: u64, w32: bool) -> bool {
    let (ua, ub, sa, sb) =
        if w32 { (a as u32 as u64, b as u32 as u64, a as u32 as i32 as i64, b as u32 as i32 as i64) } else { (a, b, a as i64, b as i64) };
    match op {
        JEQ => ua == ub,
        JNE => ua != ub,
        JGT => ua > ub,
        JGE => ua >= ub,
        JLT => ua < ub,
        JLE => ua <= ub,
        JSGT => sa > sb,
        JSGE => sa >= sb,
        JSLT => sa < sb,
        JSLE => sa <= sb,
        _ => ua & ub != 0,
    }
}

#[test]
fn branch_refinement_and_decisions_are_sound() {
    let mut rng = Rng::new(13);
    let ops = [JEQ, JNE, JGT, JGE, JLT, JLE, JSGT, JSGE, JSLT, JSLE, JSET];
    let mut decided = 0;
    for _ in 0..40_000 {
        let xs = value_set(&mut rng);
        let ys = if rng.chance(50) { vec![edge(&mut rng)] } else { value_set(&mut rng) };
        let (a, b) = (abstract_of(&xs), abstract_of(&ys));
        let op = rng.pick(&ops);
        let w32 = rng.chance(30);
        let (mut ta, mut tb, mut fa, mut fb) = (a, b, a, b);
        let tok = scalar::refine(op, &mut ta, &mut tb, w32);
        let fok = scalar::refine_false(op, &mut fa, &mut fb, w32);
        let taken = scalar::branch_taken(op, &a, &b, w32);
        for &x in &xs {
            for &y in &ys {
                let h = holds(op, x, y, w32);
                if let Some(t) = taken {
                    assert_eq!(t, h, "branch_taken op {op:#x} wrong for {x:#x},{y:#x}: {a} {b}");
                }
                let (ok, ra, rb) = if h { (tok, ta, tb) } else { (fok, fa, fb) };
                assert!(ok, "op {op:#x} w32={w32} h={h}: refinement claims impossible for {x:#x},{y:#x}: {a} {b}");
                assert!(ra.contains(x) && rb.contains(y), "op {op:#x} w32={w32} h={h}: {a} {b} refined to {ra} {rb} loses {x:#x},{y:#x}");
            }
        }
        decided += taken.is_some() as usize;
    }
    assert!(decided > 1000, "only {decided} branches decided");
}

#[test]
fn known_bounds_examples() {
    // (x & 0xff) + 1 is in [1, 256].
    let x = scalar::alu(AND, &Scalar::unknown(), &Scalar::constant(0xff), false, ScalarBugs::default());
    let y = scalar::alu(ADD, &x, &Scalar::constant(1), false, ScalarBugs::default());
    assert_eq!((y.b64.umin, y.b64.umax), (1, 256));
    // w = w - 1 on [0, 10] wraps in 32 bits, and zero-extends.
    let mut s = Scalar::of_size(1);
    let mut ten = Scalar::constant(10);
    assert!(scalar::refine(JLE, &mut s, &mut ten, false));
    let w = scalar::alu(SUB, &s, &Scalar::constant(1), true, ScalarBugs::default());
    assert_eq!((w.b64.umin, w.b64.umax), (0, u32::MAX as u64));
    assert!(w.contains(0xffff_ffff) && w.contains(9) && !w.contains(10));
    // An unsigned bound below 2^63 gives the same signed bound.
    let mut u = Scalar::unknown();
    let mut c = Scalar::constant(100);
    assert!(scalar::refine(JLT, &mut u, &mut c, false));
    assert_eq!((u.b64.smin, u.b64.smax, u.b64.umax), (0, 99, 99));
}

/// `s` with some tnum bits and range ends given up: still contains every
/// member, but no longer the tight abstraction, so `sync` has real work.
fn loosen(s: Scalar, rng: &mut Rng) -> Scalar {
    let mut l = s;
    if rng.chance(50) {
        let m = rng.next_u64() & rng.next_u64();
        l.var_off = Tnum::new(l.var_off.value & !m, l.var_off.mask | m);
    }
    let d = |rng: &mut Rng| if rng.chance(50) { 0 } else { edge(rng) };
    let (a, b, c, e) = (d(rng), d(rng), d(rng), d(rng));
    l.b64.umin = l.b64.umin.saturating_sub(a);
    l.b64.umax = l.b64.umax.saturating_add(b);
    l.b64.smin = l.b64.smin.saturating_sub(c as i64 & i64::MAX);
    l.b64.smax = l.b64.smax.saturating_add(e as i64 & i64::MAX);
    if rng.chance(50) {
        l.b32 = Bounds::full(32);
    }
    l.sync();
    l
}

#[test]
fn loose_abstractions_stay_sound_through_alu_and_branches() {
    let mut rng = Rng::new(14);
    let ops = [JEQ, JNE, JGT, JGE, JLT, JLE, JSGT, JSGE, JSLT, JSLE, JSET];
    for round in 0..60_000 {
        let xs = value_set(&mut rng);
        let ys = if rng.chance(40) { vec![edge(&mut rng)] } else { value_set(&mut rng) };
        let a = loosen(abstract_of(&xs), &mut rng);
        let b = loosen(abstract_of(&ys), &mut rng);
        for (s, vs) in [(&a, &xs), (&b, &ys)] {
            for &v in vs.iter() {
                assert!(s.contains(v), "loosened {s} lost {v:#x}");
            }
        }
        let w32 = rng.chance(40);
        if round % 2 == 0 {
            let op = rng.pick(&OPS);
            let r = scalar::alu(op, &a, &b, w32, ScalarBugs::default());
            for &x in &xs {
                for &y in &ys {
                    let z = concrete(op, x, y, w32);
                    assert!(r.contains(z), "op {op:#x} w32={w32}: {a}, {b} -> {r} misses {x:#x},{y:#x} -> {z:#x}");
                }
            }
            let (be, bits) = (rng.chance(50), rng.pick(&[16u32, 32, 64]));
            let e = scalar::endian(&a, be, bits);
            for &x in &xs {
                let z = match (be, bits) {
                    (false, 16) => x as u16 as u64,
                    (false, 32) => x as u32 as u64,
                    (false, _) => x,
                    (true, 16) => (x as u16).swap_bytes() as u64,
                    (true, 32) => (x as u32).swap_bytes() as u64,
                    (true, _) => x.swap_bytes(),
                };
                assert!(e.contains(z), "endian be={be} {bits}: {a} -> {e} misses {x:#x}");
            }
        } else {
            let op = rng.pick(&ops);
            let (mut ta, mut tb, mut fa, mut fb) = (a, b, a, b);
            let tok = scalar::refine(op, &mut ta, &mut tb, w32);
            let fok = scalar::refine_false(op, &mut fa, &mut fb, w32);
            let taken = scalar::branch_taken(op, &a, &b, w32);
            for &x in &xs {
                for &y in &ys {
                    let h = holds(op, x, y, w32);
                    if let Some(t) = taken {
                        assert_eq!(t, h, "branch_taken op {op:#x} w32={w32} wrong for {x:#x},{y:#x}: {a} {b}");
                    }
                    let (ok, ra, rb) = if h { (tok, ta, tb) } else { (fok, fa, fb) };
                    assert!(ok && ra.contains(x) && rb.contains(y), "op {op:#x} w32={w32} h={h}: {a} {b} -> {ra} {rb} loses {x:#x},{y:#x}");
                }
            }
        }
    }
}
