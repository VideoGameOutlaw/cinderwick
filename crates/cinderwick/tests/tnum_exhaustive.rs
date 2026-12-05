//! Exhaustive checks of tnum operations on small bit widths against
//! brute-force set semantics.

use cinderwick::tnum::Tnum;

fn all_tnums(bits: u32) -> Vec<Tnum> {
    let mut out = Vec::new();
    for mask in 0..(1u64 << bits) {
        for value in 0..(1u64 << bits) {
            if value & mask == 0 {
                out.push(Tnum::new(value, mask));
            }
        }
    }
    out
}

fn members(t: Tnum) -> Vec<u64> {
    let mut out = Vec::new();
    let mut sub = t.mask;
    loop {
        out.push(t.value | sub);
        if sub == 0 {
            break;
        }
        sub = (sub - 1) & t.mask;
    }
    out
}

/// The most precise tnum containing every value in `xs`.
fn best(xs: &[u64]) -> Tnum {
    let and = xs.iter().fold(u64::MAX, |a, &x| a & x);
    let or = xs.iter().fold(0, |a, &x| a | x);
    Tnum::new(and, or ^ and)
}

type Op = (&'static str, fn(Tnum, Tnum) -> Tnum, fn(u64, u64) -> u64, bool);

const OPS: [Op; 6] = [
    ("add", |a, b| a.add(b), |a, b| a.wrapping_add(b), true),
    ("sub", |a, b| a.sub(b), |a, b| a.wrapping_sub(b), true),
    ("and", |a, b| a.and(b), |a, b| a & b, true),
    ("or", |a, b| a.or(b), |a, b| a | b, true),
    ("xor", |a, b| a.xor(b), |a, b| a ^ b, true),
    ("mul", |a, b| a.mul(b), |a, b| a.wrapping_mul(b), false),
];

fn check(bits: u32, ops: &[Op]) {
    let ts = all_tnums(bits);
    for &(name, abs, conc, optimal) in ops {
        let mut exact = 0usize;
        for &a in &ts {
            let ma = members(a);
            for &b in &ts {
                let r = abs(a, b);
                let mut results = Vec::new();
                for &x in &ma {
                    for y in members(b) {
                        let z = conc(x, y);
                        assert!(r.contains(z), "{name}: {a} op {b} = {r} misses {x} op {y} = {z}");
                        results.push(z);
                    }
                }
                if best(&results) == r {
                    exact += 1;
                }
                if optimal {
                    assert_eq!(r, best(&results), "{name}: {a} op {b} is not optimal");
                }
            }
        }
        assert!(exact > 0, "{name}: never exact");
    }
}

#[test]
fn binary_ops_sound_on_4_bits_and_optimal_where_known() {
    check(4, &OPS);
}

#[test]
fn add_and_sub_sound_and_optimal_on_5_bits() {
    check(5, &OPS[..2]);
}

#[test]
fn shifts_sound_and_optimal() {
    for t in all_tnums(5) {
        let ms = members(t);
        for k in 0..6 {
            let l = t.lshift(k);
            let r = t.rshift(k);
            let a32 = Tnum::new(t.value << 27, t.mask << 27).arshift(k, 32);
            assert_eq!(l, best(&ms.iter().map(|x| x << k).collect::<Vec<_>>()));
            assert_eq!(r, best(&ms.iter().map(|x| x >> k).collect::<Vec<_>>()));
            let sh: Vec<u64> = ms.iter().map(|x| (((x << 27) as u32 as i32) >> k) as u32 as u64).collect();
            assert_eq!(a32, best(&sh));
        }
    }
}

#[test]
fn range_intersect_and_inclusion() {
    for lo in 0..64u64 {
        for hi in lo..64 {
            let t = Tnum::range(lo, hi);
            for x in lo..=hi {
                assert!(t.contains(x));
            }
            // Smallest power-of-two aligned block: no tnum with fewer unknown bits fits.
            assert_eq!(t, best(&(lo..=hi).collect::<Vec<_>>()));
        }
    }
    for a in all_tnums(3) {
        for b in all_tnums(3) {
            let both: Vec<u64> = members(a).into_iter().filter(|&x| b.contains(x)).collect();
            assert_eq!(a.conflicts(b), both.is_empty());
            if !both.is_empty() {
                assert_eq!(a.intersect(b), best(&both));
            }
            let sub = members(b).iter().all(|&x| a.contains(x));
            assert_eq!(a.includes(b), sub);
        }
    }
}

#[test]
fn planted_carry_bug_is_caught_by_the_exhaustive_check() {
    let ts = all_tnums(3);
    let mut caught = false;
    for &a in &ts {
        for &b in &ts {
            let r = a.add_with(b, true);
            for x in members(a) {
                for y in members(b) {
                    if !r.contains(x + y) {
                        caught = true;
                    }
                }
            }
        }
    }
    assert!(caught);
    // The smallest witness: {0,1} + {1} = {1,2}, which needs a carry into bit 1.
    assert!(!Tnum::new(0, 1).add_with(Tnum::constant(1), true).contains(2));
}
