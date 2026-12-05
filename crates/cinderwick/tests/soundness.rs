//! The verifier must never accept a program that faults in the interpreter;
//! each planted bug must be found by the same fuzzer.

use cinderwick::fuzz::{Config, run};
use cinderwick::verifier::{BUG_NAMES, Bugs};

#[test]
fn no_accepted_program_faults() {
    let r = run(&Config { programs: 4000, inputs: 48, seed: 1, bugs: Bugs::default(), stop_at_first: false });
    assert!(r.violations.is_empty(), "{}\n{}\n{}", r.summary(), r.violations[0].fault, r.violations[0].asm);
    assert!(r.accepted > 600 && r.rejected > 800, "{}", r.summary());
}

#[test]
fn every_planted_bug_is_caught() {
    for name in BUG_NAMES {
        let bugs = Bugs::by_name(name).unwrap();
        let r = run(&Config { programs: 5000, inputs: 64, seed: 1, bugs, stop_at_first: true });
        assert!(!r.violations.is_empty(), "{name} not caught: {}", r.summary());
    }
}
