//! Realistic programs must be accepted (and behave correctly when run);
//! classic unsafe programs must be rejected with a clear message.

use cinderwick::asm::assemble;
use cinderwick::programs::{example, sample_packet};
use cinderwick::verifier::{Options, Verdict, verify};
use cinderwick::vm::{Input, Vm};

fn check(src: &str) -> Verdict {
    verify(&assemble(src).expect("assembles"), &Options::default())
}

#[test]
fn realistic_programs_are_accepted_and_run_correctly() {
    for name in ["packet_parser", "map_counter", "loop_sum", "prune_heavy", "call_and_trace"] {
        let v = check(example(name).unwrap());
        assert!(v.result.is_ok(), "{name}: {}", v.result.unwrap_err());
    }
    // The parser counts a DNS packet in slot 1 and returns 1.
    let p = assemble(example("packet_parser").unwrap()).unwrap();
    let mut vm = Vm::new(&p);
    let r = vm.run(&p, &Input { packet: sample_packet(), ..Input::default() }).unwrap();
    assert_eq!(r.r0, 1);
    assert_eq!(vm.maps[0].values[1][0], 1);
    let mut other = sample_packet();
    other[37] = 54;
    assert_eq!(vm.run(&p, &Input { packet: other, ..Input::default() }).unwrap().r0, 1);
    assert_eq!(vm.maps[0].values[0][0], 1);
    assert_eq!(vm.run(&p, &Input { packet: sample_packet()[..30].to_vec(), ..Input::default() }).unwrap().r0, 2);
    // The loop sums 16 u32 entries.
    let p = assemble(example("loop_sum").unwrap()).unwrap();
    let mut vm = Vm::new(&p);
    for i in 0..16 {
        vm.maps[0].values[0][i * 4] = i as u8 + 1;
    }
    assert_eq!(vm.run(&p, &Input::default()).unwrap().r0, 136);
    let p = assemble(example("call_and_trace").unwrap()).unwrap();
    let mut vm = Vm::new(&p);
    assert_eq!(vm.run(&p, &Input::default()).unwrap().r0, 42);
    assert_eq!(vm.trace, "filled=42\n");
}

#[test]
fn pruning_is_needed_for_the_branchy_program() {
    let p = assemble(example("prune_heavy").unwrap()).unwrap();
    let with = verify(&p, &Options::default());
    assert!(with.result.is_ok());
    assert!(with.stats.processed < 500, "processed {}", with.stats.processed);
    assert_eq!(with.stats.prunes, 24);
    let without = verify(&p, &Options { prune: false, ..Options::default() });
    assert!(without.result.unwrap_err().msg.contains("too large"));
}

const UNSAFE: [(&str, &str); 21] = [
    ("r2 = *(u64 *)(r1 + 0)\nr0 = *(u8 *)(r2 + 0)\nexit", "invalid access to packet, off=0 size=1"),
    (
        "r2 = *(u64 *)(r1 + 0)\nr3 = *(u64 *)(r1 + 8)\nr4 = r2\nr4 += 14\nif r4 > r3 goto +2\nr0 = *(u16 *)(r2 + 13)\nexit\nr0 = 0\nexit",
        "invalid access to packet, off=13 size=2",
    ),
    (
        "r2 = *(u64 *)(r1 + 0)\nr3 = *(u64 *)(r1 + 8)\nr4 = r2\nr4 += 14\nif r4 > r3 goto +2\nr0 = 0\nexit\nr0 = *(u8 *)(r2 + 0)\nexit",
        "invalid access to packet",
    ),
    (
        ".map m array key=4 value=8 entries=1\n*(u32 *)(r10 - 4) = 0\nr2 = r10\nr2 += -4\nr1 = map[m] ll\ncall bpf_map_lookup_elem\nr0 = *(u64 *)(r0 + 0)\nexit",
        "invalid mem access 'map_value_or_null'",
    ),
    (
        ".map m array key=4 value=8 entries=1\nr2 = r10\nr2 += -4\nr1 = map[m] ll\ncall bpf_map_lookup_elem\nr0 = 0\nexit",
        "invalid read from stack off -4+0 size 4",
    ),
    ("r0 = r2\nexit", "R2 !read_ok"),
    ("r0 = 0\nloop: r0 += 0\ngoto loop", "infinite loop detected"),
    ("call bpf_ktime_get_ns\nloop: r0 |= 1\nif r0 != 0 goto loop\nexit", "infinite loop detected"),
    ("r0 = 0\nloop: r0 += 1\nif r0 < 100000000 goto loop\nexit", "too large"),
    (
        ".map m array key=4 value=8 entries=1\n*(u32 *)(r10 - 4) = 0\nr2 = r10\nr2 += -4\nr1 = map[m] ll\ncall bpf_map_lookup_elem\nif r0 == 0 goto +5\nr1 = *(u8 *)(r0 + 0)\nr0 += r1\nr0 = *(u8 *)(r0 + 0)\nr0 = 0\nexit\nr0 = 0\nexit",
        "invalid access to map value, value_size=8 off=255 size=1",
    ),
    (
        ".map m array key=4 value=8 entries=1\n*(u32 *)(r10 - 4) = 0\nr2 = r10\nr2 += -4\nr1 = map[m] ll\ncall bpf_map_lookup_elem\nif r0 == 0 goto +6\nr1 = *(u8 *)(r0 + 0)\nr1 -= 4\nr0 += r1\nr0 = *(u8 *)(r0 + 0)\nr0 = 0\nexit\nr0 = 0\nexit",
        "min value is negative",
    ),
    ("r0 = r10\nexit", "R0 leaks addr as return value"),
    ("r0 = 0\nexit\nr0 = 1\nexit", "unreachable insn 2"),
    ("r0 = 1\n*(u64 *)(r1 + 0) = r0\nr0 = 0\nexit", "invalid bpf_context access off=0 size=8"),
    ("r0 = r10\n*(u64 *)(r1 + 24) = r0\nr0 = 0\nexit", "leaks addr into ctx"),
    ("r0 = *(u64 *)(r10 - 520)\nexit", "invalid stack off=-520 size=8"),
    ("r0 = 1\nr0 /= 0\nexit", "div by zero"),
    ("call 99\nexit", "invalid func unknown#99"),
    (
        "r6 = r1\nr2 = *(u64 *)(r6 + 0)\nr3 = *(u64 *)(r6 + 8)\nr7 = r2\nr7 += 8\nif r7 > r3 goto +6\nr1 = r6\nr2 = 4\ncall bpf_xdp_adjust_head\nr2 = *(u64 *)(r6 + 0)\nr0 = *(u8 *)(r7 - 8)\nexit\nr0 = 0\nexit",
        "R7 invalid mem access 'scalar'",
    ),
    ("r1 *= 2\nr0 = 0\nexit", "R1 pointer arithmetic with * operator prohibited"),
    ("r10 = 0\nr0 = 0\nexit", "frame pointer is read only"),
];

#[test]
fn unsafe_programs_are_rejected_with_clear_messages() {
    for (src, want) in UNSAFE {
        let v = check(src);
        let e = v.result.expect_err(src);
        assert!(e.msg.contains(want), "program:\n{src}\nexpected '{want}', got '{}'", e.msg);
    }
}

#[test]
fn back_edges_rejected_when_loops_are_off_and_errors_show_state() {
    let p = assemble(example("loop_sum").unwrap()).unwrap();
    let v = verify(&p, &Options { allow_loops: false, ..Options::default() });
    assert!(v.result.unwrap_err().msg.starts_with("back-edge from insn"));
    let e = check(UNSAFE[0].0).result.unwrap_err();
    assert_eq!(e.pc, 1);
    assert!(e.regs.contains("R2=pkt(off=0,r=0)"), "{}", e.regs);
    let log = verify(&assemble(UNSAFE[1].0).unwrap(), &Options { log: true, ..Options::default() }).log;
    assert!(log.iter().any(|l| l.starts_with("4: (2d) if r4 > r3 goto +2")), "{log:?}");
}
