//! Soundness bugs found in review. Each program here was once accepted by
//! the verifier and then faulted in the interpreter (or, for the
//! interpreter cases, faulted although the verifier's model says it is safe).

use cinderwick::asm::assemble;
use cinderwick::verifier::{Options, verify};
use cinderwick::vm::{Input, Vm};

fn verdict(src: &str) -> Result<(), String> {
    verify(&assemble(src).expect("assembles"), &Options::default()).result.map_err(|e| e.msg)
}

fn run(src: &str, packet: &[u8]) -> Result<u64, String> {
    let p = assemble(src).expect("assembles");
    let mut vm = Vm::new(&p);
    vm.run(&p, &Input { packet: packet.to_vec(), ..Input::default() }).map(|r| r.r0).map_err(|f| f.msg)
}

/// Pruning took a stack slot holding plain bytes in the stored state as
/// covering a spilled pointer in the current one, so the pointer was later
/// read back as a scalar and returned.
#[test]
fn pruning_does_not_treat_a_spilled_pointer_as_plain_bytes() {
    let src = "r6 = r1
        call bpf_ktime_get_ns
        if r0 > 5 goto spill
        *(u32 *)(r10 - 8) = 0
        *(u32 *)(r10 - 4) = 0
        goto join
        spill:
        *(u64 *)(r10 - 8) = r6
        join:
        r0 = *(u64 *)(r10 - 8)
        exit";
    assert!(run(src, &[]).unwrap_err().contains("pointer leaked"));
    let e = verdict(src).unwrap_err();
    assert!(e.contains("leaks addr"), "{e}");
    // A spilled scalar is still covered by plain initialised bytes.
    let ok = src.replace("*(u64 *)(r10 - 8) = r6", "*(u64 *)(r10 - 8) = r0");
    assert!(verdict(&ok).is_ok());
}

/// After `bpf_xdp_adjust_head` the verifier turns every packet pointer into
/// a scalar whether or not the call succeeded; the interpreter must agree,
/// or returning such a value is reported as a pointer leak.
#[test]
fn adjust_head_invalidates_packet_pointers_even_when_it_fails() {
    let src = "r6 = r1
        r7 = *(u64 *)(r1 + 0)
        r1 = r6
        r2 = 0
        call bpf_xdp_adjust_head
        r0 = r7
        exit";
    assert!(verdict(src).is_ok());
    for len in [0, 13, 14, 60] {
        assert!(run(src, &vec![0; len]).is_ok(), "packet of {len} bytes");
    }
}

/// A packet pointer plus an unbounded scalar was accepted. The kernel
/// rejects pointer arithmetic whose variable part can leave +-2^29
/// (`check_reg_sane_offset`); without that, a pointer could wander into
/// another region or wrap to 0, so a null comparison could be decided wrongly.
#[test]
fn pointer_arithmetic_with_an_unbounded_scalar_is_rejected() {
    let src = "r6 = r1
        r7 = *(u64 *)(r1 + 0)
        r3 = *(u32 *)(r1 + 16)
        r3 <<= 30
        r7 += r3
        r1 = r6
        r2 = 0
        call bpf_xdp_adjust_head
        r0 = r7
        exit";
    let e = verdict(src).unwrap_err();
    assert!(e.contains("pointer be out of bounds"), "{e}");
    let unbounded_min = "r2 = *(u64 *)(r1 + 0)\nr3 = *(u64 *)(r1 + 24)\nr2 += r3\nr0 = 0\nexit";
    assert!(verdict(unbounded_min).unwrap_err().contains("unbounded min value"));
    // A bounded variable offset is still fine.
    let ok = "r2 = *(u64 *)(r1 + 0)\nr3 = *(u32 *)(r1 + 16)\nr3 &= 0xffff\nr2 += r3\nr0 = 0\nexit";
    assert!(verdict(ok).is_ok());
}
