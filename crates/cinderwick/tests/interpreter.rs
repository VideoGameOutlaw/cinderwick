use cinderwick::asm::assemble;
use cinderwick::vm::{Input, Vm};

fn run(src: &str, packet: &[u8]) -> Result<u64, String> {
    let p = assemble(src).unwrap();
    let mut vm = Vm::new(&p);
    vm.run(&p, &Input { packet: packet.to_vec(), ..Input::default() }).map(|r| r.r0).map_err(|f| f.msg)
}

#[test]
fn alu_semantics() {
    assert_eq!(run("r0 = 7\nr1 = 0\nr0 /= r1\nexit", &[]), Ok(0), "division by zero gives 0");
    assert_eq!(run("r0 = 7\nr1 = 0\nr0 %= r1\nexit", &[]), Ok(7), "modulo by zero keeps dst");
    assert_eq!(run("r0 = -1\nw0 += 1\nexit", &[]), Ok(0), "ALU32 wraps and zero-extends");
    assert_eq!(run("r0 = -1\nw0 = w0\nexit", &[]), Ok(0xffff_ffff));
    assert_eq!(run("r0 = 1\nr1 = 65\nr0 <<= r1\nexit", &[]), Ok(2), "shift amounts are masked");
    assert_eq!(run("r0 = -16\nr0 s>>= 2\nexit", &[]), Ok(-4i64 as u64));
    assert_eq!(run("r0 = 0x1234\nr0 = be16 r0\nexit", &[]), Ok(0x3412));
    assert_eq!(run("r0 = 5\nr0 = -r0\nexit", &[]), Ok(-5i64 as u64));
    assert_eq!(run("w0 = -5\nr0 s>>= 1\nexit", &[]), Ok(0x7fff_fffd), "w0 = -5 zero-extends first");
}

#[test]
fn atomics() {
    let src = "*(u64 *)(r10 - 8) = 5\nr1 = 3\nr1 = atomic_fetch_add((u64 *)(r10 - 8), r1)\nr2 = 9\nr2 = xchg_64(r10 - 8, r2)\nr0 = 9\nr3 = 1\nr0 = cmpxchg_64(r10 - 8, r0, r3)\nr4 = *(u64 *)(r10 - 8)\nr0 *= 1000\nr1 *= 100\nr2 *= 10\nr0 += r1\nr0 += r2\nr0 += r4\nexit";
    // fetch_add returns 5 (now 8); xchg returns 8 (now 9); cmpxchg sees 9, stores 1.
    assert_eq!(run(src, &[]), Ok(9000 + 500 + 80 + 1));
}

#[test]
fn faults() {
    let pkt = "r2 = *(u64 *)(r1 + 0)\nr0 = *(u8 *)(r2 + 3)\nexit";
    assert_eq!(run(pkt, &[1, 2, 3, 4]), Ok(4));
    assert!(run(pkt, &[1, 2, 3]).unwrap_err().contains("out-of-bounds read"));
    assert!(run("r0 = *(u64 *)(r10 - 8)\nexit", &[]).unwrap_err().contains("uninitialised stack"));
    assert!(run("r0 = r5\nexit", &[]).unwrap_err().contains("uninitialised r5"));
    assert!(run("r0 = r10\nexit", &[]).unwrap_err().contains("pointer leaked"));
    assert!(run("r1 = 4096\nr0 = *(u8 *)(r1 + 0)\nexit", &[]).unwrap_err().contains("holds a scalar"));
    assert!(run("r1 *= 2\nr0 = 0\nexit", &[]).unwrap_err().contains("pointer arithmetic"));
}

#[test]
fn hash_map_helpers() {
    let src = ".map h hash key=4 value=8 entries=2
        *(u32 *)(r10 - 4) = 7
        *(u64 *)(r10 - 16) = 42
        r1 = map[h] ll
        r2 = r10
        r2 += -4
        r3 = r10
        r3 += -16
        r4 = 1
        call bpf_map_update_elem
        r6 = r0
        r1 = map[h] ll
        r2 = r10
        r2 += -4
        call bpf_map_lookup_elem
        if r0 == 0 goto miss
        r0 = *(u64 *)(r0 + 0)
        r0 += r6
        exit
    miss:
        r0 = 1
        exit";
    let p = assemble(src).unwrap();
    let mut vm = Vm::new(&p);
    assert_eq!(vm.run(&p, &Input::default()).unwrap().r0, 42);
    // Second run: NOEXIST update fails with -EEXIST, the value is still there.
    assert_eq!(vm.run(&p, &Input::default()).unwrap().r0, 42u64.wrapping_sub(17));
}
