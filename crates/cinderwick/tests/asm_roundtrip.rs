use cinderwick::asm::assemble;
use cinderwick::disasm::disasm;
use cinderwick::insn::*;
use cinderwick::progen::generate;
use cinderwick::programs::EXAMPLES;

#[test]
fn examples_round_trip_through_text_and_binary() {
    for (name, src) in EXAMPLES {
        let p = assemble(src).unwrap_or_else(|e| panic!("{name}: {e}"));
        let text = disasm(&p, false);
        assert_eq!(assemble(&text).unwrap(), p, "{name} text round trip");
        assert_eq!(Program::from_bytes(&p.to_bytes()).unwrap(), p, "{name} binary round trip");
    }
}

#[test]
fn generated_programs_round_trip() {
    for seed in 0..2000 {
        let p = generate(seed);
        let text = disasm(&p, false);
        let back = assemble(&text).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
        assert_eq!(back.insns, p.insns, "seed {seed}");
    }
}

#[test]
fn encodes_known_instructions() {
    let p = assemble(
        "r1 = *(u32 *)(r2 + 4)\nif r1 > 10 goto +1\nw3 += -1\nr0 = 0x1122334455667788 ll\nlock *(u64 *)(r10 - 8) += r1\nr2 = be16 r2\nexit",
    )
    .unwrap();
    assert_eq!(p.insns[0], Insn::new(CLS_LDX | MODE_MEM | SZ_W, 1, 2, 4, 0));
    assert_eq!(p.insns[0].encode(), [0x61, 0x21, 4, 0, 0, 0, 0, 0]);
    assert_eq!(p.insns[1], Insn::new(CLS_JMP | JGT | SRC_K, 1, 0, 1, 10));
    assert_eq!(p.insns[2], Insn::new(CLS_ALU | ADD | SRC_K, 3, 0, 0, -1));
    assert_eq!((p.insns[3].code, p.insns[3].imm as u32, p.insns[4].imm as u32), (0x18, 0x55667788, 0x11223344));
    assert_eq!(p.insns[5], Insn::new(CLS_STX | MODE_ATOMIC | SZ_DW, 10, 1, -8, ATOMIC_ADD));
    assert_eq!(p.insns[6], Insn::new(CLS_ALU | END | SRC_X, 2, 0, 0, 16));
    assert_eq!(p.insns[7].encode(), [0x95, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn labels_and_errors() {
    let p = assemble("  if r1 == 0 goto out\n  r0 = 1\nout: exit\n").unwrap();
    assert_eq!(p.insns[0].off, 1);
    assert!(assemble("r1 = *(u24 *)(r2 + 0)").unwrap_err().contains("unknown size"));
    assert!(assemble("goto nowhere").unwrap_err().contains("unknown label"));
    assert!(assemble("r1 = map[m] ll").unwrap_err().contains("unknown map"));
    assert!(assemble("r1 += w2").unwrap_err().contains("mixed"));
}
