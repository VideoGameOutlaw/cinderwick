# Cinderwick

Cinderwick is an eBPF-style virtual machine with a static safety verifier, written in Rust with no dependencies, as a userspace study of how the Linux eBPF verifier works.

**[Open the live demo](https://videogameoutlaw.github.io/cinderwick/)**: type eBPF assembly and step through the verifier's walk, with the type, tnum and ranges of every register after each instruction and the points where pruning cut a path short.

![The browser page: the packet parser example, the verifier stopped at a packet bounds check, with the instruction listing and register states](docs/screenshot.png)

> Built by Claude Opus 5.5, published as an experiment.

Nothing here touches a real kernel. The instruction set, the verifier's algorithms and its error messages follow the kernel closely; the program context, the helper set and some rules are simplified (see Limitations).

## Features

- **Instruction set**: 64-bit registers r0 to r10, ALU and ALU64, JMP and JMP32, loads and stores of 1, 2, 4 and 8 bytes, `LD_IMM64` (constants and map references), atomic add, fetch-add, xchg and cmpxchg, byte swaps, helper calls, BPF-to-BPF calls with up to 8 frames, and `exit`. Standard 8-byte encoding.
- **Assembler and disassembler** for the common text syntax (`r1 = *(u32 *)(r2 + 4)`, `if r1 > 10 goto +3`, `lock *(u64 *)(r0 + 0) += r1`, `r1 = map[counters] ll`, labels, `.map` directives). Every program, including random raw instructions, survives a text round trip.
- **Binary format** without ELF: magic `CWK1`, map definitions, raw instructions.
- **Interpreter** with bounds-checked regions: an XDP-like context, a 512-byte stack per frame, the packet between `data` and `data_end` (with headroom for `bpf_xdp_adjust_head`), and map values. Registers and stack bytes carry "initialised" bits and values carry a pointer tag, so the interpreter faults on out-of-bounds or uninitialised reads, null dereference, use of a stale packet pointer and pointer leaks. Division by zero follows eBPF semantics (quotient 0, remainder unchanged).
- **Helpers**: `bpf_map_lookup_elem`, `bpf_map_update_elem`, `bpf_map_delete_elem` for hash and array maps, `bpf_ktime_get_ns` (a deterministic counter), `bpf_trace_printk` (into a buffer) and `bpf_xdp_adjust_head`.
- **Verifier**: CFG check, abstract interpretation with tnums and four ranges per scalar, branch refinement, packet and null checks, stack slot tracking, pointer arithmetic rules, state pruning, bounded loops, and kernel-style errors with the instruction index and register state.
- **Soundness fuzzer** using the interpreter as an oracle, with seven planted bugs that it catches deterministically.
- **CLI**: `cinderwick asm|disasm|verify [--log] [--no-prune]|run|fuzz|bench`.
- **Browser page** built from the same crate for `wasm32-unknown-unknown` with hand-written JavaScript glue.

## How it works

**CFG check.** Before any abstract interpretation, an iterative depth-first search over the instruction graph rejects unknown opcodes, jumps out of range or across subprogram boundaries, jumps into the second half of `LD_IMM64`, recursion, unreachable instructions and, if loops are disabled, back edges. The same pass marks prune points (jump targets, fall-through after conditional jumps and calls) and runs a backward liveness analysis that gives, for each instruction, the registers that may still be read.

**Scalars.** A scalar is a tnum `(value, mask)`, where mask bits are unknown, plus unsigned and signed bounds for the full 64 bits and for the low 32-bit subregister. The tnum operations are the kernel's (`add`, `sub`, the shifted partial-product `mul`, and so on). ALU operations compute exact range results in 128-bit arithmetic and fall back to the full range on overflow. ALU32 results are computed on the subregister and zero-extended. After every change, `sync` mirrors the kernel's `reg_bounds_sync`: tighten the ranges from the tnum, deduce signed from unsigned and back when a range does not cross the sign boundary, move bounds between 64 and 32 bits when the upper halves agree, intersect the tnum with the ranges, and repeat.

**Branches.** For a comparison between scalars, the verifier first tries to decide it from the ranges (the kernel's `is_branch_taken`). If it cannot, it explores both sides, each with refined bounds: for `a > b` the true side gets `a.umin = max(a.umin, b.umin + 1)` and `b.umax = min(b.umax, a.umax - 1)`, the false side the negated condition, and an empty result means that side is dead. Scalars copied with `rX = rY` share an id, so refining one refines its copies. Comparing a packet pointer with `data_end` (`if r2 + 8 > r3 goto out` after `r2 += 8`) sets the proven range on every packet pointer with the same id on the side where `pkt <= data_end` holds. Comparing a `map_value_or_null` with 0 turns every register with its id into a known 0 on one side and into `map_value` on the other.

**Pointers and memory.** Registers have types: scalar, `ctx`, stack pointer (per frame), `map_value`, `map_value_or_null`, packet, packet end and map pointer. A pointer's offset has a fixed part and a variable part that is itself a scalar. Adding a variable to a packet pointer gives it a new id and a zero range, so it needs a fresh bounds check, like in the kernel. As in the kernel's `check_reg_sane_offset`, a variable offset with an unbounded minimum, or one that can leave plus or minus 2^29, is rejected, so a pointer can never wrap or reach another region. Memory accesses are checked per type: context fields by offset and size, stack accesses by constant offset with per-byte initialisation, map values by the variable part's minimum and maximum against the value size, packets against the proven range. Stack slots remember spilled registers exactly, including their bounds and ids. Pointers may only be stored to the stack, 8-byte aligned. After `bpf_xdp_adjust_head`, every packet pointer becomes an unknown scalar.

**Pruning.** At each prune point the current state is compared with states stored there earlier. A stored state whose paths have all finished covers the current one if every live register and every stack slot of the current state is contained in it: same pointer type and fixed offset, scalar ranges and tnum included, packet range at least as large, and ids that map consistently (the kernel's `regsafe` and `stacksafe`). A stack slot of plain bytes covers a spilled scalar but never a spilled pointer. Because every scalar is compared in full (there is no precision tracking), this is conservative: it can only prune less than the kernel, not more. Then the path is safe and is dropped. To know when a stored state's paths have all finished, each state counts its unfinished branches, as the kernel's `branches` field does. A state still in progress that is exactly equal to the current one and is its ancestor means an infinite loop. Bounded loops are verified by walking each iteration; stored states that keep failing to match are forgotten, as in the kernel. Exploration stops at one million processed instructions.

**Soundness fuzzing.** The generator builds programs from fragments that resemble real code: bounds checks (written in all eight operand orders against `data_end`), map lookups with and without null checks, loads, random ALU operations with edge-case immediates (including `NEG`, byte swaps, 64-bit constants and register shift and divide amounts), signed and 32-bit conditional skips, diamonds, guarded and masked array indices, spills, spilled pointers partly overwritten, unaligned stack accesses across slots, joins that leave different kinds of data in one stack slot, atomics (including `cmpxchg`) on map values and the stack, helper calls, packet moves, counting-up and signed counting-down loops, and the odd random raw instruction. About 30% of programs also get one or two BPF-to-BPF subprograms: the caller passes the context, the map value, a scalar, a pointer into its own stack and the packet pointer; the callee writes results (or pointers) back through the stack pointer and may call the next subprogram; the caller then has to cope with r1 to r5 being clobbered. Every accepted program then runs in the interpreter on 64 random inputs (packet length and bytes, context fields, map contents). A fault in an accepted program is a soundness violation.

## Verification and measurements

- **Soundness**: `cinderwick fuzz --programs 50000 --inputs 64 --seed 7` generated 50,000 programs; the verifier accepted 9,490 and rejected 40,510, and 607,360 runs of the accepted ones executed 14.3 million instructions with **0 soundness violations**. A longer run, `--programs 3000000 --inputs 48 --seed 11`, accepted 568,113 programs and ran them 27.3 million times (636 million instructions) with 0 violations. CI runs 20,000 programs.
- **Review fixes**: an independent review found three ways an accepted program could fault, each now a test in `crates/cinderwick/tests/regressions.rs`: pruning let plain stack bytes cover a spilled pointer (so the pointer could be read back as a scalar and leaked), pointer arithmetic accepted unbounded variable offsets, and the interpreter kept packet pointers valid after a failed `bpf_xdp_adjust_head` although the verifier invalidates them. The first is also planted bug seven, which the extended generator finds.
- **Planted bugs**: seven realistic verifier bugs can be switched on. `scripts/planted-bugs.sh` shows the fuzzer finding an accepted program that faults for each one, deterministically (fixed seed):

  | Bug | Found after |
  | --- | --- |
  | tnum add drops the carry chain | 28 programs |
  | ALU32 keeps the old 64-bit bounds instead of zero-extending | 610 programs |
  | unsigned branch refinement applied to the wrong side | 64 programs |
  | pruning accepts a wider scalar range as covered by a narrower one | 85 programs |
  | packet pointers not invalidated after `bpf_xdp_adjust_head` | 566 programs |
  | null check marks both sides as non-null | 87 programs |
  | pruning lets plain stack bytes cover a spilled pointer | 2,991 programs |

- **Tnums**: every binary operation is checked exhaustively on all pairs of 4-bit tnums (add and sub also on 5 bits) against brute-force set semantics: all are sound, and add, sub, and, or and xor return the most precise tnum in every case; shifts and `range`/`intersect`/`includes` are checked the same way. The planted carry bug fails this check.
- **Ranges**: property tests check that `sync`, every ALU operation (64 and 32-bit), branch decisions and both refinements keep every concrete value of random value sets, 20,000 to 60,000 cases each. A second pass loosens those abstractions first (random tnum bits and range ends given up), so `sync` and the operations also see the imprecise inputs real programs produce; it covers byte swaps too. Both scalar-level planted bugs break the ALU property.
- **Precision**: the five example programs (an Ethernet/IPv4/UDP parser with a variable-length IP header, a hash-map counter, a bounded loop summing an array, a program with 24 independent branches, and a BPF-to-BPF call with a trace print) are accepted and produce the expected results. 21 classic unsafe programs are rejected with the expected message, for example `invalid access to packet, off=13 size=2`, `invalid mem access 'map_value_or_null'`, `min value is negative`, `infinite loop detected at insn 1`.

Benchmarks from `cinderwick bench` on a Xeon E5-1680 v2 (2013) under other load, release build:

| Program | Pruning | No pruning |
| --- | --- | --- |
| packet parser | 47 insns, 0.036 ms | 62 insns, 0.031 ms |
| bounded loop (16 iterations) | 157 insns, 0.051 ms | 157 insns, 0.038 ms |
| 8 independent checks | 43 insns, 0.039 ms | 1,541 insns, 0.42 ms |
| 12 independent checks | 59 insns, 0.054 ms | 24,581 insns, 5.9 ms |
| 16 independent checks | 75 insns, 0.062 ms | 393,221 insns, 99 ms |
| 24 independent checks | 107 insns, 0.089 ms | rejected at the 1M limit after 259 ms |

On small programs pruning costs slightly more than it saves; on branchy code it is the difference between linear and exponential work. The interpreter keeps its stack, shadow and packet buffers between runs and reads memory without allocating; it runs about 45 million instructions per second on the loop and about 710,000 packets per second through the parser (32 million and 380,000 before that change, same machine and load).

## Usage

```sh
cargo build --release
./target/release/cinderwick verify --log examples/packet_parser.s
./target/release/cinderwick run examples/packet_parser.s \
  --packet ffffffffffff02000000000108004500001c00000000401100000a0000010a00000214e9003500080000
./target/release/cinderwick asm examples/loop_sum.s -o loop.bin && ./target/release/cinderwick disasm loop.bin
./target/release/cinderwick fuzz --programs 20000 --inputs 64
./target/release/cinderwick fuzz --bug prune-wider-range --stop
./target/release/cinderwick bench
```

A verifier log looks like the kernel's:

```
4: (07) r4 += 14 ; R1=ctx(off=0) R2=pkt(off=0,r=0) R3=pkt_end() R4=pkt(off=14,r=0) R6=ctx(off=0) R10=fp0
5: (2d) if r4 > r3 goto +32 ; R1=ctx(off=0) R2=pkt(off=0,r=14) R3=pkt_end() R4=pkt(off=14,r=14) ...
```

Tests and the page:

```sh
cargo test --workspace --release
sh scripts/planted-bugs.sh
sh scripts/build-web.sh                  # writes web/dist
cd web && npm ci && npx playwright test  # browser tests, including a 375 px layout check
```

## Limitations

- The context is an XDP-like 32-byte struct whose `data` and `data_end` fields are 64-bit pointers, not the kernel's `u32` fields rewritten at load time. There are six helpers, two map types and one program type.
- Not implemented: precision tracking (`mark_precise` backtracking), stack slot liveness, variable-offset stack access, reference tracking (acquire/release), spin locks, BTF, kfuncs, tail calls, callbacks and `bpf_loop`, signed division and the sign-extending loads and moves of ISA v4. Partial reads of a spilled scalar give an unknown value. Because pruning compares every scalar exactly rather than only the precise ones, it prunes less than the kernel would.
- The verifier models a privileged loader: it does not apply the kernel's extra rules for unprivileged users (pointer comparisons, speculative-execution hardening). It requires every subprogram to return a scalar.
- Soundness is only shown for what the generator produces. Its BPF-to-BPF calls follow one argument convention and only call forward (at most three frames). Zero violations in millions of programs is evidence, not a proof.
- Infinite-loop detection, like the kernel's, only spots an exact repeat of a recent state; other non-terminating loops end at the one-million-instruction limit.
- Hash maps reuse deleted slots, so a stale pointer from an earlier lookup can see a newer entry's value. That is safe memory but not RCU semantics.

## License

MIT. See [LICENSE](LICENSE).
