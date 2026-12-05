//! Hand-written wasm32 exports for the browser page. Results are JSON
//! strings in a shared output buffer read by `web/app.js`.

use cinderwick::asm::assemble;
use cinderwick::disasm::{disasm_insn, ld_hi_mask};
use cinderwick::programs::{EXAMPLES, sample_packet};
use cinderwick::verifier::state::{Reg, RegType};
use cinderwick::verifier::{Options, StepKind, verify};
use cinderwick::vm::{Input, Vm};
use std::sync::Mutex;

static OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn put(s: String) -> u32 {
    let mut o = OUT.lock().unwrap();
    *o = s.into_bytes();
    o.len() as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn cw_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr` must come from `cw_alloc(len)` and not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cw_free(ptr: *mut u8, len: usize) {
    unsafe { drop(Vec::from_raw_parts(ptr, 0, len.max(1))) }
}

#[unsafe(no_mangle)]
pub extern "C" fn cw_out_ptr() -> *const u8 {
    OUT.lock().unwrap().as_ptr()
}

/// # Safety
/// `ptr` must point to `len` readable bytes.
unsafe fn text_arg(ptr: *const u8, len: usize) -> String {
    // SAFETY: guaranteed by the caller.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn reg_json(r: u8, reg: &Reg) -> String {
    let s = &reg.s;
    let (b, w) = (s.b64, s.b32);
    let kind = if reg.ty == RegType::Scalar { "value" } else { "offset" };
    format!(
        "{{\"r\":{r},\"type\":{},\"text\":{},\"kind\":\"{kind}\",\"tnum\":{},\"u64\":{},\"s64\":{},\"u32\":{},\"s32\":{}}}",
        esc(reg.ty.name()),
        esc(&reg.to_string()),
        esc(&s.var_off.to_string()),
        esc(&format!("[{}, {}]", b.umin, b.umax)),
        esc(&format!("[{}, {}]", b.smin, b.smax)),
        esc(&format!("[{}, {}]", w.umin, w.umax)),
        esc(&format!("[{}, {}]", w.smin, w.smax)),
    )
}

/// Verifies assembly text; returns JSON with the listing, every step and stats.
pub fn verify_json(src: &str) -> String {
    let prog = match assemble(src) {
        Ok(p) => p,
        Err(e) => return format!("{{\"ok\":false,\"asm_error\":{}}}", esc(&e)),
    };
    let v = verify(&prog, &Options { trace_limit: 4000, log: true, ..Options::default() });
    let np = verify(&prog, &Options { prune: false, max_processed: 200_000, ..Options::default() });
    let hi = ld_hi_mask(&prog.insns);
    let listing: Vec<String> = (0..prog.insns.len())
        .filter(|&pc| !hi[pc])
        .map(|pc| format!("{{\"pc\":{pc},\"text\":{}}}", esc(&disasm_insn(&prog, pc))))
        .collect();
    let steps: Vec<String> = v
        .steps
        .iter()
        .map(|s| {
            let kind = match s.kind {
                StepKind::Insn => "insn",
                StepKind::Prune => "prune",
                StepKind::Branch => "branch",
                StepKind::Resume => "resume",
                StepKind::Exit => "exit",
                StepKind::Error => "error",
            };
            let regs: Vec<String> = s.regs.iter().map(|(r, reg)| reg_json(*r, reg)).collect();
            format!("{{\"pc\":{},\"kind\":\"{kind}\",\"frame\":{},\"note\":{},\"regs\":[{}]}}", s.pc, s.frame, esc(&s.note), regs.join(","))
        })
        .collect();
    let error = match &v.result {
        Ok(()) => "null".to_string(),
        Err(e) => format!("{{\"pc\":{},\"msg\":{},\"regs\":{}}}", e.pc, esc(&e.msg), esc(&e.regs)),
    };
    let np_res = match &np.result {
        Ok(()) => "\"accepted\"".to_string(),
        Err(e) => esc(&e.msg),
    };
    format!(
        "{{\"ok\":{},\"error\":{error},\"stats\":{{\"processed\":{},\"states\":{},\"prunes\":{}}},\"noprune\":{{\"processed\":{},\"result\":{np_res}}},\"listing\":[{}],\"steps\":[{}],\"truncated\":{},\"log\":{}}}",
        v.result.is_ok(),
        v.stats.processed,
        v.stats.states,
        v.stats.prunes,
        np.stats.processed,
        listing.join(","),
        steps.join(","),
        v.steps.len() >= 4000,
        esc(&v.log.join("\n")),
    )
}

/// Verifies, then runs on the given packet bytes.
pub fn run_json(src: &str, packet: &[u8]) -> String {
    let prog = match assemble(src) {
        Ok(p) => p,
        Err(e) => return format!("{{\"error\":{}}}", esc(&e)),
    };
    if let Err(e) = verify(&prog, &Options::default()).result {
        return format!("{{\"error\":{}}}", esc(&format!("rejected by the verifier: {e}")));
    }
    let mut vm = Vm::new(&prog);
    match vm.run(&prog, &Input { packet: packet.to_vec(), ifindex: 3, ..Input::default() }) {
        Ok(r) => {
            let hex: Vec<String> = r.packet.iter().map(|b| format!("{b:02x}")).collect();
            format!(
                "{{\"r0\":{},\"steps\":{},\"trace\":{},\"packet\":{}}}",
                esc(&format!("{} ({:#x})", r.r0 as i64, r.r0)),
                r.steps,
                esc(&vm.trace),
                esc(&hex.join(" "))
            )
        }
        Err(f) => format!("{{\"error\":{}}}", esc(&f.to_string())),
    }
}

/// # Safety
/// `ptr` must point to `len` readable bytes (allocated with `cw_alloc`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cw_verify(ptr: *const u8, len: usize) -> u32 {
    put(verify_json(&unsafe { text_arg(ptr, len) }))
}

/// # Safety
/// Both pointers must point to the given number of readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cw_run(ptr: *const u8, len: usize, pkt: *const u8, pkt_len: usize) -> u32 {
    let src = unsafe { text_arg(ptr, len) };
    // SAFETY: guaranteed by the caller.
    let packet = unsafe { std::slice::from_raw_parts(pkt, pkt_len) }.to_vec();
    put(run_json(&src, &packet))
}

#[unsafe(no_mangle)]
pub extern "C" fn cw_examples() -> u32 {
    let items: Vec<String> = EXAMPLES.iter().map(|(n, s)| format!("{{\"name\":{},\"src\":{}}}", esc(n), esc(s))).collect();
    let hex: Vec<String> = sample_packet().iter().map(|b| format!("{b:02x}")).collect();
    put(format!("{{\"examples\":[{}],\"packet\":{}}}", items.join(","), esc(&hex.join(" "))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_json_has_steps_and_prunes() {
        let j = verify_json(cinderwick::programs::example("prune_heavy").unwrap());
        assert!(j.starts_with("{\"ok\":true"));
        assert!(j.contains("\"kind\":\"prune\""));
        assert!(j.contains("BPF program is too large"));
        let j = verify_json("r0 = *(u8 *)(r1 + 99)\nexit");
        assert!(j.contains("invalid bpf_context access off=99 size=1"));
        assert!(verify_json("r0 = = 1").contains("asm_error"));
    }

    #[test]
    fn run_json_runs_the_parser() {
        let j = run_json(cinderwick::programs::example("packet_parser").unwrap(), &sample_packet());
        assert!(j.contains("\"r0\":\"1 (0x1)\""), "{j}");
    }
}
