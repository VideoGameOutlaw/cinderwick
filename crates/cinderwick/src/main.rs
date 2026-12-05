use cinderwick::asm::assemble;
use cinderwick::disasm::disasm;
use cinderwick::insn::Program;
use cinderwick::verifier::{Bugs, Options, verify};
use cinderwick::vm::{Input, Vm};
use cinderwick::{bench, fuzz};
use std::process::ExitCode;

const USAGE: &str = "usage:
  cinderwick asm FILE.s [-o FILE.bin]     assemble to the binary format
  cinderwick disasm FILE                  print the program as text
  cinderwick verify [--log] [--no-prune] FILE
  cinderwick run FILE [--packet HEX] [--ifindex N] [--repeat N]
  cinderwick fuzz [--programs N] [--inputs N] [--seed N] [--bug NAME] [--stop]
  cinderwick bench

FILE may be assembly text or the binary format (magic CWK1).";

fn load(path: &str) -> Result<Program, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    if bytes.starts_with(b"CWK1") { Program::from_bytes(&bytes) } else { assemble(&String::from_utf8_lossy(&bytes)) }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn num(args: &[String], name: &str, default: u64) -> Result<u64, String> {
    match flag(args, name) {
        Some(v) => v.parse().map_err(|_| format!("{name} needs a number")),
        None => Ok(default),
    }
}

fn file_arg(args: &[String]) -> Result<String, String> {
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if matches!(a.as_str(), "-o" | "--packet" | "--ifindex" | "--repeat") {
            skip = true;
            continue;
        }
        if !a.starts_with('-') {
            return Ok(a.clone());
        }
    }
    Err("missing FILE".into())
}

fn hex(s: &str) -> Result<Vec<u8>, String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if !s.len().is_multiple_of(2) {
        return Err("--packet needs an even number of hex digits".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex in --packet".to_string())).collect()
}

fn real_main(args: &[String]) -> Result<ExitCode, String> {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest = &args[args.len().min(1)..];
    match cmd {
        "asm" => {
            let p = load(&file_arg(rest)?)?;
            let out = flag(rest, "-o").unwrap_or_else(|| "a.bin".into());
            std::fs::write(&out, p.to_bytes()).map_err(|e| format!("{out}: {e}"))?;
            println!("wrote {} instructions and {} maps to {out}", p.insns.len(), p.maps.len());
        }
        "disasm" => print!("{}", disasm(&load(&file_arg(rest)?)?, false)),
        "verify" => {
            let p = load(&file_arg(rest)?)?;
            let opts =
                Options { log: rest.iter().any(|a| a == "--log"), prune: !rest.iter().any(|a| a == "--no-prune"), ..Options::default() };
            let v = verify(&p, &opts);
            for line in &v.log {
                println!("{line}");
            }
            let s = &v.stats;
            let summary = format!(
                "processed {} insns, {} states stored, {} pruned, peak {} pending",
                s.processed, s.states, s.prunes, s.peak_pending
            );
            match v.result {
                Ok(()) => println!("accepted: {summary}"),
                Err(e) => {
                    println!("rejected: {e}\n{summary}");
                    return Ok(ExitCode::from(1));
                }
            }
        }
        "run" => {
            let p = load(&file_arg(rest)?)?;
            if let Err(e) = verify(&p, &Options::default()).result {
                println!("rejected by the verifier: {e}");
                return Ok(ExitCode::from(1));
            }
            let packet = match flag(rest, "--packet") {
                Some(h) => hex(&h)?,
                None => Vec::new(),
            };
            let input = Input { packet, ifindex: num(rest, "--ifindex", 1)? as u32, ..Input::default() };
            let mut vm = Vm::new(&p);
            for _ in 0..num(rest, "--repeat", 1)?.max(1) {
                match vm.run(&p, &input) {
                    Ok(r) => println!("r0 = {} ({:#x}), {} instructions executed", r.r0 as i64, r.r0, r.steps),
                    Err(f) => {
                        println!("{f}");
                        return Ok(ExitCode::from(2));
                    }
                }
            }
            if !vm.trace.is_empty() {
                print!("trace:\n{}", vm.trace);
            }
        }
        "fuzz" => {
            let bugs = match flag(rest, "--bug") {
                Some(b) => Bugs::by_name(&b).ok_or(format!("unknown bug '{b}'; known: {}", cinderwick::verifier::BUG_NAMES.join(", ")))?,
                None => Bugs::default(),
            };
            let cfg = fuzz::Config {
                programs: num(rest, "--programs", 2000)? as usize,
                inputs: num(rest, "--inputs", 64)? as usize,
                seed: num(rest, "--seed", 1)?,
                bugs,
                stop_at_first: rest.iter().any(|a| a == "--stop"),
            };
            let r = fuzz::run(&cfg);
            println!("{}", r.summary());
            if let Some(v) = r.violations.first() {
                println!("first violation (program {}): {}\n{}", v.program, v.fault, v.asm);
                return Ok(ExitCode::from(1));
            }
        }
        "bench" => print!("{}", bench::report()),
        _ => {
            println!("{USAGE}");
            return Ok(ExitCode::from(if cmd.is_empty() || cmd == "help" || cmd == "--help" { 0 } else { 2 }));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match real_main(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
