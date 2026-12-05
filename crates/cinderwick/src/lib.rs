//! Cinderwick: an eBPF-style virtual machine with a static safety verifier.
//!
//! This is a userspace study of how the Linux eBPF verifier works. Nothing
//! here touches a real kernel.

pub mod asm;
pub mod bench;
pub mod disasm;
pub mod fuzz;
pub mod insn;
pub mod progen;
pub mod programs;
pub mod scalar;
pub mod tnum;
pub mod verifier;
pub mod vm;
