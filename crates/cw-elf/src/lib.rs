//! ELF64 loading and the Linux `x86_64` process ABI.
//!
//! Everything here is portable data manipulation — header parsing, the initial
//! stack image, the syscall table — with no host calls at all. That is the
//! point: these are the parts of a Linux personality that are hard to get right
//! and easy to test, so they are separated from the parts that need a Windows
//! process to run in (which live in `cw-exec`).
//!
//! The pieces that are *not* here yet, and the shape they should take, are in
//! `PROTOTYPE.md` §6: segment mapping, syscall interception, the memory
//! manager, and task state.

#![forbid(unsafe_code)]

pub mod auxv;
pub mod cpu;
pub mod elf;
pub mod memory;
pub mod syscall;

pub use auxv::{Builder as StackBuilder, ImageInfo, StackImage};
pub use cpu::{run_until_syscall, Cpu, Interpreter, Registers, Step, SyscallRequest};
pub use elf::{Elf, ProgramHeader};
pub use memory::{Memory, Protection};
pub use syscall::{Milestone, Syscall};
