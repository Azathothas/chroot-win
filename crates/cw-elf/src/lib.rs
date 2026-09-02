//! ELF64 loading and the Linux `x86_64` process ABI.
//!
//! Everything here is portable — header parsing and static loading, guest
//! memory, the initial stack image, the CPU boundary and interpreter, and the
//! syscall table — with no host calls at all. That is the point: these are the
//! parts of a Linux personality that are hard to get right and easy to test.
//!
//! The pieces that are *not* here yet, and the shape they should take, are in
//! `PROTOTYPE.md` §6: the remaining syscall handlers and host adapters,
//! dynamic `PT_INTERP` loading, broad instruction coverage, and task state.

#![forbid(unsafe_code)]

pub mod auxv;
pub mod cpu;
pub mod elf;
pub mod fs;
pub mod loader;
pub mod memory;
pub mod runtime;
pub mod syscall;

pub use auxv::{Builder as StackBuilder, ImageInfo, StackImage};
pub use cpu::{run_until_syscall, Cpu, Interpreter, Registers, Step, SyscallRequest};
pub use elf::{Elf, ProgramHeader};
pub use fs::RootFileSystem;
pub use loader::{
    load_static, LoadOptions, LoadedProgram, DEFAULT_PIE_BASE, DEFAULT_STACK_SIZE,
    DEFAULT_STACK_TOP,
};
pub use memory::{Memory, Protection};
pub use runtime::{dispatch, run_to_exit, Dispatch, RunOutcome, SyscallHost};
pub use syscall::{Milestone, Syscall};
