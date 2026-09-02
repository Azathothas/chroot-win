//! Portable syscall dispatch and task execution for the interpreter backend.
//!
//! Guest pointers are resolved through [`Memory`] before a host adapter sees
//! them. The adapter receives an ordinary byte slice, so no Windows API can
//! accidentally dereference an untrusted Linux virtual address.

use cw_core::{Errno, Error, Result};

use crate::cpu::{Cpu, Step, SyscallRequest};
use crate::memory::Memory;
use crate::syscall;

/// `arch_prctl(ARCH_SET_FS, address)` installs the x86_64 TLS base.
pub const ARCH_SET_FS: u64 = 0x1002;
/// The interpreter currently runs exactly one guest task.
pub const GUEST_TID: i64 = 1;

pub trait SyscallHost {
    /// Write a copied guest buffer to a Linux-style file descriptor.
    fn write(&mut self, fd: i32, bytes: &[u8]) -> core::result::Result<usize, Errno>;

    /// Open a copied guest path. Implementations must route it through
    /// [`cw_core::Root`] before calling a host filesystem API.
    fn open(&mut self, _path: &str, _flags: u64, _mode: u32) -> core::result::Result<i32, Errno> {
        Err(Errno::ENOSYS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatch {
    Return(i64),
    SetFsBase(u64),
    SetTidAddress(u64),
    Exit(i32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunOutcome {
    pub exit_status: i32,
    pub instructions: u64,
    pub syscalls: u64,
    /// Address registered by `set_tid_address`, for later clear/futex-wake
    /// semantics once the runtime grows multiple observable tasks.
    pub clear_child_tid: Option<u64>,
}

/// Dispatch the M4 calls that already have implementations. Everything else
/// returns `-ENOSYS`, which is the Linux probing/fallback contract.
pub fn dispatch(host: &mut impl SyscallHost, memory: &Memory, request: SyscallRequest) -> Dispatch {
    match request.nr {
        1 => dispatch_write(host, memory, request.args),
        2 => dispatch_open(host, memory, request.args),
        102 | 104 | 107 | 108 => Dispatch::Return(0),
        158 => dispatch_arch_prctl(request.args),
        218 => Dispatch::SetTidAddress(request.args[0]),
        60 | 231 => Dispatch::Exit(request.args[0] as u32 as i32),
        _ => Dispatch::Return(syscall::unimplemented_ret()),
    }
}

fn dispatch_open(host: &mut impl SyscallHost, memory: &Memory, args: [u64; 6]) -> Dispatch {
    let path = match copy_guest_c_string(memory, args[0]) {
        Ok(path) => path,
        Err(errno) => return Dispatch::Return(errno.as_ret()),
    };
    let path = match core::str::from_utf8(&path) {
        Ok(path) => path,
        Err(_) => return Dispatch::Return(Errno::EINVAL.as_ret()),
    };
    let mode = match u32::try_from(args[2]) {
        Ok(mode) => mode,
        Err(_) => return Dispatch::Return(Errno::EINVAL.as_ret()),
    };
    match host.open(path, args[1], mode) {
        Ok(fd) => Dispatch::Return(i64::from(fd)),
        Err(errno) => Dispatch::Return(errno.as_ret()),
    }
}

fn copy_guest_c_string(memory: &Memory, address: u64) -> core::result::Result<Vec<u8>, Errno> {
    let mut bytes = Vec::new();
    for offset in 0..cw_core::root::PATH_MAX {
        let address = address.checked_add(offset as u64).ok_or(Errno::EFAULT)?;
        let byte = memory.read(address, 1).map_err(|_| Errno::EFAULT)?[0];
        if byte == 0 {
            return Ok(bytes);
        }
        bytes.push(byte);
    }
    Err(Errno::ENAMETOOLONG)
}

fn dispatch_arch_prctl(args: [u64; 6]) -> Dispatch {
    match args[0] {
        ARCH_SET_FS => Dispatch::SetFsBase(args[1]),
        _ => Dispatch::Return(Errno::EINVAL.as_ret()),
    }
}

fn dispatch_write(host: &mut impl SyscallHost, memory: &Memory, args: [u64; 6]) -> Dispatch {
    let fd = match i32::try_from(args[0]) {
        Ok(fd) => fd,
        Err(_) => return Dispatch::Return(Errno::EBADF.as_ret()),
    };
    let count = match usize::try_from(args[2]) {
        Ok(count) => count,
        Err(_) => return Dispatch::Return(Errno::EFAULT.as_ret()),
    };
    let bytes = if count == 0 {
        &[][..]
    } else {
        match memory.read(args[1], count) {
            Ok(bytes) => bytes,
            Err(_) => return Dispatch::Return(Errno::EFAULT.as_ret()),
        }
    };
    match host.write(fd, bytes) {
        Ok(written) if written <= bytes.len() => Dispatch::Return(written as i64),
        Ok(_) => Dispatch::Return(Errno::EIO.as_ret()),
        Err(errno) => Dispatch::Return(errno.as_ret()),
    }
}

/// Run until `exit`/`exit_group` or until the finite instruction budget is
/// exhausted. Syscall return values are written back to `rax` before the guest
/// resumes.
pub fn run_to_exit(
    cpu: &mut impl Cpu,
    memory: &mut Memory,
    host: &mut impl SyscallHost,
    instruction_budget: u64,
) -> Result<RunOutcome> {
    let mut syscalls = 0u64;
    let mut clear_child_tid = None;
    for instruction in 1..=instruction_budget {
        match cpu.step(memory)? {
            Step::Continue => {}
            Step::Syscall(request) => {
                syscalls += 1;
                match dispatch(host, memory, request) {
                    Dispatch::Return(result) => cpu.complete_syscall(result),
                    Dispatch::SetFsBase(address) => {
                        cpu.registers_mut().fs_base = address;
                        cpu.complete_syscall(0);
                    }
                    Dispatch::SetTidAddress(address) => {
                        clear_child_tid = Some(address);
                        cpu.complete_syscall(GUEST_TID);
                    }
                    Dispatch::Exit(exit_status) => {
                        return Ok(RunOutcome {
                            exit_status,
                            instructions: instruction,
                            syscalls,
                            clear_child_tid,
                        });
                    }
                }
            }
        }
    }
    Err(Error::malformed(
        "guest execution",
        format!(
            "instruction budget {instruction_budget} exhausted at {:#x}",
            cpu.registers().rip
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{Interpreter, Registers};
    use crate::memory::Protection;

    #[derive(Default)]
    struct Capture {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        opens: Vec<(String, u64, u32)>,
    }

    impl SyscallHost for Capture {
        fn write(&mut self, fd: i32, bytes: &[u8]) -> core::result::Result<usize, Errno> {
            match fd {
                1 => self.stdout.extend_from_slice(bytes),
                2 => self.stderr.extend_from_slice(bytes),
                _ => return Err(Errno::EBADF),
            }
            Ok(bytes.len())
        }

        fn open(&mut self, path: &str, flags: u64, mode: u32) -> core::result::Result<i32, Errno> {
            self.opens.push((path.to_string(), flags, mode));
            Ok(7)
        }
    }

    fn hello_then_exit(message: &[u8], status: u32) -> (Memory, Registers) {
        const ENTRY: u64 = 0x401000;
        let mut code = vec![
            0xB8, 1, 0, 0, 0, // mov eax, SYS_write
            0xBF, 1, 0, 0, 0, // mov edi, STDOUT_FILENO
            0x48, 0x8D, 0x35, 0, 0, 0, 0, // lea rsi, [rip + message]
            0xBA, 0, 0, 0, 0, // mov edx, message_len
            0x0F, 0x05, // syscall
            0xB8, 60, 0, 0, 0, // mov eax, SYS_exit
            0xBF, 0, 0, 0, 0, // mov edi, status
            0x0F, 0x05, // syscall
        ];
        let message_address = ENTRY + code.len() as u64;
        let after_lea = ENTRY + 17;
        let displacement = i32::try_from(message_address - after_lea).unwrap();
        code[13..17].copy_from_slice(&displacement.to_le_bytes());
        code[18..22].copy_from_slice(&(message.len() as u32).to_le_bytes());
        code[30..34].copy_from_slice(&status.to_le_bytes());
        code.extend_from_slice(message);

        let mut memory = Memory::new();
        memory
            .map(ENTRY, &code, code.len() as u64, Protection::READ_EXECUTE)
            .unwrap();
        (memory, Registers::at_entry(ENTRY, 0x7fff_0000))
    }

    #[test]
    fn runtime_copies_write_data_then_observes_exit() {
        let message = b"hello through syscall dispatch\n";
        let (mut memory, registers) = hello_then_exit(message, 42);
        let mut cpu = Interpreter::new(registers);
        let mut host = Capture::default();
        let outcome = run_to_exit(&mut cpu, &mut memory, &mut host, 16).unwrap();

        assert_eq!(host.stdout, message);
        assert!(host.stderr.is_empty());
        assert_eq!(outcome.exit_status, 42);
        assert_eq!(outcome.instructions, 8);
        assert_eq!(outcome.syscalls, 2);
    }

    #[test]
    fn a_bad_guest_pointer_is_efault_and_never_reaches_the_host() {
        let memory = Memory::new();
        let mut host = Capture::default();
        let result = dispatch(
            &mut host,
            &memory,
            SyscallRequest {
                nr: 1,
                args: [1, 0xdead_beef, 4, 0, 0, 0],
            },
        );
        assert_eq!(result, Dispatch::Return(Errno::EFAULT.as_ret()));
        assert!(host.stdout.is_empty());

        let result = dispatch(
            &mut host,
            &memory,
            SyscallRequest {
                nr: 2,
                args: [0xdead_beef, 0x8000, 0, 0, 0, 0],
            },
        );
        assert_eq!(result, Dispatch::Return(Errno::EFAULT.as_ret()));
        assert!(host.opens.is_empty());
    }

    #[test]
    fn open_copies_a_bounded_guest_path_before_calling_the_host() {
        let mut memory = Memory::new();
        memory
            .map(0x2000, b"/etc/alpine-release\0", 20, Protection::READ)
            .unwrap();
        let mut host = Capture::default();

        assert_eq!(
            dispatch(
                &mut host,
                &memory,
                SyscallRequest {
                    nr: 2,
                    args: [0x2000, 0x8000, 0, 0, 0, 0],
                },
            ),
            Dispatch::Return(7)
        );
        assert_eq!(
            host.opens,
            vec![("/etc/alpine-release".to_string(), 0x8000, 0)]
        );
    }

    #[test]
    fn open_rejects_an_unterminated_path_without_calling_the_host() {
        let mut memory = Memory::new();
        let path = vec![b'a'; cw_core::root::PATH_MAX];
        memory
            .map(0x2000, &path, path.len() as u64, Protection::READ)
            .unwrap();
        let mut host = Capture::default();

        assert_eq!(
            dispatch(
                &mut host,
                &memory,
                SyscallRequest {
                    nr: 2,
                    args: [0x2000, 0x8000, 0, 0, 0, 0],
                },
            ),
            Dispatch::Return(Errno::ENAMETOOLONG.as_ret())
        );
        assert!(host.opens.is_empty());
    }

    #[test]
    fn bad_descriptors_and_unknown_calls_return_linux_errnos() {
        let memory = Memory::new();
        let mut host = Capture::default();
        assert_eq!(
            dispatch(
                &mut host,
                &memory,
                SyscallRequest {
                    nr: 1,
                    args: [u64::MAX, 0, 0, 0, 0, 0],
                },
            ),
            Dispatch::Return(Errno::EBADF.as_ret())
        );
        assert_eq!(
            dispatch(
                &mut host,
                &memory,
                SyscallRequest {
                    nr: 9999,
                    args: [0; 6],
                },
            ),
            Dispatch::Return(Errno::ENOSYS.as_ret())
        );
    }

    #[test]
    fn arch_set_fs_dispatches_state_change_and_rejects_unknown_operations() {
        let memory = Memory::new();
        let mut host = Capture::default();
        assert_eq!(
            dispatch(
                &mut host,
                &memory,
                SyscallRequest {
                    nr: 158,
                    args: [ARCH_SET_FS, 0x1234_5678_9ABC_DEF0, 0, 0, 0, 0],
                },
            ),
            Dispatch::SetFsBase(0x1234_5678_9ABC_DEF0)
        );
        assert_eq!(
            dispatch(
                &mut host,
                &memory,
                SyscallRequest {
                    nr: 158,
                    args: [u64::MAX, 0, 0, 0, 0, 0],
                },
            ),
            Dispatch::Return(Errno::EINVAL.as_ret())
        );
    }

    #[test]
    fn runtime_installs_fs_base_before_resuming_the_guest() {
        const ENTRY: u64 = 0x401000;
        const FS_BASE: u32 = 0x1234_5000;
        let code = [
            0xB8, 158, 0, 0, 0, // mov eax, SYS_arch_prctl
            0xBF, 0x02, 0x10, 0, 0, // mov edi, ARCH_SET_FS
            0xBE, 0x00, 0x50, 0x34, 0x12, // mov esi, FS_BASE
            0x0F, 0x05, // syscall
            0xB8, 218, 0, 0, 0, // mov eax, SYS_set_tid_address
            0xBF, 0x00, 0x60, 0x34, 0x12, // mov edi, clear_child_tid
            0x0F, 0x05, // syscall
            0xB8, 60, 0, 0, 0, // mov eax, SYS_exit
            0xBF, 7, 0, 0, 0, // mov edi, 7
            0x0F, 0x05, // syscall
        ];
        let mut memory = Memory::new();
        memory
            .map(ENTRY, &code, code.len() as u64, Protection::READ_EXECUTE)
            .unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(ENTRY, 0x7fff_0000));
        let mut host = Capture::default();

        let outcome = run_to_exit(&mut cpu, &mut memory, &mut host, 16).unwrap();

        assert_eq!(cpu.registers().fs_base, u64::from(FS_BASE));
        assert_eq!(outcome.exit_status, 7);
        assert_eq!(outcome.instructions, 10);
        assert_eq!(outcome.syscalls, 3);
        assert_eq!(outcome.clear_child_tid, Some(0x1234_6000));
    }

    #[test]
    fn set_tid_address_dispatches_the_pointer_for_task_state() {
        let memory = Memory::new();
        let mut host = Capture::default();

        assert_eq!(
            dispatch(
                &mut host,
                &memory,
                SyscallRequest {
                    nr: 218,
                    args: [0x1234_6000, 0, 0, 0, 0, 0],
                },
            ),
            Dispatch::SetTidAddress(0x1234_6000)
        );
    }

    #[test]
    fn identity_syscalls_report_the_single_root_guest_identity() {
        let memory = Memory::new();
        let mut host = Capture::default();

        for nr in [102, 104, 107, 108] {
            assert_eq!(
                dispatch(
                    &mut host,
                    &memory,
                    SyscallRequest {
                        nr,
                        args: [u64::MAX; 6],
                    },
                ),
                Dispatch::Return(0)
            );
        }
    }
}
