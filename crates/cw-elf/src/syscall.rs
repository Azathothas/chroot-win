//! The Linux `x86_64` syscall table chroot-win's `elf` backend must service.
//!
//! Calling convention: number in `rax`, arguments in `rdi, rsi, rdx, r10, r8,
//! r9`, result in `rax`. A failure is the negated errno (`-ENOENT` is `-2`),
//! never a separate flag — see [`cw_core::Errno::as_ret`].
//!
//! The `milestone` column is the schedule, not a wish: it says which roadmap
//! step must have this call working. `M4` is the set a *static* busybox needs
//! to run `cat /etc/alpine-release`; `M5` adds what an interactive `sh` and
//! dynamically-linked musl need. Everything else is `Later`, meaning a guest
//! that calls it gets a clean `ENOSYS` and a diagnostic naming the call, rather
//! than a mystery crash.
//!
//! The list started from what busybox is known to use and must be corrected
//! from evidence: run the guest with tracing on and add what actually appears.

use cw_core::Errno;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Milestone {
    /// Static busybox, non-interactive. The M4 acceptance bar.
    M4,
    /// Interactive `/bin/sh` over a pty, plus dynamic musl.
    M5,
    /// Not needed for the proof-of-concept; returns `ENOSYS` until it is.
    Later,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Syscall {
    pub nr: u32,
    pub name: &'static str,
    pub milestone: Milestone,
}

macro_rules! table {
    ($(($nr:expr, $name:literal, $ms:ident)),* $(,)?) => {
        pub const TABLE: &[Syscall] = &[
            $(Syscall { nr: $nr, name: $name, milestone: Milestone::$ms }),*
        ];
    };
}

table![
    // --- file I/O ---
    (0, "read", M4),
    (1, "write", M4),
    (2, "open", M4),
    (3, "close", M4),
    (4, "stat", M4),
    (5, "fstat", M4),
    (6, "lstat", M4),
    (8, "lseek", M4),
    (16, "ioctl", M4), // TCGETS is how libc answers isatty()
    (17, "pread64", M5),
    (18, "pwrite64", M5),
    (19, "readv", M5),
    (20, "writev", M4), // musl's stdio writes through writev
    (21, "access", M4),
    (32, "dup", M5),
    (33, "dup2", M5),
    (72, "fcntl", M4),
    (79, "getcwd", M4),
    (80, "chdir", M4),
    (83, "mkdir", M5),
    (84, "rmdir", M5),
    (87, "unlink", M5),
    (88, "symlink", M5),
    (89, "readlink", M4),
    (90, "chmod", M5),
    (91, "fchmod", M5),
    (92, "chown", M5),
    (137, "statfs", Later),
    (217, "getdents64", M4),
    (257, "openat", M4),
    (258, "mkdirat", M5),
    (262, "newfstatat", M4),
    (263, "unlinkat", M5),
    (265, "linkat", Later),
    (266, "symlinkat", M5),
    (267, "readlinkat", M4),
    (268, "fchmodat", M5),
    (269, "faccessat", M5),
    (280, "utimensat", M5),
    (292, "dup3", M5),
    (293, "pipe2", M5),
    (332, "statx", M5),
    (439, "faccessat2", M5),
    // --- memory ---
    (9, "mmap", M4),
    (10, "mprotect", M4),
    (11, "munmap", M4),
    (12, "brk", M4),
    (25, "mremap", Later),
    // --- process and thread ---
    (39, "getpid", M4),
    (56, "clone", M5),
    (57, "fork", Later), // busybox uses clone/vfork; see PROTOTYPE.md §6.7
    (58, "vfork", M5),
    (59, "execve", M5),
    (60, "exit", M4),
    (61, "wait4", M5),
    (62, "kill", M5),
    (110, "getppid", M5),
    (186, "gettid", M5),
    (231, "exit_group", M4),
    (435, "clone3", Later),
    // --- identity ---
    (102, "getuid", M4),
    (104, "getgid", M4),
    (107, "geteuid", M4),
    (108, "getegid", M4),
    (63, "uname", M4),
    (99, "sysinfo", Later),
    (97, "getrlimit", M5),
    (302, "prlimit64", M5),
    // --- signals ---
    (13, "rt_sigaction", M4),
    (14, "rt_sigprocmask", M4),
    (15, "rt_sigreturn", M5),
    // --- time and scheduling ---
    (24, "sched_yield", M5),
    (35, "nanosleep", M5),
    (96, "gettimeofday", M5),
    (228, "clock_gettime", M4),
    (202, "futex", M5),
    // --- thread and process setup ---
    (158, "arch_prctl", M4), // ARCH_SET_FS: the guest's TLS base
    (218, "set_tid_address", M4),
    (273, "set_robust_list", M4),
    (318, "getrandom", M5),
    // --- polling ---
    (7, "poll", M5),
    (23, "select", Later),
    (232, "epoll_wait", Later),
    (233, "epoll_ctl", Later),
    (291, "epoll_create1", Later),
];

/// Look up a syscall by number.
pub fn lookup(nr: u32) -> Option<&'static Syscall> {
    TABLE.iter().find(|s| s.nr == nr)
}

/// A human-readable name for a syscall number, for diagnostics.
pub fn name_of(nr: u32) -> String {
    match lookup(nr) {
        Some(s) => s.name.to_string(),
        None => format!("syscall_{nr}"),
    }
}

/// Every syscall a given milestone must have working.
pub fn required_by(m: Milestone) -> impl Iterator<Item = &'static Syscall> {
    TABLE.iter().filter(move |s| s.milestone <= m)
}

/// The value to return in `rax` for a syscall we do not implement.
///
/// Returning `ENOSYS` rather than crashing is deliberate: musl and busybox both
/// probe for optional syscalls and fall back when they are missing, so a clean
/// `ENOSYS` often keeps the guest running.
pub const fn unimplemented_ret() -> i64 {
    Errno::ENOSYS.as_ret()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn numbers_are_unique() {
        let mut seen = HashSet::new();
        for s in TABLE {
            assert!(
                seen.insert(s.nr),
                "duplicate syscall number {} ({})",
                s.nr,
                s.name
            );
        }
    }

    #[test]
    fn names_are_unique() {
        let mut seen = HashSet::new();
        for s in TABLE {
            assert!(seen.insert(s.name), "duplicate syscall name {}", s.name);
        }
    }

    #[test]
    fn the_well_known_numbers_are_right() {
        // Spot-check against the x86_64 ABI. These four are the ones a wrong
        // table would break most visibly.
        assert_eq!(lookup(0).unwrap().name, "read");
        assert_eq!(lookup(1).unwrap().name, "write");
        assert_eq!(lookup(60).unwrap().name, "exit");
        assert_eq!(lookup(231).unwrap().name, "exit_group");
        assert_eq!(lookup(257).unwrap().name, "openat");
        assert_eq!(lookup(158).unwrap().name, "arch_prctl");
    }

    #[test]
    fn the_m4_set_is_small_enough_to_be_a_real_milestone() {
        let m4: Vec<&str> = required_by(Milestone::M4).map(|s| s.name).collect();
        assert!(
            (20..=45).contains(&m4.len()),
            "M4 needs {} syscalls, which is not a milestone-sized step: {m4:?}",
            m4.len()
        );
    }

    #[test]
    fn m4_covers_what_a_static_binary_cannot_start_without() {
        let m4: HashSet<&str> = required_by(Milestone::M4).map(|s| s.name).collect();
        for must in [
            "read",
            "write",
            "openat",
            "close",
            "fstat",
            "mmap",
            "mprotect",
            "brk",
            "arch_prctl",
            "set_tid_address",
            "exit_group",
            "writev",
        ] {
            assert!(m4.contains(must), "{must} must be in the M4 set");
        }
    }

    #[test]
    fn m5_is_a_superset_of_m4() {
        let m4: HashSet<u32> = required_by(Milestone::M4).map(|s| s.nr).collect();
        let m5: HashSet<u32> = required_by(Milestone::M5).map(|s| s.nr).collect();
        assert!(m4.is_subset(&m5));
        assert!(m5.len() > m4.len());
    }

    #[test]
    fn an_unknown_number_names_itself() {
        assert_eq!(name_of(9999), "syscall_9999");
        assert_eq!(name_of(1), "write");
    }

    #[test]
    fn unimplemented_returns_negative_enosys() {
        assert_eq!(unimplemented_ret(), -38);
    }
}
