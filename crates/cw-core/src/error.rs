//! Errors, and the Linux `errno` values guest syscalls must return.
//!
//! Two rules the whole tree depends on:
//!
//! 1. Nothing that faces the guest ever returns a Win32/NTSTATUS code. Every
//!    syscall return value is a Linux `errno`, because the guest's libc parses
//!    it as one. [`Errno::from_win32`] is the single conversion point.
//! 2. `Error` carries enough context to print a useful CLI message. It is not
//!    the guest-facing type — [`Errno`] is.

use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    /// A guest path was rejected before translation (not absolute, embedded
    /// NUL, too long, …).
    BadGuestPath(String),
    /// A `--bind` spec could not be parsed.
    BadBind(String),
    /// Symlink resolution exceeded [`crate::root::MAX_SYMLINK_DEPTH`].
    SymlinkLoop(String),
    /// The rootfs directory is missing, or is not a rootfs.
    BadRootfs(String),
    /// A malformed tarball, gzip stream, or ELF image.
    Malformed {
        what: &'static str,
        detail: String,
    },
    /// A host OS call failed. `code` is a Win32 error or NTSTATUS on Windows,
    /// an errno elsewhere.
    Host {
        call: &'static str,
        code: u32,
        detail: String,
    },
    /// Reached a code path that is specified but not yet built. Every one of
    /// these names the milestone that fills it in; see PROTOTYPE.md §11.
    NotImplemented {
        what: &'static str,
        milestone: &'static str,
    },
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadGuestPath(p) => write!(f, "invalid guest path: {p}"),
            Self::BadBind(s) => write!(f, "invalid bind spec: {s} (expected <host>:<guest>)"),
            Self::SymlinkLoop(p) => write!(f, "too many levels of symbolic links: {p}"),
            Self::BadRootfs(p) => write!(f, "not a usable rootfs: {p}"),
            Self::Malformed { what, detail } => write!(f, "malformed {what}: {detail}"),
            Self::Host { call, code, detail } => {
                write!(f, "{call} failed (0x{code:08x})")?;
                if !detail.is_empty() {
                    write!(f, ": {detail}")?;
                }
                Ok(())
            }
            Self::NotImplemented { what, milestone } => {
                write!(f, "{what} is not implemented yet (planned for {milestone})")
            }
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl Error {
    pub fn host(call: &'static str, code: u32) -> Self {
        Self::Host {
            call,
            code,
            detail: String::new(),
        }
    }

    pub fn host_detail(call: &'static str, code: u32, detail: impl Into<String>) -> Self {
        Self::Host {
            call,
            code,
            detail: detail.into(),
        }
    }

    pub fn malformed(what: &'static str, detail: impl Into<String>) -> Self {
        Self::Malformed {
            what,
            detail: detail.into(),
        }
    }

    /// The Linux errno a guest syscall should see for this error.
    pub fn to_errno(&self) -> Errno {
        match self {
            Self::BadGuestPath(_) | Self::BadBind(_) => Errno::EINVAL,
            Self::SymlinkLoop(_) => Errno::ELOOP,
            Self::BadRootfs(_) => Errno::ENOENT,
            Self::Malformed { .. } => Errno::ENOEXEC,
            Self::NotImplemented { .. } => Errno::ENOSYS,
            Self::Host { code, .. } => Errno::from_win32(*code),
            Self::Io(e) => Errno::from_io(e),
        }
    }
}

/// Linux `x86_64` errno values. Guest syscalls return these negated
/// (`-ENOENT` == `-2`), which is the kernel ABI musl and glibc expect.
///
/// Only the values the emulator can actually produce are listed; add more as
/// syscalls land rather than transcribing all of `errno.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
#[allow(clippy::upper_case_acronyms)]
pub enum Errno {
    EPERM = 1,
    ENOENT = 2,
    ESRCH = 3,
    EINTR = 4,
    EIO = 5,
    ENXIO = 6,
    E2BIG = 7,
    ENOEXEC = 8,
    EBADF = 9,
    ECHILD = 10,
    EAGAIN = 11,
    ENOMEM = 12,
    EACCES = 13,
    EFAULT = 14,
    EBUSY = 16,
    EEXIST = 17,
    EXDEV = 18,
    ENODEV = 19,
    ENOTDIR = 20,
    EISDIR = 21,
    EINVAL = 22,
    ENFILE = 23,
    EMFILE = 24,
    ENOTTY = 25,
    ETXTBSY = 26,
    EFBIG = 27,
    ENOSPC = 28,
    ESPIPE = 29,
    EROFS = 30,
    EMLINK = 31,
    EPIPE = 32,
    ERANGE = 34,
    ENAMETOOLONG = 36,
    ENOSYS = 38,
    ENOTEMPTY = 39,
    ELOOP = 40,
    ENOTSUP = 95,
}

impl Errno {
    /// The value to place in `rax` on syscall return.
    pub const fn as_ret(self) -> i64 {
        -(self as i32 as i64)
    }

    /// Map a Win32 error code (`GetLastError`) to the closest errno.
    ///
    /// The mapping is deliberately small and conservative: an unmapped code
    /// becomes `EIO` rather than a plausible-looking guess, so that a wrong
    /// translation shows up as an obvious failure instead of a subtle one.
    pub const fn from_win32(code: u32) -> Self {
        match code {
            0 => Self::EIO,            // caller should not be here on success
            2 | 3 => Self::ENOENT,     // FILE_NOT_FOUND, PATH_NOT_FOUND
            4 => Self::EMFILE,         // TOO_MANY_OPEN_FILES
            5 => Self::EACCES,         // ACCESS_DENIED
            6 => Self::EBADF,          // INVALID_HANDLE
            8 | 14 => Self::ENOMEM,    // NOT_ENOUGH_MEMORY, OUTOFMEMORY
            15 => Self::ENODEV,        // INVALID_DRIVE
            17 => Self::EXDEV,         // NOT_SAME_DEVICE
            19 => Self::EROFS,         // WRITE_PROTECT
            21 => Self::EAGAIN,        // NOT_READY
            32 | 33 => Self::EACCES,   // SHARING_VIOLATION, LOCK_VIOLATION
            38 => Self::EIO,           // HANDLE_EOF
            50 => Self::ENOTSUP,       // NOT_SUPPORTED
            80 => Self::EEXIST,        // FILE_EXISTS
            87 => Self::EINVAL,        // INVALID_PARAMETER
            109 => Self::EPIPE,        // BROKEN_PIPE
            112 => Self::ENOSPC,       // DISK_FULL
            123 => Self::EINVAL,       // INVALID_NAME
            145 => Self::ENOTEMPTY,    // DIR_NOT_EMPTY
            183 => Self::EEXIST,       // ALREADY_EXISTS
            206 => Self::ENAMETOOLONG, // FILENAME_EXCED_RANGE
            232 | 233 => Self::EPIPE,  // NO_DATA, PIPE_NOT_CONNECTED
            1920 => Self::EACCES,      // CANT_ACCESS_FILE
            _ => Self::EIO,
        }
    }

    pub fn from_io(e: &std::io::Error) -> Self {
        use std::io::ErrorKind as K;
        match e.kind() {
            K::NotFound => Self::ENOENT,
            K::PermissionDenied => Self::EACCES,
            K::AlreadyExists => Self::EEXIST,
            K::InvalidInput | K::InvalidData => Self::EINVAL,
            K::BrokenPipe => Self::EPIPE,
            K::WouldBlock => Self::EAGAIN,
            K::Interrupted => Self::EINTR,
            K::UnexpectedEof => Self::EIO,
            _ => Self::EIO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_returns_are_negative() {
        assert_eq!(Errno::ENOENT.as_ret(), -2);
        assert_eq!(Errno::ENOSYS.as_ret(), -38);
        assert_eq!(Errno::ELOOP.as_ret(), -40);
    }

    #[test]
    fn win32_maps_the_common_file_errors() {
        assert_eq!(Errno::from_win32(2), Errno::ENOENT);
        assert_eq!(Errno::from_win32(3), Errno::ENOENT);
        assert_eq!(Errno::from_win32(5), Errno::EACCES);
        assert_eq!(Errno::from_win32(183), Errno::EEXIST);
    }

    #[test]
    fn unmapped_win32_is_eio_not_a_guess() {
        assert_eq!(Errno::from_win32(0xDEAD), Errno::EIO);
    }

    #[test]
    fn not_implemented_is_enosys() {
        let e = Error::NotImplemented {
            what: "clone(2)",
            milestone: "M5",
        };
        assert_eq!(e.to_errno(), Errno::ENOSYS);
    }
}
