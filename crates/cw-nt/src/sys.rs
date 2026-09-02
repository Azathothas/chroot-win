//! The raw Win32 and NT entry points, and nothing else.
//!
//! `ntdll`'s object-manager calls are resolved at runtime with
//! `GetProcAddress` rather than imported. That removes the need for
//! `ntdll.lib` (which only ships in the WDK), keeps the tool linkable with a
//! stock toolchain, and matches how every other consumer of these unexported-
//! by-header routines does it.
//!
//! This module is Windows-only. Callers should use the safe wrappers in
//! `crate::devmap`, `crate::fs` and `crate::probe`.

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::ptr;
use std::sync::OnceLock;

use crate::types::*;

pub type BOOL = i32;
pub type DWORD = u32;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
pub const INVALID_FILE_ATTRIBUTES: DWORD = u32::MAX;
pub const WAIT_OBJECT_0: DWORD = 0;

// --- Process creation ------------------------------------------------------

pub const CREATE_SUSPENDED: DWORD = 0x0000_0004;
pub const CREATE_NEW_CONSOLE: DWORD = 0x0000_0010;
pub const CREATE_NEW_PROCESS_GROUP: DWORD = 0x0000_0200;
pub const CREATE_UNICODE_ENVIRONMENT: DWORD = 0x0000_0400;
pub const CREATE_DEFAULT_ERROR_MODE: DWORD = 0x0400_0000;
pub const EXTENDED_STARTUPINFO_PRESENT: DWORD = 0x0008_0000;

pub const SEM_FAILCRITICALERRORS: DWORD = 0x0001;
pub const SEM_NOOPENFILEERRORBOX: DWORD = 0x8000;

pub const DUPLICATE_CLOSE_SOURCE: DWORD = 0x0000_0001;
pub const DUPLICATE_SAME_ACCESS: DWORD = 0x0000_0002;

pub const READ_CONTROL: ACCESS_MASK = 0x0002_0000;

// --- File access -----------------------------------------------------------

pub const GENERIC_READ: DWORD = 0x8000_0000;
pub const GENERIC_WRITE: DWORD = 0x4000_0000;
pub const FILE_SHARE_READ: DWORD = 0x0000_0001;
pub const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
pub const FILE_SHARE_DELETE: DWORD = 0x0000_0004;
pub const OPEN_EXISTING: DWORD = 3;
pub const CREATE_ALWAYS: DWORD = 2;
pub const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x0200_0000;
pub const FILE_FLAG_OPEN_REPARSE_POINT: DWORD = 0x0020_0000;
pub const FILE_FLAG_POSIX_SEMANTICS: DWORD = 0x0100_0000;
pub const FILE_WRITE_ATTRIBUTES: DWORD = 0x0100;
pub const FILE_READ_ATTRIBUTES: DWORD = 0x0080;
pub const FILE_READ_EA: DWORD = 0x0008;
pub const FILE_WRITE_EA: DWORD = 0x0010;
pub const FILE_NON_DIRECTORY_FILE: DWORD = 0x0000_0040;

pub const FSCTL_SET_REPARSE_POINT: DWORD = 0x0009_00A4;
pub const FSCTL_GET_REPARSE_POINT: DWORD = 0x0009_00A8;

/// `PF_RDWRFSGSBASE_AVAILABLE` — whether usermode may execute `rdfsbase` /
/// `wrfsbase`. The ELF backend needs this to give a guest task its Linux TLS
/// pointer; see PROTOTYPE.md §6.5.
pub const PF_RDWRFSGSBASE_AVAILABLE: DWORD = 22;

#[repr(C)]
pub struct STARTUPINFOW {
    pub cb: DWORD,
    pub lpReserved: *mut u16,
    pub lpDesktop: *mut u16,
    pub lpTitle: *mut u16,
    pub dwX: DWORD,
    pub dwY: DWORD,
    pub dwXSize: DWORD,
    pub dwYSize: DWORD,
    pub dwXCountChars: DWORD,
    pub dwYCountChars: DWORD,
    pub dwFillAttribute: DWORD,
    pub dwFlags: DWORD,
    pub wShowWindow: u16,
    pub cbReserved2: u16,
    pub lpReserved2: *mut u8,
    pub hStdInput: HANDLE,
    pub hStdOutput: HANDLE,
    pub hStdError: HANDLE,
}

impl Default for STARTUPINFOW {
    fn default() -> Self {
        // SAFETY: STARTUPINFOW is a plain-old-data struct with no niche types;
        // an all-zero value is the documented "no options" form, and `cb` is
        // set to the real size immediately after.
        let mut si: Self = unsafe { core::mem::zeroed() };
        si.cb = core::mem::size_of::<Self>() as DWORD;
        si
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROCESS_INFORMATION {
    pub hProcess: HANDLE,
    pub hThread: HANDLE,
    pub dwProcessId: DWORD,
    pub dwThreadId: DWORD,
}

impl Default for PROCESS_INFORMATION {
    fn default() -> Self {
        Self {
            hProcess: ptr::null_mut(),
            hThread: ptr::null_mut(),
            dwProcessId: 0,
            dwThreadId: 0,
        }
    }
}

#[repr(C)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: DWORD,
    pub lpSecurityDescriptor: *mut c_void,
    pub bInheritHandle: BOOL,
}

impl SECURITY_ATTRIBUTES {
    pub fn inheritable() -> Self {
        Self {
            nLength: core::mem::size_of::<Self>() as DWORD,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetLastError() -> DWORD;
    pub fn SetLastError(code: DWORD);
    pub fn CloseHandle(h: HANDLE) -> BOOL;
    pub fn GetModuleHandleW(name: *const u16) -> HANDLE;
    pub fn GetProcAddress(module: HANDLE, name: *const u8) -> *mut c_void;
    pub fn LoadLibraryW(name: *const u16) -> HANDLE;
    pub fn FreeLibrary(module: HANDLE) -> BOOL;
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn GetCurrentProcessId() -> DWORD;
    pub fn GetLogicalDrives() -> DWORD;
    pub fn QueryDosDeviceW(device: *const u16, target: *mut u16, max: DWORD) -> DWORD;
    pub fn GetFileAttributesW(path: *const u16) -> DWORD;
    pub fn GetFullPathNameW(
        path: *const u16,
        len: DWORD,
        buf: *mut u16,
        part: *mut *mut u16,
    ) -> DWORD;
    pub fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, size: DWORD) -> DWORD;
    pub fn SetErrorMode(mode: DWORD) -> DWORD;
    pub fn IsProcessorFeaturePresent(feature: DWORD) -> BOOL;
    pub fn DuplicateHandle(
        src_proc: HANDLE,
        src: HANDLE,
        dst_proc: HANDLE,
        dst: *mut HANDLE,
        access: ACCESS_MASK,
        inherit: BOOL,
        options: DWORD,
    ) -> BOOL;
    pub fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attrs: *const SECURITY_ATTRIBUTES,
        thread_attrs: *const SECURITY_ATTRIBUTES,
        inherit_handles: BOOL,
        flags: DWORD,
        environment: *mut c_void,
        cwd: *const u16,
        startup: *const STARTUPINFOW,
        info: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    pub fn ResumeThread(thread: HANDLE) -> DWORD;
    pub fn TerminateProcess(process: HANDLE, code: u32) -> BOOL;
    pub fn WaitForSingleObject(h: HANDLE, ms: DWORD) -> DWORD;
    pub fn GetExitCodeProcess(process: HANDLE, code: *mut DWORD) -> BOOL;
    pub fn CreateFileW(
        path: *const u16,
        access: DWORD,
        share: DWORD,
        security: *const SECURITY_ATTRIBUTES,
        disposition: DWORD,
        flags: DWORD,
        template: HANDLE,
    ) -> HANDLE;
    pub fn WriteFile(
        file: HANDLE,
        buffer: *const c_void,
        bytes_to_write: DWORD,
        bytes_written: *mut DWORD,
        overlapped: *mut c_void,
    ) -> BOOL;
    pub fn DeviceIoControl(
        h: HANDLE,
        code: DWORD,
        in_buf: *const c_void,
        in_len: DWORD,
        out_buf: *mut c_void,
        out_len: DWORD,
        returned: *mut DWORD,
        overlapped: *mut c_void,
    ) -> BOOL;
}

// --- ntdll, resolved at runtime --------------------------------------------

pub type PfnNtCreateDirectoryObject =
    unsafe extern "system" fn(*mut HANDLE, ACCESS_MASK, *const OBJECT_ATTRIBUTES) -> NTSTATUS;
pub type PfnNtCreateSymbolicLinkObject = unsafe extern "system" fn(
    *mut HANDLE,
    ACCESS_MASK,
    *const OBJECT_ATTRIBUTES,
    *const UNICODE_STRING,
) -> NTSTATUS;
pub type PfnNtSetInformationProcess =
    unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> NTSTATUS;
pub type PfnNtQueryInformationProcess =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> NTSTATUS;
pub type PfnNtOpenFile = unsafe extern "system" fn(
    *mut HANDLE,
    ACCESS_MASK,
    *const OBJECT_ATTRIBUTES,
    *mut IO_STATUS_BLOCK,
    u32,
    u32,
) -> NTSTATUS;
pub type PfnNtSetInformationFile =
    unsafe extern "system" fn(HANDLE, *mut IO_STATUS_BLOCK, *const c_void, u32, u32) -> NTSTATUS;
pub type PfnNtSetEaFile =
    unsafe extern "system" fn(HANDLE, *mut IO_STATUS_BLOCK, *const c_void, u32) -> NTSTATUS;
pub type PfnNtQueryEaFile = unsafe extern "system" fn(
    HANDLE,
    *mut IO_STATUS_BLOCK,
    *mut c_void,
    u32,
    u8, // ReturnSingleEntry
    *const c_void,
    u32,
    *const u32,
    u8, // RestartScan
) -> NTSTATUS;
pub type PfnNtQueueApcThread = unsafe extern "system" fn(
    HANDLE,
    *const c_void,
    *const c_void,
    *const c_void,
    *const c_void,
) -> NTSTATUS;
pub type PfnRtlNtStatusToDosError = unsafe extern "system" fn(NTSTATUS) -> u32;

/// Every ntdll routine we use, resolved once.
///
/// A missing export is fatal and reported by name, because the alternative —
/// silently skipping the device map — would run an *unjailed* process.
pub struct Ntdll {
    pub NtCreateDirectoryObject: PfnNtCreateDirectoryObject,
    pub NtCreateSymbolicLinkObject: PfnNtCreateSymbolicLinkObject,
    pub NtSetInformationProcess: PfnNtSetInformationProcess,
    pub NtQueryInformationProcess: PfnNtQueryInformationProcess,
    pub NtOpenFile: PfnNtOpenFile,
    pub NtSetInformationFile: PfnNtSetInformationFile,
    pub NtSetEaFile: PfnNtSetEaFile,
    pub NtQueryEaFile: PfnNtQueryEaFile,
    pub NtQueueApcThread: PfnNtQueueApcThread,
    pub RtlNtStatusToDosError: PfnRtlNtStatusToDosError,
}

// SAFETY: the fields are function pointers into ntdll, which is mapped for the
// lifetime of the process and never unloaded.
unsafe impl Send for Ntdll {}
unsafe impl Sync for Ntdll {}

static NTDLL: OnceLock<core::result::Result<Ntdll, &'static str>> = OnceLock::new();

/// Resolve (once) and return the ntdll entry points.
pub fn ntdll() -> cw_core::Result<&'static Ntdll> {
    let slot = NTDLL.get_or_init(load_ntdll);
    match slot {
        Ok(n) => Ok(n),
        Err(name) => Err(cw_core::Error::host_detail(
            "GetProcAddress(ntdll)",
            0,
            format!("ntdll.dll does not export {name}"),
        )),
    }
}

#[allow(clippy::missing_transmute_annotations)]
fn load_ntdll() -> core::result::Result<Ntdll, &'static str> {
    // SAFETY: ntdll.dll is mapped into every Windows process before any user
    // code runs, so GetModuleHandleW cannot fail here. Each GetProcAddress
    // result is checked before being transmuted to its declared signature; the
    // signatures are the documented NT prototypes.
    unsafe {
        let name = crate::path::wide("ntdll.dll");
        let module = GetModuleHandleW(name.as_ptr());
        if module.is_null() {
            return Err("ntdll.dll");
        }
        macro_rules! sym {
            ($n:literal) => {{
                let p = GetProcAddress(module, concat!($n, "\0").as_ptr());
                if p.is_null() {
                    return Err($n);
                }
                core::mem::transmute(p)
            }};
        }
        Ok(Ntdll {
            NtCreateDirectoryObject: sym!("NtCreateDirectoryObject"),
            NtCreateSymbolicLinkObject: sym!("NtCreateSymbolicLinkObject"),
            NtSetInformationProcess: sym!("NtSetInformationProcess"),
            NtQueryInformationProcess: sym!("NtQueryInformationProcess"),
            NtOpenFile: sym!("NtOpenFile"),
            NtSetInformationFile: sym!("NtSetInformationFile"),
            NtSetEaFile: sym!("NtSetEaFile"),
            NtQueryEaFile: sym!("NtQueryEaFile"),
            NtQueueApcThread: sym!("NtQueueApcThread"),
            RtlNtStatusToDosError: sym!("RtlNtStatusToDosError"),
        })
    }
}

/// Turn an NTSTATUS into a `cw_core::Error`, converting to the Win32 code so
/// the message matches what the rest of the tool prints.
pub fn nt_error(call: &'static str, status: NTSTATUS) -> cw_core::Error {
    let win32 = match ntdll() {
        // SAFETY: RtlNtStatusToDosError is a pure mapping function with no
        // preconditions beyond a valid NTSTATUS, which any i32 is.
        Ok(nt) => unsafe { (nt.RtlNtStatusToDosError)(status) },
        Err(_) => status as u32,
    };
    cw_core::Error::host_detail(call, win32, format!("NTSTATUS 0x{:08x}", status as u32))
}

/// Turn the current `GetLastError` into a `cw_core::Error`.
pub fn last_error(call: &'static str) -> cw_core::Error {
    // SAFETY: GetLastError reads thread-local state and has no preconditions.
    cw_core::Error::host(call, unsafe { GetLastError() })
}
