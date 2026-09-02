//! File-level NT operations the rootfs extractor needs: per-directory case
//! sensitivity, extended attributes, and reparse points.

use core::ffi::c_void;
use core::ptr;

use cw_core::{Error, Result};

use crate::handle::OwnedHandle;
use crate::path;
use crate::sys::{self, ntdll};
use crate::types::*;

/// Open a path for the metadata operations below.
///
/// Always uses the extended (`\\?\`) form, and always opens reparse points
/// themselves rather than following them — an extractor that followed a
/// half-built rootfs's symlinks would write through them to the host.
pub fn open_for_meta(path: &str, write: bool) -> Result<OwnedHandle> {
    let access = if write {
        sys::FILE_READ_ATTRIBUTES
            | sys::FILE_WRITE_ATTRIBUTES
            | sys::FILE_READ_EA
            | sys::FILE_WRITE_EA
            | sys::GENERIC_WRITE
    } else {
        sys::FILE_READ_ATTRIBUTES | sys::FILE_READ_EA | sys::GENERIC_READ
    };
    let wide = path::wide(&path::to_extended(path)?);
    // SAFETY: `wide` is a valid NUL-terminated wide string; a null security
    // descriptor and template handle are the documented defaults.
    let h = unsafe {
        sys::CreateFileW(
            wide.as_ptr(),
            access,
            sys::FILE_SHARE_READ | sys::FILE_SHARE_WRITE | sys::FILE_SHARE_DELETE,
            ptr::null(),
            sys::OPEN_EXISTING,
            // BACKUP_SEMANTICS is what lets a directory be opened at all.
            sys::FILE_FLAG_BACKUP_SEMANTICS | sys::FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    // SAFETY: we own the returned handle.
    let h = unsafe { OwnedHandle::from_raw(h) };
    if !h.is_valid() {
        return Err(sys::last_error("CreateFileW"));
    }
    Ok(h)
}

/// Mark a directory case-sensitive, so it can hold both `Makefile` and
/// `makefile`.
///
/// This is **not inherited**: it must be set on every directory as the rootfs
/// is extracted, before the second name that differs only in case is created.
/// It also requires the NTFS per-directory case-sensitivity feature to be
/// enabled on the machine (it is wherever WSL has been installed).
pub fn set_case_sensitive(dir: &str, enabled: bool) -> Result<()> {
    let h = open_for_meta(dir, true)?;
    let nt = ntdll()?;
    let info = FILE_CASE_SENSITIVE_INFORMATION {
        Flags: if enabled {
            FILE_CS_FLAG_CASE_SENSITIVE_DIR
        } else {
            0
        },
    };
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `h` is a live directory handle opened with FILE_WRITE_ATTRIBUTES;
    // the buffer matches FileCaseSensitiveInformation's documented shape.
    let status = unsafe {
        (nt.NtSetInformationFile)(
            h.raw(),
            &mut iosb,
            &info as *const _ as *const c_void,
            core::mem::size_of::<FILE_CASE_SENSITIVE_INFORMATION>() as u32,
            FILE_CASE_SENSITIVE_INFORMATION,
        )
    };
    if !nt_success(status) {
        return Err(sys::nt_error(
            "NtSetInformationFile(FileCaseSensitiveInformation)",
            status,
        ));
    }
    Ok(())
}

/// Write extended attributes onto an open file.
pub fn set_eas(file: &OwnedHandle, entries: &[(&str, Vec<u8>)]) -> Result<()> {
    let buf = crate::ea::encode(entries)?;
    if buf.is_empty() {
        return Ok(());
    }
    let nt = ntdll()?;
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `buf` is a well-formed FILE_FULL_EA_INFORMATION chain (built and
    // unit-tested in crate::ea) and outlives the call.
    let status = unsafe {
        (nt.NtSetEaFile)(
            file.raw(),
            &mut iosb,
            buf.as_ptr() as *const c_void,
            buf.len() as u32,
        )
    };
    if !nt_success(status) {
        return Err(sys::nt_error("NtSetEaFile", status));
    }
    Ok(())
}

/// Read every extended attribute from an open file.
pub fn get_eas(file: &OwnedHandle) -> Result<Vec<(String, Vec<u8>)>> {
    let nt = ntdll()?;
    let mut buf = vec![0u8; 4096];
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `buf` is writable for its full length; passing null for the
    // EaList queries all attributes, and RestartScan=1 starts from the first.
    let status = unsafe {
        (nt.NtQueryEaFile)(
            file.raw(),
            &mut iosb,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            0,
            ptr::null(),
            0,
            ptr::null(),
            1,
        )
    };
    if !nt_success(status) {
        // A file with no EAs reports STATUS_NO_EAS_ON_FILE (0xC0000052), which
        // is an answer, not a failure.
        if status as u32 == 0xC000_0052 {
            return Ok(Vec::new());
        }
        return Err(sys::nt_error("NtQueryEaFile", status));
    }
    crate::ea::decode(&buf)
}

/// Stamp a reparse point onto an open file (`FSCTL_SET_REPARSE_POINT`).
pub fn set_reparse_point(file: &OwnedHandle, buffer: &[u8]) -> Result<()> {
    let mut returned = 0u32;
    // SAFETY: `buffer` is a well-formed REPARSE_DATA_BUFFER (built in
    // crate::reparse) and outlives the call; FSCTL_SET_REPARSE_POINT writes
    // nothing back, so a null output buffer is correct.
    let ok = unsafe {
        sys::DeviceIoControl(
            file.raw(),
            sys::FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr() as *const c_void,
            buffer.len() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(sys::last_error("DeviceIoControl(FSCTL_SET_REPARSE_POINT)"));
    }
    Ok(())
}

/// Read a file's reparse point (`FSCTL_GET_REPARSE_POINT`), or `None` if it has
/// none.
pub fn get_reparse_point(file: &OwnedHandle) -> Result<Option<Vec<u8>>> {
    let mut buf = vec![0u8; crate::reparse::MAX_REPARSE_DATA];
    let mut returned = 0u32;
    // SAFETY: `buf` is writable for its full length, which is the documented
    // maximum size of a reparse buffer.
    let ok = unsafe {
        sys::DeviceIoControl(
            file.raw(),
            sys::FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // ERROR_NOT_A_REPARSE_POINT
        // SAFETY: reads thread-local error state.
        if unsafe { sys::GetLastError() } == 4390 {
            return Ok(None);
        }
        return Err(sys::last_error("DeviceIoControl(FSCTL_GET_REPARSE_POINT)"));
    }
    buf.truncate(returned as usize);
    Ok(Some(buf))
}

/// Read a guest symlink's target, for `cw_core::LinkReader`.
///
/// Returns `None` for anything that is not an LX symlink, including files that
/// do not exist — resolution continues past a missing component so that
/// `O_CREAT` still produces a usable host path.
pub fn read_lx_symlink(path: &str) -> Result<Option<Vec<u8>>> {
    let file = match open_for_meta(path, false) {
        Ok(f) => f,
        Err(Error::Host { code: 2 | 3, .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    match get_reparse_point(&file)? {
        Some(buf) => crate::reparse::read_lx_symlink_target(&buf),
        None => Ok(None),
    }
}

/// Read a guest LX symlink and reject every other reparse-point type.
///
/// The ELF filesystem adapter must never let a host junction or native Windows
/// symlink bypass guest-rooted component resolution. Rootfs links use the LX
/// tag; unsupported host reparse points fail closed instead of being followed
/// later by `File::open`.
pub fn read_guest_symlink(path: &str) -> Result<Option<Vec<u8>>> {
    let file = match open_for_meta(path, false) {
        Ok(file) => file,
        Err(Error::Host {
            code: 2 | 3 | 5, ..
        }) => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(buffer) = get_reparse_point(&file)? else {
        return Ok(None);
    };
    match crate::reparse::read_lx_symlink_target(&buffer)? {
        Some(target) => Ok(Some(target)),
        None => Err(Error::BadGuestPath(format!(
            "unsupported host reparse point at {path}"
        ))),
    }
}
