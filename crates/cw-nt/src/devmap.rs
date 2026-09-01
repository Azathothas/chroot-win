//! The per-process device map: chroot-win's rooting primitive.
//!
//! A Win32 path like `C:\etc\hosts` is turned by ntdll into the NT path
//! `\??\C:\etc\hosts`. `\??` is *per process*: the object manager resolves it
//! against, in order, the process's **device map** directory, the logon
//! session's `\Sessions\0\DosDevices\<LUID>`, and finally the global
//! `\GLOBAL??`. Inside those directories `C:` is itself only a symbolic link to
//! a volume device.
//!
//! So: create a private object directory, fill it with `A:`…`Z:` symlinks that
//! all point at the jail's *device* path, and install it as a process's device
//! map. Every absolute path that process opens now lands inside the jail, with
//! no driver, no administrator rights, and no code injected into the target.
//! The kernel does the redirection.
//!
//! What this does **not** give you, and must be said plainly:
//!
//! * It is a **filesystem view, not a security boundary.** Entries can be
//!   added or overridden but never removed, so anything not shadowed still
//!   falls through to `\GLOBAL??`; and a hostile native process can install its
//!   own device map. Fine for running a cooperative userland, not a sandbox.
//! * **KnownDLLs escape it.** `ntdll.dll`, `kernel32.dll` and friends are
//!   mapped from the `\KnownDlls` section objects by absolute path, before any
//!   redirection applies. You cannot stage a second Windows inside the jail.
//!   (Irrelevant to the `elf` backend, whose guests load no Windows DLLs.)
//! * **It is not inherited.** A child process reverts to the session default,
//!   so a multi-process PE payload needs the propagator of PROTOTYPE.md §5.4.

use core::ffi::c_void;
use core::ptr;

use cw_core::{Error, Result};

use crate::handle::OwnedHandle;
use crate::path;
use crate::sys::{self, ntdll};
use crate::types::*;

/// A set of drive letters, as a bitmask where bit 0 is `A:`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriveMask(pub u32);

impl DriveMask {
    pub const NONE: Self = Self(0);

    /// Parse a letter list like `"cd"` (proot-ish `-f cd`).
    pub fn parse(letters: &str) -> Result<Self> {
        let mut mask = 0u32;
        for ch in letters.chars() {
            if !ch.is_ascii_alphabetic() {
                return Err(Error::BadBind(format!(
                    "{letters}: not a drive letter list"
                )));
            }
            mask |= 1 << (ch.to_ascii_lowercase() as u8 - b'a');
        }
        Ok(Self(mask))
    }

    pub const fn contains(self, index: u32) -> bool {
        index < 26 && (self.0 >> index) & 1 == 1
    }

    pub fn letters(self) -> impl Iterator<Item = char> {
        (0..26u32)
            .filter(move |i| self.contains(*i))
            .map(|i| (b'A' + i as u8) as char)
    }
}

/// A built, not-yet-applied jail.
///
/// Holds the object directory and every drive symlink open. The handles are
/// created inheritable so that, once a child has inherited them, the jail's
/// lifetime is tied to the child rather than to us — the CLI can exit without
/// tearing the jail down and without a babysitter thread.
pub struct DeviceMap {
    dir: OwnedHandle,
    links: Vec<OwnedHandle>,
    /// `\Device\HarddiskVolumeN\roots\alpine\` — what every symlink points at.
    jail_device: String,
    kept: DriveMask,
    redirected: DriveMask,
}

impl DeviceMap {
    /// Build a jail whose root is `jail_dir` (a Win32 drive-absolute path).
    ///
    /// Every present drive letter *not* in `keep` is redirected into the jail.
    /// Letters are shadowed rather than removed because the object manager has
    /// no way to remove a name — see the module docs.
    pub fn build(jail_dir: &str, keep: DriveMask) -> Result<Self> {
        let jail_dir = path::with_trailing_sep(jail_dir);
        let letter = path::drive_letter(&jail_dir).ok_or_else(|| {
            Error::BadRootfs(format!(
                "{jail_dir}: expected a path like C:\\roots\\alpine"
            ))
        })?;
        let device = query_dos_device(letter)?;
        let jail_device = path::device_path(&device, &jail_dir)?;

        let nt = ntdll()?;
        // SAFETY: `dir_name` outlives `oa`, which outlives the call.
        let dir = unsafe {
            let mut dir_name = path::wide_counted(&format!(
                "\\BaseNamedObjects\\ChrootDir{}",
                sys::GetCurrentProcessId()
            ));
            let mut us = UNICODE_STRING::from_slice(&mut dir_name);
            let oa = OBJECT_ATTRIBUTES::new(
                &mut us,
                OBJ_CASE_INSENSITIVE | OBJ_INHERIT,
                ptr::null_mut(),
            );
            let mut h: HANDLE = ptr::null_mut();
            let status = (nt.NtCreateDirectoryObject)(&mut h, DIRECTORY_ALL_ACCESS, &oa);
            if !nt_success(status) {
                return Err(sys::nt_error("NtCreateDirectoryObject", status));
            }
            OwnedHandle::from_raw(h)
        };

        // SAFETY: GetLogicalDrives takes no arguments and cannot fail.
        let present = unsafe { sys::GetLogicalDrives() };
        let mut links = Vec::new();
        let mut redirected = 0u32;
        for index in 0..26u32 {
            if (present >> index) & 1 == 0 || keep.contains(index) {
                continue;
            }
            links.push(point_drive_at(&dir, index, &jail_device)?);
            redirected |= 1 << index;
        }
        if redirected == 0 {
            return Err(Error::BadRootfs(
                "every drive letter was kept, so the jail would redirect nothing".into(),
            ));
        }

        Ok(Self {
            dir,
            links,
            jail_device,
            kept: keep,
            redirected: DriveMask(redirected),
        })
    }

    /// Install this device map on `process`.
    ///
    /// The process should be suspended: until this returns, it can still see
    /// the real filesystem. A caller that cannot apply the map **must**
    /// terminate the process rather than resume it — see
    /// `cw_exec::pe::spawn_jailed`, which does exactly that.
    ///
    /// # Safety
    ///
    /// `process` must be a live process handle with `PROCESS_SET_INFORMATION`
    /// access, and it must be safe for the caller to replace that process's
    /// device map.
    pub unsafe fn apply(&self, process: HANDLE) -> Result<()> {
        unsafe { apply_directory(process, self.dir.raw()) }
    }

    /// Hand the jail's handles to `process` and close ours.
    ///
    /// `CreateProcess` with `bInheritHandles` already duplicates inheritable
    /// handles, so this is only needed for the create-as-user paths, which
    /// launch via a service and cannot inherit.
    ///
    /// # Safety
    ///
    /// `process` must be a live process handle with `PROCESS_DUP_HANDLE`
    /// access. The caller must ensure the destination process cannot race with
    /// this transfer.
    pub unsafe fn transfer_handles_to(&mut self, process: HANDLE) -> Result<()> {
        // SAFETY: both handles are live; DUPLICATE_CLOSE_SOURCE closes ours,
        // which is why each OwnedHandle is leaked rather than dropped after.
        unsafe {
            for h in self.links.drain(..) {
                let mut dst: HANDLE = ptr::null_mut();
                let ok = sys::DuplicateHandle(
                    sys::GetCurrentProcess(),
                    h.into_raw(),
                    process,
                    &mut dst,
                    sys::READ_CONTROL,
                    1,
                    sys::DUPLICATE_CLOSE_SOURCE,
                );
                if ok == 0 {
                    return Err(sys::last_error("DuplicateHandle"));
                }
            }
        }
        Ok(())
    }

    /// A drive letter that is inside the jail, suitable as the child's initial
    /// current directory.
    ///
    /// `CreateProcess` validates the current directory *as the caller*, before
    /// the map is installed, so a redirected-but-unreadable letter (an empty
    /// optical drive) would fail the launch. Callers that get `None` should
    /// pass a null cwd and set it from inside the jail instead.
    pub fn start_drive(&self) -> Option<char> {
        self.redirected.letters().find(|letter| {
            let p = path::wide(&format!("{letter}:\\"));
            // SAFETY: `p` is a valid NUL-terminated wide string.
            unsafe { sys::GetFileAttributesW(p.as_ptr()) != sys::INVALID_FILE_ATTRIBUTES }
        })
    }

    pub fn raw_dir(&self) -> HANDLE {
        self.dir.raw()
    }

    pub fn jail_device_path(&self) -> &str {
        &self.jail_device
    }

    pub fn kept(&self) -> DriveMask {
        self.kept
    }

    pub fn redirected(&self) -> DriveMask {
        self.redirected
    }

    /// Restrict the jail directory's DACL so only the creating user, SYSTEM
    /// and Administrators may add objects to it.
    ///
    /// Without this, the object directory is created with a default DACL that
    /// lets other principals create names inside it — including a `C:` symlink
    /// of their choosing, which would redirect a running jail. Not yet built.
    ///
    /// Recipe: `CreateWellKnownSid` for `WinBuiltinAdministratorsSid`,
    /// `WinLocalSystemSid` and `WinWorldSid`; `SetEntriesInAclW` granting the
    /// first two `DIRECTORY_ALL_ACCESS` and Everyone only
    /// `DIRECTORY_QUERY | DIRECTORY_TRAVERSE | STANDARD_RIGHTS_READ`; then
    /// `SetSecurityInfo(dir, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, …)`.
    pub fn harden(&self) -> Result<()> {
        Err(Error::NotImplemented {
            what: "device map DACL hardening",
            milestone: "M1",
        })
    }
}

/// Install `directory` as `process`'s DOS device map.
///
/// The directory handle must be valid in the handle table Windows consults
/// for the call. For a remote child this means it must have inherited or been
/// duplicated into that child before this function is called.
///
/// # Safety
///
/// `process` must be a live process handle with `PROCESS_SET_INFORMATION`
/// access. `directory` must be a live object-directory handle in the handle
/// table Windows consults for this call.
pub unsafe fn apply_directory(process: HANDLE, directory: HANDLE) -> Result<()> {
    let nt = ntdll()?;
    let info = PROCESS_DEVICEMAP_INFORMATION_SET {
        DirectoryHandle: directory,
    };
    // SAFETY: `process` has PROCESS_SET_INFORMATION and `directory` names an
    // object directory with DIRECTORY_TRAVERSE access. The set form takes a
    // bare HANDLE, so its length is sizeof(HANDLE), not the query union size.
    let status = unsafe {
        (nt.NtSetInformationProcess)(
            process,
            PROCESS_DEVICE_MAP,
            &info as *const _ as *const c_void,
            core::mem::size_of::<PROCESS_DEVICEMAP_INFORMATION_SET>() as u32,
        )
    };
    if !nt_success(status) {
        return Err(sys::nt_error(
            "NtSetInformationProcess(ProcessDeviceMap)",
            status,
        ));
    }
    Ok(())
}

fn point_drive_at(dir: &OwnedHandle, index: u32, target: &str) -> Result<OwnedHandle> {
    let nt = ntdll()?;
    // SAFETY: `name`/`target_buf` outlive `oa` and `target_us`, which outlive
    // the call. The symlink is created relative to `dir` via RootDirectory.
    unsafe {
        let mut name = path::wide_counted(&format!("{}:", (b'A' + index as u8) as char));
        let mut us = UNICODE_STRING::from_slice(&mut name);
        let oa = OBJECT_ATTRIBUTES::new(&mut us, OBJ_CASE_INSENSITIVE | OBJ_INHERIT, dir.raw());
        let mut target_buf = path::wide_counted(target);
        let target_us = UNICODE_STRING::from_slice(&mut target_buf);
        let mut h: HANDLE = ptr::null_mut();
        let status = (nt.NtCreateSymbolicLinkObject)(&mut h, 0, &oa, &target_us);
        if !nt_success(status) {
            return Err(sys::nt_error("NtCreateSymbolicLinkObject", status));
        }
        Ok(OwnedHandle::from_raw(h))
    }
}

/// Ask the object manager what `X:` currently points at.
pub fn query_dos_device(letter: char) -> Result<String> {
    let spec = path::wide(&path::drive_spec(letter));
    let mut buf = vec![0u16; 1024];
    // SAFETY: `spec` is NUL-terminated; `buf` is writable for its full length.
    let len = unsafe { sys::QueryDosDeviceW(spec.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return Err(sys::last_error("QueryDosDeviceW"));
    }
    Ok(path::from_wide(&buf))
}

/// Read back a process's device map. Used by `chroot-win probe` to prove the
/// jail actually took effect.
///
/// # Safety
///
/// `process` must be a live process handle with `PROCESS_QUERY_INFORMATION`
/// access.
pub unsafe fn query_device_map(process: HANDLE) -> Result<u32> {
    let nt = ntdll()?;
    let mut info = PROCESS_DEVICEMAP_INFORMATION_QUERY::default();
    let mut returned = 0u32;
    // SAFETY: the query form writes the DriveMap/DriveType union arm, which is
    // exactly what `info` is; the length matches.
    let status = unsafe {
        (nt.NtQueryInformationProcess)(
            process,
            PROCESS_DEVICE_MAP,
            &mut info as *mut _ as *mut c_void,
            core::mem::size_of::<PROCESS_DEVICEMAP_INFORMATION_QUERY>() as u32,
            &mut returned,
        )
    };
    if !nt_success(status) {
        return Err(sys::nt_error(
            "NtQueryInformationProcess(ProcessDeviceMap)",
            status,
        ));
    }
    Ok(info.DriveMap)
}

/// Ask Windows whether LUID device maps are enabled. `chroot-win probe`
/// records this because it is relevant to the object manager's choice of DOS
/// device namespace while resolving `\\??\\X:` paths.
///
/// # Safety
///
/// `process` must be a live process handle with `PROCESS_QUERY_INFORMATION`
/// access.
pub unsafe fn luid_device_maps_enabled(process: HANDLE) -> Result<bool> {
    let nt = ntdll()?;
    let mut enabled = 0u32;
    let mut returned = 0u32;
    // SAFETY: class 28 writes one ULONG and `enabled` has exactly that size.
    let status = unsafe {
        (nt.NtQueryInformationProcess)(
            process,
            PROCESS_LUID_DEVICE_MAPS_ENABLED,
            &mut enabled as *mut _ as *mut c_void,
            core::mem::size_of::<u32>() as u32,
            &mut returned,
        )
    };
    if !nt_success(status) {
        return Err(sys::nt_error(
            "NtQueryInformationProcess(ProcessLUIDDeviceMapsEnabled)",
            status,
        ));
    }
    Ok(enabled != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_mask_parses_letter_lists() {
        let m = DriveMask::parse("cd").unwrap();
        assert!(m.contains(2)); // C
        assert!(m.contains(3)); // D
        assert!(!m.contains(0));
        assert_eq!(m.letters().collect::<Vec<_>>(), vec!['C', 'D']);
    }

    #[test]
    fn drive_mask_is_case_insensitive() {
        assert_eq!(
            DriveMask::parse("CD").unwrap(),
            DriveMask::parse("cd").unwrap()
        );
    }

    #[test]
    fn drive_mask_rejects_non_letters() {
        assert!(DriveMask::parse("c1").is_err());
        assert!(DriveMask::parse("c:").is_err());
    }

    #[test]
    fn empty_mask_keeps_nothing() {
        assert_eq!(DriveMask::parse("").unwrap(), DriveMask::NONE);
        assert_eq!(DriveMask::NONE.letters().count(), 0);
    }
}
