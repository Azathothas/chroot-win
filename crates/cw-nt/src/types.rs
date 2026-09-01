//! NT types and constants that are not in any public SDK header.
//!
//! Re-derived from the documented behaviour of the object manager and from the
//! prior art in `reference_attachments/airesoft-chroot/src/undeclared.h`
//! (techniques, not code — see PROTOTYPE.md "Licensing").

#![allow(non_snake_case, non_camel_case_types)]

pub type NTSTATUS = i32;
pub type HANDLE = *mut core::ffi::c_void;
pub type ACCESS_MASK = u32;

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_OBJECT_NAME_COLLISION: NTSTATUS = 0xC000_0035u32 as i32;
pub const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BBu32 as i32;

pub const fn nt_success(s: NTSTATUS) -> bool {
    s >= 0
}

/// `OBJECT_ATTRIBUTES::Attributes` flags.
pub const OBJ_INHERIT: u32 = 0x0000_0002;
pub const OBJ_PERMANENT: u32 = 0x0000_0010;
pub const OBJ_EXCLUSIVE: u32 = 0x0000_0020;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
pub const OBJ_OPENIF: u32 = 0x0000_0080;

pub const STANDARD_RIGHTS_REQUIRED: ACCESS_MASK = 0x000F_0000;
pub const STANDARD_RIGHTS_READ: ACCESS_MASK = 0x0002_0000;
pub const SYNCHRONIZE: ACCESS_MASK = 0x0010_0000;

pub const DIRECTORY_QUERY: ACCESS_MASK = 0x0001;
pub const DIRECTORY_TRAVERSE: ACCESS_MASK = 0x0002;
pub const DIRECTORY_CREATE_OBJECT: ACCESS_MASK = 0x0004;
pub const DIRECTORY_CREATE_SUBDIRECTORY: ACCESS_MASK = 0x0008;
pub const DIRECTORY_ALL_ACCESS: ACCESS_MASK = STANDARD_RIGHTS_REQUIRED | 0xF;

pub const SYMBOLIC_LINK_QUERY: ACCESS_MASK = 0x0001;
pub const SYMBOLIC_LINK_ALL_ACCESS: ACCESS_MASK = STANDARD_RIGHTS_REQUIRED | 0x1;

/// `PROCESSINFOCLASS::ProcessDeviceMap`.
///
/// The whole Tier-0 chroot rests on this number. It has been 23 since NT 4 and
/// is asserted by `cw_nt::probe`.
pub const PROCESS_DEVICE_MAP: u32 = 23;

/// `PROCESSINFOCLASS::ProcessLUIDDeviceMapsEnabled`.
///
/// The query payload is one `ULONG`: non-zero means Windows resolves DOS
/// devices through the logon session's LUID map before the global map.
pub const PROCESS_LUID_DEVICE_MAPS_ENABLED: u32 = 28;

/// `PROCESSINFOCLASS::ProcessInstrumentationCallback`. Used only as the
/// escaped-syscall safety net described in PROTOTYPE.md §6.4.
pub const PROCESS_INSTRUMENTATION_CALLBACK: u32 = 40;

/// `FILE_INFORMATION_CLASS::FileCaseSensitiveInformation`.
pub const FILE_CASE_SENSITIVE_INFORMATION: u32 = 71;

/// `FILE_CS_FLAG_CASE_SENSITIVE_DIR`
pub const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x0000_0001;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UNICODE_STRING {
    /// Length in **bytes**, not characters, and not including a NUL.
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u16,
}

impl Default for UNICODE_STRING {
    fn default() -> Self {
        Self {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        }
    }
}

impl UNICODE_STRING {
    /// Borrow a UTF-16 buffer. The buffer must outlive the `UNICODE_STRING`,
    /// and must not be NUL-terminated within `len` (counted strings do not need
    /// a terminator).
    ///
    /// # Panics
    /// If the buffer is longer than `u16::MAX / 2` characters.
    pub fn from_slice(s: &mut [u16]) -> Self {
        let bytes = core::mem::size_of_val(s);
        assert!(
            bytes <= u16::MAX as usize,
            "UNICODE_STRING longer than 64 KiB"
        );
        Self {
            Length: bytes as u16,
            MaximumLength: bytes as u16,
            Buffer: s.as_mut_ptr(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OBJECT_ATTRIBUTES {
    pub Length: u32,
    pub RootDirectory: HANDLE,
    pub ObjectName: *mut UNICODE_STRING,
    pub Attributes: u32,
    pub SecurityDescriptor: *mut core::ffi::c_void,
    pub SecurityQualityOfService: *mut core::ffi::c_void,
}

impl OBJECT_ATTRIBUTES {
    pub fn new(name: *mut UNICODE_STRING, attrs: u32, root: HANDLE) -> Self {
        Self {
            Length: core::mem::size_of::<Self>() as u32,
            RootDirectory: root,
            ObjectName: name,
            Attributes: attrs,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct IO_STATUS_BLOCK {
    pub Status: NTSTATUS,
    pub Information: usize,
}

/// The `Set` arm of `PROCESS_DEVICEMAP_INFORMATION`.
///
/// Note the size passed to `NtSetInformationProcess` is `sizeof(HANDLE)` — the
/// set path takes a bare directory handle, not the full union. The query path
/// takes the larger `Query` arm, which is why the two are separate types here
/// instead of a Rust `union` whose size would be wrong for the set call.
#[repr(C)]
pub struct PROCESS_DEVICEMAP_INFORMATION_SET {
    pub DirectoryHandle: HANDLE,
}

#[repr(C)]
#[derive(Default)]
pub struct PROCESS_DEVICEMAP_INFORMATION_QUERY {
    /// Bit `n` set means drive letter `A + n` exists in the map.
    pub DriveMap: u32,
    pub DriveType: [u8; 32],
}

/// `FILE_CASE_SENSITIVE_INFORMATION`
#[repr(C)]
pub struct FILE_CASE_SENSITIVE_INFORMATION {
    pub Flags: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_device_map_class_is_23() {
        // Changing this silently would turn every chroot into a no-op or a
        // wild write. `chroot-win probe` re-checks it against a live kernel.
        assert_eq!(PROCESS_DEVICE_MAP, 23);
    }

    #[test]
    fn process_luid_device_maps_enabled_class_is_28() {
        assert_eq!(PROCESS_LUID_DEVICE_MAPS_ENABLED, 28);
        assert_eq!(core::mem::size_of::<u32>(), 4);
    }

    #[test]
    fn nt_success_matches_the_sign_rule() {
        assert!(nt_success(STATUS_SUCCESS));
        assert!(!nt_success(STATUS_OBJECT_NAME_COLLISION));
        assert!(!nt_success(STATUS_NOT_SUPPORTED));
    }

    #[test]
    fn object_attributes_length_is_self_describing() {
        let oa = OBJECT_ATTRIBUTES::new(core::ptr::null_mut(), 0, core::ptr::null_mut());
        assert_eq!(
            oa.Length as usize,
            core::mem::size_of::<OBJECT_ATTRIBUTES>()
        );
    }

    #[test]
    fn unicode_string_length_is_in_bytes() {
        let mut buf: Vec<u16> = "C:".encode_utf16().collect();
        let us = UNICODE_STRING::from_slice(&mut buf);
        assert_eq!(us.Length, 4);
        assert_eq!(us.MaximumLength, 4);
    }
}
