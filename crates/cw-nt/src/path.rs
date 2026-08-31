//! Windows path forms, and the DOS→device translation the device map needs.
//!
//! Three path namespaces matter here:
//!
//! * **Win32** — `C:\alpine\rootfs`. Parsed by `ntdll`'s path code, which
//!   applies `MAX_PATH`, strips trailing dots and spaces, and reserves names
//!   like `CON` and `AUX`. A Linux rootfs contains names that trip all three.
//! * **Extended (`\\?\`)** — `\\?\C:\alpine\rootfs`. Skips that parsing
//!   entirely: no length limit, no reserved names, no munging. Every file
//!   operation on rootfs content must use this form.
//! * **NT device** — `\Device\HarddiskVolume3\alpine\rootfs`. What an object
//!   manager symbolic link must point at. A DOS path used as a symlink target
//!   would have to be resolved *through* the very device map being built, which
//!   cannot work.
//!
//! The translation logic is portable and tested here; only the
//! `QueryDosDeviceW` call that supplies the device prefix is Windows-only.

use cw_core::{Error, Result};

/// Convert a Win32 absolute path to its extended (`\\?\`) form.
///
/// Already-extended paths and device paths are returned unchanged. Relative
/// paths are rejected: the caller must have resolved them, because `\\?\` has
/// no notion of a current directory.
pub fn to_extended(path: &str) -> Result<String> {
    if path.starts_with("\\\\?\\") || path.starts_with("\\\\.\\") || path.starts_with("\\??\\") {
        return Ok(path.to_string());
    }
    let path = path.replace('/', "\\");
    if let Some(unc) = path.strip_prefix("\\\\") {
        return Ok(format!("\\\\?\\UNC\\{unc}"));
    }
    if !is_drive_absolute(&path) {
        return Err(Error::BadGuestPath(format!(
            "{path}: extended paths must be absolute"
        )));
    }
    Ok(format!("\\\\?\\{path}"))
}

/// `C:\…` — a drive letter, a colon, and a separator.
pub fn is_drive_absolute(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// Build the NT device path for a DOS path, given the device prefix that
/// `QueryDosDeviceW` returned for its drive.
///
/// `device` is e.g. `\Device\HarddiskVolume3`; `dos` is e.g. `C:\alpine\rootfs`.
/// The result keeps a trailing separator when the input had one, because the
/// device map's symlink target is a directory and the kernel appends to it
/// directly.
pub fn device_path(device: &str, dos: &str) -> Result<String> {
    if !is_drive_absolute(dos) {
        return Err(Error::BadRootfs(format!(
            "{dos}: the jail directory must be a drive-absolute path like C:\\roots\\alpine"
        )));
    }
    let device = device.trim_end_matches('\\');
    // Replace exactly the two-character drive spec, keeping the separator that
    // follows it so `\Device\HarddiskVolume3` + `\alpine` joins correctly.
    Ok(format!("{device}{}", dos[2..].replace('/', "\\")))
}

/// Ensure a directory path ends in a single separator.
///
/// The device map's drive symlinks point *at* the jail directory, and the
/// kernel concatenates the rest of the path onto the target. Without the
/// trailing separator, `C:\etc` resolves to `…\rootfsetc`.
pub fn with_trailing_sep(path: &str) -> String {
    let trimmed = path.trim_end_matches('\\');
    format!("{trimmed}\\")
}

/// The drive letter of a drive-absolute path, upper-cased.
pub fn drive_letter(path: &str) -> Option<char> {
    is_drive_absolute(path).then(|| path.as_bytes()[0].to_ascii_uppercase() as char)
}

/// The `"C:"` form `QueryDosDeviceW` expects (no trailing separator).
pub fn drive_spec(letter: char) -> String {
    format!("{}:", letter.to_ascii_uppercase())
}

/// Encode as a NUL-terminated UTF-16 buffer for the Win32/NT APIs.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Encode as UTF-16 *without* a terminator, for `UNICODE_STRING`, which is
/// counted rather than terminated.
pub fn wide_counted(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Decode a NUL-terminated UTF-16 buffer.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_form_is_added_once() {
        assert_eq!(
            to_extended("C:\\roots\\alpine").unwrap(),
            "\\\\?\\C:\\roots\\alpine"
        );
        assert_eq!(
            to_extended("\\\\?\\C:\\roots\\alpine").unwrap(),
            "\\\\?\\C:\\roots\\alpine"
        );
    }

    #[test]
    fn forward_slashes_become_backslashes() {
        assert_eq!(
            to_extended("C:/roots/alpine").unwrap(),
            "\\\\?\\C:\\roots\\alpine"
        );
    }

    #[test]
    fn unc_paths_get_the_unc_prefix() {
        assert_eq!(
            to_extended("\\\\server\\share\\x").unwrap(),
            "\\\\?\\UNC\\server\\share\\x"
        );
    }

    #[test]
    fn relative_paths_are_rejected() {
        assert!(to_extended("roots\\alpine").is_err());
        assert!(to_extended("\\roots").is_err());
    }

    #[test]
    fn device_path_replaces_only_the_drive_spec() {
        assert_eq!(
            device_path("\\Device\\HarddiskVolume3", "C:\\roots\\alpine\\").unwrap(),
            "\\Device\\HarddiskVolume3\\roots\\alpine\\"
        );
    }

    #[test]
    fn device_path_tolerates_a_trailing_separator_on_the_device() {
        assert_eq!(
            device_path("\\Device\\HarddiskVolume3\\", "C:\\roots").unwrap(),
            "\\Device\\HarddiskVolume3\\roots"
        );
    }

    #[test]
    fn device_path_needs_a_drive_absolute_jail() {
        assert!(device_path("\\Device\\HarddiskVolume3", "\\\\?\\C:\\x").is_err());
        assert!(device_path("\\Device\\HarddiskVolume3", "relative").is_err());
    }

    #[test]
    fn trailing_separator_is_idempotent() {
        assert_eq!(
            with_trailing_sep("C:\\roots\\alpine"),
            "C:\\roots\\alpine\\"
        );
        assert_eq!(
            with_trailing_sep("C:\\roots\\alpine\\"),
            "C:\\roots\\alpine\\"
        );
        assert_eq!(
            with_trailing_sep("C:\\roots\\alpine\\\\"),
            "C:\\roots\\alpine\\"
        );
    }

    #[test]
    fn drive_letter_is_upper_cased() {
        assert_eq!(drive_letter("c:\\x"), Some('C'));
        assert_eq!(drive_letter("Z:/x"), Some('Z'));
        assert_eq!(drive_letter("\\\\server\\share"), None);
        assert_eq!(drive_spec('c'), "C:");
    }

    #[test]
    fn wide_encodings_differ_only_in_the_terminator() {
        assert_eq!(wide("C:"), vec![0x43, 0x3A, 0]);
        assert_eq!(wide_counted("C:"), vec![0x43, 0x3A]);
        assert_eq!(from_wide(&wide("C:\\x")), "C:\\x");
    }
}
