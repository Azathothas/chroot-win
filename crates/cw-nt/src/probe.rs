//! Runtime verification of the assumptions chroot-win is built on.
//!
//! Every technique in `PROTOTYPE.md` that could plausibly differ between
//! Windows builds has a check here, so `chroot-win probe` answers "does this
//! machine actually behave the way the design says?" instead of the design
//! being taken on faith. `PROTOTYPE.md §14` lists the claims; this is the
//! executable form of that table.
//!
//! The report types are portable so the CLI can print them anywhere; the
//! checks themselves only exist on Windows.

use core::fmt;

/// Private argument used only by the live device-map probe.
///
/// It is intentionally absent from the public CLI contract. Invoking it by
/// hand can only create a process-ID-scoped marker in the user's temp folder.
pub const DEVMAP_CHILD_ARG: &str = "--__chroot-win-devmap-probe-child";

/// The safe host path used by the device-map probe child.
pub fn devmap_child_marker_path(pid: u32) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("chroot-win-devmap-child-{pid}.txt"))
}

/// Run the minimal child payload used to prove that a device map is active.
#[cfg(windows)]
pub fn run_devmap_child(directory: usize) -> Result<(), String> {
    // Re-apply from inside the child to verify whether the directory handle
    // must be resolved in the target's own inherited handle table.
    // SAFETY: GetCurrentProcess returns a pseudo-handle; `directory` is the
    // inherited object-directory handle supplied by the parent probe.
    // SAFETY: the parent passes a live inherited object-directory handle and
    // this process always has permission to change its own device map.
    unsafe {
        crate::devmap::apply_directory(
            crate::sys::GetCurrentProcess(),
            directory as crate::types::HANDLE,
        )
    }
    .map_err(|e| e.to_string())?;
    let marker = devmap_child_marker_path(std::process::id());
    open_marker_through_raw_nt(&marker)?;
    let wide = crate::path::wide(&marker.to_string_lossy());
    // Use CreateFileW directly. Rust's standard library may retain path state
    // initialized before the late device-map swap, which would make this a
    // test of library caching rather than the NT namespace primitive.
    // SAFETY: `wide` is NUL-terminated and all optional pointers are null.
    let raw = unsafe {
        crate::sys::CreateFileW(
            wide.as_ptr(),
            crate::sys::GENERIC_WRITE,
            crate::sys::FILE_SHARE_READ,
            core::ptr::null(),
            crate::sys::CREATE_ALWAYS,
            0,
            core::ptr::null_mut(),
        )
    };
    if raw == crate::sys::INVALID_HANDLE_VALUE {
        return Err(crate::sys::last_error("CreateFileW(probe marker)").to_string());
    }
    // SAFETY: CreateFileW returned an owned live handle.
    let file = unsafe { crate::handle::OwnedHandle::from_raw(raw) };
    let contents = b"chroot-win-probe";
    let mut written = 0;
    // SAFETY: `file` is writable and `contents` is readable for its length.
    let ok = unsafe {
        crate::sys::WriteFile(
            file.raw(),
            contents.as_ptr().cast(),
            contents.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 || written != contents.len() as u32 {
        return Err(crate::sys::last_error("WriteFile(probe marker)").to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn open_marker_through_raw_nt(marker: &std::path::Path) -> Result<(), String> {
    let nt = crate::sys::ntdll().map_err(|error| error.to_string())?;
    let mut name = crate::path::wide_counted(&format!(r"\??\{}", marker.to_string_lossy()));
    let mut unicode = crate::types::UNICODE_STRING::from_slice(&mut name);
    let attributes = crate::types::OBJECT_ATTRIBUTES::new(
        &mut unicode,
        crate::types::OBJ_CASE_INSENSITIVE,
        core::ptr::null_mut(),
    );
    let mut handle = core::ptr::null_mut();
    let mut iosb = crate::types::IO_STATUS_BLOCK::default();
    // SAFETY: every pointer references a live, correctly sized buffer; the
    // object name is a counted absolute NT path and the returned handle is
    // closed below.
    let status = unsafe {
        (nt.NtOpenFile)(
            &mut handle,
            crate::sys::FILE_READ_ATTRIBUTES,
            &attributes,
            &mut iosb,
            crate::sys::FILE_SHARE_READ
                | crate::sys::FILE_SHARE_WRITE
                | crate::sys::FILE_SHARE_DELETE,
            crate::sys::FILE_NON_DIRECTORY_FILE,
        )
    };
    if !crate::types::nt_success(status) {
        return Err(crate::sys::nt_error("NtOpenFile(device-map probe)", status).to_string());
    }
    // SAFETY: NtOpenFile returned a live owned handle on success.
    drop(unsafe { crate::handle::OwnedHandle::from_raw(handle) });
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The claim holds on this machine.
    Pass,
    /// The claim does not hold. Anything depending on it is broken here.
    Fail,
    /// An optional capability is absent; the affected feature degrades.
    Warn,
    /// Not checkable here (wrong OS, or the check is not built yet).
    Skip,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Warn => "WARN",
            Self::Skip => "SKIP",
        })
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    /// Stable identifier, matching the row in PROTOTYPE.md §14.
    pub id: &'static str,
    /// The claim being tested, in one line.
    pub claim: &'static str,
    pub verdict: Verdict,
    pub detail: String,
}

impl Check {
    pub fn new(
        id: &'static str,
        claim: &'static str,
        verdict: Verdict,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id,
            claim,
            verdict,
            detail: detail.into(),
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn from_result<T>(
        id: &'static str,
        claim: &'static str,
        r: cw_core::Result<T>,
        ok: impl FnOnce(T) -> String,
    ) -> Self {
        match r {
            Ok(v) => Self::new(id, claim, Verdict::Pass, ok(v)),
            Err(e) => Self::new(id, claim, Verdict::Fail, e.to_string()),
        }
    }
}

/// Did every required check pass?
pub fn all_required_passed(checks: &[Check]) -> bool {
    !checks.iter().any(|c| c.verdict == Verdict::Fail)
}

#[cfg(not(windows))]
pub fn run_all() -> Vec<Check> {
    vec![Check::new(
        "host-os",
        "chroot-win's runtime checks require Windows",
        Verdict::Skip,
        format!("running on {}", std::env::consts::OS),
    )]
}

#[cfg(windows)]
pub use win::run_all;

#[cfg(windows)]
mod win {
    use super::*;
    use core::ptr;

    use crate::devmap::{self, DeviceMap, DriveMask};
    use crate::handle::OwnedHandle;
    use crate::{ea, fs, path, reparse, sys, types};
    use cw_core::meta::{ea as ea_names, FileKind};
    use cw_core::LxMeta;

    pub fn run_all() -> Vec<Check> {
        let scratch = scratch_dir();
        let mut checks = vec![
            check_arch(),
            check_ntdll_exports(),
            check_devmap_query_self(),
            check_devmap_on_child(&scratch),
            check_case_sensitivity(&scratch),
            check_ea_roundtrip(&scratch),
            check_reparse_roundtrip(&scratch),
            check_fsgsbase(),
            check_bindlink(),
            check_wsl(),
        ];
        checks.push(cleanup(&scratch));
        checks
    }

    fn scratch_dir() -> std::path::PathBuf {
        // SAFETY: GetCurrentProcessId takes no arguments and cannot fail.
        let pid = unsafe { sys::GetCurrentProcessId() };
        let dir = std::env::temp_dir().join(format!("chroot-win-probe-{pid}"));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn check_arch() -> Check {
        // A 32-bit process historically could not set the device map on a
        // 64-bit target; the reference tool works around it by re-launching a
        // 64-bit helper. Building 64-bit only sidesteps the whole question.
        if cfg!(target_pointer_width = "64") {
            Check::new(
                "arch-64bit",
                "the tool is built 64-bit, avoiding the WoW64 device-map restriction",
                Verdict::Pass,
                "x86_64",
            )
        } else {
            Check::new(
                "arch-64bit",
                "the tool is built 64-bit, avoiding the WoW64 device-map restriction",
                Verdict::Fail,
                "built 32-bit: setting the device map on a 64-bit process may fail",
            )
        }
    }

    fn check_ntdll_exports() -> Check {
        Check::from_result(
            "ntdll-exports",
            "ntdll exports the object-manager routines the jail needs",
            sys::ntdll(),
            |_| "all resolved".into(),
        )
    }

    fn check_devmap_query_self() -> Check {
        // SAFETY: GetCurrentProcess returns a pseudo-handle needing no cleanup.
        let me = unsafe { sys::GetCurrentProcess() };
        Check::from_result(
            "devmap-class",
            "ProcessDeviceMap (class 23) is the per-process DOS device map",
            // SAFETY: the pseudo-handle is live and refers to this process.
            unsafe {
                devmap::query_device_map(me).and_then(|mask| {
                    devmap::luid_device_maps_enabled(me).map(|enabled| (mask, enabled))
                })
            },
            |(mask, luid_enabled)| {
                format!(
                    "this process sees {} drive letters; LUID device maps are {}",
                    mask.count_ones(),
                    if luid_enabled { "enabled" } else { "disabled" }
                )
            },
        )
    }

    fn check_devmap_on_child(scratch: &std::path::Path) -> Check {
        const ID: &str = "devmap-apply";
        const CLAIM: &str = "a device map can be installed on a suspended child, with no driver and no admin rights";
        let jail = scratch.join("jail");
        if std::fs::create_dir_all(&jail).is_err() {
            return Check::new(ID, CLAIM, Verdict::Skip, "could not create a scratch jail");
        }
        let map = match DeviceMap::build(&jail.to_string_lossy(), DriveMask::NONE) {
            Ok(m) => m,
            Err(e) => return Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        };

        // Create a suspended child that writes to an absolute drive path after
        // the map is installed. Verifying where the file actually lands tests
        // the observable rooting behaviour. Querying ProcessDeviceMap on a
        // never-started child returns STATUS_INVALID_PARAMETER on some Windows
        // builds even though NtSetInformationProcess accepted the map.
        // Avoid using the marker's drive as the initial current drive. Windows
        // keeps an already-open current-directory handle in the child process
        // parameters; same-drive absolute paths may use that cached handle and
        // bypass a device map installed after CreateProcessW.
        let marker_drive = path::drive_letter(&std::env::temp_dir().to_string_lossy());
        let alternate_drive = map.redirected().letters().find(|letter| {
            Some(*letter) != marker_drive && {
                let root = path::wide(&format!("{letter}:\\"));
                // SAFETY: `root` is NUL-terminated.
                unsafe { sys::GetFileAttributesW(root.as_ptr()) != sys::INVALID_FILE_ATTRIBUTES }
            }
        });
        let start_drive = match alternate_drive.or_else(|| map.start_drive()) {
            Some(letter) => letter,
            None => {
                return Check::new(
                    ID,
                    CLAIM,
                    Verdict::Fail,
                    "no redirected drive is usable as the child's initial directory",
                )
            }
        };
        let guest_root = format!("{start_drive}:\\");
        let cwd = path::wide(&guest_root);
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => return Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        };
        let application = path::wide(&exe.to_string_lossy());
        let mut cmdline = path::wide(&format!(
            "\"{}\" {DEVMAP_CHILD_ARG} {:x}",
            exe.to_string_lossy(),
            map.raw_dir() as usize,
        ));
        let mut pi = sys::PROCESS_INFORMATION::default();
        let si = sys::STARTUPINFOW::default();
        // SAFETY: `cmdline` is a writable NUL-terminated buffer as
        // CreateProcessW requires; all optional pointers are null.
        let ok = unsafe {
            sys::CreateProcessW(
                application.as_ptr(),
                cmdline.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                sys::CREATE_SUSPENDED | sys::CREATE_NEW_PROCESS_GROUP,
                ptr::null_mut(),
                cwd.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Fail,
                sys::last_error("CreateProcessW").to_string(),
            );
        }
        // SAFETY: CreateProcessW succeeded, so both handles are ours to close.
        let process = unsafe { OwnedHandle::from_raw(pi.hProcess) };
        let thread = unsafe { OwnedHandle::from_raw(pi.hThread) };

        // The child writes to its ordinary absolute temp path. Under the map,
        // that drive-absolute path is rooted below `jail`; without the map it
        // lands in the real temp directory. Prepare the mapped parent and
        // check both locations so a silent no-op cannot pass.
        let host_marker = devmap_child_marker_path(pi.dwProcessId);
        let marker_drive = match path::drive_letter(&host_marker.to_string_lossy()) {
            Some(letter) => letter,
            None => {
                // SAFETY: the child is still suspended.
                unsafe { sys::TerminateProcess(process.raw(), 0) };
                return Check::new(
                    ID,
                    CLAIM,
                    Verdict::Fail,
                    "the temp directory is not drive-absolute",
                );
            }
        };
        let marker_root = format!("{marker_drive}:\\");
        let marker_relative = match host_marker.strip_prefix(&marker_root) {
            Ok(path) => path,
            Err(e) => {
                // SAFETY: the child is still suspended.
                unsafe { sys::TerminateProcess(process.raw(), 0) };
                return Check::new(ID, CLAIM, Verdict::Fail, e.to_string());
            }
        };
        let jailed_marker = jail.join(marker_relative);
        if let Some(parent) = jailed_marker.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                // SAFETY: the child is still suspended.
                unsafe { sys::TerminateProcess(process.raw(), 0) };
                return Check::new(ID, CLAIM, Verdict::Fail, e.to_string());
            }
        }
        if let Err(e) = std::fs::write(&jailed_marker, b"chroot-win-probe") {
            // SAFETY: the child is still suspended.
            unsafe { sys::TerminateProcess(process.raw(), 0) };
            return Check::new(
                ID,
                CLAIM,
                Verdict::Fail,
                format!("could not prepare jailed marker: {e}"),
            );
        }
        let _ = std::fs::remove_file(&host_marker);

        // SAFETY: `process` is the live, suspended child created above with
        // PROCESS_SET_INFORMATION access.
        let verdict = match unsafe { map.apply(process.raw()) } {
            Err(e) => Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
            Ok(()) => {
                // SAFETY: `thread` is the suspended primary thread returned by
                // CreateProcessW and has THREAD_SUSPEND_RESUME access.
                let resumed = unsafe { sys::ResumeThread(thread.raw()) };
                if resumed == u32::MAX {
                    Check::new(
                        ID,
                        CLAIM,
                        Verdict::Fail,
                        sys::last_error("ResumeThread").to_string(),
                    )
                } else {
                    // Five seconds is intentionally bounded: a probe must not
                    // leave a stuck helper running or hang CI indefinitely.
                    // SAFETY: `process` is a waitable process handle.
                    let waited = unsafe { sys::WaitForSingleObject(process.raw(), 5_000) };
                    if waited != sys::WAIT_OBJECT_0 {
                        Check::new(
                            ID,
                            CLAIM,
                            Verdict::Fail,
                            format!("child did not exit cleanly (wait result 0x{waited:08x})"),
                        )
                    } else {
                        let mut exit_code = u32::MAX;
                        // SAFETY: the process is signalled, and `exit_code` is
                        // writable for the duration of the call.
                        let got_exit =
                            unsafe { sys::GetExitCodeProcess(process.raw(), &mut exit_code) } != 0;
                        match std::fs::read_to_string(&jailed_marker) {
                            Ok(text)
                                if text == "chroot-win-probe"
                                    && !host_marker.exists()
                                    && got_exit
                                    && exit_code == 0 =>
                            {
                                Check::new(
                                ID,
                                CLAIM,
                                Verdict::Pass,
                                format!(
                                    "{} resolved inside {}",
                                    host_marker.display(),
                                    map.jail_device_path()
                                ),
                            )
                            }
                            Ok(text) => Check::new(
                                ID,
                                CLAIM,
                                Verdict::Fail,
                                format!(
                                    "marker verification failed (contents {text:?}, host escape {}, exit {exit_code})",
                                    host_marker.exists(),
                                ),
                            ),
                            Err(e) => Check::new(
                                ID,
                                CLAIM,
                                Verdict::Fail,
                                format!(
                                    "child exit {exit_code}; {} missing inside jail ({e}); host marker: {:?}",
                                    host_marker.display(),
                                    std::fs::read_to_string(&host_marker).ok(),
                                ),
                            ),
                        }
                    }
                }
            }
        };
        // SAFETY: the child either remains suspended, has exited, or is stuck;
        // terminating in all three cases is harmless and prevents leakage.
        let terminated = unsafe { sys::TerminateProcess(process.raw(), 0) };
        if terminated != 0 {
            // TerminateProcess initiates asynchronous termination. Wait before
            // deleting the host marker so a timed-out child cannot recreate it
            // after cleanup has already returned.
            // SAFETY: `process` remains a live waitable handle.
            unsafe { sys::WaitForSingleObject(process.raw(), 5_000) };
        }
        let _ = std::fs::remove_file(host_marker);
        verdict
    }

    fn check_case_sensitivity(scratch: &std::path::Path) -> Check {
        const ID: &str = "case-sensitivity";
        const CLAIM: &str =
            "NTFS per-directory case sensitivity can be enabled (needed for a faithful rootfs)";
        let dir = scratch.join("case");
        if std::fs::create_dir_all(&dir).is_err() {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Skip,
                "could not create a scratch directory",
            );
        }
        if let Err(e) = fs::set_case_sensitive(&dir.to_string_lossy(), true) {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                format!("{e}; a rootfs with names differing only in case will collide"),
            );
        }
        // Prove it took effect: two names that differ only in case.
        let upper = std::fs::write(dir.join("Makefile"), b"A");
        let lower = std::fs::write(dir.join("makefile"), b"b");
        match (upper, lower) {
            (Ok(()), Ok(())) => {
                let distinct = std::fs::read(dir.join("Makefile")).ok().as_deref() == Some(b"A");
                if distinct {
                    Check::new(ID, CLAIM, Verdict::Pass, "Makefile and makefile coexist")
                } else {
                    Check::new(
                        ID,
                        CLAIM,
                        Verdict::Fail,
                        "the flag was set but the names still collided",
                    )
                }
            }
            _ => Check::new(
                ID,
                CLAIM,
                Verdict::Fail,
                "could not create both case variants",
            ),
        }
    }

    fn check_ea_roundtrip(scratch: &std::path::Path) -> Check {
        const ID: &str = "lx-eas";
        const CLAIM: &str = "$LXUID/$LXGID/$LXMOD extended attributes can be written and read back";
        let file = scratch.join("ea-probe");
        if std::fs::write(&file, b"x").is_err() {
            return Check::new(ID, CLAIM, Verdict::Skip, "could not create a scratch file");
        }
        let meta = LxMeta::new(FileKind::Regular, 0o750, 1000, 1000);
        let handle = match fs::open_for_meta(&file.to_string_lossy(), true) {
            Ok(h) => h,
            Err(e) => return Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        };
        if let Err(e) = fs::set_eas(&handle, &meta.to_eas()) {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                format!("{e}; the volume may not support EAs, so `ls -l` will be approximate"),
            );
        }
        let got = match fs::get_eas(&handle) {
            Ok(got) => got,
            Err(e) => return Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        };
        let back = LxMeta::from_eas(&got, LxMeta::new(FileKind::Regular, 0, 0, 0));
        if back != meta {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Fail,
                format!("wrote {meta:?}, read {back:?}"),
            );
        }

        let directory = scratch.join("ea-dir-probe");
        if std::fs::create_dir(&directory).is_err() {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Skip,
                "could not create a scratch directory",
            );
        }
        let _ = fs::set_case_sensitive(&directory.to_string_lossy(), true);
        let dir_meta = LxMeta::new(FileKind::Dir, 0o755, 1000, 1000);
        let dir_handle = match fs::open_for_meta(&directory.to_string_lossy(), true) {
            Ok(handle) => handle,
            Err(e) => return Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        };
        if let Err(e) = fs::set_eas(&dir_handle, &dir_meta.to_eas()) {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                format!("regular file passed, case-sensitive directory failed: {e}"),
            );
        }
        match fs::get_eas(&dir_handle) {
            Ok(got) => {
                let dir_back = LxMeta::from_eas(&got, LxMeta::new(FileKind::Dir, 0, 0, 0));
                if dir_back == dir_meta {
                    Check::new(
                        ID,
                        CLAIM,
                        Verdict::Pass,
                        format!(
                            "regular file and directory round-tripped mode {:o}",
                            dir_back.mode
                        ),
                    )
                } else {
                    Check::new(
                        ID,
                        CLAIM,
                        Verdict::Fail,
                        format!("wrote {dir_meta:?}, read {dir_back:?}"),
                    )
                }
            }
            Err(e) => Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        }
    }

    fn check_reparse_roundtrip(scratch: &std::path::Path) -> Check {
        const ID: &str = "lx-symlink";
        const CLAIM: &str =
            "an IO_REPARSE_TAG_LX_SYMLINK can be written and read back (version 2, UTF-8, no NUL)";
        let file = scratch.join("link-probe");
        if std::fs::write(&file, b"").is_err() {
            return Check::new(ID, CLAIM, Verdict::Skip, "could not create a scratch file");
        }
        let handle = match fs::open_for_meta(&file.to_string_lossy(), true) {
            Ok(h) => h,
            Err(e) => return Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        };
        let buf = match reparse::lx_symlink(b"/bin/busybox") {
            Ok(b) => b,
            Err(e) => return Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        };
        if let Err(e) = fs::set_reparse_point(&handle, &buf) {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                format!("{e}; the extractor must fall back to copying symlink targets"),
            );
        }
        match fs::get_reparse_point(&handle).and_then(|b| {
            b.map(|b| reparse::read_lx_symlink_target(&b))
                .transpose()
                .map(Option::flatten)
        }) {
            Ok(Some(target)) if target == b"/bin/busybox" => {
                Check::new(ID, CLAIM, Verdict::Pass, "target round-tripped")
            }
            Ok(other) => Check::new(ID, CLAIM, Verdict::Fail, format!("read back {other:?}")),
            Err(e) => Check::new(ID, CLAIM, Verdict::Fail, e.to_string()),
        }
    }

    fn check_fsgsbase() -> Check {
        const ID: &str = "fsgsbase";
        const CLAIM: &str =
            "usermode may execute wrfsbase, so a guest task can set its Linux TLS base";
        // SAFETY: IsProcessorFeaturePresent takes a feature number and cannot
        // fail; an unknown number simply returns 0.
        let present =
            unsafe { sys::IsProcessorFeaturePresent(sys::PF_RDWRFSGSBASE_AVAILABLE) } != 0;
        if present {
            Check::new(ID, CLAIM, Verdict::Pass, "PF_RDWRFSGSBASE_AVAILABLE is set")
        } else {
            Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                "not available: the elf backend must emulate fs-relative accesses instead of setting the FS base",
            )
        }
    }

    fn check_bindlink() -> Check {
        const ID: &str = "bindlink";
        const CLAIM: &str = "the Win11 Bind Link API is present (optional: an alternative way to expose bind mounts)";
        let name = path::wide("bindlink.dll");
        // SAFETY: `name` is NUL-terminated; a null result means "not present".
        let module = unsafe { sys::LoadLibraryW(name.as_ptr()) };
        if module.is_null() {
            return Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                "bindlink.dll not present (pre-Win11 25314)",
            );
        }
        // SAFETY: `module` is a live module handle from LoadLibraryW.
        let sym =
            unsafe { sys::GetProcAddress(module, c"CreateBindLink".to_bytes_with_nul().as_ptr()) };
        let found = !sym.is_null();
        // SAFETY: releasing the reference LoadLibraryW took.
        unsafe { sys::FreeLibrary(module) };
        if found {
            Check::new(
                ID,
                CLAIM,
                Verdict::Pass,
                "CreateBindLink available (admin-only, system-wide)",
            )
        } else {
            Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                "bindlink.dll present but CreateBindLink missing",
            )
        }
    }

    fn check_wsl() -> Check {
        const ID: &str = "wsl";
        const CLAIM: &str =
            "a WSL install is present (optional: the wsl backend and compatibility yardstick)";
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let exe = format!("{root}\\System32\\wsl.exe");
        let wide = path::wide(&exe);
        // SAFETY: `wide` is NUL-terminated.
        let attrs = unsafe { sys::GetFileAttributesW(wide.as_ptr()) };
        if attrs == sys::INVALID_FILE_ATTRIBUTES {
            Check::new(
                ID,
                CLAIM,
                Verdict::Warn,
                "wsl.exe not found; the wsl backend is unavailable",
            )
        } else {
            Check::new(ID, CLAIM, Verdict::Pass, exe)
        }
    }

    fn cleanup(scratch: &std::path::Path) -> Check {
        match std::fs::remove_dir_all(scratch) {
            Ok(()) => Check::new(
                "cleanup",
                "probe scratch files removed",
                Verdict::Pass,
                scratch.display().to_string(),
            ),
            Err(e) => Check::new(
                "cleanup",
                "probe scratch files removed",
                Verdict::Warn,
                format!("{}: {e}", scratch.display()),
            ),
        }
    }

    // Silence unused warnings for helpers kept for the checks above.
    #[allow(dead_code)]
    fn _uses(_: &types::UNICODE_STRING, _: &[(&str, Vec<u8>)]) {
        let _ = ea::encode(&[]);
        let _ = ea_names::UID;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_check_fails_the_run() {
        let checks = vec![
            Check::new("a", "ok", Verdict::Pass, ""),
            Check::new("b", "optional", Verdict::Warn, ""),
        ];
        assert!(all_required_passed(&checks));

        let mut with_fail = checks;
        with_fail.push(Check::new("c", "broken", Verdict::Fail, ""));
        assert!(!all_required_passed(&with_fail));
    }

    #[test]
    fn verdicts_render_as_fixed_width_labels() {
        assert_eq!(Verdict::Pass.to_string(), "PASS");
        assert_eq!(Verdict::Fail.to_string(), "FAIL");
        assert_eq!(Verdict::Warn.to_string(), "WARN");
        assert_eq!(Verdict::Skip.to_string(), "SKIP");
    }

    #[cfg(not(windows))]
    #[test]
    fn probing_off_windows_skips_rather_than_lying() {
        let checks = run_all();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].verdict, Verdict::Skip);
        assert!(all_required_passed(&checks));
    }
}
