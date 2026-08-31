//! Basic blast-radius limits, so a careless guest cannot wreck the host.
//!
//! **Non-negotiable #3.** Not a security boundary — a determined attacker with
//! the `pe` backend can still get out (see `cw_nt::devmap`). This is the
//! seatbelt: an agent that runs `rm -rf /` inside the jail should destroy the
//! rootfs and nothing else.
//!
//! Three layers, in order of how much they actually protect:
//!
//! 1. **Path translation.** Under the `elf` backend every guest path goes
//!    through [`crate::Root`], which clamps `..` and re-resolves symlinks
//!    inside the jail. `rm -rf /` therefore walks the rootfs and stops. This is
//!    the real protection, and it is enforced by construction rather than by a
//!    blocklist.
//! 2. **Refusing dangerous roots and binds.** A bind is a deliberate hole in
//!    layer 1: `rm -rf /mnt/src` really does delete the host directory behind
//!    it, exactly as proot behaves. What this module stops is binding — or
//!    rooting at — something catastrophic like `C:\`, `C:\Windows`, or a user's
//!    whole profile. Those are refusable without being useful.
//! 3. **Read-only binds.** `-b host:guest:ro` mounts a host directory the guest
//!    cannot write. Not in proot, so it is additive.
//!
//! Everything here is a lexical check on host paths, so it is portable and
//! tested on any host.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Why a host path was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A whole volume: `C:\`, `\\?\C:\`, `/`.
    VolumeRoot,
    /// A directory Windows itself lives in.
    SystemDirectory,
    /// The root of a user profile, rather than something inside it.
    ProfileRoot,
    /// A UNC share root.
    ShareRoot,
}

impl Refusal {
    pub fn explain(&self) -> &'static str {
        match self {
            Self::VolumeRoot => "an entire volume",
            Self::SystemDirectory => "a Windows system directory",
            Self::ProfileRoot => "the root of a user profile",
            Self::ShareRoot => "the root of a network share",
        }
    }
}

/// Directory names that are never safe to expose wholesale. Compared
/// case-insensitively against the path's leading components.
const SYSTEM_DIRS: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "system volume information",
    "$recycle.bin",
    "perflogs",
];

/// Is this host path too broad to hand to a guest?
///
/// Returns `None` when the path is fine.
pub fn refuse_reason(path: &Path) -> Option<Refusal> {
    let s = path.to_string_lossy().replace('/', "\\");
    let s = s.trim_end_matches('\\');
    let stripped = s
        .strip_prefix("\\\\?\\UNC\\")
        .map(|r| (r, true))
        .or_else(|| s.strip_prefix("\\\\?\\").map(|r| (r, false)))
        .or_else(|| s.strip_prefix("\\\\").map(|r| (r, true)))
        .unwrap_or((s, false));
    let (body, is_unc) = stripped;

    if is_unc {
        // `server\share` alone is the share root; anything deeper is fine.
        if body.split('\\').filter(|c| !c.is_empty()).count() <= 2 {
            return Some(Refusal::ShareRoot);
        }
        return None;
    }

    // POSIX root, for the sake of tests and a future non-Windows host.
    if s.is_empty() || s == "\\" {
        return Some(Refusal::VolumeRoot);
    }

    let comps: Vec<&str> = body.split('\\').filter(|c| !c.is_empty()).collect();
    let is_drive = comps
        .first()
        .is_some_and(|c| c.len() == 2 && c.as_bytes()[1] == b':');

    // `C:` or `C:\` — the whole volume.
    if is_drive && comps.len() == 1 {
        return Some(Refusal::VolumeRoot);
    }

    if is_drive && comps.len() >= 2 {
        let first = comps[1].to_ascii_lowercase();
        if SYSTEM_DIRS.contains(&first.as_str()) {
            return Some(Refusal::SystemDirectory);
        }
        // `C:\Users` and `C:\Users\alice` are profile roots; `C:\Users\alice\src`
        // is a normal directory to share.
        if first == "users" && comps.len() <= 3 {
            return Some(Refusal::ProfileRoot);
        }
    }
    None
}

/// Check a host path that is about to become a rootfs or a bind target.
///
/// `what` names the thing being checked (`"rootfs"`, `"bind"`) so the message
/// says which argument to change. `allow_unsafe` is the escape hatch behind
/// `--allow-unsafe-paths`; a user who insists gets what they asked for.
pub fn check_host_path(path: &Path, what: &str, allow_unsafe: bool) -> Result<()> {
    let Some(reason) = refuse_reason(path) else {
        return Ok(());
    };
    if allow_unsafe {
        return Ok(());
    }
    Err(Error::BadRootfs(format!(
        "refusing to use {} as a {what}: it is {}. \
         A guest could destroy it as easily as `rm -rf`. \
         Pass --allow-unsafe-paths if you really mean it.",
        path.display(),
        reason.explain()
    )))
}

/// A host directory a guest may reach through a bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindPolicy {
    pub host: PathBuf,
    pub guest: String,
    /// The guest may read but not modify anything under this bind.
    pub read_only: bool,
}

/// Operations that mutate the filesystem, for the read-only check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// Would this access be refused by a read-only bind?
///
/// The `elf` backend calls this on every path-taking syscall after
/// [`crate::Root::resolve`] reports a `Bind` origin.
pub fn check_bind_access(policy: &BindPolicy, access: Access) -> Result<()> {
    if policy.read_only && access == Access::Write {
        return Err(Error::BadBind(format!(
            "{} is bound read-only at {}",
            policy.host.display(),
            policy.guest
        )));
    }
    Ok(())
}

/// Does `child` lie inside `parent`, lexically?
///
/// Used to assert the invariant that every `Origin::Rootfs` resolution stays
/// under the rootfs. Both paths must already be absolute and normalized;
/// this deliberately does not touch the filesystem, so it cannot be defeated by
/// a symlink that appears between the check and the use.
pub fn is_contained(parent: &Path, child: &Path) -> bool {
    // Split on both separators rather than using `Path::components`, which on a
    // non-Windows host treats `C:\roots\alpine` as one opaque component. The
    // check has to give the same answer wherever it runs, since it is asserted
    // by tests on Linux CI and enforced at runtime on Windows.
    let norm = |p: &Path| -> Vec<String> {
        p.to_string_lossy()
            .split(['/', '\\'])
            .filter(|c| !c.is_empty() && *c != ".")
            .map(str::to_lowercase)
            .collect()
    };
    let (p, c) = (norm(parent), norm(child));
    c.len() >= p.len() && c[..p.len()] == p[..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(p: &str) -> Option<Refusal> {
        refuse_reason(Path::new(p))
    }

    #[test]
    fn whole_volumes_are_refused() {
        assert_eq!(refused("C:\\"), Some(Refusal::VolumeRoot));
        assert_eq!(refused("C:"), Some(Refusal::VolumeRoot));
        assert_eq!(refused("D:/"), Some(Refusal::VolumeRoot));
        assert_eq!(refused("\\\\?\\C:\\"), Some(Refusal::VolumeRoot));
        assert_eq!(refused("/"), Some(Refusal::VolumeRoot));
    }

    #[test]
    fn windows_system_directories_are_refused() {
        for p in [
            "C:\\Windows",
            "c:\\windows\\",
            "C:\\Program Files",
            "C:\\Program Files (x86)\\",
            "C:\\ProgramData",
        ] {
            assert_eq!(refused(p), Some(Refusal::SystemDirectory), "{p}");
        }
    }

    #[test]
    fn a_subdirectory_of_a_system_directory_is_still_refused() {
        // Binding C:\Windows\System32 is no better than binding C:\Windows.
        assert_eq!(
            refused("C:\\Windows\\System32"),
            Some(Refusal::SystemDirectory)
        );
    }

    #[test]
    fn profile_roots_are_refused_but_project_directories_are_not() {
        assert_eq!(refused("C:\\Users"), Some(Refusal::ProfileRoot));
        assert_eq!(refused("C:\\Users\\alice"), Some(Refusal::ProfileRoot));
        assert_eq!(refused("C:\\Users\\alice\\src"), None);
        assert_eq!(refused("C:\\Users\\alice\\src\\chroot-win"), None);
    }

    #[test]
    fn ordinary_directories_are_allowed() {
        for p in [
            "C:\\roots\\alpine",
            "D:\\work\\project",
            "\\\\?\\C:\\roots\\alpine",
            "C:\\tmp",
        ] {
            assert_eq!(refused(p), None, "{p} should be allowed");
        }
    }

    #[test]
    fn share_roots_are_refused_but_subdirectories_are_not() {
        assert_eq!(refused("\\\\server\\share"), Some(Refusal::ShareRoot));
        assert_eq!(
            refused("\\\\?\\UNC\\server\\share"),
            Some(Refusal::ShareRoot)
        );
        assert_eq!(refused("\\\\server\\share\\project"), None);
    }

    #[test]
    fn the_check_names_the_argument_and_the_escape_hatch() {
        let err = check_host_path(Path::new("C:\\Windows"), "bind", false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("bind"), "{msg}");
        assert!(msg.contains("--allow-unsafe-paths"), "{msg}");
    }

    #[test]
    fn the_escape_hatch_works_when_the_user_insists() {
        assert!(check_host_path(Path::new("C:\\Windows"), "bind", true).is_ok());
        assert!(check_host_path(Path::new("C:\\roots\\alpine"), "rootfs", false).is_ok());
    }

    #[test]
    fn read_only_binds_reject_writes_and_allow_reads() {
        let ro = BindPolicy {
            host: PathBuf::from("C:\\src"),
            guest: "/mnt/src".into(),
            read_only: true,
        };
        assert!(check_bind_access(&ro, Access::Read).is_ok());
        assert!(check_bind_access(&ro, Access::Write).is_err());

        let rw = BindPolicy {
            read_only: false,
            ..ro
        };
        assert!(check_bind_access(&rw, Access::Write).is_ok());
    }

    #[test]
    fn containment_is_case_insensitive_and_component_wise() {
        let root = Path::new("C:\\roots\\alpine");
        assert!(is_contained(
            root,
            Path::new("C:\\roots\\alpine\\etc\\passwd")
        ));
        assert!(is_contained(root, Path::new("c:\\ROOTS\\Alpine\\bin")));
        assert!(is_contained(root, root));
        // The classic near-miss: a sibling whose name starts the same way.
        assert!(!is_contained(root, Path::new("C:\\roots\\alpine-other\\x")));
        assert!(!is_contained(root, Path::new("C:\\roots")));
        assert!(!is_contained(root, Path::new("C:\\Windows\\System32")));
    }

    /// The property that makes `rm -rf /` survivable: no guest path, however
    /// hostile, resolves outside the rootfs when there are no binds.
    #[test]
    fn no_guest_path_escapes_the_rootfs() {
        let root = crate::Root::new("C:\\roots\\alpine");
        for attack in [
            "/../../../../Windows/System32",
            "../../../../../../etc/passwd",
            "/./../.././..",
            "//..//..//Windows",
            "/etc/../../../..",
        ] {
            let got = root.resolve_lexical("/", attack).unwrap();
            assert!(
                is_contained(Path::new("C:\\roots\\alpine"), &got.host),
                "{attack} escaped to {}",
                got.host.display()
            );
        }
    }
}
