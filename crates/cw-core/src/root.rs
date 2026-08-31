//! The guest→host path translator: the "proot" half of chroot-win.
//!
//! Every filesystem operation any backend performs goes through [`Root`]. It is
//! the only place that knows where the rootfs lives, so it is also the only
//! place a jail escape can happen. The three properties it must never lose:
//!
//! * **`..` cannot escape the root.** `/../../etc` is `/etc`, always.
//! * **Guest symlinks resolve against the guest root**, never the host's. A
//!   rootfs is full of absolute links (`/bin/sh -> /bin/busybox`,
//!   `/lib -> /usr/lib`); handing those to `CreateFileW` would follow them to
//!   `C:\bin\busybox`. This is the single most common chroot-correctness bug,
//!   which is why resolution here is an explicit component walk and not a
//!   `fs::canonicalize` call.
//! * **The longest matching bind wins**, so `/mnt` and `/mnt/src` can both be
//!   bound and the deeper one owns its subtree.
//!
//! Resolution is pure: it never touches a filesystem itself. Callers supply a
//! [`LinkReader`], which is what lets the whole algorithm be tested on any host
//! (see the tests at the bottom — they run on Linux CI).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Linux `PATH_MAX`, including the terminating NUL.
pub const PATH_MAX: usize = 4096;

/// Linux `MAXSYMLINKS`. Exceeding it is `ELOOP`.
pub const MAX_SYMLINK_DEPTH: u32 = 40;

/// Where a resolved path physically lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Inside the extracted rootfs.
    Rootfs,
    /// Inside a `--bind` target, i.e. a real host directory the user shared in.
    Bind,
}

/// A guest path and the host path it maps to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Normalized, absolute, forward-slashed guest path (what the guest thinks
    /// it opened — this is what `/proc/self/fd` and `getcwd` must report).
    pub guest: String,
    /// The host path to hand to the OS.
    pub host: PathBuf,
    pub origin: Origin,
}

impl Resolved {
    pub fn is_bind(&self) -> bool {
        self.origin == Origin::Bind
    }
}

/// Whether to follow a symlink in the final path component.
///
/// Mirrors the split every Linux path syscall makes: `stat`/`open` follow,
/// `lstat`/`readlink`/`symlink`/`unlink` do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    /// `stat`, `open`, `chdir`, `execve`.
    Final,
    /// `lstat`, `readlink`, `symlink`, `unlink`, `rename`.
    NoFinal,
}

/// Supplies symlink targets to [`Root::resolve`].
///
/// Implementations return `Ok(None)` when the host path is not a symlink (the
/// common case) and `Ok(Some(target))` when it is. A missing intermediate
/// component is *not* an error here: resolution continues so that `open` with
/// `O_CREAT` on a path whose parent exists still produces a usable host path,
/// and the backend gets the real `ENOENT` from the OS.
///
/// Targets are raw bytes because Linux symlink targets are bytes, not UTF-8.
pub trait LinkReader {
    fn read_link(&self, host: &Path) -> Result<Option<Vec<u8>>>;
}

/// A [`LinkReader`] that reports nothing as a symlink. Correct for callers that
/// have already resolved links, and for pure lexical translation.
pub struct NoLinks;

impl LinkReader for NoLinks {
    fn read_link(&self, _host: &Path) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

/// The jail: a rootfs directory plus a set of bind mounts.
#[derive(Debug, Clone)]
pub struct Root {
    rootfs: PathBuf,
    /// Guest prefix → host directory. Keys are normalized guest paths.
    binds: BTreeMap<String, PathBuf>,
}

impl Root {
    pub fn new(rootfs: impl Into<PathBuf>) -> Self {
        Self {
            rootfs: rootfs.into(),
            binds: BTreeMap::new(),
        }
    }

    pub fn rootfs(&self) -> &Path {
        &self.rootfs
    }

    pub fn binds(&self) -> impl Iterator<Item = (&str, &Path)> {
        self.binds.iter().map(|(g, h)| (g.as_str(), h.as_path()))
    }

    /// Bind a host directory at an absolute guest path (proot's `-b host:guest`).
    pub fn bind(&mut self, host: impl Into<PathBuf>, guest: &str) -> Result<()> {
        if !guest.starts_with('/') {
            return Err(Error::BadBind(format!(
                "guest path must be absolute: {guest}"
            )));
        }
        self.binds.insert(normalize(guest), host.into());
        Ok(())
    }

    /// Parse and add a `<host>:<guest>` spec.
    ///
    /// Splits on the last `:` so Windows drive letters survive
    /// (`C:\src:/mnt/src` binds `C:\src` at `/mnt/src`). A spec with no `:`
    /// after the drive letter binds the host path at the same-named guest path,
    /// like proot.
    pub fn bind_spec(&mut self, spec: &str) -> Result<()> {
        let sep = spec
            .rfind(':')
            .ok_or_else(|| Error::BadBind(spec.to_string()))?;
        // A lone drive-letter colon (`C:\src`) is not a separator.
        let is_drive_colon = sep == 1 && spec.as_bytes()[0].is_ascii_alphabetic();
        if is_drive_colon {
            return Err(Error::BadBind(format!(
                "{spec}: no guest path given (expected <host>:<guest>)"
            )));
        }
        let (host, guest) = spec.split_at(sep);
        let guest = &guest[1..];
        if host.is_empty() || guest.is_empty() {
            return Err(Error::BadBind(spec.to_string()));
        }
        self.bind(host, guest)
    }

    /// Map an already-normalized guest path to its host location, applying
    /// binds. No symlink handling — this is the leaf of [`Self::resolve`].
    pub fn map(&self, guest: &str) -> Resolved {
        let mut best: Option<(&String, &PathBuf)> = None;
        for (prefix, host) in &self.binds {
            let matches = guest == prefix
                || (guest.len() > prefix.len()
                    && guest.starts_with(prefix.as_str())
                    // `/mnt` must not match `/mnt-other`
                    && (prefix == "/" || guest.as_bytes()[prefix.len()] == b'/'));
            if matches && best.is_none_or(|(p, _)| prefix.len() > p.len()) {
                best = Some((prefix, host));
            }
        }
        match best {
            Some((prefix, host_base)) => {
                let suffix = guest[prefix.len()..].trim_start_matches('/');
                Resolved {
                    guest: guest.to_string(),
                    host: join_host(host_base, suffix),
                    origin: Origin::Bind,
                }
            }
            None => Resolved {
                guest: guest.to_string(),
                host: join_host(&self.rootfs, guest.trim_start_matches('/')),
                origin: Origin::Rootfs,
            },
        }
    }

    /// Resolve a guest path the way the Linux VFS would, inside this jail.
    ///
    /// `cwd` must be an absolute guest path. `path` may be relative to it.
    /// Symlinks encountered in `path` are read through `links` and re-resolved
    /// against the *guest* root; an absolute target restarts at `/` inside the
    /// jail, never at the host's `C:\`.
    pub fn resolve(
        &self,
        cwd: &str,
        path: &str,
        follow: Follow,
        links: &dyn LinkReader,
    ) -> Result<Resolved> {
        if path.is_empty() {
            return Err(Error::BadGuestPath("<empty>".into()));
        }
        if path.len() >= PATH_MAX || cwd.len() >= PATH_MAX {
            return Err(Error::BadGuestPath(format!("longer than PATH_MAX: {path}")));
        }
        if path.contains('\0') || cwd.contains('\0') {
            return Err(Error::BadGuestPath("contains NUL".into()));
        }

        // `out` is the resolved prefix; `pending` is what is left to walk, in
        // reverse so that popping yields the next component. Splicing a symlink
        // target is just pushing its components back onto `pending`.
        let mut out: Vec<String> = Vec::new();
        let mut pending: Vec<String> = Vec::new();

        if path.starts_with('/') {
            push_components(&mut pending, path);
        } else {
            push_components(&mut pending, path);
            // The cwd is already resolved, so it goes straight into `out`.
            for c in split_components(cwd) {
                match c {
                    ".." => {
                        out.pop();
                    }
                    _ => out.push(c.to_string()),
                }
            }
        }

        let mut hops = 0u32;
        while let Some(comp) = pending.pop() {
            match comp.as_str() {
                "." => continue,
                ".." => {
                    // Clamping here, at the root, is what makes this a chroot.
                    out.pop();
                    continue;
                }
                _ => {}
            }
            out.push(comp);

            let is_final = pending.is_empty();
            if is_final && follow == Follow::NoFinal {
                break;
            }

            let guest = render(&out);
            let mapped = self.map(&guest);
            let Some(target) = links.read_link(&mapped.host)? else {
                continue;
            };

            hops += 1;
            if hops > MAX_SYMLINK_DEPTH {
                return Err(Error::SymlinkLoop(guest));
            }
            let target = String::from_utf8_lossy(&target).into_owned();
            if target.is_empty() {
                return Err(Error::BadGuestPath(format!(
                    "empty symlink target at {guest}"
                )));
            }
            // Drop the link itself; an absolute target also drops everything
            // above it — but only back to the jail root, never past it.
            out.pop();
            if target.starts_with('/') {
                out.clear();
            }
            push_components(&mut pending, &target);
        }

        Ok(self.map(&render(&out)))
    }

    /// Lexical resolution with no symlink handling. Convenience for callers
    /// that only need `..`-clamping and bind mapping.
    pub fn resolve_lexical(&self, cwd: &str, path: &str) -> Result<Resolved> {
        self.resolve(cwd, path, Follow::Final, &NoLinks)
    }
}

/// Normalize an absolute guest path lexically: collapse `//` and `.`, pop on
/// `..`, clamp at `/`. Always returns a path starting with `/` and never
/// ending in `/` (except for `/` itself).
pub fn normalize(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", out.join("/"))
    }
}

fn split_components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty() && *c != ".")
}

/// Push `path`'s components onto `pending` in reverse (so `pop` yields them in
/// order). An absolute `path` clears whatever was queued behind it.
fn push_components(pending: &mut Vec<String>, path: &str) {
    let mut comps: Vec<&str> = split_components(path).collect();
    comps.reverse();
    pending.extend(comps.into_iter().map(str::to_string));
}

fn render(out: &[String]) -> String {
    if out.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", out.join("/"))
    }
}

/// Join a guest-relative suffix onto a host base, converting separators.
///
/// Kept separate so the Windows-specific `\\?\` prefixing (see
/// `cw_nt::path::to_nt_path`) has exactly one place to hook in.
fn join_host(base: &Path, suffix: &str) -> PathBuf {
    if suffix.is_empty() {
        return base.to_path_buf();
    }
    let mut p = base.to_path_buf();
    for comp in suffix.split('/').filter(|c| !c.is_empty()) {
        p.push(comp);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn root() -> Root {
        Root::new("/roots/alpine")
    }

    /// A [`LinkReader`] backed by a map of host path → target.
    struct FakeLinks(HashMap<PathBuf, Vec<u8>>);

    impl FakeLinks {
        fn new(pairs: &[(&str, &str)]) -> Self {
            Self(
                pairs
                    .iter()
                    .map(|(h, t)| (PathBuf::from(h), t.as_bytes().to_vec()))
                    .collect(),
            )
        }
    }

    impl LinkReader for FakeLinks {
        fn read_link(&self, host: &Path) -> Result<Option<Vec<u8>>> {
            Ok(self.0.get(host).cloned())
        }
    }

    fn guest_of(r: &Resolved) -> &str {
        &r.guest
    }

    #[test]
    fn dotdot_cannot_escape_the_root() {
        let r = root();
        assert_eq!(
            guest_of(&r.resolve_lexical("/", "../../etc").unwrap()),
            "/etc"
        );
        assert_eq!(
            guest_of(&r.resolve_lexical("/etc", "../var").unwrap()),
            "/var"
        );
        assert_eq!(
            guest_of(&r.resolve_lexical("/a/b", "../../..").unwrap()),
            "/"
        );
        assert_eq!(
            guest_of(
                &r.resolve_lexical("/", "/../../../../../../etc/passwd")
                    .unwrap()
            ),
            "/etc/passwd"
        );
    }

    #[test]
    fn escape_attempt_stays_under_the_rootfs_on_the_host() {
        let r = root();
        let got = r.resolve_lexical("/", "../../../../etc/passwd").unwrap();
        assert_eq!(got.host, PathBuf::from("/roots/alpine/etc/passwd"));
        assert_eq!(got.origin, Origin::Rootfs);
    }

    #[test]
    fn normalizes_redundant_separators_and_dots() {
        let r = root();
        assert_eq!(
            guest_of(&r.resolve_lexical("/etc", "./hosts").unwrap()),
            "/etc/hosts"
        );
        assert_eq!(
            guest_of(&r.resolve_lexical("/", "/etc//hosts/").unwrap()),
            "/etc/hosts"
        );
        assert_eq!(
            guest_of(&r.resolve_lexical("/usr/bin", "sh").unwrap()),
            "/usr/bin/sh"
        );
    }

    #[test]
    fn longest_matching_bind_wins() {
        let mut r = root();
        r.bind("C:\\a", "/mnt").unwrap();
        r.bind("D:\\b", "/mnt/host").unwrap();
        let deep = r.resolve_lexical("/", "/mnt/host/x").unwrap();
        assert_eq!(deep.host, PathBuf::from("D:\\b").join("x"));
        assert!(deep.is_bind());
        let shallow = r.resolve_lexical("/", "/mnt/other").unwrap();
        assert_eq!(shallow.host, PathBuf::from("C:\\a").join("other"));
    }

    #[test]
    fn bind_prefix_does_not_match_a_sibling_with_the_same_stem() {
        let mut r = root();
        r.bind("C:\\a", "/mnt").unwrap();
        // `/mnt-other` must NOT be captured by the `/mnt` bind.
        let got = r.resolve_lexical("/", "/mnt-other/x").unwrap();
        assert_eq!(got.origin, Origin::Rootfs);
        assert_eq!(got.host, PathBuf::from("/roots/alpine/mnt-other/x"));
    }

    #[test]
    fn bind_spec_keeps_the_windows_drive_letter() {
        let mut r = root();
        r.bind_spec("C:\\Users\\me\\src:/mnt/src").unwrap();
        let got = r.resolve_lexical("/", "/mnt/src/main.rs").unwrap();
        assert_eq!(
            got.host,
            PathBuf::from("C:\\Users\\me\\src").join("main.rs")
        );
    }

    #[test]
    fn bind_spec_rejects_a_bare_host_path() {
        let mut r = root();
        assert!(r.bind_spec("C:\\src").is_err());
        assert!(r.bind_spec("nocolon").is_err());
    }

    #[test]
    fn absolute_symlink_target_restarts_at_the_guest_root() {
        // The classic escape: /bin/sh -> /bin/busybox must land inside the
        // rootfs, not at the host's C:\bin\busybox.
        let r = root();
        let links = FakeLinks::new(&[("/roots/alpine/bin/sh", "/bin/busybox")]);
        let got = r.resolve("/", "/bin/sh", Follow::Final, &links).unwrap();
        assert_eq!(got.guest, "/bin/busybox");
        assert_eq!(got.host, PathBuf::from("/roots/alpine/bin/busybox"));
    }

    #[test]
    fn symlink_in_an_intermediate_component_is_followed() {
        // /lib -> /usr/lib, so /lib/ld-musl resolves under /usr/lib.
        let r = root();
        let links = FakeLinks::new(&[("/roots/alpine/lib", "/usr/lib")]);
        let got = r
            .resolve("/", "/lib/ld-musl-x86_64.so.1", Follow::Final, &links)
            .unwrap();
        assert_eq!(got.guest, "/usr/lib/ld-musl-x86_64.so.1");
    }

    #[test]
    fn relative_symlink_target_resolves_beside_the_link() {
        let r = root();
        let links = FakeLinks::new(&[("/roots/alpine/bin/sh", "busybox")]);
        let got = r.resolve("/", "/bin/sh", Follow::Final, &links).unwrap();
        assert_eq!(got.guest, "/bin/busybox");
    }

    #[test]
    fn symlink_with_dotdot_target_still_cannot_escape() {
        let r = root();
        let links = FakeLinks::new(&[("/roots/alpine/bin/evil", "../../../../../../etc/shadow")]);
        let got = r.resolve("/", "/bin/evil", Follow::Final, &links).unwrap();
        assert_eq!(got.guest, "/etc/shadow");
        assert_eq!(got.host, PathBuf::from("/roots/alpine/etc/shadow"));
    }

    #[test]
    fn nofinal_does_not_follow_the_last_component() {
        // lstat("/bin/sh") must describe the link, not busybox.
        let r = root();
        let links = FakeLinks::new(&[("/roots/alpine/bin/sh", "/bin/busybox")]);
        let got = r.resolve("/", "/bin/sh", Follow::NoFinal, &links).unwrap();
        assert_eq!(got.guest, "/bin/sh");
    }

    #[test]
    fn nofinal_still_follows_intermediate_components() {
        let r = root();
        let links = FakeLinks::new(&[("/roots/alpine/lib", "/usr/lib")]);
        let got = r
            .resolve("/", "/lib/libc.so", Follow::NoFinal, &links)
            .unwrap();
        assert_eq!(got.guest, "/usr/lib/libc.so");
    }

    #[test]
    fn symlink_loop_is_eloop_not_a_hang() {
        let r = root();
        let links = FakeLinks::new(&[("/roots/alpine/a", "/b"), ("/roots/alpine/b", "/a")]);
        let err = r.resolve("/", "/a", Follow::Final, &links).unwrap_err();
        assert!(matches!(err, Error::SymlinkLoop(_)), "got {err:?}");
        assert_eq!(err.to_errno(), crate::error::Errno::ELOOP);
    }

    #[test]
    fn symlink_into_a_bind_lands_on_the_host() {
        let mut r = root();
        r.bind("C:\\share", "/mnt/share").unwrap();
        let links = FakeLinks::new(&[("/roots/alpine/data", "/mnt/share/db")]);
        let got = r.resolve("/", "/data", Follow::Final, &links).unwrap();
        assert!(got.is_bind());
        assert_eq!(got.host, PathBuf::from("C:\\share").join("db"));
    }

    #[test]
    fn symlink_inside_a_bind_is_read_from_the_bind() {
        let mut r = root();
        r.bind("C:\\share", "/mnt/share").unwrap();
        let links = FakeLinks::new(&[(
            &PathBuf::from("C:\\share").join("link").to_string_lossy(),
            "/etc/hosts",
        )]);
        let got = r
            .resolve("/", "/mnt/share/link", Follow::Final, &links)
            .unwrap();
        // Absolute target is guest-absolute, so it leaves the bind.
        assert_eq!(got.guest, "/etc/hosts");
        assert_eq!(got.origin, Origin::Rootfs);
    }

    #[test]
    fn root_itself_resolves_to_the_rootfs_directory() {
        let r = root();
        let got = r.resolve_lexical("/", "/").unwrap();
        assert_eq!(got.guest, "/");
        assert_eq!(got.host, PathBuf::from("/roots/alpine"));
    }

    #[test]
    fn rejects_paths_with_nul_or_over_path_max() {
        let r = root();
        assert!(r.resolve_lexical("/", "a\0b").is_err());
        assert!(r.resolve_lexical("/", &"a".repeat(PATH_MAX)).is_err());
        assert!(r.resolve_lexical("/", "").is_err());
    }

    #[test]
    fn normalize_is_idempotent() {
        for p in ["/", "/a", "/a/b", "//a//b//", "/a/./b/../c", "/../.."] {
            let once = normalize(p);
            assert_eq!(normalize(&once), once, "not idempotent for {p}");
            assert!(once.starts_with('/'));
            assert!(once == "/" || !once.ends_with('/'));
        }
    }
}
