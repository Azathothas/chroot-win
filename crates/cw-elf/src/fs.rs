//! Root-backed host filesystem state for Linux syscall emulation.
//!
//! Guest paths are resolved by [`Root`] before any host file API is called.
//! The initial M4 slice is deliberately read-only; write/create flags fail
//! explicitly until their Linux semantics can be implemented safely.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use cw_core::{Errno, Follow, LinkReader, Result, Root};

/// Linux x86-64 `O_LARGEFILE`. It is a no-op on this 64-bit runtime.
pub const O_LARGEFILE: u64 = 0x8000;
/// Linux x86-64 `O_CLOEXEC`. There is no guest exec boundary in M4 yet.
pub const O_CLOEXEC: u64 = 0x80000;

struct HostLinks;

impl LinkReader for HostLinks {
    fn read_link(&self, host: &Path) -> Result<Option<Vec<u8>>> {
        #[cfg(windows)]
        {
            let path = host
                .to_str()
                .ok_or_else(|| cw_core::Error::BadGuestPath("non-Unicode host path".into()))?;
            cw_nt::fs::read_guest_symlink(path)
        }
        #[cfg(not(windows))]
        {
            let metadata = match std::fs::symlink_metadata(host) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            if !metadata.file_type().is_symlink() {
                return Ok(None);
            }
            let target = std::fs::read_link(host)?;
            Ok(Some(target.as_os_str().as_encoded_bytes().to_vec()))
        }
    }
}

/// A single guest task's rooted file-descriptor table.
pub struct RootFileSystem {
    root: Root,
    cwd: String,
    files: BTreeMap<i32, File>,
}

impl RootFileSystem {
    pub fn new(root: Root) -> Self {
        Self {
            root,
            cwd: "/".to_string(),
            files: BTreeMap::new(),
        }
    }

    pub fn root(&self) -> &Root {
        &self.root
    }

    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// Open the observed M4 read-only flag subset and allocate a guest fd.
    pub fn open_file(&mut self, path: &str, flags: u64) -> core::result::Result<i32, Errno> {
        let allowed = O_LARGEFILE | O_CLOEXEC;
        if flags & !allowed != 0 {
            return Err(Errno::EINVAL);
        }
        let resolved = self
            .root
            .resolve(&self.cwd, path, Follow::Final, &HostLinks)
            .map_err(|error| error.to_errno())?;
        let file = File::open(&resolved.host).map_err(|error| Errno::from_io(&error))?;
        let fd = self.allocate_fd()?;
        self.files.insert(fd, file);
        Ok(fd)
    }

    pub fn read_file(&mut self, fd: i32, buffer: &mut [u8]) -> core::result::Result<usize, Errno> {
        self.files
            .get_mut(&fd)
            .ok_or(Errno::EBADF)?
            .read(buffer)
            .map_err(|error| Errno::from_io(&error))
    }

    pub fn close_file(&mut self, fd: i32) -> core::result::Result<(), Errno> {
        self.files.remove(&fd).map(|_| ()).ok_or(Errno::EBADF)
    }

    fn allocate_fd(&self) -> core::result::Result<i32, Errno> {
        let mut fd = 3i32;
        while self.files.contains_key(&fd) {
            fd = fd.checked_add(1).ok_or(Errno::EMFILE)?;
        }
        Ok(fd)
    }
}

impl crate::runtime::SyscallHost for RootFileSystem {
    fn write(&mut self, _fd: i32, _bytes: &[u8]) -> core::result::Result<usize, Errno> {
        Err(Errno::EBADF)
    }

    fn open(&mut self, path: &str, flags: u64, _mode: u32) -> core::result::Result<i32, Errno> {
        self.open_file(path, flags)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Fixture {
        path: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("cw-elf-rootfs-{}-{nonce}", std::process::id()));
            std::fs::create_dir_all(path.join("etc")).unwrap();
            std::fs::write(path.join("etc").join("alpine-release"), b"3.24.1\n").unwrap();
            Self { path }
        }

        fn filesystem(&self) -> RootFileSystem {
            RootFileSystem::new(Root::new(&self.path))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn read_only_open_is_rooted_clamped_and_allocates_guest_descriptors() {
        let fixture = Fixture::new();
        let mut filesystem = fixture.filesystem();

        let first = filesystem
            .open_file("/../../etc/alpine-release", O_LARGEFILE)
            .unwrap();
        let second = filesystem
            .open_file("/etc/alpine-release", O_CLOEXEC)
            .unwrap();
        assert_eq!((first, second), (3, 4));

        let mut buffer = [0u8; 16];
        let count = filesystem.read_file(first, &mut buffer).unwrap();
        assert_eq!(&buffer[..count], b"3.24.1\n");
        filesystem.close_file(first).unwrap();
        assert_eq!(filesystem.read_file(first, &mut buffer), Err(Errno::EBADF));
    }

    #[test]
    fn unsupported_open_flags_and_missing_files_map_to_linux_errnos() {
        let fixture = Fixture::new();
        let mut filesystem = fixture.filesystem();

        assert_eq!(
            filesystem.open_file("/etc/alpine-release", 1),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            filesystem.open_file("/missing", O_LARGEFILE),
            Err(Errno::ENOENT)
        );
    }
}
