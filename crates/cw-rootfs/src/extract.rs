//! Apply a parsed rootfs to a fresh NTFS directory.

use crate::tar::{Entry, EntryKind};
use cw_core::meta::encode_name;
use cw_core::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, Copy)]
pub struct Report {
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub hard_links: usize,
    pub skipped_special: usize,
    pub case_sensitive: bool,
}

/// Extract into an existing empty directory. Archive paths are encoded one
/// component at a time and the target must be fresh, so no pre-existing host
/// symlink or reparse point can redirect an extraction outside it.
pub fn apply(entries: &[Entry], root: &Path) -> Result<Report> {
    if !root.is_absolute() {
        return Err(Error::BadRootfs(format!(
            "{}: extraction target must be absolute",
            root.display()
        )));
    }
    std::fs::create_dir_all(root)?;
    if std::fs::read_dir(root)?.next().is_some() {
        return Err(Error::BadRootfs(format!(
            "{}: extraction target is not empty",
            root.display()
        )));
    }
    let extended = cw_nt::path::to_extended(&root.to_string_lossy())?;
    let root = PathBuf::from(extended);
    let mut report = Report {
        case_sensitive: cw_nt::fs::set_case_sensitive(&root.to_string_lossy(), true).is_ok(),
        ..Report::default()
    };
    validate_unique_paths(entries)?;
    validate_links(entries)?;
    validate_case(entries, &root, report.case_sensitive)?;

    for entry in entries
        .iter()
        .filter(|e| matches!(e.kind, EntryKind::Directory))
    {
        let path = host_path(&root, &entry.path);
        std::fs::create_dir_all(&path)?;
        if report.case_sensitive {
            cw_nt::fs::set_case_sensitive(&path.to_string_lossy(), true)?;
        }
        stamp(&path, entry)?;
        report.directories += 1;
    }
    for entry in entries.iter().filter(|e| matches!(e.kind, EntryKind::File)) {
        let path = host_path(&root, &entry.path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        file.write_all(&entry.data)?;
        drop(file);
        report.files += 1;
    }
    // Stamp files in a separate pass. This gives filesystem and endpoint
    // filters time to release newly written images before NtSetEaFile runs.
    for entry in entries.iter().filter(|e| matches!(e.kind, EntryKind::File)) {
        stamp(&host_path(&root, &entry.path), entry)?;
    }
    for entry in entries
        .iter()
        .filter(|e| matches!(e.kind, EntryKind::Symlink))
    {
        let path = host_path(&root, &entry.path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let file = cw_nt::fs::open_for_meta(&path.to_string_lossy(), true)?;
        let reparse = cw_nt::reparse::lx_symlink(&entry.link)?;
        cw_nt::fs::set_reparse_point(&file, &reparse)?;
        drop(file);
        stamp(&path, entry)?;
        report.symlinks += 1;
    }
    for entry in entries
        .iter()
        .filter(|e| matches!(e.kind, EntryKind::HardLink))
    {
        let path = host_path(&root, &entry.path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let target = host_path(&root, &resolve_hard_link(entries, &entry.link)?);
        if std::fs::hard_link(&target, &path).is_err() {
            let mut source = std::fs::File::open(&target)?;
            let mut destination = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            std::io::copy(&mut source, &mut destination)?;
        }
        stamp(&path, entry)?;
        report.hard_links += 1;
    }
    report.skipped_special = entries
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EntryKind::Fifo | EntryKind::CharDevice { .. } | EntryKind::BlockDevice { .. }
            )
        })
        .count();
    Ok(report)
}

fn validate_unique_paths(entries: &[Entry]) -> Result<()> {
    let mut seen = HashSet::new();
    for entry in entries {
        if !seen.insert(entry.path.clone()) {
            return Err(Error::BadRootfs(format!(
                "duplicate archive path {}",
                String::from_utf8_lossy(&entry.path)
            )));
        }
    }
    Ok(())
}

fn host_path(root: &Path, guest: &[u8]) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in guest.split(|&b| b == b'/') {
        out.push(encode_name(part));
    }
    out
}

fn validate_case(entries: &[Entry], root: &Path, case_sensitive: bool) -> Result<()> {
    if case_sensitive {
        return Ok(());
    }
    let mut seen = HashMap::<String, String>::new();
    for entry in entries {
        let mut path = root.to_path_buf();
        for component in entry.path.split(|&b| b == b'/') {
            path.push(encode_name(component));
            let exact = path.to_string_lossy().into_owned();
            let folded = exact.to_lowercase();
            if let Some(previous) = seen.insert(folded, exact.clone()) {
                if previous != exact {
                    return Err(Error::BadRootfs(format!(
                        "{exact}: case-collides with {previous} on a case-insensitive volume"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_links(entries: &[Entry]) -> Result<()> {
    for link in entries
        .iter()
        .filter(|entry| matches!(entry.kind, EntryKind::Symlink))
    {
        let mut prefix = link.path.clone();
        prefix.push(b'/');
        if entries.iter().any(|entry| entry.path.starts_with(&prefix)) {
            return Err(Error::BadRootfs(format!(
                "archive entry descends through symlink {}",
                String::from_utf8_lossy(&link.path)
            )));
        }
    }
    for link in entries
        .iter()
        .filter(|entry| matches!(entry.kind, EntryKind::HardLink))
    {
        resolve_hard_link(entries, &link.link)?;
    }
    Ok(())
}

fn resolve_hard_link(entries: &[Entry], initial: &[u8]) -> Result<Vec<u8>> {
    let mut target = crate::tar::safe_path(initial)?;
    let mut seen = HashSet::new();
    loop {
        if !seen.insert(target.clone()) {
            return Err(Error::BadRootfs("hard-link cycle in archive".into()));
        }
        let entry = entries
            .iter()
            .find(|entry| entry.path == target)
            .ok_or_else(|| {
                Error::BadRootfs(format!(
                    "hard-link target {} is absent",
                    String::from_utf8_lossy(&target)
                ))
            })?;
        match entry.kind {
            EntryKind::File => return Ok(target),
            EntryKind::HardLink => target = crate::tar::safe_path(&entry.link)?,
            _ => {
                return Err(Error::BadRootfs(format!(
                    "hard-link target {} is not a regular file",
                    String::from_utf8_lossy(&target)
                )))
            }
        }
    }
}

fn stamp(path: &Path, entry: &Entry) -> Result<()> {
    let handle = cw_nt::fs::open_for_meta(&path.to_string_lossy(), true).map_err(|error| {
        Error::BadRootfs(format!("{}: metadata open failed: {error}", path.display()))
    })?;
    let eas = entry.meta.to_eas();
    let delays_ms = [0, 50, 250, 1_000, 4_000];
    for (attempt, delay) in delays_ms.into_iter().enumerate() {
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        match cw_nt::fs::set_eas(&handle, &eas) {
            Ok(()) => return Ok(()),
            Err(error)
                if attempt + 1 < delays_ms.len()
                    && matches!(&error, Error::Host { code: 5, .. }) => {}
            Err(error) => {
                return Err(Error::BadRootfs(format!(
                    "{}: metadata write failed: {error}",
                    path.display()
                )))
            }
        }
    }
    unreachable!("the bounded metadata retry loop always returns")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cw_core::LxMeta;

    fn entry(path: &[u8], kind: EntryKind, link: &[u8]) -> Entry {
        let meta = LxMeta::new(kind.file_kind(), 0o755, 0, 0);
        Entry {
            path: path.to_vec(),
            kind,
            link: link.to_vec(),
            data: Vec::new(),
            meta,
        }
    }

    #[test]
    fn rejects_entries_below_archive_symlinks() {
        let entries = [
            entry(b"escape", EntryKind::Symlink, b"../outside"),
            entry(b"escape/file", EntryKind::File, b""),
        ];
        assert!(validate_links(&entries).is_err());
    }

    #[test]
    fn resolves_hard_link_chains_to_regular_files() {
        let entries = [
            entry(b"file", EntryKind::File, b""),
            entry(b"link-a", EntryKind::HardLink, b"file"),
            entry(b"link-b", EntryKind::HardLink, b"link-a"),
        ];
        assert_eq!(resolve_hard_link(&entries, b"link-b").unwrap(), b"file");
    }

    #[test]
    fn rejects_duplicate_paths_before_a_hard_link_can_overwrite() {
        let entries = [
            entry(b"file", EntryKind::File, b""),
            entry(b"file", EntryKind::HardLink, b"target"),
            entry(b"target", EntryKind::File, b""),
        ];
        let error = validate_unique_paths(&entries).unwrap_err();
        assert!(error.to_string().contains("duplicate archive path file"));
    }

    #[test]
    fn detects_collisions_in_implicit_parent_components() {
        let entries = [
            entry(b"Usr/bin/tool", EntryKind::File, b""),
            entry(b"usr/lib/data", EntryKind::File, b""),
        ];
        assert!(validate_case(&entries, Path::new(r"C:\root"), false).is_err());
    }

    #[test]
    fn stamps_regular_files_with_a_writable_metadata_handle() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let scratch = std::env::temp_dir().join(format!(
            "chroot-win-regular-file-ea-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&scratch).unwrap();
        let path = scratch.join("regular-file");
        std::fs::write(&path, b"payload").unwrap();
        let entry = entry(b"regular-file", EntryKind::File, b"");

        stamp(&path, &entry).unwrap();

        let handle = cw_nt::fs::open_for_meta(&path.to_string_lossy(), false).unwrap();
        let eas = cw_nt::fs::get_eas(&handle).unwrap();
        let actual = LxMeta::from_eas(
            &eas,
            LxMeta::new(cw_core::FileKind::Regular, 0, u32::MAX, u32::MAX),
        );
        assert_eq!(actual, entry.meta);
        drop(handle);
        std::fs::remove_dir_all(scratch).unwrap();
    }
}
