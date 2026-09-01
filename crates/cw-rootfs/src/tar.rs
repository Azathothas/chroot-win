//! Dependency-free ustar/PAX reader with traversal-safe paths.

use cw_core::{Error, FileKind, LxMeta, Result};

const BLOCK: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    HardLink,
    Fifo,
    CharDevice { major: u32, minor: u32 },
    BlockDevice { major: u32, minor: u32 },
}

impl EntryKind {
    pub fn file_kind(&self) -> FileKind {
        match self {
            Self::File | Self::HardLink => FileKind::Regular,
            Self::Directory => FileKind::Dir,
            Self::Symlink => FileKind::Symlink,
            Self::Fifo => FileKind::Fifo,
            Self::CharDevice { .. } => FileKind::CharDev,
            Self::BlockDevice { .. } => FileKind::BlockDev,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Relative Linux path, normalized to `/` separators.
    pub path: Vec<u8>,
    pub kind: EntryKind,
    pub link: Vec<u8>,
    pub data: Vec<u8>,
    pub meta: LxMeta,
}

/// Parse a complete tar archive. Unsupported metadata records are consumed;
/// unsupported filesystem object types fail closed rather than being guessed.
pub fn parse(input: &[u8]) -> Result<Vec<Entry>> {
    let mut at = 0usize;
    let mut entries = Vec::new();
    let mut pax = Pax::default();
    let mut global = Pax::default();
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut zero_blocks = 0;

    while at.checked_add(BLOCK).is_some_and(|end| end <= input.len()) {
        let header: &[u8; BLOCK] = input[at..at + BLOCK].try_into().unwrap();
        at += BLOCK;
        if header.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            if zero_blocks == 2 {
                return Ok(entries);
            }
            continue;
        }
        zero_blocks = 0;
        verify_checksum(header)?;
        let size = number(&header[124..136], "tar size")?;
        let size_usize =
            usize::try_from(size).map_err(|_| Error::malformed("tar", "entry is too large"))?;
        let end = at
            .checked_add(size_usize)
            .ok_or_else(|| Error::malformed("tar", "entry size overflow"))?;
        if end > input.len() {
            return Err(Error::malformed("tar", "entry payload is truncated"));
        }
        let payload = &input[at..end];
        at = end
            .checked_add((BLOCK - size_usize % BLOCK) % BLOCK)
            .ok_or_else(|| Error::malformed("tar", "entry padding overflow"))?;
        if at > input.len() {
            return Err(Error::malformed("tar", "entry padding is truncated"));
        }

        match header[156] {
            b'x' => {
                pax = parse_pax(payload)?;
                continue;
            }
            b'g' => {
                global.merge(parse_pax(payload)?);
                continue;
            }
            b'L' => {
                long_name = Some(trim_record(payload).to_vec());
                continue;
            }
            b'K' => {
                long_link = Some(trim_record(payload).to_vec());
                continue;
            }
            _ => {}
        }

        let header_path = joined_name(header);
        let path = pax
            .path
            .take()
            .or_else(|| global.path.clone())
            .or_else(|| long_name.take())
            .unwrap_or(header_path);
        let path = safe_path(&path)?;
        if path.is_empty() {
            pax = Pax::default();
            continue;
        }
        let link = pax
            .linkpath
            .take()
            .or_else(|| global.linkpath.clone())
            .or_else(|| long_link.take())
            .unwrap_or_else(|| field(&header[157..257]).to_vec());
        let header_mode = number_u32(&header[100..108], "tar mode")?;
        let mode = pax.mode.take().or(global.mode).unwrap_or(header_mode);
        let header_uid = number_u32(&header[108..116], "tar uid")?;
        let uid = pax.uid.take().or(global.uid).unwrap_or(header_uid);
        let header_gid = number_u32(&header[116..124], "tar gid")?;
        let gid = pax.gid.take().or(global.gid).unwrap_or(header_gid);
        let kind = match header[156] {
            0 | b'0' | b'7' => EntryKind::File,
            b'1' => EntryKind::HardLink,
            b'2' => EntryKind::Symlink,
            b'3' => EntryKind::CharDevice {
                major: number_u32(&header[329..337], "tar device major")?,
                minor: number_u32(&header[337..345], "tar device minor")?,
            },
            b'4' => EntryKind::BlockDevice {
                major: number_u32(&header[329..337], "tar device major")?,
                minor: number_u32(&header[337..345], "tar device minor")?,
            },
            b'5' => EntryKind::Directory,
            b'6' => EntryKind::Fifo,
            other => {
                return Err(Error::malformed(
                    "tar",
                    format!("unsupported entry type 0x{other:02x}"),
                ))
            }
        };
        let mut meta = LxMeta::new(kind.file_kind(), mode, uid, gid);
        if let EntryKind::CharDevice { major, minor } | EntryKind::BlockDevice { major, minor } =
            kind
        {
            meta.rdev = Some((major, minor));
        }
        entries.push(Entry {
            path,
            kind,
            link,
            data: if matches!(header[156], 0 | b'0' | b'7') {
                payload.to_vec()
            } else {
                Vec::new()
            },
            meta,
        });
        pax = Pax::default();
    }
    if zero_blocks > 0 || at == input.len() {
        Ok(entries)
    } else {
        Err(Error::malformed("tar", "trailing partial header"))
    }
}

fn verify_checksum(header: &[u8; BLOCK]) -> Result<()> {
    let stored = number(&header[148..156], "tar checksum")?;
    let unsigned: u64 = header
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                b' ' as u64
            } else {
                b as u64
            }
        })
        .sum();
    let signed: i64 = header
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                b' ' as i64
            } else {
                (b as i8) as i64
            }
        })
        .sum();
    if stored != unsigned && stored as i64 != signed {
        return Err(Error::malformed(
            "tar",
            format!("checksum mismatch: expected {stored}, computed {unsigned}"),
        ));
    }
    Ok(())
}

fn number(field: &[u8], what: &'static str) -> Result<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        if field[0] & 0x40 != 0 {
            return Err(Error::malformed(what, "negative base-256 number"));
        }
        let mut value = 0u64;
        for (index, &byte) in field.iter().enumerate() {
            let byte = if index == 0 { byte & 0x7F } else { byte };
            value = value
                .checked_mul(256)
                .and_then(|value| value.checked_add(u64::from(byte)))
                .ok_or_else(|| Error::malformed(what, "base-256 number overflows u64"))?;
        }
        return Ok(value);
    }
    let start = field
        .iter()
        .position(|byte| !matches!(byte, 0 | b' '))
        .unwrap_or(field.len());
    let value = &field[start..];
    let digits = value
        .iter()
        .take_while(|byte| matches!(byte, b'0'..=b'7'))
        .count();
    if digits == 0 {
        if value.iter().all(|byte| matches!(byte, 0 | b' ')) {
            return Ok(0);
        }
        return Err(Error::malformed(what, "invalid octal number"));
    }
    if value[digits..].iter().any(|byte| !matches!(byte, 0 | b' ')) {
        return Err(Error::malformed(what, "invalid bytes after octal number"));
    }
    let text = core::str::from_utf8(&value[..digits])
        .map_err(|_| Error::malformed(what, "number is not ASCII"))?;
    u64::from_str_radix(text, 8).map_err(|_| Error::malformed(what, "invalid octal number"))
}

fn number_u32(field: &[u8], what: &'static str) -> Result<u32> {
    let value = number(field, what)?;
    u32::try_from(value).map_err(|_| Error::malformed(what, "number exceeds u32"))
}

fn field(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes[..end]
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(&[], |last| &bytes[..=last])
}

fn joined_name(header: &[u8; BLOCK]) -> Vec<u8> {
    let prefix = field(&header[345..500]);
    let name = field(&header[..100]);
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut out = prefix.to_vec();
        out.push(b'/');
        out.extend_from_slice(name);
        out
    }
}

/// Reject absolute paths and parent components before any host path is built.
pub fn safe_path(path: &[u8]) -> Result<Vec<u8>> {
    if path.starts_with(b"/") || path.starts_with(b"\\") || path.get(1) == Some(&b':') {
        return Err(Error::malformed("tar path", "absolute path is forbidden"));
    }
    let mut out = Vec::new();
    for part in path.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            return Err(Error::malformed(
                "tar path",
                "parent traversal is forbidden",
            ));
        }
        if part.contains(&0) {
            return Err(Error::malformed("tar path", "NUL byte"));
        }
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    Ok(out)
}

fn trim_record(data: &[u8]) -> &[u8] {
    let end = data
        .iter()
        .rposition(|byte| !matches!(byte, 0 | b'\n'))
        .map_or(0, |index| index + 1);
    &data[..end]
}

#[derive(Clone, Default)]
struct Pax {
    path: Option<Vec<u8>>,
    linkpath: Option<Vec<u8>>,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
}

impl Pax {
    fn merge(&mut self, other: Self) {
        if other.path.is_some() {
            self.path = other.path;
        }
        if other.linkpath.is_some() {
            self.linkpath = other.linkpath;
        }
        if other.uid.is_some() {
            self.uid = other.uid;
        }
        if other.gid.is_some() {
            self.gid = other.gid;
        }
        if other.mode.is_some() {
            self.mode = other.mode;
        }
    }
}

fn parse_pax(mut data: &[u8]) -> Result<Pax> {
    let mut out = Pax::default();
    while !data.is_empty() {
        let space = data
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| Error::malformed("PAX header", "record has no length"))?;
        let len = core::str::from_utf8(&data[..space])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(|| Error::malformed("PAX header", "invalid record length"))?;
        if len <= space + 1 || len > data.len() || data[len - 1] != b'\n' {
            return Err(Error::malformed(
                "PAX header",
                "record length is inconsistent",
            ));
        }
        let record = &data[space + 1..len - 1];
        let equals = record
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| Error::malformed("PAX header", "record has no equals sign"))?;
        let (key, rest) = record.split_at(equals);
        let value = &rest[1..];
        match key {
            b"path" => out.path = Some(value.to_vec()),
            b"linkpath" => out.linkpath = Some(value.to_vec()),
            b"uid" => out.uid = Some(decimal(value, "PAX uid")?),
            b"gid" => out.gid = Some(decimal(value, "PAX gid")?),
            b"mode" => out.mode = Some(decimal(value, "PAX mode")?),
            _ => {}
        }
        data = &data[len..];
    }
    Ok(out)
}

fn decimal(value: &[u8], what: &'static str) -> Result<u32> {
    core::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::malformed(what, "invalid decimal number"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(name: &[u8], kind: u8, link: &[u8], data: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0001000\0");
        h[116..124].copy_from_slice(b"0001000\0");
        let size = format!("{:011o}\0", data.len());
        h[124..136].copy_from_slice(size.as_bytes());
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].fill(b' ');
        let sum: u64 = h.iter().map(|&b| b as u64).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut out = h.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(512), 0);
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn rejects_junk_and_overflow_in_numeric_fields() {
        assert!(number(b"000001x\0", "test number").is_err());
        assert!(number(
            &[0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            "test number"
        )
        .is_err());
        assert!(number_u32(b"40000000000\0", "test number").is_err());
    }

    #[test]
    fn reads_regular_file_and_metadata() {
        let entries = parse(&archive(b"etc/alpine-release", b'0', b"", b"3.24.1\n")).unwrap();
        assert_eq!(entries[0].path, b"etc/alpine-release");
        assert_eq!(entries[0].data, b"3.24.1\n");
        assert_eq!(entries[0].meta.perm(), 0o755);
        assert_eq!(entries[0].meta.uid, 512);
    }

    #[test]
    fn reads_symlink_without_following_it() {
        let entries = parse(&archive(b"bin/sh", b'2', b"busybox", b"")).unwrap();
        assert_eq!(entries[0].kind, EntryKind::Symlink);
        assert_eq!(entries[0].link, b"busybox");
    }

    #[test]
    fn traversal_and_absolute_paths_are_rejected() {
        for path in [
            &b"../host"[..],
            b"a/../../host",
            b"/etc/passwd",
            b"C:/Windows",
        ] {
            assert!(parse(&archive(path, b'0', b"", b"x")).is_err(), "{path:?}");
        }
    }

    #[test]
    fn bad_checksum_is_rejected() {
        let mut tar = archive(b"x", b'0', b"", b"x");
        tar[0] ^= 1;
        assert!(parse(&tar).unwrap_err().to_string().contains("checksum"));
    }

    #[test]
    fn truncated_payload_is_rejected() {
        let mut tar = archive(b"x", b'0', b"", b"abc");
        tar.truncate(513);
        assert!(parse(&tar).is_err());
    }
}
