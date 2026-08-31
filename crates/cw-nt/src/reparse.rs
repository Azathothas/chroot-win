//! `REPARSE_DATA_BUFFER` construction for the WSL/LX file types.
//!
//! A rootfs is mostly symlinks, and NTFS has no native way to store a Linux
//! symlink whose target is only meaningful inside the guest. WSL solves this
//! with `IO_REPARSE_TAG_LX_SYMLINK`, and we use the same encoding so the tree
//! stays readable from a real WSL distro.
//!
//! ```text
//! typedef struct _REPARSE_DATA_BUFFER {
//!     ULONG  ReparseTag;
//!     USHORT ReparseDataLength;   // bytes of DataBuffer
//!     USHORT Reserved;            // 0
//!     UCHAR  DataBuffer[1];
//! } REPARSE_DATA_BUFFER;
//! ```
//!
//! LX tags are Microsoft-owned (high bit set), so they use this layout rather
//! than `REPARSE_GUID_DATA_BUFFER`.
//!
//! Encoding lives here, unconditionally compiled, so the byte layout is tested
//! on every host. The `FSCTL_SET_REPARSE_POINT` call that consumes it is in
//! `crate::fs` and is Windows-only.

use cw_core::meta::{self, tag, FileKind};
use cw_core::{Error, Result};

/// `MAXIMUM_REPARSE_DATA_BUFFER_SIZE` from `winnt.h`.
pub const MAX_REPARSE_DATA: usize = 16 * 1024;

const HEADER: usize = 8;

/// Build a complete `REPARSE_DATA_BUFFER` for a Linux symlink.
pub fn lx_symlink(target: &[u8]) -> Result<Vec<u8>> {
    build(tag::LX_SYMLINK, &meta::lx_symlink_body(target))
}

/// Build the (empty-bodied) `REPARSE_DATA_BUFFER` for a FIFO, socket, or
/// device node.
///
/// These carry **no** reparse data at all — the device numbers live in the
/// `$LXDEV` extended attribute, not in the reparse point. Linux's SMB client
/// rejects a non-zero body for these tags, so writing one would break interop.
pub fn lx_special(kind: FileKind) -> Result<Vec<u8>> {
    let t = match kind {
        FileKind::Fifo | FileKind::Socket | FileKind::CharDev | FileKind::BlockDev => kind
            .reparse_tag()
            .expect("special kinds always carry a tag"),
        _ => {
            return Err(Error::malformed(
                "reparse kind",
                format!("{kind:?} is not a reparse-backed type"),
            ))
        }
    };
    build(t, &[])
}

fn build(tag: u32, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > u16::MAX as usize || HEADER + body.len() > MAX_REPARSE_DATA {
        return Err(Error::malformed(
            "reparse buffer",
            format!("{} bytes exceeds the 16 KiB limit", body.len()),
        ));
    }
    let mut buf = Vec::with_capacity(HEADER + body.len());
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&(body.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    buf.extend_from_slice(body);
    Ok(buf)
}

/// The tag and body of a `REPARSE_DATA_BUFFER` returned by
/// `FSCTL_GET_REPARSE_POINT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed<'a> {
    pub tag: u32,
    pub body: &'a [u8],
}

pub fn parse(buf: &[u8]) -> Result<Parsed<'_>> {
    if buf.len() < HEADER {
        return Err(Error::malformed(
            "reparse buffer",
            format!("{} bytes", buf.len()),
        ));
    }
    let tag = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let len = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    let body = buf
        .get(HEADER..HEADER + len)
        .ok_or_else(|| Error::malformed("reparse buffer", "ReparseDataLength past end"))?;
    Ok(Parsed { tag, body })
}

/// Read a Linux symlink target out of a reparse buffer, or `None` if the
/// buffer is some other kind of reparse point.
pub fn read_lx_symlink_target(buf: &[u8]) -> Result<Option<Vec<u8>>> {
    let p = parse(buf)?;
    if p.tag != tag::LX_SYMLINK {
        return Ok(None);
    }
    meta::parse_lx_symlink_body(p.body)
        .map(|t| Some(t.to_vec()))
        .ok_or_else(|| Error::malformed("LX symlink", "version is not 2"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_buffer_has_the_documented_layout() {
        let buf = lx_symlink(b"/bin/busybox").unwrap();
        assert_eq!(&buf[0..4], &0xA000001Du32.to_le_bytes());
        // 4 byte version + 12 byte target
        assert_eq!(u16::from_le_bytes([buf[4], buf[5]]), 16);
        assert_eq!(
            u16::from_le_bytes([buf[6], buf[7]]),
            0,
            "Reserved must be 0"
        );
        assert_eq!(&buf[8..12], &2u32.to_le_bytes(), "version must be 2");
        assert_eq!(&buf[12..], b"/bin/busybox");
    }

    #[test]
    fn symlink_target_round_trips() {
        for target in [&b"/bin/busybox"[..], b"busybox", b"../../lib/libc.so"] {
            let buf = lx_symlink(target).unwrap();
            assert_eq!(
                read_lx_symlink_target(&buf).unwrap().as_deref(),
                Some(target)
            );
        }
    }

    #[test]
    fn device_nodes_carry_an_empty_body() {
        // Linux's SMB client treats a non-zero body for these tags as
        // malformed; the device numbers belong in $LXDEV.
        for kind in [
            FileKind::Fifo,
            FileKind::Socket,
            FileKind::CharDev,
            FileKind::BlockDev,
        ] {
            let buf = lx_special(kind).unwrap();
            assert_eq!(buf.len(), 8, "{kind:?} body should be empty");
            assert_eq!(u16::from_le_bytes([buf[4], buf[5]]), 0);
            let p = parse(&buf).unwrap();
            assert_eq!(p.tag, kind.reparse_tag().unwrap());
            assert!(p.body.is_empty());
        }
    }

    #[test]
    fn regular_and_dir_are_not_reparse_backed() {
        assert!(lx_special(FileKind::Regular).is_err());
        assert!(lx_special(FileKind::Dir).is_err());
        assert!(lx_special(FileKind::Symlink).is_err());
    }

    #[test]
    fn a_non_lx_tag_reads_back_as_not_a_symlink() {
        let buf = build(tag::MOUNT_POINT, b"whatever").unwrap();
        assert_eq!(read_lx_symlink_target(&buf).unwrap(), None);
    }

    #[test]
    fn oversized_target_is_rejected_not_truncated() {
        let huge = vec![b'a'; MAX_REPARSE_DATA];
        assert!(lx_symlink(&huge).is_err());
    }

    #[test]
    fn truncated_buffer_is_rejected() {
        let buf = lx_symlink(b"/bin/sh").unwrap();
        assert!(parse(&buf[..4]).is_err());
        assert!(parse(&buf[..buf.len() - 1]).is_err());
    }
}
