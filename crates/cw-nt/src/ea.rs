//! `FILE_FULL_EA_INFORMATION` buffers — the wire format for NTFS extended
//! attributes, and therefore for the `$LXUID`/`$LXGID`/`$LXMOD`/`$LXDEV`
//! metadata described in `cw_core::meta`.
//!
//! The Win32 EA surface (`BackupRead`/`BackupWrite`) is too coarse to set a
//! single attribute, so the real work goes through `NtSetEaFile` /
//! `NtQueryEaFile`, which take these buffers directly.
//!
//! The encoder and parser are deliberately platform-independent: the buffer
//! layout is the part that is easy to get subtly wrong (alignment, the
//! `NextEntryOffset` chain, the NUL after the name that is *not* counted in
//! `EaNameLength`), and it can all be tested without a Windows machine.
//!
//! ```text
//! typedef struct _FILE_FULL_EA_INFORMATION {
//!     ULONG  NextEntryOffset;   // 0 for the last entry
//!     UCHAR  Flags;
//!     UCHAR  EaNameLength;      // bytes, NOT counting the trailing NUL
//!     USHORT EaValueLength;     // bytes
//!     CHAR   EaName[1];         // ASCII, NUL-terminated
//!     // UCHAR EaValue[EaValueLength] follows immediately after the NUL
//! } FILE_FULL_EA_INFORMATION;
//! ```

use cw_core::{Error, Result};

/// Header size before `EaName`: 4 + 1 + 1 + 2.
const HEADER: usize = 8;

/// Entries are 4-byte aligned; `NextEntryOffset` must land on that boundary.
const ALIGN: usize = 4;

/// Encode `(name, value)` pairs into one `FILE_FULL_EA_INFORMATION` chain,
/// ready for `NtSetEaFile`.
///
/// Names are ASCII and are upper-cased, matching how NTFS stores them.
/// Passing an empty `value` deletes that attribute, which is the documented
/// meaning of a zero-length EA value.
pub fn encode(entries: &[(&str, Vec<u8>)]) -> Result<Vec<u8>> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut buf: Vec<u8> = Vec::new();
    for (i, (name, value)) in entries.iter().enumerate() {
        if !name.is_ascii() || name.is_empty() || name.len() > u8::MAX as usize {
            return Err(Error::malformed("EA name", format!("{name:?}")));
        }
        if value.len() > u16::MAX as usize {
            return Err(Error::malformed(
                "EA value",
                format!("{} bytes", value.len()),
            ));
        }
        let start = buf.len();
        let entry_len = HEADER + name.len() + 1 + value.len();
        let is_last = i == entries.len() - 1;
        let next = if is_last { 0 } else { align_up(entry_len) };

        buf.extend_from_slice(&(next as u32).to_le_bytes()); // NextEntryOffset
        buf.push(0); // Flags
        buf.push(name.len() as u8); // EaNameLength, excluding the NUL
        buf.extend_from_slice(&(value.len() as u16).to_le_bytes()); // EaValueLength
        buf.extend_from_slice(name.to_ascii_uppercase().as_bytes());
        buf.push(0); // the NUL EaNameLength does not count
        buf.extend_from_slice(value);
        if !is_last {
            buf.resize(start + next, 0);
        }
    }
    Ok(buf)
}

/// Parse a `FILE_FULL_EA_INFORMATION` chain as returned by `NtQueryEaFile`.
///
/// Malformed input yields an error rather than a partial list: a truncated
/// chain means the caller's buffer was too small, which is a bug, not data.
pub fn decode(buf: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        let rest = buf
            .get(off..)
            .filter(|r| r.len() >= HEADER)
            .ok_or_else(|| Error::malformed("EA buffer", format!("truncated at {off}")))?;
        let next = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let name_len = rest[5] as usize;
        let value_len = u16::from_le_bytes([rest[6], rest[7]]) as usize;

        let name_start = HEADER;
        let value_start = name_start + name_len + 1;
        let end = value_start + value_len;
        if rest.len() < end {
            return Err(Error::malformed(
                "EA buffer",
                format!("entry at {off} needs {end} bytes, {} available", rest.len()),
            ));
        }
        let name = String::from_utf8_lossy(&rest[name_start..name_start + name_len]).into_owned();
        out.push((name, rest[value_start..end].to_vec()));

        if next == 0 {
            break;
        }
        off += next;
    }
    Ok(out)
}

const fn align_up(n: usize) -> usize {
    n.div_ceil(ALIGN) * ALIGN
}

/// Encode the `$LX*` attributes for one file.
pub fn encode_lx(meta: cw_core::LxMeta) -> Result<Vec<u8>> {
    let eas = meta.to_eas();
    encode(&eas)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cw_core::meta::{ea, FileKind};
    use cw_core::LxMeta;

    #[test]
    fn single_entry_round_trips() {
        let buf = encode(&[("$LXUID", vec![1, 0, 0, 0])]).unwrap();
        let back = decode(&buf).unwrap();
        assert_eq!(back, vec![("$LXUID".to_string(), vec![1, 0, 0, 0])]);
    }

    #[test]
    fn name_length_excludes_the_nul_terminator() {
        let buf = encode(&[("$LXUID", vec![])]).unwrap();
        assert_eq!(buf[5] as usize, "$LXUID".len());
        // ...but the NUL is still present in the buffer.
        assert_eq!(buf[HEADER + "$LXUID".len()], 0);
    }

    #[test]
    fn last_entry_has_zero_next_offset() {
        let buf = encode(&[("A", vec![1]), ("B", vec![2])]).unwrap();
        let first_next = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_ne!(first_next, 0);
        let second = &buf[first_next..];
        assert_eq!(
            u32::from_le_bytes([second[0], second[1], second[2], second[3]]),
            0
        );
    }

    #[test]
    fn entries_are_four_byte_aligned() {
        // "A" gives an 8 + 1 + 1 + 1 = 11 byte entry, which must pad to 12.
        let buf = encode(&[("A", vec![9]), ("B", vec![9])]).unwrap();
        let next = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_eq!(next % 4, 0, "NextEntryOffset {next} is not 4-byte aligned");
        assert_eq!(next, 12);
    }

    #[test]
    fn names_are_stored_upper_case() {
        let buf = encode(&[("$lxuid", vec![])]).unwrap();
        let back = decode(&buf).unwrap();
        assert_eq!(back[0].0, "$LXUID");
    }

    #[test]
    fn all_four_lx_attributes_round_trip() {
        let meta = LxMeta {
            uid: 0,
            gid: 0,
            mode: 0o020666,
            rdev: Some((1, 3)),
        };
        let buf = encode_lx(meta).unwrap();
        let back = decode(&buf).unwrap();
        let names: Vec<&str> = back.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec![ea::UID, ea::GID, ea::MODE, ea::DEV]);
        assert_eq!(
            LxMeta::from_eas(&back, LxMeta::new(FileKind::Regular, 0, 0, 0)),
            meta
        );
    }

    #[test]
    fn a_regular_file_writes_three_attributes_not_four() {
        let meta = LxMeta::new(FileKind::Regular, 0o644, 0, 0);
        let back = decode(&encode_lx(meta).unwrap()).unwrap();
        assert_eq!(back.len(), 3);
        assert!(!back.iter().any(|(n, _)| n == ea::DEV));
    }

    #[test]
    fn empty_input_encodes_to_an_empty_buffer() {
        assert!(encode(&[]).unwrap().is_empty());
    }

    #[test]
    fn truncated_buffer_is_rejected() {
        let buf = encode(&[("$LXUID", vec![1, 2, 3, 4])]).unwrap();
        assert!(decode(&buf[..buf.len() - 2]).is_err());
        assert!(decode(&buf[..4]).is_err());
    }

    #[test]
    fn non_ascii_name_is_rejected() {
        assert!(encode(&[("$LXÜID", vec![])]).is_err());
    }
}
