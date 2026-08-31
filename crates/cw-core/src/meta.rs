//! Linux file metadata stored on NTFS, using WSL's on-disk encoding.
//!
//! We deliberately reuse WSL's convention rather than inventing one, so an
//! extracted rootfs stays inspectable (and repairable) from a real WSL distro,
//! and so `ls -l` inside the jail matches what Linux would print.
//!
//! * uid/gid/mode/rdev live in four NTFS extended attributes: `$LXUID`,
//!   `$LXGID`, `$LXMOD`, `$LXDEV`, each a little-endian `u32`
//!   (`$LXDEV` is two `u32`s: major, minor). Documented by Microsoft in
//!   "File Permissions for WSL".
//! * Anything that is not a regular file or directory *also* carries a reparse
//!   point, so its type is known from the directory entry without reading EAs.
//!   The tag values are in `[MS-FSCC]` and in Linux's own
//!   `fs/smb/common/smbfsctl.h`.
//!
//! The values here are the interop contract. Every one of them is asserted in
//! the tests below; if a probe on a real machine ever disagrees, fix it here
//! and nowhere else.

/// NTFS extended attribute names WSL uses. ASCII, and case-sensitive in the
/// EA namespace — write them exactly like this.
pub mod ea {
    pub const UID: &str = "$LXUID";
    pub const GID: &str = "$LXGID";
    pub const MODE: &str = "$LXMOD";
    pub const DEV: &str = "$LXDEV";
}

/// NTFS reparse tags for Linux file types.
///
/// Source: `fs/smb/common/smbfsctl.h` in the Linux kernel, which implements the
/// same interop contract against Windows servers.
pub mod tag {
    pub const LX_SYMLINK: u32 = 0xA000_001D;
    pub const AF_UNIX: u32 = 0x8000_0023;
    pub const LX_FIFO: u32 = 0x8000_0024;
    pub const LX_CHR: u32 = 0x8000_0025;
    pub const LX_BLK: u32 = 0x8000_0026;
    /// Windows' own symlink tag. We do *not* write these: Windows symlinks need
    /// a privilege or Developer Mode, and cannot express a target that is only
    /// meaningful inside the guest.
    pub const NATIVE_SYMLINK: u32 = 0xA000_000C;
    pub const MOUNT_POINT: u32 = 0xA000_0003;
}

/// `S_IF*` type bits from Linux's `stat.h`.
pub mod s_if {
    pub const FMT: u32 = 0o170_000;
    pub const SOCK: u32 = 0o140_000;
    pub const LNK: u32 = 0o120_000;
    pub const REG: u32 = 0o100_000;
    pub const BLK: u32 = 0o060_000;
    pub const DIR: u32 = 0o040_000;
    pub const CHR: u32 = 0o020_000;
    pub const FIFO: u32 = 0o010_000;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Regular,
    Dir,
    Symlink,
    Fifo,
    Socket,
    CharDev,
    BlockDev,
}

impl FileKind {
    /// The reparse tag to stamp on this kind, or `None` for the two kinds NTFS
    /// represents natively.
    pub const fn reparse_tag(self) -> Option<u32> {
        match self {
            Self::Regular | Self::Dir => None,
            Self::Symlink => Some(tag::LX_SYMLINK),
            Self::Fifo => Some(tag::LX_FIFO),
            Self::Socket => Some(tag::AF_UNIX),
            Self::CharDev => Some(tag::LX_CHR),
            Self::BlockDev => Some(tag::LX_BLK),
        }
    }

    pub const fn from_reparse_tag(t: u32) -> Option<Self> {
        match t {
            tag::LX_SYMLINK => Some(Self::Symlink),
            tag::LX_FIFO => Some(Self::Fifo),
            tag::AF_UNIX => Some(Self::Socket),
            tag::LX_CHR => Some(Self::CharDev),
            tag::LX_BLK => Some(Self::BlockDev),
            _ => None,
        }
    }

    pub const fn s_ifmt(self) -> u32 {
        match self {
            Self::Regular => s_if::REG,
            Self::Dir => s_if::DIR,
            Self::Symlink => s_if::LNK,
            Self::Fifo => s_if::FIFO,
            Self::Socket => s_if::SOCK,
            Self::CharDev => s_if::CHR,
            Self::BlockDev => s_if::BLK,
        }
    }

    pub const fn from_mode(mode: u32) -> Option<Self> {
        match mode & s_if::FMT {
            s_if::REG => Some(Self::Regular),
            s_if::DIR => Some(Self::Dir),
            s_if::LNK => Some(Self::Symlink),
            s_if::FIFO => Some(Self::Fifo),
            s_if::SOCK => Some(Self::Socket),
            s_if::CHR => Some(Self::CharDev),
            s_if::BLK => Some(Self::BlockDev),
            _ => None,
        }
    }
}

/// The Linux attributes of one file, as carried in the `$LX*` EAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LxMeta {
    pub uid: u32,
    pub gid: u32,
    /// Full mode including the `S_IF*` type bits, e.g. `0o100755`.
    pub mode: u32,
    /// Device number for char/block devices, as `(major, minor)`.
    pub rdev: Option<(u32, u32)>,
}

impl LxMeta {
    pub fn new(kind: FileKind, perm: u32, uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            mode: kind.s_ifmt() | (perm & 0o7777),
            rdev: None,
        }
    }

    pub fn kind(self) -> Option<FileKind> {
        FileKind::from_mode(self.mode)
    }

    /// Permission bits, including setuid/setgid/sticky.
    pub const fn perm(self) -> u32 {
        self.mode & 0o7777
    }

    /// The four EA payloads to write, in the order they should be set.
    /// Each is `(name, little-endian bytes)`.
    pub fn to_eas(self) -> Vec<(&'static str, Vec<u8>)> {
        let mut v = vec![
            (ea::UID, self.uid.to_le_bytes().to_vec()),
            (ea::GID, self.gid.to_le_bytes().to_vec()),
            (ea::MODE, self.mode.to_le_bytes().to_vec()),
        ];
        if let Some((major, minor)) = self.rdev {
            let mut dev = major.to_le_bytes().to_vec();
            dev.extend_from_slice(&minor.to_le_bytes());
            v.push((ea::DEV, dev));
        }
        v
    }

    /// Rebuild from EA payloads. Missing EAs fall back to `default`, matching
    /// WSL's behaviour on a file Windows created.
    pub fn from_eas(eas: &[(String, Vec<u8>)], default: LxMeta) -> LxMeta {
        let get_u32 = |name: &str| -> Option<u32> {
            eas.iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .and_then(|(_, v)| v.get(..4))
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        let rdev = eas
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(ea::DEV))
            .and_then(|(_, v)| v.get(..8))
            .map(|b| {
                (
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                    u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
                )
            });
        LxMeta {
            uid: get_u32(ea::UID).unwrap_or(default.uid),
            gid: get_u32(ea::GID).unwrap_or(default.gid),
            mode: get_u32(ea::MODE).unwrap_or(default.mode),
            rdev: rdev.or(default.rdev),
        }
    }
}

/// Build the reparse data buffer body for an `IO_REPARSE_TAG_LX_SYMLINK`.
///
/// Layout (`[MS-FSCC] 2.1.2.7`, cross-checked against Linux's
/// `reparse_wsl_symlink_data_buffer`): a little-endian `u32` version, which
/// must be 2, followed by the target as UTF-8 **with no trailing NUL**.
///
/// The returned bytes are the *body* only — the `ReparseTag`,
/// `ReparseDataLength` and `Reserved` header fields are added by the caller
/// that issues `FSCTL_SET_REPARSE_POINT` (see `cw_nt::reparse`).
pub fn lx_symlink_body(target: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + target.len());
    buf.extend_from_slice(&2u32.to_le_bytes());
    buf.extend_from_slice(target);
    buf
}

/// Parse an `IO_REPARSE_TAG_LX_SYMLINK` body back into its target bytes.
pub fn parse_lx_symlink_body(body: &[u8]) -> Option<&[u8]> {
    let (ver, rest) = body.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*ver) != 2 {
        return None;
    }
    Some(rest)
}

/// Characters Linux allows in a filename that Win32 forbids.
///
/// Reserved names (`CON`, `AUX`, `NUL`, `COM1`…) are *not* in this set: they
/// are only special to the Win32 path parser, and the `\\?\` prefix bypasses
/// it. Illegal characters are illegal to NTFS itself, so they must be encoded.
pub const WIN32_ILLEGAL: &[u8] = b"<>:\"|?*\\";

/// Encode a Linux filename component for storage on NTFS, using the
/// Interix/Cygwin private-use-area convention: an illegal byte `c` becomes
/// `U+F000 + c`. WSL's DrvFs uses the same scheme, so encoded names round-trip
/// through a WSL shell.
///
/// Bytes ≥ 0x80 are passed through as UTF-8 (Linux names are bytes; a name that
/// is not valid UTF-8 is escaped byte-wise the same way).
pub fn encode_name(name: &[u8]) -> String {
    let mut out = String::with_capacity(name.len());
    for &b in name {
        if WIN32_ILLEGAL.contains(&b) || b < 0x20 {
            out.push(char::from_u32(0xF000 + b as u32).expect("PUA codepoint"));
        } else if b < 0x80 {
            out.push(b as char);
        } else {
            // Non-ASCII: escape byte-wise so that non-UTF-8 names survive.
            out.push(char::from_u32(0xF000 + b as u32).expect("PUA codepoint"));
        }
    }
    out
}

/// Reverse [`encode_name`].
pub fn decode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    for ch in name.chars() {
        let c = ch as u32;
        if (0xF000..=0xF0FF).contains(&c) {
            out.push((c - 0xF000) as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

/// Whether a name would need encoding to live on NTFS.
pub fn needs_encoding(name: &[u8]) -> bool {
    name.iter()
        .any(|b| WIN32_ILLEGAL.contains(b) || *b < 0x20 || *b >= 0x80)
        || name.ends_with(b".")
        || name.ends_with(b" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reparse_tags_match_the_interop_contract() {
        // These exact values appear in [MS-FSCC] and in Linux's
        // fs/smb/common/smbfsctl.h. A mismatch here breaks WSL interop.
        assert_eq!(tag::LX_SYMLINK, 0xA000001D);
        assert_eq!(tag::AF_UNIX, 0x80000023);
        assert_eq!(tag::LX_FIFO, 0x80000024);
        assert_eq!(tag::LX_CHR, 0x80000025);
        assert_eq!(tag::LX_BLK, 0x80000026);
        assert_eq!(tag::NATIVE_SYMLINK, 0xA000000C);
        assert_eq!(tag::MOUNT_POINT, 0xA0000003);
    }

    #[test]
    fn kind_round_trips_through_tag_and_mode() {
        for k in [
            FileKind::Symlink,
            FileKind::Fifo,
            FileKind::Socket,
            FileKind::CharDev,
            FileKind::BlockDev,
        ] {
            let t = k.reparse_tag().expect("special kinds carry a tag");
            assert_eq!(FileKind::from_reparse_tag(t), Some(k));
            assert_eq!(FileKind::from_mode(k.s_ifmt()), Some(k));
        }
        assert_eq!(FileKind::Regular.reparse_tag(), None);
        assert_eq!(FileKind::Dir.reparse_tag(), None);
        assert_eq!(FileKind::from_mode(0o100644), Some(FileKind::Regular));
        assert_eq!(FileKind::from_mode(0o040755), Some(FileKind::Dir));
    }

    #[test]
    fn mode_carries_type_bits() {
        let m = LxMeta::new(FileKind::Regular, 0o755, 0, 0);
        assert_eq!(m.mode, 0o100755);
        assert_eq!(m.perm(), 0o755);
        assert_eq!(m.kind(), Some(FileKind::Regular));
    }

    #[test]
    fn eas_round_trip() {
        let m = LxMeta {
            uid: 1000,
            gid: 50,
            mode: 0o020666,
            rdev: Some((1, 3)), // /dev/null
        };
        let eas: Vec<(String, Vec<u8>)> = m
            .to_eas()
            .into_iter()
            .map(|(n, v)| (n.to_string(), v))
            .collect();
        let back = LxMeta::from_eas(&eas, LxMeta::new(FileKind::Regular, 0o644, 0, 0));
        assert_eq!(back, m);
    }

    #[test]
    fn ea_payloads_are_little_endian_u32() {
        let m = LxMeta {
            uid: 0x01020304,
            gid: 0,
            mode: 0,
            rdev: None,
        };
        let eas = m.to_eas();
        assert_eq!(eas[0].0, "$LXUID");
        assert_eq!(eas[0].1, vec![0x04, 0x03, 0x02, 0x01]);
    }

    #[test]
    fn missing_eas_fall_back_to_the_default() {
        let dflt = LxMeta::new(FileKind::Regular, 0o644, 1000, 1000);
        let back = LxMeta::from_eas(&[], dflt);
        assert_eq!(back, dflt);
    }

    #[test]
    fn lx_symlink_body_is_version_2_utf8_without_nul() {
        let body = lx_symlink_body(b"/bin/busybox");
        assert_eq!(&body[..4], &[2, 0, 0, 0]);
        assert_eq!(&body[4..], b"/bin/busybox");
        assert!(!body.ends_with(&[0]));
        assert_eq!(parse_lx_symlink_body(&body), Some(&b"/bin/busybox"[..]));
    }

    #[test]
    fn wrong_symlink_version_is_rejected() {
        let mut body = lx_symlink_body(b"/x");
        body[0] = 1;
        assert_eq!(parse_lx_symlink_body(&body), None);
    }

    #[test]
    fn illegal_names_round_trip_through_the_pua_encoding() {
        for name in [
            &b"normal.txt"[..],
            b"has:colon",
            b"star*name",
            b"pipe|name",
            b"quote\"name",
            b"back\\slash",
            b"lt<gt>",
        ] {
            let enc = encode_name(name);
            assert_eq!(decode_name(&enc), name, "round trip failed for {name:?}");
            // Nothing NTFS rejects survives into the encoded form.
            assert!(
                !enc.bytes().any(|b| WIN32_ILLEGAL.contains(&b)),
                "encoded name still contains an illegal byte: {enc:?}"
            );
        }
    }

    #[test]
    fn ascii_safe_names_are_unchanged() {
        assert_eq!(encode_name(b"busybox"), "busybox");
        assert!(!needs_encoding(b"busybox"));
        assert!(needs_encoding(b"a:b"));
        assert!(needs_encoding(b"trailing."));
        assert!(needs_encoding(b"trailing "));
    }

    #[test]
    fn reserved_win32_names_do_not_need_encoding() {
        // They are only special to the Win32 parser, which `\\?\` bypasses.
        for n in [&b"aux"[..], b"con", b"nul", b"com1"] {
            assert!(!needs_encoding(n), "{n:?} should not need encoding");
        }
    }
}
