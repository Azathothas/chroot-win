//! The initial process stack: `argc`, `argv`, `envp` and the auxiliary vector.
//!
//! This is the loader's most exacting piece of work. musl reads `AT_PHDR`,
//! `AT_PHNUM`, `AT_PHENT` and `AT_BASE` to find and relocate itself, and
//! dereferences `AT_RANDOM` for stack-guard entropy before it has made a single
//! syscall — so a wrong layout shows up as a crash with no diagnostics at all.
//! Building the image as pure data, here, means it can be asserted byte for byte
//! on any host.
//!
//! Layout at entry, low address first (System V AMD64 ABI §3.4):
//!
//! ```text
//! rsp ->  argc                     u64
//!         argv[0..argc]            u64 each, pointers into the string area
//!         NULL                     u64
//!         envp[0..envc]            u64 each
//!         NULL                     u64
//!         (a_type, a_val) pairs    u64 each
//!         (AT_NULL, 0)             the terminator
//!         padding                  to reach the string area
//!         strings, AT_RANDOM bytes, platform string
//! ```
//!
//! `rsp` must be 16-byte aligned at the entry point.

use cw_core::{Error, Result};

pub const AT_NULL: u64 = 0;
pub const AT_IGNORE: u64 = 1;
pub const AT_EXECFD: u64 = 2;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_NOTELF: u64 = 10;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_PLATFORM: u64 = 15;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;
pub const AT_SYSINFO_EHDR: u64 = 33;

/// What the loader knows about the image it has just mapped, and needs to tell
/// the guest.
#[derive(Debug, Clone, Copy)]
pub struct ImageInfo {
    /// Address of the program headers *in the guest's address space*, i.e. the
    /// load base plus `e_phoff`. musl walks these to find `PT_DYNAMIC`.
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    /// Entry point of the program itself (not the interpreter).
    pub entry: u64,
    /// Load base of the `PT_INTERP` interpreter, or 0 for a static binary.
    pub interp_base: u64,
    pub uid: u64,
    pub gid: u64,
    pub euid: u64,
    pub egid: u64,
}

impl Default for ImageInfo {
    fn default() -> Self {
        Self {
            phdr: 0,
            phent: crate::elf::PHDR_SIZE as u64,
            phnum: 0,
            entry: 0,
            interp_base: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
        }
    }
}

/// A laid-out stack, ready to be written into guest memory.
#[derive(Debug, Clone)]
pub struct StackImage {
    /// Guest address the first byte of `bytes` belongs at. Equal to `rsp`.
    pub base: u64,
    /// Value to place in `rsp` at the entry point.
    pub rsp: u64,
    pub bytes: Vec<u8>,
}

impl StackImage {
    /// Read back a `u64` at a guest address, for tests and for the debugger
    /// command in the CLI.
    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(8)?;
        let b = self.bytes.get(off..end)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    }

    /// Read a NUL-terminated string at a guest address.
    pub fn read_cstr(&self, addr: u64) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let rest = self.bytes.get(off..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        Some(&rest[..end])
    }
}

/// The standard auxiliary vector for an `x86_64` Linux process.
///
/// `random` is the address of 16 bytes of entropy; the caller gets it from the
/// [`Builder`], which places the bytes in the string area.
pub fn standard_auxv(info: &ImageInfo, random: u64, platform: u64, execfn: u64) -> Vec<(u64, u64)> {
    vec![
        (AT_PHDR, info.phdr),
        (AT_PHENT, info.phent),
        (AT_PHNUM, info.phnum),
        (AT_PAGESZ, crate::elf::PAGE_SIZE),
        (AT_BASE, info.interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, info.entry),
        (AT_UID, info.uid),
        (AT_EUID, info.euid),
        (AT_GID, info.gid),
        (AT_EGID, info.egid),
        // No vdso is mapped, so no AT_SYSINFO_EHDR. musl copes: it falls back
        // to real syscalls for clock_gettime and friends, which is what we
        // want, since every syscall must reach our dispatcher anyway.
        (AT_SECURE, 0),
        (AT_RANDOM, random),
        (AT_PLATFORM, platform),
        (AT_EXECFN, execfn),
        (AT_CLKTCK, 100),
        (AT_HWCAP, 0),
        (AT_HWCAP2, 0),
    ]
}

/// Lays out the initial stack.
pub struct Builder {
    argv: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
    random: [u8; 16],
    platform: &'static str,
}

impl Builder {
    pub fn new() -> Self {
        Self {
            argv: Vec::new(),
            envp: Vec::new(),
            random: [0; 16],
            platform: "x86_64",
        }
    }

    pub fn arg(mut self, a: impl AsRef<[u8]>) -> Self {
        self.argv.push(a.as_ref().to_vec());
        self
    }

    pub fn args<I: IntoIterator<Item = S>, S: AsRef<[u8]>>(mut self, args: I) -> Self {
        self.argv
            .extend(args.into_iter().map(|a| a.as_ref().to_vec()));
        self
    }

    /// Add one `NAME=VALUE` entry.
    pub fn env(mut self, e: impl AsRef<[u8]>) -> Self {
        self.envp.push(e.as_ref().to_vec());
        self
    }

    pub fn envs<I: IntoIterator<Item = S>, S: AsRef<[u8]>>(mut self, envs: I) -> Self {
        self.envp
            .extend(envs.into_iter().map(|e| e.as_ref().to_vec()));
        self
    }

    /// The 16 bytes `AT_RANDOM` points at. Tests pass a fixed value; the real
    /// loader must pass actual entropy, since musl derives its stack canary
    /// from these bytes.
    pub fn random(mut self, r: [u8; 16]) -> Self {
        self.random = r;
        self
    }

    /// Lay the stack out ending at `stack_top` (exclusive, and 16-byte
    /// aligned).
    pub fn build(self, stack_top: u64, info: &ImageInfo) -> Result<StackImage> {
        if stack_top % 16 != 0 {
            return Err(Error::malformed(
                "stack",
                "stack_top must be 16-byte aligned",
            ));
        }
        if self.argv.is_empty() {
            return Err(Error::malformed("stack", "argv must have at least argv[0]"));
        }
        for s in self.argv.iter().chain(&self.envp) {
            if s.contains(&0) {
                return Err(Error::malformed(
                    "stack",
                    "argv/envp entries must not contain NUL",
                ));
            }
        }

        // --- string area, from the top down ---
        let mut strings: Vec<u8> = Vec::new();
        // Addresses are filled in once the area's base is known, so record
        // offsets from the *start* of the string area first.
        let mut argv_off = Vec::with_capacity(self.argv.len());
        for a in &self.argv {
            argv_off.push(strings.len());
            strings.extend_from_slice(a);
            strings.push(0);
        }
        let mut envp_off = Vec::with_capacity(self.envp.len());
        for e in &self.envp {
            envp_off.push(strings.len());
            strings.extend_from_slice(e);
            strings.push(0);
        }
        let platform_off = strings.len();
        strings.extend_from_slice(self.platform.as_bytes());
        strings.push(0);
        // AT_RANDOM must be 8-aligned in practice; align it explicitly.
        while strings.len() % 8 != 0 {
            strings.push(0);
        }
        let random_off = strings.len();
        strings.extend_from_slice(&self.random);
        while strings.len() % 16 != 0 {
            strings.push(0);
        }

        let strings_len = u64::try_from(strings.len())
            .map_err(|_| Error::malformed("stack", "string area is too large"))?;
        let strings_base = stack_top
            .checked_sub(strings_len)
            .ok_or_else(|| Error::malformed("stack", "string area exceeds stack top"))?;
        let argv_addr: Vec<u64> = argv_off.iter().map(|o| strings_base + *o as u64).collect();
        let envp_addr: Vec<u64> = envp_off.iter().map(|o| strings_base + *o as u64).collect();
        let random_addr = strings_base + random_off as u64;
        let platform_addr = strings_base + platform_off as u64;
        // AT_EXECFN is conventionally argv[0]'s string.
        let execfn_addr = argv_addr[0];

        let auxv = standard_auxv(info, random_addr, platform_addr, execfn_addr);

        // --- vector area ---
        let pointer_bytes = self
            .argv
            .len()
            .checked_add(1)
            .and_then(|count| count.checked_add(self.envp.len().checked_add(1)?))
            .and_then(|count| count.checked_mul(8))
            .ok_or_else(|| Error::malformed("stack", "argv/envp vector size overflow"))?;
        let auxv_bytes = auxv
            .len()
            .checked_add(1)
            .and_then(|count| count.checked_mul(16))
            .ok_or_else(|| Error::malformed("stack", "auxv size overflow"))?;
        let vec_len = 8usize
            .checked_add(pointer_bytes)
            .and_then(|length| length.checked_add(auxv_bytes))
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| Error::malformed("stack", "initial vector is too large"))?;
        let vector_base = strings_base
            .checked_sub(vec_len)
            .ok_or_else(|| Error::malformed("stack", "initial vectors exceed stack top"))?;
        let rsp = vector_base & !15u64;

        let image_len = usize::try_from(stack_top - rsp)
            .map_err(|_| Error::malformed("stack", "initial image is too large for this host"))?;
        let mut bytes = vec![0u8; image_len];
        let mut w = Writer {
            bytes: &mut bytes,
            at: 0,
        };
        w.u64(argv_addr.len() as u64);
        for a in &argv_addr {
            w.u64(*a);
        }
        w.u64(0);
        for e in &envp_addr {
            w.u64(*e);
        }
        w.u64(0);
        for (k, v) in &auxv {
            w.u64(*k);
            w.u64(*v);
        }
        w.u64(AT_NULL);
        w.u64(0);

        // The strings sit at the very top, whatever padding is left between.
        let strings_at = usize::try_from(strings_base - rsp)
            .map_err(|_| Error::malformed("stack", "string offset is too large"))?;
        bytes[strings_at..].copy_from_slice(&strings);

        Ok(StackImage {
            base: rsp,
            rsp,
            bytes,
        })
    }
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

struct Writer<'a> {
    bytes: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn u64(&mut self, v: u64) {
        self.bytes[self.at..self.at + 8].copy_from_slice(&v.to_le_bytes());
        self.at += 8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOP: u64 = 0x7fff_0000_0000;

    fn info() -> ImageInfo {
        ImageInfo {
            phdr: 0x400040,
            phent: 56,
            phnum: 9,
            entry: 0x401000,
            interp_base: 0x7f00_0000_0000,
            ..ImageInfo::default()
        }
    }

    fn build() -> StackImage {
        Builder::new()
            .args(["/bin/busybox", "cat", "/etc/alpine-release"])
            .envs(["PATH=/usr/bin:/bin", "HOME=/root"])
            .random([0xAB; 16])
            .build(TOP, &info())
            .unwrap()
    }

    #[test]
    fn rsp_is_sixteen_byte_aligned() {
        let s = build();
        assert_eq!(s.rsp % 16, 0, "rsp {:#x} is misaligned", s.rsp);
    }

    #[test]
    fn argc_sits_at_rsp() {
        let s = build();
        assert_eq!(s.read_u64(s.rsp), Some(3));
    }

    #[test]
    fn argv_pointers_reach_the_right_strings() {
        let s = build();
        let expect = [&b"/bin/busybox"[..], b"cat", b"/etc/alpine-release"];
        for (i, want) in expect.iter().enumerate() {
            let ptr = s.read_u64(s.rsp + 8 + 8 * i as u64).unwrap();
            assert_eq!(s.read_cstr(ptr), Some(*want), "argv[{i}]");
        }
        // argv is NULL-terminated.
        assert_eq!(s.read_u64(s.rsp + 8 + 8 * 3), Some(0));
    }

    #[test]
    fn envp_follows_argv_and_is_null_terminated() {
        let s = build();
        let envp_at = s.rsp + 8 + 8 * (3 + 1);
        assert_eq!(
            s.read_cstr(s.read_u64(envp_at).unwrap()),
            Some(&b"PATH=/usr/bin:/bin"[..])
        );
        assert_eq!(
            s.read_cstr(s.read_u64(envp_at + 8).unwrap()),
            Some(&b"HOME=/root"[..])
        );
        assert_eq!(s.read_u64(envp_at + 16), Some(0));
    }

    /// Walk the auxv the way musl does and collect it into a map.
    fn auxv_of(s: &StackImage) -> std::collections::HashMap<u64, u64> {
        let argc = s.read_u64(s.rsp).unwrap();
        let mut at = s.rsp + 8 + 8 * (argc + 1);
        while s.read_u64(at) != Some(0) {
            at += 8;
        }
        at += 8; // past the envp NULL
        let mut map = std::collections::HashMap::new();
        loop {
            let k = s.read_u64(at).unwrap();
            let v = s.read_u64(at + 8).unwrap();
            if k == AT_NULL {
                break;
            }
            map.insert(k, v);
            at += 16;
        }
        map
    }

    #[test]
    fn auxv_carries_what_musl_needs_to_relocate_itself() {
        let s = build();
        let aux = auxv_of(&s);
        let i = info();
        assert_eq!(aux.get(&AT_PHDR), Some(&i.phdr));
        assert_eq!(aux.get(&AT_PHENT), Some(&56));
        assert_eq!(aux.get(&AT_PHNUM), Some(&9));
        assert_eq!(aux.get(&AT_ENTRY), Some(&i.entry));
        assert_eq!(aux.get(&AT_BASE), Some(&i.interp_base));
        assert_eq!(aux.get(&AT_PAGESZ), Some(&4096));
    }

    #[test]
    fn at_random_points_at_sixteen_readable_bytes() {
        let s = build();
        let addr = *auxv_of(&s).get(&AT_RANDOM).unwrap();
        let off = (addr - s.base) as usize;
        assert_eq!(&s.bytes[off..off + 16], &[0xAB; 16]);
        assert_eq!(addr % 8, 0, "AT_RANDOM should be aligned");
    }

    #[test]
    fn at_platform_and_execfn_are_real_strings() {
        let s = build();
        let aux = auxv_of(&s);
        assert_eq!(s.read_cstr(aux[&AT_PLATFORM]), Some(&b"x86_64"[..]));
        assert_eq!(s.read_cstr(aux[&AT_EXECFN]), Some(&b"/bin/busybox"[..]));
    }

    #[test]
    fn the_image_ends_exactly_at_stack_top() {
        let s = build();
        assert_eq!(s.base + s.bytes.len() as u64, TOP);
    }

    #[test]
    fn every_pointer_lands_inside_the_image() {
        let s = build();
        let lo = s.base;
        let hi = s.base + s.bytes.len() as u64;
        let argc = s.read_u64(s.rsp).unwrap();
        for i in 0..argc {
            let p = s.read_u64(s.rsp + 8 + 8 * i).unwrap();
            assert!(
                (lo..hi).contains(&p),
                "argv[{i}] = {p:#x} escapes the stack image"
            );
        }
        for (k, v) in auxv_of(&s) {
            if matches!(k, AT_RANDOM | AT_PLATFORM | AT_EXECFN) {
                assert!(
                    (lo..hi).contains(&v),
                    "aux {k} = {v:#x} escapes the stack image"
                );
            }
        }
    }

    #[test]
    fn empty_argv_is_rejected() {
        assert!(Builder::new().build(TOP, &info()).is_err());
    }

    #[test]
    fn misaligned_stack_top_is_rejected() {
        assert!(Builder::new().arg("x").build(TOP + 1, &info()).is_err());
    }

    #[test]
    fn undersized_stack_top_is_rejected_without_panicking() {
        let error = Builder::new()
            .arg("too large")
            .build(16, &info())
            .unwrap_err();
        assert!(error.to_string().contains("stack top"), "{error}");
    }

    #[test]
    fn stack_image_readers_reject_overflowing_addresses() {
        let image = StackImage {
            base: 0,
            rsp: 0,
            bytes: vec![0; 8],
        };
        assert_eq!(image.read_u64(u64::MAX), None);
        assert_eq!(image.read_cstr(u64::MAX), None);
    }

    #[test]
    fn embedded_nul_is_rejected() {
        assert!(Builder::new().arg("a\0b").build(TOP, &info()).is_err());
    }

    #[test]
    fn a_static_binary_gets_at_base_zero() {
        let s = Builder::new()
            .arg("/bin/busybox")
            .build(
                TOP,
                &ImageInfo {
                    interp_base: 0,
                    ..info()
                },
            )
            .unwrap();
        assert_eq!(auxv_of(&s).get(&AT_BASE), Some(&0));
    }
}
