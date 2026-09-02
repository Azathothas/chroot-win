//! A minimal ELF64 reader: exactly what an `x86_64` Linux program loader needs.
//!
//! Portable on purpose. Parsing is where a loader silently goes wrong, and it
//! is testable without a Windows machine, so it is tested on every host.

use cw_core::{Error, Result};

pub const EI_NIDENT: usize = 16;
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u8 = 1;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_STACK: u32 = 0x6474_E551;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const EHDR_SIZE: usize = 64;
pub const PHDR_SIZE: usize = 56;

/// The Linux page size the loader models. Guest `mmap` alignment and `AT_PAGESZ`
/// both use this. Note Windows' *allocation* granularity is 64 KiB, which is
/// why segment mapping reserves in 64 KiB blocks and commits in 4 KiB pages —
/// see PROTOTYPE.md §6.3.
pub const PAGE_SIZE: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl ProgramHeader {
    pub const fn is_readable(&self) -> bool {
        self.p_flags & PF_R != 0
    }
    pub const fn is_writable(&self) -> bool {
        self.p_flags & PF_W != 0
    }
    pub const fn is_executable(&self) -> bool {
        self.p_flags & PF_X != 0
    }

    /// The page-aligned address range this segment occupies once mapped.
    ///
    /// Returns `None` when the exclusive end address cannot be represented.
    pub fn page_range(&self) -> Option<(u64, u64)> {
        let start = self.p_vaddr & !(PAGE_SIZE - 1);
        let end = self.p_vaddr.checked_add(self.p_memsz)?;
        let end = if end % PAGE_SIZE == 0 {
            end
        } else {
            end.checked_add(PAGE_SIZE - end % PAGE_SIZE)?
        };
        Some((start, end))
    }
}

#[derive(Debug, Clone)]
pub struct Elf {
    pub e_type: u16,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub phdrs: Vec<ProgramHeader>,
}

impl Elf {
    /// Parse the headers of an ELF64 `x86_64` image.
    ///
    /// Only the ELF header and the program header table are read, so `data`
    /// may be a prefix of the file as long as it covers both.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let ident = data
            .get(..EI_NIDENT)
            .ok_or_else(|| Error::malformed("ELF", "shorter than an ELF identifier"))?;
        if ident[..4] != ELF_MAGIC {
            return Err(Error::malformed("ELF", "bad magic: not an ELF file"));
        }
        if ident[4] != ELFCLASS64 {
            return Err(Error::malformed(
                "ELF",
                "not ELFCLASS64 (a 32-bit guest would need a separate personality)",
            ));
        }
        if ident[5] != ELFDATA2LSB {
            return Err(Error::malformed("ELF", "not little-endian"));
        }
        if ident[6] != EV_CURRENT {
            return Err(Error::malformed(
                "ELF",
                format!("unknown version {}", ident[6]),
            ));
        }
        if data.len() < EHDR_SIZE {
            return Err(Error::malformed("ELF", "truncated ELF header"));
        }

        let e_type = u16(data, 16);
        let e_machine = u16(data, 18);
        if e_machine != EM_X86_64 {
            return Err(Error::malformed(
                "ELF",
                format!("machine {e_machine} is not x86_64 (62)"),
            ));
        }
        if e_type != ET_EXEC && e_type != ET_DYN {
            return Err(Error::malformed(
                "ELF",
                format!("type {e_type} is neither ET_EXEC nor ET_DYN"),
            ));
        }
        let e_entry = u64v(data, 24);
        let e_phoff = u64v(data, 32);
        let e_phentsize = u16(data, 54);
        let e_phnum = u16(data, 56);
        if e_phentsize as usize != PHDR_SIZE {
            return Err(Error::malformed(
                "ELF",
                format!("e_phentsize is {e_phentsize}, expected {PHDR_SIZE}"),
            ));
        }

        let phoff = usize::try_from(e_phoff)
            .map_err(|_| Error::malformed("ELF", "program header offset is too large"))?;
        let mut phdrs = Vec::with_capacity(e_phnum as usize);
        for i in 0..e_phnum as usize {
            let relative = i
                .checked_mul(PHDR_SIZE)
                .ok_or_else(|| Error::malformed("ELF", "program header offset overflow"))?;
            let off = phoff
                .checked_add(relative)
                .ok_or_else(|| Error::malformed("ELF", "program header offset overflow"))?;
            let end = off
                .checked_add(PHDR_SIZE)
                .ok_or_else(|| Error::malformed("ELF", "program header range overflow"))?;
            let ph = data.get(off..end).ok_or_else(|| {
                Error::malformed("ELF", format!("program header {i} past end of file"))
            })?;
            phdrs.push(ProgramHeader {
                p_type: u32v(ph, 0),
                p_flags: u32v(ph, 4),
                p_offset: u64v(ph, 8),
                p_vaddr: u64v(ph, 16),
                p_filesz: u64v(ph, 32),
                p_memsz: u64v(ph, 40),
                p_align: u64v(ph, 48),
            });
        }

        for ph in &phdrs {
            if ph.p_type == PT_LOAD && ph.p_filesz > ph.p_memsz {
                return Err(Error::malformed(
                    "ELF",
                    "PT_LOAD has p_filesz > p_memsz, which cannot be mapped",
                ));
            }
            if ph.p_type == PT_LOAD && ph.p_vaddr.checked_add(ph.p_memsz).is_none() {
                return Err(Error::malformed("ELF", "PT_LOAD virtual range overflows"));
            }
            if ph.p_type == PT_LOAD && ph.page_range().is_none() {
                return Err(Error::malformed(
                    "ELF",
                    "PT_LOAD page-aligned virtual range overflows",
                ));
            }
        }

        Ok(Self {
            e_type,
            e_entry,
            e_phoff,
            e_phentsize,
            e_phnum,
            phdrs,
        })
    }

    /// Segments to map, in address order.
    pub fn load_segments(&self) -> impl Iterator<Item = &ProgramHeader> {
        self.phdrs.iter().filter(|p| p.p_type == PT_LOAD)
    }

    /// True for a position-independent image, which the loader may place at a
    /// base of its choosing. `ET_EXEC` must be mapped at its `p_vaddr`s.
    pub const fn is_pie(&self) -> bool {
        self.e_type == ET_DYN
    }

    /// The `PT_INTERP` segment, if the image needs a dynamic loader.
    ///
    /// For Alpine this is `/lib/ld-musl-x86_64.so.1`. The right strategy is to
    /// load that interpreter and jump to *its* entry point, letting musl link
    /// the program by making syscalls we service — writing our own dynamic
    /// linker would be far more work for no benefit.
    pub fn interp(&self, data: &[u8]) -> Result<Option<String>> {
        let Some(ph) = self.phdrs.iter().find(|p| p.p_type == PT_INTERP) else {
            return Ok(None);
        };
        let start = usize::try_from(ph.p_offset)
            .map_err(|_| Error::malformed("ELF", "PT_INTERP offset is too large"))?;
        let length = usize::try_from(ph.p_filesz)
            .map_err(|_| Error::malformed("ELF", "PT_INTERP size is too large"))?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| Error::malformed("ELF", "PT_INTERP range overflows"))?;
        let raw = data
            .get(start..end)
            .ok_or_else(|| Error::malformed("ELF", "PT_INTERP past end of file"))?;
        let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
        Ok(Some(String::from_utf8_lossy(raw).into_owned()))
    }

    /// Lowest and highest page-aligned addresses across all `PT_LOAD`
    /// segments — the span the loader must reserve in one piece so that
    /// relative addressing inside the image stays valid.
    pub fn image_span(&self) -> Option<(u64, u64)> {
        let mut span: Option<(u64, u64)> = None;
        for ph in self.load_segments() {
            let (lo, hi) = ph.page_range()?;
            span = Some(match span {
                None => (lo, hi),
                Some((a, b)) => (a.min(lo), b.max(hi)),
            });
        }
        span
    }
}

fn u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32v(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64v(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;

    /// Build a synthetic but structurally valid ELF64 image, so tests do not
    /// depend on a binary checked into the tree or on the host's `/bin`.
    pub fn build(e_type: u16, segments: &[ProgramHeader], interp: Option<&str>) -> Vec<u8> {
        let mut phdrs: Vec<ProgramHeader> = segments.to_vec();
        let phoff = EHDR_SIZE as u64;
        let mut interp_off = 0usize;
        let mut tail: Vec<u8> = Vec::new();

        if let Some(s) = interp {
            let phnum = phdrs.len() + 1;
            interp_off = EHDR_SIZE + phnum * PHDR_SIZE;
            tail.extend_from_slice(s.as_bytes());
            tail.push(0);
            phdrs.push(ProgramHeader {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: interp_off as u64,
                p_vaddr: 0,
                p_filesz: (s.len() + 1) as u64,
                p_memsz: (s.len() + 1) as u64,
                p_align: 1,
            });
        }

        let mut out = vec![0u8; EHDR_SIZE];
        out[..4].copy_from_slice(&ELF_MAGIC);
        out[4] = ELFCLASS64;
        out[5] = ELFDATA2LSB;
        out[6] = EV_CURRENT;
        out[16..18].copy_from_slice(&e_type.to_le_bytes());
        out[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        out[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
        out[32..40].copy_from_slice(&phoff.to_le_bytes());
        out[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        out[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());

        for ph in &phdrs {
            let mut e = vec![0u8; PHDR_SIZE];
            e[0..4].copy_from_slice(&ph.p_type.to_le_bytes());
            e[4..8].copy_from_slice(&ph.p_flags.to_le_bytes());
            e[8..16].copy_from_slice(&ph.p_offset.to_le_bytes());
            e[16..24].copy_from_slice(&ph.p_vaddr.to_le_bytes());
            e[24..32].copy_from_slice(&ph.p_vaddr.to_le_bytes()); // p_paddr
            e[32..40].copy_from_slice(&ph.p_filesz.to_le_bytes());
            e[40..48].copy_from_slice(&ph.p_memsz.to_le_bytes());
            e[48..56].copy_from_slice(&ph.p_align.to_le_bytes());
            out.extend_from_slice(&e);
        }
        assert_eq!(out.len(), interp.map_or(out.len(), |_| interp_off));
        out.extend_from_slice(&tail);
        out
    }

    pub fn load(vaddr: u64, memsz: u64, flags: u32) -> ProgramHeader {
        ProgramHeader {
            p_type: PT_LOAD,
            p_flags: flags,
            p_offset: 0,
            p_vaddr: vaddr,
            p_filesz: memsz,
            p_memsz: memsz,
            p_align: PAGE_SIZE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::*;
    use super::*;

    #[test]
    fn parses_a_static_executable() {
        let img = build(ET_EXEC, &[load(0x400000, 0x2000, PF_R | PF_X)], None);
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.e_type, ET_EXEC);
        assert_eq!(elf.e_entry, 0x1000);
        assert_eq!(elf.load_segments().count(), 1);
        assert!(!elf.is_pie());
        assert_eq!(elf.interp(&img).unwrap(), None);
    }

    #[test]
    fn finds_the_musl_interpreter_of_a_dynamic_binary() {
        let img = build(
            ET_DYN,
            &[load(0, 0x1000, PF_R | PF_X)],
            Some("/lib/ld-musl-x86_64.so.1"),
        );
        let elf = Elf::parse(&img).unwrap();
        assert!(elf.is_pie());
        assert_eq!(
            elf.interp(&img).unwrap().as_deref(),
            Some("/lib/ld-musl-x86_64.so.1")
        );
    }

    #[test]
    fn rejects_non_elf_input() {
        assert!(Elf::parse(b"MZ\x90\x00").is_err());
        assert!(Elf::parse(b"").is_err());
        assert!(Elf::parse(&[0x7F, b'E', b'L', b'F']).is_err());
    }

    #[test]
    fn rejects_a_32_bit_or_big_endian_image() {
        let mut img = build(ET_EXEC, &[load(0x400000, 0x1000, PF_R)], None);
        img[4] = 1; // ELFCLASS32
        assert!(Elf::parse(&img).is_err());

        let mut img = build(ET_EXEC, &[load(0x400000, 0x1000, PF_R)], None);
        img[5] = 2; // ELFDATA2MSB
        assert!(Elf::parse(&img).is_err());
    }

    #[test]
    fn rejects_a_foreign_architecture() {
        let mut img = build(ET_EXEC, &[load(0x400000, 0x1000, PF_R)], None);
        img[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        let err = Elf::parse(&img).unwrap_err();
        assert!(err.to_string().contains("x86_64"), "{err}");
    }

    #[test]
    fn rejects_a_segment_whose_file_size_exceeds_its_memory_size() {
        let mut seg = load(0x400000, 0x1000, PF_R);
        seg.p_filesz = 0x2000;
        let img = build(ET_EXEC, &[seg], None);
        assert!(Elf::parse(&img).is_err());
    }

    #[test]
    fn rejects_a_truncated_program_header_table() {
        let img = build(ET_EXEC, &[load(0x400000, 0x1000, PF_R)], None);
        assert!(Elf::parse(&img[..EHDR_SIZE + 8]).is_err());
    }

    #[test]
    fn rejects_overflowing_program_header_offsets_and_virtual_ranges() {
        let mut offset = build(ET_EXEC, &[load(0x1000, 0x1000, PF_R)], None);
        offset[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(Elf::parse(&offset).is_err());

        let mut range = build(ET_EXEC, &[load(0x1000, 0x1000, PF_R)], None);
        range[EHDR_SIZE + 16..EHDR_SIZE + 24].copy_from_slice(&(u64::MAX - 0x7FF).to_le_bytes());
        range[EHDR_SIZE + 40..EHDR_SIZE + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        assert!(Elf::parse(&range).is_err());
    }

    #[test]
    fn page_range_covers_an_unaligned_segment() {
        let seg = ProgramHeader {
            p_type: PT_LOAD,
            p_flags: PF_R,
            p_offset: 0,
            p_vaddr: 0x400123,
            p_filesz: 0x10,
            p_memsz: 0x1001,
            p_align: PAGE_SIZE,
        };
        let (lo, hi) = seg.page_range().unwrap();
        assert_eq!(lo, 0x400000);
        assert_eq!(hi, 0x402000);
        assert_eq!(lo % PAGE_SIZE, 0);
        assert_eq!(hi % PAGE_SIZE, 0);
    }

    #[test]
    fn image_span_covers_every_load_segment() {
        let img = build(
            ET_EXEC,
            &[
                load(0x400000, 0x1000, PF_R | PF_X),
                load(0x600000, 0x2000, PF_R | PF_W),
            ],
            None,
        );
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.image_span(), Some((0x400000, 0x602000)));
    }

    #[test]
    fn rejects_page_rounding_and_interp_range_overflow() {
        let mut page_range = build(ET_EXEC, &[load(0x1000, 0x1000, PF_R)], None);
        page_range[EHDR_SIZE + 16..EHDR_SIZE + 24]
            .copy_from_slice(&(u64::MAX - 0x7ff).to_le_bytes());
        page_range[EHDR_SIZE + 40..EHDR_SIZE + 48].copy_from_slice(&0x7ffu64.to_le_bytes());
        assert!(Elf::parse(&page_range).is_err());

        let mut interp = build(
            ET_DYN,
            &[load(0, 0x1000, PF_R | PF_X)],
            Some("/lib/ld-musl-x86_64.so.1"),
        );
        let interp_header = EHDR_SIZE + PHDR_SIZE;
        interp[interp_header + 8..interp_header + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        let elf = Elf::parse(&interp).unwrap();
        assert!(elf.interp(&interp).is_err());
    }

    #[test]
    fn segment_flags_map_to_protections() {
        let seg = load(0, 0x1000, PF_R | PF_X);
        assert!(seg.is_readable() && seg.is_executable() && !seg.is_writable());
    }
}
