//! Portable loading for the Strategy B interpreter.
//!
//! M3 loads fixed-address `ET_EXEC` images into [`Memory`]. M4 adds static PIE:
//! `ET_DYN` without `PT_INTERP` is relocated by a checked load bias. Images
//! that actually name an interpreter remain an explicit M5 error.

use cw_core::{Error, Result};

use crate::auxv::{Builder as StackBuilder, ImageInfo, StackImage};
use crate::cpu::Registers;
use crate::elf::{Elf, ProgramHeader, ET_EXEC, PAGE_SIZE, PT_LOAD};
use crate::memory::{Memory, Protection};

pub const DEFAULT_STACK_TOP: u64 = 0x0000_7fff_ffff_0000;
pub const DEFAULT_STACK_SIZE: u64 = 8 * 1024 * 1024;
pub const DEFAULT_PIE_BASE: u64 = 0x0000_5555_5555_0000;

#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub stack_top: u64,
    /// Size of the writable guest stack mapping below `stack_top`.
    pub stack_size: u64,
    /// Load bias for static PIE. Ignored for fixed-address `ET_EXEC` images.
    pub pie_base: u64,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub random: [u8; 16],
}

impl LoadOptions {
    pub fn new(argv0: impl AsRef<[u8]>) -> Self {
        Self {
            stack_top: DEFAULT_STACK_TOP,
            stack_size: DEFAULT_STACK_SIZE,
            pie_base: DEFAULT_PIE_BASE,
            argv: vec![argv0.as_ref().to_vec()],
            envp: Vec::new(),
            random: [0; 16],
        }
    }

    pub fn arg(mut self, argument: impl AsRef<[u8]>) -> Self {
        self.argv.push(argument.as_ref().to_vec());
        self
    }

    pub fn env(mut self, variable: impl AsRef<[u8]>) -> Self {
        self.envp.push(variable.as_ref().to_vec());
        self
    }

    pub const fn random(mut self, random: [u8; 16]) -> Self {
        self.random = random;
        self
    }

    pub const fn pie_base(mut self, pie_base: u64) -> Self {
        self.pie_base = pie_base;
        self
    }

    pub const fn stack_size(mut self, stack_size: u64) -> Self {
        self.stack_size = stack_size;
        self
    }
}

#[derive(Debug, Clone)]
pub struct LoadedProgram {
    pub memory: Memory,
    pub registers: Registers,
    pub image_info: ImageInfo,
    pub stack: StackImage,
}

/// Load one static x86-64 ELF executable for the interpreter.
pub fn load_static(image: &[u8], options: LoadOptions) -> Result<LoadedProgram> {
    let elf = Elf::parse(image)?;
    if elf.interp(image)?.is_some() {
        return Err(Error::NotImplemented {
            what: "PT_INTERP ELF loading",
            milestone: "M5",
        });
    }
    let load_bias = if elf.e_type == ET_EXEC {
        0
    } else {
        if options.pie_base % PAGE_SIZE != 0 {
            return Err(Error::malformed(
                "ELF load bias",
                format!("PIE base {:#x} is not page-aligned", options.pie_base),
            ));
        }
        options.pie_base
    };

    let mut memory = Memory::new();
    let mut mapped = 0usize;
    for segment in elf.load_segments() {
        if segment.p_memsz == 0 {
            continue;
        }
        validate_alignment(segment)?;
        let file_bytes = segment_file_bytes(image, segment)?;
        let address = relocated(segment.p_vaddr, load_bias, "PT_LOAD address")?;
        memory.map(
            address,
            file_bytes,
            segment.p_memsz,
            Protection::new(
                segment.is_readable(),
                segment.is_writable(),
                segment.is_executable(),
            ),
        )?;
        mapped += 1;
    }
    if mapped == 0 {
        return Err(Error::malformed("ELF", "no non-empty PT_LOAD segments"));
    }

    let phdr = program_header_address(&elf, load_bias)?;
    let table_len = u64::from(elf.e_phentsize)
        .checked_mul(u64::from(elf.e_phnum))
        .ok_or_else(|| Error::malformed("ELF", "program-header table size overflow"))?;
    let table_len = usize::try_from(table_len)
        .map_err(|_| Error::malformed("ELF", "program-header table is too large"))?;
    // The guest dynamic loader reads this table through AT_PHDR. Requiring it
    // to be readable now turns a broken image into a loader error rather than
    // a later opaque guest fault.
    memory.read(phdr, table_len)?;
    // Likewise, never start a task at an unmapped or non-executable address.
    let entry = relocated(elf.e_entry, load_bias, "entry point")?;
    memory.fetch(entry, 1)?;

    let image_info = ImageInfo {
        phdr,
        phent: u64::from(elf.e_phentsize),
        phnum: u64::from(elf.e_phnum),
        entry,
        interp_base: 0,
        ..ImageInfo::default()
    };
    if options.stack_size == 0 || options.stack_size % PAGE_SIZE != 0 {
        return Err(Error::malformed(
            "stack mapping",
            format!(
                "stack size {:#x} must be nonzero and page-aligned",
                options.stack_size
            ),
        ));
    }
    let stack_bottom = options
        .stack_top
        .checked_sub(options.stack_size)
        .ok_or_else(|| Error::malformed("stack mapping", "stack base underflow"))?;
    let stack = StackBuilder::new()
        .args(options.argv.iter().map(Vec::as_slice))
        .envs(options.envp.iter().map(Vec::as_slice))
        .random(options.random)
        .build(options.stack_top, &image_info)?;
    if stack.base < stack_bottom {
        return Err(Error::malformed(
            "stack mapping",
            format!(
                "initial stack image {:#x}..{:#x} exceeds {:#x}-byte mapping",
                stack.base, options.stack_top, options.stack_size
            ),
        ));
    }
    memory.map(
        stack_bottom,
        &[],
        options.stack_size,
        Protection::READ_WRITE,
    )?;
    memory.write(stack.base, &stack.bytes)?;

    Ok(LoadedProgram {
        registers: Registers::at_entry(entry, stack.rsp),
        memory,
        image_info,
        stack,
    })
}

fn validate_alignment(segment: &ProgramHeader) -> Result<()> {
    if segment.p_align > 1 && !segment.p_align.is_power_of_two() {
        return Err(Error::malformed(
            "ELF",
            format!(
                "PT_LOAD alignment {:#x} is not a power of two",
                segment.p_align
            ),
        ));
    }
    if segment.p_align > 1
        && segment.p_vaddr % segment.p_align != segment.p_offset % segment.p_align
    {
        return Err(Error::malformed(
            "ELF",
            format!(
                "PT_LOAD offset {:#x} and address {:#x} disagree modulo alignment {:#x}",
                segment.p_offset, segment.p_vaddr, segment.p_align
            ),
        ));
    }
    Ok(())
}

fn segment_file_bytes<'a>(image: &'a [u8], segment: &ProgramHeader) -> Result<&'a [u8]> {
    let end = segment
        .p_offset
        .checked_add(segment.p_filesz)
        .ok_or_else(|| Error::malformed("ELF", "PT_LOAD file range overflow"))?;
    let start = usize::try_from(segment.p_offset)
        .map_err(|_| Error::malformed("ELF", "PT_LOAD offset is too large"))?;
    let end =
        usize::try_from(end).map_err(|_| Error::malformed("ELF", "PT_LOAD end is too large"))?;
    image
        .get(start..end)
        .ok_or_else(|| Error::malformed("ELF", "PT_LOAD data extends past end of file"))
}

fn program_header_address(elf: &Elf, load_bias: u64) -> Result<u64> {
    let table_len = u64::from(elf.e_phentsize)
        .checked_mul(u64::from(elf.e_phnum))
        .ok_or_else(|| Error::malformed("ELF", "program-header table size overflow"))?;
    let table_end = elf
        .e_phoff
        .checked_add(table_len)
        .ok_or_else(|| Error::malformed("ELF", "program-header table range overflow"))?;
    for segment in elf.phdrs.iter().filter(|segment| segment.p_type == PT_LOAD) {
        let segment_end = segment
            .p_offset
            .checked_add(segment.p_filesz)
            .ok_or_else(|| Error::malformed("ELF", "PT_LOAD file range overflow"))?;
        if elf.e_phoff >= segment.p_offset && table_end <= segment_end {
            let offset = elf.e_phoff - segment.p_offset;
            let address = segment
                .p_vaddr
                .checked_add(offset)
                .ok_or_else(|| Error::malformed("ELF", "AT_PHDR address overflow"))?;
            return relocated(address, load_bias, "AT_PHDR address");
        }
    }
    Err(Error::malformed(
        "ELF",
        "program-header table is not present in a PT_LOAD segment",
    ))
}

fn relocated(address: u64, load_bias: u64, what: &'static str) -> Result<u64> {
    address
        .checked_add(load_bias)
        .ok_or_else(|| Error::malformed("ELF", format!("{what} overflow")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{run_until_syscall, Cpu, Interpreter};
    use crate::elf::{
        fixture, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_DYN, EV_CURRENT, PF_R, PF_X,
        PHDR_SIZE,
    };
    use crate::syscall;

    const IMAGE_BASE: u64 = 0x0040_0000;
    const ENTRY: u64 = 0x0040_1000;
    const CODE_OFFSET: usize = 0x1000;

    fn static_image(code: &[u8], tail: &[u8], bss_len: u64) -> Vec<u8> {
        let file_len = CODE_OFFSET + code.len() + tail.len();
        let mut image = vec![0u8; file_len];
        image[..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELFCLASS64;
        image[5] = ELFDATA2LSB;
        image[6] = EV_CURRENT;
        image[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        image[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        image[20..24].copy_from_slice(&1u32.to_le_bytes());
        image[24..32].copy_from_slice(&ENTRY.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        image[52..54].copy_from_slice(&64u16.to_le_bytes());
        image[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes());

        let ph = 64usize;
        image[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        image[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        image[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        image[ph + 16..ph + 24].copy_from_slice(&IMAGE_BASE.to_le_bytes());
        image[ph + 24..ph + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
        image[ph + 32..ph + 40].copy_from_slice(&(file_len as u64).to_le_bytes());
        image[ph + 40..ph + 48].copy_from_slice(&(file_len as u64 + bss_len).to_le_bytes());
        image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        image[CODE_OFFSET..CODE_OFFSET + code.len()].copy_from_slice(code);
        image[CODE_OFFSET + code.len()..].copy_from_slice(tail);
        image
    }

    fn hello_code(message_len: usize) -> Vec<u8> {
        let mut code = vec![
            0xB8, 1, 0, 0, 0, // mov eax, SYS_write
            0xBF, 1, 0, 0, 0, // mov edi, STDOUT_FILENO
            0x48, 0x8D, 0x35, 0, 0, 0, 0, // lea rsi, [rip + message]
            0xBA, 0, 0, 0, 0, // mov edx, message_len
            0x0F, 0x05, // syscall
        ];
        let message_address = ENTRY + code.len() as u64;
        let after_lea = ENTRY + 17;
        let displacement = i32::try_from(message_address - after_lea).unwrap();
        code[13..17].copy_from_slice(&displacement.to_le_bytes());
        code[18..22].copy_from_slice(&(message_len as u32).to_le_bytes());
        code
    }

    #[test]
    fn maps_segments_bss_and_the_initial_stack() {
        let image = static_image(&[0xCC], b"data", 16);
        let mut loaded = load_static(
            &image,
            LoadOptions::new("/bin/hello")
                .arg("argument")
                .env("LANG=C")
                .random([0xA5; 16]),
        )
        .unwrap();
        assert_eq!(loaded.registers.rip, ENTRY);
        assert_eq!(loaded.registers.rsp, loaded.stack.rsp);
        assert_eq!(loaded.image_info.phdr, IMAGE_BASE + 64);
        assert_eq!(loaded.memory.fetch(ENTRY, 1).unwrap(), &[0xCC]);
        assert_eq!(loaded.memory.read(ENTRY + 1, 4).unwrap(), b"data");
        let bss = IMAGE_BASE + image.len() as u64;
        assert_eq!(loaded.memory.read(bss, 16).unwrap(), &[0; 16]);
        assert_eq!(loaded.memory.read_u64(loaded.registers.rsp).unwrap(), 2);
        assert_eq!(
            loaded.memory.read(loaded.registers.rsp - 8, 8).unwrap(),
            &[0; 8]
        );
        loaded
            .memory
            .write(loaded.registers.rsp - 8, b"return!!")
            .unwrap();
        assert_eq!(
            loaded.memory.read(loaded.registers.rsp - 8, 8).unwrap(),
            b"return!!"
        );
        assert!(loaded.memory.fetch(loaded.registers.rsp, 1).is_err());
    }

    #[test]
    fn stack_mapping_size_is_checked_and_configurable() {
        let image = static_image(&[0xCC], &[], 0);
        let loaded = load_static(
            &image,
            LoadOptions::new("small-stack").stack_size(PAGE_SIZE),
        )
        .unwrap();
        assert!(loaded.memory.read(DEFAULT_STACK_TOP - PAGE_SIZE, 1).is_ok());
        assert!(loaded
            .memory
            .read(DEFAULT_STACK_TOP - PAGE_SIZE - 1, 1)
            .is_err());

        for size in [0, PAGE_SIZE - 1] {
            let error =
                load_static(&image, LoadOptions::new("bad-stack").stack_size(size)).unwrap_err();
            assert!(error.to_string().contains("page-aligned"), "{error}");
        }

        let error = load_static(
            &image,
            LoadOptions {
                stack_top: PAGE_SIZE,
                ..LoadOptions::new("underflow").stack_size(PAGE_SIZE * 2)
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("base underflow"), "{error}");
    }

    #[test]
    fn a_static_hello_elf_reaches_and_exposes_its_first_write() {
        let message = b"hello from a mapped ELF\n";
        let code = hello_code(message.len());
        let image = static_image(&code, message, 0);
        let mut loaded = load_static(&image, LoadOptions::new("/bin/hello")).unwrap();
        let mut cpu = Interpreter::new(loaded.registers);
        let request = run_until_syscall(&mut cpu, &mut loaded.memory, 8).unwrap();

        assert_eq!(request.nr, 1);
        assert_eq!(syscall::name_of(request.nr as u32), "write");
        assert_eq!(request.args[0], 1);
        assert_eq!(request.args[2], message.len() as u64);
        assert_eq!(
            loaded
                .memory
                .read(request.args[1], request.args[2] as usize)
                .unwrap(),
            message
        );
        assert_eq!(cpu.registers().rip, ENTRY + code.len() as u64);
    }

    #[test]
    fn out_of_file_images_fail_explicitly() {
        let mut truncated = static_image(&[0xCC], &[], 0);
        let claimed = truncated.len() as u64 + 1;
        truncated[96..104].copy_from_slice(&claimed.to_le_bytes());
        truncated[104..112].copy_from_slice(&claimed.to_le_bytes());
        let error = load_static(&truncated, LoadOptions::new("truncated")).unwrap_err();
        assert!(error.to_string().contains("past end of file"), "{error}");
    }

    #[test]
    fn rejects_non_power_of_two_segment_alignment() {
        let mut image = static_image(&[0xCC], &[], 0);
        image[112..120].copy_from_slice(&3u64.to_le_bytes());
        let error = load_static(&image, LoadOptions::new("bad-alignment")).unwrap_err();
        assert!(error.to_string().contains("power of two"), "{error}");
    }

    #[test]
    fn a_static_pie_is_relocated_but_an_interpreter_remains_m5() {
        let mut pie = static_image(&[0xCC], &[], 0);
        pie[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        let base = 0x6000_0000;
        let loaded = load_static(&pie, LoadOptions::new("pie").pie_base(base)).unwrap();
        assert_eq!(loaded.registers.rip, base + ENTRY);
        assert_eq!(loaded.image_info.entry, base + ENTRY);
        assert_eq!(loaded.image_info.phdr, base + IMAGE_BASE + 64);
        assert_eq!(loaded.memory.fetch(base + ENTRY, 1).unwrap(), &[0xCC]);

        let dynamic = fixture::build(
            ET_DYN,
            &[fixture::load(0, 0x1000, PF_R | PF_X)],
            Some("/lib/ld-musl-x86_64.so.1"),
        );
        let error = load_static(&dynamic, LoadOptions::new("dynamic")).unwrap_err();
        assert!(error.to_string().contains("PT_INTERP"), "{error}");
        assert!(error.to_string().contains("M5"), "{error}");
    }

    #[test]
    fn pie_bias_must_be_aligned_and_must_not_overflow() {
        let mut pie = static_image(&[0xCC], &[], 0);
        pie[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        let error = load_static(&pie, LoadOptions::new("pie").pie_base(0x1234)).unwrap_err();
        assert!(error.to_string().contains("page-aligned"), "{error}");

        let error =
            load_static(&pie, LoadOptions::new("pie").pie_base(!(PAGE_SIZE - 1))).unwrap_err();
        assert!(error.to_string().contains("overflow"), "{error}");
    }

    #[test]
    fn the_entry_point_must_be_executable() {
        let mut image = static_image(&[0xCC], &[], 0);
        image[68..72].copy_from_slice(&PF_R.to_le_bytes());
        let error = load_static(&image, LoadOptions::new("no-exec")).unwrap_err();
        assert!(error.to_string().contains("execute denied"), "{error}");
    }
}
