//! Portable loading for the Strategy B interpreter.
//!
//! M3 loads static `ET_EXEC` images into [`Memory`], constructs the existing
//! System V initial stack, and returns the register state for the first
//! instruction. Dynamic images stay an explicit M5 error until `PT_INTERP`
//! loading exists.

use cw_core::{Error, Result};

use crate::auxv::{Builder as StackBuilder, ImageInfo, StackImage};
use crate::cpu::Registers;
use crate::elf::{Elf, ProgramHeader, ET_EXEC, PT_LOAD};
use crate::memory::{Memory, Protection};

pub const DEFAULT_STACK_TOP: u64 = 0x0000_7fff_ffff_0000;

#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub stack_top: u64,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub random: [u8; 16],
}

impl LoadOptions {
    pub fn new(argv0: impl AsRef<[u8]>) -> Self {
        Self {
            stack_top: DEFAULT_STACK_TOP,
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
    if elf.e_type != ET_EXEC {
        return Err(Error::NotImplemented {
            what: "ET_DYN ELF loading",
            milestone: "M5",
        });
    }
    if elf.interp(image)?.is_some() {
        return Err(Error::NotImplemented {
            what: "PT_INTERP ELF loading",
            milestone: "M5",
        });
    }

    let mut memory = Memory::new();
    let mut mapped = 0usize;
    for segment in elf.load_segments() {
        if segment.p_memsz == 0 {
            continue;
        }
        validate_alignment(segment)?;
        let file_bytes = segment_file_bytes(image, segment)?;
        memory.map(
            segment.p_vaddr,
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

    let phdr = program_header_address(&elf)?;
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
    memory.fetch(elf.e_entry, 1)?;

    let image_info = ImageInfo {
        phdr,
        phent: u64::from(elf.e_phentsize),
        phnum: u64::from(elf.e_phnum),
        entry: elf.e_entry,
        interp_base: 0,
        ..ImageInfo::default()
    };
    let stack = StackBuilder::new()
        .args(options.argv.iter().map(Vec::as_slice))
        .envs(options.envp.iter().map(Vec::as_slice))
        .random(options.random)
        .build(options.stack_top, &image_info)?;
    memory.map(
        stack.base,
        &stack.bytes,
        stack.bytes.len() as u64,
        Protection::READ_WRITE,
    )?;

    Ok(LoadedProgram {
        registers: Registers::at_entry(elf.e_entry, stack.rsp),
        memory,
        image_info,
        stack,
    })
}

fn validate_alignment(segment: &ProgramHeader) -> Result<()> {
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

fn program_header_address(elf: &Elf) -> Result<u64> {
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
            return segment
                .p_vaddr
                .checked_add(offset)
                .ok_or_else(|| Error::malformed("ELF", "AT_PHDR address overflow"));
        }
    }
    Err(Error::malformed(
        "ELF",
        "program-header table is not present in a PT_LOAD segment",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{run_until_syscall, Cpu, Interpreter};
    use crate::elf::{
        ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_DYN, EV_CURRENT, PF_R, PF_X, PHDR_SIZE,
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
        let loaded = load_static(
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
        assert!(loaded.memory.fetch(loaded.registers.rsp, 1).is_err());
    }

    #[test]
    fn a_static_hello_elf_reaches_and_exposes_its_first_write() {
        let message = b"hello from a mapped ELF\n";
        let code = hello_code(message.len());
        let image = static_image(&code, message, 0);
        let loaded = load_static(&image, LoadOptions::new("/bin/hello")).unwrap();
        let mut cpu = Interpreter::new(loaded.registers);
        let request = run_until_syscall(&mut cpu, &loaded.memory, 8).unwrap();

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
    fn dynamic_and_out_of_file_images_fail_explicitly() {
        let mut dynamic = static_image(&[0xCC], &[], 0);
        dynamic[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        let error = load_static(&dynamic, LoadOptions::new("dynamic")).unwrap_err();
        assert!(error.to_string().contains("ET_DYN"), "{error}");
        assert!(error.to_string().contains("M5"), "{error}");

        let mut truncated = static_image(&[0xCC], &[], 0);
        let claimed = truncated.len() as u64 + 1;
        truncated[96..104].copy_from_slice(&claimed.to_le_bytes());
        truncated[104..112].copy_from_slice(&claimed.to_le_bytes());
        let error = load_static(&truncated, LoadOptions::new("truncated")).unwrap_err();
        assert!(error.to_string().contains("past end of file"), "{error}");
    }

    #[test]
    fn the_entry_point_must_be_executable() {
        let mut image = static_image(&[0xCC], &[], 0);
        image[68..72].copy_from_slice(&PF_R.to_le_bytes());
        let error = load_static(&image, LoadOptions::new("no-exec")).unwrap_err();
        assert!(error.to_string().contains("execute denied"), "{error}");
    }
}
