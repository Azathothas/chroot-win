use cw_core::Errno;
use cw_elf::elf::{
    ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_EXEC, EV_CURRENT, PF_R, PF_X, PHDR_SIZE,
    PT_LOAD,
};
use cw_elf::{load_static, run_to_exit, Interpreter, LoadOptions, SyscallHost};

const IMAGE_BASE: u64 = 0x0040_0000;
const ENTRY: u64 = 0x0040_1000;
const CODE_OFFSET: usize = 0x1000;

#[derive(Default)]
struct Capture(Vec<u8>);

impl SyscallHost for Capture {
    fn write(&mut self, fd: i32, bytes: &[u8]) -> core::result::Result<usize, Errno> {
        if fd != 1 {
            return Err(Errno::EBADF);
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
}

fn program_code(message: &[u8], status: u32) -> Vec<u8> {
    let mut code = vec![
        0xB8, 1, 0, 0, 0, // mov eax, SYS_write
        0xBF, 1, 0, 0, 0, // mov edi, STDOUT_FILENO
        0x48, 0x8D, 0x35, 0, 0, 0, 0, // lea rsi, [rip + message]
        0xBA, 0, 0, 0, 0, // mov edx, message_len
        0x0F, 0x05, // syscall
        0xB8, 60, 0, 0, 0, // mov eax, SYS_exit
        0xBF, 0, 0, 0, 0, // mov edi, status
        0x0F, 0x05, // syscall
    ];
    let message_address = ENTRY + code.len() as u64;
    let after_lea = ENTRY + 17;
    let displacement = i32::try_from(message_address - after_lea).unwrap();
    code[13..17].copy_from_slice(&displacement.to_le_bytes());
    code[18..22].copy_from_slice(&(message.len() as u32).to_le_bytes());
    code[30..34].copy_from_slice(&status.to_le_bytes());
    code.extend_from_slice(message);
    code
}

fn static_elf(code: &[u8]) -> Vec<u8> {
    let file_len = CODE_OFFSET + code.len();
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
    image[ph + 16..ph + 24].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    image[ph + 24..ph + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    image[ph + 32..ph + 40].copy_from_slice(&(file_len as u64).to_le_bytes());
    image[ph + 40..ph + 48].copy_from_slice(&(file_len as u64).to_le_bytes());
    image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    image[CODE_OFFSET..].copy_from_slice(code);
    image
}

#[test]
fn a_loaded_static_elf_writes_and_exits_end_to_end() {
    let message = b"hello end to end\n";
    let image = static_elf(&program_code(message, 7));
    let mut loaded =
        load_static(&image, LoadOptions::new("/bin/hello").random([0x5A; 16])).unwrap();
    let mut cpu = Interpreter::new(loaded.registers);
    let mut host = Capture::default();
    let outcome = run_to_exit(&mut cpu, &mut loaded.memory, &mut host, 16).unwrap();

    assert_eq!(host.0, message);
    assert_eq!(outcome.exit_status, 7);
    assert_eq!(outcome.instructions, 8);
    assert_eq!(outcome.syscalls, 2);
}
