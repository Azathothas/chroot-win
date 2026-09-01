//! The CPU boundary and the first correctness-oriented x86-64 interpreter.
//!
//! M3 intentionally implements only the instructions used by its synthetic
//! static hello program. Unsupported opcodes fail with their guest address;
//! they are never guessed at and a guest `syscall` instruction is never
//! allowed to reach the Windows kernel.

use cw_core::{Error, Result};

use crate::Memory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registers {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub fs_base: u64,
}

impl Registers {
    pub const fn at_entry(rip: u64, rsp: u64) -> Self {
        Self {
            rax: 0,
            rcx: 0,
            rdx: 0,
            rbx: 0,
            rsp,
            rbp: 0,
            rsi: 0,
            rdi: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip,
            // Reserved bit 1 is always set. Interrupt enable mirrors a normal
            // Linux userspace entry state even though Strategy B does not use
            // host interrupts to execute the guest.
            rflags: 0x202,
            fs_base: 0,
        }
    }

    fn set_low_register32(&mut self, index: u8, value: u32) {
        let value = u64::from(value);
        match index {
            0 => self.rax = value,
            1 => self.rcx = value,
            2 => self.rdx = value,
            3 => self.rbx = value,
            4 => self.rsp = value,
            5 => self.rbp = value,
            6 => self.rsi = value,
            7 => self.rdi = value,
            _ => unreachable!("three-bit register index"),
        }
    }

    fn set_low_register64(&mut self, index: u8, value: u64) {
        match index {
            0 => self.rax = value,
            1 => self.rcx = value,
            2 => self.rdx = value,
            3 => self.rbx = value,
            4 => self.rsp = value,
            5 => self.rbp = value,
            6 => self.rsi = value,
            7 => self.rdi = value,
            _ => unreachable!("three-bit register index"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallRequest {
    pub nr: u64,
    pub args: [u64; 6],
}

impl SyscallRequest {
    fn from_registers(registers: &Registers) -> Self {
        Self {
            nr: registers.rax,
            args: [
                registers.rdi,
                registers.rsi,
                registers.rdx,
                registers.r10,
                registers.r8,
                registers.r9,
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Continue,
    Syscall(SyscallRequest),
}

/// A CPU implementation that can be replaced without changing the loader or
/// syscall dispatcher.
pub trait Cpu {
    fn registers(&self) -> &Registers;
    fn registers_mut(&mut self) -> &mut Registers;
    fn step(&mut self, memory: &Memory) -> Result<Step>;

    fn complete_syscall(&mut self, result: i64) {
        self.registers_mut().rax = result as u64;
    }
}

#[derive(Debug, Clone)]
pub struct Interpreter {
    registers: Registers,
}

impl Interpreter {
    pub const fn new(registers: Registers) -> Self {
        Self { registers }
    }

    fn unsupported(&self, bytes: &[u8]) -> Error {
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        Error::malformed(
            "x86-64 instruction",
            format!("unsupported opcode {encoded} at {:#x}", self.registers.rip),
        )
    }
}

impl Cpu for Interpreter {
    fn registers(&self) -> &Registers {
        &self.registers
    }

    fn registers_mut(&mut self) -> &mut Registers {
        &mut self.registers
    }

    fn step(&mut self, memory: &Memory) -> Result<Step> {
        let rip = self.registers.rip;
        let opcode = memory.fetch(rip, 1)?[0];
        match opcode {
            // MOV r32, imm32. Writing a 32-bit register zeroes its upper half.
            0xB8..=0xBF => {
                let instruction = memory.fetch(rip, 5)?;
                let immediate = u32::from_le_bytes(
                    instruction[1..5]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                self.registers.set_low_register32(opcode - 0xB8, immediate);
                self.registers.rip = rip.wrapping_add(5);
                Ok(Step::Continue)
            }
            // REX.W + LEA r64, [RIP + disp32].
            0x48 => {
                let instruction = memory.fetch(rip, 7)?;
                let modrm = instruction[2];
                if instruction[1] != 0x8D || modrm & 0xC7 != 0x05 {
                    return Err(self.unsupported(&instruction[..3]));
                }
                let displacement = i32::from_le_bytes(
                    instruction[3..7]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                let next_rip = rip.wrapping_add(7);
                let address = next_rip.wrapping_add_signed(i64::from(displacement));
                self.registers.set_low_register64((modrm >> 3) & 7, address);
                self.registers.rip = next_rip;
                Ok(Step::Continue)
            }
            // SYSCALL. Observe it; never execute it on the host.
            0x0F => {
                let instruction = memory.fetch(rip, 2)?;
                if instruction[1] != 0x05 {
                    return Err(self.unsupported(instruction));
                }
                let request = SyscallRequest::from_registers(&self.registers);
                let next_rip = rip.wrapping_add(2);
                self.registers.rcx = next_rip;
                self.registers.r11 = self.registers.rflags;
                self.registers.rip = next_rip;
                Ok(Step::Syscall(request))
            }
            _ => Err(self.unsupported(&[opcode])),
        }
    }
}

/// Execute at most `instruction_budget` instructions and return the first
/// observed Linux syscall. A finite budget turns guest loops into diagnostics
/// rather than hangs in tests or the CLI.
pub fn run_until_syscall(
    cpu: &mut impl Cpu,
    memory: &Memory,
    instruction_budget: u64,
) -> Result<SyscallRequest> {
    for _ in 0..instruction_budget {
        match cpu.step(memory)? {
            Step::Continue => {}
            Step::Syscall(request) => return Ok(request),
        }
    }
    Err(Error::malformed(
        "guest execution",
        format!(
            "instruction budget {instruction_budget} exhausted at {:#x}",
            cpu.registers().rip
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Protection;

    fn code(bytes: &[u8]) -> Memory {
        let mut memory = Memory::new();
        memory
            .map(0x1000, bytes, bytes.len() as u64, Protection::READ_EXECUTE)
            .unwrap();
        memory
    }

    #[test]
    fn mov_imm32_zero_extends_and_advances_rip() {
        let memory = code(&[0xB8, 0xFF, 0xFF, 0xFF, 0xFF]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        let mut cpu = Interpreter::new(registers);
        assert_eq!(cpu.step(&memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, u64::from(u32::MAX));
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn rip_relative_lea_sets_the_requested_register() {
        // lea rsi, [rip - 7] => address of this instruction.
        let memory = code(&[0x48, 0x8D, 0x35, 0xF9, 0xFF, 0xFF, 0xFF]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));
        assert_eq!(cpu.step(&memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0x1000);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn syscall_is_observed_with_the_linux_register_abi() {
        let memory = code(&[0x0F, 0x05]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 1;
        registers.rdi = 2;
        registers.rsi = 3;
        registers.rdx = 4;
        registers.r10 = 5;
        registers.r8 = 6;
        registers.r9 = 7;
        let flags = registers.rflags;
        let mut cpu = Interpreter::new(registers);
        assert_eq!(
            cpu.step(&memory).unwrap(),
            Step::Syscall(SyscallRequest {
                nr: 1,
                args: [2, 3, 4, 5, 6, 7],
            })
        );
        assert_eq!(cpu.registers().rip, 0x1002);
        assert_eq!(cpu.registers().rcx, 0x1002);
        assert_eq!(cpu.registers().r11, flags);
    }

    #[test]
    fn unsupported_instructions_and_budget_exhaustion_are_explicit() {
        let memory = code(&[0xCC]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));
        let error = cpu.step(&memory).unwrap_err();
        assert!(error.to_string().contains("0x1000"), "{error}");
        assert!(error.to_string().contains("cc"), "{error}");

        let memory = code(&[0xB8, 1, 0, 0, 0]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));
        let error = run_until_syscall(&mut cpu, &memory, 1).unwrap_err();
        assert!(error.to_string().contains("budget 1 exhausted"), "{error}");
        assert!(error.to_string().contains("0x1005"), "{error}");
    }
}
