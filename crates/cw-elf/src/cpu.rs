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
    pub xmm: [u128; 16],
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
            xmm: [0; 16],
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
            8 => self.r8 = value,
            9 => self.r9 = value,
            10 => self.r10 = value,
            11 => self.r11 = value,
            12 => self.r12 = value,
            13 => self.r13 = value,
            14 => self.r14 = value,
            15 => self.r15 = value,
            _ => unreachable!("four-bit register index"),
        }
    }

    fn set_low_register8(&mut self, index: u8, value: u8) {
        debug_assert!(index < 16, "four-bit low-byte register index");
        let updated = (self.register64(index) & !0xFF) | u64::from(value);
        self.set_low_register64(index, updated);
    }

    fn legacy_register8(&self, index: u8) -> u8 {
        debug_assert!(index < 8, "three-bit legacy byte register index");
        if index < 4 {
            self.register64(index) as u8
        } else {
            (self.register64(index - 4) >> 8) as u8
        }
    }

    fn set_legacy_register8(&mut self, index: u8, value: u8) {
        debug_assert!(index < 8, "three-bit legacy byte register index");
        if index < 4 {
            self.set_low_register8(index, value);
        } else {
            let register = index - 4;
            let updated = (self.register64(register) & !0xFF00) | (u64::from(value) << 8);
            self.set_low_register64(register, updated);
        }
    }

    fn register64(&self, index: u8) -> u64 {
        match index {
            0 => self.rax,
            1 => self.rcx,
            2 => self.rdx,
            3 => self.rbx,
            4 => self.rsp,
            5 => self.rbp,
            6 => self.rsi,
            7 => self.rdi,
            8 => self.r8,
            9 => self.r9,
            10 => self.r10,
            11 => self.r11,
            12 => self.r12,
            13 => self.r13,
            14 => self.r14,
            15 => self.r15,
            _ => unreachable!("four-bit register index"),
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
            8 => self.r8 = value,
            9 => self.r9 = value,
            10 => self.r10 = value,
            11 => self.r11 = value,
            12 => self.r12 = value,
            13 => self.r13 = value,
            14 => self.r14 = value,
            15 => self.r15 = value,
            _ => unreachable!("four-bit register index"),
        }
    }

    fn set_logical_flags(&mut self, result: u64, sign_bit: u64) {
        const CF: u64 = 1 << 0;
        const PF: u64 = 1 << 2;
        const AF: u64 = 1 << 4;
        const ZF: u64 = 1 << 6;
        const SF: u64 = 1 << 7;
        const OF: u64 = 1 << 11;
        const LOGICAL_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;

        let result = result & (sign_bit | (sign_bit - 1));
        self.rflags &= !LOGICAL_FLAGS;
        if result == 0 {
            self.rflags |= ZF;
        }
        if result & sign_bit != 0 {
            self.rflags |= SF;
        }
        if (result as u8).count_ones() & 1 == 0 {
            self.rflags |= PF;
        }
    }

    fn set_adc_flags(&mut self, left: u64, right: u64, carry_in: u64, result: u64, sign_bit: u64) {
        const CF: u64 = 1 << 0;
        const PF: u64 = 1 << 2;
        const AF: u64 = 1 << 4;
        const ZF: u64 = 1 << 6;
        const SF: u64 = 1 << 7;
        const OF: u64 = 1 << 11;
        const ARITHMETIC_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;

        let mask = sign_bit | (sign_bit - 1);
        let left = left & mask;
        let right = right & mask;
        let result = result & mask;
        self.rflags &= !ARITHMETIC_FLAGS;
        if u128::from(left) + u128::from(right) + u128::from(carry_in) > u128::from(mask) {
            self.rflags |= CF;
        }
        if (left & 0xF) + (right & 0xF) + carry_in > 0xF {
            self.rflags |= AF;
        }
        if result == 0 {
            self.rflags |= ZF;
        }
        if result & sign_bit != 0 {
            self.rflags |= SF;
        }
        if (result as u8).count_ones() & 1 == 0 {
            self.rflags |= PF;
        }

        let modulus = i128::from(mask) + 1;
        let signed = |value: u64| {
            if value & sign_bit == 0 {
                i128::from(value)
            } else {
                i128::from(value) - modulus
            }
        };
        let signed_sum = signed(left) + signed(right) + i128::from(carry_in);
        if signed_sum < -i128::from(sign_bit) || signed_sum >= i128::from(sign_bit) {
            self.rflags |= OF;
        }
    }

    fn set_right_shift_flags(&mut self, left: u64, result: u64, count: u32, arithmetic: bool) {
        debug_assert!((1..64).contains(&count));
        self.set_logical_flags(result, 1 << 63);
        if left & (1u64 << (count - 1)) != 0 {
            self.rflags |= 1 << 0;
        }
        if count == 1 && !arithmetic && left & (1 << 63) != 0 {
            self.rflags |= 1 << 11;
        }
    }

    fn set_right_shift_flags32(&mut self, left: u32, result: u32, count: u32, arithmetic: bool) {
        debug_assert!((1..32).contains(&count));
        self.set_logical_flags(u64::from(result), 1 << 31);
        if left & (1u32 << (count - 1)) != 0 {
            self.rflags |= 1 << 0;
        }
        if count == 1 && !arithmetic && left & (1 << 31) != 0 {
            self.rflags |= 1 << 11;
        }
    }

    fn set_left_shift_flags(&mut self, left: u64, result: u64, count: u32) {
        debug_assert!((1..64).contains(&count));
        self.set_logical_flags(result, 1 << 63);
        let carry = left & (1u64 << (64 - count)) != 0;
        if carry {
            self.rflags |= 1 << 0;
        }
        if count == 1 && ((result >> 63 != 0) ^ carry) {
            self.rflags |= 1 << 11;
        }
    }

    fn set_left_shift_flags32(&mut self, left: u32, result: u32, count: u32) {
        debug_assert!((1..32).contains(&count));
        self.set_logical_flags(u64::from(result), 1 << 31);
        let carry = left & (1u32 << (32 - count)) != 0;
        if carry {
            self.rflags |= 1 << 0;
        }
        if count == 1 && ((result >> 31 != 0) ^ carry) {
            self.rflags |= 1 << 11;
        }
    }

    fn set_sub_flags(&mut self, left: u64, right: u64, result: u64, sign_bit: u64) {
        const CF: u64 = 1 << 0;
        const PF: u64 = 1 << 2;
        const AF: u64 = 1 << 4;
        const ZF: u64 = 1 << 6;
        const SF: u64 = 1 << 7;
        const OF: u64 = 1 << 11;
        const ARITHMETIC_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;

        let mask = sign_bit | (sign_bit - 1);
        let left = left & mask;
        let right = right & mask;
        let result = result & mask;
        self.rflags &= !ARITHMETIC_FLAGS;
        if left < right {
            self.rflags |= CF;
        }
        if (result as u8).count_ones() & 1 == 0 {
            self.rflags |= PF;
        }
        if (left ^ right ^ result) & (1 << 4) != 0 {
            self.rflags |= AF;
        }
        if result == 0 {
            self.rflags |= ZF;
        }
        if result & sign_bit != 0 {
            self.rflags |= SF;
        }
        if (left ^ right) & (left ^ result) & sign_bit != 0 {
            self.rflags |= OF;
        }
    }

    fn set_add_flags(&mut self, left: u64, right: u64, result: u64, sign_bit: u64) {
        const CF: u64 = 1 << 0;
        const PF: u64 = 1 << 2;
        const AF: u64 = 1 << 4;
        const ZF: u64 = 1 << 6;
        const SF: u64 = 1 << 7;
        const OF: u64 = 1 << 11;
        const ARITHMETIC_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;

        let mask = sign_bit | (sign_bit - 1);
        let left = left & mask;
        let right = right & mask;
        let result = result & mask;
        self.rflags &= !ARITHMETIC_FLAGS;
        if u128::from(left) + u128::from(right) > u128::from(mask) {
            self.rflags |= CF;
        }
        if (result as u8).count_ones() & 1 == 0 {
            self.rflags |= PF;
        }
        if (left ^ right ^ result) & (1 << 4) != 0 {
            self.rflags |= AF;
        }
        if result == 0 {
            self.rflags |= ZF;
        }
        if result & sign_bit != 0 {
            self.rflags |= SF;
        }
        if (!(left ^ right)) & (left ^ result) & sign_bit != 0 {
            self.rflags |= OF;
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
    fn step(&mut self, memory: &mut Memory) -> Result<Step>;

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

    fn multi_byte_nop_length(&self, memory: &Memory, rip: u64) -> Result<Option<u64>> {
        let mut offset = 0u64;
        while matches!(memory.fetch(rip.wrapping_add(offset), 1)?[0], 0x66 | 0x2E) {
            offset += 1;
            if offset >= 15 {
                return Err(Error::malformed(
                    "x86-64 instruction",
                    format!("overlong instruction at {rip:#x}"),
                ));
            }
        }
        if memory.fetch(rip.wrapping_add(offset), 2)? != [0x0F, 0x1F] {
            return Ok(None);
        }
        offset += 2;
        let modrm = memory.fetch(rip.wrapping_add(offset), 1)?[0];
        if (modrm >> 3) & 7 != 0 {
            return Ok(None);
        }
        offset += 1;
        let mode = modrm >> 6;
        let rm = modrm & 7;
        if mode != 3 && rm == 4 {
            let sib = memory.fetch(rip.wrapping_add(offset), 1)?[0];
            offset += 1;
            if mode == 0 && sib & 7 == 5 {
                offset += 4;
            }
        } else if mode == 0 && rm == 5 {
            offset += 4;
        }
        offset += match mode {
            1 => 1,
            2 => 4,
            _ => 0,
        };
        if offset > 15 {
            return Err(Error::malformed(
                "x86-64 instruction",
                format!("overlong instruction at {rip:#x}"),
            ));
        }
        memory.fetch(
            rip,
            usize::try_from(offset).expect("x86 instruction length fits usize"),
        )?;
        Ok(Some(offset))
    }

    /// Decode a 64-bit ModRM memory operand. `modrm_offset` is measured from
    /// the instruction start and `trailing_bytes` participates in RIP-relative
    /// addressing when an instruction has an immediate after the operand.
    fn memory_operand_address(
        &self,
        memory: &Memory,
        rip: u64,
        modrm_offset: usize,
        rex: u8,
        trailing_bytes: usize,
    ) -> Result<(u64, usize)> {
        let operand_rip = rip.wrapping_add(modrm_offset as u64);
        let modrm = memory.fetch(operand_rip, 1)?[0];
        let mode = modrm >> 6;
        debug_assert_ne!(mode, 3, "register-direct operand is not memory");
        let rm = modrm & 7;
        let rex_x = ((rex >> 1) & 1) << 3;
        let rex_b = (rex & 1) << 3;
        let mut length = 1usize;
        let mut displacement = 0i64;
        let mut rip_relative = false;

        let (base, index) = if rm == 4 {
            let sib = memory.fetch(operand_rip.wrapping_add(length as u64), 1)?[0];
            length += 1;
            let scale = sib >> 6;
            let index_low = (sib >> 3) & 7;
            let index = if index_low == 4 && rex_x == 0 {
                0
            } else {
                self.registers
                    .register64(index_low | rex_x)
                    .wrapping_shl(u32::from(scale))
            };
            let base_low = sib & 7;
            let base = if mode == 0 && base_low == 5 {
                displacement = i64::from(i32::from_le_bytes(
                    memory
                        .fetch(operand_rip.wrapping_add(length as u64), 4)?
                        .try_into()
                        .expect("instruction length was checked"),
                ));
                length += 4;
                0
            } else {
                self.registers.register64(base_low | rex_b)
            };
            (base, index)
        } else if mode == 0 && rm == 5 {
            displacement = i64::from(i32::from_le_bytes(
                memory
                    .fetch(operand_rip.wrapping_add(length as u64), 4)?
                    .try_into()
                    .expect("instruction length was checked"),
            ));
            length += 4;
            rip_relative = true;
            (0, 0)
        } else {
            (self.registers.register64(rm | rex_b), 0)
        };

        if displacement == 0 {
            match mode {
                1 => {
                    displacement = i64::from(
                        memory.fetch(operand_rip.wrapping_add(length as u64), 1)?[0] as i8,
                    );
                    length += 1;
                }
                2 => {
                    displacement = i64::from(i32::from_le_bytes(
                        memory
                            .fetch(operand_rip.wrapping_add(length as u64), 4)?
                            .try_into()
                            .expect("instruction length was checked"),
                    ));
                    length += 4;
                }
                _ => {}
            }
        } else {
            debug_assert_eq!(mode, 0, "special displacement was already consumed");
        }

        let base = if rip_relative {
            rip.wrapping_add((modrm_offset + length + trailing_bytes) as u64)
        } else {
            base
        };
        Ok((
            base.wrapping_add(index).wrapping_add_signed(displacement),
            length,
        ))
    }
}

impl Cpu for Interpreter {
    fn registers(&self) -> &Registers {
        &self.registers
    }

    fn registers_mut(&mut self) -> &mut Registers {
        &mut self.registers
    }

    fn step(&mut self, memory: &mut Memory) -> Result<Step> {
        let rip = self.registers.rip;
        let opcode = memory.fetch(rip, 1)?[0];
        if matches!(opcode, 0x0F | 0x66 | 0x2E) {
            if let Some(length) = self.multi_byte_nop_length(memory, rip)? {
                self.registers.rip = rip.wrapping_add(length);
                return Ok(Step::Continue);
            }
        }
        match opcode {
            // Address-size override on a relative CALL. The prefix does not
            // alter rel32 semantics, but it counts toward next RIP.
            0x67 => {
                let instruction = memory.fetch(rip, 6)?;
                if instruction[1] != 0xE8 {
                    return Err(self.unsupported(instruction));
                }
                let displacement = i32::from_le_bytes(
                    instruction[2..6]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                let next_rip = rip.wrapping_add(6);
                let stack_pointer = self.registers.rsp.checked_sub(8).ok_or_else(|| {
                    Error::malformed("x86-64 call", "guest stack pointer underflow")
                })?;
                memory.write(stack_pointer, &next_rip.to_le_bytes())?;
                self.registers.rsp = stack_pointer;
                self.registers.rip = next_rip.wrapping_add_signed(i64::from(displacement));
                Ok(Step::Continue)
            }
            // FS-segment override for checked 64-bit MOV loads and SUB sources.
            // Static musl uses absolute SIB forms for TLS and stack-canary data.
            0x64 => {
                let instruction = memory.fetch(rip, 3)?;
                let rex = instruction[1];
                let opcode = instruction[2];
                if !(0x48..=0x4F).contains(&rex) || !matches!(opcode, 0x2B | 0x8B) {
                    return Err(self.unsupported(instruction));
                }
                let modrm = memory.fetch(rip.wrapping_add(3), 1)?[0];
                if modrm >> 6 == 3 {
                    return Err(self.unsupported(memory.fetch(rip, 4)?));
                }
                let destination = ((modrm >> 3) & 7) | (((rex >> 2) & 1) << 3);
                let (offset, operand_length) =
                    self.memory_operand_address(memory, rip, 3, rex, 0)?;
                let address = self.registers.fs_base.wrapping_add(offset);
                let value = u64::from_le_bytes(
                    memory
                        .read(address, 8)?
                        .try_into()
                        .expect("memory read length was checked"),
                );
                if opcode == 0x8B {
                    self.registers.set_low_register64(destination, value);
                } else {
                    let left = self.registers.register64(destination);
                    let result = left.wrapping_sub(value);
                    self.registers.set_low_register64(destination, result);
                    self.registers.set_sub_flags(left, value, result, 1 << 63);
                }
                self.registers.rip = rip.wrapping_add((3 + operand_length) as u64);
                Ok(Step::Continue)
            }
            // Operand-size-prefixed SSE2 forms observed during static musl
            // startup. Only checked register-direct operands are enabled.
            0x66 => {
                let second = memory.fetch(rip.wrapping_add(1), 1)?[0];
                if second == 0x89 {
                    let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                    if modrm >> 6 == 3 {
                        return Err(self.unsupported(memory.fetch(rip, 3)?));
                    }
                    let source = (modrm >> 3) & 7;
                    let value = self.registers.register64(source) as u16;
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 2, 0, 0)?;
                    memory.write(address, &value.to_le_bytes())?;
                    self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                    return Ok(Step::Continue);
                }
                if (0x48..=0x4F).contains(&second)
                    && memory.fetch(rip.wrapping_add(2), 2)? == [0x0F, 0x6E]
                {
                    let instruction = memory.fetch(rip, 5)?;
                    let modrm = instruction[4];
                    if modrm >> 6 != 3 {
                        return Err(self.unsupported(instruction));
                    }
                    let rex_r = ((second >> 2) & 1) << 3;
                    let rex_b = (second & 1) << 3;
                    let destination = ((modrm >> 3) & 7) | rex_r;
                    let source = (modrm & 7) | rex_b;
                    self.registers.xmm[usize::from(destination)] =
                        u128::from(self.registers.register64(source));
                    self.registers.rip = rip.wrapping_add(5);
                    return Ok(Step::Continue);
                }
                if memory.fetch(rip.wrapping_add(1), 2)? == [0x0F, 0x6C] {
                    let instruction = memory.fetch(rip, 4)?;
                    let modrm = instruction[3];
                    if modrm >> 6 != 3 {
                        return Err(self.unsupported(instruction));
                    }
                    let destination = usize::from((modrm >> 3) & 7);
                    let source = usize::from(modrm & 7);
                    let destination_low = self.registers.xmm[destination] as u64;
                    let source_low = self.registers.xmm[source] as u64;
                    self.registers.xmm[destination] =
                        u128::from(destination_low) | (u128::from(source_low) << 64);
                    self.registers.rip = rip.wrapping_add(4);
                    return Ok(Step::Continue);
                }
                if memory.fetch(rip.wrapping_add(1), 2)? == [0x0F, 0x6F] {
                    let modrm = memory.fetch(rip.wrapping_add(3), 1)?[0];
                    if modrm >> 6 == 3 {
                        return Err(self.unsupported(memory.fetch(rip, 4)?));
                    }
                    let destination = usize::from((modrm >> 3) & 7);
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 3, 0, 0)?;
                    self.registers.xmm[destination] = u128::from_le_bytes(
                        memory
                            .read(address, 16)?
                            .try_into()
                            .expect("memory read length was checked"),
                    );
                    self.registers.rip = rip.wrapping_add((3 + operand_length) as u64);
                    return Ok(Step::Continue);
                }
                Err(self.unsupported(memory.fetch(rip, 2)?))
            }
            // MOV r/m8, imm8 writes through checked guest memory. The
            // immediate participates in RIP-relative address calculation.
            0xC6 => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                if modrm >> 6 == 3 || (modrm >> 3) & 7 != 0 {
                    return Err(self.unsupported(memory.fetch(rip, 2)?));
                }
                let (address, operand_length) =
                    self.memory_operand_address(memory, rip, 1, 0, 1)?;
                let immediate_offset = 1 + operand_length;
                let value = memory.fetch(rip.wrapping_add(immediate_offset as u64), 1)?[0];
                memory.write(address, &[value])?;
                self.registers.rip = rip.wrapping_add((immediate_offset + 1) as u64);
                Ok(Step::Continue)
            }
            // MOV r/m32, imm32 writes exactly four bytes through checked guest
            // memory; unlike the REX.W form, the immediate is not extended.
            0xC7 => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                if modrm >> 6 == 3 || (modrm >> 3) & 7 != 0 {
                    return Err(self.unsupported(memory.fetch(rip, 2)?));
                }
                let (address, operand_length) =
                    self.memory_operand_address(memory, rip, 1, 0, 4)?;
                let immediate_offset = 1 + operand_length;
                let value: [u8; 4] = memory
                    .fetch(rip.wrapping_add(immediate_offset as u64), 4)?
                    .try_into()
                    .expect("instruction length was checked");
                memory.write(address, &value)?;
                self.registers.rip = rip.wrapping_add((immediate_offset + 4) as u64);
                Ok(Step::Continue)
            }
            // RET pops the next guest RIP from checked stack memory.
            0xC3 => {
                let target = memory.read_u64(self.registers.rsp)?;
                self.registers.rsp = self.registers.rsp.checked_add(8).ok_or_else(|| {
                    Error::malformed("x86-64 ret", "guest stack pointer overflow")
                })?;
                self.registers.rip = target;
                Ok(Step::Continue)
            }
            // REP STOSD/Q writes one element per interpreter step so the
            // caller's instruction budget also bounds string-operation work.
            0xF3 => {
                let second = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let (length, width) = match second {
                    0xAB => (2, 4),
                    0x48 => {
                        let instruction = memory.fetch(rip, 3)?;
                        if instruction != [0xF3, 0x48, 0xAB] {
                            return Err(self.unsupported(instruction));
                        }
                        (3, 8)
                    }
                    _ => return Err(self.unsupported(memory.fetch(rip, 2)?)),
                };
                if self.registers.rcx == 0 {
                    self.registers.rip = rip.wrapping_add(length);
                    return Ok(Step::Continue);
                }
                if width == 4 {
                    memory.write(
                        self.registers.rdi,
                        &(self.registers.rax as u32).to_le_bytes(),
                    )?;
                } else {
                    memory.write(self.registers.rdi, &self.registers.rax.to_le_bytes())?;
                }
                self.registers.rcx -= 1;
                self.registers.rdi = if self.registers.rflags & (1 << 10) == 0 {
                    self.registers.rdi.wrapping_add(width)
                } else {
                    self.registers.rdi.wrapping_sub(width)
                };
                if self.registers.rcx == 0 {
                    self.registers.rip = rip.wrapping_add(length);
                }
                Ok(Step::Continue)
            }
            // XOR r/m32, r32. The current non-REX form is register-direct;
            // writing a 32-bit destination clears its upper half.
            0x31 => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                if modrm >> 6 != 3 {
                    return Err(self.unsupported(instruction));
                }
                let source = (modrm >> 3) & 7;
                let destination = modrm & 7;
                let result = (self.registers.register64(source) as u32)
                    ^ (self.registers.register64(destination) as u32);
                self.registers.set_low_register32(destination, result);
                self.registers.set_logical_flags(u64::from(result), 1 << 31);
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // SUB r/m32, r32 writes a zero-extended 32-bit result and updates
            // width-correct arithmetic flags.
            0x29 => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                if modrm >> 6 != 3 {
                    return Err(self.unsupported(instruction));
                }
                let source = (modrm >> 3) & 7;
                let destination = modrm & 7;
                let left = self.registers.register64(destination) as u32;
                let right = self.registers.register64(source) as u32;
                let result = left.wrapping_sub(right);
                self.registers.set_low_register32(destination, result);
                self.registers.set_sub_flags(
                    u64::from(left),
                    u64::from(right),
                    u64::from(result),
                    1 << 31,
                );
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // SUB r32, r/m32 reads a register or checked-memory source, writes
            // the zero-extended register destination, and updates 32-bit flags.
            0x2B => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let destination = (modrm >> 3) & 7;
                let left = self.registers.register64(destination) as u32;
                let (right, length) = if modrm >> 6 == 3 {
                    (self.registers.register64(modrm & 7) as u32, 2)
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    let value = u32::from_le_bytes(
                        memory
                            .read(address, 4)?
                            .try_into()
                            .expect("memory read length was checked"),
                    );
                    (value, 1 + operand_length)
                };
                let result = left.wrapping_sub(right);
                self.registers.set_low_register32(destination, result);
                self.registers.set_sub_flags(
                    u64::from(left),
                    u64::from(right),
                    u64::from(result),
                    1 << 31,
                );
                self.registers.rip = rip.wrapping_add(length as u64);
                Ok(Step::Continue)
            }
            // CMP r/m32, r32 updates subtraction flags without writing either
            // register-direct operand.
            0x39 => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                if modrm >> 6 != 3 {
                    return Err(self.unsupported(instruction));
                }
                let source = (modrm >> 3) & 7;
                let destination = modrm & 7;
                let left = self.registers.register64(destination) as u32;
                let right = self.registers.register64(source) as u32;
                self.registers.set_sub_flags(
                    u64::from(left),
                    u64::from(right),
                    u64::from(left.wrapping_sub(right)),
                    1 << 31,
                );
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // OR r/m32, r32 writes a register or checked-memory destination and
            // applies 32-bit logical flags.
            0x09 => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let source = (modrm >> 3) & 7;
                let right = self.registers.register64(source) as u32;
                let (left, destination, length) = if modrm >> 6 == 3 {
                    let destination = modrm & 7;
                    (self.registers.register64(destination) as u32, None, 2)
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    let left = u32::from_le_bytes(
                        memory
                            .read(address, 4)?
                            .try_into()
                            .expect("memory read length was checked"),
                    );
                    (left, Some(address), 1 + operand_length)
                };
                let result = left | right;
                if let Some(address) = destination {
                    memory.write(address, &result.to_le_bytes())?;
                } else {
                    self.registers.set_low_register32(modrm & 7, result);
                }
                self.registers.set_logical_flags(u64::from(result), 1 << 31);
                self.registers.rip = rip.wrapping_add(length as u64);
                Ok(Step::Continue)
            }
            // CMP r/m8, r8. The non-REX register-direct slice supports the
            // four legacy low-byte registers and avoids AH/CH/DH/BH aliasing.
            0x38 => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let source = (modrm >> 3) & 7;
                let destination = modrm & 7;
                if source >= 4 || (modrm >> 6 == 3 && destination >= 4) {
                    return Err(self.unsupported(memory.fetch(rip, 2)?));
                }
                let (left, length) = if modrm >> 6 == 3 {
                    (self.registers.register64(destination) as u8, 2)
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    (memory.read(address, 1)?[0], 1 + operand_length)
                };
                let right = self.registers.register64(source) as u8;
                self.registers.set_sub_flags(
                    u64::from(left),
                    u64::from(right),
                    u64::from(left.wrapping_sub(right)),
                    1 << 7,
                );
                self.registers.rip = rip.wrapping_add(length as u64);
                Ok(Step::Continue)
            }
            // TEST r/m8, r8. This bounded non-REX form supports the low-byte
            // AL/CL/DL/BL registers; legacy AH/CH/DH/BH stay unsupported.
            0x84 => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                let source = (modrm >> 3) & 7;
                let destination = modrm & 7;
                if modrm >> 6 != 3 || source >= 4 || destination >= 4 {
                    return Err(self.unsupported(instruction));
                }
                let result = (self.registers.register64(source) as u8)
                    & (self.registers.register64(destination) as u8);
                self.registers.set_logical_flags(u64::from(result), 1 << 7);
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // TEST r/m32, r32. The current non-REX form is register-direct
            // and updates flags without writing the AND result back.
            0x85 => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                if modrm >> 6 != 3 {
                    return Err(self.unsupported(instruction));
                }
                let source = (modrm >> 3) & 7;
                let destination = modrm & 7;
                let result = (self.registers.register64(source) as u32)
                    & (self.registers.register64(destination) as u32);
                self.registers.set_logical_flags(u64::from(result), 1 << 31);
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // MOV r/m32, r32 writes a register (zero-extending the result) or
            // exactly four bytes through checked guest memory.
            0x89 => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let source = (modrm >> 3) & 7;
                let value = self.registers.register64(source) as u32;
                if modrm >> 6 == 3 {
                    self.registers.set_low_register32(modrm & 7, value);
                    self.registers.rip = rip.wrapping_add(2);
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    memory.write(address, &value.to_le_bytes())?;
                    self.registers.rip = rip.wrapping_add((1 + operand_length) as u64);
                }
                Ok(Step::Continue)
            }
            // MOV r/m8, r8. The non-REX form supports legacy low-byte sources;
            // memory destinations are resolved through checked guest access.
            0x88 => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let source = (modrm >> 3) & 7;
                if source >= 4 {
                    return Err(self.unsupported(memory.fetch(rip, 2)?));
                }
                let value = self.registers.register64(source) as u8;
                if modrm >> 6 == 3 {
                    let destination = modrm & 7;
                    if destination >= 4 {
                        return Err(self.unsupported(memory.fetch(rip, 2)?));
                    }
                    self.registers.set_low_register8(destination, value);
                    self.registers.rip = rip.wrapping_add(2);
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    memory.write(address, &[value])?;
                    self.registers.rip = rip.wrapping_add((1 + operand_length) as u64);
                }
                Ok(Step::Continue)
            }
            // MOV r8, r/m8 loads a legacy low-byte register from a register or
            // checked ModRM/SIB memory operand.
            0x8A => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let destination = (modrm >> 3) & 7;
                if destination >= 4 {
                    return Err(self.unsupported(memory.fetch(rip, 2)?));
                }
                let (value, length) = if modrm >> 6 == 3 {
                    let source = modrm & 7;
                    if source >= 4 {
                        return Err(self.unsupported(memory.fetch(rip, 2)?));
                    }
                    (self.registers.register64(source) as u8, 2)
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    (memory.read(address, 1)?[0], 1 + operand_length)
                };
                self.registers.set_low_register8(destination, value);
                self.registers.rip = rip.wrapping_add(length as u64);
                Ok(Step::Continue)
            }
            // TEST r/m8, imm8. Without REX, register encodings 4..=7 select
            // AH/CH/DH/BH; keep those unsupported until they are modeled.
            0xF6 => {
                let instruction = memory.fetch(rip, 3)?;
                let modrm = instruction[1];
                let source = modrm & 7;
                if modrm >> 6 != 3 || (modrm >> 3) & 7 != 0 || source >= 4 {
                    return Err(self.unsupported(instruction));
                }
                let result = (self.registers.register64(source) as u8) & instruction[2];
                self.registers.set_logical_flags(u64::from(result), 1 << 7);
                self.registers.rip = rip.wrapping_add(3);
                Ok(Step::Continue)
            }
            // OR/CMP r/m8, imm8. No-REX register encodings use the legacy
            // AL/CL/DL/BL/AH/CH/DH/BH namespace; memory access stays checked.
            0x80 => {
                let instruction = memory.fetch(rip, 3)?;
                let modrm = instruction[1];
                let destination = modrm & 7;
                let operation = (modrm >> 3) & 7;
                if !matches!(operation, 1 | 7) {
                    return Err(self.unsupported(instruction));
                }
                let (left, address, immediate_at) = if modrm >> 6 == 3 {
                    (
                        self.registers.legacy_register8(destination),
                        None,
                        rip.wrapping_add(2),
                    )
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 1)?;
                    (
                        memory.read(address, 1)?[0],
                        Some(address),
                        rip.wrapping_add((1 + operand_length) as u64),
                    )
                };
                let right = memory.fetch(immediate_at, 1)?[0];
                if operation == 1 {
                    let result = left | right;
                    if let Some(address) = address {
                        memory.write(address, &[result])?;
                    } else {
                        self.registers.set_legacy_register8(destination, result);
                    }
                    self.registers.set_logical_flags(u64::from(result), 1 << 7);
                } else {
                    self.registers.set_sub_flags(
                        u64::from(left),
                        u64::from(right),
                        u64::from(left.wrapping_sub(right)),
                        1 << 7,
                    );
                }
                self.registers.rip = immediate_at.wrapping_add(1);
                Ok(Step::Continue)
            }
            // ADD/AND/SUB/CMP r/m32, imm32. Register writes clear the high
            // half; CMP updates only flags.
            0x81 => {
                let instruction = memory.fetch(rip, 6)?;
                let modrm = instruction[1];
                let operation = (modrm >> 3) & 7;
                if modrm >> 6 != 3 || !matches!(operation, 0 | 4 | 5 | 7) {
                    return Err(self.unsupported(instruction));
                }
                let destination = modrm & 7;
                let left = self.registers.register64(destination) as u32;
                let right = u32::from_le_bytes(
                    instruction[2..6]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                let result = match operation {
                    0 => left.wrapping_add(right),
                    4 => left & right,
                    5 | 7 => left.wrapping_sub(right),
                    _ => unreachable!("operation was checked"),
                };
                match operation {
                    0 => {
                        self.registers.set_low_register32(destination, result);
                        self.registers.set_add_flags(
                            u64::from(left),
                            u64::from(right),
                            u64::from(result),
                            1 << 31,
                        );
                    }
                    4 => {
                        self.registers.set_low_register32(destination, result);
                        self.registers.set_logical_flags(u64::from(result), 1 << 31);
                    }
                    5 => {
                        self.registers.set_low_register32(destination, result);
                        self.registers.set_sub_flags(
                            u64::from(left),
                            u64::from(right),
                            u64::from(result),
                            1 << 31,
                        );
                    }
                    7 => self.registers.set_sub_flags(
                        u64::from(left),
                        u64::from(right),
                        u64::from(result),
                        1 << 31,
                    ),
                    _ => unreachable!("operation was checked"),
                }
                self.registers.rip = rip.wrapping_add(6);
                Ok(Step::Continue)
            }
            // AND EAX, imm32 clears the accumulator's high half and sets
            // width-appropriate logical flags.
            0x25 => {
                let instruction = memory.fetch(rip, 5)?;
                let immediate = u32::from_le_bytes(
                    instruction[1..5]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                let result = (self.registers.rax as u32) & immediate;
                self.registers.set_low_register32(0, result);
                self.registers.set_logical_flags(u64::from(result), 1 << 31);
                self.registers.rip = rip.wrapping_add(5);
                Ok(Step::Continue)
            }
            // PUSH r64 writes the pre-instruction register value to checked
            // guest stack memory.
            0x50..=0x57 => {
                let value = self.registers.register64(opcode - 0x50);
                let stack_pointer = self.registers.rsp.checked_sub(8).ok_or_else(|| {
                    Error::malformed("x86-64 push", "guest stack pointer underflow")
                })?;
                memory.write(stack_pointer, &value.to_le_bytes())?;
                self.registers.rsp = stack_pointer;
                self.registers.rip = rip.wrapping_add(1);
                Ok(Step::Continue)
            }
            // PUSH imm8 sign-extends the immediate to the 64-bit stack width.
            0x6A => {
                let instruction = memory.fetch(rip, 2)?;
                let value = i64::from(instruction[1] as i8) as u64;
                let stack_pointer = self.registers.rsp.checked_sub(8).ok_or_else(|| {
                    Error::malformed("x86-64 push", "guest stack pointer underflow")
                })?;
                memory.write(stack_pointer, &value.to_le_bytes())?;
                self.registers.rsp = stack_pointer;
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // POP r64 reads through checked guest memory before advancing RSP.
            0x58..=0x5F => {
                let value = memory.read_u64(self.registers.rsp)?;
                let stack_pointer = self.registers.rsp.checked_add(8).ok_or_else(|| {
                    Error::malformed("x86-64 pop", "guest stack pointer overflow")
                })?;
                self.registers.rsp = stack_pointer;
                self.registers.set_low_register64(opcode - 0x58, value);
                self.registers.rip = rip.wrapping_add(1);
                Ok(Step::Continue)
            }
            // XCHG EAX, r32 exchanges the low halves and, like every 32-bit
            // register write in long mode, clears both destination high halves.
            0x91..=0x97 => {
                let other = opcode - 0x90;
                let eax = self.registers.rax as u32;
                let value = self.registers.register64(other) as u32;
                self.registers.set_low_register32(0, value);
                self.registers.set_low_register32(other, eax);
                self.registers.rip = rip.wrapping_add(1);
                Ok(Step::Continue)
            }
            // NOT/NEG r/m32 register forms. NOT preserves flags; NEG computes
            // 0 - operand with 32-bit subtraction flags. Writes zero-extend.
            0xF7 => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                let operation = (modrm >> 3) & 7;
                if modrm >> 6 != 3 || !matches!(operation, 2 | 3) {
                    return Err(self.unsupported(instruction));
                }
                let destination = modrm & 7;
                let left = self.registers.register64(destination) as u32;
                let result = if operation == 2 {
                    !left
                } else {
                    0u32.wrapping_sub(left)
                };
                self.registers.set_low_register32(destination, result);
                if operation == 3 {
                    self.registers
                        .set_sub_flags(0, u64::from(left), u64::from(result), 1 << 31);
                }
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // CALL/JMP r/m64 resolve register or checked-memory targets. CALL
            // pushes the next RIP only after the target has been read.
            0xFF => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                let operation = (modrm >> 3) & 7;
                if operation == 0 && modrm >> 6 == 3 {
                    let destination = modrm & 7;
                    let left = self.registers.register64(destination) as u32;
                    let result = left.wrapping_add(1);
                    let carry = self.registers.rflags & (1 << 0);
                    self.registers.set_low_register32(destination, result);
                    self.registers
                        .set_add_flags(u64::from(left), 1, u64::from(result), 1 << 31);
                    self.registers.rflags = (self.registers.rflags & !(1 << 0)) | carry;
                    self.registers.rip = rip.wrapping_add(2);
                    return Ok(Step::Continue);
                }
                if !matches!(operation, 2 | 4) {
                    return Err(self.unsupported(instruction));
                }
                let (target, length) = if modrm >> 6 == 3 {
                    (self.registers.register64(modrm & 7), 2)
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    (memory.read_u64(address)?, 1 + operand_length)
                };
                let next_rip = rip.wrapping_add(length as u64);
                if operation == 2 {
                    let stack_pointer = self.registers.rsp.checked_sub(8).ok_or_else(|| {
                        Error::malformed("x86-64 call", "guest stack pointer underflow")
                    })?;
                    memory.write(stack_pointer, &next_rip.to_le_bytes())?;
                    self.registers.rsp = stack_pointer;
                }
                self.registers.rip = target;
                Ok(Step::Continue)
            }
            // TEST AL, imm8 updates 8-bit logical flags without modifying RAX.
            0xA8 => {
                let instruction = memory.fetch(rip, 2)?;
                let result = (self.registers.rax as u8) & instruction[1];
                self.registers.set_logical_flags(u64::from(result), 1 << 7);
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // TEST EAX, imm32 updates 32-bit logical flags without modifying RAX.
            0xA9 => {
                let instruction = memory.fetch(rip, 5)?;
                let immediate = u32::from_le_bytes(
                    instruction[1..5]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                let result = (self.registers.rax as u32) & immediate;
                self.registers.set_logical_flags(u64::from(result), 1 << 31);
                self.registers.rip = rip.wrapping_add(5);
                Ok(Step::Continue)
            }
            // CMP AL, imm8 updates 8-bit subtraction flags without modifying
            // the accumulator.
            0x3C => {
                let instruction = memory.fetch(rip, 2)?;
                let left = self.registers.rax as u8;
                let right = instruction[1];
                self.registers.set_sub_flags(
                    u64::from(left),
                    u64::from(right),
                    u64::from(left.wrapping_sub(right)),
                    1 << 7,
                );
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // JMP rel8 always transfers to the signed displacement from the
            // address immediately after the instruction.
            0xEB => {
                let instruction = memory.fetch(rip, 2)?;
                self.registers.rip = rip
                    .wrapping_add(2)
                    .wrapping_add_signed(i64::from(instruction[1] as i8));
                Ok(Step::Continue)
            }
            // JMP rel32 transfers to the sign-extended displacement from the
            // address immediately after the instruction.
            0xE9 => {
                let instruction = memory.fetch(rip, 5)?;
                let displacement = i32::from_le_bytes(
                    instruction[1..5]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                self.registers.rip = rip
                    .wrapping_add(5)
                    .wrapping_add_signed(i64::from(displacement));
                Ok(Step::Continue)
            }
            // JE rel8 branches when the zero flag is set.
            0x74 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & (1 << 6) != 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JAE rel8 performs an unsigned-above-or-equal branch when CF is
            // clear.
            0x73 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & (1 << 0) == 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JB/JC rel8 performs an unsigned-below branch when CF is set.
            0x72 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & (1 << 0) != 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JA rel8 performs an unsigned-above branch when both CF and ZF
            // are clear.
            0x77 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & ((1 << 0) | (1 << 6)) == 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JS rel8 branches when the sign flag is set.
            0x78 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & (1 << 7) != 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JNS rel8 branches when the sign flag is clear.
            0x79 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & (1 << 7) == 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JG rel8 performs a signed-greater branch when ZF is clear and
            // the sign and overflow flags agree.
            0x7F => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                let zf = self.registers.rflags & (1 << 6) != 0;
                let sf = self.registers.rflags & (1 << 7) != 0;
                let of = self.registers.rflags & (1 << 11) != 0;
                self.registers.rip = if !zf && sf == of {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JBE rel8 performs an unsigned-below-or-equal branch when CF or
            // ZF is set.
            0x76 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & ((1 << 0) | (1 << 6)) != 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // JNE rel8 branches when the zero flag is clear.
            0x75 => {
                let instruction = memory.fetch(rip, 2)?;
                let next_rip = rip.wrapping_add(2);
                self.registers.rip = if self.registers.rflags & (1 << 6) == 0 {
                    next_rip.wrapping_add_signed(i64::from(instruction[1] as i8))
                } else {
                    next_rip
                };
                Ok(Step::Continue)
            }
            // MOV r32, r/m32 reads a register or a checked ModRM/SIB memory
            // operand and clears the destination's high half.
            0x8B => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                let destination = (modrm >> 3) & 7;
                let (value, length) = if modrm >> 6 == 3 {
                    (self.registers.register64(modrm & 7) as u32, 2)
                } else {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 0)?;
                    let value = u32::from_le_bytes(
                        memory
                            .read(address, 4)?
                            .try_into()
                            .expect("memory read length was checked"),
                    );
                    (value, 1 + operand_length)
                };
                self.registers.set_low_register32(destination, value);
                self.registers.rip = rip.wrapping_add(length as u64);
                Ok(Step::Continue)
            }
            // LEA r32, m computes the 64-bit effective address without
            // dereferencing memory, then zero-extends the low 32-bit result.
            0x8D => {
                let modrm = memory.fetch(rip.wrapping_add(1), 1)?[0];
                if modrm >> 6 == 3 {
                    return Err(self.unsupported(memory.fetch(rip, 2)?));
                }
                let destination = (modrm >> 3) & 7;
                let (address, operand_length) =
                    self.memory_operand_address(memory, rip, 1, 0, 0)?;
                self.registers
                    .set_low_register32(destination, address as u32);
                self.registers.rip = rip.wrapping_add((1 + operand_length) as u64);
                Ok(Step::Continue)
            }
            // ADD/OR/AND/SUB/CMP r/m32, imm8. The immediate is sign-extended
            // to the 32-bit operand width and register writes clear the high half.
            0x83 => {
                let instruction = memory.fetch(rip, 3)?;
                let modrm = instruction[1];
                let operation = (modrm >> 3) & 7;
                if modrm >> 6 == 3 && matches!(operation, 0 | 1 | 4 | 5 | 7) {
                    let destination = modrm & 7;
                    let left = self.registers.register64(destination) as u32;
                    let right = instruction[2] as i8 as i32 as u32;
                    let result = match operation {
                        0 => left.wrapping_add(right),
                        1 => left | right,
                        4 => left & right,
                        5 | 7 => left.wrapping_sub(right),
                        _ => unreachable!("operation was checked"),
                    };
                    match operation {
                        0 => {
                            self.registers.set_low_register32(destination, result);
                            self.registers.set_add_flags(
                                u64::from(left),
                                u64::from(right),
                                u64::from(result),
                                1 << 31,
                            );
                        }
                        1 => {
                            self.registers.set_low_register32(destination, result);
                            self.registers.set_logical_flags(u64::from(result), 1 << 31);
                        }
                        4 => {
                            self.registers.set_low_register32(destination, result);
                            self.registers.set_logical_flags(u64::from(result), 1 << 31);
                        }
                        5 => {
                            self.registers.set_low_register32(destination, result);
                            self.registers.set_sub_flags(
                                u64::from(left),
                                u64::from(right),
                                u64::from(result),
                                1 << 31,
                            );
                        }
                        7 => self.registers.set_sub_flags(
                            u64::from(left),
                            u64::from(right),
                            u64::from(result),
                            1 << 31,
                        ),
                        _ => unreachable!("operation was checked"),
                    }
                    self.registers.rip = rip.wrapping_add(3);
                    Ok(Step::Continue)
                } else if modrm >> 6 != 3 && matches!(operation, 1 | 4 | 7) {
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 1, 0, 1)?;
                    let immediate_at = rip.wrapping_add((1 + operand_length) as u64);
                    let left = u32::from_le_bytes(
                        memory
                            .read(address, 4)?
                            .try_into()
                            .expect("memory read length was checked"),
                    );
                    let right = memory.fetch(immediate_at, 1)?[0] as i8 as i32 as u32;
                    if matches!(operation, 1 | 4) {
                        let result = if operation == 1 {
                            left | right
                        } else {
                            left & right
                        };
                        memory.write(address, &result.to_le_bytes())?;
                        self.registers.set_logical_flags(u64::from(result), 1 << 31);
                    } else {
                        self.registers.set_sub_flags(
                            u64::from(left),
                            u64::from(right),
                            u64::from(left.wrapping_sub(right)),
                            1 << 31,
                        );
                    }
                    self.registers.rip = immediate_at.wrapping_add(1);
                    Ok(Step::Continue)
                } else {
                    Err(self.unsupported(instruction))
                }
            }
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
            // SHL/SHR/SAR r/m32, imm8. Counts are masked to five bits; zero
            // leaves both value and flags untouched.
            0xC1 => {
                let instruction = memory.fetch(rip, 3)?;
                let modrm = instruction[1];
                let operation = (modrm >> 3) & 7;
                if modrm >> 6 != 3 || !matches!(operation, 4 | 5 | 7) {
                    return Err(self.unsupported(instruction));
                }
                let destination = modrm & 7;
                let left = self.registers.register64(destination) as u32;
                let count = u32::from(instruction[2] & 0x1F);
                if count != 0 {
                    let result = match operation {
                        4 => left << count,
                        5 => left >> count,
                        7 => ((left as i32) >> count) as u32,
                        _ => unreachable!("operation was checked"),
                    };
                    self.registers.set_low_register32(destination, result);
                    if operation == 4 {
                        self.registers.set_left_shift_flags32(left, result, count);
                    } else {
                        self.registers
                            .set_right_shift_flags32(left, result, count, operation == 7);
                    }
                }
                self.registers.rip = rip.wrapping_add(3);
                Ok(Step::Continue)
            }
            // SHL/SHR/SAR r/m32, CL. The low five count bits participate;
            // a zero masked count preserves both the destination and flags.
            0xD3 => {
                let instruction = memory.fetch(rip, 2)?;
                let modrm = instruction[1];
                let operation = (modrm >> 3) & 7;
                if modrm >> 6 != 3 || !matches!(operation, 4 | 5 | 7) {
                    return Err(self.unsupported(instruction));
                }
                let destination = modrm & 7;
                let left = self.registers.register64(destination) as u32;
                let count = (self.registers.rcx as u32) & 0x1F;
                if count != 0 {
                    let result = match operation {
                        4 => left << count,
                        5 => left >> count,
                        7 => ((left as i32) >> count) as u32,
                        _ => unreachable!("operation was checked"),
                    };
                    self.registers.set_low_register32(destination, result);
                    if operation == 4 {
                        self.registers.set_left_shift_flags32(left, result, count);
                    } else {
                        self.registers
                            .set_right_shift_flags32(left, result, count, operation == 7);
                    }
                }
                self.registers.rip = rip.wrapping_add(2);
                Ok(Step::Continue)
            }
            // The initial M4 subset uses only 64-bit REX.W operations. Decode
            // REX.R/REX.B so extended registers are not silently aliased.
            rex @ 0x40..=0x4F => {
                let second = memory.fetch(rip, 2)?[1];
                let rex_r = ((rex >> 2) & 1) << 3;
                let rex_b = (rex & 1) << 3;
                if rex & 8 == 0 {
                    match second {
                        0x0F => {
                            let instruction = memory.fetch(rip, 4)?;
                            let modrm = instruction[3];
                            let destination = ((modrm >> 3) & 7) | rex_r;
                            match instruction[2] {
                                0xB6 if modrm >> 6 == 3 => {
                                    let source = (modrm & 7) | rex_b;
                                    let value = self.registers.register64(source) as u8;
                                    self.registers
                                        .set_low_register32(destination, u32::from(value));
                                    self.registers.rip = rip.wrapping_add(4);
                                    return Ok(Step::Continue);
                                }
                                0xB7 if modrm >> 6 != 3 => {
                                    let (address, operand_length) =
                                        self.memory_operand_address(memory, rip, 3, rex, 0)?;
                                    let value = u16::from_le_bytes(
                                        memory
                                            .read(address, 2)?
                                            .try_into()
                                            .expect("memory read length was checked"),
                                    );
                                    self.registers
                                        .set_low_register32(destination, u32::from(value));
                                    self.registers.rip =
                                        rip.wrapping_add((3 + operand_length) as u64);
                                    return Ok(Step::Continue);
                                }
                                _ => return Err(self.unsupported(instruction)),
                            }
                        }
                        opcode @ 0x50..=0x57 => {
                            let value = self.registers.register64((opcode - 0x50) | rex_b);
                            let stack_pointer =
                                self.registers.rsp.checked_sub(8).ok_or_else(|| {
                                    Error::malformed("x86-64 push", "guest stack pointer underflow")
                                })?;
                            memory.write(stack_pointer, &value.to_le_bytes())?;
                            self.registers.rsp = stack_pointer;
                            self.registers.rip = rip.wrapping_add(2);
                            return Ok(Step::Continue);
                        }
                        opcode @ 0x58..=0x5F => {
                            let value = memory.read_u64(self.registers.rsp)?;
                            let stack_pointer =
                                self.registers.rsp.checked_add(8).ok_or_else(|| {
                                    Error::malformed("x86-64 pop", "guest stack pointer overflow")
                                })?;
                            self.registers.rsp = stack_pointer;
                            self.registers
                                .set_low_register64((opcode - 0x58) | rex_b, value);
                            self.registers.rip = rip.wrapping_add(2);
                            return Ok(Step::Continue);
                        }
                        0x31 => {
                            let instruction = memory.fetch(rip, 3)?;
                            let modrm = instruction[2];
                            if modrm >> 6 != 3 {
                                return Err(self.unsupported(instruction));
                            }
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let destination = (modrm & 7) | rex_b;
                            let result = (self.registers.register64(source) as u32)
                                ^ (self.registers.register64(destination) as u32);
                            self.registers.set_low_register32(destination, result);
                            self.registers.set_logical_flags(u64::from(result), 1 << 31);
                            self.registers.rip = rip.wrapping_add(3);
                            return Ok(Step::Continue);
                        }
                        0x01 => {
                            let instruction = memory.fetch(rip, 3)?;
                            let modrm = instruction[2];
                            if modrm >> 6 != 3 {
                                return Err(self.unsupported(instruction));
                            }
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let destination = (modrm & 7) | rex_b;
                            let left = self.registers.register64(destination) as u32;
                            let right = self.registers.register64(source) as u32;
                            let result = left.wrapping_add(right);
                            self.registers.set_low_register32(destination, result);
                            self.registers.set_add_flags(
                                u64::from(left),
                                u64::from(right),
                                u64::from(result),
                                1 << 31,
                            );
                            self.registers.rip = rip.wrapping_add(3);
                            return Ok(Step::Continue);
                        }
                        0x38 => {
                            let instruction = memory.fetch(rip, 3)?;
                            let modrm = instruction[2];
                            if modrm >> 6 != 3 {
                                return Err(self.unsupported(instruction));
                            }
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let destination = (modrm & 7) | rex_b;
                            let left = self.registers.register64(destination) as u8;
                            let right = self.registers.register64(source) as u8;
                            self.registers.set_sub_flags(
                                u64::from(left),
                                u64::from(right),
                                u64::from(left.wrapping_sub(right)),
                                1 << 7,
                            );
                            self.registers.rip = rip.wrapping_add(3);
                            return Ok(Step::Continue);
                        }
                        0x39 => {
                            let instruction = memory.fetch(rip, 3)?;
                            let modrm = instruction[2];
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let right = self.registers.register64(source) as u32;
                            let (left, length) = if modrm >> 6 == 3 {
                                (self.registers.register64((modrm & 7) | rex_b) as u32, 3)
                            } else {
                                let (address, operand_length) =
                                    self.memory_operand_address(memory, rip, 2, rex, 0)?;
                                let value = u32::from_le_bytes(
                                    memory
                                        .read(address, 4)?
                                        .try_into()
                                        .expect("memory read length was checked"),
                                );
                                (value, 2 + operand_length)
                            };
                            self.registers.set_sub_flags(
                                u64::from(left),
                                u64::from(right),
                                u64::from(left.wrapping_sub(right)),
                                1 << 31,
                            );
                            self.registers.rip = rip.wrapping_add(length as u64);
                            return Ok(Step::Continue);
                        }
                        0x83 => {
                            let instruction = memory.fetch(rip, 4)?;
                            let modrm = instruction[2];
                            let operation = (modrm >> 3) & 7;
                            if modrm >> 6 != 3 || !matches!(operation, 0 | 4 | 5 | 7) {
                                return Err(self.unsupported(instruction));
                            }
                            let destination = (modrm & 7) | rex_b;
                            let left = self.registers.register64(destination) as u32;
                            let right = instruction[3] as i8 as i32 as u32;
                            let result = match operation {
                                0 => left.wrapping_add(right),
                                4 => left & right,
                                5 | 7 => left.wrapping_sub(right),
                                _ => unreachable!("operation was checked"),
                            };
                            match operation {
                                0 => {
                                    self.registers.set_low_register32(destination, result);
                                    self.registers.set_add_flags(
                                        u64::from(left),
                                        u64::from(right),
                                        u64::from(result),
                                        1 << 31,
                                    );
                                }
                                4 => {
                                    self.registers.set_low_register32(destination, result);
                                    self.registers.set_logical_flags(u64::from(result), 1 << 31);
                                }
                                5 => {
                                    self.registers.set_low_register32(destination, result);
                                    self.registers.set_sub_flags(
                                        u64::from(left),
                                        u64::from(right),
                                        u64::from(result),
                                        1 << 31,
                                    );
                                }
                                7 => self.registers.set_sub_flags(
                                    u64::from(left),
                                    u64::from(right),
                                    u64::from(result),
                                    1 << 31,
                                ),
                                _ => unreachable!("operation was checked"),
                            }
                            self.registers.rip = rip.wrapping_add(4);
                            return Ok(Step::Continue);
                        }
                        0x84 => {
                            let instruction = memory.fetch(rip, 3)?;
                            let modrm = instruction[2];
                            if modrm >> 6 != 3 {
                                return Err(self.unsupported(instruction));
                            }
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let destination = (modrm & 7) | rex_b;
                            let result = (self.registers.register64(source) as u8)
                                & (self.registers.register64(destination) as u8);
                            self.registers.set_logical_flags(u64::from(result), 1 << 7);
                            self.registers.rip = rip.wrapping_add(3);
                            return Ok(Step::Continue);
                        }
                        0x85 => {
                            let instruction = memory.fetch(rip, 3)?;
                            let modrm = instruction[2];
                            if modrm >> 6 != 3 {
                                return Err(self.unsupported(instruction));
                            }
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let destination = (modrm & 7) | rex_b;
                            let result = (self.registers.register64(source) as u32)
                                & (self.registers.register64(destination) as u32);
                            self.registers.set_logical_flags(u64::from(result), 1 << 31);
                            self.registers.rip = rip.wrapping_add(3);
                            return Ok(Step::Continue);
                        }
                        0x80 => {
                            let instruction = memory.fetch(rip, 4)?;
                            let modrm = instruction[2];
                            if (modrm >> 3) & 7 != 7 {
                                return Err(self.unsupported(instruction));
                            }
                            let (left, immediate_at) = if modrm >> 6 == 3 {
                                (
                                    self.registers.register64((modrm & 7) | rex_b) as u8,
                                    rip.wrapping_add(3),
                                )
                            } else {
                                let (address, operand_length) =
                                    self.memory_operand_address(memory, rip, 2, rex, 1)?;
                                (
                                    memory.read(address, 1)?[0],
                                    rip.wrapping_add((2 + operand_length) as u64),
                                )
                            };
                            let right = memory.fetch(immediate_at, 1)?[0];
                            self.registers.set_sub_flags(
                                u64::from(left),
                                u64::from(right),
                                u64::from(left.wrapping_sub(right)),
                                1 << 7,
                            );
                            self.registers.rip = immediate_at.wrapping_add(1);
                            return Ok(Step::Continue);
                        }
                        0x8B => {
                            let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                            let destination = ((modrm >> 3) & 7) | rex_r;
                            let (value, length) = if modrm >> 6 == 3 {
                                (self.registers.register64((modrm & 7) | rex_b) as u32, 3)
                            } else {
                                let (address, operand_length) =
                                    self.memory_operand_address(memory, rip, 2, rex, 0)?;
                                let value = u32::from_le_bytes(
                                    memory
                                        .read(address, 4)?
                                        .try_into()
                                        .expect("memory read length was checked"),
                                );
                                (value, 2 + operand_length)
                            };
                            self.registers.set_low_register32(destination, value);
                            self.registers.rip = rip.wrapping_add(length as u64);
                            return Ok(Step::Continue);
                        }
                        0x89 => {
                            let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let value = self.registers.register64(source) as u32;
                            if modrm >> 6 == 3 {
                                self.registers
                                    .set_low_register32((modrm & 7) | rex_b, value);
                                self.registers.rip = rip.wrapping_add(3);
                            } else {
                                let (address, operand_length) =
                                    self.memory_operand_address(memory, rip, 2, rex, 0)?;
                                memory.write(address, &value.to_le_bytes())?;
                                self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                            }
                            return Ok(Step::Continue);
                        }
                        0x88 => {
                            let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let value = self.registers.register64(source) as u8;
                            if modrm >> 6 == 3 {
                                self.registers.set_low_register8((modrm & 7) | rex_b, value);
                                self.registers.rip = rip.wrapping_add(3);
                            } else {
                                let (address, operand_length) =
                                    self.memory_operand_address(memory, rip, 2, rex, 0)?;
                                memory.write(address, &[value])?;
                                self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                            }
                            return Ok(Step::Continue);
                        }
                        0x8A => {
                            let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                            let destination = ((modrm >> 3) & 7) | rex_r;
                            let (value, length) = if modrm >> 6 == 3 {
                                (self.registers.register64((modrm & 7) | rex_b) as u8, 3)
                            } else {
                                let (address, operand_length) =
                                    self.memory_operand_address(memory, rip, 2, rex, 0)?;
                                (memory.read(address, 1)?[0], 2 + operand_length)
                            };
                            self.registers.set_low_register8(destination, value);
                            self.registers.rip = rip.wrapping_add(length as u64);
                            return Ok(Step::Continue);
                        }
                        0xC6 => {
                            let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                            if modrm >> 6 == 3 || (modrm >> 3) & 7 != 0 {
                                return Err(self.unsupported(memory.fetch(rip, 3)?));
                            }
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 1)?;
                            let immediate_at = rip.wrapping_add((2 + operand_length) as u64);
                            let value = memory.fetch(immediate_at, 1)?[0];
                            memory.write(address, &[value])?;
                            self.registers.rip = immediate_at.wrapping_add(1);
                            return Ok(Step::Continue);
                        }
                        0xF6 => {
                            let instruction = memory.fetch(rip, 4)?;
                            let modrm = instruction[2];
                            if modrm >> 6 != 3 || (modrm >> 3) & 7 != 0 {
                                return Err(self.unsupported(instruction));
                            }
                            let source = (modrm & 7) | rex_b;
                            let result = (self.registers.register64(source) as u8) & instruction[3];
                            self.registers.set_logical_flags(u64::from(result), 1 << 7);
                            self.registers.rip = rip.wrapping_add(4);
                            return Ok(Step::Continue);
                        }
                        opcode @ 0x90..=0x97 => {
                            let other = (opcode - 0x90) | rex_b;
                            let eax = self.registers.rax as u32;
                            let value = self.registers.register64(other) as u32;
                            self.registers.set_low_register32(0, value);
                            self.registers.set_low_register32(other, eax);
                            self.registers.rip = rip.wrapping_add(2);
                            return Ok(Step::Continue);
                        }
                        opcode @ 0xB8..=0xBF => {
                            let instruction = memory.fetch(rip, 6)?;
                            let immediate = u32::from_le_bytes(
                                instruction[2..6]
                                    .try_into()
                                    .expect("instruction length was checked"),
                            );
                            let destination = (opcode - 0xB8) | rex_b;
                            self.registers.set_low_register32(destination, immediate);
                            self.registers.rip = rip.wrapping_add(6);
                            return Ok(Step::Continue);
                        }
                        0xFF => {
                            let instruction = memory.fetch(rip, 3)?;
                            let modrm = instruction[2];
                            let operation = (modrm >> 3) & 7;
                            if modrm >> 6 != 3 || !matches!(operation, 0 | 2 | 4) {
                                return Err(self.unsupported(instruction));
                            }
                            if operation == 0 {
                                let destination = (modrm & 7) | rex_b;
                                let left = self.registers.register64(destination) as u32;
                                let result = left.wrapping_add(1);
                                let carry = self.registers.rflags & (1 << 0);
                                self.registers.set_low_register32(destination, result);
                                self.registers.set_add_flags(
                                    u64::from(left),
                                    1,
                                    u64::from(result),
                                    1 << 31,
                                );
                                self.registers.rflags = (self.registers.rflags & !(1 << 0)) | carry;
                                self.registers.rip = rip.wrapping_add(3);
                                return Ok(Step::Continue);
                            }
                            let target = self.registers.register64((modrm & 7) | rex_b);
                            if operation == 2 {
                                let next_rip = rip.wrapping_add(3);
                                let stack_pointer =
                                    self.registers.rsp.checked_sub(8).ok_or_else(|| {
                                        Error::malformed(
                                            "x86-64 call",
                                            "guest stack pointer underflow",
                                        )
                                    })?;
                                memory.write(stack_pointer, &next_rip.to_le_bytes())?;
                                self.registers.rsp = stack_pointer;
                            }
                            self.registers.rip = target;
                            return Ok(Step::Continue);
                        }
                        _ => return Err(self.unsupported(memory.fetch(rip, 2)?)),
                    }
                }
                match second {
                    opcode @ 0x90..=0x97 => {
                        let other = (opcode - 0x90) | rex_b;
                        let rax = self.registers.rax;
                        let value = self.registers.register64(other);
                        self.registers.rax = value;
                        self.registers.set_low_register64(other, rax);
                        self.registers.rip = rip.wrapping_add(2);
                        Ok(Step::Continue)
                    }
                    0xFF => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        if modrm >> 6 != 3 || (modrm >> 3) & 7 != 0 {
                            return Err(self.unsupported(instruction));
                        }
                        let destination = (modrm & 7) | rex_b;
                        let left = self.registers.register64(destination);
                        let result = left.wrapping_add(1);
                        let carry = self.registers.rflags & (1 << 0);
                        self.registers.set_low_register64(destination, result);
                        self.registers.set_add_flags(left, 1, result, 1 << 63);
                        self.registers.rflags = (self.registers.rflags & !(1 << 0)) | carry;
                        self.registers.rip = rip.wrapping_add(3);
                        Ok(Step::Continue)
                    }
                    0x0F => {
                        let instruction = memory.fetch(rip, 4)?;
                        let modrm = instruction[3];
                        if modrm >> 6 != 3 {
                            return Err(self.unsupported(instruction));
                        }
                        let destination = ((modrm >> 3) & 7) | rex_r;
                        let source = (modrm & 7) | rex_b;
                        match instruction[2] {
                            0x44 => {
                                if self.registers.rflags & (1 << 6) != 0 {
                                    let value = self.registers.register64(source);
                                    self.registers.set_low_register64(destination, value);
                                }
                            }
                            0x45 => {
                                if self.registers.rflags & (1 << 6) == 0 {
                                    let value = self.registers.register64(source);
                                    self.registers.set_low_register64(destination, value);
                                }
                            }
                            0xAF => {
                                let left = self.registers.register64(destination) as i64;
                                let right = self.registers.register64(source) as i64;
                                let product = i128::from(left) * i128::from(right);
                                let result = product as i64;
                                self.registers
                                    .set_low_register64(destination, result as u64);
                                self.registers.rflags &= !((1 << 0) | (1 << 11));
                                if product != i128::from(result) {
                                    self.registers.rflags |= (1 << 0) | (1 << 11);
                                }
                            }
                            _ => return Err(self.unsupported(instruction)),
                        }
                        self.registers.rip = rip.wrapping_add(4);
                        Ok(Step::Continue)
                    }
                    opcode @ 0xB8..=0xBF => {
                        let instruction = memory.fetch(rip, 10)?;
                        let immediate = u64::from_le_bytes(
                            instruction[2..10]
                                .try_into()
                                .expect("instruction length was checked"),
                        );
                        self.registers
                            .set_low_register64((opcode - 0xB8) | rex_b, immediate);
                        self.registers.rip = rip.wrapping_add(10);
                        Ok(Step::Continue)
                    }
                    // MOVSXD r64, r/m32 sign-extends a register or checked
                    // 32-bit memory source into the 64-bit destination.
                    0x63 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        let destination = ((modrm >> 3) & 7) | rex_r;
                        let (value, length) = if modrm >> 6 == 3 {
                            let source = (modrm & 7) | rex_b;
                            (
                                i64::from(self.registers.register64(source) as i32) as u64,
                                3,
                            )
                        } else {
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 0)?;
                            let value = i32::from_le_bytes(
                                memory
                                    .read(address, 4)?
                                    .try_into()
                                    .expect("memory read length was checked"),
                            );
                            (i64::from(value) as u64, 2 + operand_length)
                        };
                        self.registers.set_low_register64(destination, value);
                        self.registers.rip = rip.wrapping_add(length as u64);
                        Ok(Step::Continue)
                    }
                    // CDQE sign-extends EAX into RAX. Other REX variants do
                    // not encode this 64-bit operation.
                    0x98 if rex == 0x48 => {
                        self.registers.rax = i64::from(self.registers.rax as i32) as u64;
                        self.registers.rip = rip.wrapping_add(2);
                        Ok(Step::Continue)
                    }
                    // MOV r/m64, imm32. C7 /0 sign-extends its immediate and
                    // writes through permission-checked guest memory.
                    0xC7 => {
                        let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                        if modrm >> 6 == 3 || (modrm >> 3) & 7 != 0 {
                            return Err(self.unsupported(memory.fetch(rip, 3)?));
                        }
                        let (address, operand_length) =
                            self.memory_operand_address(memory, rip, 2, rex, 4)?;
                        let immediate_at = rip.wrapping_add((2 + operand_length) as u64);
                        let immediate = i64::from(i32::from_le_bytes(
                            memory
                                .fetch(immediate_at, 4)?
                                .try_into()
                                .expect("instruction length was checked"),
                        )) as u64;
                        memory.write(address, &immediate.to_le_bytes())?;
                        self.registers.rip = immediate_at.wrapping_add(4);
                        Ok(Step::Continue)
                    }
                    // SHL/SHR/SAR r/m64, imm8. The count is masked as x86-64
                    // specifies; a zero count preserves both value and flags.
                    0xC1 => {
                        let instruction = memory.fetch(rip, 4)?;
                        let modrm = instruction[2];
                        let operation = (modrm >> 3) & 7;
                        if modrm >> 6 != 3 || !matches!(operation, 4 | 5 | 7) {
                            return Err(self.unsupported(instruction));
                        }
                        let destination = (modrm & 7) | rex_b;
                        let left = self.registers.register64(destination);
                        let count = u32::from(instruction[3] & 0x3F);
                        if count != 0 {
                            let result = match operation {
                                4 => left << count,
                                5 => left >> count,
                                7 => ((left as i64) >> count) as u64,
                                _ => unreachable!("operation was checked"),
                            };
                            self.registers.set_low_register64(destination, result);
                            if operation == 4 {
                                self.registers.set_left_shift_flags(left, result, count);
                            } else {
                                self.registers.set_right_shift_flags(
                                    left,
                                    result,
                                    count,
                                    operation == 7,
                                );
                            }
                        }
                        self.registers.rip = rip.wrapping_add(4);
                        Ok(Step::Continue)
                    }
                    // SHR/SAR r/m64, 1. Group-2 extensions /5 and /7 select
                    // logical and arithmetic right shift respectively.
                    0xD1 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        let operation = (modrm >> 3) & 7;
                        if modrm >> 6 != 3 || !matches!(operation, 5 | 7) {
                            return Err(self.unsupported(instruction));
                        }
                        let destination = (modrm & 7) | rex_b;
                        let left = self.registers.register64(destination);
                        let arithmetic = operation == 7;
                        let result = if arithmetic {
                            ((left as i64) >> 1) as u64
                        } else {
                            left >> 1
                        };
                        self.registers.set_low_register64(destination, result);
                        self.registers
                            .set_right_shift_flags(left, result, 1, arithmetic);
                        self.registers.rip = rip.wrapping_add(3);
                        Ok(Step::Continue)
                    }
                    // NOT/NEG r/m64. NOT preserves flags; NEG computes 0 -
                    // operand and reuses the subtraction flag calculation.
                    0xF7 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        let operation = (modrm >> 3) & 7;
                        if modrm >> 6 != 3 || !matches!(operation, 2 | 3) {
                            return Err(self.unsupported(instruction));
                        }
                        let destination = (modrm & 7) | rex_b;
                        let left = self.registers.register64(destination);
                        let result = if operation == 2 {
                            !left
                        } else {
                            0u64.wrapping_sub(left)
                        };
                        self.registers.set_low_register64(destination, result);
                        if operation == 3 {
                            self.registers.set_sub_flags(0, left, result, 1 << 63);
                        }
                        self.registers.rip = rip.wrapping_add(3);
                        Ok(Step::Continue)
                    }
                    // TEST r/m8, imm8. A REX prefix selects the uniform low
                    // byte of all sixteen registers (including SIL/DIL/R8B+).
                    0xF6 => {
                        let instruction = memory.fetch(rip, 4)?;
                        let modrm = instruction[2];
                        if modrm >> 6 != 3 || (modrm >> 3) & 7 != 0 {
                            return Err(self.unsupported(instruction));
                        }
                        let source = (modrm & 7) | rex_b;
                        let result = (self.registers.register64(source) as u8) & instruction[3];
                        self.registers.set_logical_flags(u64::from(result), 1 << 7);
                        self.registers.rip = rip.wrapping_add(4);
                        Ok(Step::Continue)
                    }
                    // MOV r64, r/m64 through checked guest memory.
                    0x8B => {
                        let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                        if modrm >> 6 == 3 {
                            return Err(self.unsupported(memory.fetch(rip, 3)?));
                        }
                        let destination = ((modrm >> 3) & 7) | rex_r;
                        let (address, operand_length) =
                            self.memory_operand_address(memory, rip, 2, rex, 0)?;
                        let value = u64::from_le_bytes(
                            memory
                                .read(address, 8)?
                                .try_into()
                                .expect("memory read length was checked"),
                        );
                        self.registers.set_low_register64(destination, value);
                        self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                        Ok(Step::Continue)
                    }
                    // TEST r/m64, r64. The register-direct form updates
                    // logical flags without writing the AND result back.
                    0x85 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        if modrm >> 6 != 3 {
                            return Err(self.unsupported(instruction));
                        }
                        let source = ((modrm >> 3) & 7) | rex_r;
                        let destination = (modrm & 7) | rex_b;
                        let result = self.registers.register64(source)
                            & self.registers.register64(destination);
                        self.registers.set_logical_flags(result, 1 << 63);
                        self.registers.rip = rip.wrapping_add(3);
                        Ok(Step::Continue)
                    }
                    // CMP r/m64, r64 subtracts only for flags and preserves
                    // both register or checked-memory operands.
                    0x39 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        let source = ((modrm >> 3) & 7) | rex_r;
                        let right = self.registers.register64(source);
                        let (left, length) = if modrm >> 6 == 3 {
                            (self.registers.register64((modrm & 7) | rex_b), 3)
                        } else {
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 0)?;
                            let value = u64::from_le_bytes(
                                memory
                                    .read(address, 8)?
                                    .try_into()
                                    .expect("memory read length was checked"),
                            );
                            (value, 2 + operand_length)
                        };
                        self.registers.set_sub_flags(
                            left,
                            right,
                            left.wrapping_sub(right),
                            1 << 63,
                        );
                        self.registers.rip = rip.wrapping_add(length as u64);
                        Ok(Step::Continue)
                    }
                    // ADD r/m64, r64 updates a register or a checked guest
                    // memory operand and sets the full arithmetic flags.
                    0x01 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        let source = ((modrm >> 3) & 7) | rex_r;
                        let right = self.registers.register64(source);
                        if modrm >> 6 == 3 {
                            let destination = (modrm & 7) | rex_b;
                            let left = self.registers.register64(destination);
                            let result = left.wrapping_add(right);
                            self.registers.set_low_register64(destination, result);
                            self.registers.set_add_flags(left, right, result, 1 << 63);
                            self.registers.rip = rip.wrapping_add(3);
                        } else {
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 0)?;
                            let left = u64::from_le_bytes(
                                memory
                                    .read(address, 8)?
                                    .try_into()
                                    .expect("memory read length was checked"),
                            );
                            let result = left.wrapping_add(right);
                            memory.write(address, &result.to_le_bytes())?;
                            self.registers.set_add_flags(left, right, result, 1 << 63);
                            self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                        }
                        Ok(Step::Continue)
                    }
                    // SUB r64, r/m64 reads a register or checked guest memory
                    // source and writes the register destination.
                    0x2B => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        let destination = ((modrm >> 3) & 7) | rex_r;
                        let left = self.registers.register64(destination);
                        let (right, length) = if modrm >> 6 == 3 {
                            (self.registers.register64((modrm & 7) | rex_b), 3)
                        } else {
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 0)?;
                            let value = u64::from_le_bytes(
                                memory
                                    .read(address, 8)?
                                    .try_into()
                                    .expect("memory read length was checked"),
                            );
                            (value, 2 + operand_length)
                        };
                        let result = left.wrapping_sub(right);
                        self.registers.set_low_register64(destination, result);
                        self.registers.set_sub_flags(left, right, result, 1 << 63);
                        self.registers.rip = rip.wrapping_add(length as u64);
                        Ok(Step::Continue)
                    }
                    // SUB r/m64, r64 updates a register or checked guest
                    // memory destination.
                    0x29 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        let source = ((modrm >> 3) & 7) | rex_r;
                        let right = self.registers.register64(source);
                        if modrm >> 6 == 3 {
                            let destination = (modrm & 7) | rex_b;
                            let left = self.registers.register64(destination);
                            let result = left.wrapping_sub(right);
                            self.registers.set_low_register64(destination, result);
                            self.registers.set_sub_flags(left, right, result, 1 << 63);
                            self.registers.rip = rip.wrapping_add(3);
                        } else {
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 0)?;
                            let left = u64::from_le_bytes(
                                memory
                                    .read(address, 8)?
                                    .try_into()
                                    .expect("memory read length was checked"),
                            );
                            let result = left.wrapping_sub(right);
                            memory.write(address, &result.to_le_bytes())?;
                            self.registers.set_sub_flags(left, right, result, 1 << 63);
                            self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                        }
                        Ok(Step::Continue)
                    }
                    // AND r/m64, r64. The observed alignment form is
                    // register-direct and updates logical flags.
                    0x21 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        if modrm >> 6 != 3 {
                            return Err(self.unsupported(instruction));
                        }
                        let source = ((modrm >> 3) & 7) | rex_r;
                        let destination = (modrm & 7) | rex_b;
                        let result = self.registers.register64(destination)
                            & self.registers.register64(source);
                        self.registers.set_low_register64(destination, result);
                        self.registers.set_logical_flags(result, 1 << 63);
                        self.registers.rip = rip.wrapping_add(3);
                        Ok(Step::Continue)
                    }
                    // OR r/m64, r64. The observed register-direct form writes
                    // the destination and sets width-correct logical flags.
                    0x09 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        if modrm >> 6 != 3 {
                            return Err(self.unsupported(instruction));
                        }
                        let source = ((modrm >> 3) & 7) | rex_r;
                        let destination = (modrm & 7) | rex_b;
                        let result = self.registers.register64(destination)
                            | self.registers.register64(source);
                        self.registers.set_low_register64(destination, result);
                        self.registers.set_logical_flags(result, 1 << 63);
                        self.registers.rip = rip.wrapping_add(3);
                        Ok(Step::Continue)
                    }
                    // XOR r/m64, r64 and MOV r/m64, r64. Only register-direct
                    // ModRM is part of this bounded slice.
                    0x31 | 0x89 => {
                        let instruction = memory.fetch(rip, 3)?;
                        let modrm = instruction[2];
                        if modrm >> 6 != 3 {
                            if second != 0x89 {
                                return Err(self.unsupported(instruction));
                            }
                            let source = ((modrm >> 3) & 7) | rex_r;
                            let value = self.registers.register64(source);
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 0)?;
                            memory.write(address, &value.to_le_bytes())?;
                            self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                            return Ok(Step::Continue);
                        }
                        let source = ((modrm >> 3) & 7) | rex_r;
                        let destination = (modrm & 7) | rex_b;
                        let source_value = self.registers.register64(source);
                        let result = if second == 0x31 {
                            source_value ^ self.registers.register64(destination)
                        } else {
                            source_value
                        };
                        self.registers.set_low_register64(destination, result);
                        if second == 0x31 {
                            self.registers.set_logical_flags(result, 1 << 63);
                        }
                        self.registers.rip = rip.wrapping_add(3);
                        Ok(Step::Continue)
                    }
                    // LEA r64, m computes a checked ModRM/SIB effective
                    // address without dereferencing guest memory.
                    0x8D => {
                        let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                        if modrm >> 6 == 3 {
                            return Err(self.unsupported(memory.fetch(rip, 3)?));
                        }
                        let destination = ((modrm >> 3) & 7) | rex_r;
                        let (address, operand_length) =
                            self.memory_operand_address(memory, rip, 2, rex, 0)?;
                        self.registers.set_low_register64(destination, address);
                        self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                        Ok(Step::Continue)
                    }
                    // ADD/OR/ADC/AND/SUB/CMP r/m64, imm8. The register ADC
                    // form consumes carry-in; x86-64 sign-extends the immediate.
                    0x83 => {
                        let instruction = memory.fetch(rip, 4)?;
                        let modrm = instruction[2];
                        let operation = (modrm >> 3) & 7;
                        if modrm >> 6 != 3 && matches!(operation, 1 | 7) {
                            let (address, operand_length) =
                                self.memory_operand_address(memory, rip, 2, rex, 1)?;
                            let immediate_at = rip.wrapping_add((2 + operand_length) as u64);
                            let left = u64::from_le_bytes(
                                memory
                                    .read(address, 8)?
                                    .try_into()
                                    .expect("memory read length was checked"),
                            );
                            let right = memory.fetch(immediate_at, 1)?[0] as i8 as i64 as u64;
                            if operation == 1 {
                                let result = left | right;
                                memory.write(address, &result.to_le_bytes())?;
                                self.registers.set_logical_flags(result, 1 << 63);
                            } else {
                                self.registers.set_sub_flags(
                                    left,
                                    right,
                                    left.wrapping_sub(right),
                                    1 << 63,
                                );
                            }
                            self.registers.rip = immediate_at.wrapping_add(1);
                            return Ok(Step::Continue);
                        }
                        if modrm >> 6 != 3 || !matches!(operation, 0 | 2 | 4 | 5 | 7) {
                            return Err(self.unsupported(instruction));
                        }
                        let destination = (modrm & 7) | rex_b;
                        let immediate = i64::from(instruction[3] as i8) as u64;
                        let left = self.registers.register64(destination);
                        let carry_in = u64::from(self.registers.rflags & (1 << 0) != 0);
                        let result = match operation {
                            0 => left.wrapping_add(immediate),
                            2 => left.wrapping_add(immediate).wrapping_add(carry_in),
                            4 => left & immediate,
                            5 | 7 => left.wrapping_sub(immediate),
                            _ => unreachable!("operation was checked"),
                        };
                        match operation {
                            0 => {
                                self.registers.set_low_register64(destination, result);
                                self.registers
                                    .set_add_flags(left, immediate, result, 1 << 63);
                            }
                            2 => {
                                self.registers.set_low_register64(destination, result);
                                self.registers.set_adc_flags(
                                    left,
                                    immediate,
                                    carry_in,
                                    result,
                                    1 << 63,
                                );
                            }
                            4 => {
                                self.registers.set_low_register64(destination, result);
                                self.registers.set_logical_flags(result, 1 << 63);
                            }
                            5 => {
                                self.registers.set_low_register64(destination, result);
                                self.registers
                                    .set_sub_flags(left, immediate, result, 1 << 63);
                            }
                            7 => self
                                .registers
                                .set_sub_flags(left, immediate, result, 1 << 63),
                            _ => unreachable!("operation was checked"),
                        }
                        self.registers.rip = rip.wrapping_add(4);
                        Ok(Step::Continue)
                    }
                    // ADD/AND/SUB/CMP r/m64, imm32. The immediate is
                    // sign-extended to 64 bits; CMP updates only flags.
                    0x81 => {
                        let instruction = memory.fetch(rip, 7)?;
                        let modrm = instruction[2];
                        let operation = (modrm >> 3) & 7;
                        if modrm >> 6 != 3 || !matches!(operation, 0 | 4 | 5 | 7) {
                            return Err(self.unsupported(instruction));
                        }
                        let destination = (modrm & 7) | rex_b;
                        let immediate = i64::from(i32::from_le_bytes(
                            instruction[3..7]
                                .try_into()
                                .expect("instruction length was checked"),
                        )) as u64;
                        let left = self.registers.register64(destination);
                        let result = match operation {
                            0 => left.wrapping_add(immediate),
                            4 => left & immediate,
                            5 | 7 => left.wrapping_sub(immediate),
                            _ => unreachable!("operation was checked"),
                        };
                        match operation {
                            0 => {
                                self.registers.set_low_register64(destination, result);
                                self.registers
                                    .set_add_flags(left, immediate, result, 1 << 63);
                            }
                            4 => {
                                self.registers.set_low_register64(destination, result);
                                self.registers.set_logical_flags(result, 1 << 63);
                            }
                            5 => {
                                self.registers.set_low_register64(destination, result);
                                self.registers
                                    .set_sub_flags(left, immediate, result, 1 << 63);
                            }
                            7 => self
                                .registers
                                .set_sub_flags(left, immediate, result, 1 << 63),
                            _ => unreachable!("operation was checked"),
                        }
                        self.registers.rip = rip.wrapping_add(7);
                        Ok(Step::Continue)
                    }
                    _ => {
                        let instruction = memory.fetch(rip, 2)?;
                        Err(self.unsupported(instruction))
                    }
                }
            }
            // CALL rel32. The return address is written through guest memory,
            // so stack permissions and bounds are enforced by Memory::write.
            0xE8 => {
                let instruction = memory.fetch(rip, 5)?;
                let displacement = i32::from_le_bytes(
                    instruction[1..5]
                        .try_into()
                        .expect("instruction length was checked"),
                );
                let next_rip = rip.wrapping_add(5);
                let target = next_rip.wrapping_add_signed(i64::from(displacement));
                let stack_pointer = self.registers.rsp.checked_sub(8).ok_or_else(|| {
                    Error::malformed("x86-64 call", "guest stack pointer underflow")
                })?;
                memory.write(stack_pointer, &next_rip.to_le_bytes())?;
                self.registers.rsp = stack_pointer;
                self.registers.rip = target;
                Ok(Step::Continue)
            }
            // SYSCALL. Observe it; never execute it on the host.
            0x0F => {
                let instruction = memory.fetch(rip, 2)?;
                if matches!(instruction[1], 0x84..=0x87 | 0x8E) {
                    let instruction = memory.fetch(rip, 6)?;
                    let displacement = i32::from_le_bytes(
                        instruction[2..6]
                            .try_into()
                            .expect("instruction length was checked"),
                    );
                    let next_rip = rip.wrapping_add(6);
                    let taken = match instruction[1] {
                        0x84 => self.registers.rflags & (1 << 6) != 0,
                        0x85 => self.registers.rflags & (1 << 6) == 0,
                        0x86 => self.registers.rflags & ((1 << 0) | (1 << 6)) != 0,
                        0x87 => self.registers.rflags & ((1 << 0) | (1 << 6)) == 0,
                        0x8E => {
                            let zero = self.registers.rflags & (1 << 6) != 0;
                            let sign = self.registers.rflags & (1 << 7) != 0;
                            let overflow = self.registers.rflags & (1 << 11) != 0;
                            zero || sign != overflow
                        }
                        _ => unreachable!("opcode was checked"),
                    };
                    self.registers.rip = if taken {
                        next_rip.wrapping_add_signed(i64::from(displacement))
                    } else {
                        next_rip
                    };
                    return Ok(Step::Continue);
                }
                if instruction[1] == 0x94 {
                    let instruction = memory.fetch(rip, 3)?;
                    let modrm = instruction[2];
                    let destination = modrm & 7;
                    if modrm >> 6 != 3 || destination >= 4 {
                        return Err(self.unsupported(instruction));
                    }
                    let value = u8::from(self.registers.rflags & (1 << 6) != 0);
                    self.registers.set_low_register8(destination, value);
                    self.registers.rip = rip.wrapping_add(3);
                    return Ok(Step::Continue);
                }
                if instruction[1] == 0x11 {
                    let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                    if modrm >> 6 == 3 {
                        return Err(self.unsupported(memory.fetch(rip, 3)?));
                    }
                    let source = usize::from((modrm >> 3) & 7);
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 2, 0, 0)?;
                    memory.write(address, &self.registers.xmm[source].to_le_bytes())?;
                    self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                    return Ok(Step::Continue);
                }
                if matches!(instruction[1], 0xB6 | 0xBE) {
                    let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                    let destination = (modrm >> 3) & 7;
                    let (byte, length) = if modrm >> 6 == 3 {
                        let source = modrm & 7;
                        if source >= 4 {
                            return Err(self.unsupported(memory.fetch(rip, 3)?));
                        }
                        (self.registers.register64(source) as u8, 3)
                    } else {
                        let (address, operand_length) =
                            self.memory_operand_address(memory, rip, 2, 0, 0)?;
                        (memory.read(address, 1)?[0], 2 + operand_length)
                    };
                    let value = if instruction[1] == 0xBE {
                        byte as i8 as i32 as u32
                    } else {
                        u32::from(byte)
                    };
                    self.registers.set_low_register32(destination, value);
                    self.registers.rip = rip.wrapping_add(length as u64);
                    return Ok(Step::Continue);
                }
                if instruction[1] == 0xB7 {
                    let modrm = memory.fetch(rip.wrapping_add(2), 1)?[0];
                    if modrm >> 6 == 3 {
                        return Err(self.unsupported(memory.fetch(rip, 3)?));
                    }
                    let destination = (modrm >> 3) & 7;
                    let (address, operand_length) =
                        self.memory_operand_address(memory, rip, 2, 0, 0)?;
                    let value = u16::from_le_bytes(
                        memory
                            .read(address, 2)?
                            .try_into()
                            .expect("memory read length was checked"),
                    );
                    self.registers
                        .set_low_register32(destination, u32::from(value));
                    self.registers.rip = rip.wrapping_add((2 + operand_length) as u64);
                    return Ok(Step::Continue);
                }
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
    memory: &mut Memory,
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
        let mut memory = code(&[0xB8, 0xFF, 0xFF, 0xFF, 0xFF]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        let mut cpu = Interpreter::new(registers);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, u64::from(u32::MAX));
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn rex_mov_imm64_preserves_the_full_width_and_selects_extended_registers() {
        let value = 0x1234_5678_9ABC_DEF0u64;
        let mut instruction = vec![0x49, 0xB9]; // mov r9, imm64
        instruction.extend_from_slice(&value.to_le_bytes());
        let mut memory = code(&instruction);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r9, value);
        assert_eq!(cpu.registers().rip, 0x100A);
    }

    #[test]
    fn non_w_rex_mov_imm32_selects_and_zero_extends_an_extended_register() {
        let mut memory = code(&[0x41, 0xBA, 0x01, 0x00, 0x00, 0x00]); // mov r10d, 1
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r10 = u64::MAX;
        registers.r11 = 0x1234_5678_9ABC_DEF0;
        registers.rflags = 0x8D5;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r10, 1);
        assert_eq!(cpu.registers().r11, 0x1234_5678_9ABC_DEF0);
        assert_eq!(cpu.registers().rflags, 0x8D5);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn rex_xchg_swaps_rax_with_the_selected_full_width_register() {
        let mut memory = code(&[0x48, 0x93]); // xchg rax, rbx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1111_2222_3333_4444;
        registers.rbx = 0xAAAA_BBBB_CCCC_DDDD;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xAAAA_BBBB_CCCC_DDDD);
        assert_eq!(cpu.registers().rbx, 0x1111_2222_3333_4444);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn non_w_rex_xchg_selects_an_extended_register_and_zero_extends_both() {
        let mut memory = code(&[0x41, 0x97]); // xchg eax, r15d
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xAAAA_BBBB_1111_2222;
        registers.r15 = 0xCCCC_DDDD_3333_4444;
        registers.r14 = 0x1234_5678_9ABC_DEF0;
        registers.rflags = 0x8D5;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x3333_4444);
        assert_eq!(cpu.registers().r15, 0x1111_2222);
        assert_eq!(cpu.registers().r14, 0x1234_5678_9ABC_DEF0);
        assert_eq!(cpu.registers().rflags, 0x8D5);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn xchg_eax_with_register_zero_extends_both_results() {
        let mut memory = code(&[0x93]); // xchg eax, ebx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xAAAA_BBBB_1111_2222;
        registers.rbx = 0xCCCC_DDDD_3333_4444;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x3333_4444);
        assert_eq!(cpu.registers().rbx, 0x1111_2222);
        assert_eq!(cpu.registers().rip, 0x1001);
    }

    #[test]
    fn rex_inc_updates_arithmetic_flags_but_preserves_carry() {
        let mut memory = code(&[0x48, 0xFF, 0xC0]); // inc rax
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        registers.rflags &= !(1 << 0);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0);
        assert_eq!(cpu.registers().rflags & (1 << 0), 0, "inc preserved CF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "inc set ZF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn inc_32_bit_register_zero_extends_and_preserves_carry() {
        let mut memory = code(&[0xFF, 0xC3]); // inc ebx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbx = u64::MAX;
        registers.rflags |= 1 << 0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "inc preserved CF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "inc set ZF");
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn rex_inc_32_bit_extended_register_zero_extends_and_sets_flags() {
        let mut memory = code(&[0x41, 0xFF, 0xC6]); // inc r14d
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r14 = 0xFFFF_FFFF_7FFF_FFFF;
        registers.rflags |= 1 << 0;
        registers.rflags |= 1 << 6;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r14, 0x8000_0000);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "inc preserved CF");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "inc set PF");
        assert_ne!(cpu.registers().rflags & (1 << 4), 0, "inc set AF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "inc cleared ZF");
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "inc set SF");
        assert_ne!(cpu.registers().rflags & (1 << 11), 0, "inc set OF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn lea_32_bit_zero_extends_without_reading_memory_or_changing_flags() {
        let mut memory = code(&[0x8D, 0x58, 0x01]); // lea ebx, [rax+1]
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1_0000_0000;
        registers.rbx = u64::MAX;
        registers.rflags = 0x8D5;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x1_0000_0000);
        assert_eq!(cpu.registers().rbx, 1);
        assert_eq!(cpu.registers().rflags, 0x8D5);
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn rip_relative_lea_sets_the_requested_register() {
        // lea r8, [rip - 7] => address of this instruction.
        let mut memory = code(&[0x4C, 0x8D, 0x05, 0xF9, 0xFF, 0xFF, 0xFF]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r8, 0x1000);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn lea_decodes_busybox_sib_and_stack_displacements() {
        let mut memory = code(&[
            0x48, 0x8D, 0x4C, 0xD7, 0x10, // lea rcx, [rdi + rdx*8 + 0x10]
            0x48, 0x8D, 0x84, 0x24, 0x88, 0, 0, 0, // lea rax, [rsp + 0x88]
            0x48, 0x8D, 0x54, 0x24, 0x88, // lea rdx, [rsp - 0x78]
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdi = 0x2000;
        registers.rdx = 3;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 0x2028);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x8088);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0x7F88);
        assert_eq!(cpu.registers().rip, 0x1012);
    }

    #[test]
    fn busybox_entry_register_prologue_is_decoded() {
        let mut memory = code(&[
            0x48, 0x31, 0xED, // xor rbp, rbp
            0x48, 0x89, 0xE7, // mov rdi, rsp
            0x48, 0x8D, 0x35, 0xF3, 0xFF, 0xFF, 0xFF, // lea rsi, [rip - 13]
            0x48, 0x83, 0xE4, 0xF0, // and rsp, -16
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8007);
        registers.rbp = u64::MAX;
        registers.rflags |= (1 << 0) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "xor set ZF");
        for _ in 0..3 {
            assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        }

        assert_eq!(cpu.registers().rbp, 0);
        assert_eq!(cpu.registers().rdi, 0x8007);
        assert_eq!(cpu.registers().rsi, 0x1000);
        assert_eq!(cpu.registers().rsp, 0x8000);
        assert_ne!(
            cpu.registers().rflags & (1 << 2),
            0,
            "the low byte of 0x8000 has even parity"
        );
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "and cleared ZF");
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
    }

    #[test]
    fn non_w_rex_xor_zeroes_an_extended_32_bit_register() {
        let mut memory = code(&[0x45, 0x31, 0xC9]); // xor r9d, r9d
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r9 = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r9, 0);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "xor set ZF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn non_w_rex_mov_loads_rip_relative_into_an_extended_register() {
        let mut memory = code(&[
            0x44, 0x8B, 0x0D, 0x05, 0, 0, 0, // mov r9d, DWORD PTR [rip+5]
        ]);
        memory
            .map(0x100C, &0x1234_5678u32.to_le_bytes(), 4, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r9 = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r9, 0x1234_5678);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn non_w_rex_mov_store_zero_extends_an_extended_register_destination() {
        let mut memory = code(&[0x41, 0x89, 0xEF]); // mov r15d, ebp
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbp = 0xFFFF_FFFF_1234_5678;
        registers.r15 = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r15, 0x1234_5678);
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn xor_32_bit_registers_zero_extends_the_destination() {
        let mut memory = code(&[0x31, 0xC0]); // xor eax, eax
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "xor set ZF");
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn call_pushes_the_return_address_to_checked_guest_memory() {
        let mut memory = code(&[0xE8, 0x05, 0, 0, 0]);
        memory
            .map(0x7000, &[], 0x1000, Protection::READ_WRITE)
            .unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x7800));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x100A);
        assert_eq!(cpu.registers().rsp, 0x77F8);
        assert_eq!(memory.read_u64(0x77F8).unwrap(), 0x1005);
    }

    #[test]
    fn address_size_prefixed_call_counts_the_prefix_in_next_rip() {
        let mut memory = code(&[0x67, 0xE8, 0x04, 0, 0, 0]);
        memory
            .map(0x7000, &[], 0x1000, Protection::READ_WRITE)
            .unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x7800));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x100A);
        assert_eq!(cpu.registers().rsp, 0x77F8);
        assert_eq!(memory.read_u64(0x77F8).unwrap(), 0x1006);
    }

    #[test]
    fn ret_pops_rip_from_checked_guest_memory() {
        let mut memory = code(&[0xC3]);
        memory
            .map(0x7000, &0x1234u64.to_le_bytes(), 8, Protection::READ_WRITE)
            .unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x7000));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1234);
        assert_eq!(cpu.registers().rsp, 0x7008);
    }

    #[test]
    fn push_and_pop_round_trip_checked_stack_values() {
        let mut memory = code(&[0x55, 0x53, 0x5B, 0x5D]);
        memory
            .map(0x7000, &[], 0x1000, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x7800);
        registers.rbp = 0x1111;
        registers.rbx = 0x2222;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x77F0).unwrap(), 0x2222);
        cpu.registers_mut().rbp = 0;
        cpu.registers_mut().rbx = 0;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x2222);
        assert_eq!(cpu.registers().rbp, 0x1111);
        assert_eq!(cpu.registers().rsp, 0x7800);
    }

    #[test]
    fn push_imm8_sign_extends_to_the_64_bit_stack_width() {
        let mut memory = code(&[0x6A, 0x06, 0x6A, 0xFF]);
        memory
            .map(0x7000, &[], 0x1000, Protection::READ_WRITE)
            .unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x7800));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x77F8).unwrap(), 6);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x77F0).unwrap(), u64::MAX);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn rex_push_and_pop_round_trip_an_extended_register() {
        let mut memory = code(&[0x41, 0x55, 0x41, 0x5D]);
        memory
            .map(0x7000, &[], 0x1000, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x7800);
        registers.r13 = 0x1234_5678_9ABC_DEF0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        cpu.registers_mut().r13 = 0;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r13, 0x1234_5678_9ABC_DEF0);
        assert_eq!(cpu.registers().rsp, 0x7800);
    }

    #[test]
    fn rep_stosq_is_checked_and_budgeted_per_element() {
        let mut memory = code(&[0xF3, 0x48, 0xAB]);
        memory.map(0x2000, &[], 16, Protection::READ_WRITE).unwrap();
        let value = 0x1234_5678_9ABC_DEF0u64;
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = value;
        registers.rcx = 2;
        registers.rdi = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        assert_eq!(cpu.registers().rcx, 1);
        assert_eq!(memory.read_u64(0x2000).unwrap(), value);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1003);
        assert_eq!(cpu.registers().rcx, 0);
        assert_eq!(cpu.registers().rdi, 0x2010);
        assert_eq!(memory.read_u64(0x2008).unwrap(), value);
    }

    #[test]
    fn rep_stosd_writes_low_eax_and_moves_by_four_per_step() {
        let mut memory = code(&[0xF3, 0xAB]);
        memory.map(0x2000, &[], 8, Protection::READ_WRITE).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xAAAA_BBBB_1234_5678;
        registers.rcx = 2;
        registers.rdi = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        assert_eq!(cpu.registers().rdi, 0x2004);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
        assert_eq!(cpu.registers().rdi, 0x2008);
        assert_eq!(
            memory.read(0x2000, 8).unwrap(),
            &[0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12]
        );
    }

    #[test]
    fn busybox_stack_frame_subtract_and_flags_are_decoded() {
        let mut memory = code(&[
            0x48, 0x81, 0xEC, 0xC0, 0x01, 0x00, 0x00, // sub rsp, 0x1c0
            0x49, 0x81, 0xE8, 0xFF, 0xFF, 0xFF, 0xFF, // sub r8, -1
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r8 = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsp, 0x7E40);
        assert_eq!(cpu.registers().rip, 0x1007);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r8, 0);
        assert_eq!(cpu.registers().rip, 0x100E);
        assert_eq!(cpu.registers().rflags & (1 << 0), 0, "sub cleared CF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "sub set ZF");
    }

    #[test]
    fn rex_add_imm32_updates_an_extended_register() {
        let mut memory = code(&[
            0x49, 0x81, 0xC0, 0xF8, 0x01, 0x00, 0x00, // add r8, 0x1f8
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r8 = 8;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r8, 0x200);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn rex_cmp_imm32_sets_flags_without_writing_the_destination() {
        let mut memory = code(&[
            0x48, 0x81, 0xFE, 0x50, 0x01, 0x00, 0x00, // cmp rsi, 0x150
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0x150;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0x150);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
    }

    #[test]
    fn rex_and_imm32_sign_extends_a_page_mask_and_sets_logical_flags() {
        let mut memory = code(&[
            0x48, 0x81, 0xE6, 0x00, 0xF0, 0xFF, 0xFF, // and rsi, -4096
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0x1234_5678_9ABC_DEF0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0x1234_5678_9ABC_D000);
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn mov_from_checked_guest_memory_zero_extends_to_64_bits() {
        let mut memory = code(&[0x8B, 0x07]); // mov eax, DWORD PTR [rdi]
        memory
            .map(0x2000, &[0x78, 0x56, 0x34, 0x12], 4, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        registers.rdi = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x1234_5678);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn mov_32_bit_load_decodes_a_checked_stack_sib_displacement() {
        let mut memory = code(&[0x8B, 0x74, 0x24, 0x0C]); // mov esi, [rsp+0xc]
        memory
            .map(0x200C, &0xFEDC_BA98u32.to_le_bytes(), 4, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x2000);
        registers.rsi = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0xFEDC_BA98);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn movzx_byte_loads_through_checked_memory() {
        let mut memory = code(&[0x0F, 0xB6, 0x50, 0xFF]);
        memory.map(0x2000, &[0xAB], 1, Protection::READ).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x2001;
        registers.rdx = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0xAB);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn movzx_byte_reads_a_legacy_low_register_source() {
        let mut memory = code(&[0x0F, 0xB6, 0xC1]); // movzx eax, cl
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        registers.rcx = 0x1234_5678_9ABC_DEAB;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xAB);
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn non_w_rex_movzx_reads_sil_and_clears_the_32_bit_destination_high_half() {
        let mut memory = code(&[0x40, 0x0F, 0xB6, 0xF6]); // movzx esi, sil
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0xFFFF_FFFF_FFFF_FFAB;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0xAB);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn non_w_rex_movzx_word_loads_through_an_extended_memory_base() {
        let mut memory = code(&[
            0x41, 0x0F, 0xB7, 0x6C, 0x24, 0x0C, // movzx ebp, WORD PTR [r12+0xc]
        ]);
        memory
            .map(0x200C, &0xFEDCu16.to_le_bytes(), 2, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r12 = 0x2000;
        registers.rbp = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbp, 0xFEDC);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn movzx_word_loads_through_checked_memory_and_clears_high_bits() {
        let mut memory = code(&[0x0F, 0xB7, 0x30]); // movzx esi, WORD PTR [rax]
        memory
            .map(0x2000, &0xFEDCu16.to_le_bytes(), 2, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x2000;
        registers.rsi = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0xFEDC);
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn sete_writes_only_the_selected_low_byte_and_preserves_flags() {
        let mut memory = code(&[0x0F, 0x94, 0xC2, 0x0F, 0x94, 0xC2]); // sete dl
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0x1234_5678_9ABC_DEFF;
        registers.rflags |= 1 << 6;
        let mut cpu = Interpreter::new(registers);

        let expected_flags = cpu.registers().rflags;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0x1234_5678_9ABC_DE01);
        assert_eq!(cpu.registers().rflags, expected_flags);
        cpu.registers_mut().rflags &= !(1 << 6);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0x1234_5678_9ABC_DE00);
    }

    #[test]
    fn movsx_byte_sign_extends_a_rip_relative_checked_load_to_32_bits() {
        let mut memory = code(&[
            0x0F, 0xBE, 0x0D, 0x09, 0, 0, 0, // movsx ecx, BYTE PTR [rip+9]
        ]);
        memory.map(0x1010, &[0xFF], 1, Protection::READ).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, u64::from(u32::MAX));
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn add_imm8_uses_32_bit_width_and_sets_arithmetic_flags() {
        let mut memory = code(&[0x83, 0xC0, 0x01]); // add eax, 1
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0);
        assert_eq!(cpu.registers().rip, 0x1003);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "add set CF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "add set ZF");
    }

    #[test]
    fn and_and_sub_imm8_use_32_bit_width_and_update_flags() {
        let mut memory = code(&[
            0x83, 0xE2, 0x03, // and edx, 3
            0x83, 0xEA, 0x01, // sub edx, 1
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0xFFFF_FFFF_8000_0002;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 2);
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 1);
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "sub cleared ZF");
    }

    #[test]
    fn or_imm8_sign_extends_at_32_bit_width_and_updates_flags() {
        let mut memory = code(&[0x83, 0xC8, 0xFF]); // or eax, -1
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xFFFF_FFFF_1234_5678;
        registers.rflags |= (1 << 0) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, u64::from(u32::MAX));
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "or cleared ZF");
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "or set SF");
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
    }

    #[test]
    fn or_imm8_writes_a_checked_disp32_memory_operand() {
        let mut memory = code(&[
            0x83, 0x8D, 0x98, 0xFA, 0xFF, 0xFF, 0xFF, // or DWORD PTR [rbp-0x568], -1
        ]);
        memory
            .map(
                0x2000,
                &0x1234_5678u32.to_le_bytes(),
                4,
                Protection::READ_WRITE,
            )
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbp = 0x2568;
        registers.rflags |= (1 << 0) | (1 << 4) | (1 << 6) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(0x2000, 4).unwrap(), u32::MAX.to_le_bytes());
        assert_eq!(cpu.registers().rbp, 0x2568);
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "or set PF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "or cleared ZF");
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "or set SF");
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 4) | (1 << 11)),
            0,
            "or cleared CF, AF, and OF"
        );
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn and_imm8_writes_a_checked_rip_relative_memory_operand() {
        let mut memory = code(&[
            0x83, 0x25, 0x0F, 0x07, 0x05, 0x00, 0x00, // and DWORD PTR [rip+0x5070f], 0
        ]);
        let target = 0x1007 + 0x5070F;
        memory
            .map(target, &u32::MAX.to_le_bytes(), 4, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags |= (1 << 0) | (1 << 4) | (1 << 7) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(target, 4).unwrap(), 0u32.to_le_bytes());
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "and set PF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "and set ZF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "and cleared SF");
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 4) | (1 << 11)),
            0,
            "and cleared CF, AF, and OF"
        );
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn or_register_writes_a_checked_32_bit_memory_operand() {
        let mut memory = code(&[0x09, 0x31]); // or DWORD PTR [rcx], esi
        memory
            .map(
                0x2000,
                &0x0000_F000u32.to_le_bytes(),
                4,
                Protection::READ_WRITE,
            )
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = 0x2000;
        registers.rsi = 0xFFFF_FFFF_0000_0F0F;
        registers.rflags |= (1 << 0) | (1 << 6) | (1 << 7) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(
            memory.read(0x2000, 4).unwrap(),
            0x0000_FF0Fu32.to_le_bytes()
        );
        assert_eq!(cpu.registers().rcx, 0x2000);
        assert_eq!(cpu.registers().rsi, 0xFFFF_FFFF_0000_0F0F);
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "or set PF");
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 6) | (1 << 7) | (1 << 11)),
            0,
            "or cleared CF, ZF, SF, and OF"
        );
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn non_w_rex_group_imm8_selects_an_extended_32_bit_register() {
        let mut memory = code(&[0x41, 0x83, 0xE1, 0x08]); // and r9d, 8
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r9 = 0xFFFF_FFFF_8000_0008;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r9, 8);
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "and cleared ZF");
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn non_w_rex_add_uses_extended_32_bit_registers_and_flags() {
        let mut memory = code(&[0x41, 0x01, 0xD4]); // add r12d, edx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r12 = 0xFFFF_FFFF_FFFF_FFFF;
        registers.rdx = 1;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r12, 0);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "add set CF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "add set ZF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn cmp_imm8_uses_32_bit_register_width_without_writing() {
        let mut memory = code(&[0x83, 0xF9, 0x02]); // cmp ecx, 2
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = 2;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 2);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
    }

    #[test]
    fn cmp_imm32_uses_32_bit_register_width_without_writing() {
        let mut memory = code(&[
            0x81, 0xF9, 0x51, 0xE5, 0x74, 0x64, // cmp ecx, 0x6474e551
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = 0x6474_E551;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 0x6474_E551);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
    }

    #[test]
    fn and_imm32_uses_32_bit_width_and_logical_flags() {
        let mut memory = code(&[
            0x81, 0xE6, 0xFF, 0, 0, 0, // and esi, 0xff
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0xFFFF_FFFF_1234_5600;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "and set ZF");
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn and_eax_imm32_zero_extends_and_sets_logical_flags() {
        let mut memory = code(&[0x25, 0xFF, 0x0F, 0x00, 0x00]); // and eax, 0xfff
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xFFFF_FFFF_1234_5678;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x678);
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn cmp_imm8_reads_a_checked_32_bit_memory_operand() {
        let mut memory = code(&[0x83, 0x38, 0x02]); // cmp DWORD PTR [rax], 2
        memory
            .map(0x2000, &2u32.to_le_bytes(), 4, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x2000);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn rex_add_imm8_uses_64_bit_width() {
        let mut memory = code(&[0x48, 0x83, 0xC0, 0x01]); // add rax, 1
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = u64::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0);
        assert_eq!(cpu.registers().rip, 0x1004);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "add set CF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "add set ZF");
    }

    #[test]
    fn rex_sub_imm8_uses_64_bit_width() {
        let mut memory = code(&[0x48, 0x83, 0xEA, 0x01]); // sub rdx, 1
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, u64::MAX);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "sub set CF");
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "sub set SF");
    }

    #[test]
    fn rex_shr_one_sets_shift_flags() {
        let mut memory = code(&[0x48, 0xD1, 0xE8]); // shr rax, 1
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x8000_0000_0000_0001;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x4000_0000_0000_0000);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "shr set CF");
        assert_ne!(cpu.registers().rflags & (1 << 11), 0, "shr set OF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "shr cleared SF");
    }

    #[test]
    fn shl_immediate_uses_operand_width_and_sets_shift_flags() {
        let mut memory = code(&[
            0x48, 0xC1, 0xE0, 0x04, // shl rax, 4
            0xC1, 0xE3, 0x01, // shl ebx, 1
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1000_0000_0000_0001;
        registers.rbx = 0xFFFF_FFFF_C000_0001;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x10);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "shl set CF");
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x8000_0002);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "shl set CF");
        assert_eq!(cpu.registers().rflags & (1 << 11), 0, "shl cleared OF");
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn shl_by_cl_uses_a_masked_count_and_preserves_flags_for_zero() {
        let mut memory = code(&[
            0xD3, 0xE2, // shl edx, cl
            0xD3, 0xE2, // shl edx, cl
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 1;
        registers.rcx = 5;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 32);
        cpu.registers_mut().rcx = 32;
        cpu.registers_mut().rflags = 0xAD7;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 32);
        assert_eq!(cpu.registers().rflags, 0xAD7);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn rex_shr_and_sar_immediate_preserve_logical_and_arithmetic_signs() {
        let mut memory = code(&[
            0x48, 0xC1, 0xEE, 0x3F, // shr rsi, 63
            0x48, 0xC1, 0xF8, 0x03, // sar rax, 3
            0x48, 0xD1, 0xFE, // sar rsi, 1
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 1 << 63;
        registers.rax = (-8i64) as u64;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 1);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, u64::MAX);
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "sar set SF");
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "sar set CF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "sar set ZF");
    }

    #[test]
    fn shr_and_sar_immediate_use_32_bit_width() {
        let mut memory = code(&[
            0xC1, 0xEB, 0x03, // shr ebx, 3
            0xC1, 0xF8, 0x03, // sar eax, 3
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbx = 0xFFFF_FFFF_8000_0000;
        registers.rax = 0xFFFF_FFFF_FFFF_FFF8;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x1000_0000);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, u64::from(u32::MAX));
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "sar set SF");
    }

    #[test]
    fn rex_neg_sets_subtraction_flags() {
        let mut memory = code(&[0x48, 0xF7, 0xDE]); // neg rsi
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 1;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, u64::MAX);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "neg set CF");
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "neg set SF");
        assert_eq!(cpu.registers().rflags & (1 << 11), 0, "neg cleared OF");
    }

    #[test]
    fn not_32_bit_register_zero_extends_and_preserves_flags() {
        let mut memory = code(&[0xF7, 0xD0]); // not eax
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xAAAA_BBBB_0000_0F0F;
        registers.rbx = 0x1234_5678_9ABC_DEF0;
        registers.rflags = 0x8D5;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xFFFF_F0F0);
        assert_eq!(cpu.registers().rbx, 0x1234_5678_9ABC_DEF0);
        assert_eq!(cpu.registers().rflags, 0x8D5);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn rex_not_inverts_the_full_register_and_preserves_flags() {
        let mut memory = code(&[0x48, 0xF7, 0xD1]); // not rcx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = 0x00FF_00FF_00FF_00FF;
        registers.rflags = 0xAD7;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 0xFF00_FF00_FF00_FF00);
        assert_eq!(cpu.registers().rflags, 0xAD7);
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn rex_cmp_imm8_sets_flags_without_writing_the_destination() {
        let mut memory = code(&[0x48, 0x83, 0xF9, 0x1F]); // cmp rcx, 0x1f
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = 0x1F;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 0x1F);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(cpu.registers().rflags & (1 << 0), 0, "cmp cleared CF");
    }

    #[test]
    fn rex_cmp_imm8_reads_a_checked_sib_disp32_memory_operand() {
        let mut memory = code(&[
            0x48, 0x83, 0xBC, 0x24, 0xD8, 0, 0, 0, 0, // cmp QWORD PTR [rsp+0xd8], 0
        ]);
        memory
            .map(0x20D8, &0u64.to_le_bytes(), 8, Protection::READ)
            .unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x2000));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(memory.read_u64(0x20D8).unwrap(), 0);
        assert_eq!(cpu.registers().rip, 0x1009);
    }

    #[test]
    fn cdqe_sign_extends_eax() {
        let mut memory = code(&[0x48, 0x98, 0x48, 0x98]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xDEAD_BEEF_7FFF_FFFF;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x7FFF_FFFF);
        cpu.registers_mut().rax = 0x8000_0000;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xFFFF_FFFF_8000_0000);
    }

    #[test]
    fn movsxd_sign_extends_a_checked_rip_relative_memory_source() {
        let mut memory = code(&[
            0x48, 0x63, 0x05, 0x36, 0x28, 0x07, 0x00, // movsxd rax, [rip+0x72836]
        ]);
        let target = 0x1007 + 0x72836;
        memory
            .map(target, &(-2i32).to_le_bytes(), 4, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1234_5678_9ABC_DEF0;
        registers.rflags = 0x8D5;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, (-2i64) as u64);
        assert_eq!(memory.read(target, 4).unwrap(), (-2i32).to_le_bytes());
        assert_eq!(cpu.registers().rflags, 0x8D5);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn movsxd_sign_extends_a_32_bit_register() {
        let mut memory = code(&[0x48, 0x63, 0xC6, 0x48, 0x63, 0xC6]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0x7FFF_FFFF;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x7FFF_FFFF);
        cpu.registers_mut().rsi = 0x8000_0000;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xFFFF_FFFF_8000_0000);
    }

    #[test]
    fn multi_byte_nops_preserve_state_and_advance_by_their_encoded_length() {
        let mut memory = code(&[
            0x0F, 0x1F, 0x80, 0, 0, 0, 0, // nop DWORD PTR [rax]
            0x66, 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0, // prefixed SIB NOP
        ]);
        let registers = Registers::at_entry(0x1000, 0x8000);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1007);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1012);
        assert_eq!(cpu.registers().rsp, registers.rsp);
        assert_eq!(cpu.registers().rflags, registers.rflags);
    }

    #[test]
    fn movq_and_punpcklqdq_build_a_repeated_128_bit_value() {
        let mut memory = code(&[
            0x66, 0x48, 0x0F, 0x6E, 0xC3, // movq xmm0, rbx
            0x66, 0x0F, 0x6C, 0xC0, // punpcklqdq xmm0, xmm0
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbx = 0x1234_5678_9ABC_DEF0;
        registers.xmm[0] = u128::MAX;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().xmm[0], 0x1234_5678_9ABC_DEF0);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(
            cpu.registers().xmm[0],
            0x1234_5678_9ABC_DEF0_1234_5678_9ABC_DEF0
        );
        assert_eq!(cpu.registers().rip, 0x1009);
    }

    #[test]
    fn movdqa_loads_a_checked_128_bit_stack_operand() {
        let mut memory = code(&[
            0x66, 0x0F, 0x6F, 0x44, 0x24, 0x20, // movdqa xmm0, [rsp+0x20]
        ]);
        let value = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFFu128;
        memory
            .map(0x2020, &value.to_le_bytes(), 16, Protection::READ)
            .unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x2000));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().xmm[0], value);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn operand_size_mov_writes_exactly_two_bytes_to_checked_memory() {
        let mut memory = code(&[0x66, 0x89, 0x72, 0xFE]); // mov WORD PTR [rdx-2], si
        memory
            .map(0x2000, &[0xA5; 4], 4, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0x2002;
        registers.rsi = 0x1234_5678_9ABC_DEF0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(0x2000, 4).unwrap(), &[0xF0, 0xDE, 0xA5, 0xA5]);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn rex_adc_imm8_consumes_carry_and_sets_width_correct_flags() {
        let mut memory = code(&[
            0x48, 0x83, 0xD0, 0x00, // adc rax, 0
            0x48, 0x83, 0xD0, 0x00, // adc rax, 0
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 10;
        registers.rflags |= 1 << 0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 11);
        cpu.registers_mut().rax = i64::MAX as u64;
        cpu.registers_mut().rflags |= 1 << 0;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, i64::MIN as u64);
        assert_eq!(cpu.registers().rflags & (1 << 0), 0, "adc cleared CF");
        assert_ne!(cpu.registers().rflags & (1 << 11), 0, "adc set OF");
        assert_eq!(cpu.registers().rip, 0x1008);
    }

    #[test]
    fn rex_or_imm8_reads_and_writes_a_checked_sib_memory_operand() {
        let mut memory = code(&[
            0x48, 0x83, 0x4C, 0x04, 0xF8, 0x00, // or QWORD PTR [rsp+rax-8], 0
        ]);
        let value = 0x1234_5678_9ABC_DEF0u64;
        memory
            .map(0x2000, &value.to_le_bytes(), 8, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x2000);
        registers.rax = 8;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x2000).unwrap(), value);
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn fs_relative_rex_sub_reads_checked_tls_memory_and_sets_flags() {
        let mut memory = code(&[
            0x64, 0x48, 0x2B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // sub rax, fs:0x28
        ]);
        let canary = 1u64;
        memory
            .map(0x3028, &canary.to_le_bytes(), 8, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.fs_base = 0x3000;
        registers.rax = 0x8000_0000_0000_0000;
        registers.rflags |= (1 << 0) | (1 << 6) | (1 << 7);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x7FFF_FFFF_FFFF_FFFF);
        assert_eq!(cpu.registers().fs_base, 0x3000);
        assert_eq!(memory.read_u64(0x3028).unwrap(), canary);
        assert_eq!(cpu.registers().rflags & (1 << 0), 0, "sub cleared CF");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "sub set PF");
        assert_ne!(cpu.registers().rflags & (1 << 4), 0, "sub set AF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "sub cleared ZF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "sub cleared SF");
        assert_ne!(cpu.registers().rflags & (1 << 11), 0, "sub set OF");
        assert_eq!(cpu.registers().rip, 0x1009);
    }

    #[test]
    fn fs_relative_rex_mov_loads_through_the_guest_tls_base() {
        let mut memory = code(&[
            0x64, 0x48, 0x8B, 0x04, 0x25, 0x08, 0, 0, 0, // mov rax, fs:[8]
        ]);
        let value = 0x1234_5678_9ABC_DEF0u64;
        memory
            .map(0x2008, &value.to_le_bytes(), 8, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.fs_base = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, value);
        assert_eq!(cpu.registers().rip, 0x1009);
    }

    #[test]
    fn movups_writes_sixteen_bytes_to_an_unaligned_checked_operand() {
        let mut memory = code(&[0x0F, 0x11, 0x43, 0x01]); // movups [rbx+1], xmm0
        memory
            .map(0x2000, &[0; 17], 17, Protection::READ_WRITE)
            .unwrap();
        let value = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFFu128;
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbx = 0x2000;
        registers.xmm[0] = value;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(0x2001, 16).unwrap(), &value.to_le_bytes());
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn mov_imm8_writes_a_rip_relative_checked_memory_operand() {
        let mut memory = code(&[
            0xC6, 0x05, 0x09, 0, 0, 0, 0xA5, // mov BYTE PTR [rip+9], 0xa5
        ]);
        memory.map(0x1010, &[0], 1, Protection::READ_WRITE).unwrap();
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(0x1010, 1).unwrap(), &[0xA5]);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn non_w_rex_mov_imm8_uses_an_extended_sib_index() {
        let mut memory = code(&[
            0x42, 0xC6, 0x04, 0x2C, 0xA5, // mov BYTE PTR [rsp+r13], 0xa5
        ]);
        memory.map(0x2010, &[0], 1, Protection::READ_WRITE).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x2000);
        registers.r13 = 0x10;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(0x2010, 1).unwrap(), &[0xA5]);
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn mov_imm32_writes_exactly_four_bytes_at_a_checked_memory_operand() {
        let mut memory = code(&[
            0xC7, 0x43, 0x08, 0x78, 0x56, 0x34, 0x12, // mov DWORD PTR [rbx+8], 0x12345678
        ]);
        memory
            .map(0x2000, &[0xA5; 16], 16, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbx = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(
            memory.read(0x2000, 16).unwrap(),
            &[
                0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0x78, 0x56, 0x34, 0x12, 0xA5, 0xA5,
                0xA5, 0xA5
            ]
        );
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn mov_32_bit_register_writes_register_and_checked_memory_destinations() {
        let mut memory = code(&[
            0x89, 0xC1, // mov ecx, eax
            0x89, 0x43, 0x08, // mov DWORD PTR [rbx+8], eax
        ]);
        memory
            .map(0x2000, &[0xA5; 16], 16, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xFFFF_FFFF_1234_5678;
        registers.rcx = u64::MAX;
        registers.rbx = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 0x1234_5678);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(
            memory.read(0x2000, 16).unwrap(),
            &[
                0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0x78, 0x56, 0x34, 0x12, 0xA5, 0xA5,
                0xA5, 0xA5
            ]
        );
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn mov_low_byte_register_writes_exactly_one_checked_memory_byte() {
        let mut memory = code(&[0x88, 0x02]); // mov BYTE PTR [rdx], al
        memory
            .map(0x2000, &[0xA5; 2], 2, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1234_5678_9ABC_DE7F;
        registers.rdx = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(0x2000, 2).unwrap(), &[0x7F, 0xA5]);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn mov_low_byte_register_loads_a_checked_sib_memory_operand() {
        let mut memory = code(&[0x8A, 0x14, 0x06]); // mov dl, BYTE PTR [rsi+rax]
        memory.map(0x2003, &[0x7F], 1, Protection::READ).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 3;
        registers.rsi = 0x2000;
        registers.rdx = 0x1234_5678_9ABC_DE00;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0x1234_5678_9ABC_DE7F);
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn non_w_rex_mov_byte_loads_through_an_extended_sib_base() {
        let mut memory = code(&[
            0x41, 0x8A, 0x4C, 0x05, 0x00, // mov cl, BYTE PTR [r13+rax]
        ]);
        memory.map(0x2003, &[0x7F], 1, Protection::READ).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 3;
        registers.r13 = 0x2000;
        registers.rcx = 0x1234_5678_9ABC_DE00;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 0x1234_5678_9ABC_DE7F);
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn non_w_rex_mov_byte_stores_through_an_extended_base() {
        let mut memory = code(&[
            0x41, 0x88, 0x4D, 0x00, // mov BYTE PTR [r13], cl
        ]);
        memory
            .map(0x2000, &[0xA5], 1, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r13 = 0x2000;
        registers.rcx = 0x1234_5678_9ABC_DE7F;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read(0x2000, 1).unwrap(), &[0x7F]);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn rex_mov_loads_through_a_scaled_index_and_displacement() {
        let mut memory = code(&[0x4C, 0x8B, 0x44, 0xC7, 0x08]);
        let value = 0x1234_5678_9ABC_DEF0u64;
        memory
            .map(0x2000, &value.to_le_bytes(), 8, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdi = 0x1800;
        registers.rax = 0xFF;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r8, value);
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn rex_mov_stores_through_a_scaled_index_and_displacement() {
        let mut memory = code(&[0x4C, 0x89, 0x4C, 0xCC, 0x88]);
        memory.map(0x1F90, &[], 8, Protection::READ_WRITE).unwrap();
        let value = 0x1234_5678_9ABC_DEF0u64;
        let mut registers = Registers::at_entry(0x1000, 0x2000);
        registers.rcx = 1;
        registers.r9 = value;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x1F90).unwrap(), value);
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn rex_mov_imm32_writes_checked_64_bit_memory_operands() {
        let mut memory = code(&[
            0x48, 0xC7, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, // mov QWORD PTR [rdx], -1
            0x48, 0xC7, 0x42, 0xF8, 0, 0, 0, 0, // mov QWORD PTR [rdx-8], 0
        ]);
        memory.map(0x2000, &[], 16, Protection::READ_WRITE).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0x2008;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x2008).unwrap(), u64::MAX);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x2000).unwrap(), 0);
        assert_eq!(cpu.registers().rip, 0x100F);
    }

    #[test]
    fn rex_test_sets_logical_flags_without_changing_operands() {
        let mut memory = code(&[0x4D, 0x85, 0xC0]); // test r8, r8
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r8 = 0;
        registers.rflags |= (1 << 0) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r8, 0);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "test set ZF");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "test set PF");
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
    }

    #[test]
    fn rex_cmovne_copies_only_when_zf_is_clear() {
        let mut memory = code(&[
            0x48, 0x0F, 0x45, 0xD8, // cmovne rbx, rax
            0x48, 0x0F, 0x45, 0xD8,
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1111;
        registers.rbx = 0x2222;
        registers.rflags &= !(1 << 6);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x1111);
        cpu.registers_mut().rax = 0x3333;
        cpu.registers_mut().rflags |= 1 << 6;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x1111);
        assert_eq!(cpu.registers().rip, 0x1008);
    }

    #[test]
    fn rex_cmove_copies_only_when_zf_is_set() {
        let mut memory = code(&[
            0x48, 0x0F, 0x44, 0xD8, // cmove rbx, rax
            0x48, 0x0F, 0x44, 0xD8,
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1111;
        registers.rbx = 0x2222;
        registers.rflags |= 1 << 6;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x1111);
        cpu.registers_mut().rax = 0x3333;
        cpu.registers_mut().rflags &= !(1 << 6);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x1111);
    }

    #[test]
    fn rex_imul_writes_low_product_and_sets_overflow_flags() {
        let mut memory = code(&[
            0x4C, 0x0F, 0xAF, 0xC8, // imul r9, rax
            0x4C, 0x0F, 0xAF, 0xC8,
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r9 = 6;
        registers.rax = 7;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r9, 42);
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
        cpu.registers_mut().r9 = i64::MAX as u64;
        cpu.registers_mut().rax = 2;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r9, u64::MAX - 1);
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 11)),
            (1 << 0) | (1 << 11)
        );
    }

    #[test]
    fn test_32_bit_registers_sets_width_appropriate_flags_without_writing() {
        let mut memory = code(&[0x85, 0xC0, 0x85, 0xC0]); // test eax, eax
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xFFFF_FFFF_8000_0000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xFFFF_FFFF_8000_0000);
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "test set SF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "test cleared ZF");

        cpu.registers_mut().rax = 0;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "test set ZF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "test cleared SF");
    }

    #[test]
    fn non_w_rex_test_uses_extended_32_bit_registers() {
        let mut memory = code(&[0x45, 0x85, 0xED]); // test r13d, r13d
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r13 = 0xFFFF_FFFF_8000_0000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r13, 0xFFFF_FFFF_8000_0000);
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "test set SF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "test cleared ZF");
    }

    #[test]
    fn rex_and_registers_writes_the_destination_and_sets_flags() {
        let mut memory = code(&[0x48, 0x21, 0xCE]); // and rsi, rcx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0xFF00;
        registers.rcx = 0x0FF0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0x0F00);
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "and cleared ZF");
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
    }

    #[test]
    fn rex_or_registers_writes_the_destination_and_sets_flags() {
        let mut memory = code(&[0x48, 0x09, 0xC8]); // or rax, rcx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xF000;
        registers.rcx = 0x0F00;
        registers.rflags |= (1 << 0) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xFF00);
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "or cleared ZF");
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
    }

    #[test]
    fn rex_cmp_sets_subtraction_flags_without_changing_operands() {
        let mut memory = code(&[0x48, 0x39, 0xC2]); // cmp rdx, rax
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 7;
        registers.rdx = 5;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 7);
        assert_eq!(cpu.registers().rdx, 5);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "cmp set CF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "cmp cleared ZF");

        cpu.registers_mut().rip = 0x1000;
        cpu.registers_mut().rdx = 7;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
    }

    #[test]
    fn cmp_32_bit_registers_sets_flags_without_changing_operands() {
        let mut memory = code(&[0x39, 0xF0, 0x39, 0xF0]); // cmp eax, esi
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 5;
        registers.rsi = 7;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 5);
        assert_eq!(cpu.registers().rsi, 7);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "cmp set CF");
        cpu.registers_mut().rax = 7;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
    }

    #[test]
    fn non_w_rex_cmp_registers_selects_an_extended_source_without_writing() {
        let mut memory = code(&[0x44, 0x39, 0xD0]); // cmp eax, r10d
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xAAAA_BBBB_8000_0000;
        registers.r10 = 0xCCCC_DDDD_0000_0001;
        registers.rflags |= (1 << 0) | (1 << 6) | (1 << 7);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xAAAA_BBBB_8000_0000);
        assert_eq!(cpu.registers().r10, 0xCCCC_DDDD_0000_0001);
        assert_eq!(cpu.registers().rflags & (1 << 0), 0, "cmp cleared CF");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "cmp set PF");
        assert_ne!(cpu.registers().rflags & (1 << 4), 0, "cmp set AF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "cmp cleared ZF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "cmp cleared SF");
        assert_ne!(cpu.registers().rflags & (1 << 11), 0, "cmp set OF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn cmp_low_byte_registers_sets_flags_without_changing_operands() {
        let mut memory = code(&[0x38, 0xD1, 0x38, 0xD1]); // cmp cl, dl
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = 5;
        registers.rdx = 7;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 5);
        assert_eq!(cpu.registers().rdx, 7);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "cmp set CF");
        cpu.registers_mut().rcx = 7;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
    }

    #[test]
    fn cmp_low_byte_register_reads_a_checked_sib_memory_destination() {
        let mut memory = code(&[0x38, 0x54, 0x07, 0xFF]); // cmp [rdi+rax-1], dl
        memory.map(0x2002, &[0x7F], 1, Protection::READ).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdi = 0x2000;
        registers.rax = 3;
        registers.rdx = 0x7F;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(memory.read(0x2002, 1).unwrap(), &[0x7F]);
        assert_eq!(cpu.registers().rip, 0x1004);
    }

    #[test]
    fn rex_cmp_reads_a_checked_sib_memory_operand_without_writing_it() {
        let mut memory = code(&[0x48, 0x39, 0x44, 0x24, 0x78]); // cmp [rsp+0x78], rax
        let value = 0x1234_5678_9ABC_DEF0u64;
        memory
            .map(0x2078, &value.to_le_bytes(), 8, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x2000);
        registers.rax = value;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, value);
        assert_eq!(memory.read_u64(0x2078).unwrap(), value);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn rex_add_register_and_checked_memory_forms() {
        let mut memory = code(&[
            0x49, 0x01, 0xD2, // add r10, rdx
            0x48, 0x01, 0x11, // add QWORD PTR [rcx], rdx
        ]);
        memory
            .map(0x2000, &5u64.to_le_bytes(), 8, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r10 = 3;
        registers.rdx = 7;
        registers.rcx = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r10, 10);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(memory.read_u64(0x2000).unwrap(), 12);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn rex_sub_register_and_checked_memory_source_forms() {
        let mut memory = code(&[
            0x48, 0x2B, 0x70, 0x10, // sub rsi, QWORD PTR [rax+0x10]
            0x48, 0x29, 0xC6, // sub rsi, rax
        ]);
        memory
            .map(0x2010, &5u64.to_le_bytes(), 8, Protection::READ)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x2000;
        registers.rsi = 12;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 7);
        cpu.registers_mut().rax = 5;
        cpu.registers_mut().rsi = 12;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 7);
        assert_eq!(cpu.registers().rip, 0x1007);
    }

    #[test]
    fn sub_32_bit_register_reads_a_checked_rip_relative_memory_source() {
        let mut memory = code(&[
            0x2B, 0x1D, 0xF2, 0x05, 0x05, 0x00, // sub ebx, DWORD PTR [rip+0x505f2]
        ]);
        let target = 0x1006 + 0x505F2;
        memory
            .map(target, &1u32.to_le_bytes(), 4, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rbx = 0xAAAA_BBBB_8000_0000;
        registers.rflags |= (1 << 0) | (1 << 6) | (1 << 7);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rbx, 0x7FFF_FFFF);
        assert_eq!(memory.read(target, 4).unwrap(), 1u32.to_le_bytes());
        assert_eq!(cpu.registers().rflags & (1 << 0), 0, "sub cleared CF");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "sub set PF");
        assert_ne!(cpu.registers().rflags & (1 << 4), 0, "sub set AF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "sub cleared ZF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "sub cleared SF");
        assert_ne!(cpu.registers().rflags & (1 << 11), 0, "sub set OF");
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn sub_32_bit_registers_zero_extends_and_sets_flags() {
        let mut memory = code(&[0x29, 0xD0]); // sub eax, edx
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xFFFF_FFFF_0000_0005;
        registers.rdx = 7;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xFFFF_FFFE);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "sub set CF");
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn short_jne_uses_zf_and_sign_extends_its_displacement() {
        let mut memory = code(&[0x75, 0xFE]); // jne to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags &= !(1 << 6);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags |= 1 << 6;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn short_je_uses_zf_and_sign_extends_its_displacement() {
        let mut memory = code(&[0x74, 0xFE]); // je to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags |= 1 << 6;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags &= !(1 << 6);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn near_je_uses_zf_and_sign_extends_its_displacement() {
        let mut memory = code(&[0x0F, 0x84, 0xFA, 0xFF, 0xFF, 0xFF]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags |= 1 << 6;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags &= !(1 << 6);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn near_jne_uses_zf_and_sign_extends_its_displacement() {
        let mut memory = code(&[0x0F, 0x85, 0xFA, 0xFF, 0xFF, 0xFF]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags &= !(1 << 6);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags |= 1 << 6;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn near_ja_requires_both_cf_and_zf_clear() {
        let mut memory = code(&[0x0F, 0x87, 0xFA, 0xFF, 0xFF, 0xFF]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags &= !((1 << 0) | (1 << 6));
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        for flag in [1 << 0, 1 << 6] {
            cpu.registers_mut().rflags |= flag;
            assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
            assert_eq!(cpu.registers().rip, 0x1006);
            cpu.registers_mut().rip = 0x1000;
            cpu.registers_mut().rflags &= !flag;
        }
    }

    #[test]
    fn near_jle_uses_zero_or_mismatched_sign_and_overflow_flags() {
        let mut memory = code(&[0x0F, 0x8E, 0x39, 0x04, 0x00, 0x00]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags = 0x202 | (1 << 6);
        let mut cpu = Interpreter::new(registers);

        let flags = cpu.registers().rflags;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x143F, "ZF took jle");
        assert_eq!(cpu.registers().rflags, flags);

        cpu.registers_mut().rip = 0x1000;
        cpu.registers_mut().rflags = 0x202 | (1 << 7);
        let flags = cpu.registers().rflags;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x143F, "SF != OF took jle");
        assert_eq!(cpu.registers().rflags, flags);

        cpu.registers_mut().rip = 0x1000;
        cpu.registers_mut().rflags = 0x202 | (1 << 7) | (1 << 11);
        let flags = cpu.registers().rflags;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(
            cpu.registers().rip,
            0x1006,
            "matching SF and OF fell through"
        );
        assert_eq!(cpu.registers().rflags, flags);
    }

    #[test]
    fn near_jbe_branches_when_cf_or_zf_is_set() {
        let mut memory = code(&[0x0F, 0x86, 0xFA, 0xFF, 0xFF, 0xFF]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags |= 1 << 0;
        let mut cpu = Interpreter::new(registers);

        for flag in [1 << 0, 1 << 6] {
            cpu.registers_mut().rflags |= flag;
            assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
            assert_eq!(cpu.registers().rip, 0x1000);
            cpu.registers_mut().rflags &= !flag;
        }
        cpu.registers_mut().rflags &= !((1 << 0) | (1 << 6));
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1006);
    }

    #[test]
    fn short_ja_requires_both_cf_and_zf_clear() {
        let mut memory = code(&[0x77, 0xFE]); // ja to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags &= !((1 << 0) | (1 << 6));
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        for flag in [1 << 0, 1 << 6] {
            cpu.registers_mut().rflags |= flag;
            assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
            assert_eq!(cpu.registers().rip, 0x1002);
            cpu.registers_mut().rip = 0x1000;
            cpu.registers_mut().rflags &= !flag;
        }
    }

    #[test]
    fn short_js_uses_sf_and_sign_extends_its_displacement() {
        let mut memory = code(&[0x78, 0xFE]); // js to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags |= 1 << 7;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags &= !(1 << 7);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn short_jns_uses_sf_and_sign_extends_its_displacement() {
        let mut memory = code(&[0x79, 0xFE]); // jns to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags &= !(1 << 7);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags |= 1 << 7;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn short_jg_requires_zf_clear_and_matching_sf_of() {
        let mut memory = code(&[0x7F, 0xFE]); // jg to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags &= !((1 << 6) | (1 << 7) | (1 << 11));
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        for flag in [1 << 6, 1 << 7] {
            cpu.registers_mut().rflags |= flag;
            assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
            assert_eq!(cpu.registers().rip, 0x1002);
            cpu.registers_mut().rip = 0x1000;
            cpu.registers_mut().rflags &= !flag;
        }
        cpu.registers_mut().rflags |= (1 << 7) | (1 << 11);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
    }

    #[test]
    fn short_jbe_branches_when_cf_or_zf_is_set() {
        let mut memory = code(&[0x76, 0xFE]); // jbe to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags |= 1 << 0;
        let mut cpu = Interpreter::new(registers);

        for flag in [1 << 0, 1 << 6] {
            cpu.registers_mut().rflags |= flag;
            assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
            assert_eq!(cpu.registers().rip, 0x1000);
            cpu.registers_mut().rflags &= !flag;
        }
        cpu.registers_mut().rflags &= !((1 << 0) | (1 << 6));
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn short_jae_branches_when_cf_is_clear() {
        let mut memory = code(&[0x73, 0xFE]); // jae to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags &= !(1 << 0);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags |= 1 << 0;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn short_jb_uses_cf_and_sign_extends_its_displacement() {
        let mut memory = code(&[0x72, 0xFE]); // jb to itself
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rflags |= 1 << 0;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
        cpu.registers_mut().rflags &= !(1 << 0);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn test_eax_imm32_sets_32_bit_flags_without_changing_rax() {
        let mut memory = code(&[0xA9, 0x00, 0x00, 0x41, 0x00]); // test eax, 0x410000
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1234_5678_0041_0000;
        registers.rbx = 0xFEDC_BA98_7654_3210;
        registers.rflags |= (1 << 0) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0x1234_5678_0041_0000);
        assert_eq!(cpu.registers().rbx, 0xFEDC_BA98_7654_3210);
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "test set PF");
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11)),
            0,
            "test cleared CF, AF, ZF, SF, and OF"
        );
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn test_al_imm8_sets_8_bit_flags_without_changing_rax() {
        let mut memory = code(&[0xA8, 0x01]); // test al, 1
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1234_5678_9ABC_DEF0;
        registers.rflags |= (1 << 0) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, registers.rax);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "test set ZF");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "test set PF");
        assert_eq!(cpu.registers().rflags & ((1 << 0) | (1 << 11)), 0);
    }

    #[test]
    fn cmp_al_imm8_sets_8_bit_flags_without_changing_rax() {
        let mut memory = code(&[0x3C, b'/', 0x3C, b'/']);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0xFFFF_FFFF_FFFF_002E;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rax, 0xFFFF_FFFF_FFFF_002E);
        assert_ne!(cpu.registers().rflags & (1 << 0), 0, "cmp set CF");
        cpu.registers_mut().rax = 0xFFFF_FFFF_FFFF_002F;
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
    }

    #[test]
    fn test_low_byte_registers_sets_8_bit_flags_without_writing() {
        let mut memory = code(&[0x84, 0xD2]); // test dl, dl
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0x100;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0x100);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "test set ZF");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "test set PF");
    }

    #[test]
    fn rex_test_low_byte_immediate_selects_sil_and_extended_registers() {
        let mut memory = code(&[
            0x40, 0xF6, 0xC6, 0x03, // test sil, 3
            0x41, 0xF6, 0xC1, 0x04, // test r9b, 4
        ]);
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0xFFFF_FFFF_FFFF_FF02;
        registers.r9 = 0xFFFF_FFFF_FFFF_FF80;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rsi, 0xFFFF_FFFF_FFFF_FF02);
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "test cleared ZF");
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().r9, 0xFFFF_FFFF_FFFF_FF80);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "test set ZF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "test cleared SF");
    }

    #[test]
    fn rex_test_low_byte_registers_selects_dil_without_writing() {
        let mut memory = code(&[0x40, 0x84, 0xFF]); // test dil, dil
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdi = 0x1234_5678_9ABC_DE00;
        registers.rbx = 0xFF00;
        registers.rflags |= (1 << 0) | (1 << 4) | (1 << 7) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdi, 0x1234_5678_9ABC_DE00);
        assert_eq!(cpu.registers().rbx, 0xFF00, "REX selected dil, not bh");
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "test set PF");
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "test set ZF");
        assert_eq!(cpu.registers().rflags & (1 << 7), 0, "test cleared SF");
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 4) | (1 << 11)),
            0,
            "test cleared CF, AF, and OF"
        );
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn rex_cmp_low_byte_registers_selects_dil_and_cl_without_writing() {
        let mut memory = code(&[0x40, 0x38, 0xCF]); // cmp dil, cl
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdi = 0x1234_5678_9ABC_DE80;
        registers.rcx = 0xFEDC_BA98_7654_3201;
        registers.rflags |= (1 << 0) | (1 << 2) | (1 << 6) | (1 << 7);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdi, 0x1234_5678_9ABC_DE80);
        assert_eq!(cpu.registers().rcx, 0xFEDC_BA98_7654_3201);
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 2) | (1 << 6) | (1 << 7)),
            0,
            "cmp cleared CF, PF, ZF, and SF"
        );
        assert_ne!(cpu.registers().rflags & (1 << 4), 0, "cmp set AF");
        assert_ne!(cpu.registers().rflags & (1 << 11), 0, "cmp set OF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn test_low_byte_immediate_uses_legacy_low_registers() {
        let mut memory = code(&[0xF6, 0xC1, 0x04]); // test cl, 4
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rcx = 0xFFFF_FFFF_FFFF_FF04;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rcx, 0xFFFF_FFFF_FFFF_FF04);
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "test cleared ZF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn or_imm8_writes_only_the_selected_legacy_high_byte_register() {
        let mut memory = code(&[0x80, 0xCE, 0x80]); // or dh, 0x80
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0x1234_5678_9ABC_407F;
        registers.rsi = 0xFEDC_BA98_7654_3210;
        registers.rflags |= (1 << 0) | (1 << 4) | (1 << 6) | (1 << 11);
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0x1234_5678_9ABC_C07F);
        assert_eq!(cpu.registers().rsi, 0xFEDC_BA98_7654_3210);
        assert_ne!(cpu.registers().rflags & (1 << 2), 0, "or set PF");
        assert_eq!(cpu.registers().rflags & (1 << 6), 0, "or cleared ZF");
        assert_ne!(cpu.registers().rflags & (1 << 7), 0, "or set SF");
        assert_eq!(
            cpu.registers().rflags & ((1 << 0) | (1 << 4) | (1 << 11)),
            0,
            "or cleared CF, AF, and OF"
        );
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn cmp_low_byte_register_with_immediate_sets_8_bit_flags() {
        let mut memory = code(&[0x80, 0xFA, 0x2F]); // cmp dl, '/'
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rdx = 0xABCD_002F;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rdx, 0xABCD_002F);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn cmp_imm8_reads_a_checked_byte_memory_operand() {
        let mut memory = code(&[0x80, 0x3E, 0]); // cmp BYTE PTR [rsi], 0
        memory.map(0x2000, &[0], 1, Protection::READ).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rsi = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(memory.read(0x2000, 1).unwrap(), &[0]);
        assert_eq!(cpu.registers().rip, 0x1003);
    }

    #[test]
    fn non_w_rex_cmp_imm8_reads_a_checked_extended_base_operand() {
        let mut memory = code(&[0x41, 0x80, 0x3C, 0x24, 0]); // cmp BYTE PTR [r12], 0
        memory.map(0x2000, &[0], 1, Protection::READ).unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.r12 = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_ne!(cpu.registers().rflags & (1 << 6), 0, "cmp set ZF");
        assert_eq!(memory.read(0x2000, 1).unwrap(), &[0]);
        assert_eq!(cpu.registers().rip, 0x1005);
    }

    #[test]
    fn short_jmp_sign_extends_its_displacement() {
        let mut memory = code(&[0xEB, 0x02, 0, 0, 0xEB, 0xFA]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1004);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
    }

    #[test]
    fn near_jmp_sign_extends_its_displacement() {
        let mut memory = code(&[
            0xE9, 0x02, 0, 0, 0, 0, 0, // jmp forward two bytes
            0xE9, 0xF4, 0xFF, 0xFF, 0xFF, // jmp back twelve bytes
        ]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1007);
        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1000);
    }

    #[test]
    fn indirect_jmp_uses_the_selected_64_bit_register() {
        let mut memory = code(&[0xFF, 0xE0, 0xCC]); // jmp rax
        let mut registers = Registers::at_entry(0x1000, 0x8000);
        registers.rax = 0x1002;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x1002);
    }

    #[test]
    fn indirect_memory_call_reads_target_and_pushes_the_next_rip() {
        let mut memory = code(&[0xFF, 0x13]); // call QWORD PTR [rbx]
        memory
            .map(0x2000, &0x3456u64.to_le_bytes(), 8, Protection::READ)
            .unwrap();
        memory
            .map(0x7000, &[], 0x1000, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x7800);
        registers.rbx = 0x2000;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x3456);
        assert_eq!(cpu.registers().rsp, 0x77F8);
        assert_eq!(memory.read_u64(0x77F8).unwrap(), 0x1002);
    }

    #[test]
    fn rex_indirect_call_selects_an_extended_register_target() {
        let mut memory = code(&[0x41, 0xFF, 0xD4]); // call r12
        memory
            .map(0x7000, &[], 0x1000, Protection::READ_WRITE)
            .unwrap();
        let mut registers = Registers::at_entry(0x1000, 0x7800);
        registers.r12 = 0x3456;
        let mut cpu = Interpreter::new(registers);

        assert_eq!(cpu.step(&mut memory).unwrap(), Step::Continue);
        assert_eq!(cpu.registers().rip, 0x3456);
        assert_eq!(cpu.registers().rsp, 0x77F8);
        assert_eq!(memory.read_u64(0x77F8).unwrap(), 0x1003);
    }

    #[test]
    fn syscall_is_observed_with_the_linux_register_abi() {
        let mut memory = code(&[0x0F, 0x05]);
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
            cpu.step(&mut memory).unwrap(),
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
        let mut memory = code(&[0xCC]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));
        let error = cpu.step(&mut memory).unwrap_err();
        assert!(error.to_string().contains("0x1000"), "{error}");
        assert!(error.to_string().contains("cc"), "{error}");

        let mut memory = code(&[0xB8, 1, 0, 0, 0]);
        let mut cpu = Interpreter::new(Registers::at_entry(0x1000, 0x8000));
        let error = run_until_syscall(&mut cpu, &mut memory, 1).unwrap_err();
        assert!(error.to_string().contains("budget 1 exhausted"), "{error}");
        assert!(error.to_string().contains("0x1005"), "{error}");
    }
}
