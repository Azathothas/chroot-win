//! A sparse, permission-checked guest address space for the interpreter.
//!
//! The Strategy B backend never exposes host pointers to guest code. Every
//! instruction fetch and syscall buffer access goes through this type, so an
//! invalid guest address becomes a deterministic error instead of a host
//! access violation.

use cw_core::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Protection {
    pub const NONE: Self = Self::new(false, false, false);
    pub const READ: Self = Self::new(true, false, false);
    pub const READ_WRITE: Self = Self::new(true, true, false);
    pub const READ_EXECUTE: Self = Self::new(true, false, true);

    pub const fn new(read: bool, write: bool, execute: bool) -> Self {
        Self {
            read,
            write,
            execute,
        }
    }
}

#[derive(Debug, Clone)]
struct Mapping {
    start: u64,
    bytes: Vec<u8>,
    protection: Protection,
}

impl Mapping {
    fn end(&self) -> u64 {
        self.start + self.bytes.len() as u64
    }
}

/// A sparse guest address space made of non-overlapping mappings.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    mappings: Vec<Mapping>,
}

impl Memory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a mapping initialized from `file_bytes` and zero-filled through
    /// `memory_len`, matching ELF's `p_filesz`/`p_memsz` contract.
    pub fn map(
        &mut self,
        start: u64,
        file_bytes: &[u8],
        memory_len: u64,
        protection: Protection,
    ) -> Result<()> {
        if memory_len == 0 {
            return Err(Error::malformed("guest mapping", "zero-length mapping"));
        }
        if file_bytes.len() as u64 > memory_len {
            return Err(Error::malformed(
                "guest mapping",
                "initializer is larger than the mapping",
            ));
        }
        let end = start.checked_add(memory_len).ok_or_else(|| {
            Error::malformed("guest mapping", format!("address overflow at {start:#x}"))
        })?;
        let host_len = usize::try_from(memory_len).map_err(|_| {
            Error::malformed(
                "guest mapping",
                format!("mapping at {start:#x} is too large for this host"),
            )
        })?;

        if let Some(existing) = self
            .mappings
            .iter()
            .find(|mapping| start < mapping.end() && mapping.start < end)
        {
            return Err(Error::malformed(
                "guest mapping",
                format!(
                    "{start:#x}..{end:#x} overlaps {:#x}..{:#x}",
                    existing.start,
                    existing.end()
                ),
            ));
        }

        let mut bytes = vec![0; host_len];
        bytes[..file_bytes.len()].copy_from_slice(file_bytes);
        let insert_at = self
            .mappings
            .partition_point(|mapping| mapping.start < start);
        self.mappings.insert(
            insert_at,
            Mapping {
                start,
                bytes,
                protection,
            },
        );
        Ok(())
    }

    /// Read guest data. The entire range must lie in one readable mapping.
    pub fn read(&self, address: u64, len: usize) -> Result<&[u8]> {
        let (mapping, offset) = self.find(address, len, Access::Read)?;
        Ok(&mapping.bytes[offset..offset + len])
    }

    /// Fetch guest instructions. The entire range must lie in one executable
    /// mapping; execute-only mappings do not need to be data-readable.
    pub fn fetch(&self, address: u64, len: usize) -> Result<&[u8]> {
        let (mapping, offset) = self.find(address, len, Access::Execute)?;
        Ok(&mapping.bytes[offset..offset + len])
    }

    /// Write guest data. The entire range must lie in one writable mapping.
    pub fn write(&mut self, address: u64, data: &[u8]) -> Result<()> {
        let index = self.find_index(address, data.len(), Access::Write)?;
        let mapping = &mut self.mappings[index];
        let offset = usize::try_from(address - mapping.start).expect("range was validated");
        mapping.bytes[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn read_u64(&self, address: u64) -> Result<u64> {
        let bytes: [u8; 8] = self
            .read(address, 8)?
            .try_into()
            .expect("read returned exactly eight bytes");
        Ok(u64::from_le_bytes(bytes))
    }

    fn find(&self, address: u64, len: usize, access: Access) -> Result<(&Mapping, usize)> {
        let index = self.find_index(address, len, access)?;
        let mapping = &self.mappings[index];
        let offset = usize::try_from(address - mapping.start).expect("range was validated");
        Ok((mapping, offset))
    }

    fn find_index(&self, address: u64, len: usize, access: Access) -> Result<usize> {
        let len64 = u64::try_from(len).map_err(|_| {
            Error::malformed(
                "guest memory access",
                format!("length {len} does not fit the guest address space"),
            )
        })?;
        let end = address.checked_add(len64).ok_or_else(|| {
            Error::malformed(
                "guest memory access",
                format!("address overflow at {address:#x} for {len} bytes"),
            )
        })?;
        let index = self
            .mappings
            .iter()
            .position(|mapping| address >= mapping.start && end <= mapping.end())
            .ok_or_else(|| {
                Error::malformed(
                    "guest memory access",
                    format!("unmapped range {address:#x}..{end:#x}"),
                )
            })?;
        let mapping = &self.mappings[index];
        let allowed = match access {
            Access::Read => mapping.protection.read,
            Access::Write => mapping.protection.write,
            Access::Execute => mapping.protection.execute,
        };
        if !allowed {
            return Err(Error::malformed(
                "guest memory access",
                format!("{} denied at {address:#x}", access.name()),
            ));
        }
        Ok(index)
    }
}

#[derive(Clone, Copy)]
enum Access {
    Read,
    Write,
    Execute,
}

impl Access {
    const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_copies_file_bytes_and_zero_fills_the_rest() {
        let mut memory = Memory::new();
        memory.map(0x4000, b"ELF", 8, Protection::READ).unwrap();
        assert_eq!(memory.read(0x4000, 8).unwrap(), b"ELF\0\0\0\0\0");
    }

    #[test]
    fn mappings_are_half_open_and_may_touch_but_not_overlap() {
        let mut memory = Memory::new();
        memory.map(0x1000, b"a", 0x1000, Protection::READ).unwrap();
        memory.map(0x2000, b"b", 0x1000, Protection::READ).unwrap();
        let error = memory
            .map(0x1800, b"x", 0x1000, Protection::READ)
            .unwrap_err();
        assert!(error.to_string().contains("overlaps"), "{error}");
    }

    #[test]
    fn read_write_and_execute_permissions_are_independent() {
        let mut memory = Memory::new();
        memory
            .map(0x1000, b"code", 4, Protection::READ_EXECUTE)
            .unwrap();
        assert_eq!(memory.read(0x1000, 4).unwrap(), b"code");
        assert_eq!(memory.fetch(0x1000, 4).unwrap(), b"code");
        assert!(memory.write(0x1000, b"nope").is_err());

        memory
            .map(0x2000, &[0; 8], 8, Protection::READ_WRITE)
            .unwrap();
        memory.write(0x2000, b"stack").unwrap();
        assert_eq!(memory.read(0x2000, 5).unwrap(), b"stack");
        assert!(memory.fetch(0x2000, 1).is_err());
    }

    #[test]
    fn an_access_cannot_cross_a_mapping_boundary() {
        let mut memory = Memory::new();
        memory.map(0x1000, &[1; 4], 4, Protection::READ).unwrap();
        memory.map(0x1004, &[2; 4], 4, Protection::READ).unwrap();
        assert!(memory.read(0x1002, 4).is_err());
    }

    #[test]
    fn overflowing_ranges_are_rejected() {
        let mut memory = Memory::new();
        assert!(memory.map(u64::MAX - 1, &[0], 4, Protection::READ).is_err());
        memory
            .map(u64::MAX - 8, &[0; 8], 8, Protection::READ)
            .unwrap();
        assert!(memory.read(u64::MAX - 3, 8).is_err());
    }
}
