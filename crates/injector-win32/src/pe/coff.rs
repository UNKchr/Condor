//! DOS header (`e_lfanew`) and COFF file header parsing helpers (zero `unsafe`).

use injector_domain::model::pe::PeValidationError;
use injector_domain::model::process::Architecture;

use crate::pe::reader::{
    COFF_HEADER_SIZE, DOS_HEADER_SIZE, DOS_MAGIC, IMAGE_FILE_DLL, IMAGE_FILE_EXECUTABLE_IMAGE,
    NT_SIGNATURE, read_u16, read_u32,
};

pub(super) struct CoffFields {
    pub(super) architecture: Architecture,
    pub(super) section_count: u16,
    pub(super) size_of_optional: usize,
    pub(super) is_dll: bool,
}

/// Validates a 64-byte DOS header prefix and returns `e_lfanew` validated against `file_size`.
pub(crate) fn parse_dos_offset(
    dos_bytes: &[u8],
    file_size: u64,
) -> Result<usize, PeValidationError> {
    if dos_bytes.len() < DOS_HEADER_SIZE {
        return Err(PeValidationError::FileTooSmall {
            actual: dos_bytes.len(),
            minimum: DOS_HEADER_SIZE,
        });
    }

    let dos_magic = read_u16(dos_bytes, 0, "DOS magic")?;
    if dos_magic != DOS_MAGIC {
        return Err(PeValidationError::InvalidDosSignature { found: dos_magic });
    }

    let e_lfanew = read_u32(dos_bytes, 0x3C, "e_lfanew")?;
    let reported_size = usize::try_from(file_size).unwrap_or(usize::MAX);
    let pe_offset = usize::try_from(e_lfanew).map_err(|_| PeValidationError::InvalidPeOffset {
        offset: e_lfanew,
        file_size: reported_size,
    })?;

    let min_end = u64::from(e_lfanew).checked_add(4 + COFF_HEADER_SIZE as u64);
    if pe_offset < DOS_HEADER_SIZE || min_end.is_none_or(|end| end > file_size) {
        return Err(PeValidationError::InvalidPeOffset {
            offset: e_lfanew,
            file_size: reported_size,
        });
    }

    Ok(pe_offset)
}

pub(super) fn parse_coff_header(nt_bytes: &[u8]) -> Result<CoffFields, PeValidationError> {
    let nt_sig = read_u32(nt_bytes, 0, "NT signature")?;
    if nt_sig != NT_SIGNATURE {
        return Err(PeValidationError::InvalidNtSignature { found: nt_sig });
    }

    let coff = 4;
    let machine = read_u16(nt_bytes, coff, "COFF machine")?;
    let section_count = read_u16(nt_bytes, coff + 2, "COFF section count")?;
    let size_of_optional = usize::from(read_u16(nt_bytes, coff + 16, "SizeOfOptionalHeader")?);
    let characteristics = read_u16(nt_bytes, coff + 18, "COFF characteristics")?;

    if (characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) == 0 {
        return Err(PeValidationError::CorruptHeader {
            reason: "IMAGE_FILE_EXECUTABLE_IMAGE flag is not set",
        });
    }
    if section_count == 0 {
        return Err(PeValidationError::CorruptHeader {
            reason: "PE image declares zero sections",
        });
    }

    Ok(CoffFields {
        architecture: Architecture::from_pe_machine(machine),
        section_count,
        size_of_optional,
        is_dll: (characteristics & IMAGE_FILE_DLL) != 0,
    })
}
