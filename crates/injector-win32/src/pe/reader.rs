//! Bounds-checked little-endian binary readers, PE constants, and section checks (zero `unsafe`).

use injector_domain::model::pe::{PeFormat, PeValidationError};
use injector_domain::model::process::Architecture;

use crate::pe::imports::SectionMapping;

pub(super) const DOS_HEADER_SIZE: usize = 64;
pub(super) const DOS_MAGIC: u16 = 0x5A4D;
pub(super) const NT_SIGNATURE: u32 = 0x0000_4550;
pub(super) const COFF_HEADER_SIZE: usize = 20;
pub(super) const SECTION_HEADER_SIZE: usize = 40;
pub(super) const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
pub(super) const IMAGE_FILE_DLL: u16 = 0x2000;
pub(super) const PE32_MAGIC: u16 = 0x010B;
pub(super) const PE32_PLUS_MAGIC: u16 = 0x020B;
pub(super) const PE32_MIN_OPT_SIZE: usize = 96;
pub(super) const PE32_PLUS_MIN_OPT_SIZE: usize = 112;
pub(super) const MAX_DATA_DIRECTORIES: u32 = 16;
pub(super) const EXPORT_DIRECTORY_INDEX: usize = 0;
pub(super) const IMPORT_DIRECTORY_INDEX: usize = 1;
pub(super) const CLR_DIRECTORY_INDEX: usize = 14;
pub(super) const DATA_DIRECTORY_ENTRY_SIZE: usize = 8;

pub(super) struct OptionalInvariantCheck {
    pub(super) entry_point_rva: u32,
    pub(super) image_size: u32,
    pub(super) size_of_headers: u32,
    pub(super) min_headers_bytes: u64,
    pub(super) raw_subsystem: u16,
    pub(super) opt_size: usize,
    pub(super) min_opt_size: usize,
    pub(super) num_rva: u32,
    pub(super) file_size: u64,
}

pub(super) fn read_u16(
    bytes: &[u8],
    offset: usize,
    section: &'static str,
) -> Result<u16, PeValidationError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(PeValidationError::TruncatedHeader { section })?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| PeValidationError::TruncatedHeader { section })?;
    Ok(u16::from_le_bytes(arr))
}

pub(super) fn read_u32(
    bytes: &[u8],
    offset: usize,
    section: &'static str,
) -> Result<u32, PeValidationError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(PeValidationError::TruncatedHeader { section })?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| PeValidationError::TruncatedHeader { section })?;
    Ok(u32::from_le_bytes(arr))
}

pub(super) const fn validate_arch_format_match(
    architecture: Architecture,
    format: PeFormat,
) -> Result<(), PeValidationError> {
    let consistent = matches!(
        (architecture, format),
        (Architecture::X86, PeFormat::Pe32)
            | (Architecture::X64 | Architecture::Arm64, PeFormat::Pe32Plus)
            | (Architecture::Unknown(_), _)
    );

    if consistent {
        Ok(())
    } else {
        Err(PeValidationError::FormatArchitectureConflict {
            machine: architecture,
            format,
        })
    }
}

pub(super) fn validate_optional_invariants(
    check: &OptionalInvariantCheck,
) -> Result<(), PeValidationError> {
    if check.image_size == 0 {
        return Err(PeValidationError::CorruptHeader {
            reason: "SizeOfImage is zero",
        });
    }
    if check.entry_point_rva >= check.image_size {
        return Err(PeValidationError::CorruptHeader {
            reason: "AddressOfEntryPoint is outside SizeOfImage",
        });
    }
    if check.raw_subsystem == 0 {
        return Err(PeValidationError::CorruptHeader {
            reason: "Subsystem is IMAGE_SUBSYSTEM_UNKNOWN (0)",
        });
    }
    if check.num_rva > MAX_DATA_DIRECTORIES {
        return Err(PeValidationError::CorruptHeader {
            reason: "NumberOfRvaAndSizes exceeds 16",
        });
    }
    validate_header_size_bounds(check)
}

fn validate_header_size_bounds(check: &OptionalInvariantCheck) -> Result<(), PeValidationError> {
    let required_opt = check.min_opt_size.saturating_add(
        usize::try_from(check.num_rva)
            .unwrap_or(usize::MAX)
            .saturating_mul(DATA_DIRECTORY_ENTRY_SIZE),
    );
    if check.opt_size < required_opt {
        return Err(PeValidationError::TruncatedHeader {
            section: "SizeOfOptionalHeader smaller than declared data directories",
        });
    }
    if check.size_of_headers == 0 || u64::from(check.size_of_headers) < check.min_headers_bytes {
        return Err(PeValidationError::CorruptHeader {
            reason: "SizeOfHeaders is smaller than DOS/NT/section headers",
        });
    }
    if check.size_of_headers >= check.image_size {
        return Err(PeValidationError::CorruptHeader {
            reason: "SizeOfHeaders is greater than or equal to SizeOfImage",
        });
    }
    if check.entry_point_rva != 0 && check.entry_point_rva < check.size_of_headers {
        return Err(PeValidationError::CorruptHeader {
            reason: "AddressOfEntryPoint points inside PE headers",
        });
    }
    if u64::from(check.size_of_headers) > check.file_size {
        return Err(PeValidationError::TruncatedHeader {
            section: "SizeOfHeaders exceeds file size",
        });
    }
    Ok(())
}

pub(super) fn validate_section_table(
    nt_bytes: &[u8],
    table_offset: usize,
    section_count: u16,
    size_of_headers: u32,
    file_size: u64,
) -> Result<Vec<SectionMapping>, PeValidationError> {
    let table_len = usize::from(section_count)
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(PeValidationError::TruncatedHeader {
            section: "section table",
        })?;
    let table_end =
        table_offset
            .checked_add(table_len)
            .ok_or(PeValidationError::TruncatedHeader {
                section: "section table",
            })?;
    if table_end > nt_bytes.len() {
        return Err(PeValidationError::TruncatedHeader {
            section: "section table",
        });
    }

    let mut sections = Vec::with_capacity(usize::from(section_count));
    for idx in 0..usize::from(section_count) {
        let entry = table_offset + idx * SECTION_HEADER_SIZE;
        sections.push(parse_section_entry(
            nt_bytes,
            entry,
            size_of_headers,
            file_size,
        )?);
    }
    Ok(sections)
}

fn parse_section_entry(
    nt_bytes: &[u8],
    entry: usize,
    size_of_headers: u32,
    file_size: u64,
) -> Result<SectionMapping, PeValidationError> {
    let virtual_size = read_u32(nt_bytes, entry + 8, "section VirtualSize")?;
    let virtual_address = read_u32(nt_bytes, entry + 12, "section VirtualAddress")?;
    let raw_size = read_u32(nt_bytes, entry + 16, "section SizeOfRawData")?;
    let raw_ptr = read_u32(nt_bytes, entry + 20, "section PointerToRawData")?;
    if raw_size > 0 {
        if raw_ptr == 0 {
            return Err(PeValidationError::CorruptHeader {
                reason: "section with SizeOfRawData > 0 has PointerToRawData == 0",
            });
        }
        if raw_ptr < size_of_headers {
            return Err(PeValidationError::CorruptHeader {
                reason: "section PointerToRawData overlaps PE headers",
            });
        }
        let end = u64::from(raw_ptr).checked_add(u64::from(raw_size));
        if end.is_none_or(|byte_end| byte_end > file_size) {
            return Err(PeValidationError::TruncatedHeader {
                section: "section raw data exceeds file size",
            });
        }
    }
    Ok(SectionMapping {
        virtual_address,
        virtual_size,
        raw_ptr,
        raw_size,
    })
}

pub(super) fn read_data_directory(
    bytes: &[u8],
    opt_offset: usize,
    opt_size: usize,
    data_dir_offset: usize,
    num_rva: u32,
    dir_index: usize,
) -> Option<(u32, u32)> {
    let count = usize::try_from(num_rva).ok()?;
    if count <= dir_index {
        return None;
    }

    let rel = data_dir_offset + dir_index * DATA_DIRECTORY_ENTRY_SIZE;
    if rel + DATA_DIRECTORY_ENTRY_SIZE > opt_size {
        return None;
    }

    let abs = opt_offset + rel;
    let rva = read_u32(bytes, abs, "DataDirectory RVA").ok()?;
    let size = read_u32(bytes, abs + 4, "DataDirectory Size").ok()?;
    (rva != 0 && size != 0).then_some((rva, size))
}
