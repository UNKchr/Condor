//! Pure safe Rust parser for PE32 and PE32+ headers (zero `unsafe`).

use std::path::Path;

use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem, PeValidationError};
use injector_domain::model::process::Architecture;

use crate::pe::reader::{
    COFF_HEADER_SIZE, DOS_HEADER_SIZE, DOS_MAGIC, IMAGE_FILE_DLL, IMAGE_FILE_EXECUTABLE_IMAGE,
    NT_SIGNATURE, OptionalInvariantCheck, PE32_MAGIC, PE32_MIN_OPT_SIZE, PE32_PLUS_MAGIC,
    PE32_PLUS_MIN_OPT_SIZE, SECTION_HEADER_SIZE, has_clr_descriptor, read_u16, read_u32,
    validate_arch_format_match, validate_optional_invariants, validate_section_table,
};

/// Parses PE metadata from an in-memory byte slice, using `bytes.len()` as `file_size`.
///
/// # Errors
///
/// Returns a [`PeValidationError`] if headers are missing, corrupted, inconsistent, or truncated.
pub fn parse_pe_bytes(path: &Path, bytes: &[u8]) -> Result<PeMetadata, PeValidationError> {
    let file_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    parse_pe_bytes_with_size(path, file_size, bytes)
}

/// Parses PE metadata from a byte slice while recording the true on-disk `file_size`.
///
/// # Errors
///
/// Returns a [`PeValidationError`] if headers are missing, corrupted, inconsistent, or truncated.
pub fn parse_pe_bytes_with_size(
    path: &Path,
    file_size: u64,
    bytes: &[u8],
) -> Result<PeMetadata, PeValidationError> {
    let pe_offset = parse_dos_offset(bytes, file_size)?;
    let nt_slice = bytes
        .get(pe_offset..)
        .ok_or(PeValidationError::InvalidPeOffset {
            offset: u32::try_from(pe_offset).unwrap_or(u32::MAX),
            file_size: bytes.len(),
        })?;
    parse_pe_nt_headers(path, file_size, pe_offset, nt_slice)
}

/// Validates a 64-byte DOS header prefix and returns `e_lfanew` validated against `file_size`.
///
/// # Errors
///
/// Returns [`PeValidationError::FileTooSmall`], [`PeValidationError::InvalidDosSignature`], or
/// [`PeValidationError::InvalidPeOffset`].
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

/// Parses NT signature, COFF header, Optional Header, and section table starting at `nt_bytes[0]`.
///
/// # Errors
///
/// Returns a [`PeValidationError`] if headers are invalid, degenerate, or truncated.
pub(crate) fn parse_pe_nt_headers(
    path: &Path,
    file_size: u64,
    pe_offset: usize,
    nt_bytes: &[u8],
) -> Result<PeMetadata, PeValidationError> {
    let coff = parse_coff_header(nt_bytes)?;
    let opt_offset = 4 + COFF_HEADER_SIZE;
    let sec_offset = opt_offset.checked_add(coff.size_of_optional).ok_or(
        PeValidationError::TruncatedHeader {
            section: "section table offset",
        },
    )?;
    let sec_bytes = usize::from(coff.section_count)
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(PeValidationError::TruncatedHeader {
            section: "section table",
        })?;
    let min_headers_bytes = u64::try_from(pe_offset)
        .unwrap_or(u64::MAX)
        .saturating_add(u64::try_from(sec_offset.saturating_add(sec_bytes)).unwrap_or(u64::MAX));

    let opt = parse_optional_header(
        nt_bytes,
        opt_offset,
        coff.size_of_optional,
        coff.architecture,
        min_headers_bytes,
        file_size,
    )?;
    validate_section_table(nt_bytes, sec_offset, coff.section_count, file_size)?;

    Ok(PeMetadata {
        path: path.to_path_buf(),
        file_size,
        architecture: coff.architecture,
        format: opt.format,
        is_dll: coff.is_dll,
        is_dotnet: opt.is_dotnet,
        subsystem: opt.subsystem,
        entry_point_rva: opt.entry_point_rva,
        image_size: opt.image_size,
        section_count: coff.section_count,
    })
}

struct CoffFields {
    architecture: Architecture,
    section_count: u16,
    size_of_optional: usize,
    is_dll: bool,
}

struct OptionalFields {
    format: PeFormat,
    subsystem: PeSubsystem,
    entry_point_rva: u32,
    image_size: u32,
    is_dotnet: bool,
}

fn parse_coff_header(nt_bytes: &[u8]) -> Result<CoffFields, PeValidationError> {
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

fn parse_optional_header(
    bytes: &[u8],
    opt_offset: usize,
    opt_size: usize,
    architecture: Architecture,
    min_headers_bytes: u64,
    file_size: u64,
) -> Result<OptionalFields, PeValidationError> {
    let opt_end = opt_offset
        .checked_add(opt_size)
        .ok_or(PeValidationError::TruncatedHeader {
            section: "optional header",
        })?;
    if opt_end > bytes.len() || opt_size < 2 {
        return Err(PeValidationError::TruncatedHeader {
            section: "optional header",
        });
    }

    let magic = read_u16(bytes, opt_offset, "optional header magic")?;
    let (format, min_opt_size, num_rva_offset, data_dir_offset) = match magic {
        PE32_MAGIC => (PeFormat::Pe32, PE32_MIN_OPT_SIZE, 92, 96),
        PE32_PLUS_MAGIC => (PeFormat::Pe32Plus, PE32_PLUS_MIN_OPT_SIZE, 108, 112),
        other => return Err(PeValidationError::InvalidOptionalHeaderMagic { magic: other }),
    };
    if opt_size < min_opt_size {
        return Err(PeValidationError::TruncatedHeader {
            section: "optional header standard fields",
        });
    }
    validate_arch_format_match(architecture, format)?;

    let entry_point_rva = read_u32(bytes, opt_offset + 16, "AddressOfEntryPoint")?;
    let image_size = read_u32(bytes, opt_offset + 56, "SizeOfImage")?;
    let size_of_headers = read_u32(bytes, opt_offset + 60, "SizeOfHeaders")?;
    let raw_subsystem = read_u16(bytes, opt_offset + 68, "Subsystem")?;
    let num_rva = read_u32(bytes, opt_offset + num_rva_offset, "NumberOfRvaAndSizes")?;

    validate_optional_invariants(&OptionalInvariantCheck {
        entry_point_rva,
        image_size,
        size_of_headers,
        min_headers_bytes,
        raw_subsystem,
        opt_size,
        min_opt_size,
        num_rva,
        file_size,
    })?;

    Ok(OptionalFields {
        format,
        subsystem: PeSubsystem::from_raw(raw_subsystem),
        entry_point_rva,
        image_size,
        is_dotnet: has_clr_descriptor(bytes, opt_offset, opt_size, data_dir_offset, num_rva),
    })
}
