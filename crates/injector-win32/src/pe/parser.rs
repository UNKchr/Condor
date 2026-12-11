//! Pure safe Rust parser for PE32 and PE32+ headers (zero `unsafe`).

use std::path::Path;

use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem, PeValidationError};
use injector_domain::model::process::Architecture;

use crate::pe::coff::parse_coff_header;
pub(crate) use crate::pe::coff::parse_dos_offset;
use crate::pe::imports::{SectionMapping, inspect_imports_and_clr};
use crate::pe::reader::{
    CLR_DIRECTORY_INDEX, COFF_HEADER_SIZE, EXPORT_DIRECTORY_INDEX, IMPORT_DIRECTORY_INDEX,
    OptionalInvariantCheck, PE32_MAGIC, PE32_MIN_OPT_SIZE, PE32_PLUS_MAGIC, PE32_PLUS_MIN_OPT_SIZE,
    SECTION_HEADER_SIZE, read_data_directory, read_u16, read_u32, validate_arch_format_match,
    validate_optional_invariants, validate_section_table,
};

/// Detailed NT-header parse result including data directories and section mappings.
pub(crate) struct ParsedNtHeaders {
    pub(crate) metadata: PeMetadata,
    pub(crate) export_dir: Option<(u32, u32)>,
    pub(crate) import_dir: Option<(u32, u32)>,
    pub(crate) clr_dir: Option<(u32, u32)>,
    pub(crate) sections: Vec<SectionMapping>,
}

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
    let mut parsed = parse_pe_nt_headers_detailed(path, file_size, pe_offset, nt_slice)?;
    let mut source = bytes;
    let (dependencies, is_il_only) = inspect_imports_and_clr(
        &mut source,
        path,
        parsed.metadata.architecture,
        parsed.import_dir,
        parsed.clr_dir,
        &parsed.sections,
    );
    parsed.metadata.dependencies = dependencies;
    parsed.metadata.is_dotnet_il_only = is_il_only;
    Ok(parsed.metadata)
}

/// Parses NT signature, COFF, Optional Header, and section table starting at `nt_bytes[0]`.
pub(crate) fn parse_pe_nt_headers_detailed(
    path: &Path,
    file_size: u64,
    pe_offset: usize,
    nt_bytes: &[u8],
) -> Result<ParsedNtHeaders, PeValidationError> {
    let coff = parse_coff_header(nt_bytes)?;
    let opt_offset = 4 + COFF_HEADER_SIZE;
    let (sec_offset, min_headers_bytes) = compute_section_bounds(
        pe_offset,
        opt_offset,
        coff.size_of_optional,
        coff.section_count,
    )?;

    let opt = parse_optional_header(
        nt_bytes,
        opt_offset,
        coff.size_of_optional,
        coff.architecture,
        min_headers_bytes,
        file_size,
    )?;
    let sections = validate_section_table(
        nt_bytes,
        sec_offset,
        coff.section_count,
        opt.size_of_headers,
        file_size,
    )?;

    Ok(ParsedNtHeaders {
        metadata: PeMetadata {
            path: path.to_path_buf(),
            file_size,
            architecture: coff.architecture,
            format: opt.format,
            is_dll: coff.is_dll,
            is_dotnet: opt.clr_dir.is_some(),
            is_dotnet_il_only: false,
            subsystem: opt.subsystem,
            entry_point_rva: opt.entry_point_rva,
            image_size: opt.image_size,
            section_count: coff.section_count,
            dependencies: Vec::new(),
            sha256: None,
        },
        export_dir: opt.export_dir,
        import_dir: opt.import_dir,
        clr_dir: opt.clr_dir,
        sections,
    })
}

fn compute_section_bounds(
    pe_offset: usize,
    opt_offset: usize,
    opt_size: usize,
    section_count: u16,
) -> Result<(usize, u64), PeValidationError> {
    let sec_offset =
        opt_offset
            .checked_add(opt_size)
            .ok_or(PeValidationError::TruncatedHeader {
                section: "section table offset",
            })?;
    let sec_bytes = usize::from(section_count)
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(PeValidationError::TruncatedHeader {
            section: "section table",
        })?;
    let min_headers = u64::try_from(pe_offset)
        .unwrap_or(u64::MAX)
        .saturating_add(u64::try_from(sec_offset.saturating_add(sec_bytes)).unwrap_or(u64::MAX));
    Ok((sec_offset, min_headers))
}

struct OptionalFields {
    format: PeFormat,
    subsystem: PeSubsystem,
    entry_point_rva: u32,
    image_size: u32,
    size_of_headers: u32,
    export_dir: Option<(u32, u32)>,
    import_dir: Option<(u32, u32)>,
    clr_dir: Option<(u32, u32)>,
}

fn parse_optional_magic(
    bytes: &[u8],
    opt_offset: usize,
    opt_size: usize,
    architecture: Architecture,
) -> Result<(PeFormat, usize, usize, usize), PeValidationError> {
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
    let layout = match magic {
        PE32_MAGIC => (PeFormat::Pe32, PE32_MIN_OPT_SIZE, 92, 96),
        PE32_PLUS_MAGIC => (PeFormat::Pe32Plus, PE32_PLUS_MIN_OPT_SIZE, 108, 112),
        other => return Err(PeValidationError::InvalidOptionalHeaderMagic { magic: other }),
    };
    if opt_size < layout.1 {
        return Err(PeValidationError::TruncatedHeader {
            section: "optional header standard fields",
        });
    }
    validate_arch_format_match(architecture, layout.0)?;
    Ok(layout)
}

fn parse_optional_header(
    bytes: &[u8],
    opt_offset: usize,
    opt_size: usize,
    architecture: Architecture,
    min_headers_bytes: u64,
    file_size: u64,
) -> Result<OptionalFields, PeValidationError> {
    let (format, min_opt_size, num_rva_offset, data_dir_offset) =
        parse_optional_magic(bytes, opt_offset, opt_size, architecture)?;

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

    let read_dir =
        |index| read_data_directory(bytes, opt_offset, opt_size, data_dir_offset, num_rva, index);
    Ok(OptionalFields {
        format,
        subsystem: PeSubsystem::from_raw(raw_subsystem),
        entry_point_rva,
        image_size,
        size_of_headers,
        export_dir: read_dir(EXPORT_DIRECTORY_INDEX),
        import_dir: read_dir(IMPORT_DIRECTORY_INDEX),
        clr_dir: read_dir(CLR_DIRECTORY_INDEX),
    })
}
