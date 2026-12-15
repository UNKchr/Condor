//! Bounds-checked little-endian binary readers, PE constants, and optional header checks.

use injector_domain::model::pe::{PeFormat, PeValidationError};
use injector_domain::model::process::Architecture;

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

const PAGE_SIZE: u32 = 0x1000;
const MIN_FILE_ALIGNMENT: u32 = 0x200;
const MAX_FILE_ALIGNMENT: u32 = 0x1_0000;

pub(super) struct OptionalInvariantCheck {
    pub(super) entry_point_rva: u32,
    pub(super) section_alignment: u32,
    pub(super) file_alignment: u32,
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
    validate_alignments(check.section_alignment, check.file_alignment)?;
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

const fn validate_alignments(
    section_alignment: u32,
    file_alignment: u32,
) -> Result<(), PeValidationError> {
    if section_alignment == 0 || !section_alignment.is_power_of_two() {
        return Err(PeValidationError::CorruptHeader {
            reason: "SectionAlignment must be a non-zero power of two",
        });
    }
    if file_alignment == 0 || !file_alignment.is_power_of_two() {
        return Err(PeValidationError::CorruptHeader {
            reason: "FileAlignment must be a non-zero power of two",
        });
    }
    if section_alignment < file_alignment {
        return Err(PeValidationError::CorruptHeader {
            reason: "SectionAlignment is smaller than FileAlignment",
        });
    }
    if section_alignment >= PAGE_SIZE {
        if file_alignment < MIN_FILE_ALIGNMENT || file_alignment > MAX_FILE_ALIGNMENT {
            return Err(PeValidationError::CorruptHeader {
                reason: "FileAlignment must be between 512 and 65536 bytes",
            });
        }
    } else if file_alignment != section_alignment {
        return Err(PeValidationError::CorruptHeader {
            reason: "FileAlignment must equal SectionAlignment when SectionAlignment < 4096",
        });
    }
    Ok(())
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

pub(super) fn parse_optional_magic(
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
