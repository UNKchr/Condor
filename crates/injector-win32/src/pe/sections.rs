//! COFF section table validation and virtual/raw bounds enforcement (zero `unsafe`).

use injector_domain::model::pe::PeValidationError;

use crate::pe::imports::SectionMapping;
use crate::pe::reader::{SECTION_HEADER_SIZE, read_u32};

pub(super) struct SectionValidationBounds {
    pub(super) size_of_headers: u32,
    pub(super) image_size: u32,
    pub(super) entry_point_rva: u32,
    pub(super) file_size: u64,
}

pub(super) fn validate_section_table(
    nt_bytes: &[u8],
    table_offset: usize,
    section_count: u16,
    bounds: &SectionValidationBounds,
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
        sections.push(parse_section_entry(nt_bytes, entry, bounds)?);
    }

    if bounds.entry_point_rva != 0
        && !sections
            .iter()
            .any(|sec| rva_in_virtual_range(bounds.entry_point_rva, sec))
    {
        return Err(PeValidationError::CorruptHeader {
            reason: "AddressOfEntryPoint does not fall inside any mapped section",
        });
    }
    Ok(sections)
}

fn parse_section_entry(
    nt_bytes: &[u8],
    entry: usize,
    bounds: &SectionValidationBounds,
) -> Result<SectionMapping, PeValidationError> {
    let virtual_size = read_u32(nt_bytes, entry + 8, "section VirtualSize")?;
    let virtual_address = read_u32(nt_bytes, entry + 12, "section VirtualAddress")?;
    let raw_size = read_u32(nt_bytes, entry + 16, "section SizeOfRawData")?;
    let raw_ptr = read_u32(nt_bytes, entry + 20, "section PointerToRawData")?;

    validate_section_virtual_bounds(virtual_address, virtual_size, raw_size, bounds)?;
    validate_section_raw_bounds(raw_ptr, raw_size, bounds)?;

    Ok(SectionMapping {
        virtual_address,
        virtual_size,
        raw_ptr,
        raw_size,
    })
}

fn validate_section_virtual_bounds(
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    bounds: &SectionValidationBounds,
) -> Result<(), PeValidationError> {
    if virtual_address < bounds.size_of_headers {
        return Err(PeValidationError::CorruptHeader {
            reason: "section VirtualAddress overlaps PE headers",
        });
    }
    if virtual_address >= bounds.image_size {
        return Err(PeValidationError::CorruptHeader {
            reason: "section VirtualAddress is outside SizeOfImage",
        });
    }
    let effective_vsize = if virtual_size == 0 {
        raw_size
    } else {
        virtual_size
    };
    let virtual_end = u64::from(virtual_address).checked_add(u64::from(effective_vsize));
    if virtual_end.is_none_or(|end| end > u64::from(bounds.image_size)) {
        return Err(PeValidationError::CorruptHeader {
            reason: "section virtual extent exceeds SizeOfImage",
        });
    }
    Ok(())
}

fn validate_section_raw_bounds(
    raw_ptr: u32,
    raw_size: u32,
    bounds: &SectionValidationBounds,
) -> Result<(), PeValidationError> {
    if raw_size == 0 {
        return Ok(());
    }
    if raw_ptr == 0 {
        return Err(PeValidationError::CorruptHeader {
            reason: "section with SizeOfRawData > 0 has PointerToRawData == 0",
        });
    }
    if raw_ptr < bounds.size_of_headers {
        return Err(PeValidationError::CorruptHeader {
            reason: "section PointerToRawData overlaps PE headers",
        });
    }
    let end = u64::from(raw_ptr).checked_add(u64::from(raw_size));
    if end.is_none_or(|byte_end| byte_end > bounds.file_size) {
        return Err(PeValidationError::TruncatedHeader {
            section: "section raw data exceeds file size",
        });
    }
    Ok(())
}

fn rva_in_virtual_range(rva: u32, sec: &SectionMapping) -> bool {
    let span = u64::from(sec.virtual_size.max(sec.raw_size));
    if span == 0 {
        return false;
    }
    let start = u64::from(sec.virtual_address);
    let end = start.saturating_add(span);
    let rva_u64 = u64::from(rva);
    rva_u64 >= start && rva_u64 < end
}
