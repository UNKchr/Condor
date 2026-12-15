//! Low-level `IMAGE_EXPORT_DIRECTORY` table search, ordinal lookup, and forwarder parsing
//! (pure safe Rust, zero `unsafe`).

use std::cmp::Ordering;

use crate::pe::exports::ExportLookup;
use crate::pe::forwarder::parse_forwarder;
use crate::pe::imports::{PeByteSource, SectionMapping, rva_to_file_offset};

const EXPORT_DIRECTORY_SIZE: usize = 40;
const MAX_EXPORT_NAMES: u32 = 65_536;
const MAX_SYMBOL_NAME_BYTES: usize = 256;
const MAX_EXPORT_SEARCH_NAME_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy)]
pub(super) struct ImageBounds {
    pub(super) size_of_headers: u32,
    pub(super) image_size: u32,
}

struct ExportHeader {
    ordinal_base: u32,
    num_functions: u32,
    num_names: u32,
    functions_rva: u32,
    names_rva: u32,
    ordinals_rva: u32,
}

pub(super) fn lookup_export<S: PeByteSource>(
    source: &mut S,
    export_dir: (u32, u32),
    bounds: ImageBounds,
    sections: &[SectionMapping],
    symbol_name: &str,
) -> Option<ExportLookup> {
    let hdr = read_export_header(source, export_dir.0, sections)?;
    if hdr.num_names == 0 || hdr.num_functions == 0 {
        return None;
    }
    let name_idx = find_export_name_index(source, &hdr, sections, symbol_name)?;
    let eat_idx = read_u16_at_rva(
        source,
        hdr.ordinals_rva.checked_add(name_idx.checked_mul(2)?)?,
        sections,
    )?;
    resolve_eat_entry(
        source,
        &hdr,
        export_dir,
        bounds,
        sections,
        u32::from(eat_idx),
    )
}

pub(super) fn lookup_export_by_ordinal<S: PeByteSource>(
    source: &mut S,
    export_dir: (u32, u32),
    bounds: ImageBounds,
    sections: &[SectionMapping],
    ordinal: u16,
) -> Option<ExportLookup> {
    let hdr = read_export_header(source, export_dir.0, sections)?;
    let eat_idx = u32::from(ordinal).checked_sub(hdr.ordinal_base)?;
    resolve_eat_entry(source, &hdr, export_dir, bounds, sections, eat_idx)
}

fn read_export_header<S: PeByteSource>(
    source: &mut S,
    export_rva: u32,
    sections: &[SectionMapping],
) -> Option<ExportHeader> {
    let offset = rva_to_file_offset(export_rva, sections)?;
    let mut buf = [0_u8; EXPORT_DIRECTORY_SIZE];
    if source.read_at(offset, &mut buf) < EXPORT_DIRECTORY_SIZE {
        return None;
    }
    Some(ExportHeader {
        ordinal_base: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
        num_functions: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
        num_names: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]).min(MAX_EXPORT_NAMES),
        functions_rva: u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
        names_rva: u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]),
        ordinals_rva: u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]),
    })
}

fn resolve_eat_entry<S: PeByteSource>(
    source: &mut S,
    hdr: &ExportHeader,
    export_dir: (u32, u32),
    bounds: ImageBounds,
    sections: &[SectionMapping],
    eat_idx: u32,
) -> Option<ExportLookup> {
    if eat_idx >= hdr.num_functions {
        return None;
    }
    let func_rva = read_u32_at_rva(
        source,
        hdr.functions_rva.checked_add(eat_idx.checked_mul(4)?)?,
        sections,
    )?;
    if func_rva == 0 {
        return None;
    }
    let (export_rva, export_size) = export_dir;
    let export_end = export_rva.checked_add(export_size)?;
    if func_rva >= export_rva && func_rva < export_end {
        let forwarder = read_ascii_cstring_at_rva(source, func_rva, sections)?;
        return parse_forwarder(&forwarder);
    }
    if func_rva < bounds.size_of_headers || func_rva >= bounds.image_size {
        return None;
    }
    Some(ExportLookup::Rva(func_rva))
}

fn find_export_name_index<S: PeByteSource>(
    source: &mut S,
    hdr: &ExportHeader,
    sections: &[SectionMapping],
    target: &str,
) -> Option<u32> {
    let mut low = 0_u32;
    let mut high = hdr.num_names;
    while low < high {
        let mid = low + (high - low) / 2;
        let name_rva = read_u32_at_rva(
            source,
            hdr.names_rva.checked_add(mid.checked_mul(4)?)?,
            sections,
        )?;
        match cmp_ascii_cstring_at_rva(source, name_rva, sections, target)? {
            Ordering::Equal => return Some(mid),
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
        }
    }
    None
}

fn read_u16_at_rva<S: PeByteSource>(
    source: &mut S,
    rva: u32,
    sections: &[SectionMapping],
) -> Option<u16> {
    let offset = rva_to_file_offset(rva, sections)?;
    let mut buf = [0_u8; 2];
    (source.read_at(offset, &mut buf) == 2).then(|| u16::from_le_bytes(buf))
}

fn read_u32_at_rva<S: PeByteSource>(
    source: &mut S,
    rva: u32,
    sections: &[SectionMapping],
) -> Option<u32> {
    let offset = rva_to_file_offset(rva, sections)?;
    let mut buf = [0_u8; 4];
    (source.read_at(offset, &mut buf) == 4).then(|| u32::from_le_bytes(buf))
}

fn cmp_ascii_cstring_at_rva<S: PeByteSource>(
    source: &mut S,
    rva: u32,
    sections: &[SectionMapping],
    target: &str,
) -> Option<Ordering> {
    let base_offset = rva_to_file_offset(rva, sections)?;
    let target_bytes = target.as_bytes();
    let mut chunk = [0_u8; MAX_SYMBOL_NAME_BYTES];
    let mut pos = 0_usize;

    while pos < MAX_EXPORT_SEARCH_NAME_BYTES {
        let read_offset = base_offset.checked_add(u64::try_from(pos).ok()?)?;
        let n = source.read_at(read_offset, &mut chunk);
        if n == 0 {
            return None;
        }
        for &byte in &chunk[..n] {
            if byte == 0 {
                return (pos != 0).then(|| pos.cmp(&target_bytes.len()));
            }
            if !byte.is_ascii_graphic() {
                return None;
            }
            if pos >= target_bytes.len() {
                return Some(Ordering::Greater);
            }
            match byte.cmp(&target_bytes[pos]) {
                Ordering::Equal => pos += 1,
                non_eq => return Some(non_eq),
            }
        }
    }
    None
}

fn read_ascii_cstring_at_rva<S: PeByteSource>(
    source: &mut S,
    rva: u32,
    sections: &[SectionMapping],
) -> Option<String> {
    let offset = rva_to_file_offset(rva, sections)?;
    let mut buf = [0_u8; MAX_SYMBOL_NAME_BYTES];
    let n = source.read_at(offset, &mut buf);
    if n == 0 {
        return None;
    }
    let end = buf[..n].iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    let bytes = &buf[..end];
    if !bytes.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}
