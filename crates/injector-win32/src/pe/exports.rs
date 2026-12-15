//! Pure safe Rust PE32 / PE32+ Export Directory (`IMAGE_EXPORT_DIRECTORY`) symbol lookup
//! supporting direct RVAs, named forwarders, and ordinal forwarders (zero `unsafe`).

use std::path::Path;

use injector_domain::error::DomainError;
use injector_domain::model::pe::PeValidationError;
use injector_domain::model::process::Architecture;

use crate::pe::export_table::{ImageBounds, lookup_export, lookup_export_by_ordinal};
use crate::pe::inspector::open_and_parse_pe_headers;
use crate::pe::parser::{ParsedNtHeaders, parse_dos_offset, parse_pe_nt_headers_detailed};

const fn image_bounds(parsed: &ParsedNtHeaders) -> ImageBounds {
    ImageBounds {
        size_of_headers: parsed.size_of_headers,
        image_size: parsed.metadata.image_size,
    }
}

/// Resolved entry from a PE image's `IMAGE_EXPORT_DIRECTORY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportLookup {
    /// Direct relative virtual address (RVA) of the exported function inside the module.
    Rva(u32),
    /// Forwarded export pointing to `symbol` inside another DLL `module` (e.g. `KERNELBASE.dll`).
    Forwarded {
        /// Target DLL file name (with `.dll` appended if no module extension was present).
        module: String,
        /// Target exported symbol name.
        symbol: String,
    },
    /// Forwarded export pointing to an ordinal (`#N`) inside another DLL `module`.
    ForwardedOrdinal {
        /// Target DLL file name (with `.dll` appended if no module extension was present).
        module: String,
        /// Target 1-based export ordinal.
        ordinal: u16,
    },
}

/// Looks up `symbol_name` in the export table of an on-disk PE32 or PE32+ image.
///
/// # Errors
///
/// Returns [`DomainError::Io`] or [`DomainError::PeValidation`] if the image cannot be opened or
/// its headers are invalid.
pub fn lookup_pe_export_in_file(
    path: &Path,
    symbol_name: &str,
) -> Result<Option<ExportLookup>, DomainError> {
    let (mut file, parsed) = open_and_parse_pe_headers(path)?;
    let bounds = image_bounds(&parsed);
    Ok(parsed
        .export_dir
        .and_then(|dir| lookup_export(&mut file, dir, bounds, &parsed.sections, symbol_name)))
}

/// Looks up `symbol_name` in an on-disk PE image, requiring its COFF architecture to equal
/// `expected_arch` (guards against 64-bit `System32` vs 32-bit `SysWOW64` mismatch).
///
/// # Errors
///
/// Returns [`DomainError::TargetDllArchMismatch`] if the file's architecture differs from
/// `expected_arch`, or [`DomainError::Io`] / [`DomainError::PeValidation`] on read/parse errors.
pub fn lookup_pe_export_in_file_for_arch(
    path: &Path,
    symbol_name: &str,
    expected_arch: Architecture,
) -> Result<Option<ExportLookup>, DomainError> {
    let (mut file, parsed) = open_and_parse_pe_headers(path)?;
    if parsed.metadata.architecture != expected_arch {
        return Err(DomainError::TargetDllArchMismatch {
            target: expected_arch,
            dll: parsed.metadata.architecture,
        });
    }
    let bounds = image_bounds(&parsed);
    Ok(parsed
        .export_dir
        .and_then(|dir| lookup_export(&mut file, dir, bounds, &parsed.sections, symbol_name)))
}

/// Looks up an export by ordinal in an on-disk PE image, requiring its COFF architecture to equal
/// `expected_arch`.
///
/// # Errors
///
/// Returns [`DomainError::TargetDllArchMismatch`], [`DomainError::Io`], or
/// [`DomainError::PeValidation`].
pub fn lookup_pe_export_ordinal_in_file_for_arch(
    path: &Path,
    ordinal: u16,
    expected_arch: Architecture,
) -> Result<Option<ExportLookup>, DomainError> {
    let (mut file, parsed) = open_and_parse_pe_headers(path)?;
    if parsed.metadata.architecture != expected_arch {
        return Err(DomainError::TargetDllArchMismatch {
            target: expected_arch,
            dll: parsed.metadata.architecture,
        });
    }
    let bounds = image_bounds(&parsed);
    Ok(parsed.export_dir.and_then(|dir| {
        lookup_export_by_ordinal(&mut file, dir, bounds, &parsed.sections, ordinal)
    }))
}

/// Looks up `symbol_name` in the export table of an in-memory PE32 or PE32+ image slice.
///
/// # Errors
///
/// Returns [`DomainError::PeValidation`] if the PE headers are invalid.
pub fn lookup_pe_export_in_bytes(
    bytes: &[u8],
    symbol_name: &str,
) -> Result<Option<ExportLookup>, DomainError> {
    let file_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let pe_offset = parse_dos_offset(bytes, file_size)?;
    let nt_slice = bytes
        .get(pe_offset..)
        .ok_or(PeValidationError::InvalidPeOffset {
            offset: u32::try_from(pe_offset).unwrap_or(u32::MAX),
            file_size: bytes.len(),
        })?;
    let parsed =
        parse_pe_nt_headers_detailed(Path::new("<memory>"), file_size, pe_offset, nt_slice)?;
    let bounds = image_bounds(&parsed);
    let mut source = bytes;
    Ok(parsed
        .export_dir
        .and_then(|dir| lookup_export(&mut source, dir, bounds, &parsed.sections, symbol_name)))
}
