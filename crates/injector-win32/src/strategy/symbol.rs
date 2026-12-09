//! Win32 system symbol resolution and UTF-16 byte encoding for remote loading.

use std::ffi::OsStr;

use injector_domain::error::DomainError;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{s, w};

use crate::error::{last_win32_error, win32_code_from_error};
use crate::utf16::encode_utf16_nul;

/// Resolves the address of `kernel32!LoadLibraryW` in the current process.
///
/// # Errors
///
/// Returns [`DomainError::SymbolResolutionFailed`] if `kernel32.dll` or `LoadLibraryW` cannot be
/// resolved.
pub(super) fn resolve_load_library_w() -> Result<usize, DomainError> {
    // SAFETY: `w!("kernel32.dll")` is a static NUL-terminated UTF-16 string and `kernel32.dll` is
    // permanently mapped in every Win32 process.
    let module = unsafe { GetModuleHandleW(w!("kernel32.dll")) }.map_err(|err| {
        DomainError::SymbolResolutionFailed {
            module: "kernel32.dll",
            symbol: "LoadLibraryW",
            code: win32_code_from_error(&err),
        }
    })?;

    // SAFETY: `module` is a valid handle to `kernel32.dll` and `s!("LoadLibraryW")` is a static
    // NUL-terminated ASCII symbol name.
    let proc = unsafe { GetProcAddress(module, s!("LoadLibraryW")) };
    proc.map(|func| func as usize)
        .ok_or_else(|| DomainError::SymbolResolutionFailed {
            module: "kernel32.dll",
            symbol: "LoadLibraryW",
            code: last_win32_error().0,
        })
}

/// Encodes `path` as little-endian NUL-terminated UTF-16 bytes without unsafe pointer casts.
///
/// # Errors
///
/// Returns [`DomainError::InvalidDllPath`] if `path` is empty or contains interior NULs.
pub(super) fn encode_path_utf16_bytes(path: &OsStr) -> Result<Vec<u8>, DomainError> {
    let wide = encode_utf16_nul(path)?;
    let mut bytes = Vec::with_capacity(wide.len().saturating_mul(2));
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(bytes)
}
