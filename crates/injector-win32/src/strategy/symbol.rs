//! Win32 system symbol resolution and UTF-16 byte encoding for remote loading/unloading.

use std::ffi::OsStr;

use injector_domain::error::DomainError;
use injector_domain::model::process::{Architecture, ProcessId};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{PCSTR, s, w};

use crate::error::{last_win32_error, win32_code_from_error};
use crate::strategy::wow64::resolve_remote_wow64_symbol;
use crate::utf16::encode_utf16_nul;

/// Resolves the address of `kernel32!LoadLibraryW` for `target_arch` in `pid` (native local
/// lookup or `WoW64` 32-bit remote resolution).
///
/// # Errors
///
/// Returns [`DomainError::SymbolResolutionFailed`] if `kernel32.dll` or `LoadLibraryW` cannot be
/// resolved.
pub(super) fn resolve_load_library_w_for(
    pid: ProcessId,
    target_arch: Architecture,
) -> Result<usize, DomainError> {
    if target_arch.is_wow64_from(Architecture::host()) {
        resolve_remote_wow64_symbol(pid, "kernel32.dll", "LoadLibraryW")
    } else {
        resolve_kernel32_symbol(s!("LoadLibraryW"), "LoadLibraryW")
    }
}

/// Resolves the address of `kernel32!FreeLibrary` for `target_arch` in `pid` (native local
/// lookup or `WoW64` 32-bit remote resolution).
///
/// # Errors
///
/// Returns [`DomainError::SymbolResolutionFailed`] if `kernel32.dll` or `FreeLibrary` cannot be
/// resolved.
pub(super) fn resolve_free_library_for(
    pid: ProcessId,
    target_arch: Architecture,
) -> Result<usize, DomainError> {
    if target_arch.is_wow64_from(Architecture::host()) {
        resolve_remote_wow64_symbol(pid, "kernel32.dll", "FreeLibrary")
    } else {
        resolve_kernel32_symbol(s!("FreeLibrary"), "FreeLibrary")
    }
}

fn resolve_kernel32_symbol(
    symbol_cstr: PCSTR,
    symbol_name: &'static str,
) -> Result<usize, DomainError> {
    // SAFETY: `w!("kernel32.dll")` is a static NUL-terminated UTF-16 string and `kernel32.dll` is
    // permanently mapped in every Win32 process.
    let module = unsafe { GetModuleHandleW(w!("kernel32.dll")) }.map_err(|err| {
        DomainError::SymbolResolutionFailed {
            module: "kernel32.dll",
            symbol: symbol_name,
            code: win32_code_from_error(&err),
        }
    })?;

    // SAFETY: `module` is a valid handle to `kernel32.dll` and `symbol_cstr` is a static
    // NUL-terminated ASCII symbol name.
    let proc = unsafe { GetProcAddress(module, symbol_cstr) };
    proc.map(|func| func as usize)
        .ok_or_else(|| DomainError::SymbolResolutionFailed {
            module: "kernel32.dll",
            symbol: symbol_name,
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
