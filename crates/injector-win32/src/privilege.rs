//! Current process token elevation and `SeDebugPrivilege` helpers.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::ptr;

use injector_domain::error::DomainError;
use injector_domain::model::process::PrivilegeLevel;
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID, WIN32_ERROR,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation, TokenPrivileges,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

use crate::error::{last_win32_error, map_os_error};
use crate::raii::handle::SafeHandle;
use crate::utf16::encode_utf16_os_string;

/// Pure read-only query of whether the current process token is elevated and whether
/// `SeDebugPrivilege` is currently enabled (never mutates token privileges).
///
/// # Errors
///
/// Returns [`DomainError::OsError`] if opening or querying the current process token fails.
pub fn query_current_privilege_level() -> Result<PrivilegeLevel, DomainError> {
    let token = open_current_token(TOKEN_QUERY)?;
    if !is_token_elevated(&token)? {
        return Ok(PrivilegeLevel::Standard);
    }

    let se_debug_enabled = is_se_debug_enabled(&token);
    Ok(PrivilegeLevel::Elevated { se_debug_enabled })
}

/// Explicitly attempts to enable `SeDebugPrivilege` on the current process token.
///
/// Returns `true` only if `AdjustTokenPrivileges` succeeded *and* `GetLastError()` is not
/// `ERROR_NOT_ALL_ASSIGNED`.
#[must_use]
pub fn try_enable_se_debug_privilege() -> bool {
    let Ok(token) = open_current_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY) else {
        return false;
    };
    let Some(luid) = lookup_se_debug_luid() else {
        return false;
    };

    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    // SAFETY: `token` is a valid token handle opened with `TOKEN_ADJUST_PRIVILEGES`, and
    // `privileges` points to a valid `TOKEN_PRIVILEGES` struct with `PrivilegeCount == 1`.
    let adjusted = unsafe {
        AdjustTokenPrivileges(
            token.as_raw(),
            false,
            Some(&raw const privileges),
            0,
            None,
            None,
        )
    };

    adjusted.is_ok() && last_win32_error() != ERROR_NOT_ALL_ASSIGNED
}

/// Relaunches the current executable with the `"runas"` UAC elevation verb.
///
/// # Errors
///
/// Returns [`DomainError::Io`] if the executable path cannot be resolved, or
/// [`DomainError::OsError`] if `ShellExecuteW` fails or the user cancels UAC.
pub fn relaunch_elevated() -> Result<(), DomainError> {
    let exe_path = std::env::current_exe().map_err(|err| DomainError::Io {
        path: std::path::PathBuf::new(),
        message: err.to_string(),
    })?;
    let wide_exe = encode_utf16_os_string(exe_path.as_os_str(), "ShellExecuteW(runas)")?;
    // SAFETY: `w!("runas")` and `wide_exe` are valid NUL-terminated UTF-16 buffers for the
    // duration of `ShellExecuteW`.
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(wide_exe.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result.0 as isize) > 32 {
        Ok(())
    } else {
        let code = last_win32_error().0;
        Err(DomainError::OsError {
            operation: "ShellExecuteW(runas)",
            code,
            message: format!("UAC elevation failed or was cancelled (code {code:#010x})"),
        })
    }
}

fn lookup_se_debug_luid() -> Option<LUID> {
    let mut luid = LUID::default();
    // SAFETY: `SE_DEBUG_NAME` is a static NUL-terminated UTF-16 string and `luid` is a valid
    // mutable stack allocation.
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), SE_DEBUG_NAME, &raw mut luid) }
        .ok()
        .map(|()| luid)
}

fn is_se_debug_enabled(token: &SafeHandle) -> bool {
    let Some(target_luid) = lookup_se_debug_luid() else {
        return false;
    };
    let Some((buffer, returned_bytes)) = query_token_privileges_buffer(token) else {
        return false;
    };
    has_enabled_privilege(&buffer, returned_bytes, target_luid)
}

fn query_token_privileges_buffer(token: &SafeHandle) -> Option<(Vec<u8>, usize)> {
    let mut needed = 0_u32;
    // SAFETY: First call with `None` buffer and `0` length queries required byte size.
    let first =
        unsafe { GetTokenInformation(token.as_raw(), TokenPrivileges, None, 0, &raw mut needed) };
    if let Err(err) = first
        && WIN32_ERROR::from_error(&err) != Some(ERROR_INSUFFICIENT_BUFFER)
    {
        return None;
    }

    let alloc_len = usize::try_from(needed).ok()?;
    if alloc_len < size_of::<u32>() {
        return None;
    }

    let mut buffer = vec![0_u8; alloc_len];
    let mut returned = 0_u32;
    // SAFETY: `token` has `TOKEN_QUERY`, `buffer` is writable for `needed` bytes, and `returned`
    // is a valid out-pointer.
    unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenPrivileges,
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            needed,
            &raw mut returned,
        )
    }
    .ok()?;

    let returned_len = usize::try_from(returned).ok()?.min(buffer.len());
    Some((buffer, returned_len))
}

fn has_enabled_privilege(buffer: &[u8], returned_bytes: usize, target: LUID) -> bool {
    let header_offset = offset_of!(TOKEN_PRIVILEGES, Privileges);
    if returned_bytes < header_offset {
        return false;
    }

    let Some(count_bytes) = buffer.get(..size_of::<u32>()) else {
        return false;
    };
    let Ok(count_arr) = <[u8; 4]>::try_from(count_bytes) else {
        return false;
    };
    let count = usize::try_from(u32::from_ne_bytes(count_arr)).unwrap_or(0);
    let entry_size = size_of::<LUID_AND_ATTRIBUTES>();
    let Some(total_needed) = count
        .checked_mul(entry_size)
        .and_then(|bytes| bytes.checked_add(header_offset))
    else {
        return false;
    };
    if total_needed > returned_bytes {
        return false;
    }

    for idx in 0..count {
        let offset = header_offset + idx * entry_size;
        // SAFETY: `offset + size_of::<LUID_AND_ATTRIBUTES>() <= returned_bytes <= buffer.len()`,
        // and `read_unaligned` requires no alignment beyond 1 byte.
        let entry = unsafe {
            ptr::read_unaligned(buffer.as_ptr().add(offset).cast::<LUID_AND_ATTRIBUTES>())
        };
        if entry.Luid.LowPart == target.LowPart
            && entry.Luid.HighPart == target.HighPart
            && (entry.Attributes.0 & SE_PRIVILEGE_ENABLED.0) != 0
        {
            return true;
        }
    }
    false
}

fn open_current_token(
    access: windows::Win32::Security::TOKEN_ACCESS_MASK,
) -> Result<SafeHandle, DomainError> {
    let mut raw_token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns the valid current-process pseudo-handle and
    // `raw_token` is a valid out-pointer.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut raw_token) }
        .map_err(|err| map_os_error("OpenProcessToken", &err))?;

    // SAFETY: `OpenProcessToken` succeeded and transferred ownership of a fresh token handle.
    unsafe { SafeHandle::from_raw(raw_token) }.ok_or_else(|| DomainError::OsError {
        operation: "OpenProcessToken",
        code: 0,
        message: String::from("OpenProcessToken returned an invalid handle"),
    })
}

fn is_token_elevated(token: &SafeHandle) -> Result<bool, DomainError> {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned_len = 0_u32;
    let buf_size = u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0);

    // SAFETY: `token` is a valid `TOKEN_QUERY` handle, `elevation` is a writable `TOKEN_ELEVATION`
    // buffer of exact size `buf_size`, and `returned_len` is a valid out-pointer.
    unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenElevation,
            Some((&raw mut elevation).cast::<c_void>()),
            buf_size,
            &raw mut returned_len,
        )
    }
    .map_err(|err| map_os_error("GetTokenInformation(TokenElevation)", &err))?;

    Ok(elevation.TokenIsElevated != 0)
}
