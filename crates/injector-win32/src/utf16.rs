//! Safe UTF-16 conversion and Windows path normalization helpers.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use injector_domain::error::DomainError;

/// Legacy Windows `MAX_PATH` threshold (260 UTF-16 code units including NUL).
const MAX_PATH_CHARS: usize = 260;

/// Win32 `ERROR_INVALID_PARAMETER` (`0x57`).
const ERROR_INVALID_PARAMETER_CODE: u32 = 87;

/// Encodes a path [`OsStr`] into a NUL-terminated UTF-16 buffer for Win32 `PCWSTR` APIs.
///
/// # Errors
///
/// Returns [`DomainError::InvalidDllPath`] if the input is empty or contains an interior NUL.
pub fn encode_utf16_nul(value: &OsStr) -> Result<Vec<u16>, DomainError> {
    encode_wide_checked(value).map_err(|reason| DomainError::InvalidDllPath {
        path: PathBuf::from(value),
        reason: String::from(reason),
    })
}

/// Encodes a non-path OS string (such as a Named Event name) into a NUL-terminated UTF-16 buffer.
///
/// # Errors
///
/// Returns [`DomainError::OsError`] if the input is empty or contains an interior NUL.
pub(crate) fn encode_utf16_os_string(
    value: &OsStr,
    operation: &'static str,
) -> Result<Vec<u16>, DomainError> {
    encode_wide_checked(value).map_err(|reason| DomainError::OsError {
        operation,
        code: ERROR_INVALID_PARAMETER_CODE,
        message: String::from(reason),
    })
}

fn encode_wide_checked(value: &OsStr) -> Result<Vec<u16>, &'static str> {
    if value.is_empty() {
        return Err("cannot encode an empty string as UTF-16");
    }

    let mut wide: Vec<u16> = Vec::with_capacity(value.len().saturating_add(1));
    for unit in value.encode_wide() {
        if unit == 0 {
            return Err("string contains an interior NUL code unit");
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

/// Decodes a NUL-terminated UTF-16 slice (such as `PROCESSENTRY32W::szExeFile`) into a `String`.
#[must_use]
pub fn decode_utf16_nul(buffer: &[u16]) -> String {
    let end = buffer
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// Canonicalizes a path on disk and strips `\\?\` when shorter than `MAX_PATH` for maximum
/// compatibility with legacy DLLs while preserving `\\?\` for long paths and device paths.
///
/// # Errors
///
/// Returns [`DomainError::Io`] if canonicalization fails (e.g. file does not exist).
pub fn normalize_windows_path(path: &Path) -> Result<PathBuf, DomainError> {
    let canonical = std::fs::canonicalize(path).map_err(|err| DomainError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    Ok(strip_verbatim_prefix_if_short(&canonical))
}

/// Pure UTF-16 normalization helper: removes `\\?\` only for short drive (`X:\`) or complete
/// UNC (`\\?\UNC\server\share...`, ASCII case-insensitive) paths, preserving absoluteness for
/// malformed UNC, `Volume{...}`, and `GLOBALROOT` paths and supporting unpaired UTF-16 surrogates.
#[must_use]
pub fn strip_verbatim_prefix_if_short(path: &Path) -> PathBuf {
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let Some(stripped) = try_strip_verbatim_wide(&wide) else {
        return path.to_path_buf();
    };
    if stripped.len() < MAX_PATH_CHARS {
        PathBuf::from(OsString::from_wide(&stripped))
    } else {
        path.to_path_buf()
    }
}

/// Unconditionally strips valid `\\?\X:\` or `\\?\UNC\server\share` prefixes for path comparison.
#[must_use]
pub(crate) fn strip_verbatim_wide_for_compare(wide: &[u16]) -> Vec<u16> {
    try_strip_verbatim_wide(wide).unwrap_or_else(|| wide.to_vec())
}

fn try_strip_verbatim_wide(wide: &[u16]) -> Option<Vec<u16>> {
    if !starts_with_verbatim_prefix(wide) {
        return None;
    }

    let rest = &wide[4..];
    if is_complete_unc_tail(rest) {
        let mut candidate = Vec::with_capacity(rest.len().saturating_sub(2));
        candidate.push(u16::from(b'\\'));
        candidate.push(u16::from(b'\\'));
        candidate.extend_from_slice(&rest[4..]);
        return Some(candidate);
    }

    if is_drive_prefix(rest) {
        return Some(rest.to_vec());
    }

    None
}

fn starts_with_verbatim_prefix(wide: &[u16]) -> bool {
    wide.len() >= 4
        && wide[0] == u16::from(b'\\')
        && wide[1] == u16::from(b'\\')
        && wide[2] == u16::from(b'?')
        && wide[3] == u16::from(b'\\')
}

fn is_complete_unc_tail(rest: &[u16]) -> bool {
    if !(rest.len() >= 4
        && eq_ascii_ignore_case(rest[0], b'U')
        && eq_ascii_ignore_case(rest[1], b'N')
        && eq_ascii_ignore_case(rest[2], b'C')
        && rest[3] == u16::from(b'\\'))
    {
        return false;
    }

    let after_unc = &rest[4..];
    let Some(sep) = after_unc.iter().position(|&unit| unit == u16::from(b'\\')) else {
        return false;
    };
    let server = &after_unc[..sep];
    let share_and_rest = &after_unc[sep + 1..];
    let share_end = share_and_rest
        .iter()
        .position(|&unit| unit == u16::from(b'\\'))
        .unwrap_or(share_and_rest.len());
    let share = &share_and_rest[..share_end];
    is_valid_unc_wide_segment(server) && is_valid_unc_wide_segment(share)
}

fn is_valid_unc_wide_segment(seg: &[u16]) -> bool {
    if seg.is_empty()
        || seg == [u16::from(b'.')]
        || seg == [u16::from(b'.'), u16::from(b'.')]
        || seg == [u16::from(b'?')]
    {
        return false;
    }
    if matches!(seg.last().copied(), Some(u) if u == u16::from(b' ') || u == u16::from(b'.')) {
        return false;
    }
    !seg.iter().any(|&unit| {
        unit < 0x20
            || u8::try_from(unit)
                .is_ok_and(|ch| matches!(ch, b'<' | b'>' | b'"' | b'|' | b'?' | b'*' | b':' | b'/'))
    })
}

fn is_drive_prefix(rest: &[u16]) -> bool {
    rest.len() >= 3
        && u8::try_from(rest[0]).is_ok_and(|ch| ch.is_ascii_alphabetic())
        && rest[1] == u16::from(b':')
        && rest[2] == u16::from(b'\\')
}

const fn eq_ascii_ignore_case(unit: u16, upper_ascii: u8) -> bool {
    unit == upper_ascii as u16 || unit == (upper_ascii + 32) as u16
}
