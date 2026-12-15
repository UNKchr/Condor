//! Pure Windows path hygiene rules for DLL validation (zero `unsafe`).

mod checks;

use std::path::{Component, Path};

use crate::error::DomainError;
pub use checks::{format_display_windows_path, is_reserved_device_name};
use checks::{
    has_alternate_data_stream, has_forbidden_device_or_verbatim_prefix, has_server_and_share,
    is_strict_backslash_drive_prefix, strip_leading_prefix, strip_strict_unc_backslash_prefix,
};

/// Maximum length of a Win32/NT `UNICODE_STRING` path in UTF-16 code units excluding the trailing
/// NUL terminator (`32_766 + 1 = 32_767` units = `65_534` bytes `<= u16::MAX`).
pub(crate) const MAX_WIN32_PATH_UTF16_UNITS: usize = 32_766;

/// Validates raw user-supplied or canonical path hygiene without requiring `is_absolute()`.
///
/// Rejects empty strings, paths exceeding 32,766 UTF-16 code units (reserving 1 unit for NUL
/// within `UNICODE_STRING.MaximumLength`), embedded NULs or ASCII control characters
/// (`0x00..=0x1F`), Win32/NT device namespaces (`\\.\`, `\??\`, mixed slashes), non-file verbatim
/// namespaces (`\\?\PIPE\`, `\\?\GLOBALROOT\`, `\\?\NUL`, forward slashes inside `\\?\`), NTFS
/// Alternate Data Streams, Win32 illegal filename characters (`< > " | ? *`), DOS/console reserved
/// names, and path segments ending with trailing spaces or dots.
///
/// # Errors
///
/// Returns [`DomainError::InvalidDllPath`].
pub fn validate_raw_path_hygiene(path: &Path) -> Result<(), DomainError> {
    if path.as_os_str().is_empty() {
        return Err(invalid_path(path, "path is empty"));
    }
    let raw = path.to_string_lossy();
    if raw.encode_utf16().count() > MAX_WIN32_PATH_UTF16_UNITS {
        return Err(invalid_path(
            path,
            "path exceeds Win32 UNICODE_STRING maximum length (32,766 UTF-16 code units before NUL)",
        ));
    }
    if raw.contains('\0') {
        return Err(invalid_path(
            path,
            "path contains an embedded NUL character",
        ));
    }
    if raw.bytes().any(|b| b < 0x20) {
        return Err(invalid_path(
            path,
            "path contains ASCII control characters (0x01..=0x1F)",
        ));
    }
    if has_forbidden_device_or_verbatim_prefix(&raw) {
        return Err(invalid_path(
            path,
            "Win32/NT device or malformed verbatim namespace paths are forbidden",
        ));
    }
    validate_verbatim_namespace(path, &raw)?;
    if has_alternate_data_stream(&raw) {
        return Err(invalid_path(
            path,
            "NTFS Alternate Data Streams are forbidden",
        ));
    }
    validate_segment_names(path, &raw)
}

/// Validates that a canonicalized DLL path is absolute, points to a regular file, contains no
/// `.` / `..` traversal segments, and satisfies all [`validate_raw_path_hygiene`] checks.
///
/// # Errors
///
/// Returns [`DomainError::InvalidDllPath`].
pub fn validate_dll_path(path: &Path) -> Result<(), DomainError> {
    validate_raw_path_hygiene(path)?;
    let raw = path.to_string_lossy();
    if raw.ends_with('\\') || raw.ends_with('/') {
        return Err(invalid_path(
            path,
            "path references a directory, not a file",
        ));
    }
    if !path.is_absolute() {
        return Err(invalid_path(path, "path must be absolute before injection"));
    }
    reject_dot_or_parent_segments(path, &raw)?;
    if path.file_name().is_none() {
        return Err(invalid_path(path, "path does not reference a valid file"));
    }
    Ok(())
}

fn validate_verbatim_namespace(path: &Path, raw: &str) -> Result<(), DomainError> {
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return Ok(());
    };
    if rest.contains('/') {
        return Err(invalid_path(
            path,
            "forward slashes are forbidden inside \\\\?\\ verbatim paths",
        ));
    }
    if is_strict_backslash_drive_prefix(rest) {
        return Ok(());
    }
    if let Some(unc_tail) = strip_strict_unc_backslash_prefix(rest)
        && has_server_and_share(unc_tail)
    {
        return Ok(());
    }
    Err(invalid_path(
        path,
        "verbatim device/pipe/non-file Win32 namespaces are forbidden",
    ))
}

fn reject_dot_or_parent_segments(path: &Path, raw: &str) -> Result<(), DomainError> {
    for component in path.components() {
        if matches!(component, Component::CurDir | Component::ParentDir) {
            return Err(invalid_path(
                path,
                "canonical DLL path must not contain '.' or '..' segments",
            ));
        }
    }
    let body = strip_leading_prefix(raw);
    for segment in body.split(['\\', '/']) {
        if segment == "." || segment == ".." {
            return Err(invalid_path(
                path,
                "canonical DLL path must not contain '.' or '..' segments",
            ));
        }
    }
    Ok(())
}

fn validate_segment_names(path: &Path, raw: &str) -> Result<(), DomainError> {
    let body = strip_leading_prefix(raw);
    for segment in body.split(['\\', '/']) {
        if segment.is_empty() || segment == "." || segment == ".." {
            continue;
        }
        if segment
            .chars()
            .any(|ch| matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(invalid_path(
                path,
                "path segment contains illegal Win32 filename characters (< > \" | ? *)",
            ));
        }
        if segment.ends_with(' ') || segment.ends_with('.') {
            return Err(invalid_path(
                path,
                "path segments must not end with a space or dot",
            ));
        }
        let stem = segment.split('.').next().unwrap_or(segment);
        if is_reserved_device_name(stem) {
            return Err(invalid_path(
                path,
                "reserved DOS or console device names are forbidden",
            ));
        }
    }
    Ok(())
}

fn invalid_path(path: &Path, reason: &str) -> DomainError {
    DomainError::InvalidDllPath {
        path: path.to_path_buf(),
        reason: String::from(reason),
    }
}
