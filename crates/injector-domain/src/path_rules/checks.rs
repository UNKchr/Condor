//! Low-level Windows path prefix, UNC, ADS, display formatting, and reserved-device helpers.

use std::path::Path;

const MAX_SHORT_DISPLAY_UTF16_UNITS: usize = 260;

pub(super) fn has_forbidden_device_or_verbatim_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 4 {
        return false;
    }
    let norm = [
        normalize_slash(bytes[0]),
        normalize_slash(bytes[1]),
        normalize_slash(bytes[2]),
        normalize_slash(bytes[3]),
    ];
    if norm == *b"\\\\.\\" || norm == *b"\\??\\" {
        return true;
    }
    norm == *b"\\\\?\\" && !raw.starts_with(r"\\?\")
}

const fn normalize_slash(byte: u8) -> u8 {
    if byte == b'/' { b'\\' } else { byte }
}

pub(super) fn strip_leading_prefix(raw: &str) -> &str {
    let without_verbatim = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let without_unc = strip_ascii_unc_prefix(without_verbatim)
        .or_else(|| without_verbatim.strip_prefix(r"\\"))
        .or_else(|| without_verbatim.strip_prefix("//"))
        .unwrap_or(without_verbatim);
    if is_drive_prefix(without_unc) {
        &without_unc[3..]
    } else if without_unc.len() >= 2
        && without_unc.as_bytes()[0].is_ascii_alphabetic()
        && without_unc.as_bytes()[1] == b':'
    {
        &without_unc[2..]
    } else {
        without_unc
    }
}

pub(super) fn has_alternate_data_stream(raw: &str) -> bool {
    let body = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let after_drive = if body.len() >= 2
        && body.as_bytes()[0].is_ascii_alphabetic()
        && body.as_bytes()[1] == b':'
    {
        &body[2..]
    } else {
        body
    };
    after_drive.contains(':')
}

pub(super) fn is_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub(super) fn is_strict_backslash_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

pub(super) fn strip_ascii_unc_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() >= 4
        && bytes[0].eq_ignore_ascii_case(&b'u')
        && bytes[1].eq_ignore_ascii_case(&b'n')
        && bytes[2].eq_ignore_ascii_case(&b'c')
        && (bytes[3] == b'\\' || bytes[3] == b'/')
    {
        Some(&s[4..])
    } else {
        None
    }
}

pub(super) fn strip_strict_unc_backslash_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() >= 4
        && bytes[0].eq_ignore_ascii_case(&b'u')
        && bytes[1].eq_ignore_ascii_case(&b'n')
        && bytes[2].eq_ignore_ascii_case(&b'c')
        && bytes[3] == b'\\'
    {
        Some(&s[4..])
    } else {
        None
    }
}

pub(super) fn has_server_and_share(unc_tail: &str) -> bool {
    let mut parts = unc_tail.split(['\\', '/']);
    let server = parts.next().unwrap_or("");
    let share = parts.next().unwrap_or("");
    is_valid_unc_segment(server) && is_valid_unc_segment(share)
}

pub(super) fn is_valid_unc_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.ends_with(' ')
        && !seg.ends_with('.')
        && !seg.bytes().any(|b| b < 0x20)
        && !seg
            .chars()
            .any(|ch| matches!(ch, '<' | '>' | '"' | '|' | '?' | '*' | ':' | '/'))
}

/// Formats a Windows filesystem path for UI display by stripping `\\?\` only for short
/// (`< 260` UTF-16 code units) drive (`\\?\X:\...`) or complete valid UNC (`\\?\UNC\server\share...`)
/// paths, while preserving verbatim prefixes for long, `Volume{...}`, `GLOBALROOT`, `PIPE`, or
/// malformed device-like UNC paths.
#[must_use]
pub fn format_display_windows_path(path: &Path) -> String {
    let raw = path.display().to_string();
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return raw;
    };
    if rest.contains('/') {
        return raw;
    }
    if is_strict_backslash_drive_prefix(rest)
        && rest.encode_utf16().count() < MAX_SHORT_DISPLAY_UTF16_UNITS
    {
        return rest.to_owned();
    }
    if let Some(unc_tail) = strip_strict_unc_backslash_prefix(rest)
        && has_server_and_share(unc_tail)
    {
        let candidate = format!(r"\\{unc_tail}");
        if candidate.encode_utf16().count() < MAX_SHORT_DISPLAY_UTF16_UNITS {
            return candidate;
        }
    }
    raw
}

/// Returns `true` if `stem` matches a reserved Windows DOS/console device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `CLOCK$`, `CONIN$`, `CONOUT$`, `COM0..9`, `LPT0..9`, and
/// superscript `COM¹..³` / `LPT¹..³` recognized by `RtlIsDosDeviceName_U`).
#[must_use]
pub fn is_reserved_device_name(stem: &str) -> bool {
    let upper = stem.trim_end_matches(' ').to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CLOCK$"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}
