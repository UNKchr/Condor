//! Low-level Windows path prefix, UNC, ADS, and reserved-device helpers (zero `unsafe`).

pub(super) fn strip_leading_prefix(raw: &str) -> &str {
    let without_verbatim = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(raw);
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
    let body = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(raw);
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

pub(super) fn has_server_and_share(unc_tail: &str) -> bool {
    let mut parts = unc_tail.split(['\\', '/']);
    let server = parts.next().unwrap_or("");
    let share = parts.next().unwrap_or("");
    !server.is_empty() && !share.is_empty()
}

pub(super) fn is_reserved_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
