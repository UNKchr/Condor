#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use injector_domain::error::DomainError;
use injector_win32::utf16::{decode_utf16_nul, encode_utf16_nul, strip_verbatim_prefix_if_short};

#[test]
fn encodes_and_decodes_utf16_with_nul_terminator() -> Result<(), DomainError> {
    let encoded = encode_utf16_nul(OsStr::new(r"C:\Temp\señal.dll"))?;
    assert_eq!(encoded.last().copied(), Some(0));
    assert_eq!(decode_utf16_nul(&encoded), r"C:\Temp\señal.dll");

    let with_trailing_garbage = [u16::from(b'a'), u16::from(b'b'), 0, u16::from(b'z')];
    assert_eq!(decode_utf16_nul(&with_trailing_garbage), "ab");
    Ok(())
}

#[test]
fn rejects_empty_and_interior_nul_utf16() {
    assert!(matches!(
        encode_utf16_nul(OsStr::new("")),
        Err(DomainError::InvalidDllPath { .. })
    ));

    let bad = OsString::from_wide(&[u16::from(b'a'), 0, u16::from(b'b')]);
    assert!(matches!(
        encode_utf16_nul(&bad),
        Err(DomainError::InvalidDllPath { .. })
    ));
}

#[test]
fn normalizes_verbatim_prefixes_according_to_max_path() {
    assert_eq!(
        strip_verbatim_prefix_if_short(Path::new(r"\\?\C:\Apps\payload.dll")),
        PathBuf::from(r"C:\Apps\payload.dll")
    );
    assert_eq!(
        strip_verbatim_prefix_if_short(Path::new(r"\\?\UNC\fileserver\share\payload.dll")),
        PathBuf::from(r"\\fileserver\share\payload.dll")
    );

    let long_segment = "a".repeat(260);
    let long_verbatim = format!(r"\\?\C:\{long_segment}\payload.dll");
    assert_eq!(
        strip_verbatim_prefix_if_short(Path::new(&long_verbatim)),
        PathBuf::from(&long_verbatim)
    );
}
