//! Streaming SHA-256 digest computation for inspected PE payloads (zero `unsafe`).

use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use injector_domain::error::DomainError;
use sha2::{Digest, Sha256};

const HASH_CHUNK_BYTES: usize = 16_384;

/// Computes the lowercase hex SHA-256 digest of `file` from offset 0 in streaming 16 KiB chunks.
///
/// # Errors
///
/// Returns [`DomainError::Io`] if seeking or reading the file fails.
pub(crate) fn compute_file_sha256(file: &mut File, path: &Path) -> Result<String, DomainError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|err| io_err(path, &err))?;

    let mut hasher = Sha256::new();
    let mut buf = [0_u8; HASH_CHUNK_BYTES];
    loop {
        let read = file.read(&mut buf).map_err(|err| io_err(path, &err))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn io_err(path: &Path, err: &std::io::Error) -> DomainError {
    DomainError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    }
}
