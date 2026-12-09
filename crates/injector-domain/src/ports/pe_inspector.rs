//! PE binary inspection port.

use std::path::Path;

use crate::error::DomainError;
use crate::model::pe::PeMetadata;

/// Port for inspecting Portable Executable (PE) binaries on disk.
pub trait PeInspector: Send + Sync {
    /// Reads and validates PE headers at `path`, returning structured [`PeMetadata`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Io`] if the file cannot be read, or
    /// [`DomainError::PeValidation`] if the binary is malformed or truncated.
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError>;
}
