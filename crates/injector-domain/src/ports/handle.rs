//! Process handle, opener, and remote memory RAII guard ports.

use std::time::Duration;

use crate::error::DomainError;
use crate::model::injection::RemoteThreadOutcome;
use crate::model::process::{Architecture, ProcessAccess, ProcessId};

/// RAII guard representing an allocation in a target process's virtual address space.
///
/// Implementations must release the allocation in `Drop` unless [`RemoteMemory::disarm`]
/// has been called (for example, when a remote thread timed out and may still read the buffer).
pub trait RemoteMemory: Send {
    /// Base virtual address in the target process.
    fn address(&self) -> usize;

    /// Size of the allocation in bytes.
    fn size(&self) -> usize;

    /// Disarms automatic release on drop to avoid a remote Use-After-Free.
    fn disarm(&mut self);

    /// Returns `true` if automatic release on drop is currently armed.
    fn is_armed(&self) -> bool;
}

/// Port representing an open, RAII-managed OS handle to a target process.
pub trait ProcessHandle: Send {
    /// Target process identifier.
    fn pid(&self) -> ProcessId;

    /// Access rights granted when the handle was opened.
    fn granted_access(&self) -> ProcessAccess;

    /// Queries the architecture of the target process.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::AccessDenied`] or [`DomainError::OsError`] if architecture
    /// detection fails.
    fn architecture(&self) -> Result<Architecture, DomainError>;

    /// Returns `true` if the target process has not exited.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if process status cannot be queried.
    fn is_alive(&self) -> Result<bool, DomainError>;

    /// Returns the OS creation timestamp (`FILETIME` 100ns ticks) of this process handle, if known.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::AccessDenied`] or [`DomainError::OsError`] if querying times fails.
    fn creation_time(&self) -> Result<Option<u64>, DomainError> {
        Ok(None)
    }

    /// Allocates readable/writable virtual memory in the target process.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::RemoteAllocationFailed`] if allocation fails or `size == 0`.
    fn allocate_remote(&self, size: usize) -> Result<Box<dyn RemoteMemory>, DomainError>;

    /// Writes `data` into the target process starting at `address`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::RemoteWriteFailed`] if writing fails or is partial.
    fn write_remote(&self, address: usize, data: &[u8]) -> Result<(), DomainError>;

    /// Spawns a remote thread at `start_routine` with `parameter` and waits up to `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::RemoteThreadFailed`] if thread creation fails, or
    /// [`DomainError::OsError`] if waiting or exit-code retrieval fails.
    fn spawn_remote_thread(
        &self,
        start_routine: usize,
        parameter: usize,
        timeout: Duration,
    ) -> Result<RemoteThreadOutcome, DomainError>;
}

/// Port for opening a [`ProcessHandle`] with explicit minimal [`ProcessAccess`] rights.
pub trait ProcessOpener: Send + Sync {
    /// Opens a target process with the specified minimal access rights.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ProcessNotFound`], [`DomainError::AccessDenied`], or
    /// [`DomainError::OsError`].
    fn open(
        &self,
        pid: ProcessId,
        access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError>;
}
