//! Domain error taxonomy for Condor.

use std::path::PathBuf;

use thiserror::Error;

use crate::model::pe::PeValidationError;
use crate::model::process::{Architecture, ProcessId};
use crate::model::progress::OperationState;

/// Canonical error type across all domain operations and OS adapters.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// Target process could not be located.
    #[error("process {pid} was not found")]
    ProcessNotFound { pid: ProcessId },

    /// The OS denied access to the target process (e.g. elevated, session 0, or PPL).
    #[error("access denied to process {pid} during {operation}")]
    AccessDenied {
        pid: ProcessId,
        operation: &'static str,
    },

    /// Target process terminated before or during the operation.
    #[error("process {pid} exited before the operation completed")]
    ProcessExited { pid: ProcessId },

    /// Target PID is invalid for injection (e.g. System Idle Process PID 0 or current injector).
    #[error("invalid target process {pid}: {reason}")]
    InvalidTargetProcess {
        pid: ProcessId,
        reason: &'static str,
    },

    /// Target process architecture could not be determined.
    #[error("unable to determine architecture for process {pid}")]
    UnknownTargetArchitecture { pid: ProcessId },

    /// Injector architecture does not match target process architecture.
    #[error("architecture mismatch: injector is {injector}, but target process is {target}")]
    InjectorTargetArchMismatch {
        injector: Architecture,
        target: Architecture,
    },

    /// Target process architecture does not match the payload DLL architecture.
    #[error("architecture mismatch: target process is {target}, but DLL is {dll}")]
    TargetDllArchMismatch {
        target: Architecture,
        dll: Architecture,
    },

    /// Architecture is not supported by the selected strategy.
    #[error("unsupported architecture: {arch}")]
    UnsupportedArchitecture { arch: Architecture },

    /// Payload path failed validation.
    #[error("invalid DLL path '{}': {reason}", path.display())]
    InvalidDllPath { path: PathBuf, reason: String },

    /// Requested timeout is outside safe operational bounds.
    #[error("invalid timeout {timeout_ms}ms: {reason}")]
    InvalidTimeout {
        timeout_ms: u64,
        reason: &'static str,
    },

    /// PE header parsing or validation failed.
    #[error("PE validation failed: {0}")]
    PeValidation(#[from] PeValidationError),

    /// Remote virtual memory allocation failed.
    #[error("failed to allocate {size} bytes in process {pid} (OS error {code:#010x})")]
    RemoteAllocationFailed {
        pid: ProcessId,
        size: usize,
        code: u32,
    },

    /// Writing payload data into target process memory failed.
    #[error("failed to write to {address:#x} in process {pid} (OS error {code:#010x})")]
    RemoteWriteFailed {
        pid: ProcessId,
        address: usize,
        code: u32,
    },

    /// Creating a remote execution thread failed.
    #[error("failed to create remote thread in process {pid} (OS error {code:#010x})")]
    RemoteThreadFailed { pid: ProcessId, code: u32 },

    /// Remote execution thread did not finish within the configured timeout.
    #[error(
        "remote thread in process {pid} timed out after {timeout_ms}ms \
         (remote buffer preserved to avoid UAF: {memory_preserved})"
    )]
    RemoteThreadTimedOut {
        pid: ProcessId,
        timeout_ms: u64,
        memory_preserved: bool,
    },

    /// `LoadLibraryW` returned null or failed to load the DLL in the target process.
    #[error("remote load failed in process {pid} for '{}'", dll_path.display())]
    RemoteLoadFailed { pid: ProcessId, dll_path: PathBuf },

    /// Resolving a required system symbol failed.
    #[error("failed to resolve symbol '{symbol}' in '{module}' (OS error {code:#010x})")]
    SymbolResolutionFailed {
        module: &'static str,
        symbol: &'static str,
        code: u32,
    },

    /// Attempted an invalid state machine transition.
    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidStateTransition {
        from: OperationState,
        to: OperationState,
    },

    /// Generic OS error with structured context.
    #[error("OS error during {operation} (code {code:#010x}): {message}")]
    OsError {
        operation: &'static str,
        code: u32,
        message: String,
    },

    /// Filesystem I/O failure.
    #[error("I/O error for '{}': {message}", path.display())]
    Io { path: PathBuf, message: String },
}
