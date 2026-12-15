//! Injection request, validated request, and outcome models.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::model::pe::PeMetadata;
use crate::model::process::{Architecture, ProcessId};

/// Default timeout for waiting on a remote injection thread.
pub const DEFAULT_INJECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum permitted timeout to prevent spurious failures.
pub const MIN_INJECTION_TIMEOUT: Duration = Duration::from_millis(100);

/// Maximum permitted timeout to prevent indefinite hangs.
pub const MAX_INJECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Supported injection strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InjectionMethod {
    /// Classic `LoadLibraryW` invoked via `CreateRemoteThread`.
    LoadLibraryW,
}

impl fmt::Display for InjectionMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoadLibraryW => f.write_str("LoadLibraryW (CreateRemoteThread)"),
        }
    }
}

/// Raw, unvalidated injection request provided by callers or UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionRequest {
    /// Target process ID.
    pub target_pid: ProcessId,
    /// Optional pinned target creation timestamp (`FILETIME` ticks) to reject recycled PIDs.
    pub expected_creation_time: Option<u64>,
    /// Optional caller-assigned correlation ID echoed in terminal events.
    pub request_id: Option<u64>,
    /// Path to the DLL to inject.
    pub dll_path: PathBuf,
    /// Injection technique to execute.
    pub method: InjectionMethod,
    /// Maximum time to wait for remote loader completion.
    pub timeout: Duration,
}

impl InjectionRequest {
    /// Creates a new request using [`DEFAULT_INJECTION_TIMEOUT`].
    #[must_use]
    pub const fn new(target_pid: ProcessId, dll_path: PathBuf, method: InjectionMethod) -> Self {
        Self {
            target_pid,
            expected_creation_time: None,
            request_id: None,
            dll_path,
            method,
            timeout: DEFAULT_INJECTION_TIMEOUT,
        }
    }
}

/// Fully validated injection request guaranteed to satisfy all domain invariants.
///
/// Can only be constructed via [`crate::validation::validate_injection_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedInjectionRequest {
    target_pid: ProcessId,
    target_creation_time: Option<u64>,
    canonical_dll_path: PathBuf,
    method: InjectionMethod,
    timeout: Duration,
    architecture: Architecture,
    pe_metadata: PeMetadata,
}

impl ValidatedInjectionRequest {
    pub(crate) const fn new_unchecked(
        target_pid: ProcessId,
        target_creation_time: Option<u64>,
        canonical_dll_path: PathBuf,
        method: InjectionMethod,
        timeout: Duration,
        architecture: Architecture,
        pe_metadata: PeMetadata,
    ) -> Self {
        Self {
            target_pid,
            target_creation_time,
            canonical_dll_path,
            method,
            timeout,
            architecture,
            pe_metadata,
        }
    }

    /// Target process ID.
    #[must_use]
    pub const fn target_pid(&self) -> ProcessId {
        self.target_pid
    }

    /// Snapshot process creation time (`FILETIME` ticks), when available, to guard against PID reuse.
    #[must_use]
    pub const fn target_creation_time(&self) -> Option<u64> {
        self.target_creation_time
    }

    /// Validated absolute DLL path.
    #[must_use]
    pub fn canonical_dll_path(&self) -> &Path {
        &self.canonical_dll_path
    }

    /// Selected injection strategy.
    #[must_use]
    pub const fn method(&self) -> InjectionMethod {
        self.method
    }

    /// Bounded timeout for remote thread completion.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Verified common architecture of injector, target process, and DLL.
    #[must_use]
    pub const fn architecture(&self) -> Architecture {
        self.architecture
    }

    /// Verified PE metadata of the payload DLL.
    #[must_use]
    pub const fn pe_metadata(&self) -> &PeMetadata {
        &self.pe_metadata
    }
}

/// Outcome of waiting for a remote execution thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteThreadOutcome {
    /// Remote thread exited cleanly with the given 32-bit exit code.
    Completed { exit_code: u32 },
    /// Remote thread did not terminate before the timeout expired.
    TimedOut,
}

/// Post-injection module verification level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleVerification {
    /// Confirmed via remote module snapshot; carries the full 64-bit module base address.
    Verified { base_address: u64 },
    /// Snapshot was unavailable (e.g. minimal privileges without `VM_READ`),
    /// confirmed via non-zero lower 32 bits of `GetExitCodeThread`.
    ExitCodeOnly { exit_code_low32: u32 },
}

/// Structured result of a successful injection operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionOutcome {
    /// Target process ID.
    pub target_pid: ProcessId,
    /// Canonical path of the injected DLL.
    pub dll_path: PathBuf,
    /// Strategy used.
    pub method: InjectionMethod,
    /// Verification evidence for the loaded module.
    pub verification: ModuleVerification,
    /// Total elapsed wall-clock duration.
    pub elapsed: Duration,
}

pub use crate::model::module::{
    EjectOutcome, EjectVerification, LoadedModule, is_system_critical_module,
};
