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

/// Metadata for a module (DLL or main executable) currently loaded in a target process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedModule {
    /// File name of the module (e.g. `kernel32.dll`).
    pub name: String,
    /// Full filesystem path of the module.
    pub path: PathBuf,
    /// 64-bit base virtual address in the target process.
    pub base_address: u64,
    /// Mapped image size in bytes (`MODULEINFO::SizeOfImage`).
    pub image_size: u32,
    /// Whether ejecting this module is blocked to protect critical OS/process stability.
    pub is_system_critical: bool,
}

/// Result of attempting to eject (unload) a loaded DLL via remote `FreeLibrary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EjectOutcome {
    /// Target process ID.
    pub target_pid: ProcessId,
    /// Module base address passed to `FreeLibrary`.
    pub base_address: u64,
    /// Module file name.
    pub module_name: String,
    /// `true` if the module is no longer mapped in the target; `false` if `FreeLibrary` succeeded
    /// but the module remains loaded (e.g. reference count > 1 or pinned).
    pub unloaded: bool,
    /// Total elapsed wall-clock duration.
    pub elapsed: Duration,
}

/// Returns `true` if `module_name` is a core Windows system DLL or executable image whose
/// remote unloading would crash the target process.
#[must_use]
pub fn is_system_critical_module(module_name: &str) -> bool {
    let trimmed = module_name.trim();
    if Path::new(trimmed)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "ntdll.dll"
            | "kernel32.dll"
            | "kernelbase.dll"
            | "user32.dll"
            | "gdi32.dll"
            | "win32u.dll"
            | "ucrtbase.dll"
            | "msvcrt.dll"
            | "advapi32.dll"
            | "rpcrt4.dll"
            | "sechost.dll"
            | "combase.dll"
    )
}
