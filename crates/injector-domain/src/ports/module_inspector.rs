//! Remote loaded-module inspection and ejection (`FreeLibrary`) ports.

use std::path::Path;
use std::time::Duration;

use crate::error::DomainError;
use crate::model::injection::{EjectOutcome, LoadedModule};
use crate::model::process::ProcessId;
use crate::ports::handle::ProcessOpener;

/// Port for inspecting modules loaded inside a target process.
pub trait ModuleInspector: Send + Sync {
    /// Returns the base address of `dll_path` inside `pid` if currently loaded and observable.
    fn find_module_base(&self, pid: ProcessId, dll_path: &Path) -> Option<u64>;

    /// Enumerates loaded modules inside `pid`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::AccessDenied`], [`DomainError::ProcessNotFound`], or
    /// [`DomainError::OsError`] if module enumeration fails.
    fn list_modules(&self, _pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        Ok(Vec::new())
    }
}

/// No-op [`ModuleInspector`] that never queries the host OS (useful for isolated unit tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopModuleInspector;

impl ModuleInspector for NoopModuleInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        None
    }
}

/// Port for unloading a previously loaded DLL from a target process (e.g. via `FreeLibrary`).
pub trait ModuleEjector: Send + Sync {
    /// Attempts to unload the module at `base_address` inside `pid`.
    ///
    /// # Errors
    ///
    /// Returns a typed [`DomainError`] if validation fails, access is denied, the remote call
    /// times out, or `FreeLibrary` returns `FALSE`.
    fn eject(
        &self,
        opener: &dyn ProcessOpener,
        pid: ProcessId,
        base_address: u64,
        module_name: &str,
        expected_creation_time: Option<u64>,
        timeout: Duration,
    ) -> Result<EjectOutcome, DomainError>;
}

/// No-op [`ModuleEjector`] that always reports unsupported (useful for mocks not testing eject).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopModuleEjector;

impl ModuleEjector for NoopModuleEjector {
    fn eject(
        &self,
        _opener: &dyn ProcessOpener,
        pid: ProcessId,
        _base_address: u64,
        _module_name: &str,
        _expected_creation_time: Option<u64>,
        _timeout: Duration,
    ) -> Result<EjectOutcome, DomainError> {
        Err(DomainError::OsError {
            operation: "NoopModuleEjector::eject",
            code: 0,
            message: format!("module ejection is not configured for PID {pid}"),
        })
    }
}
