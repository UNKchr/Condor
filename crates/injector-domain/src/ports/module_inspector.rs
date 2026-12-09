//! Remote loaded-module inspection port.

use std::path::Path;

use crate::model::process::ProcessId;

/// Port for locating a loaded module's 64-bit base address inside a target process.
pub trait ModuleInspector: Send + Sync {
    /// Returns the base address of `dll_path` inside `pid` if currently loaded and observable.
    fn find_module_base(&self, pid: ProcessId, dll_path: &Path) -> Option<u64>;
}

/// No-op [`ModuleInspector`] that never queries the host OS (useful for isolated unit tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopModuleInspector;

impl ModuleInspector for NoopModuleInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        None
    }
}
