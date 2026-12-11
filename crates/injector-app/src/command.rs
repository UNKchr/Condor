//! Commands dispatched from UI or CLI controllers to the application worker.

use std::path::PathBuf;
use std::time::Duration;

use injector_domain::model::injection::InjectionRequest;
use injector_domain::model::process::ProcessId;

use crate::watch::WatchConfig;

/// Asynchronous command handled by [`crate::service::InjectionService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppCommand {
    /// Captures a fresh snapshot of running OS processes.
    RefreshProcesses,
    /// Queries the current injector process privilege level (`Standard` / `Elevated`).
    QueryPrivilegeLevel,
    /// Inspects PE metadata for a candidate DLL on disk with a caller-assigned correlation ID.
    InspectDll {
        /// Monotonic caller correlation ID echoed back in [`crate::event::AppEvent::DllInspected`]
        /// or [`crate::event::AppEvent::OperationFailed`].
        request_id: u64,
        /// Path to inspect.
        path: PathBuf,
    },
    /// Enumerates loaded modules inside `pid` with a caller-assigned correlation ID.
    ListModules {
        /// Monotonic caller correlation ID echoed back in [`crate::event::AppEvent::ModulesLoaded`].
        request_id: u64,
        /// Target process ID.
        pid: ProcessId,
    },
    /// Attempts to unload (eject) a DLL module from `pid` via remote `FreeLibrary`.
    EjectModule {
        /// Target process ID.
        pid: ProcessId,
        /// 64-bit module base address (`HMODULE`).
        base_address: u64,
        /// Module file name (used for critical-module protection and logging).
        module_name: String,
        /// Maximum time to wait for remote `FreeLibrary` completion.
        timeout: Duration,
    },
    /// Validates and executes a DLL injection request.
    Inject(InjectionRequest),
    /// Starts Watch & Auto-Inject monitoring for a process name.
    StartWatch(WatchConfig),
    /// Stops any active Watch & Auto-Inject session.
    StopWatch,
    /// Clears retained application log history.
    ClearLogs,
    /// Requests graceful shutdown of the background worker loop.
    Shutdown,
}
