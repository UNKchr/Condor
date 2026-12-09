//! Commands dispatched from UI or CLI controllers to the application worker.

use std::path::PathBuf;

use injector_domain::model::injection::InjectionRequest;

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
    /// Validates and executes a DLL injection request.
    Inject(InjectionRequest),
    /// Requests graceful shutdown of the background worker loop.
    Shutdown,
}
