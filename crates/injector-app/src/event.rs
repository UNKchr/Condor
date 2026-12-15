//! Structured events and log entries emitted by the application layer.

use std::fmt;
use std::path::PathBuf;
use std::time::SystemTime;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{EjectOutcome, InjectionOutcome, LoadedModule};
use injector_domain::model::pe::PeMetadata;
use injector_domain::model::process::{PrivilegeLevel, ProcessId, ProcessInfo};
use injector_domain::model::progress::{InjectionEvent, InjectionStage, OperationState};

use crate::history::InjectionRecord;

/// Severity classification for UI event console entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// Routine operational update.
    Info,
    /// Successful milestone or completion.
    Success,
    /// Non-fatal operational warning.
    Warn,
    /// Recoverable error or rejected operation.
    Error,
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Info => "INFO",
            Self::Success => "OK",
            Self::Warn => "WARN",
            Self::Error => "ERR",
        };
        f.write_str(label)
    }
}

/// Structured console log entry stored in [`crate::history::EventHistory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Wall-clock timestamp when the entry was recorded.
    pub timestamp: SystemTime,
    /// Severity level.
    pub level: LogLevel,
    /// Optional injection pipeline stage associated with this log.
    pub stage: Option<InjectionStage>,
    /// Human-readable message.
    pub message: String,
}

impl LogEntry {
    /// Creates a timestamped [`LogEntry`].
    #[must_use]
    pub fn now(level: LogLevel, stage: Option<InjectionStage>, message: impl Into<String>) -> Self {
        Self {
            timestamp: SystemTime::now(),
            level,
            stage,
            message: message.into(),
        }
    }
}

/// Events pushed from the application worker to UI/subscribers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    /// Updated privilege level of the running injector.
    PrivilegeLevelUpdated(PrivilegeLevel),
    /// Refreshed process list snapshot (sorted deterministically by name, then PID).
    ProcessesUpdated(Vec<ProcessInfo>),
    /// Inspected PE metadata for a candidate DLL file.
    DllInspected {
        /// Correlation ID copied from [`crate::command::AppCommand::InspectDll`].
        request_id: u64,
        /// Canonicalized or normalized file path.
        path: PathBuf,
        /// Parsed PE32/PE32+ metadata.
        metadata: PeMetadata,
    },
    /// Loaded modules snapshot for a target process.
    ModulesLoaded {
        /// Correlation ID copied from [`crate::command::AppCommand::ListModules`].
        request_id: u64,
        /// Target process ID.
        pid: ProcessId,
        /// Sorted list of loaded modules.
        modules: Vec<LoadedModule>,
    },
    /// Remote DLL ejection (`FreeLibrary`) completed.
    ModuleEjected(EjectOutcome),
    /// Watch & Auto-Inject session started or stopped.
    WatchStateChanged {
        /// Whether watch polling is currently active.
        active: bool,
        /// Target process name being watched, if active.
        target_name: Option<String>,
    },
    /// Watch & Auto-Inject detected a matching target process and is triggering injection.
    WatchTriggered {
        /// Newly detected process ID.
        pid: ProcessId,
        /// Matched executable name.
        process_name: String,
    },
    /// Synchronized snapshot of recorded injection attempts (chronological).
    HistoryUpdated(Vec<InjectionRecord>),
    /// Workflow state machine transitioned to a new state.
    StateChanged(OperationState),
    /// Fine-grained injection stage event.
    InjectionProgress(InjectionEvent),
    /// Injection completed successfully with module verification details.
    InjectionSucceeded {
        /// Correlation ID copied from [`injector_domain::model::injection::InjectionRequest::request_id`].
        request_id: Option<u64>,
        /// Verified injection outcome.
        outcome: InjectionOutcome,
    },
    /// An operation failed cleanly with a typed domain error.
    OperationFailed {
        /// Short name of the failed operation (e.g. `"inspect_dll"`, `"inject"`).
        context: &'static str,
        /// Correlation ID when the failure belongs to a tracked request.
        request_id: Option<u64>,
        /// Typed error reason.
        error: DomainError,
    },
    /// Structured log entry for the event console.
    Log(LogEntry),
}
