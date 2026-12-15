//! UI-specific enums, readiness diagnostics, timeout presets, and pure timestamp formatting.

use std::fmt;

use injector_app::event::LogLevel;
use injector_app::watch::WatchConfig;
use injector_domain::error::DomainError;
use injector_domain::model::pe::{PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessId};

pub use crate::state_format::{format_display_path, format_utc_hms};

/// Selectable injection timeout presets in seconds (all within domain bounds 100ms..=60s).
pub const TIMEOUT_PRESET_SECS: &[u64] = &[1, 5, 15, 30, 60];

/// Selectable Watch & Auto-Inject settle delay presets in milliseconds.
pub const WATCH_DELAY_PRESET_MS: &[u64] = &[0, 500, 1500];

/// Lifecycle of the UI Watch & Auto-Inject controller.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum WatchUiState {
    #[default]
    Idle,
    Watching(WatchConfig),
}

/// Lifecycle of read-only PE inspection, decoupled from transactional injection state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum PeInspectState {
    #[default]
    Idle,
    Loading,
    Ready(PeMetadata),
    Failed(DomainError),
}

/// Selection lifecycle for the target process in `AppState`, pinned by `creation_time` and name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum TargetSelection {
    #[default]
    None,
    Active {
        pid: ProcessId,
        creation_time: Option<u64>,
        process_name: String,
    },
    Exited {
        pid: ProcessId,
        creation_time: Option<u64>,
    },
}

impl TargetSelection {
    pub(crate) const fn pid(&self) -> Option<ProcessId> {
        match self {
            Self::None => None,
            Self::Active { pid, .. } | Self::Exited { pid, .. } => Some(*pid),
        }
    }

    pub(crate) const fn is_exited(&self) -> bool {
        matches!(self, Self::Exited { .. })
    }
}

/// Loading state for the target process's remote module list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum ModulesLoadState {
    #[default]
    Idle,
    Loading,
    Error(String),
}

/// Active tab inside the bottom diagnostics panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BottomTab {
    /// Live structured event console.
    #[default]
    Console,
    /// Loaded modules inside the selected target process (with remote Eject).
    Modules,
    /// Chronological history of past injection attempts.
    History,
    /// Process-name Watch & Auto-Inject controller.
    Watch,
}

impl BottomTab {
    /// Zero-based index for `TabBar`.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Console => 0,
            Self::Modules => 1,
            Self::History => 2,
            Self::Watch => 3,
        }
    }

    /// Converts a `TabBar` index into [`BottomTab`].
    #[must_use]
    pub const fn from_index(index: usize) -> Self {
        match index {
            1 => Self::Modules,
            2 => Self::History,
            3 => Self::Watch,
            _ => Self::Console,
        }
    }
}

/// Severity filter for the Event Console tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    /// Display all entries (`INFO`, `OK`, `WARN`, `ERR`).
    #[default]
    All,
    /// Display warnings and errors only.
    WarnAndError,
    /// Display errors only.
    ErrorsOnly,
}

impl LogFilter {
    /// Returns `true` if `level` passes this filter.
    #[must_use]
    pub const fn matches(self, level: LogLevel) -> bool {
        match self {
            Self::All => true,
            Self::WarnAndError => matches!(level, LogLevel::Warn | LogLevel::Error),
            Self::ErrorsOnly => matches!(level, LogLevel::Error),
        }
    }
}

/// Explicit reason why the Inject action is currently disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessReason {
    /// Another inspection or injection operation is currently in progress.
    Busy,
    /// No target process has been selected.
    NoTargetSelected,
    /// Previously selected target process has exited.
    TargetExited,
    /// Target process requires higher privileges (not injectable with current token).
    TargetNotInjectable,
    /// Target process architecture does not match the host injector.
    TargetArchMismatch {
        target: Option<Architecture>,
        host: Architecture,
    },
    /// No payload DLL path has been entered or chosen.
    NoDllPath,
    /// Path was entered or edited but PE inspection has not completed yet.
    PeNotInspected,
    /// Last PE inspection failed; user must fix the path before injecting.
    InspectionFailed,
    /// Inspected binary lacks `IMAGE_FILE_DLL`.
    NotADll,
    /// Inspected DLL architecture does not match the selected target process architecture.
    DllArchMismatch {
        dll: Architecture,
        target: Architecture,
    },
    /// Inspected DLL targets an unsupported non-user-mode subsystem.
    UnsupportedSubsystem(PeSubsystem),
}

impl fmt::Display for ReadinessReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("An operation is currently in progress"),
            Self::NoTargetSelected => f.write_str("Select a target process first"),
            Self::TargetExited => f.write_str("Selected target process has exited"),
            Self::TargetNotInjectable => {
                f.write_str("Target requires higher privileges (try Elevate UAC)")
            }
            Self::TargetArchMismatch { target, host } => match target {
                Some(arch) => write!(
                    f,
                    "Unsupported target architecture: target is {arch}, host is {host}"
                ),
                None => write!(f, "Target architecture is unknown (access restricted)"),
            },
            Self::NoDllPath => f.write_str("Select or drop a payload DLL file"),
            Self::PeNotInspected => f.write_str("Inspect the DLL payload before injecting"),
            Self::InspectionFailed => f.write_str("PE inspection failed for the selected DLL"),
            Self::NotADll => {
                f.write_str("Selected PE binary is not a DLL (IMAGE_FILE_DLL missing)")
            }
            Self::DllArchMismatch { dll, target } => {
                write!(
                    f,
                    "DLL architecture mismatch: DLL is {dll}, target is {target}"
                )
            }
            Self::UnsupportedSubsystem(subsys) => {
                write!(f, "Unsupported PE subsystem for LoadLibraryW: {subsys}")
            }
        }
    }
}

/// Evaluates whether an injection can proceed immediately or why it is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectReadiness {
    /// All UI-side preconditions are satisfied.
    Ready,
    /// Blocked for a specific user-facing reason.
    Blocked(ReadinessReason),
}
