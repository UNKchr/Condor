//! UI-specific enums, readiness diagnostics, timeout presets, and pure timestamp formatting.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use injector_app::event::LogLevel;
use injector_domain::model::pe::PeSubsystem;
use injector_domain::model::process::{Architecture, ProcessId};

/// Selectable injection timeout presets in seconds (all within domain bounds 100ms..=60s).
pub const TIMEOUT_PRESET_SECS: &[u64] = &[1, 5, 15, 30, 60];

/// Selection lifecycle for the target process in `AppState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TargetSelection {
    #[default]
    None,
    Active(ProcessId),
    Exited(ProcessId),
}

impl TargetSelection {
    pub(crate) const fn pid(self) -> Option<ProcessId> {
        match self {
            Self::None => None,
            Self::Active(pid) | Self::Exited(pid) => Some(pid),
        }
    }

    pub(crate) const fn is_exited(self) -> bool {
        matches!(self, Self::Exited(_))
    }
}

/// Loading state for the target process's remote module list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ModulesLoadState {
    #[default]
    Idle,
    Loading,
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
}

impl BottomTab {
    /// Zero-based index for `TabBar`.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Console => 0,
            Self::Modules => 1,
            Self::History => 2,
        }
    }

    /// Converts a `TabBar` index into [`BottomTab`].
    #[must_use]
    pub const fn from_index(index: usize) -> Self {
        match index {
            1 => Self::Modules,
            2 => Self::History,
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
    /// Inspected binary lacks `IMAGE_FILE_DLL`.
    NotADll,
    /// Inspected DLL architecture does not match the host injector.
    DllArchMismatch {
        dll: Architecture,
        host: Architecture,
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
                Some(arch) => write!(f, "Architecture mismatch: target is {arch}, host is {host}"),
                None => write!(f, "Target architecture is unknown (access restricted)"),
            },
            Self::NoDllPath => f.write_str("Select or drop a payload DLL file"),
            Self::NotADll => {
                f.write_str("Selected PE binary is not a DLL (IMAGE_FILE_DLL missing)")
            }
            Self::DllArchMismatch { dll, host } => {
                write!(f, "DLL architecture mismatch: DLL is {dll}, host is {host}")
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

/// Formats a [`SystemTime`] as `[HH:MM:SS]` UTC without external datetime dependencies.
#[must_use]
pub fn format_utc_hms(timestamp: SystemTime) -> String {
    let secs = timestamp
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let day_secs = secs % 86_400;
    let hours = day_secs / 3_600;
    let minutes = (day_secs % 3_600) / 60;
    let seconds = day_secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}
