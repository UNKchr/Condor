//! Read-only query helpers, readiness diagnostics, and accessors for [`crate::app_state::AppState`].

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::time::Duration;

use injector_app::event::LogEntry;
use injector_app::history::InjectionRecord;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionOutcome, LoadedModule};
use injector_domain::model::pe::{PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, PrivilegeLevel, ProcessId, ProcessInfo};
use injector_domain::model::progress::OperationState;

use crate::app_state::AppState;
use crate::state_types::{
    BottomTab, InjectReadiness, LogFilter, ModulesLoadState, ReadinessReason, format_utc_hms,
};

impl AppState {
    /// Returns the number of processes matching the active filter and architecture toggle.
    #[must_use]
    pub fn filtered_process_count(&self) -> usize {
        self.filtered_indices.len()
    }

    /// Returns the process at `visible_idx` inside the cached filtered list.
    #[must_use]
    pub fn filtered_process_at(&self, visible_idx: usize) -> Option<&ProcessInfo> {
        self.filtered_indices
            .get(visible_idx)
            .and_then(|&idx| self.processes.get(idx))
    }

    /// Returns filtered process entries matching the current search query and arch toggle.
    #[must_use]
    pub fn filtered_processes(&self) -> Vec<&ProcessInfo> {
        self.filtered_indices
            .iter()
            .filter_map(|&idx| self.processes.get(idx))
            .collect()
    }

    /// Evaluates exact injection readiness or the specific reason it is currently blocked.
    #[must_use]
    pub fn inject_readiness(&self) -> InjectReadiness {
        if self.injection_dispatch_pending || self.operation_state.is_busy() {
            return InjectReadiness::Blocked(ReadinessReason::Busy);
        }
        let Some(proc_info) = self.selected_process() else {
            return InjectReadiness::Blocked(if self.selected_target.is_exited() {
                ReadinessReason::TargetExited
            } else {
                ReadinessReason::NoTargetSelected
            });
        };
        let host = Architecture::host();
        if !proc_info.accessible || !proc_info.injectable {
            return InjectReadiness::Blocked(ReadinessReason::TargetNotInjectable);
        }
        if proc_info.architecture != Some(host) {
            return InjectReadiness::Blocked(ReadinessReason::TargetArchMismatch {
                target: proc_info.architecture,
                host,
            });
        }
        if self.dll_path_text.trim().is_empty() {
            return InjectReadiness::Blocked(ReadinessReason::NoDllPath);
        }
        if let Some(pe) = &self.inspected_pe {
            if !pe.is_dll {
                return InjectReadiness::Blocked(ReadinessReason::NotADll);
            }
            if pe.architecture != host {
                return InjectReadiness::Blocked(ReadinessReason::DllArchMismatch {
                    dll: pe.architecture,
                    host,
                });
            }
            if !matches!(
                pe.subsystem,
                PeSubsystem::WindowsGui | PeSubsystem::WindowsCui
            ) {
                return InjectReadiness::Blocked(ReadinessReason::UnsupportedSubsystem(
                    pe.subsystem,
                ));
            }
        }
        InjectReadiness::Ready
    }

    /// Returns whether the Inject button should be enabled for the current target and DLL.
    #[must_use]
    pub fn can_inject(&self) -> bool {
        self.inject_readiness() == InjectReadiness::Ready
    }

    /// Formats all currently visible (filtered) console logs as plain text for clipboard copy.
    #[must_use]
    pub fn format_visible_logs_text(&self) -> String {
        let mut out = String::new();
        for entry in self.filtered_logs() {
            let ts = format_utc_hms(entry.timestamp);
            let stage = entry.stage.map_or_else(String::new, |s| format!("[{s}] "));
            let _ = writeln!(out, "[{ts}] [{}] {stage}{}", entry.level, entry.message);
        }
        out
    }

    /// Returns log entries matching [`Self::log_filter`].
    #[must_use]
    pub fn filtered_logs(&self) -> Vec<&LogEntry> {
        self.logs
            .iter()
            .filter(|entry| self.log_filter.matches(entry.level))
            .collect()
    }

    #[must_use]
    pub fn dll_path_text(&self) -> &str {
        &self.dll_path_text
    }

    #[must_use]
    pub const fn privilege(&self) -> Option<PrivilegeLevel> {
        self.privilege
    }

    #[must_use]
    pub fn total_process_count(&self) -> usize {
        self.processes.len()
    }

    #[must_use]
    pub const fn only_compatible_arch(&self) -> bool {
        self.only_compatible_arch
    }

    #[must_use]
    pub const fn selected_pid(&self) -> Option<ProcessId> {
        self.selected_target.pid()
    }

    #[must_use]
    pub const fn selected_target_exited(&self) -> bool {
        self.selected_target.is_exited()
    }

    #[must_use]
    pub fn selected_process(&self) -> Option<&ProcessInfo> {
        let pid = self.selected_target.pid()?;
        self.processes.iter().find(|proc_info| proc_info.pid == pid)
    }

    #[must_use]
    pub const fn selected_timeout(&self) -> Duration {
        self.selected_timeout
    }

    #[must_use]
    pub const fn inspected_pe(&self) -> Option<&PeMetadata> {
        self.inspected_pe.as_ref()
    }

    #[must_use]
    pub const fn operation_state(&self) -> OperationState {
        self.operation_state
    }

    #[must_use]
    pub const fn last_outcome(&self) -> Option<&InjectionOutcome> {
        self.last_outcome.as_ref()
    }

    #[must_use]
    pub const fn last_error(&self) -> Option<&DomainError> {
        self.last_error.as_ref()
    }

    #[must_use]
    pub const fn logs(&self) -> &VecDeque<LogEntry> {
        &self.logs
    }

    #[must_use]
    pub fn log_count(&self) -> usize {
        self.logs.len()
    }

    #[must_use]
    pub const fn log_revision(&self) -> u64 {
        self.log_revision
    }

    #[must_use]
    pub const fn log_filter(&self) -> LogFilter {
        self.log_filter
    }

    #[must_use]
    pub const fn active_tab(&self) -> BottomTab {
        self.active_tab
    }

    #[must_use]
    pub fn loaded_modules(&self) -> &[LoadedModule] {
        &self.loaded_modules
    }

    #[must_use]
    pub const fn modules_loading(&self) -> bool {
        matches!(self.modules_state, ModulesLoadState::Loading)
    }

    #[must_use]
    pub fn history(&self) -> &[InjectionRecord] {
        &self.history
    }
}
