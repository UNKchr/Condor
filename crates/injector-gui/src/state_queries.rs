//! Read-only query helpers, readiness diagnostics, and accessors for [`crate::app_state::AppState`].

use std::collections::VecDeque;
use std::time::Duration;

use injector_app::event::LogEntry;
use injector_app::history::InjectionRecord;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionOutcome, LoadedModule};
use injector_domain::model::pe::PeMetadata;
use injector_domain::model::process::{Architecture, PrivilegeLevel, ProcessId, ProcessInfo};
use injector_domain::model::progress::OperationState;

use crate::app_state::AppState;
use crate::state_format::{evaluate_pe_inspect_readiness, format_logs_clipboard_text};
use crate::state_types::{
    BottomTab, InjectReadiness, LogFilter, ModulesLoadState, PeInspectState, ReadinessReason,
    TargetSelection, WatchUiState,
};

impl AppState {
    #[must_use]
    pub fn filtered_process_count(&self) -> usize {
        self.filtered_indices.len()
    }

    #[must_use]
    pub fn filtered_process_at(&self, visible_idx: usize) -> Option<&ProcessInfo> {
        self.filtered_indices
            .get(visible_idx)
            .and_then(|&idx| self.processes.get(idx))
    }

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
        if self.in_flight_inject_id.is_some() || self.operation_state.is_busy() {
            return InjectReadiness::Blocked(ReadinessReason::Busy);
        }
        let Some(proc_info) = self.selected_process() else {
            return InjectReadiness::Blocked(if self.selected_target.is_exited() {
                ReadinessReason::TargetExited
            } else {
                ReadinessReason::NoTargetSelected
            });
        };
        if !proc_info.accessible || !proc_info.injectable {
            return InjectReadiness::Blocked(ReadinessReason::TargetNotInjectable);
        }
        let host = Architecture::host();
        let Some(target_arch) = proc_info.architecture else {
            return InjectReadiness::Blocked(ReadinessReason::TargetArchMismatch {
                target: None,
                host,
            });
        };
        if !host.can_inject_into(target_arch) {
            return InjectReadiness::Blocked(ReadinessReason::TargetArchMismatch {
                target: Some(target_arch),
                host,
            });
        }
        if self.dll_path_text.trim().is_empty() {
            return InjectReadiness::Blocked(ReadinessReason::NoDllPath);
        }
        evaluate_pe_inspect_readiness(&self.pe_inspect_state, target_arch)
    }

    #[must_use]
    pub fn can_inject(&self) -> bool {
        self.inject_readiness() == InjectReadiness::Ready
    }

    #[must_use]
    pub fn format_visible_logs_text(&self) -> String {
        format_logs_clipboard_text(&self.filtered_logs())
    }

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
        let TargetSelection::Active {
            pid,
            creation_time,
            process_name,
        } = &self.selected_target
        else {
            return None;
        };
        self.processes.iter().find(|p| {
            p.pid == *pid
                && p.creation_time == *creation_time
                && (process_name.is_empty() || p.name.eq_ignore_ascii_case(process_name))
        })
    }

    #[must_use]
    pub const fn selected_timeout(&self) -> Duration {
        self.selected_timeout
    }

    #[must_use]
    pub const fn eject_in_flight(&self) -> bool {
        self.eject_in_flight
    }

    #[must_use]
    pub const fn inspected_pe(&self) -> Option<&PeMetadata> {
        match &self.pe_inspect_state {
            PeInspectState::Ready(meta) => Some(meta),
            PeInspectState::Idle | PeInspectState::Loading | PeInspectState::Failed(_) => None,
        }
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
    pub fn modules_error(&self) -> Option<&str> {
        match &self.modules_state {
            ModulesLoadState::Error(msg) => Some(msg.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub fn history(&self) -> &[InjectionRecord] {
        &self.history
    }

    #[must_use]
    pub fn watch_name_draft(&self) -> &str {
        &self.watch_name_draft
    }

    #[must_use]
    pub const fn watch_settle_ms(&self) -> u64 {
        self.watch_settle_ms
    }

    #[must_use]
    pub fn active_watch_target(&self) -> Option<&str> {
        match &self.watch_state {
            WatchUiState::Idle => None,
            WatchUiState::Watching(cfg) => Some(cfg.process_name.as_str()),
        }
    }

    #[must_use]
    pub fn active_watch_dll(&self) -> Option<String> {
        match &self.watch_state {
            WatchUiState::Idle => None,
            WatchUiState::Watching(cfg) => Some(cfg.dll_path.display().to_string()),
        }
    }
}
