//! Read-only query helpers and accessors for [`crate::app_state::AppState`].

use std::collections::VecDeque;

use injector_app::event::LogEntry;
use injector_domain::error::DomainError;
use injector_domain::model::injection::InjectionOutcome;
use injector_domain::model::pe::{PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, PrivilegeLevel, ProcessId, ProcessInfo};
use injector_domain::model::progress::OperationState;

use crate::app_state::AppState;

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

    /// Returns whether the Inject button should be enabled for the current target and DLL.
    #[must_use]
    pub fn can_inject(&self) -> bool {
        if self.injection_dispatch_pending || self.operation_state.is_busy() {
            return false;
        }
        if self.dll_path_text.trim().is_empty() {
            return false;
        }
        let Some(proc_info) = self.selected_process() else {
            return false;
        };
        let host = Architecture::host();
        if !proc_info.accessible || proc_info.architecture != Some(host) {
            return false;
        }
        if let Some(pe) = &self.inspected_pe {
            let valid_subsys = matches!(
                pe.subsystem,
                PeSubsystem::WindowsGui | PeSubsystem::WindowsCui
            );
            if !pe.is_dll || pe.architecture != host || !valid_subsys {
                return false;
            }
        }
        true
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
        self.selected_pid
    }

    #[must_use]
    pub fn selected_process(&self) -> Option<&ProcessInfo> {
        let pid = self.selected_pid?;
        self.processes.iter().find(|proc_info| proc_info.pid == pid)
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
    pub fn log_at(&self, index: usize) -> Option<&LogEntry> {
        self.logs.get(index)
    }

    #[must_use]
    pub const fn log_revision(&self) -> u64 {
        self.log_revision
    }
}
