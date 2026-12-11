//! Incoming worker event handling, log ring-buffer management, and zero-alloc process filtering.

use injector_app::event::{AppEvent, LogEntry, LogLevel};
use injector_domain::error::DomainError;
use injector_domain::model::process::{Architecture, ProcessId, ProcessInfo};

use crate::app_state::AppState;
use crate::state_types::{ModulesLoadState, TargetSelection, WatchUiState, format_display_path};

const MAX_UI_LOG_ENTRIES: usize = 500;

impl AppState {
    pub(crate) fn apply_event(&mut self, event: AppEvent) {
        match event {
            AppEvent::PrivilegeLevelUpdated(level) => self.privilege = Some(level),
            AppEvent::ProcessesUpdated(list) => self.handle_processes_updated(list),
            AppEvent::DllInspected {
                request_id,
                path,
                metadata,
            } => self.handle_dll_inspected(request_id, &path, metadata),
            AppEvent::ModulesLoaded {
                request_id,
                pid,
                modules,
            } => self.handle_modules_loaded(request_id, pid, modules),
            AppEvent::ModuleEjected(outcome) => {
                if self.selected_target.pid() == Some(outcome.target_pid) {
                    self.request_modules_for(outcome.target_pid);
                }
            }
            AppEvent::WatchStateChanged {
                active,
                target_name,
            } => self.handle_watch_state(active, target_name),
            AppEvent::WatchTriggered { .. } => self.handle_watch_triggered(),
            AppEvent::HistoryUpdated(records) => self.history = records,
            AppEvent::StateChanged(next) => {
                self.operation_state = next;
                if !next.is_busy() {
                    self.injection_dispatch_pending = false;
                }
            }
            AppEvent::InjectionProgress(_) => {}
            AppEvent::InjectionSucceeded(outcome) => self.handle_injection_succeeded(outcome),
            AppEvent::OperationFailed {
                context,
                request_id,
                error,
            } => self.handle_operation_failed(context, request_id, error),
            AppEvent::Log(entry) => self.push_log_entry(entry),
        }
    }

    fn handle_dll_inspected(
        &mut self,
        request_id: u64,
        path: &std::path::Path,
        metadata: injector_domain::model::pe::PeMetadata,
    ) {
        if request_id == self.inspect_generation {
            self.dll_path_text = format_display_path(path);
            self.inspected_pe = Some(metadata);
            self.last_error = None;
        }
    }

    fn handle_watch_state(&mut self, active: bool, target_name: Option<String>) {
        self.watch_state = if active {
            let cfg = self.pending_watch_config.take().unwrap_or_else(|| {
                injector_app::watch::WatchConfig {
                    process_name: target_name.unwrap_or_default(),
                    dll_path: std::path::PathBuf::from(self.dll_path_text.trim()),
                    method: injector_domain::model::injection::InjectionMethod::LoadLibraryW,
                    settle_delay: std::time::Duration::from_millis(self.watch_settle_ms),
                    timeout: self.selected_timeout,
                }
            });
            WatchUiState::Watching(cfg)
        } else {
            self.pending_watch_config = None;
            WatchUiState::Idle
        };
    }

    fn handle_watch_triggered(&mut self) {
        if !self.refresh_in_flight {
            self.refresh_in_flight =
                self.dispatch(injector_app::command::AppCommand::RefreshProcesses);
        }
    }

    fn handle_modules_loaded(
        &mut self,
        request_id: u64,
        pid: ProcessId,
        modules: Vec<injector_domain::model::injection::LoadedModule>,
    ) {
        if request_id == self.modules_generation && self.selected_target.pid() == Some(pid) {
            self.modules_state = ModulesLoadState::Idle;
            self.loaded_modules = modules;
        }
    }

    fn handle_injection_succeeded(
        &mut self,
        outcome: injector_domain::model::injection::InjectionOutcome,
    ) {
        self.injection_dispatch_pending = false;
        let pid = outcome.target_pid;
        self.last_outcome = Some(outcome);
        self.last_error = None;
        if self.selected_target.pid() == Some(pid) {
            self.request_modules_for(pid);
        }
    }

    fn handle_processes_updated(&mut self, list: Vec<ProcessInfo>) {
        self.refresh_in_flight = false;
        self.processes = list;
        if let TargetSelection::Active { pid, creation_time } = self.selected_target {
            let same_instance = self.processes.iter().find(|p| {
                p.pid == pid && (creation_time.is_none() || p.creation_time == creation_time)
            });
            if let Some(found) = same_instance {
                self.selected_target = TargetSelection::Active {
                    pid,
                    creation_time: found.creation_time,
                };
            } else {
                self.selected_target = TargetSelection::Exited { pid, creation_time };
                self.loaded_modules.clear();
                self.modules_state = ModulesLoadState::Idle;
            }
        }
        self.rebuild_filtered_indices();
    }

    pub(crate) fn rebuild_filtered_indices(&mut self) {
        let query = self.filter_query.trim();
        let host = Architecture::host();
        self.filtered_indices.clear();

        for (idx, proc_info) in self.processes.iter().enumerate() {
            if matches_filter(proc_info, query, self.only_compatible_arch, host) {
                self.filtered_indices.push(idx);
            }
        }
    }

    pub(crate) fn push_local_log(&mut self, level: LogLevel, message: impl Into<String>) {
        self.push_log_entry(LogEntry::now(level, None, message));
    }

    fn handle_operation_failed(
        &mut self,
        context: &'static str,
        request_id: Option<u64>,
        error: DomainError,
    ) {
        if context == "inspect_dll" {
            if request_id == Some(self.inspect_generation) {
                self.last_error = Some(error);
            }
            return;
        }
        if context == "list_modules" {
            if request_id == Some(self.modules_generation) {
                self.modules_state = ModulesLoadState::Error(error.to_string());
                self.last_error = Some(error);
            }
            return;
        }
        if context == "refresh_processes" {
            self.refresh_in_flight = false;
        }
        if context == "inject" {
            self.injection_dispatch_pending = false;
        }
        self.last_error = Some(error);
    }

    fn push_log_entry(&mut self, entry: LogEntry) {
        if self.logs.len() >= MAX_UI_LOG_ENTRIES {
            let _ = self.logs.pop_front();
        }
        self.logs.push_back(entry);
        self.log_revision = self.log_revision.wrapping_add(1);
    }
}

fn matches_filter(
    proc_info: &ProcessInfo,
    query: &str,
    only_compatible_arch: bool,
    host: Architecture,
) -> bool {
    if only_compatible_arch
        && !proc_info
            .architecture
            .is_some_and(|arch| host.can_inject_into(arch))
    {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    contains_ascii_ignore_case(&proc_info.name, query) || pid_contains_ascii(proc_info.pid, query)
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|window| {
        window
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn pid_contains_ascii(pid: ProcessId, needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > 10 || !n.iter().all(u8::is_ascii_digit) {
        return false;
    }

    let mut digits = [0_u8; 10];
    let mut start = digits.len();
    let mut value = pid.as_u32();
    loop {
        start -= 1;
        let rem = u8::try_from(value % 10).unwrap_or(0);
        digits[start] = b'0' + rem;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let pid_bytes = &digits[start..];
    n.len() <= pid_bytes.len() && pid_bytes.windows(n.len()).any(|w| w == n)
}
