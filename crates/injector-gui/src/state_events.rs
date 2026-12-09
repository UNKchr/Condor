//! Incoming worker event handling, log ring-buffer management, and zero-alloc process filtering.

use injector_app::event::{AppEvent, LogEntry, LogLevel};
use injector_domain::error::DomainError;
use injector_domain::model::process::{Architecture, ProcessId, ProcessInfo};

use crate::app_state::AppState;

const MAX_UI_LOG_ENTRIES: usize = 500;

impl AppState {
    pub(crate) fn apply_event(&mut self, event: AppEvent) {
        match event {
            AppEvent::PrivilegeLevelUpdated(level) => self.privilege = Some(level),
            AppEvent::ProcessesUpdated(list) => {
                self.refresh_in_flight = false;
                self.processes = list;
                self.rebuild_filtered_indices();
            }
            AppEvent::DllInspected {
                request_id,
                path,
                metadata,
            } => {
                if request_id == self.inspect_generation {
                    self.dll_path_text = path.display().to_string();
                    self.inspected_pe = Some(metadata);
                    self.last_error = None;
                }
            }
            AppEvent::StateChanged(next) => {
                self.operation_state = next;
                if !next.is_busy() {
                    self.injection_dispatch_pending = false;
                }
            }
            AppEvent::InjectionProgress(_) => {}
            AppEvent::InjectionSucceeded(outcome) => {
                self.injection_dispatch_pending = false;
                self.last_outcome = Some(outcome);
                self.last_error = None;
            }
            AppEvent::OperationFailed {
                context,
                request_id,
                error,
            } => {
                self.handle_operation_failed(context, request_id, error);
            }
            AppEvent::Log(entry) => self.push_log_entry(entry),
        }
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
    if only_compatible_arch && proc_info.architecture != Some(host) {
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
