//! Secondary UI actions on [`crate::app_state::AppState`]: keyboard navigation, modules,
//! timeout/tab/filter configuration, and local notices.

use std::path::PathBuf;
use std::time::Duration;

use gpui_kit::Context;
use injector_app::command::AppCommand;
use injector_app::event::LogLevel;
use injector_app::watch::{WatchConfig, validate_watch_process_name};
use injector_domain::model::injection::{InjectionMethod, is_system_critical_module};
use injector_domain::model::process::ProcessId;

use crate::app_state::AppState;
use crate::state_types::{BottomTab, LogFilter, ModulesLoadState, WatchUiState};

impl AppState {
    /// Moves selection up (`delta = -1`) or down (`delta = 1`) through the filtered process list.
    pub fn select_adjacent_process(&mut self, delta: isize, cx: &mut Context<Self>) {
        if self.filtered_indices.is_empty() {
            return;
        }
        let current = self.selected_process().map(|p| p.pid).and_then(|pid| {
            self.filtered_indices
                .iter()
                .position(|&idx| self.processes.get(idx).is_some_and(|p| p.pid == pid))
        });
        let len = self.filtered_indices.len();
        let next_pos = match current {
            Some(pos) if delta < 0 => pos.saturating_sub(delta.unsigned_abs()),
            Some(pos) => (pos + delta.unsigned_abs()).min(len - 1),
            None => 0,
        };
        if let Some(proc_info) = self.filtered_process_at(next_pos) {
            let pid = proc_info.pid;
            self.select_process(pid, cx);
        }
    }

    /// Refreshes loaded modules for the currently selected active process.
    pub fn refresh_modules(&mut self, cx: &mut Context<Self>) {
        if let Some(pid) = self.selected_process().map(|p| p.pid) {
            self.request_modules_for(pid);
            cx.notify();
        }
    }

    /// Requests remote `FreeLibrary` unloading of a module from the selected target process.
    pub fn eject_module(&mut self, base_address: u64, module_name: String, cx: &mut Context<Self>) {
        if self.eject_in_flight
            || self.operation_state.is_busy()
            || self.in_flight_inject_id.is_some()
        {
            self.push_local_log(
                LogLevel::Warn,
                "Cannot eject a module while another operation is in progress.",
            );
            cx.notify();
            return;
        }
        let Some(target) = self.selected_process() else {
            self.push_local_log(
                LogLevel::Warn,
                "Cannot eject module: target process is not active.",
            );
            cx.notify();
            return;
        };
        if is_system_critical_module(&module_name) {
            self.push_local_log(
                LogLevel::Warn,
                format!("Blocked ejecting critical system module '{module_name}'."),
            );
            cx.notify();
            return;
        }
        let pid = target.pid;
        self.last_error = None;
        self.eject_in_flight = true;
        if !self.dispatch(AppCommand::EjectModule {
            pid,
            base_address,
            module_name,
            timeout: self.selected_timeout,
        }) {
            self.eject_in_flight = false;
        }
        cx.notify();
    }

    /// Updates the configured remote-thread timeout in seconds (clamped to `1..=60`).
    pub fn set_timeout_secs(&mut self, secs: u64, cx: &mut Context<Self>) {
        self.selected_timeout = Duration::from_secs(secs.clamp(1, 60));
        cx.notify();
    }

    /// Switches the active bottom diagnostics tab.
    pub fn set_active_tab(&mut self, tab: BottomTab, cx: &mut Context<Self>) {
        if self.active_tab == tab {
            return;
        }
        self.active_tab = tab;
        if tab == BottomTab::Modules
            && self.loaded_modules.is_empty()
            && let Some(pid) = self.selected_process().map(|p| p.pid)
        {
            self.request_modules_for(pid);
        }
        cx.notify();
    }

    /// Changes the active Event Console severity filter.
    pub fn set_log_filter(&mut self, filter: LogFilter, cx: &mut Context<Self>) {
        if self.log_filter == filter {
            return;
        }
        self.log_filter = filter;
        cx.notify();
    }

    /// Records a local diagnostic notice in the Event Console.
    pub fn record_local_notice(
        &mut self,
        level: LogLevel,
        message: String,
        cx: &mut Context<Self>,
    ) {
        self.push_local_log(level, message);
        cx.notify();
    }

    /// Updates the Watch & Auto-Inject process name draft.
    pub fn set_watch_name_draft(&mut self, name: String, cx: &mut Context<Self>) {
        if self.watch_name_draft == name {
            return;
        }
        self.watch_name_draft = name;
        cx.notify();
    }

    /// Copies the currently selected process's name into the Watch target field.
    pub fn use_selected_process_for_watch(&mut self, cx: &mut Context<Self>) {
        if let Some(name) = self.selected_process().map(|p| p.name.clone()) {
            self.watch_name_draft = name;
            cx.notify();
        }
    }

    /// Updates the Watch & Auto-Inject settle delay in milliseconds (clamped `0..=10000`).
    pub fn set_watch_settle_ms(&mut self, millis: u64, cx: &mut Context<Self>) {
        if matches!(self.watch_state, WatchUiState::Watching(_)) {
            return;
        }
        self.watch_settle_ms = millis.min(10_000);
        cx.notify();
    }

    /// Starts or stops Watch & Auto-Inject monitoring on the background worker.
    pub fn toggle_watch(&mut self, cx: &mut Context<Self>) {
        if matches!(self.watch_state, WatchUiState::Watching(_)) {
            self.pending_watch_config = None;
            let _ = self.dispatch(AppCommand::StopWatch);
            cx.notify();
            return;
        }
        let dll = self.dll_path_text.trim();
        let target = match validate_watch_process_name(&self.watch_name_draft) {
            Ok((trimmed, _)) if !dll.is_empty() => trimmed,
            Ok(_) => {
                self.push_local_log(
                    LogLevel::Warn,
                    "Watch requires both a target process name and a payload DLL path.",
                );
                cx.notify();
                return;
            }
            Err(err) => {
                self.push_local_log(LogLevel::Warn, format!("Watch blocked: {err}"));
                cx.notify();
                return;
            }
        };
        if let Some(reason) = self.validate_watch_pe_ready() {
            self.push_local_log(LogLevel::Warn, reason);
            cx.notify();
            return;
        }
        let config = WatchConfig {
            process_name: target,
            dll_path: PathBuf::from(dll),
            method: InjectionMethod::LoadLibraryW,
            settle_delay: Duration::from_millis(self.watch_settle_ms),
            timeout: self.selected_timeout,
        };
        self.pending_watch_config = Some(config.clone());
        if !self.dispatch(AppCommand::StartWatch(config)) {
            self.pending_watch_config = None;
        }
        cx.notify();
    }

    pub(crate) fn request_modules_for(&mut self, pid: ProcessId) {
        self.modules_generation = self.modules_generation.wrapping_add(1);
        self.loaded_modules.clear();
        let can_query = self
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .is_some_and(|p| p.accessible);
        if can_query {
            let sent = self.dispatch(AppCommand::ListModules {
                request_id: self.modules_generation,
                pid,
            });
            self.modules_state = if sent {
                ModulesLoadState::Loading
            } else {
                ModulesLoadState::Idle
            };
        } else {
            self.modules_state = ModulesLoadState::Idle;
        }
    }
}
