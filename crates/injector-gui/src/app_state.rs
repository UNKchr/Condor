//! Reactive GPUI [`Entity`] bridging the UI views with `injector-app`.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;

use gpui_kit::{Context, Task};
use injector_app::command::AppCommand;
use injector_app::event::{LogEntry, LogLevel};
use injector_app::history::InjectionRecord;
use injector_app::service::InjectionService;
use injector_app::watch::WatchConfig;
use injector_app::worker::AppWorkerHandle;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    DEFAULT_INJECTION_TIMEOUT, InjectionMethod, InjectionOutcome, InjectionRequest, LoadedModule,
};
use injector_domain::model::pe::PeMetadata;
use injector_domain::model::process::{PrivilegeLevel, ProcessId, ProcessInfo};
use injector_domain::model::progress::OperationState;

use crate::backend::WorkerBridge;
use crate::state_types::{
    BottomTab, LogFilter, ModulesLoadState, TargetSelection, WatchUiState, format_display_path,
};

/// Root reactive UI state synchronized asynchronously from `injector-app`.
#[derive(Debug)]
pub struct AppState {
    bridge: WorkerBridge,
    _event_loop: Task<()>,
    pub(crate) privilege: Option<PrivilegeLevel>,
    pub(crate) processes: Vec<ProcessInfo>,
    pub(crate) filtered_indices: Vec<usize>,
    pub(crate) filter_query: String,
    pub(crate) only_compatible_arch: bool,
    pub(crate) refresh_in_flight: bool,
    pub(crate) selected_target: TargetSelection,
    pub(crate) dll_path_text: String,
    pub(crate) inspect_generation: u64,
    pub(crate) selected_timeout: Duration,
    pub(crate) injection_dispatch_pending: bool,
    pub(crate) inspected_pe: Option<PeMetadata>,
    pub(crate) operation_state: OperationState,
    pub(crate) last_outcome: Option<InjectionOutcome>,
    pub(crate) last_error: Option<DomainError>,
    pub(crate) logs: VecDeque<LogEntry>,
    pub(crate) log_revision: u64,
    pub(crate) log_filter: LogFilter,
    pub(crate) active_tab: BottomTab,
    pub(crate) loaded_modules: Vec<LoadedModule>,
    pub(crate) modules_generation: u64,
    pub(crate) modules_state: ModulesLoadState,
    pub(crate) history: Vec<InjectionRecord>,
    pub(crate) watch_name_draft: String,
    pub(crate) watch_settle_ms: u64,
    pub(crate) pending_watch_config: Option<WatchConfig>,
    pub(crate) watch_state: WatchUiState,
}

impl AppState {
    /// Creates `AppState` wired to a dedicated OS [`AppWorkerHandle`].
    #[must_use]
    pub fn new(worker: AppWorkerHandle, cx: &mut Context<Self>) -> Self {
        Self::with_bridge(WorkerBridge::from_os_worker(worker), cx)
    }

    /// Creates `AppState` running [`InjectionService`] on GPUI's `background_executor`
    /// for deterministic headless `#[gpui_kit::test]` execution.
    #[must_use]
    pub fn with_executor_service(service: InjectionService, cx: &mut Context<Self>) -> Self {
        let bridge = WorkerBridge::from_service_on_executor(service, cx);
        Self::with_bridge(bridge, cx)
    }

    fn with_bridge(bridge: WorkerBridge, cx: &mut Context<Self>) -> Self {
        let event_loop = Self::spawn_event_loop(&bridge, cx);
        let mut state = Self {
            bridge,
            _event_loop: event_loop,
            privilege: None,
            processes: Vec::new(),
            filtered_indices: Vec::new(),
            filter_query: String::new(),
            only_compatible_arch: false,
            refresh_in_flight: false,
            selected_target: TargetSelection::None,
            dll_path_text: String::new(),
            inspect_generation: 0,
            selected_timeout: DEFAULT_INJECTION_TIMEOUT,
            injection_dispatch_pending: false,
            inspected_pe: None,
            operation_state: OperationState::Idle,
            last_outcome: None,
            last_error: None,
            logs: VecDeque::with_capacity(64),
            log_revision: 0,
            log_filter: LogFilter::All,
            active_tab: BottomTab::Console,
            loaded_modules: Vec::new(),
            modules_generation: 0,
            modules_state: ModulesLoadState::Idle,
            history: Vec::new(),
            watch_name_draft: String::new(),
            watch_settle_ms: 500,
            pending_watch_config: None,
            watch_state: WatchUiState::Idle,
        };
        state.dispatch(AppCommand::QueryPrivilegeLevel);
        state.refresh_in_flight = state.dispatch(AppCommand::RefreshProcesses);
        state
    }

    fn spawn_event_loop(bridge: &WorkerBridge, cx: &mut Context<Self>) -> Task<()> {
        let rx = bridge.subscribe_events();
        cx.spawn(async move |weak_state, cx| {
            while let Ok(event) = rx.recv().await {
                let updated = weak_state.update(cx, |state, cx| {
                    state.apply_event(event);
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        })
    }

    /// Dispatches a fresh process enumeration request to the worker if none is already in flight.
    pub fn refresh_processes(&mut self, cx: &mut Context<Self>) {
        if self.refresh_in_flight {
            return;
        }
        self.refresh_in_flight = self.dispatch(AppCommand::RefreshProcesses);
        cx.notify();
    }

    /// Updates the process search filter query and refreshes the cached filtered index list.
    pub fn set_filter_query(&mut self, query: String, cx: &mut Context<Self>) {
        if self.filter_query == query {
            return;
        }
        self.filter_query = query;
        self.rebuild_filtered_indices();
        cx.notify();
    }

    /// Toggles showing only processes matching the host injector architecture.
    pub fn toggle_compatible_only(&mut self, cx: &mut Context<Self>) {
        self.only_compatible_arch = !self.only_compatible_arch;
        self.rebuild_filtered_indices();
        cx.notify();
    }

    /// Selects a target process by PID and asynchronously loads its modules if accessible.
    pub fn select_process(&mut self, pid: ProcessId, cx: &mut Context<Self>) {
        let creation_time = self
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .and_then(|p| p.creation_time);
        let changed = self.selected_target != TargetSelection::Active { pid, creation_time };
        self.selected_target = TargetSelection::Active { pid, creation_time };
        if changed {
            self.request_modules_for(pid);
        }
        cx.notify();
    }

    /// Synchronizes live text edits from the DLL input, invalidating stale in-flight inspections.
    pub fn update_dll_path_draft(&mut self, draft: String, cx: &mut Context<Self>) {
        if self.dll_path_text == draft {
            return;
        }
        self.inspect_generation = self.inspect_generation.wrapping_add(1);
        self.dll_path_text = draft;
        self.inspected_pe = None;
        self.last_error = None;
        cx.notify();
    }

    /// Updates the candidate DLL path and triggers correlated PE inspection on the worker.
    pub fn set_dll_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.inspect_generation = self.inspect_generation.wrapping_add(1);
        self.dll_path_text = format_display_path(&path);
        self.inspected_pe = None;
        self.last_error = None;
        if !path.as_os_str().is_empty() {
            let request_id = self.inspect_generation;
            let _ = self.dispatch(AppCommand::InspectDll { request_id, path });
        }
        cx.notify();
    }

    /// Triggers DLL injection with the configured timeout if ready and idle.
    pub fn trigger_inject(&mut self, cx: &mut Context<Self>) {
        if self.injection_dispatch_pending || self.operation_state.is_busy() {
            return;
        }
        let Some(pid) = self.selected_target.pid() else {
            self.push_local_log(LogLevel::Warn, "Select a target process before injecting.");
            cx.notify();
            return;
        };
        let trimmed = self.dll_path_text.trim();
        if trimmed.is_empty() {
            self.push_local_log(LogLevel::Warn, "Select a DLL file before injecting.");
            cx.notify();
            return;
        }

        self.last_error = None;
        self.injection_dispatch_pending = true;
        let mut request =
            InjectionRequest::new(pid, PathBuf::from(trimmed), InjectionMethod::LoadLibraryW);
        request.timeout = self.selected_timeout;
        if !self.dispatch(AppCommand::Inject(request)) {
            self.injection_dispatch_pending = false;
        }
        cx.notify();
    }

    /// Clears the UI event console and synchronizes with `InjectionService`'s ring buffer.
    pub fn clear_logs(&mut self, cx: &mut Context<Self>) {
        self.logs.clear();
        self.log_revision = self.log_revision.wrapping_add(1);
        let _ = self.dispatch(AppCommand::ClearLogs);
        cx.notify();
    }

    pub(crate) fn dispatch(&mut self, command: AppCommand) -> bool {
        if let Err(err) = self.bridge.send(command) {
            self.last_error = Some(err.clone());
            self.push_local_log(LogLevel::Error, format!("Worker dispatch failed: {err}"));
            return false;
        }
        true
    }
}
