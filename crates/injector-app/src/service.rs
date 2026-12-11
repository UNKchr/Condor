//! Application use-case orchestrator coordinating `injector-domain` ports.

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionOutcome, InjectionRequest};
use injector_domain::model::progress::{InjectionStage, OperationState};
use injector_domain::validation::validate_preliminary_request;

use crate::command::AppCommand;
pub use crate::deps::{PathResolver, ServiceDependencies, StdPathResolver};
use crate::event::{AppEvent, LogEntry, LogLevel};
use crate::history::EventHistory;
use crate::modules::{
    handle_eject_module, handle_inspect_dll, handle_list_modules, handle_query_privilege,
    handle_refresh_processes,
};
use crate::pipeline::{format_outcome_summary, run_injection_pipeline};
use crate::watch::{WatchSession, activate_watch, deactivate_watch, poll_watch_trigger};

/// Stateful application service executing commands and emitting structured [`AppEvent`]s.
#[derive(Debug)]
pub struct InjectionService {
    deps: ServiceDependencies,
    state: OperationState,
    history: EventHistory,
    watch: Option<WatchSession>,
}

impl InjectionService {
    /// Constructs a new [`InjectionService`] starting in [`OperationState::Idle`].
    #[must_use]
    pub fn new(deps: ServiceDependencies) -> Self {
        Self {
            deps,
            state: OperationState::Idle,
            history: EventHistory::default(),
            watch: None,
        }
    }

    /// Returns the current operational state.
    #[must_use]
    pub const fn state(&self) -> OperationState {
        self.state
    }

    /// Returns `true` when Watch & Auto-Inject monitoring is active.
    #[must_use]
    pub const fn is_watching(&self) -> bool {
        self.watch.is_some()
    }

    /// Returns the bounded event and injection history.
    #[must_use]
    pub const fn history(&self) -> &EventHistory {
        &self.history
    }

    /// Dispatches a single [`AppCommand`], invoking `emit` for every resulting [`AppEvent`].
    ///
    /// Returns `false` if [`AppCommand::Shutdown`] was received, `true` otherwise.
    pub fn handle_command(
        &mut self,
        command: AppCommand,
        emit: &mut (impl FnMut(AppEvent) + Send),
    ) -> bool {
        match command {
            AppCommand::RefreshProcesses => {
                handle_refresh_processes(&self.deps, &mut self.history, emit);
            }
            AppCommand::QueryPrivilegeLevel => {
                handle_query_privilege(&self.deps, &mut self.history, emit);
            }
            AppCommand::InspectDll { request_id, path } => handle_inspect_dll(
                &self.deps,
                &mut self.state,
                &mut self.history,
                request_id,
                &path,
                emit,
            ),
            AppCommand::ListModules { request_id, pid } => {
                handle_list_modules(&self.deps, &mut self.history, request_id, pid, emit);
            }
            AppCommand::EjectModule {
                pid,
                base_address,
                module_name,
                timeout,
            } => handle_eject_module(
                &self.deps,
                &mut self.history,
                pid,
                base_address,
                &module_name,
                timeout,
                emit,
            ),
            AppCommand::Inject(req) => self.execute_injection(&req, emit),
            AppCommand::StartWatch(cfg) => {
                activate_watch(&mut self.watch, cfg, &mut self.history, emit);
            }
            AppCommand::StopWatch => deactivate_watch(&mut self.watch, &mut self.history, emit),
            AppCommand::ClearLogs => self.history.clear_logs(),
            AppCommand::Shutdown => {
                self.watch = None;
                return false;
            }
        }
        true
    }

    /// Polls the active Watch & Auto-Inject session once against the live process list.
    pub fn poll_watch(&mut self, emit: &mut (impl FnMut(AppEvent) + Send)) {
        if self.watch.is_none() || self.state.is_busy() {
            return;
        }
        if let Some(req) = poll_watch_trigger(&mut self.watch, &self.deps, &mut self.history, emit)
        {
            self.execute_injection(&req, emit);
        }
    }

    fn execute_injection(
        &mut self,
        request: &InjectionRequest,
        emit: &mut (impl FnMut(AppEvent) + Send),
    ) {
        if let Err(error) = validate_preliminary_request(self.deps.validation_ctx, request) {
            self.record_failed_injection(request, error, emit);
            return;
        }
        let start = OperationState::Injecting {
            pid: request.target_pid,
            stage: InjectionStage::Validating,
        };
        if let Err(error) = self.transition(start, emit) {
            self.record_failed_injection(request, error, emit);
            return;
        }

        let result = run_injection_pipeline(
            &self.deps,
            &mut self.state,
            &mut self.history,
            request,
            emit,
        );
        self.record_injection_outcome(request, result, emit);
    }

    fn record_injection_outcome(
        &mut self,
        request: &InjectionRequest,
        result: Result<InjectionOutcome, DomainError>,
        emit: &mut impl FnMut(AppEvent),
    ) {
        let pid = request.target_pid;
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(error) => {
                self.record_failed_injection(request, error, emit);
                return;
            }
        };
        if let Err(err) = self.transition(OperationState::Succeeded { pid }, emit) {
            self.record_failed_injection(request, err, emit);
            return;
        }
        let summary = format_outcome_summary(&outcome);
        tracing::info!(%pid, method = %outcome.method, "{summary}");
        self.history.record_attempt(
            pid,
            outcome.dll_path.clone(),
            outcome.method,
            true,
            summary.clone(),
        );
        emit(AppEvent::HistoryUpdated(
            self.history.records().iter().cloned().collect(),
        ));
        emit(AppEvent::InjectionSucceeded(outcome));
        self.record_log(
            LogLevel::Success,
            Some(InjectionStage::Completed),
            summary,
            emit,
        );
    }

    fn record_failed_injection(
        &mut self,
        request: &InjectionRequest,
        error: DomainError,
        emit: &mut impl FnMut(AppEvent),
    ) {
        self.history.record_attempt(
            request.target_pid,
            request.dll_path.clone(),
            request.method,
            false,
            error.to_string(),
        );
        emit(AppEvent::HistoryUpdated(
            self.history.records().iter().cloned().collect(),
        ));
        let _ = self.transition(OperationState::Failed, emit);
        self.emit_failure("inject", None, error, emit);
    }

    fn transition(
        &mut self,
        next: OperationState,
        emit: &mut impl FnMut(AppEvent),
    ) -> Result<(), DomainError> {
        let updated = self.state.transition_to(next)?;
        self.state = updated;
        emit(AppEvent::StateChanged(updated));
        Ok(())
    }

    fn emit_failure(
        &mut self,
        context: &'static str,
        request_id: Option<u64>,
        error: DomainError,
        emit: &mut impl FnMut(AppEvent),
    ) {
        tracing::error!(context, ?request_id, error = %error, "Application operation failed");
        let message = format!("[{context}] {error}");
        emit(AppEvent::OperationFailed {
            context,
            request_id,
            error,
        });
        self.record_log(LogLevel::Error, Some(InjectionStage::Failed), message, emit);
    }

    fn record_log(
        &mut self,
        level: LogLevel,
        stage: Option<InjectionStage>,
        message: String,
        emit: &mut impl FnMut(AppEvent),
    ) {
        let entry = LogEntry::now(level, stage, message);
        self.history.push_log(entry.clone());
        emit(AppEvent::Log(entry));
    }
}
