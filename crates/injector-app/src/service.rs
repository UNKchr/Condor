//! Application use-case orchestrator coordinating `injector-domain` ports.

use std::path::Path;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionOutcome, InjectionRequest};
use injector_domain::model::progress::{InjectionStage, OperationState};
use injector_domain::validation::validate_preliminary_request;

use crate::command::AppCommand;
pub use crate::deps::{PathResolver, ServiceDependencies, StdPathResolver};
use crate::event::{AppEvent, LogEntry, LogLevel};
use crate::history::EventHistory;
use crate::pipeline::{
    format_inspection_summary, format_outcome_summary, run_dll_inspection, run_injection_pipeline,
    sort_processes,
};

/// Stateful application service executing commands and emitting structured [`AppEvent`]s.
#[derive(Debug)]
pub struct InjectionService {
    deps: ServiceDependencies,
    state: OperationState,
    history: EventHistory,
}

impl InjectionService {
    /// Constructs a new [`InjectionService`] starting in [`OperationState::Idle`].
    #[must_use]
    pub fn new(deps: ServiceDependencies) -> Self {
        Self {
            deps,
            state: OperationState::Idle,
            history: EventHistory::default(),
        }
    }

    /// Returns the current operational state.
    #[must_use]
    pub const fn state(&self) -> OperationState {
        self.state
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
            AppCommand::RefreshProcesses => self.refresh_processes(emit),
            AppCommand::QueryPrivilegeLevel => self.query_privilege_level(emit),
            AppCommand::InspectDll { request_id, path } => {
                self.inspect_dll(request_id, &path, emit);
            }
            AppCommand::Inject(request) => self.execute_injection(&request, emit),
            AppCommand::Shutdown => return false,
        }
        true
    }

    fn refresh_processes(&mut self, emit: &mut impl FnMut(AppEvent)) {
        match self.deps.enumerator.list_processes() {
            Ok(mut processes) => {
                sort_processes(&mut processes);
                let count = processes.len();
                tracing::debug!(count, "Refreshed OS process snapshot");
                emit(AppEvent::ProcessesUpdated(processes));
                self.record_log(
                    LogLevel::Info,
                    None,
                    format!("Enumerated {count} running processes"),
                    emit,
                );
            }
            Err(error) => self.emit_failure("refresh_processes", None, error, emit),
        }
    }

    fn query_privilege_level(&mut self, emit: &mut impl FnMut(AppEvent)) {
        match self.deps.enumerator.current_privilege_level() {
            Ok(level) => {
                tracing::info!(?level, "Detected injector privilege level");
                emit(AppEvent::PrivilegeLevelUpdated(level));
            }
            Err(error) => self.emit_failure("query_privilege_level", None, error, emit),
        }
    }

    fn inspect_dll(&mut self, request_id: u64, path: &Path, emit: &mut impl FnMut(AppEvent)) {
        if let Err(err) = self.transition(OperationState::Inspecting, emit) {
            self.emit_failure("inspect_dll", Some(request_id), err, emit);
            return;
        }
        match run_dll_inspection(&self.deps, path) {
            Ok((canonical, metadata)) => {
                let msg = format_inspection_summary(&canonical, &metadata);
                tracing::info!(request_id, path = %canonical.display(), "{msg}");
                emit(AppEvent::DllInspected {
                    request_id,
                    path: canonical,
                    metadata,
                });
                self.record_log(LogLevel::Info, None, msg, emit);
                let _ = self.transition(OperationState::Idle, emit);
            }
            Err(error) => {
                let _ = self.transition(OperationState::Failed, emit);
                self.emit_failure("inspect_dll", Some(request_id), error, emit);
            }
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
        let pid = request.target_pid;
        let start = OperationState::Injecting {
            pid,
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
        match result {
            Ok(outcome) => match self.transition(OperationState::Succeeded { pid }, emit) {
                Ok(()) => {
                    let summary = format_outcome_summary(&outcome);
                    tracing::info!(pid = %pid, method = %outcome.method, "{summary}");
                    self.history.record_attempt(
                        pid,
                        outcome.dll_path.clone(),
                        outcome.method,
                        true,
                        summary.clone(),
                    );
                    emit(AppEvent::InjectionSucceeded(outcome));
                    self.record_log(
                        LogLevel::Success,
                        Some(InjectionStage::Completed),
                        summary,
                        emit,
                    );
                }
                Err(err) => self.record_failed_injection(request, err, emit),
            },
            Err(error) => self.record_failed_injection(request, error, emit),
        }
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
