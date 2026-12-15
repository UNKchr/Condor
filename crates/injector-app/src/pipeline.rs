//! Injection pipeline execution and progress event bridging.

use std::path::{Path, PathBuf};

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionOutcome, InjectionRequest, ModuleVerification};
use injector_domain::model::pe::PeMetadata;
use injector_domain::model::process::{ProcessId, ProcessInfo};
use injector_domain::model::progress::{InjectionEvent, InjectionStage, OperationState};
use injector_domain::ports::strategy::ProgressSink;
use injector_domain::validation::{
    validate_dll_path, validate_injection_request, validate_preliminary_request,
    validate_raw_path_hygiene,
};

use crate::deps::ServiceDependencies;
use crate::event::{AppEvent, LogEntry, LogLevel};
use crate::history::EventHistory;

pub(crate) fn sort_processes(processes: &mut [ProcessInfo]) {
    processes.sort_by(|lhs, rhs| {
        cmp_ascii_case_insensitive(&lhs.name, &rhs.name).then_with(|| lhs.pid.cmp(&rhs.pid))
    });
}

fn cmp_ascii_case_insensitive(lhs: &str, rhs: &str) -> std::cmp::Ordering {
    lhs.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(rhs.bytes().map(|byte| byte.to_ascii_lowercase()))
}

pub(crate) fn run_dll_inspection(
    deps: &ServiceDependencies,
    path: &Path,
) -> Result<(PathBuf, PeMetadata), DomainError> {
    validate_raw_path_hygiene(path)?;
    let canonical = deps.path_resolver.resolve(path)?;
    validate_dll_path(&canonical)?;
    let metadata = deps.pe_inspector.inspect(&canonical)?;
    Ok((canonical, metadata))
}

pub(crate) fn run_injection_pipeline(
    deps: &ServiceDependencies,
    state: &mut OperationState,
    history: &mut EventHistory,
    request: &InjectionRequest,
    emit: &mut (impl FnMut(AppEvent) + Send),
) -> Result<InjectionOutcome, DomainError> {
    validate_preliminary_request(deps.validation_ctx, request)?;

    let strategy = deps
        .strategies
        .iter()
        .find(|candidate| candidate.method() == request.method)
        .ok_or_else(|| DomainError::OsError {
            operation: "select_strategy",
            code: 0,
            message: format!("no strategy registered for {}", request.method),
        })?;

    let pid = request.target_pid;
    let target_info = deps
        .enumerator
        .find_by_pid(pid)?
        .ok_or(DomainError::ProcessNotFound { pid })?;
    preflight_target_access(deps, request, &target_info)?;

    let canonical_path = deps.path_resolver.resolve(&request.dll_path)?;
    validate_dll_path(&canonical_path)?;
    let pe_meta = deps.pe_inspector.inspect(&canonical_path)?;
    let validated = validate_injection_request(
        deps.validation_ctx,
        request,
        &target_info,
        &pe_meta,
        canonical_path,
    )?;

    let mut bridge = CallbackProgressSink::new(pid, state, history, emit);
    let outcome = strategy.inject(deps.opener.as_ref(), &validated, &mut bridge);
    bridge.finalize(&outcome);
    outcome
}

fn preflight_target_access(
    deps: &ServiceDependencies,
    request: &InjectionRequest,
    target: &ProcessInfo,
) -> Result<(), DomainError> {
    if let Some(expected_ct) = request.expected_creation_time
        && target.creation_time != Some(expected_ct)
    {
        return Err(DomainError::ProcessExited { pid: target.pid });
    }
    if !target.accessible || !target.injectable {
        return Err(DomainError::AccessDenied {
            pid: target.pid,
            operation: "run_injection_pipeline",
        });
    }
    let target_arch = target
        .architecture
        .ok_or(DomainError::UnknownTargetArchitecture { pid: target.pid })?;
    if !deps
        .validation_ctx
        .injector_arch
        .can_inject_into(target_arch)
    {
        return Err(DomainError::InjectorTargetArchMismatch {
            injector: deps.validation_ctx.injector_arch,
            target: target_arch,
        });
    }
    Ok(())
}

pub(crate) fn format_inspection_summary(
    canonical: &std::path::Path,
    metadata: &injector_domain::model::pe::PeMetadata,
) -> String {
    format!(
        "Inspected '{}' ({}, {}, DLL={})",
        canonical.display(),
        metadata.architecture,
        metadata.format,
        metadata.is_dll
    )
}

pub(crate) fn format_outcome_summary(outcome: &InjectionOutcome) -> String {
    let verify_text = match outcome.verification {
        ModuleVerification::Verified { base_address } => {
            format!("verified at {base_address:#018x}")
        }
        ModuleVerification::ExitCodeOnly { exit_code_low32 } => {
            format!("exit code low32={exit_code_low32:#010x}")
        }
    };
    format!(
        "Injected '{}' into PID {} via {} ({verify_text}, {}ms)",
        outcome.dll_path.display(),
        outcome.target_pid,
        outcome.method,
        outcome.elapsed.as_millis()
    )
}

struct CallbackProgressSink<'a, F: FnMut(AppEvent) + Send> {
    pid: ProcessId,
    state: &'a mut OperationState,
    history: &'a mut EventHistory,
    emit: &'a mut F,
    reached_execution: bool,
    deferred_completed: Option<InjectionEvent>,
}

impl<'a, F: FnMut(AppEvent) + Send> CallbackProgressSink<'a, F> {
    const fn new(
        pid: ProcessId,
        state: &'a mut OperationState,
        history: &'a mut EventHistory,
        emit: &'a mut F,
    ) -> Self {
        Self {
            pid,
            state,
            history,
            emit,
            reached_execution: false,
            deferred_completed: None,
        }
    }

    fn advance_state(&mut self, stage: InjectionStage) -> bool {
        let next = OperationState::Injecting {
            pid: self.pid,
            stage,
        };
        if let Ok(updated) = self.state.transition_to(next) {
            *self.state = updated;
            if stage.ordinal() >= InjectionStage::CreatingRemoteThread.ordinal()
                && stage != InjectionStage::Failed
            {
                self.reached_execution = true;
            }
            (self.emit)(AppEvent::StateChanged(updated));
            true
        } else {
            false
        }
    }

    fn finalize(mut self, result: &Result<InjectionOutcome, DomainError>) {
        if result.is_err() {
            // Discard any buffered `Completed` progress event if the strategy returned `Err`.
            return;
        }
        if !self.reached_execution {
            // Strategy returned `Ok` without emitting an execution-phase stage: advance cleanly
            // through `CreatingRemoteThread` so `OperationState::Succeeded` cannot be rejected.
            let _ = self.advance_state(InjectionStage::CreatingRemoteThread);
        }
        if let Some(completed_event) = self.deferred_completed.take() {
            if self.advance_state(InjectionStage::Completed) {
                (self.emit)(AppEvent::InjectionProgress(completed_event));
            }
        } else {
            let _ = self.advance_state(InjectionStage::Completed);
        }
    }
}

impl<F: FnMut(AppEvent) + Send> ProgressSink for CallbackProgressSink<'_, F> {
    fn emit(&mut self, event: InjectionEvent) {
        tracing::info!(
            pid = %self.pid,
            stage = %event.stage,
            message = %event.message,
            "Injection stage"
        );

        let stage = event.stage;
        if stage == InjectionStage::Completed {
            // Hold `Completed` until `strategy.inject()` actually returns `Ok(outcome)`.
            self.deferred_completed = Some(event);
            return;
        }

        if !self.advance_state(stage) {
            tracing::warn!(
                pid = %self.pid,
                stage = %stage,
                "Ignored illegal or regressive injection stage"
            );
            return;
        }
        let message = event.message.clone();
        (self.emit)(AppEvent::InjectionProgress(event));

        if stage != InjectionStage::Failed {
            let entry = LogEntry::now(LogLevel::Info, Some(stage), message);
            self.history.push_log(entry.clone());
            (self.emit)(AppEvent::Log(entry));
        }
    }
}
