//! Application-layer orchestration for loaded-module enumeration and remote DLL ejection.

use std::path::Path;
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{EjectOutcome, LoadedModule};
use injector_domain::model::process::ProcessId;
use injector_domain::model::progress::{InjectionStage, OperationState};

use crate::deps::ServiceDependencies;
use crate::event::{AppEvent, LogEntry, LogLevel};
use crate::history::EventHistory;
use crate::pipeline::{format_inspection_summary, run_dll_inspection};

pub(crate) fn handle_refresh_processes(
    deps: &ServiceDependencies,
    history: &mut EventHistory,
    emit: &mut impl FnMut(AppEvent),
) {
    match deps.enumerator.list_processes() {
        Ok(mut processes) => {
            crate::pipeline::sort_processes(&mut processes);
            let count = processes.len();
            tracing::debug!(count, "Refreshed OS process snapshot");
            emit(AppEvent::ProcessesUpdated(processes));
            let entry = LogEntry::now(
                LogLevel::Info,
                None,
                format!("Enumerated {count} running processes"),
            );
            history.push_log(entry.clone());
            emit(AppEvent::Log(entry));
        }
        Err(error) => emit_module_failure("refresh_processes", None, error, history, emit),
    }
}

pub(crate) fn handle_query_privilege(
    deps: &ServiceDependencies,
    history: &mut EventHistory,
    emit: &mut impl FnMut(AppEvent),
) {
    match deps.enumerator.current_privilege_level() {
        Ok(level) => {
            tracing::info!(?level, "Detected injector privilege level");
            emit(AppEvent::PrivilegeLevelUpdated(level));
        }
        Err(error) => emit_module_failure("query_privilege_level", None, error, history, emit),
    }
}

pub(crate) fn handle_list_modules(
    deps: &ServiceDependencies,
    history: &mut EventHistory,
    request_id: u64,
    pid: ProcessId,
    emit: &mut impl FnMut(AppEvent),
) {
    match run_list_modules(deps, pid) {
        Ok(modules) => {
            tracing::debug!(request_id, %pid, count = modules.len(), "Enumerated loaded modules");
            emit(AppEvent::ModulesLoaded {
                request_id,
                pid,
                modules,
            });
        }
        Err(error) => {
            emit_module_failure("list_modules", Some(request_id), error, history, emit);
        }
    }
}

pub(crate) fn handle_eject_module(
    deps: &ServiceDependencies,
    history: &mut EventHistory,
    pid: ProcessId,
    base_address: u64,
    module_name: &str,
    timeout: Duration,
    emit: &mut impl FnMut(AppEvent),
) {
    match run_eject_module(deps, pid, base_address, module_name, timeout) {
        Ok(outcome) => {
            let summary = format_eject_summary(&outcome);
            let level = if outcome.unloaded {
                LogLevel::Success
            } else {
                LogLevel::Warn
            };
            tracing::info!(%pid, module = module_name, unloaded = outcome.unloaded, "{summary}");
            emit(AppEvent::ModuleEjected(outcome));
            let entry = LogEntry::now(level, None, summary);
            history.push_log(entry.clone());
            emit(AppEvent::Log(entry));
        }
        Err(error) => {
            emit_module_failure("eject_module", None, error, history, emit);
        }
    }
}

fn run_list_modules(
    deps: &ServiceDependencies,
    pid: ProcessId,
) -> Result<Vec<LoadedModule>, DomainError> {
    if pid.is_system_idle() {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "cannot list modules of System Idle Process (PID 0)",
        });
    }
    deps.module_inspector.list_modules(pid)
}

fn run_eject_module(
    deps: &ServiceDependencies,
    pid: ProcessId,
    base_address: u64,
    module_name: &str,
    timeout: Duration,
) -> Result<EjectOutcome, DomainError> {
    let target = deps
        .enumerator
        .find_by_pid(pid)?
        .ok_or(DomainError::ProcessNotFound { pid })?;
    deps.module_ejector.eject(
        deps.opener.as_ref(),
        pid,
        base_address,
        module_name,
        target.creation_time,
        timeout,
    )
}

fn emit_module_failure(
    context: &'static str,
    request_id: Option<u64>,
    error: DomainError,
    history: &mut EventHistory,
    emit: &mut impl FnMut(AppEvent),
) {
    tracing::error!(context, ?request_id, error = %error, "Module operation failed");
    let message = format!("[{context}] {error}");
    emit(AppEvent::OperationFailed {
        context,
        request_id,
        error,
    });
    let entry = LogEntry::now(LogLevel::Error, Some(InjectionStage::Failed), message);
    history.push_log(entry.clone());
    emit(AppEvent::Log(entry));
}

/// Inspects PE headers/imports/hash for `path`, managing the `Inspecting` workflow state.
pub(crate) fn handle_inspect_dll(
    deps: &ServiceDependencies,
    state: &mut OperationState,
    history: &mut EventHistory,
    request_id: u64,
    path: &Path,
    emit: &mut impl FnMut(AppEvent),
) {
    if let Err(err) = transition_state(state, OperationState::Inspecting, emit) {
        emit_module_failure("inspect_dll", Some(request_id), err, history, emit);
        return;
    }
    match run_dll_inspection(deps, path) {
        Ok((canonical, metadata)) => {
            let msg = format_inspection_summary(&canonical, &metadata);
            tracing::info!(request_id, path = %canonical.display(), "{msg}");
            emit(AppEvent::DllInspected {
                request_id,
                path: canonical,
                metadata,
            });
            let entry = LogEntry::now(LogLevel::Info, None, msg);
            history.push_log(entry.clone());
            emit(AppEvent::Log(entry));
            let _ = transition_state(state, OperationState::Idle, emit);
        }
        Err(error) => {
            let _ = transition_state(state, OperationState::Failed, emit);
            emit_module_failure("inspect_dll", Some(request_id), error, history, emit);
        }
    }
}

fn transition_state(
    state: &mut OperationState,
    next: OperationState,
    emit: &mut impl FnMut(AppEvent),
) -> Result<(), DomainError> {
    let updated = state.transition_to(next)?;
    *state = updated;
    emit(AppEvent::StateChanged(updated));
    Ok(())
}

fn format_eject_summary(outcome: &EjectOutcome) -> String {
    if outcome.unloaded {
        format!(
            "Ejected '{}' ({:#018x}) from PID {} ({}ms)",
            outcome.module_name,
            outcome.base_address,
            outcome.target_pid,
            outcome.elapsed.as_millis()
        )
    } else {
        format!(
            "FreeLibrary succeeded for '{}' ({:#018x}) in PID {}, but unload was not confirmed (refcount > 1 or verification unavailable)",
            outcome.module_name, outcome.base_address, outcome.target_pid
        )
    }
}
