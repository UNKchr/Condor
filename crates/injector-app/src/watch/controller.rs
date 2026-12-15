//! Watch & Auto-Inject service orchestration helpers (activation, deactivation, polling).

use std::time::Instant;

use injector_domain::error::DomainError;
use injector_domain::model::injection::InjectionRequest;
use injector_domain::model::process::ProcessId;

use crate::deps::ServiceDependencies;
use crate::event::{AppEvent, LogEntry, LogLevel};
use crate::history::EventHistory;
use crate::watch::{WatchConfig, WatchSession};

/// Validates and normalizes a Watch target executable name (rejects empty names, bare `".exe"`,
/// path separators, Win32 illegal chars, and ASCII control/NUL characters).
///
/// Returns `(trimmed_display_name, normalized_match_key)`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidTargetProcess`] if `raw` is not a valid process name.
pub fn validate_watch_process_name(raw: &str) -> Result<(String, String), DomainError> {
    if raw.bytes().any(|b| b < 0x20) {
        return Err(DomainError::InvalidTargetProcess {
            pid: ProcessId::from_raw(0),
            reason: "watch target process name contains invalid control characters",
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidTargetProcess {
            pid: ProcessId::from_raw(0),
            reason: "watch target process name must not be empty",
        });
    }
    if trimmed
        .chars()
        .any(|ch| matches!(ch, '\\' | '/' | ':' | '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(DomainError::InvalidTargetProcess {
            pid: ProcessId::from_raw(0),
            reason: "watch target process name must be an executable name, not a path",
        });
    }
    let normalized = normalize_process_name(trimmed);
    if normalized.is_empty()
        || normalized == "."
        || normalized == ".."
        || normalized.ends_with('.')
        || normalized.ends_with(' ')
    {
        return Err(DomainError::InvalidTargetProcess {
            pid: ProcessId::from_raw(0),
            reason: "watch target process name must have a non-empty stem before .exe",
        });
    }
    Ok((trimmed.to_owned(), normalized))
}

pub(super) fn normalize_process_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

pub(super) fn matches_target_name(candidate: &str, normalized_target: &str) -> bool {
    normalize_process_name(candidate) == normalized_target
}

pub(crate) fn activate_watch(
    slot: &mut Option<WatchSession>,
    config: WatchConfig,
    history: &mut EventHistory,
    emit: &mut impl FnMut(AppEvent),
) {
    let session = match WatchSession::try_start(config) {
        Ok(session) => session,
        Err(error) => {
            let msg = format!("[start_watch] {error}");
            emit(AppEvent::OperationFailed {
                context: "start_watch",
                request_id: None,
                error,
            });
            let entry = LogEntry::now(LogLevel::Error, None, msg);
            history.push_log(entry.clone());
            emit(AppEvent::Log(entry));
            return;
        }
    };
    let name = session.target_name().to_owned();
    *slot = Some(session);
    emit(AppEvent::WatchStateChanged {
        active: true,
        target_name: Some(name.clone()),
    });
    push_watch_log(
        history,
        LogLevel::Info,
        format!("Started Watch for '{name}'"),
        emit,
    );
}

pub(crate) fn deactivate_watch(
    slot: &mut Option<WatchSession>,
    history: &mut EventHistory,
    emit: &mut impl FnMut(AppEvent),
) {
    if slot.take().is_some() {
        emit(AppEvent::WatchStateChanged {
            active: false,
            target_name: None,
        });
        push_watch_log(history, LogLevel::Info, String::from("Stopped Watch"), emit);
    }
}

pub(crate) fn poll_watch_trigger(
    slot: &mut Option<WatchSession>,
    deps: &ServiceDependencies,
    history: &mut EventHistory,
    emit: &mut impl FnMut(AppEvent),
) -> Option<InjectionRequest> {
    let session = slot.as_mut()?;
    let processes = match deps.enumerator.list_processes() {
        Ok(list) => {
            session.clear_poll_error();
            list
        }
        Err(err) => {
            let text = err.to_string();
            if session.record_poll_error(&text) {
                tracing::warn!(error = %err, "Watch process enumeration failed");
                push_watch_log(
                    history,
                    LogLevel::Warn,
                    format!("[watch_poll] failed to enumerate processes: {text}"),
                    emit,
                );
            }
            return None;
        }
    };
    let matched = session.poll_with_context(&processes, Instant::now(), deps.validation_ctx)?;
    let msg = format!(
        "Watch detected '{}' (PID {}); triggering auto-injection",
        matched.process_name, matched.pid
    );
    emit(AppEvent::WatchTriggered {
        pid: matched.pid,
        process_name: matched.process_name,
    });
    push_watch_log(history, LogLevel::Info, msg, emit);
    Some(matched.request)
}

fn push_watch_log(
    history: &mut EventHistory,
    level: LogLevel,
    message: String,
    emit: &mut impl FnMut(AppEvent),
) {
    let entry = LogEntry::now(level, None, message);
    history.push_log(entry.clone());
    emit(AppEvent::Log(entry));
}
