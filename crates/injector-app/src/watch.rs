//! Non-blocking Watch & Auto-Inject state machine for process-name monitoring.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest};
use injector_domain::model::process::{ProcessId, ProcessInfo};
use injector_domain::model::progress::InjectionStage;
use injector_domain::validation::{validate_raw_path_hygiene, validate_timeout};

use crate::deps::ServiceDependencies;
use crate::event::{AppEvent, LogEntry, LogLevel};
use crate::history::EventHistory;

/// Maximum permitted settle delay before auto-injecting a newly detected target.
pub const MAX_WATCH_SETTLE_DELAY: Duration = Duration::from_secs(10);

/// Configuration for an active Watch & Auto-Inject session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchConfig {
    pub process_name: String,
    pub dll_path: PathBuf,
    pub method: InjectionMethod,
    pub settle_delay: Duration,
    pub timeout: Duration,
}

/// Outcome of a single [`WatchSession::poll`] tick against a fresh process list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchTrigger {
    pub pid: ProcessId,
    pub process_name: String,
    pub request: InjectionRequest,
}

/// Stateful watch session tracking already-handled `(PID, creation_time)` pairs and deadlines.
#[derive(Debug)]
pub struct WatchSession {
    config: WatchConfig,
    normalized_target: String,
    triggered: HashSet<(ProcessId, Option<u64>)>,
    pending: Option<PendingMatch>,
}

#[derive(Debug, Clone)]
struct PendingMatch {
    pid: ProcessId,
    creation_time: Option<u64>,
    name: String,
    ready_at: Instant,
}

impl WatchSession {
    /// Starts a watch session if `config` passes process name, path hygiene, and timeout checks.
    #[must_use]
    pub fn start(config: WatchConfig) -> Option<Self> {
        Self::try_start(config).ok()
    }

    /// Validates `config` and starts a new watch session with typed domain error diagnostics.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidTargetProcess`], [`DomainError::InvalidDllPath`], or
    /// [`DomainError::InvalidTimeout`] if any watch configuration invariant fails.
    pub fn try_start(mut config: WatchConfig) -> Result<Self, DomainError> {
        let trimmed = config.process_name.trim().to_owned();
        if trimmed.is_empty() {
            return Err(DomainError::InvalidTargetProcess {
                pid: ProcessId::from_raw(0),
                reason: "watch target process name must not be empty",
            });
        }
        validate_raw_path_hygiene(&config.dll_path)?;
        validate_timeout(config.timeout)?;
        config.process_name.clone_from(&trimmed);
        config.settle_delay = config.settle_delay.min(MAX_WATCH_SETTLE_DELAY);
        let normalized_target = normalize_process_name(&trimmed);
        Ok(Self {
            config,
            normalized_target,
            triggered: HashSet::new(),
            pending: None,
        })
    }

    /// Returns the display target process name being watched.
    #[must_use]
    pub fn target_name(&self) -> &str {
        &self.config.process_name
    }

    /// Evaluates `processes` at `now`, returning a [`WatchTrigger`] once a new matching,
    /// injectable process instance (verified by PID, name, and `creation_time`) satisfies
    /// `settle_delay`.
    pub fn poll(&mut self, processes: &[ProcessInfo], now: Instant) -> Option<WatchTrigger> {
        self.triggered.retain(|&(pid, ct)| {
            processes
                .iter()
                .any(|p| p.pid == pid && p.creation_time == ct)
        });

        if let Some(pending) = self.pending.clone() {
            let same = processes.iter().any(|p| {
                p.pid == pending.pid
                    && p.creation_time == pending.creation_time
                    && p.accessible
                    && p.injectable
                    && matches_target_name(&p.name, &self.normalized_target)
            });
            if !same {
                self.pending = None;
            } else if now >= pending.ready_at {
                self.pending = None;
                self.triggered.insert((pending.pid, pending.creation_time));
                return Some(self.build_trigger(pending.pid, pending.name));
            } else {
                return None;
            }
        }
        let matched = processes.iter().find(|p| {
            p.accessible
                && p.injectable
                && !self.triggered.contains(&(p.pid, p.creation_time))
                && matches_target_name(&p.name, &self.normalized_target)
        })?;
        if self.config.settle_delay.is_zero() {
            self.triggered.insert((matched.pid, matched.creation_time));
            return Some(self.build_trigger(matched.pid, matched.name.clone()));
        }
        self.pending = Some(PendingMatch {
            pid: matched.pid,
            creation_time: matched.creation_time,
            name: matched.name.clone(),
            ready_at: now + self.config.settle_delay,
        });
        None
    }

    fn build_trigger(&self, pid: ProcessId, process_name: String) -> WatchTrigger {
        WatchTrigger {
            pid,
            process_name,
            request: InjectionRequest {
                target_pid: pid,
                dll_path: self.config.dll_path.clone(),
                method: self.config.method,
                timeout: self.config.timeout,
            },
        }
    }
}

fn normalize_process_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

fn matches_target_name(candidate: &str, normalized_target: &str) -> bool {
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
            let entry = LogEntry::now(LogLevel::Error, Some(InjectionStage::Failed), msg);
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
    let processes = deps.enumerator.list_processes().ok()?;
    let matched = session.poll(&processes, Instant::now())?;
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
