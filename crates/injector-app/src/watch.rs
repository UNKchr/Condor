//! Non-blocking Watch & Auto-Inject state machine for process-name monitoring.

mod controller;

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest};
use injector_domain::model::process::{ProcessId, ProcessInfo};
use injector_domain::validation::{ValidationContext, validate_raw_path_hygiene, validate_timeout};

use controller::matches_target_name;
pub use controller::validate_watch_process_name;
pub(crate) use controller::{activate_watch, deactivate_watch, poll_watch_trigger};

/// Maximum permitted settle delay before auto-injecting a newly detected target.
pub const MAX_WATCH_SETTLE_DELAY: Duration = Duration::from_secs(10);

const KERNEL_SYSTEM_PID: u32 = 4;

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
    last_poll_error: Option<String>,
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
        let (trimmed, normalized_target) = validate_watch_process_name(&config.process_name)?;
        validate_raw_path_hygiene(&config.dll_path)?;
        validate_timeout(config.timeout)?;
        config.process_name = trimmed;
        config.settle_delay = config.settle_delay.min(MAX_WATCH_SETTLE_DELAY);
        Ok(Self {
            config,
            normalized_target,
            triggered: HashSet::new(),
            pending: None,
            last_poll_error: None,
        })
    }

    /// Returns the display target process name being watched.
    #[must_use]
    pub fn target_name(&self) -> &str {
        &self.config.process_name
    }

    /// Evaluates `processes` at `now`, returning a [`WatchTrigger`] once a new matching,
    /// injectable process instance satisfies `settle_delay`.
    pub fn poll(&mut self, processes: &[ProcessInfo], now: Instant) -> Option<WatchTrigger> {
        self.poll_filtered(processes, now, None)
    }

    /// Evaluates `processes` at `now` while excluding the injector's own PID and incompatible
    /// architectures described by `ctx`.
    pub fn poll_with_context(
        &mut self,
        processes: &[ProcessInfo],
        now: Instant,
        ctx: ValidationContext,
    ) -> Option<WatchTrigger> {
        self.poll_filtered(processes, now, Some(ctx))
    }

    fn poll_filtered(
        &mut self,
        processes: &[ProcessInfo],
        now: Instant,
        ctx: Option<ValidationContext>,
    ) -> Option<WatchTrigger> {
        self.triggered.retain(|&(pid, ct)| {
            processes
                .iter()
                .any(|p| p.pid == pid && p.creation_time == ct)
        });

        if let Some(pending) = self.pending.clone() {
            let same = processes.iter().any(|p| {
                p.pid == pending.pid
                    && p.creation_time == pending.creation_time
                    && is_watch_candidate(p, &self.normalized_target, ctx)
            });
            if !same {
                self.pending = None;
            } else if now >= pending.ready_at {
                self.pending = None;
                self.triggered.insert((pending.pid, pending.creation_time));
                return Some(self.build_trigger(pending.pid, pending.creation_time, pending.name));
            } else {
                return None;
            }
        }
        let matched = processes.iter().find(|p| {
            !self.triggered.contains(&(p.pid, p.creation_time))
                && is_watch_candidate(p, &self.normalized_target, ctx)
        })?;
        if self.config.settle_delay.is_zero() {
            self.triggered.insert((matched.pid, matched.creation_time));
            return Some(self.build_trigger(
                matched.pid,
                matched.creation_time,
                matched.name.clone(),
            ));
        }
        self.pending = Some(PendingMatch {
            pid: matched.pid,
            creation_time: matched.creation_time,
            name: matched.name.clone(),
            ready_at: now + self.config.settle_delay,
        });
        None
    }

    pub(super) fn clear_poll_error(&mut self) {
        self.last_poll_error = None;
    }

    pub(super) fn record_poll_error(&mut self, error_text: &str) -> bool {
        if self.last_poll_error.as_deref() == Some(error_text) {
            return false;
        }
        self.last_poll_error = Some(error_text.to_owned());
        true
    }

    fn build_trigger(
        &self,
        pid: ProcessId,
        creation_time: Option<u64>,
        process_name: String,
    ) -> WatchTrigger {
        WatchTrigger {
            pid,
            process_name,
            request: InjectionRequest {
                target_pid: pid,
                expected_creation_time: creation_time,
                request_id: None,
                dll_path: self.config.dll_path.clone(),
                method: self.config.method,
                timeout: self.config.timeout,
            },
        }
    }
}

fn is_watch_candidate(
    proc_info: &ProcessInfo,
    normalized_target: &str,
    ctx: Option<ValidationContext>,
) -> bool {
    if proc_info.pid.is_system_idle() || proc_info.pid.as_u32() == KERNEL_SYSTEM_PID {
        return false;
    }
    if let Some(c) = ctx
        && (proc_info.pid == c.injector_pid
            || !proc_info
                .architecture
                .is_none_or(|arch| c.injector_arch.can_inject_into(arch)))
    {
        return false;
    }
    !normalized_target.is_empty()
        && proc_info.accessible
        && proc_info.injectable
        && !proc_info.name.trim().is_empty()
        && matches_target_name(&proc_info.name, normalized_target)
}
