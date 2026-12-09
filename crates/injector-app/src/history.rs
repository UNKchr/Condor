//! Bounded ring-buffer history for structured log entries and past injection runs.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::SystemTime;

use injector_domain::model::injection::InjectionMethod;
use injector_domain::model::process::ProcessId;

use crate::event::LogEntry;

/// Default maximum number of log entries retained in memory.
pub const DEFAULT_MAX_LOG_ENTRIES: usize = 500;

/// Default maximum number of injection records retained in memory.
pub const DEFAULT_MAX_RECORDS: usize = 100;

/// Summary record of a completed or failed injection attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionRecord {
    /// Timestamp when the injection concluded.
    pub timestamp: SystemTime,
    /// Target process ID.
    pub target_pid: ProcessId,
    /// Path to the requested DLL.
    pub dll_path: PathBuf,
    /// Strategy requested.
    pub method: InjectionMethod,
    /// `true` if injection succeeded, `false` otherwise.
    pub succeeded: bool,
    /// Concise outcome or error summary.
    pub summary: String,
}

/// Bounded in-memory ring buffer preventing unbounded growth during long UI sessions.
#[derive(Debug, Clone)]
pub struct EventHistory {
    max_logs: usize,
    max_records: usize,
    logs: VecDeque<LogEntry>,
    records: VecDeque<InjectionRecord>,
}

impl Default for EventHistory {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_LOG_ENTRIES, DEFAULT_MAX_RECORDS)
    }
}

impl EventHistory {
    /// Creates an empty [`EventHistory`] with the specified maximum capacities (minimum 1).
    #[must_use]
    pub fn new(max_logs: usize, max_records: usize) -> Self {
        let cap_logs = max_logs.max(1);
        let cap_records = max_records.max(1);
        Self {
            max_logs: cap_logs,
            max_records: cap_records,
            logs: VecDeque::with_capacity(cap_logs.min(64)),
            records: VecDeque::with_capacity(cap_records.min(32)),
        }
    }

    /// Appends a log entry, evicting the oldest entry if capacity is reached.
    pub fn push_log(&mut self, entry: LogEntry) {
        if self.logs.len() >= self.max_logs {
            let _ = self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }

    /// Appends an injection record, evicting the oldest record if capacity is reached.
    pub fn push_record(&mut self, record: InjectionRecord) {
        if self.records.len() >= self.max_records {
            let _ = self.records.pop_front();
        }
        self.records.push_back(record);
    }

    /// Convenience helper constructing and recording a timestamped [`InjectionRecord`].
    pub fn record_attempt(
        &mut self,
        target_pid: ProcessId,
        dll_path: PathBuf,
        method: InjectionMethod,
        succeeded: bool,
        summary: String,
    ) {
        self.push_record(InjectionRecord {
            timestamp: SystemTime::now(),
            target_pid,
            dll_path,
            method,
            succeeded,
            summary,
        });
    }

    /// Returns retained log entries in chronological order.
    #[must_use]
    pub const fn logs(&self) -> &VecDeque<LogEntry> {
        &self.logs
    }

    /// Returns retained injection records in chronological order.
    #[must_use]
    pub const fn records(&self) -> &VecDeque<InjectionRecord> {
        &self.records
    }

    /// Clears all retained log entries.
    pub fn clear_logs(&mut self) {
        self.logs.clear();
    }
}
