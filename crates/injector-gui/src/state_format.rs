//! Pure formatting, process-filter matching, and PE readiness helpers for `injector-gui`.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use injector_app::event::LogEntry;
use injector_domain::model::pe::{PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessId, ProcessInfo};
use injector_domain::validation::format_display_windows_path;

use crate::state_types::{InjectReadiness, PeInspectState, ReadinessReason};

/// Formats a [`SystemTime`] as `[HH:MM:SS]` UTC without external datetime dependencies.
#[must_use]
pub fn format_utc_hms(timestamp: SystemTime) -> String {
    let secs = timestamp
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let day_secs = secs % 86_400;
    let hours = day_secs / 3_600;
    let minutes = (day_secs % 3_600) / 60;
    let seconds = day_secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

/// Formats a filesystem path for clean UI display by stripping `\\?\` only on short local drive
/// or complete valid UNC paths (`< 260` UTF-16 units) while preserving device/volume/long paths.
#[must_use]
pub fn format_display_path(path: &Path) -> String {
    format_display_windows_path(path)
}

/// Returns `true` if `proc_info` matches the active process filter query and compatibility toggle.
#[must_use]
pub(crate) fn matches_process_filter(
    proc_info: &ProcessInfo,
    query: &str,
    only_compatible_arch: bool,
    host: Architecture,
) -> bool {
    if only_compatible_arch
        && !proc_info
            .architecture
            .is_some_and(|arch| host.can_inject_into(arch))
    {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    contains_ignore_case(&proc_info.name, query) || pid_contains_ascii(proc_info.pid, query)
}

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if haystack.is_ascii() && needle.is_ascii() {
        contains_ascii_ignore_case(haystack, needle)
    } else {
        haystack.to_lowercase().contains(&needle.to_lowercase())
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|window| {
        window
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn pid_contains_ascii(pid: ProcessId, needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > 10 || !n.iter().all(u8::is_ascii_digit) {
        return false;
    }

    let mut digits = [0_u8; 10];
    let mut start = digits.len();
    let mut value = pid.as_u32();
    loop {
        start -= 1;
        let rem = u8::try_from(value % 10).unwrap_or(0);
        digits[start] = b'0' + rem;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let pid_bytes = &digits[start..];
    n.len() <= pid_bytes.len() && pid_bytes.windows(n.len()).any(|w| w == n)
}

/// Formats a slice of log entries for clipboard export.
#[must_use]
pub(crate) fn format_logs_clipboard_text(logs: &[&LogEntry]) -> String {
    let mut out = String::new();
    for entry in logs {
        let ts = format_utc_hms(entry.timestamp);
        let stage = entry.stage.map_or_else(String::new, |s| format!("[{s}] "));
        let _ = writeln!(out, "[{ts}] [{}] {stage}{}", entry.level, entry.message);
    }
    out
}

/// Evaluates PE inspection state against the target architecture for UI readiness.
#[must_use]
pub(crate) const fn evaluate_pe_inspect_readiness(
    pe_state: &PeInspectState,
    target_arch: Architecture,
) -> InjectReadiness {
    match pe_state {
        PeInspectState::Ready(pe) => check_pe_readiness(pe, target_arch),
        PeInspectState::Failed(_) => InjectReadiness::Blocked(ReadinessReason::InspectionFailed),
        PeInspectState::Idle | PeInspectState::Loading => {
            InjectReadiness::Blocked(ReadinessReason::PeNotInspected)
        }
    }
}

/// Validates PE metadata against the selected target architecture for UI readiness diagnostics.
#[must_use]
pub(crate) const fn check_pe_readiness(
    pe: &PeMetadata,
    target_arch: Architecture,
) -> InjectReadiness {
    if !pe.is_dll {
        return InjectReadiness::Blocked(ReadinessReason::NotADll);
    }
    if !matches!(
        (pe.architecture, target_arch),
        (Architecture::X86, Architecture::X86)
            | (Architecture::X64, Architecture::X64)
            | (Architecture::Arm64, Architecture::Arm64)
    ) {
        return InjectReadiness::Blocked(ReadinessReason::DllArchMismatch {
            dll: pe.architecture,
            target: target_arch,
        });
    }
    if !matches!(
        pe.subsystem,
        PeSubsystem::WindowsGui | PeSubsystem::WindowsCui
    ) {
        return InjectReadiness::Blocked(ReadinessReason::UnsupportedSubsystem(pe.subsystem));
    }
    InjectReadiness::Ready
}
