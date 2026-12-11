//! Pure formatting and PE readiness check helpers for `injector-gui`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use injector_domain::model::pe::{PeMetadata, PeSubsystem};
use injector_domain::model::process::Architecture;

use crate::state_types::{InjectReadiness, ReadinessReason};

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

/// Formats a filesystem path for clean UI display by stripping `\\?\` on short local paths
/// (`< 260` UTF-16 units) while preserving verbatim prefixes for long paths.
#[must_use]
pub fn format_display_path(path: &Path) -> String {
    let raw = path.display().to_string();
    if let Some(stripped) = raw.strip_prefix(r"\\?\")
        && !stripped.starts_with("UNC\\")
        && stripped.encode_utf16().count() < 260
    {
        return stripped.to_owned();
    }
    raw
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
