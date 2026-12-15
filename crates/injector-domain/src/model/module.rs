//! Loaded module inspection, remote ejection outcome, and critical-module protection rules.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::model::process::ProcessId;

/// Snapshot metadata for a single DLL/EXE module mapped inside a target process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedModule {
    /// File name of the module (e.g. `kernel32.dll`).
    pub name: String,
    /// Full filesystem path of the module.
    pub path: PathBuf,
    /// 64-bit base virtual address in the target process.
    pub base_address: u64,
    /// Mapped image size in bytes (`MODULEINFO::SizeOfImage`).
    pub image_size: u32,
    /// Whether ejecting this module is blocked to protect critical OS/process stability.
    pub is_system_critical: bool,
}

/// Tri-state post-ejection verification result distinguishing confirmed unload from read failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EjectVerification {
    /// Target module list was queried and confirmed `base_address` is no longer mapped.
    Unloaded,
    /// Target module list was queried and `base_address` is still mapped (e.g. refcount > 1).
    StillLoaded,
    /// `FreeLibrary` returned non-zero, but post-eject module enumeration failed or was unavailable.
    Unverified,
}

/// Result of attempting to eject (unload) a loaded DLL via remote `FreeLibrary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EjectOutcome {
    /// Target process ID.
    pub target_pid: ProcessId,
    /// Module base address passed to `FreeLibrary`.
    pub base_address: u64,
    /// Module file name.
    pub module_name: String,
    /// `true` ONLY when post-eject inspection confirmed the module is no longer mapped; `false`
    /// if the module remains mapped (`refcount > 1`) or verification was unavailable.
    pub unloaded: bool,
    /// Total elapsed wall-clock duration.
    pub elapsed: Duration,
}

/// Returns `true` if `module_name` refers to a core Windows system DLL, executable image, or
/// malformed control-character-bearing module name whose remote unloading must be blocked.
///
/// Normalizes full paths, verbatim prefixes, quotes, trailing slashes, NTFS `:stream` suffixes,
/// whitespace/tabs around segments, trailing dots/spaces (including before `.dll`/`.exe`), and
/// bare stems without `.dll`.
#[must_use]
pub fn is_system_critical_module(module_name: &str) -> bool {
    if module_name
        .bytes()
        .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n'))
    {
        return true;
    }
    let trimmed = module_name
        .trim()
        .trim_matches(['"', '\''])
        .trim()
        .trim_end_matches(['\\', '/'])
        .trim();
    if trimmed.is_empty() {
        return false;
    }
    let last_segment = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    let without_stream = last_segment
        .split(':')
        .next()
        .unwrap_or(last_segment)
        .trim();
    let normalized = without_stream.trim_end_matches(['.', ' ']);
    if normalized.is_empty() {
        return false;
    }
    if Path::new(normalized)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".dll")
        .unwrap_or(&lower)
        .trim_end_matches(['.', ' ']);
    is_critical_windows_stem(stem)
}

fn is_critical_windows_stem(stem: &str) -> bool {
    matches!(
        stem,
        "ntdll"
            | "kernel32"
            | "kernelbase"
            | "user32"
            | "gdi32"
            | "win32u"
            | "ucrtbase"
            | "msvcrt"
            | "advapi32"
            | "rpcrt4"
            | "sechost"
            | "combase"
            | "wow64"
            | "wow64win"
            | "wow64cpu"
            | "wow64base"
            | "wow64con"
    )
}
