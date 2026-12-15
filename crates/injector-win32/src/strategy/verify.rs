//! Live target process verification (anti-PID-reuse, arch, liveness) and post-load module checks.

use std::path::Path;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{ModuleVerification, ValidatedInjectionRequest};
use injector_domain::model::process::{ProcessAccess, ProcessId};
use injector_domain::model::progress::{InjectionEvent, InjectionStage};
use injector_domain::ports::handle::ProcessHandle;
use injector_domain::ports::module_inspector::{ModuleInspector, ModuleLookup};
use injector_domain::ports::strategy::ProgressSink;

pub(super) fn verify_live_target(
    handle: &dyn ProcessHandle,
    request: &ValidatedInjectionRequest,
    required_access: ProcessAccess,
) -> Result<(), DomainError> {
    if handle.pid() != request.target_pid() {
        return Err(DomainError::InvalidTargetProcess {
            pid: request.target_pid(),
            reason: "opened process handle PID does not match requested target",
        });
    }
    if !handle.granted_access().contains(required_access) {
        return Err(DomainError::AccessDenied {
            pid: request.target_pid(),
            operation: "LoadLibraryWStrategy::verify_live_target",
        });
    }
    if !handle.is_alive()? {
        return Err(DomainError::ProcessExited {
            pid: request.target_pid(),
        });
    }
    if let (Some(expected_ct), Some(live_ct)) =
        (request.target_creation_time(), handle.creation_time()?)
        && expected_ct != live_ct
    {
        return Err(DomainError::ProcessExited {
            pid: request.target_pid(),
        });
    }

    let live_arch = handle.architecture()?;
    if live_arch != request.architecture() {
        return Err(DomainError::InjectorTargetArchMismatch {
            injector: request.architecture(),
            target: live_arch,
        });
    }
    Ok(())
}

pub(super) fn verify_loaded_module(
    inspector: &dyn ModuleInspector,
    pid: ProcessId,
    dll_path: &Path,
    exit_code: u32,
    sink: &mut dyn ProgressSink,
) -> Result<ModuleVerification, DomainError> {
    match inspector.lookup_module(pid, dll_path) {
        ModuleLookup::Loaded(base_address) => {
            let expected_low32 = u32::try_from(base_address & 0xFFFF_FFFF).unwrap_or(0);
            if exit_code == expected_low32 {
                return Ok(ModuleVerification::Verified { base_address });
            }
        }
        ModuleLookup::Unavailable if is_plausible_hmodule_low32(exit_code) => {
            return Ok(ModuleVerification::ExitCodeOnly {
                exit_code_low32: exit_code,
            });
        }
        ModuleLookup::NotLoaded | ModuleLookup::Unavailable => {}
    }

    sink.emit(InjectionEvent::now(
        InjectionStage::Failed,
        format!("LoadLibraryW failed in PID {pid} (exit code {exit_code:#010x})"),
    ));
    Err(DomainError::RemoteLoadFailed {
        pid,
        dll_path: dll_path.to_path_buf(),
    })
}

/// Validates whether a truncated 32-bit `LoadLibraryW` exit code can plausibly represent a
/// Windows `HMODULE` base address.
///
/// Windows maps PE images at 64 KiB allocation granularity (`0x10000`), so every valid `HMODULE`
/// has `(low32 & 0xFFFF) == 0` (including x64 ASLR bases whose low 32 bits fall in
/// `0xC000_0000..=0xFFFF_0000`), whereas NTSTATUS exception/error codes (`0xC000_0005`,
/// `0xC000_0142`, `0x8000_0003`, etc.) are never 64 KiB aligned.
const fn is_plausible_hmodule_low32(exit_code: u32) -> bool {
    const ALLOCATION_GRANULARITY_MASK: u32 = 0xFFFF;
    exit_code != 0 && (exit_code & ALLOCATION_GRANULARITY_MASK) == 0
}
