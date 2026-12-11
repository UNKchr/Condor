//! Safe remote DLL unloading (`FreeLibrary` via `CreateRemoteThread`) with critical-module guard.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    EjectOutcome, EjectVerification, RemoteThreadOutcome, is_system_critical_module,
};
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId};
use injector_domain::ports::handle::ProcessOpener;
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector};
use injector_domain::validation::validate_timeout;

use crate::strategy::module_check::Win32ModuleInspector;
use crate::strategy::symbol::resolve_free_library_for;

/// Minimal access rights required for remote `FreeLibrary` ejection (no `VM_WRITE` needed).
const EJECT_MINIMAL_ACCESS: ProcessAccess =
    ProcessAccess::QUERY_LIMITED.union(ProcessAccess::CREATE_THREAD);

/// Win32 [`ModuleEjector`] invoking `kernel32!FreeLibrary` in a remote thread.
#[derive(Clone)]
pub struct Win32ModuleEjector {
    module_inspector: Arc<dyn ModuleInspector>,
}

impl Default for Win32ModuleEjector {
    fn default() -> Self {
        Self {
            module_inspector: Arc::new(Win32ModuleInspector),
        }
    }
}

impl fmt::Debug for Win32ModuleEjector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Win32ModuleEjector").finish_non_exhaustive()
    }
}

impl Win32ModuleEjector {
    /// Creates an ejector backed by a custom [`ModuleInspector`] (e.g. for isolated unit tests).
    #[must_use]
    pub fn with_module_inspector(module_inspector: Arc<dyn ModuleInspector>) -> Self {
        Self { module_inspector }
    }
}

impl ModuleEjector for Win32ModuleEjector {
    fn eject(
        &self,
        opener: &dyn ProcessOpener,
        pid: ProcessId,
        base_address: u64,
        module_name: &str,
        expected_creation_time: Option<u64>,
        timeout: Duration,
    ) -> Result<EjectOutcome, DomainError> {
        let started = Instant::now();
        validate_eject_inputs(pid, base_address, module_name, timeout)?;

        let handle = opener.open(pid, EJECT_MINIMAL_ACCESS)?;
        let live_arch =
            verify_live_eject_target(handle.as_ref(), pid, base_address, expected_creation_time)?;
        verify_mapped_ejectable_module(self.module_inspector.as_ref(), pid, base_address)?;

        let free_library_addr = resolve_free_library_for(pid, live_arch)?;
        let param = usize::try_from(base_address).map_err(|_| DomainError::OsError {
            operation: "Win32ModuleEjector::eject",
            code: 0,
            message: format!("module base address {base_address:#x} exceeds host pointer width"),
        })?;

        match handle.spawn_remote_thread(free_library_addr, param, timeout)? {
            RemoteThreadOutcome::TimedOut => {
                let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                Err(DomainError::RemoteThreadTimedOut {
                    pid,
                    timeout_ms,
                    memory_preserved: false,
                })
            }
            RemoteThreadOutcome::Completed { exit_code: 0 } => Err(DomainError::OsError {
                operation: "FreeLibrary",
                code: 0,
                message: format!(
                    "FreeLibrary returned FALSE for '{module_name}' ({base_address:#x}) in PID {pid}"
                ),
            }),
            RemoteThreadOutcome::Completed { .. } => {
                let verification =
                    confirm_module_unloaded(self.module_inspector.as_ref(), pid, base_address);
                Ok(EjectOutcome {
                    target_pid: pid,
                    base_address,
                    module_name: module_name.to_owned(),
                    unloaded: verification == EjectVerification::Unloaded,
                    elapsed: started.elapsed(),
                })
            }
        }
    }
}

fn validate_eject_inputs(
    pid: ProcessId,
    base_address: u64,
    module_name: &str,
    timeout: Duration,
) -> Result<(), DomainError> {
    if pid.is_system_idle() {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "cannot eject module from System Idle Process (PID 0)",
        });
    }
    if pid.as_u32() == std::process::id() {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "self-ejection from the injector process is forbidden",
        });
    }
    validate_timeout(timeout)?;
    if base_address == 0 {
        return Err(DomainError::OsError {
            operation: "Win32ModuleEjector::eject",
            code: 0,
            message: String::from("cannot eject module with null base address"),
        });
    }
    if is_system_critical_module(module_name) {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "ejecting critical Windows system or main executable modules is forbidden",
        });
    }
    Ok(())
}

fn verify_live_eject_target(
    handle: &dyn injector_domain::ports::handle::ProcessHandle,
    pid: ProcessId,
    base_address: u64,
    expected_creation_time: Option<u64>,
) -> Result<Architecture, DomainError> {
    if handle.pid() != pid {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "opened process handle PID does not match requested target",
        });
    }
    if !handle.is_alive()? {
        return Err(DomainError::ProcessExited { pid });
    }
    if let (Some(expected), Some(live)) = (expected_creation_time, handle.creation_time()?)
        && expected != live
    {
        return Err(DomainError::ProcessExited { pid });
    }
    let live_arch = handle.architecture()?;
    if !Architecture::host().can_inject_into(live_arch) {
        return Err(DomainError::InjectorTargetArchMismatch {
            injector: Architecture::host(),
            target: live_arch,
        });
    }
    if live_arch.is_wow64_from(Architecture::host()) && u32::try_from(base_address).is_err() {
        return Err(DomainError::OsError {
            operation: "Win32ModuleEjector::eject",
            code: 0,
            message: format!(
                "refusing to eject 64-bit address {base_address:#x} from 32-bit WoW64 PID {pid}"
            ),
        });
    }
    Ok(live_arch)
}

fn verify_mapped_ejectable_module(
    inspector: &dyn ModuleInspector,
    pid: ProcessId,
    base_address: u64,
) -> Result<(), DomainError> {
    let Ok(modules) = inspector.list_modules(pid) else {
        return Ok(());
    };
    if modules.is_empty() {
        return Ok(());
    }
    let Some(found) = modules.iter().find(|m| m.base_address == base_address) else {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "requested module base address is not mapped in target process",
        });
    };
    if found.is_system_critical
        || is_system_critical_module(&found.name)
        || is_system_critical_module(&found.path.to_string_lossy())
    {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "ejecting critical Windows system or main executable modules is forbidden",
        });
    }
    Ok(())
}

fn confirm_module_unloaded(
    inspector: &dyn ModuleInspector,
    pid: ProcessId,
    base_address: u64,
) -> EjectVerification {
    match inspector.list_modules(pid) {
        Ok(modules) if !modules.is_empty() => {
            if modules.iter().all(|m| m.base_address != base_address) {
                EjectVerification::Unloaded
            } else {
                EjectVerification::StillLoaded
            }
        }
        _ => EjectVerification::Unverified,
    }
}
