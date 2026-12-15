//! `LoadLibraryW` + `CreateRemoteThread` injection strategy implementation.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    InjectionMethod, InjectionOutcome, RemoteThreadOutcome, ValidatedInjectionRequest,
};
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId};
use injector_domain::model::progress::{InjectionEvent, InjectionStage};
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener, RemoteMemory};
use injector_domain::ports::module_inspector::ModuleInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};

use crate::strategy::module_check::Win32ModuleInspector;
use crate::strategy::symbol::{encode_path_utf16_bytes, resolve_load_library_w_for};
use crate::strategy::verify::{verify_live_target, verify_loaded_module};
use crate::strategy::wow64::ensure_wow64_pointer;
use crate::utf16::strip_verbatim_prefix_if_short;

/// Classic DLL injection strategy using `kernel32!LoadLibraryW` via `CreateRemoteThread`.
#[derive(Clone)]
pub struct LoadLibraryWStrategy {
    module_inspector: Arc<dyn ModuleInspector>,
}

impl Default for LoadLibraryWStrategy {
    fn default() -> Self {
        Self {
            module_inspector: Arc::new(Win32ModuleInspector),
        }
    }
}

impl fmt::Debug for LoadLibraryWStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadLibraryWStrategy")
            .finish_non_exhaustive()
    }
}

impl LoadLibraryWStrategy {
    /// Creates a `LoadLibraryWStrategy` using a custom [`ModuleInspector`] port
    /// (e.g. [`injector_domain::ports::module_inspector::NoopModuleInspector`] in unit tests).
    #[must_use]
    pub fn with_module_inspector(module_inspector: Arc<dyn ModuleInspector>) -> Self {
        Self { module_inspector }
    }
}

impl InjectionStrategy for LoadLibraryWStrategy {
    fn method(&self) -> InjectionMethod {
        InjectionMethod::LoadLibraryW
    }

    fn required_access(&self) -> ProcessAccess {
        ProcessAccess::LOAD_LIBRARY_MINIMAL
    }

    fn inject(
        &self,
        opener: &dyn ProcessOpener,
        request: &ValidatedInjectionRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        let started = Instant::now();
        let pid = request.target_pid();
        let dll_path = strip_verbatim_prefix_if_short(request.canonical_dll_path());

        emit(
            sink,
            InjectionStage::OpeningProcess,
            format!("Opening PID {pid}"),
        );
        let handle = opener.open(pid, self.required_access())?;
        verify_live_target(handle.as_ref(), request, self.required_access())?;

        let wide_bytes = encode_path_utf16_bytes(dll_path.as_os_str())?;
        let exit_code = execute_remote_load(handle.as_ref(), request, &wide_bytes, sink)?;

        emit(
            sink,
            InjectionStage::VerifyingModule,
            "Verifying loaded module in target process",
        );
        let verification = verify_loaded_module(
            self.module_inspector.as_ref(),
            pid,
            &dll_path,
            exit_code,
            sink,
        )?;

        emit(
            sink,
            InjectionStage::Completed,
            format!("Successfully injected '{}'", dll_path.display()),
        );
        Ok(InjectionOutcome {
            target_pid: pid,
            dll_path,
            method: self.method(),
            verification,
            elapsed: started.elapsed(),
        })
    }
}

fn execute_remote_load(
    handle: &dyn ProcessHandle,
    request: &ValidatedInjectionRequest,
    wide_bytes: &[u8],
    sink: &mut dyn ProgressSink,
) -> Result<u32, DomainError> {
    let pid = request.target_pid();
    let is_wow64 = request.architecture().is_wow64_from(Architecture::host());
    let load_library_addr = resolve_load_entry(pid, request.architecture(), is_wow64, sink)?;
    let mut remote_mem = write_remote_path(handle, pid, wide_bytes, is_wow64, sink)?;

    emit(
        sink,
        InjectionStage::CreatingRemoteThread,
        format!("Spawning remote thread at {load_library_addr:#x}"),
    );
    emit(
        sink,
        InjectionStage::WaitingForCompletion,
        format!(
            "Waiting up to {}ms for LoadLibraryW",
            request.timeout().as_millis()
        ),
    );

    match handle.spawn_remote_thread(load_library_addr, remote_mem.address(), request.timeout()) {
        Ok(RemoteThreadOutcome::Completed { exit_code }) => {
            emit(sink, InjectionStage::CleaningUp, "Releasing remote buffer");
            drop(remote_mem);
            Ok(exit_code)
        }
        Ok(RemoteThreadOutcome::TimedOut) => Err(handle_thread_timeout(
            pid,
            request.timeout(),
            &mut *remote_mem,
            sink,
        )),
        Err(err @ DomainError::RemoteThreadFailed { .. }) => Err(err),
        Err(err) => {
            // `CreateRemoteThread` succeeded, then waiting or reading the exit code failed.
            // Disarm to avoid freeing remote memory still read by the live remote thread (UAF).
            remote_mem.disarm();
            emit(
                sink,
                InjectionStage::Failed,
                format!("Remote thread wait failed; remote buffer preserved: {err}"),
            );
            Err(err)
        }
    }
}

fn resolve_load_entry(
    pid: ProcessId,
    target_arch: Architecture,
    is_wow64: bool,
    sink: &mut dyn ProgressSink,
) -> Result<usize, DomainError> {
    let label = if is_wow64 {
        "Resolving 32-bit SysWOW64\\kernel32!LoadLibraryW"
    } else {
        "Resolving kernel32!LoadLibraryW"
    };
    emit(sink, InjectionStage::ResolvingEntryPoint, label);
    resolve_load_library_w_for(pid, target_arch)
}

fn handle_thread_timeout(
    pid: ProcessId,
    timeout: Duration,
    remote_mem: &mut dyn RemoteMemory,
    sink: &mut dyn ProgressSink,
) -> DomainError {
    remote_mem.disarm();
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    emit(
        sink,
        InjectionStage::Failed,
        format!("Remote thread timed out after {timeout_ms}ms; remote buffer preserved"),
    );
    DomainError::RemoteThreadTimedOut {
        pid,
        timeout_ms,
        memory_preserved: !remote_mem.is_armed(),
    }
}

fn write_remote_path(
    handle: &dyn ProcessHandle,
    pid: ProcessId,
    wide_bytes: &[u8],
    is_wow64: bool,
    sink: &mut dyn ProgressSink,
) -> Result<Box<dyn RemoteMemory>, DomainError> {
    emit(
        sink,
        InjectionStage::AllocatingRemoteMemory,
        format!("Allocating {} bytes in PID {pid}", wide_bytes.len()),
    );
    let remote_mem = handle.allocate_remote(wide_bytes.len())?;
    if is_wow64 {
        ensure_wow64_pointer(pid, remote_mem.address(), wide_bytes.len())?;
    }

    emit(
        sink,
        InjectionStage::WritingPayload,
        format!("Writing UTF-16 DLL path to {:#x}", remote_mem.address()),
    );
    handle.write_remote(remote_mem.address(), wide_bytes)?;
    Ok(remote_mem)
}

fn emit(sink: &mut dyn ProgressSink, stage: InjectionStage, message: impl Into<String>) {
    sink.emit(InjectionEvent::now(stage, message));
}
