//! Remote thread creation and bounded waiting helpers.

use std::ffi::c_void;
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::RemoteThreadOutcome;
use injector_domain::model::process::{ProcessAccess, ProcessId};
use windows::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, LPTHREAD_START_ROUTINE, PROCESS_ACCESS_RIGHTS,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, WaitForSingleObject,
};

use crate::error::{last_win32_error, map_os_error, win32_code_from_error};
use crate::raii::handle::SafeHandle;

/// Spawns a remote thread in `process` and waits up to `timeout` for completion.
///
/// # Errors
///
/// Returns [`DomainError::RemoteThreadFailed`] or [`DomainError::OsError`].
pub(crate) fn spawn_and_wait_remote_thread(
    process: &SafeHandle,
    pid: ProcessId,
    start_routine: usize,
    parameter: usize,
    timeout: Duration,
) -> Result<RemoteThreadOutcome, DomainError> {
    if start_routine == 0 {
        return Err(DomainError::RemoteThreadFailed { pid, code: 0 });
    }

    let start_fn = Some(remote_start_routine(start_routine));
    let thread = create_remote_thread(process, pid, start_fn, parameter)?;
    wait_remote_thread(pid, &thread, timeout)
}

fn create_remote_thread(
    process: &SafeHandle,
    pid: ProcessId,
    start_fn: LPTHREAD_START_ROUTINE,
    parameter: usize,
) -> Result<SafeHandle, DomainError> {
    // SAFETY: `process` is a valid open process handle; `start_fn` and `parameter` are remote
    // target addresses forwarded to the kernel without local dereference.
    let raw_thread = unsafe {
        CreateRemoteThread(
            process.as_raw(),
            None,
            0,
            start_fn,
            Some(parameter as *const c_void),
            0,
            None,
        )
    }
    .map_err(|err| DomainError::RemoteThreadFailed {
        pid,
        code: win32_code_from_error(&err),
    })?;

    // SAFETY: `CreateRemoteThread` succeeded and transferred ownership of the thread handle.
    unsafe { SafeHandle::from_raw(raw_thread) }
        .ok_or(DomainError::RemoteThreadFailed { pid, code: 0 })
}

fn wait_remote_thread(
    pid: ProcessId,
    thread: &SafeHandle,
    timeout: Duration,
) -> Result<RemoteThreadOutcome, DomainError> {
    // Cap strictly below `u32::MAX` (`INFINITE`) so a large duration never blocks forever.
    let timeout_ms = u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX - 1)
        .min(u32::MAX - 1);

    // SAFETY: `thread` is a valid owned thread handle returned by `CreateRemoteThread`.
    let wait_status = unsafe { WaitForSingleObject(thread.as_raw(), timeout_ms) };

    if wait_status == WAIT_TIMEOUT {
        return Ok(RemoteThreadOutcome::TimedOut);
    }
    if wait_status == WAIT_FAILED || wait_status != WAIT_OBJECT_0 {
        let code = last_win32_error().0;
        return Err(DomainError::OsError {
            operation: "WaitForSingleObject",
            code,
            message: format!(
                "unexpected wait status {:#010x} for process {pid}",
                wait_status.0
            ),
        });
    }

    let mut exit_code = 0_u32;
    // SAFETY: `thread` is a valid thread handle and `exit_code` is a writable stack variable.
    unsafe { GetExitCodeThread(thread.as_raw(), &raw mut exit_code) }
        .map_err(|err| map_os_error("GetExitCodeThread", &err))?;

    Ok(RemoteThreadOutcome::Completed { exit_code })
}

#[must_use]
fn remote_start_routine(address: usize) -> unsafe extern "system" fn(*mut c_void) -> u32 {
    // SAFETY: `address` is a non-zero virtual address in the remote process (such as
    // `kernel32!LoadLibraryW`). It is never invoked locally; it is only passed as an opaque
    // entry point address to `CreateRemoteThread`.
    unsafe { std::mem::transmute(address) }
}

/// Maps abstract [`ProcessAccess`] rights to exact minimal Win32 `PROCESS_ACCESS_RIGHTS`.
#[must_use]
pub(crate) const fn map_access_rights(access: ProcessAccess) -> PROCESS_ACCESS_RIGHTS {
    let mut raw = 0_u32;
    if access.contains(ProcessAccess::QUERY_LIMITED) {
        raw |= PROCESS_QUERY_LIMITED_INFORMATION.0;
    }
    if access.contains(ProcessAccess::VM_OPERATION) {
        raw |= PROCESS_VM_OPERATION.0;
    }
    if access.contains(ProcessAccess::VM_WRITE) {
        raw |= PROCESS_VM_WRITE.0;
    }
    if access.contains(ProcessAccess::VM_READ) {
        raw |= PROCESS_VM_READ.0;
    }
    if access.contains(ProcessAccess::CREATE_THREAD) {
        raw |= PROCESS_CREATE_THREAD.0;
    }
    PROCESS_ACCESS_RIGHTS(raw)
}
