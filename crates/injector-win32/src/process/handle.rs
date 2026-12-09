//! Win32 implementations of [`ProcessOpener`] and [`ProcessHandle`].

use std::ffi::c_void;
use std::sync::Arc;
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::RemoteThreadOutcome;
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId};
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener, RemoteMemory};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, STILL_ACTIVE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

use crate::error::{last_win32_error, map_process_error, win32_code_from_error};
use crate::process::arch::{detect_process_architecture, query_process_creation_time};
use crate::process::remote_thread::{map_access_rights, spawn_and_wait_remote_thread};
use crate::raii::handle::SafeHandle;
use crate::raii::remote_mem::RemoteAllocation;

/// Win32 adapter that opens target processes with minimal requested [`ProcessAccess`] rights.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ProcessOpener;

impl ProcessOpener for Win32ProcessOpener {
    fn open(
        &self,
        pid: ProcessId,
        access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        let handle = open_process_handle(pid, access)?;
        Ok(Box::new(handle))
    }
}

/// Concrete Win32 process handle backed by an [`Arc<SafeHandle>`].
#[derive(Debug)]
pub struct Win32ProcessHandle {
    pid: ProcessId,
    access: ProcessAccess,
    handle: Arc<SafeHandle>,
}

impl Win32ProcessHandle {
    /// Returns a shared reference to the underlying [`SafeHandle`].
    #[must_use]
    pub const fn safe_handle(&self) -> &Arc<SafeHandle> {
        &self.handle
    }
}

/// Opens a concrete [`Win32ProcessHandle`] with the exact mapped Win32 access flags.
///
/// # Errors
///
/// Returns [`DomainError::ProcessNotFound`], [`DomainError::AccessDenied`], or
/// [`DomainError::OsError`].
pub fn open_process_handle(
    pid: ProcessId,
    access: ProcessAccess,
) -> Result<Win32ProcessHandle, DomainError> {
    let win_access = map_access_rights(access);
    let desired = if access.contains(ProcessAccess::QUERY_LIMITED) {
        win_access | PROCESS_SYNCHRONIZE
    } else {
        win_access
    };

    // SAFETY: `OpenProcess` takes only plain integer flags and PID, with `bInheritHandle = false`.
    let raw = match unsafe { OpenProcess(desired, false, pid.as_u32()) } {
        Ok(handle) => handle,
        Err(err)
            if desired != win_access
                && WIN32_ERROR::from_error(&err) == Some(ERROR_ACCESS_DENIED) =>
        {
            // SAFETY: Fallback omits `PROCESS_SYNCHRONIZE` if a restricted ACL denied it.
            unsafe { OpenProcess(win_access, false, pid.as_u32()) }
                .map_err(|fallback_err| map_process_error(pid, "OpenProcess", &fallback_err))?
        }
        Err(err) => return Err(map_process_error(pid, "OpenProcess", &err)),
    };

    // SAFETY: `OpenProcess` succeeded and transferred ownership of a fresh kernel handle.
    let safe = unsafe { SafeHandle::from_raw(raw) }.ok_or_else(|| DomainError::OsError {
        operation: "OpenProcess",
        code: 0,
        message: String::from("OpenProcess returned an invalid handle"),
    })?;

    Ok(Win32ProcessHandle {
        pid,
        access,
        handle: Arc::new(safe),
    })
}

impl ProcessHandle for Win32ProcessHandle {
    fn pid(&self) -> ProcessId {
        self.pid
    }

    fn granted_access(&self) -> ProcessAccess {
        self.access
    }

    fn architecture(&self) -> Result<Architecture, DomainError> {
        detect_process_architecture(self.pid, &self.handle)
    }

    fn is_alive(&self) -> Result<bool, DomainError> {
        // SAFETY: `self.handle` is a valid open process handle; a 0ms poll never blocks and
        // unambiguously distinguishes live processes (`WAIT_TIMEOUT`) from exited ones
        // (`WAIT_OBJECT_0`), avoiding the `STILL_ACTIVE` (259) exit-code collision.
        let wait_status = unsafe { WaitForSingleObject(self.handle.as_raw(), 0) };
        if wait_status == WAIT_TIMEOUT {
            return Ok(true);
        }
        if wait_status == WAIT_OBJECT_0 {
            return Ok(false);
        }
        if wait_status == WAIT_FAILED {
            let mut exit_code = 0_u32;
            // SAFETY: Fallback when the handle lacked `SYNCHRONIZE`.
            unsafe { GetExitCodeProcess(self.handle.as_raw(), &raw mut exit_code) }
                .map_err(|err| map_process_error(self.pid, "GetExitCodeProcess", &err))?;
            return Ok(exit_code == u32::from_ne_bytes(STILL_ACTIVE.0.to_ne_bytes()));
        }

        Ok(false)
    }

    fn creation_time(&self) -> Result<Option<u64>, DomainError> {
        query_process_creation_time(self.pid, &self.handle).map(Some)
    }

    fn allocate_remote(&self, size: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        let allocation = RemoteAllocation::allocate(Arc::clone(&self.handle), self.pid, size)?;
        Ok(Box::new(allocation))
    }

    fn write_remote(&self, address: usize, data: &[u8]) -> Result<(), DomainError> {
        if address == 0 || data.is_empty() {
            return Err(DomainError::RemoteWriteFailed {
                pid: self.pid,
                address,
                code: 0,
            });
        }

        let mut written = 0_usize;
        // SAFETY: `self.handle` is a valid process handle, `address` is a remote target address
        // (never dereferenced locally), `data` is a valid readable slice of `data.len()` bytes,
        // and `written` is a valid mutable stack variable.
        let res = unsafe {
            WriteProcessMemory(
                self.handle.as_raw(),
                address as *const c_void,
                data.as_ptr().cast::<c_void>(),
                data.len(),
                Some(&raw mut written),
            )
        };

        if let Err(err) = res {
            return Err(DomainError::RemoteWriteFailed {
                pid: self.pid,
                address,
                code: win32_code_from_error(&err),
            });
        }

        if written != data.len() {
            return Err(DomainError::RemoteWriteFailed {
                pid: self.pid,
                address,
                code: last_win32_error().0,
            });
        }

        Ok(())
    }

    fn spawn_remote_thread(
        &self,
        start_routine: usize,
        parameter: usize,
        timeout: Duration,
    ) -> Result<RemoteThreadOutcome, DomainError> {
        spawn_and_wait_remote_thread(&self.handle, self.pid, start_routine, parameter, timeout)
    }
}
