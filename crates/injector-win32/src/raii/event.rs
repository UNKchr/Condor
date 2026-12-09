//! Safe RAII wrapper over a Win32 Named Event (`CreateEventW` / `WaitForSingleObject`).

use std::ffi::OsStr;
use std::time::Duration;

use injector_domain::error::DomainError;
use windows::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};
use windows::core::PCWSTR;

use crate::error::{last_win32_error, map_os_error};
use crate::raii::handle::SafeHandle;
use crate::utf16::encode_utf16_os_string;

/// Owned manual-reset Win32 Named Event backed by [`SafeHandle`].
#[derive(Debug)]
pub struct NamedEvent {
    handle: SafeHandle,
}

impl NamedEvent {
    /// Creates or opens a manual-reset, initially non-signaled named event.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if `name` is invalid or `CreateEventW` fails.
    pub fn create_manual_reset(name: &str) -> Result<Self, DomainError> {
        let wide = encode_utf16_os_string(OsStr::new(name), "CreateEventW")?;
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer for the duration of the call,
        // and `lpeventattributes` is `None` (default security descriptor).
        let raw = unsafe { CreateEventW(None, true, false, PCWSTR(wide.as_ptr())) }
            .map_err(|err| map_os_error("CreateEventW", &err))?;

        // SAFETY: `CreateEventW` succeeded and returned an owned kernel event handle.
        let handle = unsafe { SafeHandle::from_raw(raw) }.ok_or_else(|| DomainError::OsError {
            operation: "CreateEventW",
            code: 0,
            message: String::from("CreateEventW returned an invalid handle"),
        })?;

        Ok(Self { handle })
    }

    /// Signals the event manually.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if `SetEvent` fails.
    pub fn signal(&self) -> Result<(), DomainError> {
        // SAFETY: `self.handle` is a valid owned event handle.
        unsafe { SetEvent(self.handle.as_raw()) }.map_err(|err| map_os_error("SetEvent", &err))
    }

    /// Waits up to `timeout` for the event to become signaled.
    ///
    /// Returns `Ok(true)` if signaled, `Ok(false)` on timeout.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if `WaitForSingleObject` fails.
    pub fn wait(&self, timeout: Duration) -> Result<bool, DomainError> {
        let timeout_ms = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX - 1)
            .min(u32::MAX - 1);

        // SAFETY: `self.handle` is a valid owned event handle.
        let status = unsafe { WaitForSingleObject(self.handle.as_raw(), timeout_ms) };
        if status == WAIT_OBJECT_0 {
            return Ok(true);
        }
        if status == WAIT_TIMEOUT {
            return Ok(false);
        }
        if status == WAIT_FAILED {
            let code = last_win32_error().0;
            return Err(DomainError::OsError {
                operation: "WaitForSingleObject(NamedEvent)",
                code,
                message: format!("wait failed with code {code:#010x}"),
            });
        }

        Err(DomainError::OsError {
            operation: "WaitForSingleObject(NamedEvent)",
            code: status.0,
            message: format!("unexpected wait status {:#010x}", status.0),
        })
    }
}
