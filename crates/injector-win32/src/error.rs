//! Translation between Win32 error codes and [`DomainError`].

use injector_domain::error::DomainError;
use injector_domain::model::process::ProcessId;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, GetLastError, WIN32_ERROR,
};

/// Captures the thread-local Win32 `GetLastError()` code.
pub(crate) fn last_win32_error() -> WIN32_ERROR {
    // SAFETY: `GetLastError` reads thread-local error state and has no pointer preconditions.
    unsafe { GetLastError() }
}

/// Extracts the raw `u32` error code from a `windows::core::Error`.
#[must_use]
pub(crate) fn win32_code_from_error(err: &windows::core::Error) -> u32 {
    WIN32_ERROR::from_error(err).map_or_else(
        || u32::from_ne_bytes(err.code().0.to_ne_bytes()),
        |win_err| win_err.0,
    )
}

/// Maps an `OpenProcess` or process-scoped Win32 failure into a [`DomainError`].
#[must_use]
pub(crate) fn map_process_error(
    pid: ProcessId,
    operation: &'static str,
    err: &windows::core::Error,
) -> DomainError {
    if let Some(win_err) = WIN32_ERROR::from_error(err) {
        if win_err == ERROR_ACCESS_DENIED {
            return DomainError::AccessDenied { pid, operation };
        }
        if win_err == ERROR_INVALID_PARAMETER {
            return DomainError::ProcessNotFound { pid };
        }
    }

    DomainError::OsError {
        operation,
        code: win32_code_from_error(err),
        message: err.message(),
    }
}

/// Maps a general Win32 API failure into [`DomainError::OsError`].
#[must_use]
pub(crate) fn map_os_error(operation: &'static str, err: &windows::core::Error) -> DomainError {
    DomainError::OsError {
        operation,
        code: win32_code_from_error(err),
        message: err.message(),
    }
}
