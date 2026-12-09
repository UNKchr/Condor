//! Owned RAII wrapper over Win32 `HANDLE`.

use std::fmt;

use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};

/// Owned Windows kernel `HANDLE` that automatically invokes `CloseHandle` on drop.
///
/// Invariant: the inner `HANDLE` is guaranteed to be neither null nor `INVALID_HANDLE_VALUE`.
pub struct SafeHandle {
    raw: HANDLE,
}

impl SafeHandle {
    /// Wraps a raw Win32 `HANDLE` after verifying it is neither null nor `INVALID_HANDLE_VALUE`.
    ///
    /// # Safety
    ///
    /// The caller must transfer exclusive ownership of `raw` to this `SafeHandle`, and `raw`
    /// must be a valid closeable kernel handle (not a pseudo-handle such as `GetCurrentProcess()`).
    #[must_use]
    pub unsafe fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_invalid() || raw.0.is_null() || raw == INVALID_HANDLE_VALUE {
            return None;
        }
        Some(Self { raw })
    }

    /// Returns the underlying raw `HANDLE` for passing to Win32 FFI calls.
    #[must_use]
    pub const fn as_raw(&self) -> HANDLE {
        self.raw
    }
}

impl fmt::Debug for SafeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeHandle")
            .field("raw", &self.raw.0)
            .finish()
    }
}

impl Drop for SafeHandle {
    fn drop(&mut self) {
        // SAFETY: `SafeHandle` holds exclusive ownership of a validated, non-null, non-invalid
        // kernel handle, and `Drop` executes at most once.
        if let Err(err) = unsafe { CloseHandle(self.raw) } {
            tracing::warn!(
                handle = ?self.raw.0,
                error = %err,
                "CloseHandle failed during SafeHandle::drop"
            );
        }
    }
}

// SAFETY: Windows kernel object handles (process, thread, token, snapshot, event) are
// process-wide indices into the kernel handle table and are safe to send across threads.
unsafe impl Send for SafeHandle {}

// SAFETY: Concurrent read-only Win32 operations on a shared kernel handle are thread-safe in the
// Windows kernel; ownership is coordinated via `Arc<SafeHandle>` so `CloseHandle` runs once after
// all references are dropped.
unsafe impl Sync for SafeHandle {}
