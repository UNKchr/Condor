//! Owned RAII wrapper over `VirtualAllocEx` remote memory allocations.

use std::ffi::c_void;
use std::sync::Arc;

use injector_domain::error::DomainError;
use injector_domain::model::process::ProcessId;
use injector_domain::ports::handle::RemoteMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};

use crate::error::last_win32_error;
use crate::raii::handle::SafeHandle;

/// Owned virtual memory allocation inside a remote process.
///
/// Holds an [`Arc<SafeHandle>`] to the owning process handle so `VirtualFreeEx` can never suffer
/// from a handle use-after-close regardless of drop order.
#[derive(Debug)]
pub struct RemoteAllocation {
    process: Arc<SafeHandle>,
    pid: ProcessId,
    address: *mut c_void,
    size: usize,
    armed: bool,
}

impl RemoteAllocation {
    /// Allocates `size` bytes of `PAGE_READWRITE` memory inside `process`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::RemoteAllocationFailed`] if `size == 0` or `VirtualAllocEx` fails.
    pub fn allocate(
        process: Arc<SafeHandle>,
        pid: ProcessId,
        size: usize,
    ) -> Result<Self, DomainError> {
        if size == 0 {
            return Err(DomainError::RemoteAllocationFailed { pid, size, code: 0 });
        }

        // SAFETY: `process` holds a valid open process handle, `lpaddress` is `None` (OS chooses
        // base address), and `size > 0`.
        let address = unsafe {
            VirtualAllocEx(
                process.as_raw(),
                None,
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };

        if address.is_null() {
            let code = last_win32_error().0;
            return Err(DomainError::RemoteAllocationFailed { pid, size, code });
        }

        Ok(Self {
            process,
            pid,
            address,
            size,
            armed: true,
        })
    }

    /// Returns the raw remote base pointer.
    #[must_use]
    pub const fn as_ptr(&self) -> *mut c_void {
        self.address
    }
}

impl RemoteMemory for RemoteAllocation {
    fn address(&self) -> usize {
        self.address as usize
    }

    fn size(&self) -> usize {
        self.size
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn is_armed(&self) -> bool {
        self.armed
    }
}

impl Drop for RemoteAllocation {
    fn drop(&mut self) {
        if !self.armed {
            tracing::warn!(
                pid = %self.pid,
                address = ?self.address,
                size = self.size,
                "Skipping VirtualFreeEx for disarmed remote allocation to prevent remote UAF"
            );
            return;
        }

        // SAFETY: `self.process` is still open via `Arc<SafeHandle>`, `self.address` was returned
        // by `VirtualAllocEx`, and `dwSize` is 0 as required for `MEM_RELEASE`.
        let free_result =
            unsafe { VirtualFreeEx(self.process.as_raw(), self.address, 0, MEM_RELEASE) };
        if let Err(err) = free_result {
            tracing::warn!(
                pid = %self.pid,
                address = ?self.address,
                error = %err,
                "VirtualFreeEx failed during RemoteAllocation::drop"
            );
        }
    }
}

// SAFETY: `address` is a virtual address in the target process's address space (never dereferenced
// in the local process) and `Arc<SafeHandle>` is `Send`.
unsafe impl Send for RemoteAllocation {}
