//! Low-level Win32 process metadata queries (image path, liveness, session ID).

use std::path::PathBuf;

use injector_domain::model::process::ProcessId;
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, STILL_ACTIVE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetExitCodeProcess, PROCESS_NAME_WIN32, QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows::core::PWSTR;

use crate::raii::handle::SafeHandle;

/// Initial UTF-16 scratch capacity for `QueryFullProcessImageNameW`.
pub(super) const INITIAL_IMAGE_PATH_LEN: usize = 512;

/// Maximum UTF-16 buffer length used when querying full executable paths.
const MAX_IMAGE_PATH_LEN: usize = 32_768;

pub(super) fn is_handle_alive(handle: &SafeHandle) -> bool {
    // SAFETY: `handle` is a valid open process handle; 0ms wait never blocks.
    let wait_status = unsafe { WaitForSingleObject(handle.as_raw(), 0) };
    if wait_status == WAIT_TIMEOUT {
        return true;
    }
    if wait_status == WAIT_OBJECT_0 {
        return false;
    }
    if wait_status == WAIT_FAILED {
        let mut exit_code = 0_u32;
        // SAFETY: Fallback when handle lacked `PROCESS_SYNCHRONIZE`.
        if unsafe { GetExitCodeProcess(handle.as_raw(), &raw mut exit_code) }.is_ok() {
            return exit_code == u32::from_ne_bytes(STILL_ACTIVE.0.to_ne_bytes());
        }
    }
    false
}

pub(super) fn query_image_path(handle: &SafeHandle, buffer: &mut Vec<u16>) -> Option<PathBuf> {
    if buffer.len() < INITIAL_IMAGE_PATH_LEN {
        buffer.resize(INITIAL_IMAGE_PATH_LEN, 0);
    }
    loop {
        let mut len = u32::try_from(buffer.len()).ok()?;
        // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION`, `buffer` is writable for `len`
        // UTF-16 code units, and `len` is a valid in/out parameter.
        let res = unsafe {
            QueryFullProcessImageNameW(
                handle.as_raw(),
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &raw mut len,
            )
        };

        match res {
            Ok(()) => {
                let actual_len = usize::try_from(len).ok()?.min(buffer.len());
                return Some(PathBuf::from(String::from_utf16_lossy(
                    &buffer[..actual_len],
                )));
            }
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_INSUFFICIENT_BUFFER) => {
                let next_cap = buffer.len().saturating_mul(2);
                if next_cap > MAX_IMAGE_PATH_LEN {
                    return None;
                }
                buffer.resize(next_cap, 0);
            }
            Err(_) => return None,
        }
    }
}

pub(super) fn query_session_id(pid: ProcessId) -> Option<u32> {
    let mut session = 0_u32;
    // SAFETY: `session` is a valid mutable `u32` stack variable.
    unsafe { ProcessIdToSessionId(pid.as_u32(), &raw mut session) }
        .ok()
        .map(|()| session)
}
