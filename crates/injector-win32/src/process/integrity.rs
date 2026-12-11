//! Process token Mandatory Integrity Control (MIC) and non-intrusive injectability probing.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use injector_domain::model::process::{Architecture, IntegrityLevel, ProcessId};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE, WIN32_ERROR};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_CREATE_THREAD, PROCESS_VM_OPERATION, PROCESS_VM_WRITE,
};

use crate::raii::handle::SafeHandle;
use crate::strategy::wow64::is_wow64_loader_ready;

/// Queries the Windows Mandatory Integrity Control (MIC) level of a target process handle.
///
/// Requires `PROCESS_QUERY_LIMITED_INFORMATION` on `process_handle`. Returns `None` if the
/// target process token denies `TOKEN_QUERY` (e.g. elevated/PPL processes from a standard token).
#[must_use]
pub fn query_process_integrity(process_handle: &SafeHandle) -> Option<IntegrityLevel> {
    let mut raw_token = HANDLE::default();
    // SAFETY: `process_handle` is a valid open process handle and `raw_token` is a valid out-ptr.
    unsafe { OpenProcessToken(process_handle.as_raw(), TOKEN_QUERY, &raw mut raw_token) }.ok()?;
    // SAFETY: `OpenProcessToken` succeeded and transferred ownership of a fresh token handle.
    let token = unsafe { SafeHandle::from_raw(raw_token) }?;

    let (buffer, returned) = query_integrity_label_buffer(&token)?;
    parse_integrity_level(&buffer, returned)
}

/// Probes whether the current process token can open `pid` with minimal injection rights
/// (`PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD`), closing the handle
/// immediately without modifying remote memory or spawning threads.
#[must_use]
pub fn probe_injectable(pid: ProcessId) -> bool {
    if pid.is_system_idle() {
        return false;
    }
    let rights = PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD;
    // SAFETY: `OpenProcess` takes only plain integer flags and PID; the returned handle is
    // immediately wrapped in `SafeHandle` and closed on drop.
    let Ok(raw) = (unsafe { OpenProcess(rights, false, pid.as_u32()) }) else {
        return false;
    };
    // SAFETY: `OpenProcess` succeeded and returned an owned process handle.
    let handle = unsafe { SafeHandle::from_raw(raw) };
    handle.is_some()
}

/// Probes whether `pid` is injectable with minimal rights AND, for 32-bit `WoW64` targets under a
/// 64-bit host, confirms that 32-bit `kernel32.dll` is already mapped (excluding newly created
/// suspended processes whose loader has not initialized yet).
#[must_use]
pub fn probe_injectable_for_arch(pid: ProcessId, arch: Option<Architecture>) -> bool {
    if !probe_injectable(pid) {
        return false;
    }
    if arch.is_some_and(|a| a.is_wow64_from(Architecture::host())) {
        return is_wow64_loader_ready(pid);
    }
    true
}

fn query_integrity_label_buffer(token: &SafeHandle) -> Option<(Vec<u8>, usize)> {
    let mut needed = 0_u32;
    // SAFETY: First call with `None` buffer queries required byte length for `TokenIntegrityLevel`.
    let first = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenIntegrityLevel,
            None,
            0,
            &raw mut needed,
        )
    };
    if let Err(err) = first
        && WIN32_ERROR::from_error(&err) != Some(ERROR_INSUFFICIENT_BUFFER)
    {
        return None;
    }

    let alloc_len = usize::try_from(needed).ok()?;
    if alloc_len < size_of::<TOKEN_MANDATORY_LABEL>() {
        return None;
    }

    let mut buffer = vec![0_u8; alloc_len];
    let mut returned = 0_u32;
    // SAFETY: `token` has `TOKEN_QUERY`, `buffer` is writable for `needed` bytes, and `returned`
    // is a valid out-pointer.
    unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenIntegrityLevel,
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            needed,
            &raw mut returned,
        )
    }
    .ok()?;

    let returned_len = usize::try_from(returned).ok()?.min(buffer.len());
    Some((buffer, returned_len))
}

fn parse_integrity_level(buffer: &[u8], returned_bytes: usize) -> Option<IntegrityLevel> {
    if returned_bytes < size_of::<TOKEN_MANDATORY_LABEL>() {
        return None;
    }
    // SAFETY: `buffer` has at least `size_of::<TOKEN_MANDATORY_LABEL>()` valid initialized bytes
    // populated by `GetTokenInformation(TokenIntegrityLevel)`.
    let label = unsafe { ptr::read_unaligned(buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
    let sid = label.Label.Sid;
    if sid.is_invalid() {
        return None;
    }

    // SAFETY: `sid` is a valid SID owned inside `buffer`, which remains alive for this function.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    if count_ptr.is_null() {
        return None;
    }
    // SAFETY: `GetSidSubAuthorityCount` returned a non-null pointer to the SID's sub-authority count.
    let sub_count = unsafe { *count_ptr };
    if sub_count == 0 {
        return None;
    }

    let last_idx = u32::from(sub_count - 1);
    // SAFETY: `last_idx < sub_count` is guaranteed, so `GetSidSubAuthority` returns a valid pointer.
    let rid_ptr = unsafe { GetSidSubAuthority(sid, last_idx) };
    if rid_ptr.is_null() {
        return None;
    }
    // SAFETY: `rid_ptr` is non-null and points to the final `u32` RID inside `sid`.
    let rid = unsafe { *rid_ptr };
    Some(IntegrityLevel::from_rid(rid))
}
