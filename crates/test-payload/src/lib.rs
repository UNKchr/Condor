//! Minimal `cdylib` payload used by Condor end-to-end injection tests.
//!
//! Strictly adheres to Windows Loader Lock rules inside `DllMain`: zero heap allocations,
//! zero locks, zero Rust formatting, and only kernel event signaling syscalls.

use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, HMODULE};
use windows::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::System::Threading::{
    EVENT_MODIFY_STATE, GetCurrentProcessId, OpenEventW, SetEvent,
};
use windows::core::{BOOL, PCWSTR};

const EVENT_PREFIX: &[u8] = b"Local\\CondorTestPayload_";
const EVENT_BUF_LEN: usize = 64;

/// Windows DLL entry point invoked by the OS loader.
///
/// # Safety
///
/// Called exclusively by the Windows loader according to the `DllMain` ABI contract.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    module: HMODULE,
    call_reason: u32,
    _reserved: *const c_void,
) -> BOOL {
    if call_reason == DLL_PROCESS_ATTACH {
        // SAFETY: `module` is the valid `HMODULE` passed by the Windows loader.
        let _ = unsafe { DisableThreadLibraryCalls(module) };
        signal_injection_event();
    }
    BOOL(1)
}

fn signal_injection_event() {
    // SAFETY: `GetCurrentProcessId` is a pure read-only kernel/TEB query with no preconditions.
    let pid = unsafe { GetCurrentProcessId() };
    let wide_name = format_event_name_utf16(pid);

    // SAFETY: `wide_name` is a stack-allocated, NUL-terminated UTF-16 buffer valid for the
    // duration of `OpenEventW`, and no heap allocation or loader operation occurs.
    if let Ok(handle) = unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(wide_name.as_ptr())) }
    {
        // SAFETY: `handle` is a valid event handle opened with `EVENT_MODIFY_STATE`.
        let _ = unsafe { SetEvent(handle) };
        // SAFETY: `handle` is owned exclusively by this function and closed once.
        let _ = unsafe { CloseHandle(handle) };
    }
}

/// Formats `Local\CondorTestPayload_<pid>\0` into a fixed stack buffer with zero heap allocations.
fn format_event_name_utf16(pid: u32) -> [u16; EVENT_BUF_LEN] {
    let mut out = [0_u16; EVENT_BUF_LEN];
    let mut cursor = 0_usize;

    for &byte in EVENT_PREFIX {
        out[cursor] = u16::from(byte);
        cursor += 1;
    }

    let mut digits = [0_u8; 10];
    let mut count = 0_usize;
    let mut remaining = pid;
    if remaining == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while remaining > 0 {
            let digit = u8::try_from(remaining % 10).unwrap_or(0);
            digits[count] = b'0' + digit;
            count += 1;
            remaining /= 10;
        }
    }

    while count > 0 {
        count -= 1;
        out[cursor] = u16::from(digits[count]);
        cursor += 1;
    }

    out[cursor] = 0;
    out
}

#[cfg(test)]
mod tests {
    use super::format_event_name_utf16;

    #[test]
    fn formats_event_name_without_heap_allocations() {
        let wide = format_event_name_utf16(42_901);
        let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        let text = String::from_utf16_lossy(&wide[..end]);
        assert_eq!(text, r"Local\CondorTestPayload_42901");

        let zero_wide = format_event_name_utf16(0);
        let zero_end = zero_wide
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(zero_wide.len());
        assert_eq!(
            String::from_utf16_lossy(&zero_wide[..zero_end]),
            r"Local\CondorTestPayload_0"
        );
    }
}
