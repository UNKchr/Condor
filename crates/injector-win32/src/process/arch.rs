//! Process architecture (`IsWow64Process2`) and creation-time (`GetProcessTimes`) queries.

use injector_domain::error::DomainError;
use injector_domain::model::process::{Architecture, ProcessId};
use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_UNKNOWN};
use windows::Win32::System::Threading::{GetProcessTimes, IsWow64Process2};

use crate::error::map_process_error;
use crate::raii::handle::SafeHandle;

/// Detects the CPU architecture of the process referenced by `handle` via `IsWow64Process2`.
///
/// Requires at least `PROCESS_QUERY_LIMITED_INFORMATION` on `handle`.
///
/// # Errors
///
/// Returns [`DomainError::AccessDenied`] or [`DomainError::OsError`] if `IsWow64Process2` fails.
pub fn detect_process_architecture(
    pid: ProcessId,
    handle: &SafeHandle,
) -> Result<Architecture, DomainError> {
    let mut process_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native_machine = IMAGE_FILE_MACHINE_UNKNOWN;

    // SAFETY: `handle` is a valid open process handle, and both machine out-pointers refer to
    // initialized stack variables of type `IMAGE_FILE_MACHINE`.
    unsafe {
        IsWow64Process2(
            handle.as_raw(),
            &raw mut process_machine,
            Some(&raw mut native_machine),
        )
    }
    .map_err(|err| map_process_error(pid, "IsWow64Process2", &err))?;

    Ok(resolve_machine_pair(process_machine, native_machine))
}

/// Queries the process creation timestamp as a 64-bit `FILETIME` tick count (100ns intervals
/// since 1601-01-01 UTC) to guard against PID recycling between enumeration and handle open.
///
/// Requires at least `PROCESS_QUERY_LIMITED_INFORMATION` on `handle`.
///
/// # Errors
///
/// Returns [`DomainError::AccessDenied`] or [`DomainError::OsError`] if `GetProcessTimes` fails.
pub fn query_process_creation_time(
    pid: ProcessId,
    handle: &SafeHandle,
) -> Result<u64, DomainError> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();

    // SAFETY: `handle` is a valid open process handle and all four `FILETIME` out-pointers refer
    // to initialized stack allocations.
    unsafe {
        GetProcessTimes(
            handle.as_raw(),
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    }
    .map_err(|err| map_process_error(pid, "GetProcessTimes", &err))?;

    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

#[must_use]
const fn resolve_machine_pair(
    process_machine: IMAGE_FILE_MACHINE,
    native_machine: IMAGE_FILE_MACHINE,
) -> Architecture {
    let effective = if process_machine.0 == IMAGE_FILE_MACHINE_UNKNOWN.0 {
        native_machine.0
    } else {
        process_machine.0
    };
    Architecture::from_pe_machine(effective)
}
