//! Win32 implementation of [`ProcessEnumerator`] using `CreateToolhelp32Snapshot`
//! and direct $O(1)$ PID lookup for single-process validation.

use std::mem::size_of;
use std::path::PathBuf;

use injector_domain::error::DomainError;
use injector_domain::model::process::{
    Architecture, IntegrityLevel, PrivilegeLevel, ProcessId, ProcessInfo,
};
use injector_domain::ports::enumerator::ProcessEnumerator;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use crate::error::map_os_error;
use crate::privilege::query_current_privilege_level;
use crate::process::arch::{detect_process_architecture, query_process_creation_time};
use crate::process::integrity::{probe_injectable_for_arch, query_process_integrity};
use crate::process::query::{
    INITIAL_IMAGE_PATH_LEN, is_handle_alive, query_image_path, query_parent_pid, query_session_id,
};
use crate::raii::handle::SafeHandle;
use crate::utf16::decode_utf16_nul;

/// Win32 process enumerator backed by `CreateToolhelp32Snapshot`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ProcessEnumerator;

impl ProcessEnumerator for Win32ProcessEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        let snapshot = create_process_snapshot()?;
        let mut processes = Vec::new();
        let mut path_buf = vec![0_u16; INITIAL_IMAGE_PATH_LEN];
        let mut entry = PROCESSENTRY32W {
            dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
            ..PROCESSENTRY32W::default()
        };

        // SAFETY: `snapshot` is a valid `TH32CS_SNAPPROCESS` handle and `entry.dwSize` is set to
        // `size_of::<PROCESSENTRY32W>()`.
        if let Err(err) = unsafe { Process32FirstW(snapshot.as_raw(), &raw mut entry) } {
            if WIN32_ERROR::from_error(&err) == Some(ERROR_NO_MORE_FILES) {
                return Ok(processes);
            }
            return Err(map_os_error("Process32FirstW", &err));
        }

        loop {
            processes.push(build_process_info(&entry, &mut path_buf));

            // SAFETY: `snapshot` remains valid and `entry.dwSize` is initialized.
            match unsafe { Process32NextW(snapshot.as_raw(), &raw mut entry) } {
                Ok(()) => {}
                Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_NO_MORE_FILES) => break,
                Err(err) => return Err(map_os_error("Process32NextW", &err)),
            }
        }

        Ok(processes)
    }

    fn find_by_pid(&self, pid: ProcessId) -> Result<Option<ProcessInfo>, DomainError> {
        if pid.is_system_idle() {
            return find_in_snapshot(pid);
        }

        let handle = match try_open_for_lookup(pid) {
            DirectLookup::Opened(handle) => handle,
            DirectLookup::NotFound => return Ok(None),
            DirectLookup::FallbackSnapshot => return find_in_snapshot(pid),
        };
        if !is_handle_alive(&handle) {
            return Ok(None);
        }

        let mut path_buf = vec![0_u16; INITIAL_IMAGE_PATH_LEN];
        let architecture = detect_process_architecture(pid, &handle).ok();
        let executable_path = query_image_path(&handle, &mut path_buf);
        let creation_time = query_process_creation_time(pid, &handle).ok();
        let integrity_level = query_process_integrity(&handle);
        let injectable = probe_injectable_for_arch(pid, architecture);
        let parent_pid = query_parent_pid(&handle);
        let name = executable_path
            .as_deref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.is_empty() {
            return find_in_snapshot(pid);
        }

        Ok(Some(ProcessInfo {
            pid,
            parent_pid,
            name,
            executable_path,
            architecture,
            session_id: query_session_id(pid),
            creation_time,
            integrity_level,
            accessible: true,
            injectable,
        }))
    }

    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        query_current_privilege_level()
    }
}

enum DirectLookup {
    Opened(SafeHandle),
    NotFound,
    FallbackSnapshot,
}

/// Attempts direct `OpenProcess` lookup in O(1); falls back to snapshot only on access denial.
fn try_open_for_lookup(pid: ProcessId) -> DirectLookup {
    let desired = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    // SAFETY: `OpenProcess` takes only plain access flags and PID with no pointer preconditions.
    let open_res = match unsafe { OpenProcess(desired, false, pid.as_u32()) } {
        Ok(raw) => Ok(raw),
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_ACCESS_DENIED) => {
            // SAFETY: Fallback omits `SYNCHRONIZE` if a restricted ACL denied it.
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid.as_u32()) }
        }
        Err(err) => Err(err),
    };

    match open_res {
        // SAFETY: `OpenProcess` succeeded and transferred ownership of a fresh process handle.
        Ok(raw) => unsafe { SafeHandle::from_raw(raw) }
            .map_or(DirectLookup::NotFound, DirectLookup::Opened),
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_INVALID_PARAMETER) => {
            DirectLookup::NotFound
        }
        Err(_) => DirectLookup::FallbackSnapshot,
    }
}

fn find_in_snapshot(pid: ProcessId) -> Result<Option<ProcessInfo>, DomainError> {
    let processes = Win32ProcessEnumerator.list_processes()?;
    Ok(processes.into_iter().find(|proc_info| proc_info.pid == pid))
}

fn create_process_snapshot() -> Result<SafeHandle, DomainError> {
    // SAFETY: `TH32CS_SNAPPROCESS` with PID 0 takes a system-wide process snapshot with no pointer
    // preconditions.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|err| map_os_error("CreateToolhelp32Snapshot", &err))?;

    // SAFETY: `CreateToolhelp32Snapshot` succeeded and returned an owned kernel snapshot handle.
    unsafe { SafeHandle::from_raw(raw) }.ok_or_else(|| DomainError::OsError {
        operation: "CreateToolhelp32Snapshot",
        code: 0,
        message: String::from("CreateToolhelp32Snapshot returned an invalid handle"),
    })
}

fn build_process_info(entry: &PROCESSENTRY32W, path_buf: &mut Vec<u16>) -> ProcessInfo {
    let pid = ProcessId::from_raw(entry.th32ProcessID);
    let parent_pid =
        (entry.th32ParentProcessID != 0).then_some(ProcessId::from_raw(entry.th32ParentProcessID));
    let name = decode_utf16_nul(&entry.szExeFile);
    let session_id = query_session_id(pid);

    let details = if pid.is_system_idle() {
        LimitedDetails::default()
    } else {
        inspect_limited_details(pid, path_buf)
    };

    ProcessInfo {
        pid,
        parent_pid,
        name,
        executable_path: details.executable_path,
        architecture: details.architecture,
        session_id,
        creation_time: details.creation_time,
        integrity_level: details.integrity_level,
        accessible: details.accessible,
        injectable: details.injectable,
    }
}

#[derive(Default)]
struct LimitedDetails {
    accessible: bool,
    injectable: bool,
    architecture: Option<Architecture>,
    executable_path: Option<PathBuf>,
    creation_time: Option<u64>,
    integrity_level: Option<IntegrityLevel>,
}

fn inspect_limited_details(pid: ProcessId, path_buf: &mut Vec<u16>) -> LimitedDetails {
    // SAFETY: `OpenProcess` is called with minimal `PROCESS_QUERY_LIMITED_INFORMATION` rights.
    let Ok(raw_handle) =
        (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid.as_u32()) })
    else {
        return LimitedDetails::default();
    };

    // SAFETY: `OpenProcess` returned a valid owned handle.
    let Some(handle) = (unsafe { SafeHandle::from_raw(raw_handle) }) else {
        return LimitedDetails::default();
    };

    let architecture = detect_process_architecture(pid, &handle).ok();
    LimitedDetails {
        accessible: true,
        injectable: probe_injectable_for_arch(pid, architecture),
        architecture,
        executable_path: query_image_path(&handle, path_buf),
        creation_time: query_process_creation_time(pid, &handle).ok(),
        integrity_level: query_process_integrity(&handle),
    }
}
