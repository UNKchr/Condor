//! Full loaded-module enumeration for a target process using PSAPI (`EnumProcessModulesEx` +
//! `GetModuleInformation` + `GetModuleFileNameExW`).

use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{LoadedModule, is_system_critical_module};
use injector_domain::model::process::ProcessId;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::ProcessStatus::{GetModuleInformation, MODULEINFO};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use crate::error::map_process_error;
use crate::raii::handle::SafeHandle;
use crate::strategy::module_check::{
    INITIAL_MODULE_PATH_LEN, enum_process_modules, query_module_filename_wide,
};
use crate::utf16::strip_verbatim_prefix_if_short;

/// Enumerates all loaded modules in `pid` with base addresses, mapped sizes, and full paths.
///
/// # Errors
///
/// Returns [`DomainError::ProcessNotFound`], [`DomainError::AccessDenied`], or
/// [`DomainError::OsError`] if opening the process or enumerating modules fails.
pub fn list_loaded_modules(pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
    let access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
    // SAFETY: `OpenProcess` takes only plain read-only query flags and PID.
    let raw = unsafe { OpenProcess(access, false, pid.as_u32()) }
        .map_err(|err| map_process_error(pid, "OpenProcess(list_modules)", &err))?;
    // SAFETY: `OpenProcess` succeeded and returned an owned process handle.
    let process = unsafe { SafeHandle::from_raw(raw) }.ok_or_else(|| DomainError::OsError {
        operation: "OpenProcess(list_modules)",
        code: 0,
        message: String::from("OpenProcess returned an invalid handle"),
    })?;

    let handles = enum_process_modules(&process).ok_or_else(|| DomainError::OsError {
        operation: "EnumProcessModulesEx",
        code: 0,
        message: format!("failed to enumerate modules for PID {pid}"),
    })?;

    let mut path_buf = vec![0_u16; INITIAL_MODULE_PATH_LEN];
    let mut modules = Vec::with_capacity(handles.len());

    for module in handles {
        let Some(len) = query_module_filename_wide(&process, module, &mut path_buf) else {
            continue;
        };
        let raw_path = PathBuf::from(OsString::from_wide(&path_buf[..len]));
        let path = strip_verbatim_prefix_if_short(&raw_path);
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let image_size = query_module_size(&process, module);
        let is_system_critical = is_system_critical_module(&name);

        modules.push(LoadedModule {
            name,
            path,
            base_address: module.0 as usize as u64,
            image_size,
            is_system_critical,
        });
    }

    modules.sort_by(|lhs, rhs| {
        lhs.name
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .cmp(rhs.name.bytes().map(|b| b.to_ascii_lowercase()))
            .then_with(|| lhs.base_address.cmp(&rhs.base_address))
    });
    Ok(modules)
}

fn query_module_size(process: &SafeHandle, module: HMODULE) -> u32 {
    let mut info = MODULEINFO::default();
    let cb = u32::try_from(size_of::<MODULEINFO>()).unwrap_or(0);
    // SAFETY: `process` is a valid open handle with `QUERY_INFORMATION | VM_READ`, `module` was
    // returned by `EnumProcessModulesEx`, and `info` is a writable `MODULEINFO` struct.
    if unsafe { GetModuleInformation(process.as_raw(), module, &raw mut info, cb) }.is_ok() {
        info.SizeOfImage
    } else {
        0
    }
}
