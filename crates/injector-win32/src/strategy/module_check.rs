//! Best-effort remote module verification supporting long paths (`>260` UTF-16).

use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use injector_domain::model::process::ProcessId;
use injector_domain::ports::module_inspector::{ModuleInspector, ModuleLookup};
use windows::Win32::Foundation::{ERROR_BAD_LENGTH, ERROR_NO_MORE_FILES, HMODULE, WIN32_ERROR};
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows::Win32::System::ProcessStatus::{
    ENUM_PROCESS_MODULES_EX_FLAGS, EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use crate::raii::handle::SafeHandle;
use crate::utf16::{strip_verbatim_prefix_if_short, strip_verbatim_wide_for_compare};

const SNAPSHOT_RETRIES: usize = 5;
pub(super) const INITIAL_MODULE_PATH_LEN: usize = 512;
const MAX_MODULE_PATH_LEN: usize = 32_768;

/// Concrete Win32 [`ModuleInspector`] backed by PSAPI (`EnumProcessModulesEx`) with `ToolHelp` fallback.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ModuleInspector;

impl ModuleInspector for Win32ModuleInspector {
    fn find_module_base(&self, pid: ProcessId, dll_path: &Path) -> Option<u64> {
        find_loaded_module_base(pid, dll_path)
    }

    fn lookup_module(&self, pid: ProcessId, dll_path: &Path) -> ModuleLookup {
        lookup_loaded_module(pid, dll_path)
    }

    fn list_modules(
        &self,
        pid: ProcessId,
    ) -> Result<
        Vec<injector_domain::model::injection::LoadedModule>,
        injector_domain::error::DomainError,
    > {
        crate::strategy::module_list::list_loaded_modules(pid)
    }
}

/// Attempts to locate `target_dll_path` inside `pid` and return its true 64-bit base address.
///
/// Primary path uses `EnumProcessModulesEx` + `GetModuleFileNameExW` (supports full 32K long
/// paths without `MAX_PATH` truncation). Falls back to `TH32CS_SNAPMODULE` only when PSAPI
/// itself is unavailable (never re-scanning when PSAPI cleanly confirmed the module is absent).
#[must_use]
pub fn find_loaded_module_base(pid: ProcessId, target_dll_path: &Path) -> Option<u64> {
    match lookup_loaded_module(pid, target_dll_path) {
        ModuleLookup::Loaded(base) => Some(base),
        ModuleLookup::NotLoaded | ModuleLookup::Unavailable => None,
    }
}

/// Tri-state lookup distinguishing loaded, confirmed absent, and unavailable inspection.
#[must_use]
pub fn lookup_loaded_module(pid: ProcessId, target_dll_path: &Path) -> ModuleLookup {
    let expected = normalize_wide_for_compare(target_dll_path);

    match find_via_psapi(pid, &expected) {
        ModuleLookup::Loaded(base) => ModuleLookup::Loaded(base),
        ModuleLookup::NotLoaded => ModuleLookup::NotLoaded,
        ModuleLookup::Unavailable => find_via_toolhelp_snapshot(pid, &expected),
    }
}

fn find_via_psapi(pid: ProcessId, expected_wide: &[u16]) -> ModuleLookup {
    let access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
    // SAFETY: `OpenProcess` is called with read-only query flags to enumerate loaded modules.
    let Ok(raw) = (unsafe { OpenProcess(access, false, pid.as_u32()) }) else {
        return ModuleLookup::Unavailable;
    };
    // SAFETY: `OpenProcess` succeeded and returned an owned process handle.
    let Some(process) = (unsafe { SafeHandle::from_raw(raw) }) else {
        return ModuleLookup::Unavailable;
    };

    let Some(modules) = enum_process_modules(&process) else {
        return ModuleLookup::Unavailable;
    };

    let mut path_buf = vec![0_u16; INITIAL_MODULE_PATH_LEN];
    for module in modules {
        if let Some(len) = query_module_filename_wide(&process, module, &mut path_buf)
            && paths_equal_ordinal(&normalize_wide_slice(&path_buf[..len]), expected_wide)
        {
            return ModuleLookup::Loaded(module.0 as usize as u64);
        }
    }
    ModuleLookup::NotLoaded
}

pub(super) fn enum_process_modules(process: &SafeHandle) -> Option<Vec<HMODULE>> {
    enum_process_modules_with_filter(process, LIST_MODULES_ALL)
}

pub(super) fn enum_process_modules_with_filter(
    process: &SafeHandle,
    filter: ENUM_PROCESS_MODULES_EX_FLAGS,
) -> Option<Vec<HMODULE>> {
    let mut capacity = 128_usize;
    for _ in 0..8 {
        let mut modules = vec![HMODULE::default(); capacity];
        let cb = u32::try_from(modules.len().checked_mul(size_of::<HMODULE>())?).ok()?;
        let mut needed = 0_u32;

        // SAFETY: `process` is opened with `QUERY_INFORMATION | VM_READ`, `modules` has exact byte
        // size `cb`, and `needed` is a writable stack variable.
        unsafe {
            EnumProcessModulesEx(
                process.as_raw(),
                modules.as_mut_ptr(),
                cb,
                &raw mut needed,
                filter,
            )
        }
        .ok()?;

        let count = usize::try_from(needed).ok()? / size_of::<HMODULE>();
        if count <= modules.len() {
            modules.truncate(count);
            return Some(modules);
        }
        capacity = count.saturating_add(16);
    }
    None
}

pub(super) fn query_module_filename_wide(
    process: &SafeHandle,
    module: HMODULE,
    buffer: &mut Vec<u16>,
) -> Option<usize> {
    if buffer.len() < INITIAL_MODULE_PATH_LEN {
        buffer.resize(INITIAL_MODULE_PATH_LEN, 0);
    }
    loop {
        // SAFETY: `process` is a valid process handle and `buffer` is a valid mutable UTF-16 slice.
        let written = unsafe { GetModuleFileNameExW(Some(process.as_raw()), Some(module), buffer) };
        if written == 0 {
            return None;
        }
        let len = usize::try_from(written).ok()?;
        if len < buffer.len() - 1 {
            return Some(len);
        }
        let next_cap = buffer.len().saturating_mul(2);
        if next_cap > MAX_MODULE_PATH_LEN {
            return None;
        }
        buffer.resize(next_cap, 0);
    }
}

fn find_via_toolhelp_snapshot(pid: ProcessId, expected_wide: &[u16]) -> ModuleLookup {
    let Some(snapshot) = create_module_snapshot_with_retry(pid) else {
        return ModuleLookup::Unavailable;
    };
    let mut entry = MODULEENTRY32W {
        dwSize: u32::try_from(size_of::<MODULEENTRY32W>()).unwrap_or(0),
        ..MODULEENTRY32W::default()
    };

    // SAFETY: `snapshot` is a valid module snapshot handle and `entry.dwSize` is initialized.
    if unsafe { Module32FirstW(snapshot.as_raw(), &raw mut entry) }.is_err() {
        return ModuleLookup::Unavailable;
    }

    loop {
        let end = entry
            .szExePath
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(entry.szExePath.len());
        let candidate = normalize_wide_slice(&entry.szExePath[..end]);
        if paths_equal_ordinal(&candidate, expected_wide) {
            return ModuleLookup::Loaded(entry.modBaseAddr as usize as u64);
        }

        // SAFETY: `snapshot` remains valid and `entry.dwSize` is initialized.
        match unsafe { Module32NextW(snapshot.as_raw(), &raw mut entry) } {
            Ok(()) => {}
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_NO_MORE_FILES) => {
                return ModuleLookup::NotLoaded;
            }
            Err(_) => return ModuleLookup::Unavailable,
        }
    }
}

fn create_module_snapshot_with_retry(pid: ProcessId) -> Option<SafeHandle> {
    let flags = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32;
    for attempt in 0..SNAPSHOT_RETRIES {
        // SAFETY: `CreateToolhelp32Snapshot` takes plain flags and PID with no pointer arguments.
        match unsafe { CreateToolhelp32Snapshot(flags, pid.as_u32()) } {
            Ok(raw) => {
                // SAFETY: `CreateToolhelp32Snapshot` succeeded and returned an owned handle.
                return unsafe { SafeHandle::from_raw(raw) };
            }
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_BAD_LENGTH) => {
                if attempt + 1 < SNAPSHOT_RETRIES {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(_) => return None,
        }
    }
    None
}

fn normalize_wide_for_compare(path: &Path) -> Vec<u16> {
    let normalized = strip_verbatim_prefix_if_short(path);
    let raw: Vec<u16> = normalized.as_os_str().encode_wide().collect();
    normalize_wide_slice(&raw)
}

fn normalize_wide_slice(wide: &[u16]) -> Vec<u16> {
    let stripped = strip_verbatim_wide_for_compare(wide);
    stripped
        .into_iter()
        .map(|ch| {
            if ch == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                ch
            }
        })
        .collect()
}

fn paths_equal_ordinal(lhs: &[u16], rhs: &[u16]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    // SAFETY: `lhs` and `rhs` are valid UTF-16 slices; `CompareStringOrdinal` performs an
    // NTFS-faithful ordinal case-insensitive comparison without Unicode folding (`ß` != `ss`).
    unsafe { CompareStringOrdinal(lhs, rhs, true) == CSTR_EQUAL }
}
