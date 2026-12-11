#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::pe::{DependencyStatus, PeFormat};
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::ProcessOpener;
use injector_domain::ports::module_inspector::ModuleEjector;
use injector_domain::ports::pe_inspector::PeInspector;
use injector_win32::pe::exports::{ExportLookup, lookup_pe_export_in_file};
use injector_win32::pe::inspector::Win32PeInspector;
use injector_win32::privilege::query_current_privilege_level;
use injector_win32::process::enumerator::Win32ProcessEnumerator;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::strategy::eject::Win32ModuleEjector;

#[test]
fn enumerates_processes_and_finds_current_process() -> Result<(), DomainError> {
    let enumerator = Win32ProcessEnumerator;
    let current_pid = ProcessId::from_raw(std::process::id());

    let processes = enumerator.list_processes()?;
    assert!(!processes.is_empty(), "process snapshot must not be empty");

    let self_info = processes
        .into_iter()
        .find(|proc_info| proc_info.pid == current_pid)
        .ok_or(DomainError::ProcessNotFound { pid: current_pid })?;

    assert!(self_info.accessible);
    assert_eq!(self_info.architecture, Some(Architecture::host()));
    assert!(self_info.executable_path.is_some());
    assert!(self_info.creation_time.is_some());
    assert_ne!(self_info.name, "");

    let _privilege = enumerator.current_privilege_level()?;
    Ok(())
}

#[test]
fn opens_current_process_and_exercises_raii_remote_allocation() -> Result<(), DomainError> {
    let opener = Win32ProcessOpener;
    let current_pid = ProcessId::from_raw(std::process::id());
    let access = ProcessAccess::QUERY_LIMITED
        .union(ProcessAccess::VM_OPERATION)
        .union(ProcessAccess::VM_WRITE);

    let handle = opener.open(current_pid, access)?;
    assert_eq!(handle.pid(), current_pid);
    assert_eq!(handle.granted_access(), access);
    assert_eq!(handle.architecture()?, Architecture::host());
    assert!(handle.is_alive()?);

    let payload = b"condor-raii-test-payload\0";
    let remote = handle.allocate_remote(payload.len())?;
    assert_ne!(remote.address(), 0);
    assert_eq!(remote.size(), payload.len());
    assert!(remote.is_armed());

    handle.write_remote(remote.address(), payload)?;
    // Explicitly drop `handle` before `remote` to verify `Arc<SafeHandle>` prevents handle UAC.
    drop(handle);
    drop(remote);

    Ok(())
}

#[test]
fn rejects_nonexistent_process_cleanly() {
    let opener = Win32ProcessOpener;
    let missing_pid = ProcessId::from_raw(u32::MAX - 3);
    let result = opener.open(missing_pid, ProcessAccess::QUERY_LIMITED);
    assert!(result.is_err());
}

#[test]
fn inspects_real_windows_kernel32_and_current_exe() -> Result<(), Box<dyn std::error::Error>> {
    let inspector = Win32PeInspector;

    let kernel32 = Path::new(r"C:\Windows\System32\kernel32.dll");
    let k32_meta = inspector.inspect(kernel32)?;
    assert!(k32_meta.is_dll);
    assert_eq!(k32_meta.architecture, Architecture::X64);
    assert_eq!(k32_meta.format, PeFormat::Pe32Plus);
    assert!(!k32_meta.is_dotnet);
    assert!(k32_meta.file_size > 0);
    assert!(k32_meta.section_count > 0);
    assert!(k32_meta.sha256.as_deref().is_some_and(|h| h.len() == 64));
    assert_ne!(k32_meta.dependencies.len(), 0);
    assert!(
        k32_meta
            .dependencies
            .iter()
            .any(|d| d.status == DependencyStatus::ApiSet
                || d.name.eq_ignore_ascii_case("ntdll.dll"))
    );

    let current_exe = std::env::current_exe()?;
    let exe_meta = inspector.inspect(&current_exe)?;
    assert!(!exe_meta.is_dll);
    assert_eq!(exe_meta.architecture, Architecture::host());
    Ok(())
}

#[test]
fn find_by_pid_direct_lookup_matches_handle_creation_time_and_rejects_missing()
-> Result<(), DomainError> {
    let enumerator = Win32ProcessEnumerator;
    let current_pid = ProcessId::from_raw(std::process::id());

    let self_info = enumerator
        .find_by_pid(current_pid)?
        .ok_or(DomainError::ProcessNotFound { pid: current_pid })?;
    assert!(self_info.accessible);
    assert_eq!(self_info.architecture, Some(Architecture::host()));
    assert!(self_info.creation_time.is_some());
    assert_ne!(self_info.name, "");

    let handle = Win32ProcessOpener.open(current_pid, ProcessAccess::QUERY_LIMITED)?;
    assert_eq!(handle.creation_time()?, self_info.creation_time);

    let missing = enumerator.find_by_pid(ProcessId::from_raw(u32::MAX - 3))?;
    assert!(missing.is_none());
    Ok(())
}

#[test]
fn query_privilege_level_is_idempotent_read_only_query() -> Result<(), DomainError> {
    let first = query_current_privilege_level()?;
    let second = query_current_privilege_level()?;
    assert_eq!(first, second);
    Ok(())
}

#[test]
fn integrity_level_and_injectability_detected_on_current_process() -> Result<(), DomainError> {
    let current_pid = ProcessId::from_raw(std::process::id());
    let info = Win32ProcessEnumerator
        .find_by_pid(current_pid)?
        .ok_or(DomainError::ProcessNotFound { pid: current_pid })?;
    assert!(info.injectable);
    assert!(info.integrity_level.is_some());
    Ok(())
}

#[test]
fn ejector_blocks_critical_system_modules_before_opening_process() {
    let ejector = Win32ModuleEjector::default();
    let other_pid = ProcessId::from_raw(std::process::id().saturating_add(99));
    for critical in ["ntdll.dll", "KERNEL32.DLL", "notepad.exe", "wow64.dll"] {
        let res = ejector.eject(
            &Win32ProcessOpener,
            other_pid,
            0x7FFA_1000_0000,
            critical,
            None,
            Duration::from_secs(2),
        );
        assert!(matches!(res, Err(DomainError::InvalidTargetProcess { .. })));
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn resolves_syswow64_kernel32_load_and_free_library_exports() -> Result<(), DomainError> {
    let syswow64_k32 = Path::new(r"C:\Windows\SysWOW64\kernel32.dll");
    let load_lib = lookup_pe_export_in_file(syswow64_k32, "LoadLibraryW")?;
    let free_lib = lookup_pe_export_in_file(syswow64_k32, "FreeLibrary")?;
    assert!(matches!(
        load_lib,
        Some(ExportLookup::Rva(rva)) if rva > 0
    ));
    assert!(matches!(
        free_lib,
        Some(ExportLookup::Rva(rva)) if rva > 0
    ));
    assert_eq!(
        lookup_pe_export_in_file(syswow64_k32, "DefinitelyMissingCondorExport999")?,
        None
    );
    Ok(())
}
