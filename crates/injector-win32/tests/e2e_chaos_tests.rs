#![forbid(unsafe_code)]

mod common;

use std::time::Duration;

use common::{TestTargetGuard, ensure_wow64_i686_artifacts, host_ctx};
use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest};
use injector_domain::model::process::Architecture;
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::module_inspector::ModuleEjector;
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::validation::validate_injection_request;
use injector_win32::pe::inspector::Win32PeInspector;
use injector_win32::process::enumerator::Win32ProcessEnumerator;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::strategy::eject::Win32ModuleEjector;
use injector_win32::strategy::module_list::list_loaded_modules;
use injector_win32::utf16::normalize_windows_path;

#[test]
fn e2e_break_wow64_suspended_process_advertised_injectable_fails_symbol_resolution()
-> Result<(), Box<dyn std::error::Error>> {
    if Architecture::host() != Architecture::X64 {
        return Ok(());
    }
    let artifacts = ensure_wow64_i686_artifacts()?;
    let target = TestTargetGuard::spawn_suspended(&artifacts.target_exe)?;

    let target_info = Win32ProcessEnumerator
        .find_by_pid(target.pid())?
        .ok_or(DomainError::ProcessNotFound { pid: target.pid() })?;

    let canonical_dll = normalize_windows_path(&artifacts.payload_dll)?;
    let pe_meta = Win32PeInspector.inspect(&canonical_dll)?;
    let req = InjectionRequest::new(
        target.pid(),
        canonical_dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    assert!(
        !target_info.injectable,
        "Suspended uninitialized 32-bit WoW64 process must not be advertised as injectable=true"
    );
    let validation =
        validate_injection_request(host_ctx(), &req, &target_info, &pe_meta, canonical_dll);
    assert!(
        matches!(validation, Err(DomainError::AccessDenied { .. })),
        "Expected uninitialized suspended WoW64 process to be rejected during validation, got: {validation:?}"
    );
    Ok(())
}

#[test]
fn e2e_break_ejector_disguised_kernel32_full_path_against_real_target()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = common::ensure_e2e_artifacts()?;
    let target = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let modules = list_loaded_modules(target.pid())?;
    let kernel32 = modules
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case("kernel32.dll"))
        .ok_or_else(|| String::from("kernel32.dll not found in test-target"))?;

    let info = Win32ProcessEnumerator
        .find_by_pid(target.pid())?
        .ok_or(DomainError::ProcessNotFound { pid: target.pid() })?;

    let res = Win32ModuleEjector::default().eject(
        &Win32ProcessOpener,
        target.pid(),
        kernel32.base_address,
        r"C:\Windows\System32\kernel32.dll",
        info.creation_time,
        Duration::from_secs(5),
    );
    assert!(
        matches!(res, Err(DomainError::InvalidTargetProcess { .. })),
        "E2E Win32ModuleEjector accepted full path to kernel32.dll and executed remote FreeLibrary: {res:?}"
    );
    Ok(())
}
