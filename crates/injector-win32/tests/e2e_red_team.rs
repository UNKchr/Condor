#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::{TempDirGuard, TestTargetGuard, ensure_e2e_artifacts, host_ctx, unique_temp_dir};
use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest, ModuleVerification};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, NoopProgressSink};
use injector_domain::validation::validate_injection_request;
use injector_win32::pe::inspector::Win32PeInspector;
use injector_win32::process::enumerator::Win32ProcessEnumerator;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::raii::event::NamedEvent;
use injector_win32::strategy::load_library::LoadLibraryWStrategy;
use injector_win32::utf16::normalize_windows_path;

#[test]
fn e2e_red_team_suspended_process_must_not_be_reported_as_injectable_or_crash_silently()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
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
    let validated =
        validate_injection_request(host_ctx(), &req, &target_info, &pe_meta, canonical_dll)?;

    let mut sink = NoopProgressSink;
    let res = LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &validated, &mut sink);
    assert!(
        res.is_ok(),
        "LoadLibraryWStrategy failed against a CREATE_SUSPENDED process (kernel32 not initialized): {res:?}"
    );
    Ok(())
}

#[test]
fn e2e_red_team_unicode_spaces_and_emoji_dll_path_injection()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let dir = unique_temp_dir("rt_unicode").join("dir with spaces 🦀 ñ テスト");
    let _cleanup = TempDirGuard(dir.parent().map_or_else(|| dir.clone(), Path::to_path_buf));
    fs::create_dir_all(&dir)?;

    let unicode_dll = dir.join("pây_lôad 🦀.dll");
    fs::copy(&artifacts.payload_dll, &unicode_dll)?;

    let target = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let target_info = Win32ProcessEnumerator
        .find_by_pid(target.pid())?
        .ok_or(DomainError::ProcessNotFound { pid: target.pid() })?;
    let canonical_dll = normalize_windows_path(&unicode_dll)?;
    let pe_meta = Win32PeInspector.inspect(&canonical_dll)?;
    let event =
        NamedEvent::create_manual_reset(&format!(r"Local\CondorTestPayload_{}", target.pid()))?;

    let req = InjectionRequest::new(
        target.pid(),
        canonical_dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let validated =
        validate_injection_request(host_ctx(), &req, &target_info, &pe_meta, canonical_dll)?;
    let mut sink = NoopProgressSink;
    let outcome =
        LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &validated, &mut sink)?;

    assert!(event.wait(Duration::from_secs(3))?);
    assert!(matches!(
        outcome.verification,
        ModuleVerification::Verified { .. }
    ));
    Ok(())
}

#[test]
fn e2e_red_team_native_subsystem_dll_must_be_rejected_before_remote_load()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let dir = unique_temp_dir("rt_native_subsys");
    let _cleanup = TempDirGuard(dir.clone());
    fs::create_dir_all(&dir)?;

    let mut dll_bytes = fs::read(&artifacts.payload_dll)?;
    let e_lfanew = u32::from_le_bytes(dll_bytes[0x3C..0x40].try_into()?) as usize;
    let opt_off = e_lfanew + 4 + 20;
    dll_bytes[opt_off + 68..opt_off + 70].copy_from_slice(&1_u16.to_le_bytes());

    let native_dll = dir.join("native_driver.dll");
    fs::write(&native_dll, &dll_bytes)?;

    let target = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let target_info = Win32ProcessEnumerator
        .find_by_pid(target.pid())?
        .ok_or(DomainError::ProcessNotFound { pid: target.pid() })?;
    let canonical_dll = normalize_windows_path(&native_dll)?;
    let pe_meta = Win32PeInspector.inspect(&canonical_dll)?;
    let req = InjectionRequest::new(
        target.pid(),
        canonical_dll.clone(),
        InjectionMethod::LoadLibraryW,
    );

    let validation =
        validate_injection_request(host_ctx(), &req, &target_info, &pe_meta, canonical_dll);
    assert!(
        validation.is_err(),
        "validate_injection_request accepted a Native-subsystem binary for user-mode LoadLibraryW injection: {validation:?}"
    );
    Ok(())
}
