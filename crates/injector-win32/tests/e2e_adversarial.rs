#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::PathBuf;
use std::thread;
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
fn e2e_long_path_dll_loses_module_snapshot_verification() -> Result<(), Box<dyn std::error::Error>>
{
    let artifacts = ensure_e2e_artifacts()?;
    let root = unique_temp_dir("long");
    let _cleanup = TempDirGuard(root.clone());

    let verbatim_dir = PathBuf::from(format!(
        r"\\?\{}\{}\{}",
        root.display(),
        "a".repeat(120),
        "b".repeat(120)
    ));
    fs::create_dir_all(&verbatim_dir)?;
    let long_dll = verbatim_dir.join("test_payload.dll");
    fs::copy(&artifacts.payload_dll, &long_dll)?;

    let target = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let target_info = Win32ProcessEnumerator
        .find_by_pid(target.pid())?
        .ok_or(DomainError::ProcessNotFound { pid: target.pid() })?;

    let canonical_dll = normalize_windows_path(&long_dll)?;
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
    assert!(
        matches!(outcome.verification, ModuleVerification::Verified { .. }),
        "long-path DLL (>260 chars) lost ModuleVerification::Verified due to MODULEENTRY32W::szExePath MAX_PATH truncation: {:?}",
        outcome.verification
    );
    Ok(())
}

#[test]
fn e2e_pe_inspector_must_reject_truncated_dll_before_injection()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let full = fs::read(&artifacts.payload_dll)?;
    let dir = unique_temp_dir("trunc");
    let _cleanup = TempDirGuard(dir.clone());
    fs::create_dir_all(&dir)?;
    let truncated_path = dir.join("truncated.dll");
    fs::write(&truncated_path, &full[..512.min(full.len())])?;
    let res = Win32PeInspector.inspect(&truncated_path);

    assert!(
        res.is_err(),
        "Win32PeInspector accepted a 512-byte truncated DLL whose sections/image body are missing: {res:?}"
    );
    Ok(())
}

#[test]
fn e2e_concurrent_double_injection_into_same_target() -> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let target = TestTargetGuard::spawn(&artifacts.target_exe)?;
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
    let event =
        NamedEvent::create_manual_reset(&format!(r"Local\CondorTestPayload_{}", target.pid()))?;

    let v1 = validated.clone();
    let v2 = validated;
    let t1 = thread::spawn(move || {
        let mut sink = NoopProgressSink;
        LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &v1, &mut sink)
    });
    let t2 = thread::spawn(move || {
        let mut sink = NoopProgressSink;
        LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &v2, &mut sink)
    });

    let r1 = t1.join().map_err(|_| String::from("thread 1 panicked"))??;
    let r2 = t2.join().map_err(|_| String::from("thread 2 panicked"))??;
    assert!(matches!(
        r1.verification,
        ModuleVerification::Verified { .. }
    ));
    assert!(matches!(
        r2.verification,
        ModuleVerification::Verified { .. }
    ));
    assert!(event.wait(Duration::from_secs(3))?);
    Ok(())
}
