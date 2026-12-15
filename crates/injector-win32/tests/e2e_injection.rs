#![forbid(unsafe_code)]

mod common;

use std::time::Duration;

use common::{TestTargetGuard, ensure_e2e_artifacts, ensure_wow64_i686_artifacts, host_ctx};
use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest, ModuleVerification};
use injector_domain::model::pe::PeValidationError;
use injector_domain::model::process::Architecture;
use injector_domain::model::progress::{InjectionEvent, InjectionStage};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, NoopProgressSink, ProgressSink};
use injector_domain::validation::validate_injection_request;
use injector_win32::pe::inspector::Win32PeInspector;
use injector_win32::process::enumerator::Win32ProcessEnumerator;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::raii::event::NamedEvent;
use injector_win32::strategy::eject::Win32ModuleEjector;
use injector_win32::strategy::load_library::LoadLibraryWStrategy;
use injector_win32::strategy::module_check::Win32ModuleInspector;
use injector_win32::utf16::normalize_windows_path;

struct RecordingSink(Vec<InjectionStage>);

impl ProgressSink for RecordingSink {
    fn emit(&mut self, event: InjectionEvent) {
        self.0.push(event.stage);
    }
}

const EXPECTED_STAGES: &[InjectionStage] = &[
    InjectionStage::OpeningProcess,
    InjectionStage::ResolvingEntryPoint,
    InjectionStage::AllocatingRemoteMemory,
    InjectionStage::WritingPayload,
    InjectionStage::CreatingRemoteThread,
    InjectionStage::WaitingForCompletion,
    InjectionStage::CleaningUp,
    InjectionStage::VerifyingModule,
    InjectionStage::Completed,
];

#[test]
fn e2e_injects_test_payload_and_confirms_named_event() -> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let target_guard = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let target_pid = target_guard.pid();

    let target_info = Win32ProcessEnumerator
        .find_by_pid(target_pid)?
        .ok_or(DomainError::ProcessNotFound { pid: target_pid })?;
    assert!(target_info.accessible);
    assert_eq!(target_info.architecture, Some(Architecture::host()));

    let canonical_dll = normalize_windows_path(&artifacts.payload_dll)?;
    let pe_meta = Win32PeInspector.inspect(&canonical_dll)?;
    assert!(pe_meta.is_dll);
    assert_eq!(pe_meta.architecture, Architecture::host());

    let event_name = format!(r"Local\CondorTestPayload_{target_pid}");
    let named_event = NamedEvent::create_manual_reset(&event_name)?;

    let raw_req = InjectionRequest::new(
        target_pid,
        canonical_dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let validated =
        validate_injection_request(host_ctx(), &raw_req, &target_info, &pe_meta, canonical_dll)?;

    let mut sink = RecordingSink(Vec::new());
    let outcome =
        LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &validated, &mut sink)?;

    assert_eq!(outcome.target_pid, target_pid);
    assert!(matches!(
        outcome.verification,
        ModuleVerification::Verified { base_address } if base_address != 0
    ));
    assert!(named_event.wait(Duration::from_secs(3))?);
    assert_eq!(sink.0.as_slice(), EXPECTED_STAGES);

    assert!(target_guard.stop_cleanly()?);
    Ok(())
}

#[test]
fn e2e_rejects_injecting_non_dll_executable() -> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let target_guard = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let target_pid = target_guard.pid();

    let target_info = Win32ProcessEnumerator
        .find_by_pid(target_pid)?
        .ok_or(DomainError::ProcessNotFound { pid: target_pid })?;
    let exe_path = normalize_windows_path(&artifacts.target_exe)?;
    let exe_meta = Win32PeInspector.inspect(&exe_path)?;
    let req = InjectionRequest::new(target_pid, exe_path.clone(), InjectionMethod::LoadLibraryW);

    let err = validate_injection_request(host_ctx(), &req, &target_info, &exe_meta, exe_path);
    assert_eq!(
        err,
        Err(DomainError::PeValidation(PeValidationError::NotADll))
    );
    assert!(target_guard.stop_cleanly()?);
    Ok(())
}

#[test]
fn e2e_returns_clean_error_when_target_already_exited() -> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let target_guard = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let dead_pid = target_guard.pid();

    let stale_info = Win32ProcessEnumerator
        .find_by_pid(dead_pid)?
        .ok_or(DomainError::ProcessNotFound { pid: dead_pid })?;
    assert!(target_guard.stop_cleanly()?);

    let dll_path = normalize_windows_path(&artifacts.payload_dll)?;
    let pe_meta = Win32PeInspector.inspect(&dll_path)?;
    let req = InjectionRequest::new(dead_pid, dll_path.clone(), InjectionMethod::LoadLibraryW);
    let validated = validate_injection_request(host_ctx(), &req, &stale_info, &pe_meta, dll_path)?;

    let mut sink = NoopProgressSink;
    let res = LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &validated, &mut sink);
    assert!(matches!(
        res,
        Err(DomainError::ProcessNotFound { .. }
            | DomainError::ProcessExited { .. }
            | DomainError::OsError { .. }
            | DomainError::AccessDenied { .. })
    ));
    Ok(())
}

#[test]
fn e2e_injects_lists_loaded_modules_and_ejects_via_free_library()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let target_guard = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let target_pid = target_guard.pid();

    let target_info = Win32ProcessEnumerator
        .find_by_pid(target_pid)?
        .ok_or(DomainError::ProcessNotFound { pid: target_pid })?;
    let canonical_dll = normalize_windows_path(&artifacts.payload_dll)?;
    let pe_meta = Win32PeInspector.inspect(&canonical_dll)?;
    let event = NamedEvent::create_manual_reset(&format!(r"Local\CondorTestPayload_{target_pid}"))?;

    let req = InjectionRequest::new(
        target_pid,
        canonical_dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let validated =
        validate_injection_request(host_ctx(), &req, &target_info, &pe_meta, canonical_dll)?;
    let mut sink = NoopProgressSink;
    let outcome =
        LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &validated, &mut sink)?;
    assert!(event.wait(Duration::from_secs(3))?);

    let ModuleVerification::Verified { base_address } = outcome.verification else {
        return Err(String::from("expected verified 64-bit base address").into());
    };

    let modules_before = Win32ModuleInspector.list_modules(target_pid)?;
    let injected = modules_before
        .iter()
        .find(|m| m.base_address == base_address)
        .ok_or("injected test_payload.dll missing from list_modules")?;
    assert!(!injected.is_system_critical);
    assert!(injected.image_size > 0);
    assert!(modules_before.iter().any(|m| m.is_system_critical));

    let eject_outcome = Win32ModuleEjector::default().eject(
        &Win32ProcessOpener,
        target_pid,
        base_address,
        &injected.name,
        target_info.creation_time,
        Duration::from_secs(5),
    )?;
    assert!(eject_outcome.unloaded);

    let modules_after = Win32ModuleInspector.list_modules(target_pid)?;
    assert!(modules_after.iter().all(|m| m.base_address != base_address));
    assert!(target_guard.stop_cleanly()?);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[test]
fn e2e_wow64_x64_to_x86_injects_lists_32bit_modules_and_ejects()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_wow64_i686_artifacts()?;
    let target_guard = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let pid = target_guard.pid();

    let target_info = Win32ProcessEnumerator
        .find_by_pid(pid)?
        .ok_or(DomainError::ProcessNotFound { pid })?;
    assert_eq!(target_info.architecture, Some(Architecture::X86));
    assert!(target_info.injectable);

    let canonical_dll = normalize_windows_path(&artifacts.payload_dll)?;
    let pe_meta = Win32PeInspector.inspect(&canonical_dll)?;
    assert_eq!(pe_meta.architecture, Architecture::X86);

    let event = NamedEvent::create_manual_reset(&format!(r"Local\CondorTestPayload_{pid}"))?;
    let req = InjectionRequest::new(pid, canonical_dll.clone(), InjectionMethod::LoadLibraryW);
    let validated =
        validate_injection_request(host_ctx(), &req, &target_info, &pe_meta, canonical_dll)?;
    let mut sink = NoopProgressSink;
    let outcome =
        LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &validated, &mut sink)?;
    assert!(event.wait(Duration::from_secs(3))?);

    let ModuleVerification::Verified { base_address } = outcome.verification else {
        return Err(String::from("expected verified 32-bit WoW64 base address").into());
    };
    assert!(u32::try_from(base_address).is_ok());
    verify_wow64_modules_and_eject(pid, base_address, target_info.creation_time)?;
    assert!(target_guard.stop_cleanly()?);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn verify_wow64_modules_and_eject(
    pid: injector_domain::model::process::ProcessId,
    base_address: u64,
    creation_time: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let modules = Win32ModuleInspector.list_modules(pid)?;
    assert!(
        modules
            .iter()
            .all(|m| u32::try_from(m.base_address).is_ok())
    );
    let injected = modules
        .iter()
        .find(|m| m.base_address == base_address)
        .ok_or("injected 32-bit test_payload.dll missing from WoW64 list_modules")?;

    // Rejects attempting to eject a 64-bit address from a 32-bit WoW64 target.
    let bad_64bit = Win32ModuleEjector::default().eject(
        &Win32ProcessOpener,
        pid,
        0x7FF0_0000_0000,
        "custom.dll",
        creation_time,
        Duration::from_secs(2),
    );
    assert!(matches!(bad_64bit, Err(DomainError::OsError { .. })));

    let eject_out = Win32ModuleEjector::default().eject(
        &Win32ProcessOpener,
        pid,
        base_address,
        &injected.name,
        creation_time,
        Duration::from_secs(5),
    )?;
    assert!(eject_out.unloaded);
    assert!(
        Win32ModuleInspector
            .list_modules(pid)?
            .iter()
            .all(|m| m.base_address != base_address)
    );
    Ok(())
}
