#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest, MAX_INJECTION_TIMEOUT};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId, ProcessInfo};
use injector_domain::model::progress::{InjectionStage, OperationState};
use injector_domain::validation::{
    ValidationContext, validate_dll_path, validate_injection_request, validate_timeout,
};

fn sample_ctx() -> ValidationContext {
    ValidationContext {
        injector_arch: Architecture::X64,
        injector_pid: ProcessId::from_raw(1000),
    }
}

fn sample_process(pid: u32, accessible: bool, arch: Option<Architecture>) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: Some(ProcessId::from_raw(4)),
        name: String::from("target.exe"),
        executable_path: Some(PathBuf::from(r"C:\Apps\target.exe")),
        architecture: arch,
        session_id: Some(1),
        creation_time: None,
        integrity_level: None,
        accessible,
        injectable: accessible,
    }
}

fn sample_pe(path: &str, arch: Architecture, is_dll: bool) -> PeMetadata {
    PeMetadata {
        path: PathBuf::from(path),
        file_size: 4096,
        architecture: arch,
        format: if arch == Architecture::X86 {
            PeFormat::Pe32
        } else {
            PeFormat::Pe32Plus
        },
        is_dll,
        is_dotnet: false,
        is_dotnet_il_only: false,
        subsystem: PeSubsystem::WindowsCui,
        entry_point_rva: 0x1000,
        image_size: 0x4000,
        section_count: 4,
        dependencies: Vec::new(),
        sha256: None,
    }
}

#[test]
fn state_machine_must_reject_backward_stage_and_failed_to_succeeded_transitions() {
    let pid = ProcessId::from_raw(4242);

    // Attack 1: Backward transition from Completed -> Validating must be illegal.
    let completed_stage = OperationState::Injecting {
        pid,
        stage: InjectionStage::Completed,
    };
    let backward = completed_stage.transition_to(OperationState::Injecting {
        pid,
        stage: InjectionStage::Validating,
    });
    assert!(
        backward.is_err(),
        "state machine allowed backward stage transition: {backward:?}"
    );

    // Attack 2: Transitioning from Injecting(Failed) -> Succeeded must be illegal.
    let failed_stage = OperationState::Injecting {
        pid,
        stage: InjectionStage::Failed,
    };
    let failed_to_ok = failed_stage.transition_to(OperationState::Succeeded { pid });
    assert!(
        failed_to_ok.is_err(),
        "state machine allowed Injecting(Failed) -> Succeeded: {failed_to_ok:?}"
    );

    // Attack 3: Jumping directly from Validating -> Succeeded skipping all execution stages.
    let validating = OperationState::Injecting {
        pid,
        stage: InjectionStage::Validating,
    };
    let skip_all = validating.transition_to(OperationState::Succeeded { pid });
    assert!(
        skip_all.is_err(),
        "state machine allowed skipping directly from Validating -> Succeeded: {skip_all:?}"
    );

    // Attack 4: Entering Injecting with PID 0 (System Idle) must be illegal.
    let idle_pid = OperationState::Idle.transition_to(OperationState::Injecting {
        pid: ProcessId::from_raw(0),
        stage: InjectionStage::Validating,
    });
    assert!(
        idle_pid.is_err(),
        "state machine allowed Injecting with PID 0: {idle_pid:?}"
    );
}

#[test]
fn validation_must_reject_mismatched_pe_metadata_and_empty_request_path() {
    let req = InjectionRequest::new(
        ProcessId::from_raw(2048),
        PathBuf::new(),
        InjectionMethod::LoadLibraryW,
    );
    let target = sample_process(2048, true, Some(Architecture::X64));
    let inspected_other_dll = sample_pe(r"C:\Trusted\other_inspected.dll", Architecture::X64, true);
    let actual_payload = PathBuf::from(r"C:\Evil\uninspected.exe");

    let result = validate_injection_request(
        sample_ctx(),
        &req,
        &target,
        &inspected_other_dll,
        actual_payload,
    );
    assert!(
        result.is_err(),
        "validate_injection_request accepted mismatched PE metadata path and empty request.dll_path"
    );
}

#[test]
fn validation_must_reject_inaccessible_target_process() {
    let dll = PathBuf::from(r"C:\Payloads\sample.dll");
    let req = InjectionRequest::new(
        ProcessId::from_raw(2048),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let inaccessible = sample_process(2048, false, Some(Architecture::X64));
    let pe = sample_pe(r"C:\Payloads\sample.dll", Architecture::X64, true);

    let result = validate_injection_request(sample_ctx(), &req, &inaccessible, &pe, dll);
    assert!(
        result.is_err(),
        "validate_injection_request accepted target with accessible=false"
    );
}

#[test]
fn validate_dll_path_must_reject_directories_devices_and_ads() {
    let hostile_paths = [
        r"C:\Windows\",
        r"\\?\C:\Windows\System32\",
        r"\\.\NUL",
        r"\\.\PhysicalDrive0",
        r"C:\Payloads\payload.dll:hidden_stream",
        r"C:\Payloads\CON",
        r"C:\Payloads\payload.dll ",
        r"C:\Payloads\payload.dll.",
    ];

    for raw in hostile_paths {
        let res = validate_dll_path(Path::new(raw));
        assert!(
            res.is_err(),
            "validate_dll_path unexpectedly accepted hostile path '{raw}'"
        );
    }
}

#[test]
fn timeout_submillisecond_overflow_reports_accurate_milliseconds() {
    let just_over = MAX_INJECTION_TIMEOUT + Duration::from_nanos(1);
    let err = validate_timeout(just_over);
    assert!(matches!(
        err,
        Err(DomainError::InvalidTimeout { timeout_ms, .. }) if timeout_ms > 60_000
    ));
}

#[test]
fn validation_resilience_against_extreme_values() {
    assert!(matches!(
        validate_timeout(Duration::ZERO),
        Err(DomainError::InvalidTimeout { timeout_ms: 0, .. })
    ));
    assert!(matches!(
        validate_timeout(Duration::MAX),
        Err(DomainError::InvalidTimeout { .. })
    ));

    let unknown_arch = sample_process(u32::MAX, true, Some(Architecture::Unknown(0xFFFF)));
    let pe = sample_pe(r"C:\Payloads\a.dll", Architecture::X64, true);
    let req = InjectionRequest::new(
        ProcessId::from_raw(u32::MAX),
        PathBuf::from(r"C:\Payloads\a.dll"),
        InjectionMethod::LoadLibraryW,
    );
    let res = validate_injection_request(
        sample_ctx(),
        &req,
        &unknown_arch,
        &pe,
        PathBuf::from(r"C:\Payloads\a.dll"),
    );
    assert!(matches!(
        res,
        Err(DomainError::UnsupportedArchitecture { .. })
    ));

    let empty_access = ProcessAccess::empty();
    assert!(!empty_access.contains(ProcessAccess::QUERY_LIMITED));
}
