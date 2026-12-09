#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessId, ProcessInfo};
use injector_domain::model::progress::{InjectionStage, OperationState};
use injector_domain::validation::{
    ValidationContext, validate_dll_path, validate_injection_request, validate_preliminary_request,
};

fn sample_ctx() -> ValidationContext {
    ValidationContext {
        injector_arch: Architecture::X64,
        injector_pid: ProcessId::from_raw(1000),
    }
}

fn sample_process(pid: u32) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: Some(ProcessId::from_raw(4)),
        name: String::from("target.exe"),
        executable_path: Some(PathBuf::from(r"C:\Apps\target.exe")),
        architecture: Some(Architecture::X64),
        session_id: Some(1),
        creation_time: None,
        integrity_level: None,
        accessible: true,
        injectable: true,
    }
}

fn sample_pe(path: &str) -> PeMetadata {
    PeMetadata {
        path: PathBuf::from(path),
        file_size: 4096,
        architecture: Architecture::X64,
        format: PeFormat::Pe32Plus,
        is_dll: true,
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
fn red_team_validate_dll_path_must_reject_trailing_dot_and_parent_traversal() {
    let bypass_paths = [
        r"C:\Payloads\.",
        r"C:\Payloads\sub\.",
        r"C:\Payloads\evil.dll\.",
        r"C:\Payloads\evil.dll/.",
        r"C:\Payloads\..\System32\evil.dll",
        r"C:\Payloads\.\evil.dll",
    ];

    for raw in bypass_paths {
        let res = validate_dll_path(Path::new(raw));
        assert!(
            res.is_err(),
            "validate_dll_path accepted non-canonical/directory-dot path '{raw}': {res:?}"
        );
    }
}

#[test]
fn red_team_validate_dll_path_must_reject_verbatim_devices_pipes_and_console_names() {
    let hostile_devices = [
        r"\\?\NUL",
        r"\\?\PhysicalDrive0",
        r"\\?\PIPE\condor_pipe",
        r"\\?\MAILSLOT\condor_slot",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\evil.dll",
        r"//?/C:/Payloads/CON",
        r"C:\Payloads\CONIN$.dll",
        r"C:\Payloads\CONOUT$",
        r"C:\evil \payload.dll",
        r"C:\evil.\payload.dll",
    ];

    for raw in hostile_devices {
        let res = validate_dll_path(Path::new(raw));
        assert!(
            res.is_err(),
            "validate_dll_path accepted hostile device/console/trailing-space path '{raw}': {res:?}"
        );
    }
}

#[test]
fn red_team_preliminary_request_must_reject_raw_nul_ads_and_device_paths() {
    let hostile_requests = [
        "C:\\Payloads\\evil.dll\0hidden.dll",
        r"C:\Payloads\evil.dll:stream",
        r"\\.\PhysicalDrive0",
    ];

    for raw in hostile_requests {
        let req = InjectionRequest::new(
            ProcessId::from_raw(2048),
            PathBuf::from(raw),
            InjectionMethod::LoadLibraryW,
        );
        let res = validate_preliminary_request(sample_ctx(), &req);
        assert!(
            res.is_err(),
            "validate_preliminary_request accepted hostile raw request path '{raw}': {res:?}"
        );
    }
}

#[test]
fn red_team_validate_injection_request_must_reject_hostile_raw_request_path_even_if_canonical_is_clean()
 {
    let canonical = PathBuf::from(r"C:\Payloads\clean.dll");
    let req = InjectionRequest::new(
        ProcessId::from_raw(2048),
        PathBuf::from(r"C:\Payloads\clean.dll:ads_stream"),
        InjectionMethod::LoadLibraryW,
    );
    let target = sample_process(2048);
    let pe = sample_pe(r"C:\Payloads\clean.dll");

    let res = validate_injection_request(sample_ctx(), &req, &target, &pe, canonical);
    assert!(
        res.is_err(),
        "validate_injection_request ignored hostile ADS in request.dll_path: {res:?}"
    );
}

#[test]
fn red_team_state_machine_must_forbid_skipping_execution_stages_to_completed_or_succeeded() {
    let pid = ProcessId::from_raw(4242);

    // Attack A: Jumping from Validating straight to Completed without opening/allocating/writing/threading.
    let validating = OperationState::Injecting {
        pid,
        stage: InjectionStage::Validating,
    };
    let jump_completed = validating.transition_to(OperationState::Injecting {
        pid,
        stage: InjectionStage::Completed,
    });
    assert!(
        jump_completed.is_err(),
        "state machine allowed skipping directly from Validating to Completed: {jump_completed:?}"
    );

    // Attack B: Jumping from OpeningProcess directly to Succeeded without ever verifying or completing.
    let opening = OperationState::Injecting {
        pid,
        stage: InjectionStage::OpeningProcess,
    };
    let jump_succeeded = opening.transition_to(OperationState::Succeeded { pid });
    assert!(
        jump_succeeded.is_err(),
        "state machine allowed jumping from OpeningProcess directly to Succeeded: {jump_succeeded:?}"
    );
}

#[test]
fn red_team_state_machine_must_allow_transition_to_failed_from_idle_and_succeeded() {
    let prev_pid = ProcessId::from_raw(4242);
    assert_eq!(
        OperationState::Idle.transition_to(OperationState::Failed),
        Ok(OperationState::Failed),
        "Idle -> Failed must be valid when preliminary validation fails"
    );
    assert_eq!(
        OperationState::Succeeded { pid: prev_pid }.transition_to(OperationState::Failed),
        Ok(OperationState::Failed),
        "Succeeded -> Failed must be valid when a subsequent request fails preliminary validation"
    );
    assert_eq!(
        DomainError::InvalidStateTransition {
            from: OperationState::Idle,
            to: OperationState::Failed,
        },
        DomainError::InvalidStateTransition {
            from: OperationState::Idle,
            to: OperationState::Failed,
        }
    );
}
