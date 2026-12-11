#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    InjectionMethod, InjectionRequest, MAX_INJECTION_TIMEOUT, MIN_INJECTION_TIMEOUT,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem, PeValidationError};
use injector_domain::model::process::{Architecture, ProcessId, ProcessInfo};
use injector_domain::validation::{ValidationContext, validate_injection_request};

fn sample_ctx() -> ValidationContext {
    ValidationContext {
        injector_arch: Architecture::X64,
        injector_pid: ProcessId::from_raw(1000),
    }
}

fn sample_process(pid: u32, arch: Option<Architecture>) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: Some(ProcessId::from_raw(4)),
        name: String::from("target.exe"),
        executable_path: Some(PathBuf::from(r"C:\Apps\target.exe")),
        architecture: arch,
        session_id: Some(1),
        creation_time: Some(100_000),
        integrity_level: None,
        accessible: true,
        injectable: true,
    }
}

fn sample_pe(arch: Architecture, is_dll: bool) -> PeMetadata {
    PeMetadata {
        path: PathBuf::from(r"C:\Payloads\sample.dll"),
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
fn accepts_valid_x64_request() -> Result<(), DomainError> {
    let dll = PathBuf::from(r"C:\Payloads\sample.dll");
    let req = InjectionRequest::new(
        ProcessId::from_raw(2048),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let proc_info = sample_process(2048, Some(Architecture::X64));
    let pe = sample_pe(Architecture::X64, true);

    let validated = validate_injection_request(sample_ctx(), &req, &proc_info, &pe, dll.clone())?;

    assert_eq!(validated.target_pid(), ProcessId::from_raw(2048));
    assert_eq!(validated.canonical_dll_path(), dll.as_path());
    assert_eq!(validated.architecture(), Architecture::X64);
    assert_eq!(validated.method(), InjectionMethod::LoadLibraryW);
    assert_eq!(validated.pe_metadata(), &pe);
    Ok(())
}

#[test]
fn rejects_system_idle_and_self_injection() {
    let dll = PathBuf::from(r"C:\Payloads\sample.dll");
    let pe = sample_pe(Architecture::X64, true);

    let idle_req = InjectionRequest::new(
        ProcessId::from_raw(0),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let idle_proc = sample_process(0, Some(Architecture::X64));
    let idle_err =
        validate_injection_request(sample_ctx(), &idle_req, &idle_proc, &pe, dll.clone());
    assert!(matches!(
        idle_err,
        Err(DomainError::InvalidTargetProcess { pid, .. }) if pid.is_system_idle()
    ));

    let self_req = InjectionRequest::new(
        ProcessId::from_raw(1000),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let self_proc = sample_process(1000, Some(Architecture::X64));
    let self_err = validate_injection_request(sample_ctx(), &self_req, &self_proc, &pe, dll);
    assert!(matches!(
        self_err,
        Err(DomainError::InvalidTargetProcess { pid, .. }) if pid == ProcessId::from_raw(1000)
    ));
}

#[test]
fn validates_wow64_and_rejects_invalid_cross_architecture_combinations() {
    let dll = PathBuf::from(r"C:\Payloads\sample.dll");
    let req = InjectionRequest::new(
        ProcessId::from_raw(2048),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );

    // x64 injector -> x86 WoW64 target + x86 DLL is supported.
    let x86_proc = sample_process(2048, Some(Architecture::X86));
    let x86_pe = sample_pe(Architecture::X86, true);
    let ok = validate_injection_request(sample_ctx(), &req, &x86_proc, &x86_pe, dll.clone());
    assert!(ok.is_ok());

    // x64 injector -> x86 target + x64 DLL is ALWAYS rejected.
    let x64_pe = sample_pe(Architecture::X64, true);
    assert_eq!(
        validate_injection_request(sample_ctx(), &req, &x86_proc, &x64_pe, dll.clone()),
        Err(DomainError::TargetDllArchMismatch {
            target: Architecture::X86,
            dll: Architecture::X64,
        })
    );

    // x86 injector -> x64 target is rejected.
    let x86_ctx = ValidationContext {
        injector_arch: Architecture::X86,
        injector_pid: ProcessId::from_raw(1000),
    };
    let x64_proc = sample_process(2048, Some(Architecture::X64));
    assert_eq!(
        validate_injection_request(x86_ctx, &req, &x64_proc, &x64_pe, dll.clone()),
        Err(DomainError::InjectorTargetArchMismatch {
            injector: Architecture::X86,
            target: Architecture::X64,
        })
    );

    // x64 injector + x64 target -> x86 DLL is rejected.
    assert_eq!(
        validate_injection_request(sample_ctx(), &req, &x64_proc, &x86_pe, dll.clone()),
        Err(DomainError::TargetDllArchMismatch {
            target: Architecture::X64,
            dll: Architecture::X86,
        })
    );

    // Unknown target architecture is rejected.
    let unknown_proc = sample_process(2048, None);
    assert_eq!(
        validate_injection_request(sample_ctx(), &req, &unknown_proc, &x64_pe, dll),
        Err(DomainError::UnknownTargetArchitecture {
            pid: ProcessId::from_raw(2048),
        })
    );
}

#[test]
fn rejects_non_dll_and_invalid_paths() {
    let proc_info = sample_process(2048, Some(Architecture::X64));
    let dll = PathBuf::from(r"C:\Payloads\not_a_dll.exe");
    let req = InjectionRequest::new(
        ProcessId::from_raw(2048),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );

    let exe_pe = sample_pe(Architecture::X64, false);
    assert_eq!(
        validate_injection_request(sample_ctx(), &req, &proc_info, &exe_pe, dll),
        Err(DomainError::PeValidation(PeValidationError::NotADll))
    );

    let valid_pe = sample_pe(Architecture::X64, true);
    for bad_path in [
        PathBuf::new(),
        PathBuf::from("relative.dll"),
        PathBuf::from(r"C:\"),
        PathBuf::from("C:\\bad\0path.dll"),
    ] {
        let res = validate_injection_request(sample_ctx(), &req, &proc_info, &valid_pe, bad_path);
        assert!(matches!(res, Err(DomainError::InvalidDllPath { .. })));
    }
}

#[test]
fn enforces_timeout_bounds() {
    let proc_info = sample_process(2048, Some(Architecture::X64));
    let pe = sample_pe(Architecture::X64, true);
    let dll = PathBuf::from(r"C:\Payloads\sample.dll");

    let mut too_short = InjectionRequest::new(
        ProcessId::from_raw(2048),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    too_short.timeout = MIN_INJECTION_TIMEOUT.saturating_sub(Duration::from_millis(1));
    assert!(matches!(
        validate_injection_request(sample_ctx(), &too_short, &proc_info, &pe, dll.clone()),
        Err(DomainError::InvalidTimeout { .. })
    ));

    let mut too_long = InjectionRequest::new(
        ProcessId::from_raw(2048),
        dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    too_long.timeout = MAX_INJECTION_TIMEOUT + Duration::from_secs(1);
    assert!(matches!(
        validate_injection_request(sample_ctx(), &too_long, &proc_info, &pe, dll),
        Err(DomainError::InvalidTimeout { .. })
    ));
}
