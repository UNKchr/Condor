#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use injector_domain::model::injection::{
    InjectionMethod, InjectionRequest, is_system_critical_module,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessId, ProcessInfo};
use injector_domain::validation::{
    ValidationContext, validate_dll_path, validate_injection_request, validate_preliminary_request,
    validate_raw_path_hygiene,
};

fn sample_ctx() -> ValidationContext {
    ValidationContext {
        injector_arch: Architecture::X64,
        injector_pid: ProcessId::from_raw(1000),
    }
}

fn sample_target(pid: u32) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: String::from("target.exe"),
        executable_path: Some(PathBuf::from(r"C:\Apps\target.exe")),
        architecture: Some(Architecture::X64),
        session_id: Some(1),
        creation_time: Some(42),
        integrity_level: None,
        accessible: true,
        injectable: true,
    }
}

#[test]
fn extreme_path_hygiene_must_reject_mixed_slash_device_and_verbatim_namespaces() {
    let bypass_paths = [
        r"\\./PIPE\condor_evil",
        r"\/.\PIPE\condor_evil",
        r"/\.\PIPE\condor_evil",
        r"\\./PhysicalDrive0",
        r"\\./C:\Payloads\evil.dll",
        r"\\?\C:/Payloads/forward_in_verbatim.dll",
        r"\\?\UNC\.\pipe\condor_evil.dll",
        r"\\?\UNC\..\share\escape.dll",
    ];

    let accepted: Vec<&str> = bypass_paths
        .into_iter()
        .filter(|raw| validate_raw_path_hygiene(Path::new(raw)).is_ok())
        .collect();

    assert!(
        accepted.is_empty(),
        "validate_raw_path_hygiene accepted mixed-slash device or malformed verbatim paths: {accepted:?}"
    );
}

#[test]
fn extreme_validate_dll_path_must_reject_forward_slash_inside_verbatim_prefix() {
    // Under \\?\, Win32 disables slash translation: '/' is NOT a directory separator.
    let verbatim_forward = Path::new(r"\\?\C:\Payloads/evil.dll");
    let res = validate_dll_path(verbatim_forward);
    assert!(
        res.is_err(),
        "validate_dll_path accepted forward slashes inside \\\\?\\ verbatim namespace \
         (Win32 disables slash normalization under \\\\?\\): {res:?}"
    );
}

#[test]
fn extreme_validate_dll_path_must_reject_dos_devices_with_spaces_before_extension_and_extended() {
    // Windows RtlIsDosDeviceName_U strips trailing spaces before the first dot,
    // and also recognizes CLOCK$, COM0/LPT0, and superscript COM1..3 / LPT1..3 devices.
    let device_bypasses = [
        r"C:\Payloads\CON .dll",
        r"C:\Payloads\NUL   .dll",
        r"C:\Payloads\AUX .txt.dll",
        r"C:\Payloads\PRN  .dll",
        r"C:\Payloads\COM1 .dll",
        r"C:\Payloads\LPT9   .dll",
        r"C:\Payloads\CONIN$ .dll",
        r"C:\Payloads\CLOCK$.dll",
        "C:\\Payloads\\COM\u{00B9}.dll",
        "C:\\Payloads\\COM\u{00B2}.dll",
        "C:\\Payloads\\LPT\u{00B3}.dll",
    ];

    let accepted: Vec<&str> = device_bypasses
        .into_iter()
        .filter(|raw| validate_dll_path(Path::new(raw)).is_ok())
        .collect();

    assert!(
        accepted.is_empty(),
        "validate_dll_path bypassed DOS device check via space-before-dot or extended devices: {accepted:?}"
    );
}

#[test]
fn extreme_validate_dll_path_must_reserve_utf16_nul_slot_within_unicode_string_limit() {
    // Win32 UNICODE_STRING.MaximumLength is a u16 (max 65,535 bytes => 32,767 UTF-16 code units
    // INCLUDING the NUL terminator, i.e. at most 32,766 path code units before NUL).
    let prefix = r"\\?\C:\";
    let suffix = ".dll";
    let filler_len = 32_767 - prefix.len() - suffix.len();
    let exact_32767 = format!("{prefix}{}{suffix}", "a".repeat(filler_len));
    assert_eq!(exact_32767.encode_utf16().count(), 32_767);

    let res = validate_dll_path(Path::new(&exact_32767));
    assert!(
        res.is_err(),
        "validate_dll_path accepted 32,767 UTF-16 code units; appending NUL makes 32,768 units \
         (65,536 bytes), overflowing Win32 UNICODE_STRING.MaximumLength (u16): {res:?}"
    );
}

#[test]
fn extreme_is_system_critical_module_must_not_be_bypassed_by_slashes_spaces_or_nul() {
    let bypass_names = [
        r"kernel32.dll\",
        "ntdll.dll/",
        r"C:\Windows\System32\kernel32.dll\",
        r"C:\Windows\System32\ kernel32.dll",
        "C:\\Windows\\System32\\\tntdll.dll",
        "kernel32 .dll",
        "ntdll  .dll",
        "kernel32.dll\0",
        "target.exe\0",
        r"C:\Apps\target.exe\",
        "ntdll.dll\x07",
    ];

    let bypassed: Vec<&str> = bypass_names
        .into_iter()
        .filter(|name| !is_system_critical_module(name))
        .collect();

    assert!(
        bypassed.is_empty(),
        "is_system_critical_module returned false (bypassed!) for disguised critical modules: {bypassed:?}"
    );
}

#[test]
fn extreme_validation_must_reject_kernel_system_pid_4() {
    // PID 4 is the Windows NT Kernel System process (no user-mode address space or kernel32.dll).
    let pid4_req = InjectionRequest::new(
        ProcessId::from_raw(4),
        PathBuf::from(r"C:\Payloads\valid.dll"),
        InjectionMethod::LoadLibraryW,
    );
    let pid4_outcome = validate_preliminary_request(sample_ctx(), &pid4_req);
    assert!(
        pid4_outcome.is_err(),
        "validate_preliminary_request accepted Windows kernel System process (PID 4): {pid4_outcome:?}"
    );
}

#[test]
fn extreme_validation_must_reject_degenerate_pe_metadata() {
    // Structurally degenerate PeMetadata (0 bytes, 0 sections, 0 image_size, OOB entry point).
    let dll_path = PathBuf::from(r"C:\Payloads\degenerate.dll");
    let req = InjectionRequest::new(
        ProcessId::from_raw(2048),
        dll_path.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let target = sample_target(2048);
    let degenerate_pe = PeMetadata {
        path: dll_path.clone(),
        file_size: 0,
        architecture: Architecture::X64,
        format: PeFormat::Pe32Plus,
        is_dll: true,
        is_dotnet: false,
        is_dotnet_il_only: false,
        subsystem: PeSubsystem::WindowsCui,
        entry_point_rva: 0xDEAD_BEEF,
        image_size: 0,
        section_count: 0,
        dependencies: Vec::new(),
        sha256: None,
    };

    let pe_res = validate_injection_request(sample_ctx(), &req, &target, &degenerate_pe, dll_path);
    assert!(
        pe_res.is_err(),
        "validate_injection_request accepted degenerate PeMetadata \
         (file_size=0, image_size=0, section_count=0, entry_point_rva=0xDEADBEEF): {pe_res:?}"
    );
}
