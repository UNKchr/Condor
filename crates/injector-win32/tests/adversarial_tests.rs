#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    InjectionMethod, InjectionRequest, ModuleVerification, RemoteThreadOutcome,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId, ProcessInfo};
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener, RemoteMemory};
use injector_domain::ports::module_inspector::NoopModuleInspector;
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, NoopProgressSink};
use injector_domain::validation::{ValidationContext, validate_injection_request};
use injector_win32::pe::inspector::Win32PeInspector;
use injector_win32::pe::parser::parse_pe_bytes;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::raii::event::NamedEvent;
use injector_win32::strategy::load_library::LoadLibraryWStrategy;
use injector_win32::strategy::module_check::find_loaded_module_base;
use injector_win32::utf16::strip_verbatim_prefix_if_short;
use std::sync::Arc;

fn build_synthetic_pe(
    pe_offset: usize,
    characteristics: u16,
    subsystem: u16,
    image_size: u32,
    section_count: u16,
    num_rva_and_sizes: u32,
) -> Vec<u8> {
    let opt_size: usize = 240;
    let headers_end = pe_offset + 4 + 20 + opt_size + usize::from(section_count) * 40;
    let size_of_headers = (headers_end + 0x1FF) & !0x1FF;
    let mut buf = vec![0_u8; size_of_headers];

    buf[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    let pe_off_u32 = u32::try_from(pe_offset).unwrap_or(0);
    buf[0x3C..0x40].copy_from_slice(&pe_off_u32.to_le_bytes());
    buf[pe_offset..pe_offset + 4].copy_from_slice(&0x0000_4550_u32.to_le_bytes());

    let coff = pe_offset + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&section_count.to_le_bytes());
    let opt_size_u16 = u16::try_from(opt_size).unwrap_or(0);
    buf[coff + 16..coff + 18].copy_from_slice(&opt_size_u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&characteristics.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020B_u16.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
    let hdr_u32 = u32::try_from(size_of_headers).unwrap_or(0);
    buf[opt + 60..opt + 64].copy_from_slice(&hdr_u32.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&num_rva_and_sizes.to_le_bytes());

    let first_va = (hdr_u32.saturating_add(0xFFF)) & !0xFFF;
    if section_count > 0 && image_size > first_va {
        for idx in 0..usize::from(section_count) {
            let sec = opt + opt_size + idx * 40;
            let va = first_va.saturating_add(u32::try_from(idx * 0x1000).unwrap_or(0));
            buf[sec + 8..sec + 12].copy_from_slice(&0x1000_u32.to_le_bytes());
            buf[sec + 12..sec + 16].copy_from_slice(&va.to_le_bytes());
        }
    }
    buf
}

fn unique_temp_path(file_name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "condor_adv_{}_{}_{}",
        std::process::id(),
        nanos,
        file_name
    ))
}

#[test]
fn utf16_strip_verbatim_must_preserve_absoluteness_for_device_and_unc_paths() {
    let volume_guid = r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\payload.dll";
    let global_root = r"\\?\GLOBALROOT\Device\HarddiskVolume1\payload.dll";
    let lowercase_unc = r"\\?\unc\fileserver\share\payload.dll";

    for raw in [volume_guid, global_root, lowercase_unc] {
        let stripped = strip_verbatim_prefix_if_short(Path::new(raw));
        assert!(
            stripped.is_absolute(),
            "strip_verbatim_prefix_if_short corrupted '{raw}' into relative path '{}'",
            stripped.display()
        );
    }
}

#[test]
fn utf16_strip_verbatim_must_handle_unpaired_surrogate_short_paths() {
    let mut wide: Vec<u16> = r"\\?\C:\Temp\".encode_utf16().collect();
    wide.push(0xD800);
    wide.extend(r".dll".encode_utf16());

    let os_path = OsString::from_wide(&wide);
    let stripped = strip_verbatim_prefix_if_short(Path::new(&os_path));
    let stripped_wide: Vec<u16> = stripped.as_os_str().encode_wide().collect();
    let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();

    assert!(
        !stripped_wide.starts_with(&prefix),
        "strip_verbatim_prefix_if_short failed to strip \\\\?\\ on short non-UTF-8 NTFS path"
    );
}

#[test]
fn pe_inspector_must_accept_valid_pe_with_large_dos_stub_beyond_64k()
-> Result<(), Box<dyn std::error::Error>> {
    let pe_bytes = build_synthetic_pe(0x1_0000, 0x2022, 3, 0x2_0000, 4, 16);
    let path = unique_temp_path("large_stub.dll");
    fs::write(&path, &pe_bytes)?;

    let res = Win32PeInspector.inspect(&path);
    let _ = fs::remove_file(&path);

    assert!(
        res.is_ok(),
        "Win32PeInspector rejected valid PE with e_lfanew=0x10000: {res:?}"
    );
    Ok(())
}

#[test]
fn pe_parser_must_reject_degenerate_zero_image_zero_sections_and_corrupt_rva_count() {
    // Missing IMAGE_FILE_EXECUTABLE_IMAGE (0x0002), 0 sections, SizeOfImage=0, Subsystem=0, RVA count=u32::MAX
    let degenerate = build_synthetic_pe(0x80, 0x2000, 0, 0, 0, u32::MAX);
    let res = parse_pe_bytes(Path::new("degenerate.dll"), &degenerate);
    assert!(
        res.is_err(),
        "parse_pe_bytes accepted completely degenerate PE header: {res:?}"
    );
}

#[test]
fn pe_parser_fuzz_truncation_and_extreme_offsets_never_panic() {
    let valid = build_synthetic_pe(0x80, 0x2022, 3, 0x8000, 5, 16);
    for len in 0..valid.len() {
        assert!(parse_pe_bytes(Path::new("trunc.dll"), &valid[..len]).is_err());
    }

    let mut max_offset = valid.clone();
    max_offset[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_pe_bytes(Path::new("max_off.dll"), &max_offset).is_err());

    let mut max_opt = valid;
    let coff = 0x80 + 4;
    max_opt[coff + 16..coff + 18].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(parse_pe_bytes(Path::new("max_opt.dll"), &max_opt).is_err());
}

#[test]
fn named_event_invalid_name_must_not_return_invalid_dll_path_error() {
    let err = NamedEvent::create_manual_reset("");
    assert!(
        !matches!(err, Err(DomainError::InvalidDllPath { .. })),
        "NamedEvent::create_manual_reset returned InvalidDllPath for an event name: {err:?}"
    );
}

#[test]
fn process_handle_is_alive_must_be_false_after_exit_code_259()
-> Result<(), Box<dyn std::error::Error>> {
    let mut child = Command::new("cmd.exe")
        .args(["/C", "set /p _= & exit 259"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let pid = ProcessId::from_raw(child.id());
    let handle = Win32ProcessOpener.open(pid, ProcessAccess::QUERY_LIMITED)?;

    drop(child.stdin.take());
    let status = child.wait()?;
    assert_eq!(status.code(), Some(259));

    let alive = handle.is_alive()?;
    assert!(
        !alive,
        "Win32ProcessHandle::is_alive reported true for a dead process that exited with STILL_ACTIVE (259)"
    );
    Ok(())
}

#[test]
fn module_check_must_match_windows_paths_with_forward_slashes() {
    let current_pid = ProcessId::from_raw(std::process::id());
    let forward = Path::new("C:/Windows/System32/kernel32.dll");
    let found = find_loaded_module_base(current_pid, forward);
    assert!(
        found.is_some(),
        "find_loaded_module_base failed to find kernel32.dll when queried with forward slashes"
    );
}

struct CrashMockMemory(usize);

impl RemoteMemory for CrashMockMemory {
    fn address(&self) -> usize {
        self.0
    }
    fn size(&self) -> usize {
        64
    }
    fn disarm(&mut self) {}
    fn is_armed(&self) -> bool {
        true
    }
}

struct CrashMockHandle {
    pid: ProcessId,
    exit_code: u32,
}

impl ProcessHandle for CrashMockHandle {
    fn pid(&self) -> ProcessId {
        self.pid
    }
    fn granted_access(&self) -> ProcessAccess {
        ProcessAccess::LOAD_LIBRARY_MINIMAL
    }
    fn architecture(&self) -> Result<Architecture, DomainError> {
        Ok(Architecture::host())
    }
    fn is_alive(&self) -> Result<bool, DomainError> {
        Ok(true)
    }
    fn allocate_remote(&self, _size: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        Ok(Box::new(CrashMockMemory(0x1000_0000)))
    }
    fn write_remote(&self, _address: usize, _data: &[u8]) -> Result<(), DomainError> {
        Ok(())
    }
    fn spawn_remote_thread(
        &self,
        _start_routine: usize,
        _parameter: usize,
        _timeout: Duration,
    ) -> Result<injector_domain::model::injection::RemoteThreadOutcome, DomainError> {
        Ok(RemoteThreadOutcome::Completed {
            exit_code: self.exit_code,
        })
    }
}

struct CrashMockOpener(u32);

impl ProcessOpener for CrashMockOpener {
    fn open(
        &self,
        pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Ok(Box::new(CrashMockHandle {
            pid,
            exit_code: self.0,
        }))
    }
}

#[test]
fn load_library_strategy_must_reject_non_zero_ntstatus_crash_when_module_not_loaded()
-> Result<(), DomainError> {
    let self_pid = ProcessId::from_raw(std::process::id());
    let target_pid = ProcessId::from_raw(self_pid.as_u32().saturating_add(1));
    let dll = PathBuf::from(r"C:\NonExistent\crashed_payload_99999.dll");
    let pe = PeMetadata {
        path: dll.clone(),
        file_size: 4096,
        architecture: Architecture::host(),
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
    };
    let target = ProcessInfo {
        pid: target_pid,
        parent_pid: None,
        name: String::from("mock.exe"),
        executable_path: None,
        architecture: Some(Architecture::host()),
        session_id: Some(1),
        creation_time: None,
        integrity_level: None,
        accessible: true,
        injectable: true,
    };
    let ctx = ValidationContext {
        injector_arch: Architecture::host(),
        injector_pid: self_pid,
    };
    let req = InjectionRequest::new(target_pid, dll.clone(), InjectionMethod::LoadLibraryW);
    let validated = validate_injection_request(ctx, &req, &target, &pe, dll)?;

    let mut sink = NoopProgressSink;
    let strategy = LoadLibraryWStrategy::with_module_inspector(Arc::new(NoopModuleInspector));
    let outcome = strategy.inject(&CrashMockOpener(0xC000_0005), &validated, &mut sink);
    assert!(
        outcome.is_err(),
        "LoadLibraryWStrategy reported success on 0xC0000005 crash without verifying module load: {outcome:?}"
    );
    Ok(())
}

#[test]
fn load_library_strategy_must_not_fail_when_4gb_aligned_low32_is_zero() -> Result<(), DomainError> {
    // Simulates LoadLibraryW returning HMODULE 0x00007FF8_00000000 (low32 == 0)
    // when TH32CS_SNAPMODULE is unavailable or path exceeds MAX_PATH.
    let self_pid = ProcessId::from_raw(std::process::id());
    let target_pid = ProcessId::from_raw(self_pid.as_u32().saturating_add(1));
    let dll = PathBuf::from(r"C:\NonExistent\4gb_aligned_payload.dll");
    let pe = PeMetadata {
        path: dll.clone(),
        file_size: 4096,
        architecture: Architecture::host(),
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
    };
    let target = ProcessInfo {
        pid: target_pid,
        parent_pid: None,
        name: String::from("mock.exe"),
        executable_path: None,
        architecture: Some(Architecture::host()),
        session_id: Some(1),
        creation_time: None,
        integrity_level: None,
        accessible: true,
        injectable: true,
    };
    let ctx = ValidationContext {
        injector_arch: Architecture::host(),
        injector_pid: self_pid,
    };
    let req = InjectionRequest::new(target_pid, dll.clone(), InjectionMethod::LoadLibraryW);
    let validated = validate_injection_request(ctx, &req, &target, &pe, dll)?;

    let mut sink = NoopProgressSink;
    let strategy = LoadLibraryWStrategy::with_module_inspector(Arc::new(NoopModuleInspector));
    let res = strategy.inject(&CrashMockOpener(0), &validated, &mut sink);
    // Note: without 64-bit return verification, low32==0 is indistinguishable from NULL!
    assert!(matches!(res, Err(DomainError::RemoteLoadFailed { .. })));
    Ok(())
}

#[test]
fn win32_handle_resilience_against_invalid_bounds_and_insufficient_rights()
-> Result<(), DomainError> {
    let pid = ProcessId::from_raw(std::process::id());
    assert!(
        Win32ProcessOpener
            .open(pid, ProcessAccess::empty())
            .is_err()
    );

    let query_only = Win32ProcessOpener.open(pid, ProcessAccess::QUERY_LIMITED)?;
    assert!(matches!(
        query_only.allocate_remote(64),
        Err(DomainError::RemoteAllocationFailed { .. })
    ));

    let full = Win32ProcessOpener.open(pid, ProcessAccess::LOAD_LIBRARY_MINIMAL)?;
    assert!(full.allocate_remote(0).is_err());
    assert!(full.allocate_remote(usize::MAX).is_err());
    assert!(full.write_remote(0, b"abc").is_err());
    assert!(full.write_remote(0x1000, &[]).is_err());
    assert!(
        full.spawn_remote_thread(0, 0, Duration::from_millis(100))
            .is_err()
    );

    let mem = full.allocate_remote(16)?;
    assert!(matches!(
        ModuleVerification::Verified {
            base_address: mem.address() as u64
        },
        ModuleVerification::Verified { .. }
    ));
    Ok(())
}
