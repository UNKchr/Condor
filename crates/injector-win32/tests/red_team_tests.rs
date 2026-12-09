#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest, RemoteThreadOutcome};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId, ProcessInfo};
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener, RemoteMemory};
use injector_domain::ports::module_inspector::NoopModuleInspector;
use injector_domain::ports::strategy::{InjectionStrategy, NoopProgressSink};
use injector_domain::validation::{ValidationContext, validate_injection_request};
use injector_win32::pe::parser::parse_pe_bytes;
use injector_win32::strategy::load_library::LoadLibraryWStrategy;
use injector_win32::utf16::strip_verbatim_prefix_if_short;

fn build_pe_with_sections(
    section_count: u16,
    size_of_headers: u32,
    entry_point_rva: u32,
    image_size: u32,
    opt_size: usize,
    subsystem: u16,
    include_section_bytes: bool,
) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let sec_bytes = if include_section_bytes {
        usize::from(section_count) * 40
    } else {
        0
    };
    let total_len = pe_offset + 4 + 20 + opt_size + sec_bytes;
    let mut buf = vec![0_u8; total_len];

    buf[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    let pe_off_u32 = u32::try_from(pe_offset).unwrap_or(0);
    buf[0x3C..0x40].copy_from_slice(&pe_off_u32.to_le_bytes());
    buf[pe_offset..pe_offset + 4].copy_from_slice(&0x0000_4550_u32.to_le_bytes());

    let coff = pe_offset + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&section_count.to_le_bytes());
    let opt_size_u16 = u16::try_from(opt_size).unwrap_or(0);
    buf[coff + 16..coff + 18].copy_from_slice(&opt_size_u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2022_u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020B_u16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&entry_point_rva.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&size_of_headers.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());
    if opt_size >= 112 {
        buf[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());
    }
    buf
}

#[test]
fn red_team_pe_parser_must_not_skip_section_table_when_size_of_headers_is_zero() {
    // Craft a broken PE claiming 500 sections with SizeOfHeaders = 0 and ZERO section table bytes.
    let crafted = build_pe_with_sections(500, 0, 0x1000, 0x8000, 240, 3, false);
    let res = parse_pe_bytes(Path::new("zero_headers_missing_sections.dll"), &crafted);
    assert!(
        res.is_err(),
        "parse_pe_bytes bypassed section table validation because SizeOfHeaders == 0: {res:?}"
    );
}

#[test]
fn red_team_pe_parser_must_reject_out_of_bounds_entry_point_and_nonsense_header_sizes() {
    // 1. AddressOfEntryPoint far past SizeOfImage.
    let mut bad_ep = build_pe_with_sections(1, 0x400, 0xDEAD_BEEF, 0x2000, 240, 3, true);
    bad_ep.resize(0x1000, 0);
    assert!(
        parse_pe_bytes(Path::new("bad_ep.dll"), &bad_ep).is_err(),
        "parse_pe_bytes accepted AddressOfEntryPoint (0xDEADBEEF) >= SizeOfImage (0x2000)"
    );
}

#[test]
fn red_team_pe_parser_must_reject_tiny_and_oversized_headers_and_truncated_data_dirs() {
    // 1. SizeOfHeaders (1 byte) smaller than actual DOS + NT + Optional + Section headers.
    let tiny_hdr = build_pe_with_sections(1, 1, 0x1000, 0x4000, 240, 3, true);
    assert!(
        parse_pe_bytes(Path::new("tiny_hdr.dll"), &tiny_hdr).is_err(),
        "parse_pe_bytes accepted SizeOfHeaders = 1 byte"
    );

    // 2. SizeOfHeaders >= SizeOfImage.
    let mut big_hdr = build_pe_with_sections(1, 0x8000, 0x1000, 0x4000, 240, 3, true);
    big_hdr.resize(0x9000, 0);
    assert!(
        parse_pe_bytes(Path::new("big_hdr.dll"), &big_hdr).is_err(),
        "parse_pe_bytes accepted SizeOfHeaders (0x8000) > SizeOfImage (0x4000)"
    );

    // 3. SizeOfOptionalHeader (112) too small for declared NumberOfRvaAndSizes (16 -> needs 240).
    let mut small_opt = build_pe_with_sections(1, 0x200, 0x1000, 0x4000, 112, 3, true);
    small_opt.resize(0x1000, 0);
    assert!(
        parse_pe_bytes(Path::new("small_opt.dll"), &small_opt).is_err(),
        "parse_pe_bytes accepted OptionalHeader of 112 bytes claiming 16 data directories"
    );
}

#[test]
fn red_team_pe_parser_must_reject_section_mapping_dos_header_at_raw_ptr_zero() {
    let mut crafted = build_pe_with_sections(1, 0x400, 0x1000, 0x4000, 240, 3, true);
    crafted.resize(0x1000, 0);
    let sec_off = 0x80 + 4 + 20 + 240;
    // SizeOfRawData = 0x200, PointerToRawData = 0 (maps DOS/NT headers as section data).
    crafted[sec_off + 16..sec_off + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    crafted[sec_off + 20..sec_off + 24].copy_from_slice(&0_u32.to_le_bytes());

    let res = parse_pe_bytes(Path::new("raw_ptr_zero.dll"), &crafted);
    assert!(
        res.is_err(),
        "parse_pe_bytes accepted section with SizeOfRawData > 0 and PointerToRawData == 0: {res:?}"
    );
}

#[test]
fn red_team_utf16_strip_verbatim_must_not_corrupt_malformed_unc_into_relative_path() {
    for raw in [r"\\?\UNC\", r"\\?\UNC\server", r"\\?\unc\server"] {
        let stripped = strip_verbatim_prefix_if_short(Path::new(raw));
        assert!(
            stripped.is_absolute(),
            "strip_verbatim_prefix_if_short corrupted '{raw}' into non-absolute '{}'",
            stripped.display()
        );
    }
}

struct TrackedMemory {
    addr: usize,
    armed: bool,
    freed_while_armed: Arc<AtomicBool>,
    disarmed: Arc<AtomicBool>,
}

impl RemoteMemory for TrackedMemory {
    fn address(&self) -> usize {
        self.addr
    }
    fn size(&self) -> usize {
        64
    }
    fn disarm(&mut self) {
        self.armed = false;
        self.disarmed.store(true, Ordering::SeqCst);
    }
    fn is_armed(&self) -> bool {
        self.armed
    }
}

impl Drop for TrackedMemory {
    fn drop(&mut self) {
        if self.armed {
            self.freed_while_armed.store(true, Ordering::SeqCst);
        }
    }
}

struct FailAfterThreadSpawnHandle {
    pid: ProcessId,
    access: ProcessAccess,
    thread_outcome: Result<RemoteThreadOutcome, DomainError>,
    freed_while_armed: Arc<AtomicBool>,
    disarmed: Arc<AtomicBool>,
}

impl ProcessHandle for FailAfterThreadSpawnHandle {
    fn pid(&self) -> ProcessId {
        self.pid
    }
    fn granted_access(&self) -> ProcessAccess {
        self.access
    }
    fn architecture(&self) -> Result<Architecture, DomainError> {
        Ok(Architecture::host())
    }
    fn is_alive(&self) -> Result<bool, DomainError> {
        Ok(true)
    }
    fn allocate_remote(&self, _size: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        Ok(Box::new(TrackedMemory {
            addr: 0x2000_0000,
            armed: true,
            freed_while_armed: Arc::clone(&self.freed_while_armed),
            disarmed: Arc::clone(&self.disarmed),
        }))
    }
    fn write_remote(&self, _address: usize, _data: &[u8]) -> Result<(), DomainError> {
        Ok(())
    }
    fn spawn_remote_thread(
        &self,
        _start_routine: usize,
        _parameter: usize,
        _timeout: Duration,
    ) -> Result<RemoteThreadOutcome, DomainError> {
        self.thread_outcome.clone()
    }
}

struct FixedOpener {
    handle_pid: ProcessId,
    access: ProcessAccess,
    thread_outcome: Result<RemoteThreadOutcome, DomainError>,
    freed_while_armed: Arc<AtomicBool>,
    disarmed: Arc<AtomicBool>,
}

impl ProcessOpener for FixedOpener {
    fn open(
        &self,
        _pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Ok(Box::new(FailAfterThreadSpawnHandle {
            pid: self.handle_pid,
            access: self.access,
            thread_outcome: self.thread_outcome.clone(),
            freed_while_armed: Arc::clone(&self.freed_while_armed),
            disarmed: Arc::clone(&self.disarmed),
        }))
    }
}

fn validated_mock_request(
    target_pid: ProcessId,
    dll_path: &str,
) -> Result<injector_domain::model::injection::ValidatedInjectionRequest, DomainError> {
    let self_pid = ProcessId::from_raw(std::process::id());
    let dll = PathBuf::from(dll_path);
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
    validate_injection_request(ctx, &req, &target, &pe, dll)
}

#[test]
fn red_team_remote_memory_must_be_disarmed_if_wait_fails_after_thread_created()
-> Result<(), DomainError> {
    let target_pid = ProcessId::from_raw(std::process::id().saturating_add(1));
    let validated = validated_mock_request(target_pid, r"C:\NonExistent\wait_err.dll")?;

    let freed_while_armed = Arc::new(AtomicBool::new(false));
    let disarmed = Arc::new(AtomicBool::new(false));

    let opener = FixedOpener {
        handle_pid: target_pid,
        access: ProcessAccess::LOAD_LIBRARY_MINIMAL,
        // Simulates `WaitForSingleObject` returning `WAIT_FAILED` AFTER `CreateRemoteThread`
        // already launched the remote thread!
        thread_outcome: Err(DomainError::OsError {
            operation: "WaitForSingleObject",
            code: 6,
            message: String::from("WAIT_FAILED after remote thread creation"),
        }),
        freed_while_armed: Arc::clone(&freed_while_armed),
        disarmed: Arc::clone(&disarmed),
    };

    let mut sink = NoopProgressSink;
    let strategy = LoadLibraryWStrategy::with_module_inspector(Arc::new(NoopModuleInspector));
    let _ = strategy.inject(&opener, &validated, &mut sink);

    assert!(
        disarmed.load(Ordering::SeqCst) && !freed_while_armed.load(Ordering::SeqCst),
        "REMOTE UAF: LoadLibraryWStrategy freed remote buffer via Drop when WaitForSingleObject \
         errored after CreateRemoteThread may have started executing!"
    );
    Ok(())
}

#[test]
fn red_team_load_library_must_accept_valid_64bit_hmodule_with_c000_low32() -> Result<(), DomainError>
{
    let target_pid = ProcessId::from_raw(std::process::id().saturating_add(1));
    let validated = validated_mock_request(target_pid, r"C:\NonExistent\high_aslr_dll_123.dll")?;

    let freed_while_armed = Arc::new(AtomicBool::new(false));
    let disarmed = Arc::new(AtomicBool::new(false));

    // On 64-bit Windows, LoadLibraryW returning HMODULE 0x0000_7FF8_C123_0000 truncates to
    // exit_code 0xC123_0000 in GetExitCodeThread. When snapshot verification is unavailable,
    // `is_plausible_hmodule_low32` falsely treats 0xC123_0000 as an NTSTATUS error!
    let opener = FixedOpener {
        handle_pid: target_pid,
        access: ProcessAccess::LOAD_LIBRARY_MINIMAL,
        thread_outcome: Ok(RemoteThreadOutcome::Completed {
            exit_code: 0xC123_0000,
        }),
        freed_while_armed,
        disarmed,
    };

    let mut sink = NoopProgressSink;
    let strategy = LoadLibraryWStrategy::with_module_inspector(Arc::new(NoopModuleInspector));
    let res = strategy.inject(&opener, &validated, &mut sink);
    assert!(
        res.is_ok(),
        "LoadLibraryWStrategy falsely rejected valid 64-bit HMODULE low32=0xC1230000 as NTSTATUS: {res:?}"
    );
    Ok(())
}

#[test]
fn red_team_load_library_must_verify_handle_pid_and_required_access() -> Result<(), DomainError> {
    let target_pid = ProcessId::from_raw(std::process::id().saturating_add(1));
    let wrong_pid = ProcessId::from_raw(target_pid.as_u32().saturating_add(10));
    let validated = validated_mock_request(target_pid, r"C:\NonExistent\wrong_handle.dll")?;

    let opener = FixedOpener {
        handle_pid: wrong_pid,
        access: ProcessAccess::QUERY_LIMITED,
        thread_outcome: Ok(RemoteThreadOutcome::Completed {
            exit_code: 0x7000_0000,
        }),
        freed_while_armed: Arc::new(AtomicBool::new(false)),
        disarmed: Arc::new(AtomicBool::new(false)),
    };

    let mut sink = NoopProgressSink;
    let strategy = LoadLibraryWStrategy::with_module_inspector(Arc::new(NoopModuleInspector));
    let res = strategy.inject(&opener, &validated, &mut sink);
    assert!(
        res.is_err(),
        "LoadLibraryWStrategy injected through a handle with wrong PID and missing required rights: {res:?}"
    );
    Ok(())
}

struct RecycledPidHandle {
    pid: ProcessId,
    creation_time: u64,
    alloc_called: Arc<AtomicBool>,
}

impl ProcessHandle for RecycledPidHandle {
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
    fn creation_time(&self) -> Result<Option<u64>, DomainError> {
        Ok(Some(self.creation_time))
    }
    fn allocate_remote(&self, _size: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        self.alloc_called.store(true, Ordering::SeqCst);
        Err(DomainError::RemoteAllocationFailed {
            pid: self.pid,
            size: 0,
            code: 0,
        })
    }
    fn write_remote(&self, _address: usize, _data: &[u8]) -> Result<(), DomainError> {
        Ok(())
    }
    fn spawn_remote_thread(
        &self,
        _start_routine: usize,
        _parameter: usize,
        _timeout: Duration,
    ) -> Result<RemoteThreadOutcome, DomainError> {
        Ok(RemoteThreadOutcome::Completed { exit_code: 0 })
    }
}

struct RecycledPidOpener {
    creation_time: u64,
    alloc_called: Arc<AtomicBool>,
}

impl ProcessOpener for RecycledPidOpener {
    fn open(
        &self,
        pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Ok(Box::new(RecycledPidHandle {
            pid,
            creation_time: self.creation_time,
            alloc_called: Arc::clone(&self.alloc_called),
        }))
    }
}

fn build_pid_reuse_request(
    self_pid: ProcessId,
    target_pid: ProcessId,
) -> Result<injector_domain::model::injection::ValidatedInjectionRequest, DomainError> {
    let dll = PathBuf::from(r"C:\NonExistent\pid_reuse.dll");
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
        name: String::from("original.exe"),
        executable_path: None,
        architecture: Some(Architecture::host()),
        session_id: Some(1),
        creation_time: Some(100_000),
        integrity_level: None,
        accessible: true,
        injectable: true,
    };
    let ctx = ValidationContext {
        injector_arch: Architecture::host(),
        injector_pid: self_pid,
    };
    let req = InjectionRequest::new(target_pid, dll.clone(), InjectionMethod::LoadLibraryW);
    validate_injection_request(ctx, &req, &target, &pe, dll)
}

#[test]
fn red_team_load_library_must_abort_on_pid_reuse_creation_time_mismatch() -> Result<(), DomainError>
{
    let self_pid = ProcessId::from_raw(std::process::id());
    let target_pid = ProcessId::from_raw(self_pid.as_u32().saturating_add(7));
    let validated = build_pid_reuse_request(self_pid, target_pid)?;

    let alloc_called = Arc::new(AtomicBool::new(false));
    let opener = RecycledPidOpener {
        creation_time: 999_999,
        alloc_called: Arc::clone(&alloc_called),
    };
    let strategy = LoadLibraryWStrategy::with_module_inspector(Arc::new(NoopModuleInspector));
    let mut sink = NoopProgressSink;
    let res = strategy.inject(&opener, &validated, &mut sink);

    assert_eq!(res, Err(DomainError::ProcessExited { pid: target_pid }));
    assert!(
        !alloc_called.load(Ordering::SeqCst),
        "Strategy allocated remote memory even after detecting PID recycling via creation_time"
    );
    Ok(())
}
