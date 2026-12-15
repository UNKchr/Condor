#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    InjectionMethod, InjectionRequest, LoadedModule, RemoteThreadOutcome, ValidatedInjectionRequest,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId, ProcessInfo};
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener, RemoteMemory};
use injector_domain::ports::module_inspector::{
    ModuleEjector, ModuleInspector, NoopModuleInspector,
};
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::{ValidationContext, validate_injection_request};
use injector_win32::strategy::eject::Win32ModuleEjector;
use injector_win32::strategy::load_library::LoadLibraryWStrategy;

struct DummyMem {
    addr: usize,
    size: usize,
    armed: bool,
}

impl RemoteMemory for DummyMem {
    fn address(&self) -> usize {
        self.addr
    }
    fn size(&self) -> usize {
        self.size
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
    fn is_armed(&self) -> bool {
        self.armed
    }
}

struct SpyHandle {
    pid: ProcessId,
    arch: Architecture,
    access: ProcessAccess,
    alloc_addr: usize,
    alloc_calls: Arc<AtomicUsize>,
    write_calls: Arc<AtomicUsize>,
    spawned: Arc<AtomicBool>,
    exit_code: u32,
}

impl ProcessHandle for SpyHandle {
    fn pid(&self) -> ProcessId {
        self.pid
    }
    fn granted_access(&self) -> ProcessAccess {
        self.access
    }
    fn architecture(&self) -> Result<Architecture, DomainError> {
        Ok(self.arch)
    }
    fn is_alive(&self) -> Result<bool, DomainError> {
        Ok(true)
    }
    fn allocate_remote(&self, size: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        self.alloc_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(DummyMem {
            addr: self.alloc_addr,
            size,
            armed: true,
        }))
    }
    fn write_remote(&self, _address: usize, _data: &[u8]) -> Result<(), DomainError> {
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn spawn_remote_thread(
        &self,
        _start_routine: usize,
        _parameter: usize,
        _timeout: Duration,
    ) -> Result<RemoteThreadOutcome, DomainError> {
        self.spawned.store(true, Ordering::SeqCst);
        Ok(RemoteThreadOutcome::Completed {
            exit_code: self.exit_code,
        })
    }
}

struct SpyOpener {
    arch: Architecture,
    alloc_addr: usize,
    alloc_calls: Arc<AtomicUsize>,
    write_calls: Arc<AtomicUsize>,
    spawned: Arc<AtomicBool>,
    exit_code: u32,
}

impl SpyOpener {
    fn new(arch: Architecture, alloc_addr: usize, exit_code: u32) -> Self {
        Self {
            arch,
            alloc_addr,
            alloc_calls: Arc::new(AtomicUsize::new(0)),
            write_calls: Arc::new(AtomicUsize::new(0)),
            spawned: Arc::new(AtomicBool::new(false)),
            exit_code,
        }
    }
}

impl ProcessOpener for SpyOpener {
    fn open(
        &self,
        pid: ProcessId,
        access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Ok(Box::new(SpyHandle {
            pid,
            arch: self.arch,
            access,
            alloc_addr: self.alloc_addr,
            alloc_calls: Arc::clone(&self.alloc_calls),
            write_calls: Arc::clone(&self.write_calls),
            spawned: Arc::clone(&self.spawned),
            exit_code: self.exit_code,
        }))
    }
}

struct FailingListInspector;
impl ModuleInspector for FailingListInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        None
    }
    fn list_modules(&self, pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        Err(DomainError::AccessDenied {
            pid,
            operation: "list_modules",
        })
    }
}

struct FixedModulesInspector {
    base: Option<u64>,
    modules: Vec<LoadedModule>,
}

impl ModuleInspector for FixedModulesInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        self.base
    }
    fn list_modules(&self, _pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        Ok(self.modules.clone())
    }
}

struct NullSink;
impl ProgressSink for NullSink {
    fn emit(&mut self, _event: injector_domain::model::progress::InjectionEvent) {}
}

fn make_validated_request(
    pid: u32,
    arch: Architecture,
    dll_path: &str,
) -> Result<ValidatedInjectionRequest, DomainError> {
    let path = PathBuf::from(dll_path);
    let target = ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: String::from("target.exe"),
        executable_path: Some(PathBuf::from(r"C:\Apps\target.exe")),
        architecture: Some(arch),
        session_id: Some(1),
        creation_time: None,
        integrity_level: None,
        accessible: true,
        injectable: true,
    };
    let pe = PeMetadata {
        path: path.clone(),
        file_size: 4096,
        architecture: arch,
        format: if arch == Architecture::X86 {
            PeFormat::Pe32
        } else {
            PeFormat::Pe32Plus
        },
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
    let ctx = ValidationContext {
        injector_arch: Architecture::host(),
        injector_pid: ProcessId::from_raw(std::process::id()),
    };
    let req = InjectionRequest::new(
        ProcessId::from_raw(pid),
        path.clone(),
        InjectionMethod::LoadLibraryW,
    );
    validate_injection_request(ctx, &req, &target, &pe, path)
}

#[test]
fn extreme_ejector_must_fail_closed_when_module_inspector_fails_or_returns_empty() {
    let pid = ProcessId::from_raw(std::process::id().saturating_add(11));

    // Attack A: list_modules returns AccessDenied -> ejector must NOT blindly call FreeLibrary!
    let opener_err = SpyOpener::new(Architecture::host(), 0, 1);
    let ejector_err = Win32ModuleEjector::with_module_inspector(Arc::new(FailingListInspector));
    let res_err = ejector_err.eject(
        &opener_err,
        pid,
        0xDEAD_BEEF,
        "totally_harmless.dll",
        None,
        Duration::from_secs(2),
    );
    assert!(
        res_err.is_err() && !opener_err.spawned.load(Ordering::SeqCst),
        "Win32ModuleEjector FAILED OPEN when list_modules returned AccessDenied and spawned \
         FreeLibrary(0xDEADBEEF): {res_err:?}"
    );

    // Attack B: NoopModuleInspector returns empty Vec -> ejector must NOT call FreeLibrary on kernel32!
    let opener_empty = SpyOpener::new(Architecture::host(), 0, 1);
    let ejector_empty = Win32ModuleEjector::with_module_inspector(Arc::new(NoopModuleInspector));
    let res_empty = ejector_empty.eject(
        &opener_empty,
        pid,
        0x7FF8_1000_0000,
        "kernel32.dll\\",
        None,
        Duration::from_secs(2),
    );
    assert!(
        res_empty.is_err() && !opener_empty.spawned.load(Ordering::SeqCst),
        "Win32ModuleEjector FAILED OPEN on empty module list + disguised 'kernel32.dll\\': {res_empty:?}"
    );
}

#[test]
fn extreme_ejector_must_reject_name_mismatch_when_base_address_was_reused_for_other_dll() {
    let pid = ProcessId::from_raw(std::process::id().saturating_add(13));
    let reused_base = 0x7FFA_2000_0000_u64;
    let inspector = Arc::new(FixedModulesInspector {
        base: None,
        modules: vec![LoadedModule {
            name: String::from("important_other_plugin.dll"),
            path: PathBuf::from(r"C:\Apps\important_other_plugin.dll"),
            base_address: reused_base,
            image_size: 0x10000,
            is_system_critical: false,
        }],
    });

    let opener = SpyOpener::new(Architecture::host(), 0, 1);
    let ejector = Win32ModuleEjector::with_module_inspector(inspector);
    let res = ejector.eject(
        &opener,
        pid,
        reused_base,
        "stale_old_plugin.dll",
        None,
        Duration::from_secs(2),
    );
    assert!(
        res.is_err() && !opener.spawned.load(Ordering::SeqCst),
        "Win32ModuleEjector unloaded 'important_other_plugin.dll' even though caller asked for \
         'stale_old_plugin.dll': {res:?}"
    );
}

#[test]
fn extreme_load_library_must_fail_when_remote_thread_crashes_even_if_dll_was_already_loaded()
-> Result<(), DomainError> {
    let pid = std::process::id().saturating_add(17);
    let req = make_validated_request(pid, Architecture::host(), r"C:\Payloads\already_mapped.dll")?;

    // Remote thread CRASHED with STATUS_ACCESS_VIOLATION (0xC000_0005), while an earlier
    // copy of the DLL was already mapped at 0x7FF8_2000_0000!
    let opener = SpyOpener::new(Architecture::host(), 0x2000_0000, 0xC000_0005);
    let inspector = Arc::new(FixedModulesInspector {
        base: Some(0x7FF8_2000_0000),
        modules: Vec::new(),
    });
    let strategy = LoadLibraryWStrategy::with_module_inspector(inspector);
    let mut sink = NullSink;

    let res = strategy.inject(&opener, &req, &mut sink);
    assert!(
        res.is_err(),
        "LoadLibraryWStrategy reported SUCCESS (Verified) even though remote thread crashed \
         with exit code 0xC0000005 (STATUS_ACCESS_VIOLATION) != low32(base): {res:?}"
    );
    Ok(())
}

#[test]
fn extreme_load_library_must_fail_when_remote_load_returns_null_on_preexisting_module()
-> Result<(), DomainError> {
    let pid = std::process::id().saturating_add(19);
    let req = make_validated_request(pid, Architecture::host(), r"C:\Payloads\preexisting.dll")?;

    // LoadLibraryW returned NULL (exit_code = 0), whereas pre-existing module base low32 is 0x2000_0000 != 0.
    let opener = SpyOpener::new(Architecture::host(), 0x2000_0000, 0);
    let inspector = Arc::new(FixedModulesInspector {
        base: Some(0x7FF8_2000_0000),
        modules: Vec::new(),
    });
    let strategy = LoadLibraryWStrategy::with_module_inspector(inspector);
    let mut sink = NullSink;

    let res = strategy.inject(&opener, &req, &mut sink);
    assert!(
        res.is_err(),
        "LoadLibraryWStrategy masked LoadLibraryW returning NULL (exit_code=0) as Verified success: {res:?}"
    );
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[test]
fn extreme_wow64_injection_must_reject_remote_buffer_straddling_4gib_and_resolve_before_alloc()
-> Result<(), DomainError> {
    let pid = std::process::id().saturating_add(23);
    let req = make_validated_request(pid, Architecture::X86, r"C:\Payloads\wow64_payload.dll")?;

    // Allocation starts at 0xFFFF_FFF0 (<= u32::MAX) with ~60 bytes => wraps past 4 GiB!
    // Also, target PID is bogus so resolve_remote_wow64_symbol WILL fail — yet LoadLibraryW
    // allocates & writes remote memory BEFORE checking pointer end or resolving symbols!
    let opener = SpyOpener::new(Architecture::X86, 0xFFFF_FFF0, 0x1000_0000);
    let strategy = LoadLibraryWStrategy::with_module_inspector(Arc::new(NoopModuleInspector));
    let mut sink = NullSink;

    let res = strategy.inject(&opener, &req, &mut sink);
    assert!(res.is_err());
    assert_eq!(
        opener.write_calls.load(Ordering::SeqCst),
        0,
        "LoadLibraryWStrategy wrote a UTF-16 DLL path into remote buffer 0xFFFF_FFF0 straddling \
         the 32-bit 4 GiB boundary (and before resolving 32-bit kernel32!LoadLibraryW)!"
    );
    Ok(())
}
