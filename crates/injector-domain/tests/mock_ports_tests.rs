#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    InjectionMethod, InjectionOutcome, InjectionRequest, ModuleVerification, RemoteThreadOutcome,
    ValidatedInjectionRequest,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{
    Architecture, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::model::progress::{InjectionEvent, InjectionStage};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener, RemoteMemory};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::{ValidationContext, validate_injection_request};

struct MockRemoteMemory {
    address: usize,
    size: usize,
    armed: bool,
    freed_flag: Arc<AtomicBool>,
}

impl RemoteMemory for MockRemoteMemory {
    fn address(&self) -> usize {
        self.address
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

impl Drop for MockRemoteMemory {
    fn drop(&mut self) {
        if self.armed {
            self.freed_flag.store(true, Ordering::SeqCst);
        }
    }
}

struct MockProcessHandle {
    pid: ProcessId,
    access: ProcessAccess,
    thread_outcome: RemoteThreadOutcome,
    freed_flag: Arc<AtomicBool>,
}

impl ProcessHandle for MockProcessHandle {
    fn pid(&self) -> ProcessId {
        self.pid
    }

    fn granted_access(&self) -> ProcessAccess {
        self.access
    }

    fn architecture(&self) -> Result<Architecture, DomainError> {
        Ok(Architecture::X64)
    }

    fn is_alive(&self) -> Result<bool, DomainError> {
        Ok(true)
    }

    fn allocate_remote(&self, size: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        Ok(Box::new(MockRemoteMemory {
            address: 0x0000_7FF0_0001_0000,
            size,
            armed: true,
            freed_flag: Arc::clone(&self.freed_flag),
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
        Ok(self.thread_outcome)
    }
}

struct MockOpener {
    outcome: RemoteThreadOutcome,
    freed_flag: Arc<AtomicBool>,
}

impl ProcessOpener for MockOpener {
    fn open(
        &self,
        pid: ProcessId,
        access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Ok(Box::new(MockProcessHandle {
            pid,
            access,
            thread_outcome: self.outcome,
            freed_flag: Arc::clone(&self.freed_flag),
        }))
    }
}

struct MockEnumerator(Vec<ProcessInfo>);

impl ProcessEnumerator for MockEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(self.0.clone())
    }

    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Standard)
    }
}

struct MockPeInspector;

impl PeInspector for MockPeInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        Ok(PeMetadata {
            path: path.to_path_buf(),
            file_size: 8192,
            architecture: Architecture::X64,
            format: PeFormat::Pe32Plus,
            is_dll: true,
            is_dotnet: false,
            is_dotnet_il_only: false,
            subsystem: PeSubsystem::WindowsCui,
            entry_point_rva: 0x1200,
            image_size: 0x6000,
            section_count: 5,
            dependencies: Vec::new(),
            sha256: None,
        })
    }
}

struct RecordingSink(Vec<InjectionStage>);

impl ProgressSink for RecordingSink {
    fn emit(&mut self, event: InjectionEvent) {
        self.0.push(event.stage);
    }
}

struct MockLoadLibraryStrategy;

impl InjectionStrategy for MockLoadLibraryStrategy {
    fn method(&self) -> InjectionMethod {
        InjectionMethod::LoadLibraryW
    }

    fn required_access(&self) -> ProcessAccess {
        ProcessAccess::LOAD_LIBRARY_MINIMAL
    }

    fn inject(
        &self,
        opener: &dyn ProcessOpener,
        request: &ValidatedInjectionRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        sink.emit(InjectionEvent::now(InjectionStage::OpeningProcess, "open"));
        let handle = opener.open(request.target_pid(), self.required_access())?;

        sink.emit(InjectionEvent::now(
            InjectionStage::AllocatingRemoteMemory,
            "alloc",
        ));
        let mut remote = handle.allocate_remote(64)?;

        sink.emit(InjectionEvent::now(InjectionStage::WritingPayload, "write"));
        handle.write_remote(remote.address(), b"payload")?;

        sink.emit(InjectionEvent::now(
            InjectionStage::CreatingRemoteThread,
            "spawn",
        ));
        match handle.spawn_remote_thread(0x7777, remote.address(), request.timeout())? {
            RemoteThreadOutcome::Completed { exit_code } if exit_code != 0 => {
                sink.emit(InjectionEvent::now(InjectionStage::Completed, "done"));
                Ok(InjectionOutcome {
                    target_pid: request.target_pid(),
                    dll_path: request.canonical_dll_path().to_path_buf(),
                    method: self.method(),
                    verification: ModuleVerification::ExitCodeOnly {
                        exit_code_low32: exit_code,
                    },
                    elapsed: Duration::from_millis(12),
                })
            }
            RemoteThreadOutcome::Completed { .. } => Err(DomainError::RemoteLoadFailed {
                pid: request.target_pid(),
                dll_path: request.canonical_dll_path().to_path_buf(),
            }),
            RemoteThreadOutcome::TimedOut => {
                remote.disarm();
                Err(DomainError::RemoteThreadTimedOut {
                    pid: request.target_pid(),
                    timeout_ms: u64::try_from(request.timeout().as_millis()).unwrap_or(u64::MAX),
                    memory_preserved: !remote.is_armed(),
                })
            }
        }
    }
}

fn build_validated_request() -> Result<ValidatedInjectionRequest, DomainError> {
    let pid = ProcessId::from_raw(5555);
    let enumerator = MockEnumerator(vec![ProcessInfo {
        pid,
        parent_pid: None,
        name: String::from("victim.exe"),
        executable_path: Some(PathBuf::from(r"C:\Test\victim.exe")),
        architecture: Some(Architecture::X64),
        session_id: Some(1),
        creation_time: Some(42_000),
        integrity_level: None,
        accessible: true,
        injectable: true,
    }]);

    let target = enumerator
        .find_by_pid(pid)?
        .ok_or(DomainError::ProcessNotFound { pid })?;
    let dll = PathBuf::from(r"C:\Test\payload.dll");
    let pe = MockPeInspector.inspect(&dll)?;
    let req = InjectionRequest::new(pid, dll.clone(), InjectionMethod::LoadLibraryW);
    let ctx = ValidationContext {
        injector_arch: Architecture::X64,
        injector_pid: ProcessId::from_raw(9999),
    };
    validate_injection_request(ctx, &req, &target, &pe, dll)
}

#[test]
fn happy_path_frees_remote_memory_on_completion() -> Result<(), DomainError> {
    let validated = build_validated_request()?;
    let freed = Arc::new(AtomicBool::new(false));
    let opener = MockOpener {
        outcome: RemoteThreadOutcome::Completed {
            exit_code: 0x1000_0000,
        },
        freed_flag: Arc::clone(&freed),
    };
    let mut sink = RecordingSink(Vec::new());

    let outcome = MockLoadLibraryStrategy.inject(&opener, &validated, &mut sink)?;

    assert_eq!(outcome.target_pid, ProcessId::from_raw(5555));
    assert!(freed.load(Ordering::SeqCst));
    assert_eq!(
        sink.0,
        vec![
            InjectionStage::OpeningProcess,
            InjectionStage::AllocatingRemoteMemory,
            InjectionStage::WritingPayload,
            InjectionStage::CreatingRemoteThread,
            InjectionStage::Completed,
        ]
    );
    Ok(())
}

#[test]
fn timeout_disarms_remote_memory_to_prevent_remote_uaf() -> Result<(), DomainError> {
    let validated = build_validated_request()?;
    let freed = Arc::new(AtomicBool::new(false));
    let opener = MockOpener {
        outcome: RemoteThreadOutcome::TimedOut,
        freed_flag: Arc::clone(&freed),
    };
    let mut sink = RecordingSink(Vec::new());

    let result = MockLoadLibraryStrategy.inject(&opener, &validated, &mut sink);

    assert!(matches!(
        result,
        Err(DomainError::RemoteThreadTimedOut {
            memory_preserved: true,
            ..
        })
    ));
    assert!(!freed.load(Ordering::SeqCst));
    Ok(())
}
