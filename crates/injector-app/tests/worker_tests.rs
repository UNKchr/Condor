#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use injector_app::command::AppCommand;
use injector_app::event::AppEvent;
use injector_app::service::{InjectionService, PathResolver, ServiceDependencies};
use injector_app::worker::AppWorkerHandle;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    InjectionMethod, InjectionOutcome, InjectionRequest, ModuleVerification,
    ValidatedInjectionRequest,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{
    Architecture, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::model::progress::{InjectionEvent, InjectionStage};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{NoopModuleEjector, NoopModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;

struct WorkerMockEnumerator;

impl ProcessEnumerator for WorkerMockEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(vec![ProcessInfo {
            pid: ProcessId::from_raw(777),
            parent_pid: None,
            name: String::from("worker_target.exe"),
            executable_path: Some(PathBuf::from(r"C:\Test\worker_target.exe")),
            architecture: Some(Architecture::X64),
            session_id: Some(1),
            creation_time: None,
            integrity_level: None,
            accessible: true,
            injectable: true,
        }])
    }

    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Standard)
    }
}

struct WorkerMockOpener;

impl ProcessOpener for WorkerMockOpener {
    fn open(
        &self,
        pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Err(DomainError::ProcessNotFound { pid })
    }
}

struct WorkerMockInspector;

impl PeInspector for WorkerMockInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        Ok(PeMetadata {
            path: path.to_path_buf(),
            file_size: 2048,
            architecture: Architecture::X64,
            format: PeFormat::Pe32Plus,
            is_dll: true,
            is_dotnet: false,
            is_dotnet_il_only: false,
            subsystem: PeSubsystem::WindowsCui,
            entry_point_rva: 0x1000,
            image_size: 0x4000,
            section_count: 3,
            dependencies: Vec::new(),
            sha256: None,
        })
    }
}

struct WorkerMockResolver;

impl PathResolver for WorkerMockResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

struct WorkerMockStrategy;

impl InjectionStrategy for WorkerMockStrategy {
    fn method(&self) -> InjectionMethod {
        InjectionMethod::LoadLibraryW
    }

    fn required_access(&self) -> ProcessAccess {
        ProcessAccess::LOAD_LIBRARY_MINIMAL
    }

    fn inject(
        &self,
        _opener: &dyn ProcessOpener,
        request: &ValidatedInjectionRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        sink.emit(InjectionEvent::now(
            InjectionStage::OpeningProcess,
            "opened mock process",
        ));
        sink.emit(InjectionEvent::now(
            InjectionStage::CreatingRemoteThread,
            "spawned mock thread",
        ));
        sink.emit(InjectionEvent::now(
            InjectionStage::Completed,
            "completed mock injection",
        ));
        Ok(InjectionOutcome {
            target_pid: request.target_pid(),
            dll_path: request.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::ExitCodeOnly {
                exit_code_low32: 0x1000_0000,
            },
            elapsed: Duration::from_millis(5),
        })
    }
}

fn build_mock_service() -> InjectionService {
    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(WorkerMockEnumerator),
        opener: Box::new(WorkerMockOpener),
        pe_inspector: Box::new(WorkerMockInspector),
        path_resolver: Box::new(WorkerMockResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(WorkerMockStrategy)],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(1234),
        },
    })
}

#[test]
fn worker_processes_commands_asynchronously_and_shuts_down_cleanly() -> Result<(), DomainError> {
    let worker = AppWorkerHandle::spawn(build_mock_service())?;
    worker.send(AppCommand::QueryPrivilegeLevel)?;
    worker.send(AppCommand::RefreshProcesses)?;
    worker.send(AppCommand::InspectDll {
        request_id: 1,
        path: PathBuf::from(r"C:\Test\payload.dll"),
    })?;
    worker.send(AppCommand::Inject(InjectionRequest::new(
        ProcessId::from_raw(777),
        PathBuf::from(r"C:\Test\payload.dll"),
        InjectionMethod::LoadLibraryW,
    )))?;
    worker.send(AppCommand::Shutdown)?;

    let mut received = Vec::new();
    while let Ok(event) = worker.events().recv_blocking() {
        received.push(event);
    }

    assert!(received.iter().any(|ev| matches!(
        ev,
        AppEvent::PrivilegeLevelUpdated(PrivilegeLevel::Standard)
    )));
    assert!(
        received
            .iter()
            .any(|ev| matches!(ev, AppEvent::ProcessesUpdated(list) if list.len() == 1))
    );
    assert!(
        received
            .iter()
            .any(|ev| matches!(ev, AppEvent::DllInspected { request_id: 1, .. }))
    );
    assert!(
        received
            .iter()
            .any(|ev| matches!(ev, AppEvent::InjectionSucceeded { .. }))
    );

    worker.shutdown();
    Ok(())
}

struct SlowCountingEnumerator {
    calls: Arc<AtomicUsize>,
}

impl ProcessEnumerator for SlowCountingEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        let count = self.calls.fetch_add(1, Ordering::SeqCst);
        if count == 0 {
            thread::sleep(Duration::from_millis(80));
        }
        Ok(vec![ProcessInfo {
            pid: ProcessId::from_raw(777),
            parent_pid: None,
            name: String::from("worker_target.exe"),
            executable_path: Some(PathBuf::from(r"C:\Test\worker_target.exe")),
            architecture: Some(Architecture::X64),
            session_id: Some(1),
            creation_time: None,
            integrity_level: None,
            accessible: true,
            injectable: true,
        }])
    }

    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Standard)
    }
}

#[test]
fn worker_coalesces_consecutive_refresh_bursts_without_dropping_followup_commands()
-> Result<(), DomainError> {
    let calls = Arc::new(AtomicUsize::new(0));
    let service = InjectionService::new(ServiceDependencies {
        enumerator: Box::new(SlowCountingEnumerator {
            calls: Arc::clone(&calls),
        }),
        opener: Box::new(WorkerMockOpener),
        pe_inspector: Box::new(WorkerMockInspector),
        path_resolver: Box::new(WorkerMockResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(WorkerMockStrategy)],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(1234),
        },
    });
    let worker = AppWorkerHandle::spawn(service)?;

    for _ in 0..10 {
        worker.send(AppCommand::RefreshProcesses)?;
    }
    worker.send(AppCommand::InspectDll {
        request_id: 42,
        path: PathBuf::from(r"C:\Test\payload.dll"),
    })?;
    worker.send(AppCommand::Shutdown)?;

    let mut events = Vec::new();
    while let Ok(ev) = worker.events().recv_blocking() {
        events.push(ev);
    }
    worker.shutdown();

    let total_calls = calls.load(Ordering::SeqCst);
    assert!(
        total_calls <= 2,
        "Expected burst of 10 RefreshProcesses to coalesce into <= 2 OS snapshots, got {total_calls}"
    );
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, AppEvent::DllInspected { request_id: 42, .. })),
        "Follow-up InspectDll command was dropped during RefreshProcesses coalescing"
    );
    Ok(())
}
