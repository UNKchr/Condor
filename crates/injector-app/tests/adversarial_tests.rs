#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use injector_app::command::AppCommand;
use injector_app::deps::StdPathResolver;
use injector_app::event::LogLevel;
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
use injector_domain::model::progress::{InjectionEvent, InjectionStage, OperationState};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{NoopModuleEjector, NoopModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;

struct CountingEnumerator {
    calls: Arc<AtomicUsize>,
    processes: Vec<ProcessInfo>,
}

impl ProcessEnumerator for CountingEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.processes.clone())
    }

    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Standard)
    }
}

struct UnusedOpener;

impl ProcessOpener for UnusedOpener {
    fn open(
        &self,
        pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Err(DomainError::ProcessNotFound { pid })
    }
}

struct MockPeInspector;

impl PeInspector for MockPeInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        Ok(PeMetadata {
            path: path.to_path_buf(),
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
        })
    }
}

struct PassResolver;

impl PathResolver for PassResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

#[derive(Clone, Copy)]
enum StrategyBehavior {
    AllStagesOk,
    FailedStageErr,
    FailedStageThenOk,
}

struct AdversarialStrategy(StrategyBehavior);

impl InjectionStrategy for AdversarialStrategy {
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
        for stage in [
            InjectionStage::OpeningProcess,
            InjectionStage::ResolvingEntryPoint,
            InjectionStage::AllocatingRemoteMemory,
            InjectionStage::WritingPayload,
            InjectionStage::CreatingRemoteThread,
            InjectionStage::WaitingForCompletion,
            InjectionStage::CleaningUp,
            InjectionStage::VerifyingModule,
        ] {
            sink.emit(InjectionEvent::now(stage, format!("stage {stage}")));
        }

        match self.0 {
            StrategyBehavior::AllStagesOk => {
                sink.emit(InjectionEvent::now(InjectionStage::Completed, "done"));
                Ok(InjectionOutcome {
                    target_pid: request.target_pid(),
                    dll_path: request.canonical_dll_path().to_path_buf(),
                    method: self.method(),
                    verification: ModuleVerification::Verified {
                        base_address: 0x7FFA_0001_0000,
                    },
                    elapsed: Duration::from_millis(1),
                })
            }
            StrategyBehavior::FailedStageErr => {
                sink.emit(InjectionEvent::now(InjectionStage::Failed, "load failed"));
                Err(DomainError::RemoteLoadFailed {
                    pid: request.target_pid(),
                    dll_path: request.canonical_dll_path().to_path_buf(),
                })
            }
            StrategyBehavior::FailedStageThenOk => {
                sink.emit(InjectionEvent::now(InjectionStage::Failed, "lies"));
                Ok(InjectionOutcome {
                    target_pid: request.target_pid(),
                    dll_path: request.canonical_dll_path().to_path_buf(),
                    method: self.method(),
                    verification: ModuleVerification::ExitCodeOnly { exit_code_low32: 1 },
                    elapsed: Duration::from_millis(1),
                })
            }
        }
    }
}

fn build_service(behavior: StrategyBehavior, enum_calls: Arc<AtomicUsize>) -> InjectionService {
    let target = ProcessInfo {
        pid: ProcessId::from_raw(500),
        parent_pid: None,
        name: String::from("target.exe"),
        executable_path: Some(PathBuf::from(r"C:\Apps\target.exe")),
        architecture: Some(Architecture::X64),
        session_id: Some(1),
        creation_time: None,
        integrity_level: None,
        accessible: true,
        injectable: true,
    };

    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(CountingEnumerator {
            calls: enum_calls,
            processes: vec![target],
        }),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(MockPeInspector),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(AdversarialStrategy(behavior))],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

#[test]
fn worker_shutdown_must_not_deadlock_when_event_channel_saturates() -> Result<(), DomainError> {
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = AppWorkerHandle::spawn(build_service(StrategyBehavior::AllStagesOk, calls))?;

    for _ in 0..12 {
        worker.send(AppCommand::Inject(InjectionRequest::new(
            ProcessId::from_raw(500),
            PathBuf::from(r"C:\Payloads\ok.dll"),
            InjectionMethod::LoadLibraryW,
        )))?;
    }

    // Give worker a moment to saturate the 256-slot bounded event channel.
    thread::sleep(Duration::from_millis(100));

    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        worker.shutdown();
        let _ = done_tx.send(());
    });

    let finished = done_rx.recv_timeout(Duration::from_secs(2));
    assert!(
        finished.is_ok(),
        "AppWorkerHandle::shutdown deadlocked when event channel reached capacity (256)"
    );
    Ok(())
}

#[test]
fn service_must_reject_pid_zero_and_bad_timeout_without_os_enumeration() {
    let enum_calls = Arc::new(AtomicUsize::new(0));
    let mut service = build_service(StrategyBehavior::AllStagesOk, Arc::clone(&enum_calls));
    let mut events = Vec::new();

    let mut req = InjectionRequest::new(
        ProcessId::from_raw(0),
        PathBuf::new(),
        InjectionMethod::LoadLibraryW,
    );
    req.timeout = Duration::ZERO;

    service.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev));

    assert_eq!(
        enum_calls.load(Ordering::SeqCst),
        0,
        "InjectionService enumerated all OS processes before rejecting trivial PID=0 / timeout=0"
    );
}

#[test]
fn service_must_not_emit_duplicate_terminal_log_entries() {
    let enum_calls = Arc::new(AtomicUsize::new(0));
    let mut service = build_service(StrategyBehavior::AllStagesOk, enum_calls);
    let mut events = Vec::new();

    let req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    service.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev));

    let completed_logs = service
        .history()
        .logs()
        .iter()
        .filter(|entry| entry.stage == Some(InjectionStage::Completed))
        .count();
    assert_eq!(
        completed_logs, 1,
        "InjectionService emitted {completed_logs} Completed log entries for one injection"
    );

    let mut fail_service = build_service(
        StrategyBehavior::FailedStageErr,
        Arc::new(AtomicUsize::new(0)),
    );
    let fail_req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\fail.dll"),
        InjectionMethod::LoadLibraryW,
    );
    fail_service.handle_command(AppCommand::Inject(fail_req), &mut |_| {});

    let failed_logs = fail_service
        .history()
        .logs()
        .iter()
        .filter(|entry| {
            entry.stage == Some(InjectionStage::Failed) && entry.level == LogLevel::Error
        })
        .count();
    assert_eq!(
        failed_logs, 1,
        "InjectionService emitted {failed_logs} Error/Failed log entries for one failure"
    );
}

#[test]
fn service_must_not_reach_succeeded_after_failed_stage_event() {
    let enum_calls = Arc::new(AtomicUsize::new(0));
    let mut service = build_service(StrategyBehavior::FailedStageThenOk, enum_calls);

    let req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\schrodinger.dll"),
        InjectionMethod::LoadLibraryW,
    );
    service.handle_command(AppCommand::Inject(req), &mut |_| {});

    assert!(
        !matches!(service.state(), OperationState::Succeeded { .. }),
        "InjectionService transitioned to Succeeded even after InjectionStage::Failed was emitted"
    );
}

#[test]
fn std_path_resolver_must_reject_directories() {
    let temp_dir = std::env::temp_dir();
    let res = StdPathResolver.resolve(&temp_dir);
    assert!(
        res.is_err(),
        "StdPathResolver accepted a directory instead of rejecting non-file targets: {res:?}"
    );
}
