#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use injector_app::command::AppCommand;
use injector_app::deps::{PathResolver, ServiceDependencies, StdPathResolver};
use injector_app::event::AppEvent;
use injector_app::service::InjectionService;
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
use std::sync::Arc;

struct MockEnum(Vec<ProcessInfo>);

impl ProcessEnumerator for MockEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(self.0.clone())
    }
    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Standard)
    }
}

struct MockOpener;

impl ProcessOpener for MockOpener {
    fn open(
        &self,
        pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Err(DomainError::ProcessNotFound { pid })
    }
}

struct MockInspector;

impl PeInspector for MockInspector {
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
enum Mode {
    NormalOk,
    SilentOk,
    PartialStagesOk,
    CompletedThenErr,
    SlowOk(Duration),
}

struct TrickStrategy(Mode);

impl InjectionStrategy for TrickStrategy {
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
        run_trick_mode(self.0, request, sink)
    }
}

const ALL_OK_STAGES: &[InjectionStage] = &[
    InjectionStage::OpeningProcess,
    InjectionStage::AllocatingRemoteMemory,
    InjectionStage::WritingPayload,
    InjectionStage::ResolvingEntryPoint,
    InjectionStage::CreatingRemoteThread,
    InjectionStage::WaitingForCompletion,
    InjectionStage::CleaningUp,
    InjectionStage::VerifyingModule,
    InjectionStage::Completed,
];

fn run_trick_mode(
    mode: Mode,
    request: &ValidatedInjectionRequest,
    sink: &mut dyn ProgressSink,
) -> Result<InjectionOutcome, DomainError> {
    let ok = InjectionOutcome {
        target_pid: request.target_pid(),
        dll_path: request.canonical_dll_path().to_path_buf(),
        method: InjectionMethod::LoadLibraryW,
        verification: ModuleVerification::Verified {
            base_address: 0x7FFA_0001_0000,
        },
        elapsed: Duration::from_millis(1),
    };
    match mode {
        Mode::NormalOk => {
            for &st in ALL_OK_STAGES {
                sink.emit(InjectionEvent::now(st, "ok"));
            }
            Ok(ok)
        }
        Mode::SilentOk => Ok(ok),
        Mode::PartialStagesOk => {
            sink.emit(InjectionEvent::now(InjectionStage::OpeningProcess, "only"));
            Ok(ok)
        }
        Mode::CompletedThenErr => {
            sink.emit(InjectionEvent::now(InjectionStage::OpeningProcess, "open"));
            sink.emit(InjectionEvent::now(InjectionStage::Completed, "lied"));
            Err(DomainError::RemoteLoadFailed {
                pid: request.target_pid(),
                dll_path: request.canonical_dll_path().to_path_buf(),
            })
        }
        Mode::SlowOk(delay) => {
            sink.emit(InjectionEvent::now(
                InjectionStage::WaitingForCompletion,
                "sleeping",
            ));
            thread::sleep(delay);
            sink.emit(InjectionEvent::now(InjectionStage::Completed, "done"));
            Ok(ok)
        }
    }
}

fn build_service(mode: Mode, resolver: Box<dyn PathResolver>) -> InjectionService {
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
        enumerator: Box::new(MockEnum(vec![target])),
        opener: Box::new(MockOpener),
        pe_inspector: Box::new(MockInspector),
        path_resolver: resolver,
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(TrickStrategy(mode))],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

#[test]
fn red_team_service_must_transition_from_succeeded_to_failed_on_bad_followup_request() {
    let mut service = build_service(Mode::NormalOk, Box::new(PassResolver));
    let good = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    service.handle_command(AppCommand::Inject(good), &mut |_| {});
    assert_eq!(
        service.state(),
        OperationState::Succeeded {
            pid: ProcessId::from_raw(500)
        }
    );

    // Attack: send an invalid follow-up injection (PID 0).
    let bad = InjectionRequest::new(
        ProcessId::from_raw(0),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    let mut events = Vec::new();
    service.handle_command(AppCommand::Inject(bad), &mut |ev| events.push(ev));

    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, AppEvent::OperationFailed { .. }))
    );
    assert_eq!(
        service.state(),
        OperationState::Failed,
        "InjectionService stayed stuck in {:?} after a failed follow-up Inject command",
        service.state()
    );
}

#[test]
fn red_team_inspect_dll_must_reject_ntfs_alternate_data_stream_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!("condor_ads_{}_{nanos}.dll", std::process::id()));
    let ads = PathBuf::from(format!("{}:hidden_stream", base.display()));
    fs::write(&base, b"host")?;
    fs::write(&ads, b"stream")?;

    let mut service = build_service(Mode::NormalOk, Box::new(StdPathResolver));
    let mut events = Vec::new();
    service.handle_command(
        AppCommand::InspectDll {
            request_id: 7,
            path: ads,
        },
        &mut |ev| {
            events.push(ev);
        },
    );

    let _ = fs::remove_file(&base);

    assert!(
        !events
            .iter()
            .any(|ev| matches!(ev, AppEvent::DllInspected { .. })),
        "InspectDll bypassed validate_dll_path and accepted an NTFS Alternate Data Stream: {events:?}"
    );
    Ok(())
}

#[test]
fn red_team_service_must_handle_silent_strategy_and_reject_skipped_stages() {
    // 1. Silent strategy that succeeds without emitting progress events must NOT fail with InvalidStateTransition.
    let mut silent_svc = build_service(Mode::SilentOk, Box::new(PassResolver));
    let req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    silent_svc.handle_command(AppCommand::Inject(req.clone()), &mut |_| {});
    assert_eq!(
        silent_svc.state(),
        OperationState::Succeeded {
            pid: ProcessId::from_raw(500)
        },
        "Silent strategy caused InvalidStateTransition instead of succeeding: {:?}",
        silent_svc.state()
    );

    // 2. Partial strategy that only emits OpeningProcess must NOT jump straight to Succeeded.
    let mut partial_svc = build_service(Mode::PartialStagesOk, Box::new(PassResolver));
    partial_svc.handle_command(AppCommand::Inject(req.clone()), &mut |_| {});
    assert_ne!(
        partial_svc.state(),
        OperationState::Succeeded {
            pid: ProcessId::from_raw(500)
        },
        "Partial strategy skipped all execution/verification stages and still reached Succeeded"
    );

    // 3. Strategy emitting Completed and then returning Err must not emit Completed progress to callers before failing.
    let mut liar_svc = build_service(Mode::CompletedThenErr, Box::new(PassResolver));
    let mut events = Vec::new();
    liar_svc.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev));
    let saw_completed_and_failed = events.iter().any(|ev| {
        matches!(
            ev,
            AppEvent::InjectionProgress(e) if e.stage == InjectionStage::Completed
        )
    }) && events
        .iter()
        .any(|ev| matches!(ev, AppEvent::OperationFailed { .. }));
    assert!(
        !saw_completed_and_failed,
        "InjectionService forwarded InjectionStage::Completed and then OperationFailed for one command"
    );
}

#[test]
fn red_team_worker_drop_must_not_freeze_caller_thread_during_long_injection()
-> Result<(), DomainError> {
    let service = build_service(Mode::SlowOk(Duration::from_secs(2)), Box::new(PassResolver));
    let worker = AppWorkerHandle::spawn(service)?;

    worker.send(AppCommand::Inject(InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\slow.dll"),
        InjectionMethod::LoadLibraryW,
    )))?;

    // Wait briefly so the worker enters the blocking `inject()` call.
    thread::sleep(Duration::from_millis(80));

    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    thread::spawn(move || {
        drop(worker);
        let _ = tx.send(started.elapsed());
    });

    let drop_elapsed = rx.recv_timeout(Duration::from_millis(300));
    assert!(
        drop_elapsed.is_ok(),
        "AppWorkerHandle::drop blocked caller thread waiting on in-flight 2s injection (would freeze GUI up to 60s on window close)"
    );
    Ok(())
}
