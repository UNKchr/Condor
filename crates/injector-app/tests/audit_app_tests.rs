#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use injector_app::command::AppCommand;
use injector_app::deps::{PathResolver, ServiceDependencies};
use injector_app::event::AppEvent;
use injector_app::service::InjectionService;
use injector_app::watch::{WatchConfig, WatchSession};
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

fn proc_entry(pid: u32, name: &str, ct: u64, injectable: bool) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: name.to_owned(),
        executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        architecture: Some(Architecture::X64),
        session_id: Some(1),
        creation_time: Some(ct),
        integrity_level: None,
        accessible: injectable,
        injectable,
    }
}

#[test]
fn watch_blocks_pid_reuse_during_settle_delay_and_detects_fast_recycled_instance()
-> Result<(), DomainError> {
    let cfg = WatchConfig {
        process_name: String::from("game.exe"),
        dll_path: PathBuf::from(r"C:\Payloads\ok.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
    };
    let mut session = WatchSession::try_start(cfg)?;
    let t0 = Instant::now();

    // 3.1: game.exe enters pending; before settle expires, PID 777 is reused by an unrelated app.
    let first = vec![proc_entry(777, "game.exe", 100, true)];
    assert!(session.poll(&first, t0).is_none());
    let recycled_other = vec![proc_entry(777, "unrelated_admin_app.exe", 999, true)];
    assert!(
        session
            .poll(&recycled_other, t0 + Duration::from_millis(600))
            .is_none()
    );

    // 3.2: Zero-delay watch triggers on ct=100, then detects new instance at same PID with ct=200.
    let mut fast = WatchSession::try_start(WatchConfig {
        process_name: String::from("game.exe"),
        dll_path: PathBuf::from(r"C:\Payloads\ok.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::ZERO,
        timeout: Duration::from_secs(5),
    })?;
    assert!(
        fast.poll(&[proc_entry(777, "game.exe", 100, true)], t0)
            .is_some()
    );
    assert!(
        fast.poll(&[proc_entry(777, "game.exe", 100, true)], t0)
            .is_none()
    );
    assert!(
        fast.poll(&[proc_entry(777, "game.exe", 200, true)], t0)
            .is_some()
    );
    Ok(())
}

struct StaticEnum(Vec<ProcessInfo>);
impl ProcessEnumerator for StaticEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(self.0.clone())
    }
    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Standard)
    }
}

struct CountingPeInspector(Arc<AtomicUsize>);
impl PeInspector for CountingPeInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        self.0.fetch_add(1, Ordering::SeqCst);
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

struct UnusedOpener;
impl ProcessOpener for UnusedOpener {
    fn open(
        &self,
        pid: ProcessId,
        _: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Err(DomainError::ProcessNotFound { pid })
    }
}

struct PassResolver;
impl PathResolver for PassResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

struct RegressiveStrategy;
impl InjectionStrategy for RegressiveStrategy {
    fn method(&self) -> InjectionMethod {
        InjectionMethod::LoadLibraryW
    }
    fn required_access(&self) -> ProcessAccess {
        ProcessAccess::LOAD_LIBRARY_MINIMAL
    }
    fn inject(
        &self,
        _: &dyn ProcessOpener,
        req: &ValidatedInjectionRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        sink.emit(InjectionEvent::now(InjectionStage::OpeningProcess, "open"));
        sink.emit(InjectionEvent::now(
            InjectionStage::CreatingRemoteThread,
            "thread",
        ));
        // Illegal backward regression must NOT be forwarded as InjectionProgress.
        sink.emit(InjectionEvent::now(
            InjectionStage::OpeningProcess,
            "illegal-backward",
        ));
        sink.emit(InjectionEvent::now(InjectionStage::Completed, "done"));
        Ok(InjectionOutcome {
            target_pid: req.target_pid(),
            dll_path: req.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::Verified {
                base_address: 0x7FFA_1234_0000,
            },
            elapsed: Duration::from_millis(2),
        })
    }
}

fn make_audit_service(procs: Vec<ProcessInfo>, pe_calls: Arc<AtomicUsize>) -> InjectionService {
    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(StaticEnum(procs)),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(CountingPeInspector(pe_calls)),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(RegressiveStrategy)],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

#[test]
fn start_watch_rejects_bad_path_and_zero_timeout_and_pipeline_short_circuits() {
    // 3.3: StartWatch rejects \\.\NUL and timeout=0ms.
    let pe_calls = Arc::new(AtomicUsize::new(0));
    let mut svc = make_audit_service(
        vec![proc_entry(200, "locked.exe", 1, false)],
        Arc::clone(&pe_calls),
    );
    let mut events = Vec::new();

    svc.handle_command(
        AppCommand::StartWatch(WatchConfig {
            process_name: String::from("game.exe"),
            dll_path: PathBuf::from(r"\\.\NUL"),
            method: InjectionMethod::LoadLibraryW,
            settle_delay: Duration::ZERO,
            timeout: Duration::from_secs(5),
        }),
        &mut |ev| events.push(ev),
    );
    assert!(!svc.is_watching());
    svc.handle_command(
        AppCommand::StartWatch(WatchConfig {
            process_name: String::from("game.exe"),
            dll_path: PathBuf::from(r"C:\Payloads\ok.dll"),
            method: InjectionMethod::LoadLibraryW,
            settle_delay: Duration::ZERO,
            timeout: Duration::ZERO,
        }),
        &mut |ev| events.push(ev),
    );
    assert!(!svc.is_watching());

    // 3.5: Inaccessible target must abort BEFORE calling pe_inspector.inspect().
    let req = InjectionRequest::new(
        ProcessId::from_raw(200),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    svc.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev));
    assert_eq!(pe_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn pipeline_drops_regressive_stage_and_worker_watch_never_starves() -> Result<(), DomainError> {
    // 3.6: CallbackProgressSink drops regressive CreatingRemoteThread -> OpeningProcess stage.
    let pe_calls = Arc::new(AtomicUsize::new(0));
    let mut svc = make_audit_service(vec![proc_entry(200, "game.exe", 10, true)], pe_calls);
    let mut events = Vec::new();
    let req = InjectionRequest::new(
        ProcessId::from_raw(200),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    svc.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev));
    assert!(events.iter().all(|ev| !matches!(
        ev,
        AppEvent::InjectionProgress(progress) if progress.message == "illegal-backward"
    )));

    // 3.4: Worker watch must trigger even under continuous QueryPrivilegeLevel commands every 50ms.
    let worker_svc = make_audit_service(
        vec![proc_entry(200, "game.exe", 10, true)],
        Arc::new(AtomicUsize::new(0)),
    );
    let handle = AppWorkerHandle::spawn(worker_svc)?;
    handle.send(AppCommand::StartWatch(WatchConfig {
        process_name: String::from("game.exe"),
        dll_path: PathBuf::from(r"C:\Payloads\ok.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::ZERO,
        timeout: Duration::from_secs(5),
    }))?;

    let mut triggered = false;
    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline && !triggered {
        let _ = handle.send(AppCommand::QueryPrivilegeLevel);
        while let Ok(ev) = handle.events().try_recv() {
            if matches!(ev, AppEvent::WatchTriggered { .. }) {
                triggered = true;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    handle.shutdown();
    assert!(
        triggered,
        "Watch must not starve under frequent UI commands"
    );
    Ok(())
}
