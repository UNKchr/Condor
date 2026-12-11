#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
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

struct StaticOrDynamicEnum {
    processes: Arc<Mutex<Vec<ProcessInfo>>>,
}

impl ProcessEnumerator for StaticOrDynamicEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        self.processes
            .lock()
            .map(|g| g.clone())
            .map_err(|_| DomainError::OsError {
                operation: "lock",
                code: 0,
                message: String::from("poisoned"),
            })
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

struct CountingPeInspector {
    calls: Arc<AtomicUsize>,
}

impl PeInspector for CountingPeInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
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

struct ChaoticBackwardStrategy;

impl InjectionStrategy for ChaoticBackwardStrategy {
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
            InjectionStage::CreatingRemoteThread,
            "thread",
        ));
        // Illegal backward regression in stage order:
        sink.emit(InjectionEvent::now(
            InjectionStage::OpeningProcess,
            "regressed-open",
        ));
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
}

fn proc_entry(pid: u32, name: &str, creation_time: Option<u64>, accessible: bool) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: String::from(name),
        executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        architecture: Some(Architecture::X64),
        session_id: Some(1),
        creation_time,
        integrity_level: None,
        accessible,
        injectable: accessible,
    }
}

fn build_service(
    processes: Vec<ProcessInfo>,
    pe_calls: Arc<AtomicUsize>,
    strategy: Box<dyn InjectionStrategy>,
) -> InjectionService {
    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(StaticOrDynamicEnum {
            processes: Arc::new(Mutex::new(processes)),
        }),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(CountingPeInspector { calls: pe_calls }),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![strategy],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

#[test]
fn break_watch_session_must_not_inject_wrong_process_on_pid_reuse_during_settle_delay()
-> Result<(), &'static str> {
    let config = WatchConfig {
        process_name: String::from("game.exe"),
        dll_path: PathBuf::from(r"C:\Payloads\cheat.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
    };
    let mut session = WatchSession::start(config).ok_or("WatchSession::start returned None")?;

    let t0 = Instant::now();
    assert!(
        session
            .poll(&[proc_entry(777, "game.exe", Some(100), true)], t0)
            .is_none()
    );

    // During settle_delay, PID 777 exited and was recycled for a completely different process!
    let t1 = t0 + Duration::from_millis(600);
    let reused_other = [proc_entry(777, "unrelated_admin_app.exe", Some(999), true)];
    let trigger = session.poll(&reused_other, t1);
    assert!(
        trigger.is_none(),
        "WatchSession triggered auto-injection into WRONG recycled process '{:?}'",
        trigger.map(|t| t.process_name)
    );
    Ok(())
}

#[test]
fn break_watch_session_must_detect_new_instance_when_pid_is_reused_between_polls()
-> Result<(), &'static str> {
    let config = WatchConfig {
        process_name: String::from("worker.exe"),
        dll_path: PathBuf::from(r"C:\Payloads\hook.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::ZERO,
        timeout: Duration::from_secs(5),
    };
    let mut session = WatchSession::start(config).ok_or("WatchSession::start returned None")?;

    let t0 = Instant::now();
    let first = session.poll(&[proc_entry(888, "worker.exe", Some(100), true)], t0);
    assert!(first.is_some());

    // Original worker.exe (creation_time=100) exited and a brand-new worker.exe reused PID 888!
    let t1 = t0 + Duration::from_millis(250);
    let second = session.poll(&[proc_entry(888, "worker.exe", Some(500), true)], t1);
    assert!(
        second.is_some(),
        "WatchSession missed brand-new target instance after fast PID recycling"
    );
    Ok(())
}

#[test]
fn break_service_start_watch_must_reject_invalid_dll_path_and_zero_timeout() {
    let mut service = build_service(
        Vec::new(),
        Arc::new(AtomicUsize::new(0)),
        Box::new(ChaoticBackwardStrategy),
    );
    let mut events = Vec::new();
    let bad_watch = WatchConfig {
        process_name: String::from("target.exe"),
        dll_path: PathBuf::from(r"\\.\NUL"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::ZERO,
        timeout: Duration::ZERO,
    };

    service.handle_command(AppCommand::StartWatch(bad_watch), &mut |ev| events.push(ev));
    assert!(
        !service.is_watching(),
        "InjectionService activated Watch with hostile device DLL path \\\\.\\NUL and 0ms timeout"
    );
}

#[test]
fn break_worker_watch_must_not_starve_under_frequent_ui_commands() -> Result<(), DomainError> {
    let service = build_service(
        vec![proc_entry(500, "auto_target.exe", Some(100), true)],
        Arc::new(AtomicUsize::new(0)),
        Box::new(ChaoticBackwardStrategy),
    );
    let worker = AppWorkerHandle::spawn(service)?;

    worker.send(AppCommand::StartWatch(WatchConfig {
        process_name: String::from("auto_target.exe"),
        dll_path: PathBuf::from(r"C:\Payloads\auto.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::ZERO,
        timeout: Duration::from_secs(5),
    }))?;

    // Send a cheap QueryPrivilegeLevel every 50ms for 700ms (< 250ms watch interval).
    let mut triggered = false;
    for _ in 0..14 {
        thread::sleep(Duration::from_millis(50));
        worker.send(AppCommand::QueryPrivilegeLevel)?;
        while let Ok(ev) = worker.events().try_recv() {
            if matches!(ev, AppEvent::WatchTriggered { .. }) {
                triggered = true;
            }
        }
        if triggered {
            break;
        }
    }

    worker.shutdown();
    assert!(
        triggered,
        "Watch & Auto-Inject starved completely because commands arrived faster than 250ms"
    );
    Ok(())
}

#[test]
fn break_pipeline_must_not_inspect_pe_when_target_process_is_inaccessible() {
    let pe_calls = Arc::new(AtomicUsize::new(0));
    let mut service = build_service(
        vec![proc_entry(500, "protected.exe", Some(100), false)],
        Arc::clone(&pe_calls),
        Box::new(ChaoticBackwardStrategy),
    );
    let req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );

    service.handle_command(AppCommand::Inject(req), &mut |_| {});
    assert_eq!(
        pe_calls.load(Ordering::SeqCst),
        0,
        "run_injection_pipeline opened/hashed the DLL on disk even though target process was inaccessible"
    );
}

#[test]
fn break_pipeline_must_not_forward_illegal_backward_stage_events() {
    let mut service = build_service(
        vec![proc_entry(500, "target.exe", Some(100), true)],
        Arc::new(AtomicUsize::new(0)),
        Box::new(ChaoticBackwardStrategy),
    );
    let req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );

    let mut progress_stages = Vec::new();
    service.handle_command(AppCommand::Inject(req), &mut |ev| {
        if let AppEvent::InjectionProgress(p) = ev {
            progress_stages.push(p.stage);
        }
    });

    assert!(
        !progress_stages.contains(&InjectionStage::OpeningProcess),
        "CallbackProgressSink forwarded illegal backward stage OpeningProcess after CreatingRemoteThread: {progress_stages:?}"
    );
}
