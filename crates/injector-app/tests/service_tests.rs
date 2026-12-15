#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use injector_app::command::AppCommand;
use injector_app::event::{AppEvent, LogEntry, LogLevel};
use injector_app::history::{EventHistory, InjectionRecord};
use injector_app::service::{InjectionService, PathResolver, ServiceDependencies};
use injector_app::watch::WatchConfig;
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

struct FakeEnumerator(Vec<ProcessInfo>);

impl ProcessEnumerator for FakeEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(self.0.clone())
    }

    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Elevated {
            se_debug_enabled: true,
        })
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

struct FakePeInspector {
    arch: Architecture,
    is_dll: bool,
}

impl PeInspector for FakePeInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        Ok(PeMetadata {
            path: path.to_path_buf(),
            file_size: 4096,
            architecture: self.arch,
            format: if self.arch == Architecture::X86 {
                PeFormat::Pe32
            } else {
                PeFormat::Pe32Plus
            },
            is_dll: self.is_dll,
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

struct PassThroughResolver;

impl PathResolver for PassThroughResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

struct CountingStrategy {
    calls: Arc<AtomicUsize>,
}

impl InjectionStrategy for CountingStrategy {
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
        self.calls.fetch_add(1, Ordering::SeqCst);
        sink.emit(InjectionEvent::now(
            InjectionStage::OpeningProcess,
            "opened mock process",
        ));
        sink.emit(InjectionEvent::now(
            InjectionStage::CreatingRemoteThread,
            "spawned mock thread",
        ));
        sink.emit(InjectionEvent::now(InjectionStage::Completed, "done"));
        Ok(InjectionOutcome {
            target_pid: request.target_pid(),
            dll_path: request.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::Verified {
                base_address: 0x0000_7FFA_1234_0000,
            },
            elapsed: Duration::from_millis(8),
        })
    }
}

fn make_service(dll_arch: Architecture, calls: Arc<AtomicUsize>) -> InjectionService {
    let procs = vec![
        ProcessInfo {
            pid: ProcessId::from_raw(300),
            parent_pid: None,
            name: String::from("zebra.exe"),
            executable_path: None,
            architecture: Some(Architecture::X64),
            session_id: Some(1),
            creation_time: None,
            integrity_level: None,
            accessible: true,
            injectable: true,
        },
        ProcessInfo {
            pid: ProcessId::from_raw(200),
            parent_pid: None,
            name: String::from("alpha.exe"),
            executable_path: Some(PathBuf::from(r"C:\Apps\alpha.exe")),
            architecture: Some(Architecture::X64),
            session_id: Some(1),
            creation_time: None,
            integrity_level: None,
            accessible: true,
            injectable: true,
        },
    ];

    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(FakeEnumerator(procs)),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(FakePeInspector {
            arch: dll_arch,
            is_dll: true,
        }),
        path_resolver: Box::new(PassThroughResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(CountingStrategy { calls })],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

#[test]
fn refresh_processes_sorts_alphabetically_and_queries_privileges() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = make_service(Architecture::X64, calls);
    let mut events = Vec::new();

    assert!(service.handle_command(AppCommand::QueryPrivilegeLevel, &mut |ev| events.push(ev)));
    assert!(service.handle_command(AppCommand::RefreshProcesses, &mut |ev| events.push(ev)));

    assert!(events.iter().any(|ev| matches!(
        ev,
        AppEvent::PrivilegeLevelUpdated(PrivilegeLevel::Elevated {
            se_debug_enabled: true
        })
    )));

    let names: Vec<&str> = events
        .iter()
        .find_map(|ev| match ev {
            AppEvent::ProcessesUpdated(list) => {
                Some(list.iter().map(|p| p.name.as_str()).collect())
            }
            _ => None,
        })
        .unwrap_or_default();
    assert_eq!(names, vec!["alpha.exe", "zebra.exe"]);
}

#[test]
fn inject_happy_path_updates_state_history_and_emits_outcome() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = make_service(Architecture::X64, Arc::clone(&calls));
    let mut events = Vec::new();

    let req = InjectionRequest::new(
        ProcessId::from_raw(200),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    assert!(service.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev)));

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        service.state(),
        OperationState::Succeeded {
            pid: ProcessId::from_raw(200)
        }
    );
    assert_eq!(service.history().records().len(), 1);
    assert!(
        service
            .history()
            .records()
            .front()
            .is_some_and(|r| r.succeeded)
    );
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, AppEvent::InjectionSucceeded { .. }))
    );
}

#[test]
fn inject_blocks_cross_arch_dll_before_calling_strategy() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = make_service(Architecture::X86, Arc::clone(&calls));
    let mut events = Vec::new();

    let req = InjectionRequest::new(
        ProcessId::from_raw(200),
        PathBuf::from(r"C:\Payloads\x86.dll"),
        InjectionMethod::LoadLibraryW,
    );
    assert!(service.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev)));

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(service.state(), OperationState::Failed);
    assert!(events.iter().any(|ev| matches!(
        ev,
        AppEvent::OperationFailed {
            context: "inject",
            request_id: None,
            error: DomainError::TargetDllArchMismatch { .. }
        }
    )));
    assert!(
        service
            .history()
            .records()
            .front()
            .is_some_and(|r| !r.succeeded)
    );
}

#[test]
fn history_ring_buffer_enforces_capacity_limits() {
    let mut history = EventHistory::new(2, 2);
    for idx in 0..4_u32 {
        history.push_log(LogEntry::now(LogLevel::Info, None, format!("log-{idx}")));
        history.push_record(InjectionRecord {
            timestamp: SystemTime::now(),
            target_pid: ProcessId::from_raw(idx),
            dll_path: PathBuf::from("a.dll"),
            method: InjectionMethod::LoadLibraryW,
            succeeded: true,
            summary: format!("rec-{idx}"),
        });
    }

    assert_eq!(history.logs().len(), 2);
    assert_eq!(history.records().len(), 2);
    assert_eq!(
        history.logs().front().map(|e| e.message.as_str()),
        Some("log-2")
    );
    assert_eq!(
        history.records().back().map(|r| r.summary.as_str()),
        Some("rec-3")
    );
    history.clear_logs();
    assert!(history.logs().is_empty());
}

#[test]
fn service_lists_modules_emits_history_and_clears_logs() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = make_service(Architecture::X64, calls);
    let mut events = Vec::new();

    service.handle_command(
        AppCommand::ListModules {
            request_id: 9,
            pid: ProcessId::from_raw(200),
        },
        &mut |ev| events.push(ev),
    );
    assert!(events.iter().any(|ev| matches!(
        ev,
        AppEvent::ModulesLoaded {
            request_id: 9,
            pid,
            ..
        } if *pid == ProcessId::from_raw(200)
    )));

    let req = InjectionRequest::new(
        ProcessId::from_raw(200),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    service.handle_command(AppCommand::Inject(req), &mut |ev| events.push(ev));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, AppEvent::HistoryUpdated(recs) if recs.len() == 1))
    );

    assert!(!service.history().logs().is_empty());
    service.handle_command(AppCommand::ClearLogs, &mut |_| {});
    assert!(service.history().logs().is_empty());
}

#[test]
fn service_watch_detects_matching_process_once_and_stops() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = make_service(Architecture::X64, Arc::clone(&calls));
    let mut events = Vec::new();

    let cfg = WatchConfig {
        process_name: String::from("ALPHA.EXE"),
        dll_path: PathBuf::from(r"C:\Payloads\ok.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::ZERO,
        timeout: Duration::from_secs(5),
    };
    assert!(service.handle_command(AppCommand::StartWatch(cfg), &mut |ev| events.push(ev)));
    assert!(service.is_watching());

    // First poll triggers auto-injection on matching PID 200.
    service.poll_watch(&mut |ev| events.push(ev));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(events.iter().any(|ev| matches!(
        ev,
        AppEvent::WatchTriggered { pid, .. } if *pid == ProcessId::from_raw(200)
    )));

    // Second poll while PID 200 is still alive must NOT re-inject the same PID.
    service.poll_watch(&mut |ev| events.push(ev));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    assert!(service.handle_command(AppCommand::StopWatch, &mut |ev| events.push(ev)));
    assert!(!service.is_watching());
}
