#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use injector_app::command::AppCommand;
use injector_app::deps::{PathResolver, ServiceDependencies};
use injector_app::event::AppEvent;
use injector_app::service::InjectionService;
use injector_app::watch::{WatchConfig, WatchSession};
use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    EjectOutcome, InjectionMethod, InjectionOutcome, InjectionRequest, ModuleVerification,
    ValidatedInjectionRequest,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{
    Architecture, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::model::progress::{InjectionEvent, InjectionStage, OperationState};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{
    ModuleEjector, NoopModuleEjector, NoopModuleInspector,
};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;

struct CountingEnum {
    procs: Result<Vec<ProcessInfo>, DomainError>,
    find_calls: Arc<AtomicUsize>,
}

impl ProcessEnumerator for CountingEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        self.procs.clone()
    }
    fn find_by_pid(&self, pid: ProcessId) -> Result<Option<ProcessInfo>, DomainError> {
        self.find_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.procs.clone()?.into_iter().find(|p| p.pid == pid))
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

struct CountingPe {
    calls: Arc<AtomicUsize>,
    fail_missing: bool,
}

impl PeInspector for CountingPe {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_missing && path.to_string_lossy().contains("missing") {
            return Err(DomainError::Io {
                path: path.to_path_buf(),
                message: String::from("not found"),
            });
        }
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

struct CountingEjector(Arc<AtomicUsize>);
impl ModuleEjector for CountingEjector {
    fn eject(
        &self,
        _opener: &dyn ProcessOpener,
        pid: ProcessId,
        base_address: u64,
        module_name: &str,
        _expected_creation_time: Option<u64>,
        _timeout: Duration,
    ) -> Result<EjectOutcome, DomainError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(EjectOutcome {
            target_pid: pid,
            base_address,
            module_name: module_name.to_owned(),
            unloaded: true,
            elapsed: Duration::from_millis(1),
        })
    }
}

struct SingleStageStrategy(InjectionStage);
impl InjectionStrategy for SingleStageStrategy {
    fn method(&self) -> InjectionMethod {
        InjectionMethod::LoadLibraryW
    }
    fn required_access(&self) -> ProcessAccess {
        ProcessAccess::LOAD_LIBRARY_MINIMAL
    }
    fn inject(
        &self,
        _opener: &dyn ProcessOpener,
        req: &ValidatedInjectionRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        sink.emit(InjectionEvent::now(self.0, "single-stage"));
        Ok(InjectionOutcome {
            target_pid: req.target_pid(),
            dll_path: req.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::Verified {
                base_address: 0x7FFA_1000_0000,
            },
            elapsed: Duration::from_millis(1),
        })
    }
}

fn proc_info(pid: u32, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: String::from(name),
        executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        architecture: Some(Architecture::X64),
        session_id: Some(1),
        creation_time: Some(100),
        integrity_level: None,
        accessible: true,
        injectable: true,
    }
}

fn build_service(
    procs: Result<Vec<ProcessInfo>, DomainError>,
    find_calls: Arc<AtomicUsize>,
    pe_calls: Arc<AtomicUsize>,
    ejector: Box<dyn ModuleEjector>,
    strategies: Vec<Box<dyn InjectionStrategy>>,
) -> InjectionService {
    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(CountingEnum { procs, find_calls }),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(CountingPe {
            calls: pe_calls,
            fail_missing: true,
        }),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: ejector,
        strategies,
        validation_ctx: ValidationContext {
            injector_arch: Architecture::X64,
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

fn watch_cfg(name: &str) -> WatchConfig {
    WatchConfig {
        process_name: String::from(name),
        dll_path: PathBuf::from(r"C:\Payloads\ok.dll"),
        method: InjectionMethod::LoadLibraryW,
        settle_delay: Duration::ZERO,
        timeout: Duration::from_secs(5),
    }
}

#[test]
fn extreme_pipeline_must_not_mark_succeeded_injection_as_failed_on_partial_stage_emit() {
    for stage in [
        InjectionStage::Completed,
        InjectionStage::Validating,
        InjectionStage::OpeningProcess,
    ] {
        let mut svc = build_service(
            Ok(vec![proc_info(500, "target.exe")]),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Box::new(NoopModuleEjector),
            vec![Box::new(SingleStageStrategy(stage))],
        );
        let req = InjectionRequest::new(
            ProcessId::from_raw(500),
            PathBuf::from(r"C:\Payloads\ok.dll"),
            InjectionMethod::LoadLibraryW,
        );
        svc.handle_command(AppCommand::Inject(req), &mut |_| {});

        assert_eq!(
            svc.state(),
            OperationState::Succeeded {
                pid: ProcessId::from_raw(500)
            },
            "InjectionService marked an Ok(InjectionOutcome) strategy as {:?} because it emitted \
             only stage {stage:?} (history: {:?})",
            svc.state(),
            svc.history().records()
        );
    }
}

#[test]
fn extreme_eject_command_must_block_self_pid_and_invalid_inputs_before_os_lookup() {
    let find_calls = Arc::new(AtomicUsize::new(0));
    let eject_calls = Arc::new(AtomicUsize::new(0));
    let self_pid = ProcessId::from_raw(9999);

    let mut svc = build_service(
        Ok(vec![proc_info(9999, "condor.exe")]),
        Arc::clone(&find_calls),
        Arc::new(AtomicUsize::new(0)),
        Box::new(CountingEjector(Arc::clone(&eject_calls))),
        Vec::new(),
    );

    svc.handle_command(
        AppCommand::EjectModule {
            pid: self_pid,
            base_address: 0x7FF8_2000_0000,
            module_name: String::from("plugin.dll"),
            timeout: Duration::from_secs(5),
        },
        &mut |_| {},
    );
    svc.handle_command(
        AppCommand::EjectModule {
            pid: ProcessId::from_raw(0),
            base_address: 0,
            module_name: String::from("kernel32.dll"),
            timeout: Duration::ZERO,
        },
        &mut |_| {},
    );

    assert_eq!(
        eject_calls.load(Ordering::SeqCst),
        0,
        "InjectionService dispatched EjectModule against validation_ctx.injector_pid (self-ejection!)"
    );
    assert_eq!(
        find_calls.load(Ordering::SeqCst),
        0,
        "InjectionService queried OS enumerator before rejecting PID 0 / self-PID / bad EjectModule inputs"
    );
}

#[test]
fn extreme_watch_session_must_reject_bare_dot_exe_and_path_separators_in_process_name() {
    for hostile in [
        ".exe",
        "  .EXE  ",
        r"C:\Windows\notepad.exe",
        "bad\0name.exe",
    ] {
        let res = WatchSession::try_start(watch_cfg(hostile));
        assert!(
            res.is_err(),
            "WatchSession::try_start accepted hostile process_name '{hostile:?}': {res:?}"
        );
    }
}

#[test]
fn extreme_watch_poll_must_not_trigger_self_injection_on_injector_pid() {
    let self_pid = ProcessId::from_raw(9999);
    let mut svc = build_service(
        Ok(vec![proc_info(9999, "condor.exe")]),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Box::new(NoopModuleEjector),
        Vec::new(),
    );
    svc.handle_command(AppCommand::StartWatch(watch_cfg("condor.exe")), &mut |_| {});

    let mut events = Vec::new();
    svc.poll_watch(&mut |ev| events.push(ev));
    assert!(
        !events
            .iter()
            .any(|ev| matches!(ev, AppEvent::WatchTriggered { pid, .. } if *pid == self_pid)),
        "Watch triggered auto-injection on injector's own PID {self_pid}: {events:?}"
    );
}

#[test]
fn extreme_watch_poll_must_not_swallow_enumerator_errors_silently() {
    let mut svc = build_service(
        Err(DomainError::OsError {
            operation: "CreateToolhelp32Snapshot",
            code: 5,
            message: String::from("snapshot failed"),
        }),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Box::new(NoopModuleEjector),
        Vec::new(),
    );
    svc.handle_command(AppCommand::StartWatch(watch_cfg("target.exe")), &mut |_| {});

    let mut events = Vec::new();
    svc.poll_watch(&mut |ev| events.push(ev));
    assert!(
        !events.is_empty(),
        "poll_watch silently swallowed ProcessEnumerator::list_processes OsError with zero logs/events"
    );
}

#[test]
fn extreme_missing_strategy_must_fail_before_inspecting_pe_on_disk() {
    let pe_calls = Arc::new(AtomicUsize::new(0));
    let mut svc = build_service(
        Ok(vec![proc_info(500, "target.exe")]),
        Arc::new(AtomicUsize::new(0)),
        Arc::clone(&pe_calls),
        Box::new(NoopModuleEjector),
        Vec::new(),
    );
    let req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\valid.dll"),
        InjectionMethod::LoadLibraryW,
    );
    svc.handle_command(AppCommand::Inject(req), &mut |_| {});
    assert_eq!(
        pe_calls.load(Ordering::SeqCst),
        0,
        "run_injection_pipeline hashed/inspected PE on disk even though no strategy was registered"
    );
}

#[test]
fn extreme_non_injection_errors_must_not_tag_injection_stage_failed() {
    let mut svc = build_service(
        Ok(Vec::new()),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Box::new(NoopModuleEjector),
        Vec::new(),
    );
    let mut events = Vec::new();
    svc.handle_command(
        AppCommand::ListModules {
            request_id: 1,
            pid: ProcessId::from_raw(0),
        },
        &mut |ev| events.push(ev),
    );
    let mislabeled = events
        .iter()
        .any(|ev| matches!(ev, AppEvent::Log(e) if e.stage == Some(InjectionStage::Failed)));
    assert!(
        !mislabeled,
        "Non-injection ListModules error was mislabeled with stage=Some(InjectionStage::Failed): {events:?}"
    );
}

#[test]
fn extreme_watch_bare_dot_exe_matches_empty_process_name() {
    if let Ok(mut session) = WatchSession::try_start(watch_cfg(".exe")) {
        let matched = session.poll(&[proc_info(777, "")], Instant::now());
        assert!(
            matched.is_none(),
            "WatchSession('.exe') normalized to '' and triggered on empty-named process PID 777: {matched:?}"
        );
    }
}

#[test]
fn extreme_inspect_dll_failure_must_not_overwrite_succeeded_workflow_state() {
    let mut svc = build_service(
        Ok(vec![proc_info(500, "target.exe")]),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Box::new(NoopModuleEjector),
        vec![Box::new(SingleStageStrategy(
            InjectionStage::CreatingRemoteThread,
        ))],
    );
    let req = InjectionRequest::new(
        ProcessId::from_raw(500),
        PathBuf::from(r"C:\Payloads\ok.dll"),
        InjectionMethod::LoadLibraryW,
    );
    svc.handle_command(AppCommand::Inject(req), &mut |_| {});
    assert_eq!(
        svc.state(),
        OperationState::Succeeded {
            pid: ProcessId::from_raw(500)
        }
    );

    svc.handle_command(
        AppCommand::InspectDll {
            request_id: 2,
            path: PathBuf::from(r"C:\Payloads\missing_preview.dll"),
        },
        &mut |_| {},
    );
    assert_eq!(
        svc.state(),
        OperationState::Succeeded {
            pid: ProcessId::from_raw(500)
        },
        "Failed read-only InspectDll preview overwrote prior OperationState::Succeeded into {:?}",
        svc.state()
    );
}
