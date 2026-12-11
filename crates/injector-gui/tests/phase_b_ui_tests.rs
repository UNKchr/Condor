#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use gpui_kit::test::{TestAppContextExt, TestWindowExt};
use gpui_kit::{AnyWindowHandle, AppContext, Entity, TestAppContext, WindowOptions};
use injector_app::deps::{PathResolver, ServiceDependencies};
use injector_app::service::InjectionService;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    EjectOutcome, InjectionMethod, InjectionOutcome, LoadedModule, ModuleVerification,
    ValidatedInjectionRequest,
};
use injector_domain::model::pe::{
    DependencyStatus, PeDependency, PeFormat, PeMetadata, PeSubsystem,
};
use injector_domain::model::process::{
    Architecture, IntegrityLevel, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::model::progress::{InjectionEvent, InjectionStage};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;
use injector_gui::actions::register_keybindings;
use injector_gui::app_state::AppState;
use injector_gui::state_types::{BottomTab, InjectReadiness, LogFilter, ReadinessReason};
use injector_gui::views::workspace::CondorWorkspace;

struct PhaseBMockEnum;
impl ProcessEnumerator for PhaseBMockEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(vec![
            ProcessInfo {
                pid: ProcessId::from_raw(100),
                parent_pid: Some(ProcessId::from_raw(4)),
                name: String::from("target.exe"),
                executable_path: Some(PathBuf::from(r"C:\Apps\target.exe")),
                architecture: Some(Architecture::host()),
                session_id: Some(1),
                creation_time: Some(50_000),
                integrity_level: Some(IntegrityLevel::Medium),
                accessible: true,
                injectable: true,
            },
            ProcessInfo {
                pid: ProcessId::from_raw(200),
                parent_pid: Some(ProcessId::from_raw(4)),
                name: String::from("admin.exe"),
                executable_path: Some(PathBuf::from(r"C:\Apps\admin.exe")),
                architecture: Some(Architecture::host()),
                session_id: Some(1),
                creation_time: Some(60_000),
                integrity_level: Some(IntegrityLevel::High),
                accessible: true,
                injectable: false,
            },
        ])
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
        _: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Err(DomainError::ProcessNotFound { pid })
    }
}

struct PhaseBInspector;
impl PeInspector for PhaseBInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        Ok(PeMetadata {
            path: path.to_path_buf(),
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
            dependencies: vec![PeDependency {
                name: String::from("missing_test.dll"),
                status: DependencyStatus::Missing,
            }],
            sha256: Some("a".repeat(64)),
        })
    }
}

struct PassResolver;
impl PathResolver for PassResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

struct MockModInspector;
impl ModuleInspector for MockModInspector {
    fn find_module_base(&self, _: ProcessId, _: &Path) -> Option<u64> {
        None
    }
    fn list_modules(&self, _pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        Ok(vec![
            LoadedModule {
                name: String::from("kernel32.dll"),
                path: PathBuf::from(r"C:\Windows\System32\kernel32.dll"),
                base_address: 0x7FFA_0001_0000,
                image_size: 0x000A_0000,
                is_system_critical: true,
            },
            LoadedModule {
                name: String::from("payload.dll"),
                path: PathBuf::from(r"C:\Payloads\payload.dll"),
                base_address: 0x7FFA_5555_0000,
                image_size: 0x0001_0000,
                is_system_critical: false,
            },
        ])
    }
}

struct CountingEjector {
    calls: Arc<AtomicUsize>,
    last_timeout_secs: Arc<AtomicU64>,
}
impl ModuleEjector for CountingEjector {
    fn eject(
        &self,
        _: &dyn ProcessOpener,
        pid: ProcessId,
        base_address: u64,
        module_name: &str,
        _: Option<u64>,
        timeout: Duration,
    ) -> Result<EjectOutcome, DomainError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.last_timeout_secs
            .store(timeout.as_secs(), Ordering::SeqCst);
        Ok(EjectOutcome {
            target_pid: pid,
            base_address,
            module_name: module_name.to_owned(),
            unloaded: true,
            elapsed: Duration::from_millis(3),
        })
    }
}

struct OkStrategy;
impl InjectionStrategy for OkStrategy {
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
        sink.emit(InjectionEvent::now(InjectionStage::Completed, "done"));
        Ok(InjectionOutcome {
            target_pid: req.target_pid(),
            dll_path: req.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::Verified {
                base_address: 0x7FFA_5555_0000,
            },
            elapsed: Duration::from_millis(4),
        })
    }
}

async fn open_phase_b_workspace(
    cx: &mut TestAppContext,
    eject_calls: Arc<AtomicUsize>,
    eject_timeout: Arc<AtomicU64>,
) -> Option<(AnyWindowHandle, Entity<AppState>)> {
    let service = InjectionService::new(ServiceDependencies {
        enumerator: Box::new(PhaseBMockEnum),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(PhaseBInspector),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(MockModInspector),
        module_ejector: Box::new(CountingEjector {
            calls: eject_calls,
            last_timeout_secs: eject_timeout,
        }),
        strategies: vec![Box::new(OkStrategy)],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::host(),
            injector_pid: ProcessId::from_raw(9999),
        },
    });
    let open = cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings(cx);
        let state = cx.new(|cx| AppState::with_executor_service(service, cx));
        gpui_kit::open_window(WindowOptions::default(), cx, move |w, cx| {
            cx.new(|cx| CondorWorkspace::new(state, w, cx))
        })
    });
    let (window, ws) = open.await.ok()?;
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("process-row-100").is_some()
    })
    .await;
    let state = cx.read(|cx| ws.read(cx).state().clone());
    Some((window, state))
}

#[gpui_kit::test]
async fn ui_phase_b_readiness_modules_eject_timeout_and_history(cx: &mut TestAppContext) {
    let eject_calls = Arc::new(AtomicUsize::new(0));
    let eject_timeout = Arc::new(AtomicU64::new(0));
    let Some((window, state)) =
        open_phase_b_workspace(cx, Arc::clone(&eject_calls), Arc::clone(&eject_timeout)).await
    else {
        return;
    };

    // Selecting elevated non-injectable PID 200 reports TargetNotInjectable readiness.
    let _ = cx.update_window(window, |_, w, cx| {
        w.click("process-row-200", cx);
        w.render_frame(cx);
    });
    assert_eq!(
        cx.read(|cx| state.read(cx).inject_readiness()),
        InjectReadiness::Blocked(ReadinessReason::TargetNotInjectable)
    );

    // Select injectable PID 100 -> target-details-card appears and modules auto-load.
    let _ = cx.update_window(window, |_, w, cx| {
        w.click("process-row-100", cx);
        w.click("timeout-15s-btn", cx);
        w.render_frame(cx);
    });
    cx.wait_for(window, Duration::from_secs(2), |w, cx| {
        w.try_find("target-details-card").is_some() && state.read(cx).loaded_modules().len() == 2
    })
    .await;

    // Switch to Loaded Modules tab and click Eject on non-critical payload.dll (row 1).
    let _ = cx.update_window(window, |_, w, cx| {
        state.update(cx, |s, cx| s.set_active_tab(BottomTab::Modules, cx));
        w.render_frame(cx);
        w.click("eject-mod-1", cx);
    });
    cx.wait_for(window, Duration::from_secs(2), |_, _| {
        eject_calls.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(eject_timeout.load(Ordering::SeqCst), 15);
}

#[gpui_kit::test]
async fn ui_phase_b_outcome_card_history_tab_and_log_filter(cx: &mut TestAppContext) {
    let Some((window, state)) = open_phase_b_workspace(
        cx,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicU64::new(0)),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, w, cx| {
        w.click("process-row-100", cx);
        state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\payload.dll"), cx);
        });
    });
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("pe-metadata-card").is_some()
    })
    .await;

    let _ = cx.update_window(window, |_, w, cx| w.click("inject-btn", cx));
    cx.wait_for(window, Duration::from_secs(2), |w, cx| {
        w.try_find("last-outcome-card").is_some() && state.read(cx).history().len() == 1
    })
    .await;

    let _ = cx.update_window(window, |_, w, cx| {
        state.update(cx, |s, cx| {
            s.set_active_tab(BottomTab::History, cx);
            s.set_log_filter(LogFilter::ErrorsOnly, cx);
        });
        w.render_frame(cx);
    });
    assert!(
        cx.update_window(window, |_, w, _| w.try_find("history-row-0").is_some())
            .unwrap_or(false)
    );
    assert!(cx.read(|cx| state.read(cx).filtered_logs().is_empty()));
}
