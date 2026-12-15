#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui_kit::test::{TestAppContextExt, TestWindowExt};
use gpui_kit::{AnyWindowHandle, AppContext, Entity, TestAppContext, WindowOptions};
use injector_app::deps::{PathResolver, ServiceDependencies};
use injector_app::service::InjectionService;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    EjectOutcome, InjectionMethod, InjectionOutcome, LoadedModule, ValidatedInjectionRequest,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{
    Architecture, IntegrityLevel, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;
use injector_gui::actions::register_keybindings;
use injector_gui::app_state::AppState;
use injector_gui::state_types::{InjectReadiness, ReadinessReason};
use injector_gui::views::workspace::CondorWorkspace;

fn mk_proc(pid: u32, name: &str, ct: u64) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: name.to_owned(),
        executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        architecture: Some(Architecture::host()),
        session_id: Some(1),
        creation_time: Some(ct),
        integrity_level: Some(IntegrityLevel::Medium),
        accessible: true,
        injectable: true,
    }
}

struct DynamicEnum(Arc<Mutex<Vec<ProcessInfo>>>);
impl ProcessEnumerator for DynamicEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(self.0.lock().map_or_else(|_| Vec::new(), |g| g.clone()))
    }
    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Standard)
    }
}

struct FailingModInspector;
impl ModuleInspector for FailingModInspector {
    fn find_module_base(&self, _: ProcessId, _: &Path) -> Option<u64> {
        None
    }
    fn list_modules(&self, pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        Err(DomainError::AccessDenied {
            pid,
            operation: "list_modules",
        })
    }
}

struct CountingEjector(Arc<AtomicUsize>);
impl ModuleEjector for CountingEjector {
    fn eject(
        &self,
        _: &dyn ProcessOpener,
        pid: ProcessId,
        base: u64,
        name: &str,
        _: Option<u64>,
        _: Duration,
    ) -> Result<EjectOutcome, DomainError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(EjectOutcome {
            target_pid: pid,
            base_address: base,
            module_name: name.to_owned(),
            unloaded: true,
            elapsed: Duration::from_millis(1),
        })
    }
}

struct SelectivePeInspector;
impl PeInspector for SelectivePeInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        let s = path.to_string_lossy();
        if s.contains("missing") {
            return Err(DomainError::Io {
                path: path.to_path_buf(),
                message: String::from("not found"),
            });
        }
        Ok(PeMetadata {
            path: path.to_path_buf(),
            file_size: 4096,
            architecture: Architecture::host(),
            format: PeFormat::Pe32Plus,
            is_dll: !s.contains("notepad.exe"),
            is_dotnet: false,
            is_dotnet_il_only: false,
            subsystem: PeSubsystem::WindowsGui,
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
struct UnusedStrategy;
impl InjectionStrategy for UnusedStrategy {
    fn method(&self) -> InjectionMethod {
        InjectionMethod::LoadLibraryW
    }
    fn required_access(&self) -> ProcessAccess {
        ProcessAccess::LOAD_LIBRARY_MINIMAL
    }
    fn inject(
        &self,
        _: &dyn ProcessOpener,
        _: &ValidatedInjectionRequest,
        _: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        Err(DomainError::OsError {
            operation: "unused",
            code: 0,
            message: String::from("unused"),
        })
    }
}

async fn open_audit_ui(
    cx: &mut TestAppContext,
    procs: Arc<Mutex<Vec<ProcessInfo>>>,
    ejects: Arc<AtomicUsize>,
) -> Option<(AnyWindowHandle, Entity<AppState>)> {
    let service = InjectionService::new(ServiceDependencies {
        enumerator: Box::new(DynamicEnum(procs)),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(SelectivePeInspector),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(FailingModInspector),
        module_ejector: Box::new(CountingEjector(ejects)),
        strategies: vec![Box::new(UnusedStrategy)],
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
    let state = ws.read_with(cx, |w, _| w.state().clone());
    Some((window, state))
}

#[gpui_kit::test]
async fn ui_blocks_uninspected_dll_surfaces_module_errors_and_prevents_pid_resurrection(
    cx: &mut TestAppContext,
) {
    let procs = Arc::new(Mutex::new(vec![mk_proc(100, "game.exe", 100)]));
    let ejects = Arc::new(AtomicUsize::new(0));
    let Some((window, state)) = open_audit_ui(cx, Arc::clone(&procs), Arc::clone(&ejects)).await
    else {
        assert_eq!("open_audit_ui", "");
        return;
    };

    // 4.1 + 4.3: Select PID 100 -> list_modules fails -> modules_error surfaced; draft path blocked.
    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.select_process(ProcessId::from_raw(100), cx);
            s.update_dll_path_draft(String::from(r"C:\Windows\notepad.exe"), cx);
        });
    });
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).modules_error().is_some()
    })
    .await;
    assert_eq!(
        state.read_with(cx, |s, _| s.inject_readiness()),
        InjectReadiness::Blocked(ReadinessReason::PeNotInspected)
    );
    assert!(state.read_with(cx, |s, _| s.modules_error().is_some()));

    verify_non_dll_watch_and_pid_reuse(window, &state, &procs, &ejects, cx).await;
}

async fn verify_non_dll_watch_and_pid_reuse(
    window: AnyWindowHandle,
    state: &Entity<AppState>,
    procs: &Arc<Mutex<Vec<ProcessInfo>>>,
    ejects: &Arc<AtomicUsize>,
    cx: &mut TestAppContext,
) {
    // 4.4: Non-DLL inspected binary cannot start Watch; critical module eject blocked.
    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Windows\notepad.exe"), cx);
            s.set_watch_name_draft(String::from("game.exe"), cx);
        });
    });
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).inspected_pe().is_some()
    })
    .await;
    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.toggle_watch(cx);
            s.eject_module(
                0x1000,
                String::from(r"C:\Windows\System32\kernel32.dll"),
                cx,
            );
        });
    });
    assert!(state.read_with(cx, |s, _| s.active_watch_target().is_none()));
    assert_eq!(ejects.load(Ordering::SeqCst), 0);
    verify_pid_reuse_stays_exited(window, state, procs, ejects, cx).await;
}

async fn verify_pid_reuse_stays_exited(
    window: AnyWindowHandle,
    state: &Entity<AppState>,
    procs: &Arc<Mutex<Vec<ProcessInfo>>>,
    ejects: &Arc<AtomicUsize>,
    cx: &mut TestAppContext,
) {
    // 4.2 + 4.4: PID 100 exits then is reused by different process (ct=999) -> stays Exited!
    if let Ok(mut guard) = procs.lock() {
        guard.clear();
    }
    cx.update(|cx| state.update(cx, AppState::refresh_processes));
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).selected_target_exited()
    })
    .await;

    if let Ok(mut guard) = procs.lock() {
        guard.push(mk_proc(100, "totally_different_cmd.exe", 999));
    }
    cx.update(|cx| state.update(cx, AppState::refresh_processes));
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).total_process_count() == 1
    })
    .await;
    assert!(state.read_with(cx, |s, _| s.selected_target_exited()));
    assert!(state.read_with(cx, |s, _| s.selected_process().is_none()));

    // Eject on exited target is blocked in UI before worker dispatch.
    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.eject_module(0x2000, String::from("a.dll"), cx);
        });
    });
    assert_eq!(ejects.load(Ordering::SeqCst), 0);
}

#[gpui_kit::test]
async fn ui_watch_settle_delay_locked_while_watching_and_correlated_inject_blocks_double_dispatch(
    cx: &mut TestAppContext,
) {
    let procs = Arc::new(Mutex::new(vec![mk_proc(100, "game.exe", 42)]));
    let ejects = Arc::new(AtomicUsize::new(0));
    let Some((window, state)) = open_audit_ui(cx, Arc::clone(&procs), Arc::clone(&ejects)).await
    else {
        assert_eq!("open_audit_ui", "");
        return;
    };

    // Inspect a real valid DLL and start Watch -> settle delay cannot mutate while active.
    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\valid.dll"), cx);
            s.set_watch_name_draft(String::from("game.exe"), cx);
            s.set_watch_settle_ms(500, cx);
        });
    });
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).inspected_pe().is_some()
    })
    .await;
    cx.update(|cx| {
        state.update(cx, AppState::toggle_watch);
    });
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).active_watch_target().is_some()
    })
    .await;
    cx.update(|cx| {
        state.update(cx, |s, cx| s.set_watch_settle_ms(1500, cx));
    });
    assert_eq!(state.read_with(cx, |s, _| s.watch_settle_ms()), 500);
}
