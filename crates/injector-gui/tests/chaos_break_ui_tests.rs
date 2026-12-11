#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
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
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{
    Architecture, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;
use injector_gui::actions::register_keybindings;
use injector_gui::app_state::AppState;
use injector_gui::views::workspace::CondorWorkspace;

struct DynamicEnumerator {
    snapshots: Arc<Mutex<Vec<Vec<ProcessInfo>>>>,
    cursor: Arc<AtomicUsize>,
}

impl ProcessEnumerator for DynamicEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        let idx = self.cursor.fetch_add(1, Ordering::SeqCst);
        let guard = self.snapshots.lock().map_err(|_| DomainError::OsError {
            operation: "lock",
            code: 0,
            message: String::from("poisoned"),
        })?;
        Ok(guard
            .get(idx)
            .or_else(|| guard.last())
            .cloned()
            .unwrap_or_default())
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

enum InspectorBehavior {
    Ok { is_dll: bool },
    Fail,
}

struct MockInspector(InspectorBehavior);

impl PeInspector for MockInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        match self.0 {
            InspectorBehavior::Fail => Err(DomainError::Io {
                path: path.to_path_buf(),
                message: String::from("file does not exist"),
            }),
            InspectorBehavior::Ok { is_dll } => Ok(PeMetadata {
                path: path.to_path_buf(),
                file_size: 4096,
                architecture: Architecture::host(),
                format: PeFormat::Pe32Plus,
                is_dll,
                is_dotnet: false,
                is_dotnet_il_only: false,
                subsystem: PeSubsystem::WindowsCui,
                entry_point_rva: 0x1000,
                image_size: 0x4000,
                section_count: 4,
                dependencies: Vec::new(),
                sha256: None,
            }),
        }
    }
}

struct PassResolver;

impl PathResolver for PassResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

struct FailingModuleInspector;

impl ModuleInspector for FailingModuleInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        None
    }

    fn list_modules(&self, pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        Err(DomainError::AccessDenied {
            pid,
            operation: "OpenProcess(list_modules)",
        })
    }
}

struct CountingEjector {
    calls: Arc<AtomicUsize>,
}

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
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(EjectOutcome {
            target_pid: pid,
            base_address,
            module_name: module_name.to_owned(),
            unloaded: true,
            elapsed: Duration::from_millis(1),
        })
    }
}

struct DummyStrategy;

impl InjectionStrategy for DummyStrategy {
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
        _sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        Ok(InjectionOutcome {
            target_pid: request.target_pid(),
            dll_path: request.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::Verified {
                base_address: 0x7FFA_1000_0000,
            },
            elapsed: Duration::from_millis(1),
        })
    }
}

fn proc_entry(pid: u32, name: &str, creation_time: Option<u64>) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: String::from(name),
        executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        architecture: Some(Architecture::host()),
        session_id: Some(1),
        creation_time,
        integrity_level: None,
        accessible: true,
        injectable: true,
    }
}

fn build_service(
    snapshots: Vec<Vec<ProcessInfo>>,
    inspector: InspectorBehavior,
    eject_calls: Arc<AtomicUsize>,
) -> InjectionService {
    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(DynamicEnumerator {
            snapshots: Arc::new(Mutex::new(snapshots)),
            cursor: Arc::new(AtomicUsize::new(0)),
        }),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(MockInspector(inspector)),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(FailingModuleInspector),
        module_ejector: Box::new(CountingEjector { calls: eject_calls }),
        strategies: vec![Box::new(DummyStrategy)],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::host(),
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

async fn setup_workspace(
    cx: &mut TestAppContext,
    snapshots: Vec<Vec<ProcessInfo>>,
    inspector: InspectorBehavior,
    eject_calls: Arc<AtomicUsize>,
) -> Option<(AnyWindowHandle, Entity<AppState>)> {
    let service = build_service(snapshots, inspector, eject_calls);
    let open_task = cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings(cx);
        let state = cx.new(|cx| AppState::with_executor_service(service, cx));
        gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
            cx.new(|cx| CondorWorkspace::new(state, window, cx))
        })
    });
    let (window, workspace) = open_task.await.ok()?;
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("process-row-100").is_some()
    })
    .await;
    let app_state = cx.read(|cx| workspace.read(cx).state().clone());
    Some((window, app_state))
}

#[gpui_kit::test]
async fn break_ui_can_inject_must_not_return_ready_for_uninspected_or_failed_dll_paths(
    cx: &mut TestAppContext,
) {
    let Some((window, app_state)) = setup_workspace(
        cx,
        vec![vec![proc_entry(100, "target.exe", Some(100))]],
        InspectorBehavior::Fail,
        Arc::new(AtomicUsize::new(0)),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("process-row-100", cx);
        app_state.update(cx, |s, cx| {
            s.update_dll_path_draft(String::from(r"C:\Windows\notepad.exe"), cx);
        });
    });
    assert!(
        !cx.read(|cx| app_state.read(cx).can_inject()),
        "UI enabled Inject button for uninspected non-DLL draft 'notepad.exe'"
    );

    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\NonExistent\ghost.dll"), cx);
        });
    });
    cx.executor().run_until_parked();
    assert!(
        !cx.read(|cx| app_state.read(cx).can_inject()),
        "UI enabled Inject button even after InspectDll FAILED on nonexistent file"
    );
}

#[gpui_kit::test]
async fn break_ui_must_not_resurrect_exited_target_on_pid_reuse(cx: &mut TestAppContext) {
    let snapshots = vec![
        vec![proc_entry(100, "game.exe", Some(100))],
        vec![],
        vec![proc_entry(100, "totally_different_cmd.exe", Some(999))],
    ];
    let Some((window, app_state)) = setup_workspace(
        cx,
        snapshots,
        InspectorBehavior::Ok { is_dll: true },
        Arc::new(AtomicUsize::new(0)),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("process-row-100", cx);
        window.click("refresh-btn", cx);
    });
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("target-exited-banner").is_some()
    })
    .await;

    // Refresh again: PID 100 was recycled for a completely different executable & creation_time!
    let _ = cx.update_window(window, |_, window, cx| window.click("refresh-btn", cx));
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("process-row-100").is_some()
    })
    .await;

    let still_exited = cx.read(|cx| app_state.read(cx).selected_target_exited());
    assert!(
        still_exited,
        "UI silently resurrected Exited(100) into Active(100) for recycled PID belonging to totally_different_cmd.exe"
    );
}

#[gpui_kit::test]
async fn break_ui_list_modules_failure_must_surface_error_not_show_zero_modules(
    cx: &mut TestAppContext,
) {
    let Some((window, app_state)) = setup_workspace(
        cx,
        vec![vec![proc_entry(100, "locked_mods.exe", Some(100))]],
        InspectorBehavior::Ok { is_dll: true },
        Arc::new(AtomicUsize::new(0)),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("process-row-100", cx);
    });
    cx.executor().run_until_parked();

    let has_err = cx.read(|cx| app_state.read(cx).last_error().is_some());
    assert!(
        has_err,
        "UI swallowed list_modules AccessDenied error and displayed 0 loaded modules"
    );
}

#[gpui_kit::test]
async fn break_ui_must_block_eject_on_exited_target_and_block_non_dll_watch(
    cx: &mut TestAppContext,
) {
    let eject_calls = Arc::new(AtomicUsize::new(0));
    let snapshots = vec![vec![proc_entry(100, "target.exe", Some(100))], vec![]];
    let Some((window, app_state)) = setup_workspace(
        cx,
        snapshots,
        InspectorBehavior::Ok { is_dll: false },
        Arc::clone(&eject_calls),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("process-row-100", cx);
        window.click("refresh-btn", cx);
    });
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("target-exited-banner").is_some()
    })
    .await;

    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, |s, cx| {
            s.eject_module(0x7FF8_2000_0000, String::from("mod.dll"), cx);
            s.set_dll_path(PathBuf::from(r"C:\Windows\notepad.exe"), cx);
            s.set_watch_name_draft(String::from("target.exe"), cx);
        });
    });
    cx.executor().run_until_parked();

    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, AppState::toggle_watch);
    });
    cx.executor().run_until_parked();

    assert_eq!(
        eject_calls.load(Ordering::SeqCst),
        0,
        "UI dispatched EjectModule for an already-exited target process"
    );
    let watching = cx.read(|cx| app_state.read(cx).active_watch_target().is_some());
    assert!(
        !watching,
        "UI started Watch & Auto-Inject with a binary inspected as NOT A DLL (notepad.exe)"
    );
}
