#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use gpui_kit::test::{TestAppContextExt, TestWindowExt};
use gpui_kit::{AnyWindowHandle, AppContext, Entity, TestAppContext, WindowOptions};
use injector_app::deps::{PathResolver, ServiceDependencies};
use injector_app::service::InjectionService;
use injector_app::worker::AppWorkerHandle;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    EjectOutcome, InjectionMethod, InjectionOutcome, LoadedModule, ModuleVerification,
    ValidatedInjectionRequest,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{
    Architecture, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::model::progress::{InjectionEvent, InjectionStage};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector, NoopModuleEjector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;
use injector_gui::actions::register_keybindings;
use injector_gui::app_state::AppState;
use injector_gui::state_types::{BottomTab, InjectReadiness, ReadinessReason, format_display_path};
use injector_gui::views::workspace::CondorWorkspace;

struct DynamicEnum {
    snapshots: Arc<Mutex<Vec<Vec<ProcessInfo>>>>,
    cursor: Arc<AtomicUsize>,
    release_gate: Option<Arc<AtomicBool>>,
}

impl ProcessEnumerator for DynamicEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        let idx = self.cursor.fetch_add(1, Ordering::SeqCst);
        if idx == 1
            && let Some(gate) = &self.release_gate
        {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !gate.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
        }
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

struct PassResolver;
impl PathResolver for PassResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

struct CustomPeInspector {
    sha256: Option<String>,
}

impl PeInspector for CustomPeInspector {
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
            dependencies: Vec::new(),
            sha256: self.sha256.clone(),
        })
    }
}

struct SpyModuleInspector {
    fail: bool,
    modules: Vec<LoadedModule>,
}

impl ModuleInspector for SpyModuleInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        None
    }
    fn list_modules(&self, pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        if self.fail {
            return Err(DomainError::AccessDenied {
                pid,
                operation: "list_modules",
            });
        }
        Ok(self.modules.clone())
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

struct CountingStrategy(Arc<AtomicUsize>);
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
        req: &ValidatedInjectionRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError> {
        self.0.fetch_add(1, Ordering::SeqCst);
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

struct TestRig {
    window: AnyWindowHandle,
    state: Entity<AppState>,
    inject_calls: Arc<AtomicUsize>,
    eject_calls: Arc<AtomicUsize>,
}

fn make_deps(
    snapshots: Vec<Vec<ProcessInfo>>,
    release_gate: Option<Arc<AtomicBool>>,
    sha256: Option<String>,
    mod_inspector: SpyModuleInspector,
    inject_calls: Arc<AtomicUsize>,
    ejector: Box<dyn ModuleEjector>,
) -> ServiceDependencies {
    ServiceDependencies {
        enumerator: Box::new(DynamicEnum {
            snapshots: Arc::new(Mutex::new(snapshots)),
            cursor: Arc::new(AtomicUsize::new(0)),
            release_gate,
        }),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(CustomPeInspector { sha256 }),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(mod_inspector),
        module_ejector: ejector,
        strategies: vec![Box::new(CountingStrategy(inject_calls))],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::host(),
            injector_pid: ProcessId::from_raw(9999),
        },
    }
}

async fn open_rig(
    cx: &mut TestAppContext,
    snapshots: Vec<Vec<ProcessInfo>>,
    sha256: Option<String>,
    mod_inspector: SpyModuleInspector,
) -> Option<TestRig> {
    let inject_calls = Arc::new(AtomicUsize::new(0));
    let eject_calls = Arc::new(AtomicUsize::new(0));
    let service = InjectionService::new(make_deps(
        snapshots,
        None,
        sha256,
        mod_inspector,
        Arc::clone(&inject_calls),
        Box::new(CountingEjector(Arc::clone(&eject_calls))),
    ));
    let open = cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings(cx);
        let state = cx.new(|cx| AppState::with_executor_service(service, cx));
        gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
            cx.new(|cx| CondorWorkspace::new(state, window, cx))
        })
    });
    let (window, ws) = open.await.ok()?;
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("process-row-100").is_some()
    })
    .await;
    let state = ws.read_with(cx, |w, _| w.state().clone());
    Some(TestRig {
        window,
        state,
        inject_calls,
        eject_calls,
    })
}

async fn open_os_worker_rig(
    cx: &mut TestAppContext,
) -> Option<(
    AnyWindowHandle,
    Entity<AppState>,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
)> {
    cx.executor().allow_parking();
    let inject_calls = Arc::new(AtomicUsize::new(0));
    let release_gate = Arc::new(AtomicBool::new(false));
    let service = InjectionService::new(make_deps(
        vec![vec![proc_entry(100, "target.exe", Some(100))]],
        Some(Arc::clone(&release_gate)),
        None,
        SpyModuleInspector {
            fail: false,
            modules: Vec::new(),
        },
        Arc::clone(&inject_calls),
        Box::new(NoopModuleEjector),
    ));
    let worker = AppWorkerHandle::spawn(service).ok()?;
    let open = cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings(cx);
        let state = cx.new(|cx| AppState::new(worker, cx));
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
    Some((window, state, inject_calls, release_gate))
}

fn empty_mods() -> SpyModuleInspector {
    SpyModuleInspector {
        fail: false,
        modules: Vec::new(),
    }
}

#[test]
fn extreme_ui_format_display_path_must_not_corrupt_lowercase_unc_volume_or_device_paths() {
    let cases = [
        (r"\\?\unc\server\share\payload.dll", false),
        (
            r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\payload.dll",
            true,
        ),
        (r"\\?\GLOBALROOT\Device\HarddiskVolume1\payload.dll", true),
        (r"\\?\PIPE\condor_pipe", true),
    ];

    for (raw, must_keep_verbatim) in cases {
        let formatted = format_display_path(Path::new(raw));
        assert!(
            Path::new(&formatted).is_absolute(),
            "format_display_path corrupted absolute verbatim path '{raw}' into RELATIVE path '{formatted}'"
        );
        if must_keep_verbatim {
            assert_eq!(
                formatted, raw,
                "format_display_path stripped \\\\?\\ from non-drive path '{raw}' -> '{formatted}'"
            );
        }
    }
}

#[gpui_kit::test]
async fn extreme_ui_pe_card_must_not_panic_on_multibyte_utf8_sha256(cx: &mut TestAppContext) {
    let utf8_hash = format!("a{}", "🦀".repeat(5));
    let Some(rig) = open_rig(
        cx,
        vec![vec![proc_entry(100, "target.exe", Some(100))]],
        Some(utf8_hash),
        empty_mods(),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\utf8_hash.dll"), cx);
        });
    });
    cx.executor().run_until_parked();
    let _ = cx.update_window(rig.window, |_, window, cx| window.render_frame(cx));
    assert!(cx.read(|cx| rig.state.read(cx).inspected_pe().is_some()));
}

#[gpui_kit::test]
async fn extreme_ui_trigger_inject_ctrl_enter_must_not_inject_into_exited_recycled_pid(
    cx: &mut TestAppContext,
) {
    let snapshots = vec![
        vec![proc_entry(100, "game.exe", Some(100))],
        vec![],
        vec![proc_entry(100, "bank_password_manager.exe", Some(999))],
    ];
    let Some(rig) = open_rig(cx, snapshots, None, empty_mods()).await else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, window, cx| {
        window.click("process-row-100", cx);
        rig.state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\hook.dll"), cx);
        });
    });
    cx.executor().run_until_parked();
    let _ = cx.update_window(rig.window, |_, window, cx| window.click("refresh-btn", cx));
    cx.executor().run_until_parked();
    let _ = cx.update_window(rig.window, |_, window, cx| window.click("refresh-btn", cx));
    cx.executor().run_until_parked();

    assert!(cx.read(|cx| rig.state.read(cx).selected_target_exited()));
    assert!(!cx.read(|cx| rig.state.read(cx).can_inject()));

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state.update(cx, AppState::trigger_inject);
    });
    cx.executor().run_until_parked();

    assert_eq!(
        rig.inject_calls.load(Ordering::SeqCst),
        0,
        "CRITICAL: Ctrl+Enter (AppState::trigger_inject) bypassed inject_readiness() and \
         INJECTED into recycled PID 100 (bank_password_manager.exe) after original target exited!"
    );
}

#[gpui_kit::test]
async fn extreme_ui_trigger_inject_must_not_bypass_uninspected_dll_draft(cx: &mut TestAppContext) {
    let Some(rig) = open_rig(
        cx,
        vec![vec![proc_entry(100, "target.exe", Some(100))]],
        None,
        empty_mods(),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, window, cx| {
        window.click("process-row-100", cx);
        rig.state.update(cx, |s, cx| {
            s.update_dll_path_draft(String::from(r"C:\Payloads\uninspected.dll"), cx);
        });
    });
    cx.executor().run_until_parked();
    assert!(!cx.read(|cx| rig.state.read(cx).can_inject()));

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state.update(cx, AppState::trigger_inject);
    });
    cx.executor().run_until_parked();

    assert_eq!(
        rig.inject_calls.load(Ordering::SeqCst),
        0,
        "AppState::trigger_inject bypassed PE inspection and injected uninspected draft path!"
    );
}

#[gpui_kit::test]
async fn extreme_ui_modules_tab_must_not_load_recycled_pid_modules_for_exited_target(
    cx: &mut TestAppContext,
) {
    let snapshots = vec![
        vec![proc_entry(100, "game.exe", Some(100))],
        vec![],
        vec![proc_entry(100, "recycled_other.exe", Some(999))],
    ];
    let mods = SpyModuleInspector {
        fail: false,
        modules: vec![LoadedModule {
            name: String::from("secret_bank_module.dll"),
            path: PathBuf::from(r"C:\Bank\secret_bank_module.dll"),
            base_address: 0x7FF8_5000_0000,
            image_size: 0x10000,
            is_system_critical: false,
        }],
    };
    let Some(rig) = open_rig(cx, snapshots, None, mods).await else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, window, cx| {
        window.click("process-row-100", cx);
    });
    cx.executor().run_until_parked();
    let _ = cx.update_window(rig.window, |_, window, cx| window.click("refresh-btn", cx));
    cx.executor().run_until_parked();
    let _ = cx.update_window(rig.window, |_, window, cx| window.click("refresh-btn", cx));
    cx.executor().run_until_parked();

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state
            .update(cx, |s, cx| s.set_active_tab(BottomTab::Modules, cx));
    });
    cx.executor().run_until_parked();

    let loaded_count = cx.read(|cx| rig.state.read(cx).loaded_modules().len());
    assert_eq!(
        loaded_count, 0,
        "Switching to Modules tab on an EXITED target loaded {loaded_count} modules from recycled PID 100!"
    );
}

#[gpui_kit::test]
async fn extreme_ui_unrelated_list_modules_error_must_not_fake_pe_inspection_failed(
    cx: &mut TestAppContext,
) {
    let failing = SpyModuleInspector {
        fail: true,
        modules: Vec::new(),
    };
    let Some(rig) = open_rig(
        cx,
        vec![vec![proc_entry(100, "locked_mods.exe", Some(100))]],
        None,
        failing,
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, window, cx| {
        rig.state.update(cx, |s, cx| {
            s.update_dll_path_draft(String::from(r"C:\Payloads\never_inspected.dll"), cx);
        });
        window.click("process-row-100", cx);
    });
    cx.executor().run_until_parked();

    let readiness = cx.read(|cx| rig.state.read(cx).inject_readiness());
    assert_eq!(
        readiness,
        InjectReadiness::Blocked(ReadinessReason::PeNotInspected),
        "inject_readiness() falsely blamed PE inspection ({readiness:?}) due to ListModules error!"
    );
}

#[gpui_kit::test]
async fn extreme_ui_process_filter_must_match_unicode_case_insensitively(cx: &mut TestAppContext) {
    let Some(rig) = open_rig(
        cx,
        vec![vec![proc_entry(100, "Éxito_App.exe", Some(100))]],
        None,
        empty_mods(),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state
            .update(cx, |s, cx| s.set_filter_query(String::from("éxito"), cx));
    });
    assert_eq!(
        cx.read(|cx| rig.state.read(cx).filtered_process_count()),
        1,
        "Process search filter failed to match 'Éxito_App.exe' for lowercase query 'éxito'"
    );
}

#[gpui_kit::test]
async fn extreme_ui_eject_module_must_guard_against_spam_duplicate_dispatch(
    cx: &mut TestAppContext,
) {
    let Some(rig) = open_rig(
        cx,
        vec![vec![proc_entry(100, "target.exe", Some(100))]],
        None,
        empty_mods(),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state.update(cx, |s, cx| {
            s.select_process(ProcessId::from_raw(100), cx);
            for _ in 0..5 {
                s.eject_module(0x7FF8_2000_0000, String::from("plugin.dll"), cx);
            }
        });
    });
    cx.executor().run_until_parked();

    assert_eq!(
        rig.eject_calls.load(Ordering::SeqCst),
        1,
        "AppState::eject_module has no in-flight guard and queued {} duplicate FreeLibrary calls!",
        rig.eject_calls.load(Ordering::SeqCst)
    );
}

#[gpui_kit::test]
async fn extreme_ui_selection_without_creation_time_must_not_adopt_recycled_process(
    cx: &mut TestAppContext,
) {
    let snapshots = vec![
        vec![proc_entry(100, "elevated_service.exe", None)],
        vec![proc_entry(100, "totally_different_notepad.exe", Some(999))],
    ];
    let Some(rig) = open_rig(cx, snapshots, None, empty_mods()).await else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, window, cx| {
        window.click("process-row-100", cx);
        window.click("refresh-btn", cx);
    });
    cx.executor().run_until_parked();

    assert!(
        cx.read(|cx| rig.state.read(cx).selected_target_exited()),
        "TargetSelection with creation_time=None silently adopted recycled process \
         'totally_different_notepad.exe' (ct=Some(999)) on PID 100!"
    );
}

#[gpui_kit::test]
async fn extreme_ui_inflight_inspect_idle_event_must_not_unlock_double_injection(
    cx: &mut TestAppContext,
) {
    let Some((window, state, inject_calls, release_gate)) = open_os_worker_rig(cx).await else {
        return;
    };

    let _ = cx.update_window(window, |_, _, cx| {
        state.update(cx, |s, cx| {
            s.select_process(ProcessId::from_raw(100), cx);
            s.set_dll_path(PathBuf::from(r"C:\Payloads\race.dll"), cx);
            s.refresh_processes(cx);
            s.trigger_inject(cx);
        });
    });

    // Wait for InspectDll's StateChanged(Idle) to arrive while RefreshProcesses pauses on release_gate.
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        let s = state.read(cx);
        s.inspected_pe().is_some() && s.can_inject()
    })
    .await;

    // StateChanged(Idle) prematurely cleared injection_dispatch_pending -> fire Inject #2, then unblock!
    let _ = cx.update_window(window, |_, _, cx| {
        state.update(cx, AppState::trigger_inject);
    });
    release_gate.store(true, Ordering::SeqCst);

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while inject_calls.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        inject_calls.load(Ordering::SeqCst),
        1,
        "StateChanged(Idle) from an earlier InspectDll prematurely cleared injection_dispatch_pending \
         while Inject #1 was queued behind RefreshProcesses, permitting {} duplicate injections!",
        inject_calls.load(Ordering::SeqCst)
    );
}

#[gpui_kit::test]
async fn extreme_ui_toggle_watch_must_reject_bare_dot_exe_target(cx: &mut TestAppContext) {
    let Some(rig) = open_rig(
        cx,
        vec![vec![proc_entry(100, "target.exe", Some(100))]],
        None,
        empty_mods(),
    )
    .await
    else {
        return;
    };

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\hook.dll"), cx);
            s.set_watch_name_draft(String::from("  .EXE  "), cx);
        });
    });
    cx.executor().run_until_parked();

    let _ = cx.update_window(rig.window, |_, _, cx| {
        rig.state.update(cx, AppState::toggle_watch);
    });
    cx.executor().run_until_parked();

    let active_target = cx.read(|cx| rig.state.read(cx).active_watch_target().map(str::to_owned));
    assert!(
        active_target.is_none(),
        "UI activated Watch & Auto-Inject with degenerate bare '.EXE' target: {active_target:?}"
    );
}
