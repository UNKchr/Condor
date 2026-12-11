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
    InjectionMethod, InjectionOutcome, ModuleVerification, ValidatedInjectionRequest,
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
        let chosen = guard
            .get(idx)
            .or_else(|| guard.last())
            .cloned()
            .unwrap_or_default();
        Ok(chosen)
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

struct ConfigurableInspector {
    is_dll: bool,
}

impl PeInspector for ConfigurableInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        Ok(PeMetadata {
            path: path.to_path_buf(),
            file_size: 4096,
            architecture: Architecture::host(),
            format: PeFormat::Pe32Plus,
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

struct PassResolver;

impl PathResolver for PassResolver {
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
        sink.emit(InjectionEvent::now(InjectionStage::OpeningProcess, "open"));
        sink.emit(InjectionEvent::now(
            InjectionStage::CreatingRemoteThread,
            "thread",
        ));
        sink.emit(InjectionEvent::now(InjectionStage::Completed, "done"));
        Ok(InjectionOutcome {
            target_pid: request.target_pid(),
            dll_path: request.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::Verified {
                base_address: 0x7FFA_1234_0000,
            },
            elapsed: Duration::from_millis(2),
        })
    }
}

fn proc_entry(pid: u32, name: &str, arch: Architecture, accessible: bool) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: None,
        name: String::from(name),
        executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        architecture: Some(arch),
        session_id: Some(1),
        creation_time: None,
        integrity_level: None,
        accessible,
        injectable: accessible,
    }
}

fn build_service(
    snapshots: Vec<Vec<ProcessInfo>>,
    is_dll: bool,
    inject_calls: Arc<AtomicUsize>,
) -> InjectionService {
    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(DynamicEnumerator {
            snapshots: Arc::new(Mutex::new(snapshots)),
            cursor: Arc::new(AtomicUsize::new(0)),
        }),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(ConfigurableInspector { is_dll }),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(CountingStrategy {
            calls: inject_calls,
        })],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::host(),
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

async fn open_workspace(
    cx: &mut TestAppContext,
    service: InjectionService,
) -> Option<(AnyWindowHandle, Entity<CondorWorkspace>)> {
    let open_task = cx.update(|cx| {
        gpui_kit::init(cx);
        register_keybindings(cx);
        let state = cx.new(|cx| AppState::with_executor_service(service, cx));
        gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
            cx.new(|cx| CondorWorkspace::new(state, window, cx))
        })
    });
    open_task.await.ok()
}

async fn setup_ready_workspace(
    cx: &mut TestAppContext,
    snapshots: Vec<Vec<ProcessInfo>>,
    is_dll: bool,
    calls: Arc<AtomicUsize>,
) -> Option<(AnyWindowHandle, Entity<AppState>)> {
    let service = build_service(snapshots, is_dll, calls);
    let (window, workspace) = open_workspace(cx, service).await?;
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("process-row-100").is_some()
    })
    .await;
    let app_state = cx.read(|cx| workspace.read(cx).state().clone());
    Some((window, app_state))
}

async fn inspect_dll_and_wait(
    cx: &mut TestAppContext,
    window: AnyWindowHandle,
    app_state: &Entity<AppState>,
    path: &str,
) {
    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, |s, cx| s.set_dll_path(PathBuf::from(path), cx));
    });
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("pe-metadata-card").is_some()
    })
    .await;
}

fn single_live_proc() -> Vec<Vec<ProcessInfo>> {
    vec![vec![proc_entry(
        100,
        "target.exe",
        Architecture::host(),
        true,
    )]]
}

#[gpui_kit::test]
async fn red_team_ui_stale_dll_inspected_event_must_not_resurrect_cleared_path(
    cx: &mut TestAppContext,
) {
    let Some((window, app_state)) =
        setup_ready_workspace(cx, single_live_proc(), true, Arc::new(AtomicUsize::new(0))).await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\stale_first.dll"), cx);
            s.set_dll_path(PathBuf::new(), cx);
        });
    });

    cx.executor().run_until_parked();
    let _ = cx.update_window(window, |_, window, cx| window.render_frame(cx));

    let (can_inject, has_pe) = cx.read(|cx| {
        let s = app_state.read(cx);
        (s.can_inject(), s.inspected_pe().is_some())
    });
    assert!(
        !has_pe && !can_inject,
        "Stale async DllInspected event resurrected cleared DLL path (inspected_pe={has_pe}, can_inject={can_inject})"
    );
}

#[gpui_kit::test]
async fn red_team_ui_double_trigger_inject_must_not_execute_twice(cx: &mut TestAppContext) {
    assert_double_trigger_runs_once(cx).await;
}

async fn assert_double_trigger_runs_once(cx: &mut TestAppContext) {
    let calls = Arc::new(AtomicUsize::new(0));
    let Some((window, app_state)) =
        setup_ready_workspace(cx, single_live_proc(), true, Arc::clone(&calls)).await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, window, cx| window.click("process-row-100", cx));
    inspect_dll_and_wait(cx, window, &app_state, r"C:\Payloads\test.dll").await;

    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, |s, cx| {
            s.trigger_inject(cx);
            s.trigger_inject(cx);
        });
    });

    cx.wait_for(window, Duration::from_secs(2), |_w, cx| {
        matches!(
            app_state.read(cx).operation_state(),
            OperationState::Succeeded { .. }
        )
    })
    .await;
    cx.executor().run_until_parked();

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "Double-triggering inject queued and executed {} injections instead of 1",
        calls.load(Ordering::SeqCst)
    );
}

fn mixed_target_snapshots() -> Vec<Vec<ProcessInfo>> {
    let wrong_arch = if Architecture::host() == Architecture::X86 {
        Architecture::X64
    } else {
        Architecture::X86
    };
    let initial = vec![
        proc_entry(100, "live.exe", Architecture::host(), true),
        proc_entry(200, "locked.exe", Architecture::host(), false),
        proc_entry(300, "wrong_arch.exe", wrong_arch, true),
    ];
    let after_exit = vec![initial[1].clone(), initial[2].clone()];
    vec![initial, after_exit]
}

#[gpui_kit::test]
async fn red_team_ui_can_inject_must_reject_inaccessible_wrong_arch_non_dll_and_exited_targets(
    cx: &mut TestAppContext,
) {
    let Some((window, app_state)) = setup_ready_workspace(
        cx,
        mixed_target_snapshots(),
        false,
        Arc::new(AtomicUsize::new(0)),
    )
    .await
    else {
        return;
    };

    inspect_dll_and_wait(cx, window, &app_state, r"C:\Payloads\not_a_dll.exe").await;

    let _ = cx.update_window(window, |_, window, cx| window.click("process-row-200", cx));
    assert!(
        !cx.read(|cx| app_state.read(cx).can_inject()),
        "can_inject() returned true for inaccessible target + non-DLL PE"
    );

    let _ = cx.update_window(window, |_, window, cx| window.click("process-row-300", cx));
    assert!(
        !cx.read(|cx| app_state.read(cx).can_inject()),
        "can_inject() returned true for cross-architecture target"
    );

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("process-row-100", cx);
        window.click("refresh-btn", cx);
    });
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("process-row-100").is_none()
    })
    .await;
    assert!(
        !cx.read(|cx| app_state.read(cx).can_inject()),
        "can_inject() returned true for exited target PID 100 no longer present in process list"
    );
}

#[gpui_kit::test]
async fn red_team_ui_draft_edit_invalidates_stale_in_flight_inspect(cx: &mut TestAppContext) {
    let Some((window, app_state)) =
        setup_ready_workspace(cx, single_live_proc(), true, Arc::new(AtomicUsize::new(0))).await
    else {
        return;
    };

    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\stale_a.dll"), cx);
            s.update_dll_path_draft(String::from(r"C:\Payloads\draft_b.dll"), cx);
        });
    });

    cx.executor().run_until_parked();
    let _ = cx.update_window(window, |_, window, cx| window.render_frame(cx));

    let (text, has_pe) = cx.read(|cx| {
        let s = app_state.read(cx);
        (s.dll_path_text().to_owned(), s.inspected_pe().is_some())
    });
    assert_eq!(
        text, r"C:\Payloads\draft_b.dll",
        "Stale DllInspected response overwrote newer user draft"
    );
    assert!(
        !has_pe,
        "Stale DllInspected metadata populated inspected_pe for a different draft path"
    );
}

fn build_large_process_list(count: u32) -> Vec<ProcessInfo> {
    (0..count)
        .map(|idx| {
            let arch = if idx % 3 == 0 {
                Architecture::X86
            } else {
                Architecture::host()
            };
            proc_entry(1000 + idx, &format!("Worker_{idx:03}.exe"), arch, true)
        })
        .collect()
}

#[gpui_kit::test]
async fn ui_virtualized_large_process_list_filters_and_selects(cx: &mut TestAppContext) {
    let big_list = build_large_process_list(300);
    let service = build_service(
        vec![big_list.clone(), big_list],
        true,
        Arc::new(AtomicUsize::new(0)),
    );
    let Some((window, workspace)) = open_workspace(cx, service).await else {
        return;
    };
    let app_state = cx.read(|cx| workspace.read(cx).state().clone());

    cx.wait_for(window, Duration::from_secs(2), |_w, cx| {
        app_state.read(cx).total_process_count() == 300
    })
    .await;

    let _ = cx.update_window(window, |_, window, cx| {
        app_state.update(cx, |s, cx| {
            s.set_filter_query(String::from("worker_025"), cx);
        });
        window.render_frame(cx);
    });
    assert_eq!(cx.read(|cx| app_state.read(cx).filtered_process_count()), 1);
    assert_eq!(
        cx.read(|cx| app_state.read(cx).filtered_process_at(0).map(|p| p.pid)),
        Some(ProcessId::from_raw(1025))
    );

    let _ = cx.update_window(window, |_, window, cx| {
        app_state.update(cx, |s, cx| s.set_filter_query(String::from("1250"), cx));
        window.render_frame(cx);
        window.click("process-row-1250", cx);
        window.render_frame(cx);
    });
    assert_eq!(
        cx.read(|cx| app_state.read(cx).selected_pid()),
        Some(ProcessId::from_raw(1250))
    );
}

#[gpui_kit::test]
async fn ui_coalesces_duplicate_refresh_requests_while_in_flight(cx: &mut TestAppContext) {
    let cursor = Arc::new(AtomicUsize::new(0));
    let service = InjectionService::new(ServiceDependencies {
        enumerator: Box::new(DynamicEnumerator {
            snapshots: Arc::new(Mutex::new(single_live_proc())),
            cursor: Arc::clone(&cursor),
        }),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(ConfigurableInspector { is_dll: true }),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(CountingStrategy {
            calls: Arc::new(AtomicUsize::new(0)),
        })],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::host(),
            injector_pid: ProcessId::from_raw(9999),
        },
    });
    let Some((window, workspace)) = open_workspace(cx, service).await else {
        return;
    };
    let app_state = cx.read(|cx| workspace.read(cx).state().clone());
    cx.wait_for(window, Duration::from_secs(2), |w, _| {
        w.try_find("process-row-100").is_some()
    })
    .await;

    let before = cursor.load(Ordering::SeqCst);
    let _ = cx.update_window(window, |_, _, cx| {
        app_state.update(cx, |s, cx| {
            for _ in 0..5 {
                s.refresh_processes(cx);
            }
        });
    });
    cx.executor().run_until_parked();
    assert_eq!(cursor.load(Ordering::SeqCst), before + 1);
}
