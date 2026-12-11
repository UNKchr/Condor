#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::theme::ActiveTheme;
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
use injector_gui::theme::{APP_VERSION, init_condor_theme};
use injector_gui::views::workspace::CondorWorkspace;

struct UiMockEnumerator;

impl ProcessEnumerator for UiMockEnumerator {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(vec![
            ProcessInfo {
                pid: ProcessId::from_raw(100),
                parent_pid: None,
                name: String::from("alpha.exe"),
                executable_path: Some(PathBuf::from(r"C:\Apps\alpha.exe")),
                architecture: Some(Architecture::host()),
                session_id: Some(1),
                creation_time: None,
                integrity_level: None,
                accessible: true,
                injectable: true,
            },
            ProcessInfo {
                pid: ProcessId::from_raw(300),
                parent_pid: None,
                name: String::from("arm64_app.exe"),
                executable_path: Some(PathBuf::from(r"C:\Apps\arm64_app.exe")),
                architecture: Some(Architecture::Arm64),
                session_id: Some(1),
                creation_time: None,
                integrity_level: None,
                accessible: true,
                injectable: true,
            },
        ])
    }

    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Elevated {
            se_debug_enabled: true,
        })
    }
}

struct UiMockOpener;

impl ProcessOpener for UiMockOpener {
    fn open(
        &self,
        pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Err(DomainError::ProcessNotFound { pid })
    }
}

struct UiMockInspector;

impl PeInspector for UiMockInspector {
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
            sha256: None,
        })
    }
}

struct UiMockResolver;

impl PathResolver for UiMockResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        Ok(path.to_path_buf())
    }
}

struct UiMockStrategy;

impl InjectionStrategy for UiMockStrategy {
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
            InjectionStage::OpeningProcess,
            "mock open",
        ));
        sink.emit(InjectionEvent::now(
            InjectionStage::CreatingRemoteThread,
            "mock thread",
        ));
        sink.emit(InjectionEvent::now(
            InjectionStage::Completed,
            "mock completed",
        ));
        Ok(InjectionOutcome {
            target_pid: request.target_pid(),
            dll_path: request.canonical_dll_path().to_path_buf(),
            method: self.method(),
            verification: ModuleVerification::Verified {
                base_address: 0x0000_7FFA_1234_0000,
            },
            elapsed: Duration::from_millis(4),
        })
    }
}

fn build_mock_service() -> InjectionService {
    InjectionService::new(ServiceDependencies {
        enumerator: Box::new(UiMockEnumerator),
        opener: Box::new(UiMockOpener),
        pe_inspector: Box::new(UiMockInspector),
        path_resolver: Box::new(UiMockResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
        strategies: vec![Box::new(UiMockStrategy)],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::host(),
            injector_pid: ProcessId::from_raw(9999),
        },
    })
}

async fn open_test_workspace(
    cx: &mut TestAppContext,
) -> Option<(AnyWindowHandle, Entity<CondorWorkspace>)> {
    let service = build_mock_service();
    let open_task = cx.update(|cx| {
        gpui_kit::init(cx);
        init_condor_theme(cx);
        register_keybindings(cx);
        let state = cx.new(|cx| AppState::with_executor_service(service, cx));
        gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
            cx.new(|cx| CondorWorkspace::new(state, window, cx))
        })
    });
    open_task.await.ok()
}

#[gpui_kit::test]
async fn ui_renders_filters_and_selects_processes(cx: &mut TestAppContext) {
    let opened = open_test_workspace(cx).await;
    assert!(opened.is_some());
    let Some((window, workspace)) = opened else {
        return;
    };

    cx.wait_for(window, Duration::from_secs(2), |window, _cx| {
        window.try_find("process-row-100").is_some() && window.try_find("process-row-300").is_some()
    })
    .await;

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("compat-filter-btn", cx);
        window.render_frame(cx);
        assert!(window.try_find("process-row-100").is_some());
        assert!(window.try_find("process-row-300").is_none());

        window.click("process-row-100", cx);
        window.render_frame(cx);
    });

    let selected = cx.read(|cx| workspace.read(cx).state().read(cx).selected_pid());
    assert_eq!(selected, Some(ProcessId::from_raw(100)));
}

#[gpui_kit::test]
async fn ui_inspects_dll_injects_and_clears_event_log(cx: &mut TestAppContext) {
    let opened = open_test_workspace(cx).await;
    assert!(opened.is_some());
    let Some((window, workspace)) = opened else {
        return;
    };

    cx.wait_for(window, Duration::from_secs(2), |window, _cx| {
        window.try_find("process-row-100").is_some()
    })
    .await;

    let app_state = cx.read(|cx| workspace.read(cx).state().clone());
    let _ = cx.update_window(window, |_, window, cx| {
        window.click("process-row-100", cx);
        app_state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Payloads\test.dll"), cx);
        });
    });

    cx.wait_for(window, Duration::from_secs(2), |window, _cx| {
        window.try_find("pe-metadata-card").is_some()
    })
    .await;

    let _ = cx.update_window(window, |_, window, cx| window.click("inject-btn", cx));

    cx.wait_for(window, Duration::from_secs(2), |_window, cx| {
        app_state.read(cx).operation_state()
            == OperationState::Succeeded {
                pid: ProcessId::from_raw(100),
            }
    })
    .await;

    assert!(cx.read(|cx| app_state.read(cx).last_outcome().is_some()));

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("clear-logs-btn", cx);
        window.render_frame(cx);
    });
    assert!(cx.read(|cx| app_state.read(cx).logs().is_empty()));
}

#[gpui_kit::test]
async fn ui_starts_in_dark_mode_shows_version_and_toggles_theme(cx: &mut TestAppContext) {
    assert_eq!(APP_VERSION, "0.1.0");
    let opened = open_test_workspace(cx).await;
    assert!(opened.is_some());
    let Some((window, _workspace)) = opened else {
        return;
    };

    assert!(cx.read(|cx| cx.theme().is_dark()));

    let _ = cx.update_window(window, |_, window, cx| {
        window.render_frame(cx);
        assert!(window.try_find("version-badge").is_some());
        window.click("theme-toggle-btn", cx);
        window.render_frame(cx);
    });
    assert!(!cx.read(|cx| cx.theme().is_dark()));

    let _ = cx.update_window(window, |_, window, cx| {
        window.click("theme-toggle-btn", cx);
        window.render_frame(cx);
    });
    assert!(cx.read(|cx| cx.theme().is_dark()));
}
