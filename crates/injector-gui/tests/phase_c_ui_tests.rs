#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::test::{TestAppContextExt, TestWindowExt};
use gpui_kit::{AnyWindowHandle, AppContext, Entity, TestAppContext, WindowOptions};
use injector_app::deps::{PathResolver, ServiceDependencies};
use injector_app::service::InjectionService;
use injector_domain::error::DomainError;
use injector_domain::model::injection::{
    InjectionMethod, InjectionOutcome, ValidatedInjectionRequest,
};
use injector_domain::model::pe::{PeFormat, PeMetadata, PeSubsystem};
use injector_domain::model::process::{
    Architecture, IntegrityLevel, PrivilegeLevel, ProcessAccess, ProcessId, ProcessInfo,
};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener};
use injector_domain::ports::module_inspector::{NoopModuleEjector, NoopModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, ProgressSink};
use injector_domain::validation::ValidationContext;
use injector_gui::actions::register_keybindings;
use injector_gui::app_state::AppState;
use injector_gui::state_types::{BottomTab, InjectReadiness, ReadinessReason, format_display_path};
use injector_gui::views::workspace::CondorWorkspace;

struct Wow64MockEnum;
impl ProcessEnumerator for Wow64MockEnum {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError> {
        Ok(vec![
            mock_proc(100, "native64.exe", Some(Architecture::X64)),
            mock_proc(200, "ac_client.exe", Some(Architecture::X86)),
            mock_proc(300, "arm_app.exe", Some(Architecture::Arm64)),
        ])
    }
    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError> {
        Ok(PrivilegeLevel::Elevated {
            se_debug_enabled: true,
        })
    }
}

fn mock_proc(pid: u32, name: &str, architecture: Option<Architecture>) -> ProcessInfo {
    ProcessInfo {
        pid: ProcessId::from_raw(pid),
        parent_pid: Some(ProcessId::from_raw(4)),
        name: name.to_owned(),
        executable_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        architecture,
        session_id: Some(1),
        creation_time: Some(50_000),
        integrity_level: Some(IntegrityLevel::Medium),
        accessible: true,
        injectable: true,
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

struct ArchByNameInspector;
impl PeInspector for ArchByNameInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        let is_x86 = path.to_string_lossy().contains("x86");
        Ok(PeMetadata {
            path: path.to_path_buf(),
            file_size: 4096,
            architecture: if is_x86 {
                Architecture::X86
            } else {
                Architecture::X64
            },
            format: if is_x86 {
                PeFormat::Pe32
            } else {
                PeFormat::Pe32Plus
            },
            is_dll: true,
            is_dotnet: false,
            is_dotnet_il_only: false,
            subsystem: PeSubsystem::WindowsGui,
            entry_point_rva: 0x1000,
            image_size: 0x4000,
            section_count: 4,
            dependencies: Vec::new(),
            sha256: Some("b".repeat(64)),
        })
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
            message: String::from("not invoked"),
        })
    }
}

async fn open_wow64_workspace(
    cx: &mut TestAppContext,
) -> Option<(AnyWindowHandle, Entity<AppState>)> {
    let service = InjectionService::new(ServiceDependencies {
        enumerator: Box::new(Wow64MockEnum),
        opener: Box::new(UnusedOpener),
        pe_inspector: Box::new(ArchByNameInspector),
        path_resolver: Box::new(PassResolver),
        module_inspector: Arc::new(NoopModuleInspector),
        module_ejector: Box::new(NoopModuleEjector),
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
        w.try_find("process-row-200").is_some()
    })
    .await;
    let state = ws.read_with(cx, |w, _| w.state().clone());
    Some((window, state))
}

#[cfg(target_arch = "x86_64")]
#[gpui_kit::test]
async fn wow64_readiness_filter_clean_path_and_watch_tab_work_end_to_end(cx: &mut TestAppContext) {
    let Some((window, state)) = open_wow64_workspace(cx).await else {
        panic_free_fail("failed to open WoW64 workspace");
        return;
    };

    // Compatible filter keeps both x64 and x86 WoW64 processes, hiding ARM64.
    cx.update(|cx| state.update(cx, AppState::toggle_compatible_only));
    assert_eq!(state.read_with(cx, |s, _| s.filtered_process_count()), 2);

    // Select x86 WoW64 target + x86 DLL (with verbatim prefix) -> Ready + stripped display path.
    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.select_process(ProcessId::from_raw(200), cx);
            s.set_dll_path(PathBuf::from(r"\\?\C:\Lab\ac_probe_x86.dll"), cx);
        });
    });
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).inspected_pe().is_some()
    })
    .await;
    assert_eq!(
        state.read_with(cx, |s, _| s.inject_readiness()),
        InjectReadiness::Ready
    );
    assert_eq!(
        state.read_with(cx, |s, _| s.dll_path_text().to_owned()),
        r"C:\Lab\ac_probe_x86.dll"
    );

    verify_mismatch_and_watch(window, &state, cx).await;
}

#[cfg(target_arch = "x86_64")]
async fn verify_mismatch_and_watch(
    window: AnyWindowHandle,
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
) {
    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.set_dll_path(PathBuf::from(r"C:\Lab\payload_x64.dll"), cx);
        });
    });
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state
            .read(cx)
            .inspected_pe()
            .is_some_and(|p| p.architecture == Architecture::X64)
    })
    .await;
    assert_eq!(
        state.read_with(cx, |s, _| s.inject_readiness()),
        InjectReadiness::Blocked(ReadinessReason::DllArchMismatch {
            dll: Architecture::X64,
            target: Architecture::X86,
        })
    );

    cx.update(|cx| {
        state.update(cx, |s, cx| {
            s.set_active_tab(BottomTab::Watch, cx);
            s.use_selected_process_for_watch(cx);
            s.set_watch_settle_ms(1500, cx);
            s.toggle_watch(cx);
        });
    });
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).active_watch_target().is_some()
    })
    .await;
    assert_eq!(
        state.read_with(cx, |s, _| s.active_watch_target().map(str::to_owned)),
        Some(String::from("ac_client.exe"))
    );
    cx.update(|cx| state.update(cx, AppState::toggle_watch));
    cx.wait_for(window, Duration::from_secs(2), |_, cx| {
        state.read(cx).active_watch_target().is_none()
    })
    .await;
    assert_eq!(format_display_path(Path::new(r"\\?\C:\s.dll")), r"C:\s.dll");
}

#[cfg(target_arch = "x86_64")]
fn panic_free_fail(msg: &str) {
    assert_eq!(msg, "");
}
