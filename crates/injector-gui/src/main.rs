#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]
//! Condor desktop binary composition root.
//!
//! Initializes structured tracing, wires `injector-win32` adapters into `injector-app`,
//! and launches the GPUI window without performing blocking Win32 calls on the UI thread.

use anyhow::Context as _;
use gpui_kit::{
    AppContext, Bounds, TaskExt, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};
use injector_app::deps::{ServiceDependencies, StdPathResolver};
use injector_app::service::InjectionService;
use injector_app::worker::AppWorkerHandle;
use injector_domain::model::process::{Architecture, ProcessId};
use injector_domain::validation::ValidationContext;
use injector_gui::actions::register_keybindings;
use injector_gui::app_state::AppState;
use injector_gui::theme::{APP_VERSION, init_condor_theme};
use injector_gui::views::workspace::CondorWorkspace;
use injector_win32::pe::inspector::Win32PeInspector;
use injector_win32::privilege::try_enable_se_debug_privilege;
use injector_win32::process::enumerator::Win32ProcessEnumerator;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::strategy::load_library::LoadLibraryWStrategy;
use tracing_subscriber::EnvFilter;

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("condor=info,injector_app=info,injector_win32=info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn spawn_win32_worker() -> anyhow::Result<AppWorkerHandle> {
    let deps = ServiceDependencies {
        enumerator: Box::new(Win32ProcessEnumerator),
        opener: Box::new(Win32ProcessOpener),
        pe_inspector: Box::new(Win32PeInspector),
        path_resolver: Box::new(StdPathResolver),
        strategies: vec![Box::new(LoadLibraryWStrategy::default())],
        validation_ctx: ValidationContext {
            injector_arch: Architecture::host(),
            injector_pid: ProcessId::from_raw(std::process::id()),
        },
    };
    let service = InjectionService::new(deps);
    AppWorkerHandle::spawn(service).context("failed to spawn Condor background worker")
}

fn main() -> anyhow::Result<()> {
    init_tracing();
    let se_debug_enabled = try_enable_se_debug_privilege();
    tracing::debug!(
        se_debug_enabled,
        "Startup SeDebugPrivilege attempt completed"
    );
    let worker = spawn_win32_worker()?;

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            init_condor_theme(cx);
            register_keybindings(cx);

            let bounds = Bounds::centered(None, size(px(1120.0), px(720.0)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(format!("Condor v{APP_VERSION}").into()),
                    ..TitlebarOptions::default()
                }),
                ..WindowOptions::default()
            };

            let app_state = cx.new(|cx| AppState::new(worker, cx));
            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| CondorWorkspace::new(app_state, window, cx))
            })
            .detach_and_log_err(cx);
        });

    Ok(())
}
