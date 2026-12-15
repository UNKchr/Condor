//! DLL payload draft, PE inspection dispatch, and injection trigger actions on [`AppState`].

use std::path::PathBuf;

use gpui_kit::Context;
use injector_app::command::AppCommand;
use injector_app::event::LogLevel;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest};
use injector_domain::model::pe::PeSubsystem;
use injector_domain::model::process::Architecture;

use crate::app_state::AppState;
use crate::state_types::{InjectReadiness, PeInspectState, ReadinessReason, format_display_path};

impl AppState {
    /// Synchronizes live text edits from the DLL input, invalidating stale in-flight inspections.
    pub fn update_dll_path_draft(&mut self, draft: String, cx: &mut Context<Self>) {
        if self.dll_path_text == draft {
            return;
        }
        self.inspect_generation = self.inspect_generation.wrapping_add(1);
        self.dll_path_text = draft;
        self.pe_inspect_state = PeInspectState::Idle;
        cx.notify();
    }

    /// Updates the candidate DLL path and triggers correlated PE inspection on the worker.
    pub fn set_dll_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.inspect_generation = self.inspect_generation.wrapping_add(1);
        self.dll_path_text = format_display_path(&path);
        self.pe_inspect_state = PeInspectState::Idle;
        self.last_error = None;
        if !path.as_os_str().is_empty() {
            let request_id = self.inspect_generation;
            if self.dispatch(AppCommand::InspectDll { request_id, path }) {
                self.pe_inspect_state = PeInspectState::Loading;
            }
        }
        cx.notify();
    }

    /// Triggers DLL injection with the configured timeout only when [`Self::inject_readiness`]
    /// reports [`InjectReadiness::Ready`], pinning `expected_creation_time` and `request_id`.
    pub fn trigger_inject(&mut self, cx: &mut Context<Self>) {
        if let InjectReadiness::Blocked(reason) = self.inject_readiness() {
            if reason != ReadinessReason::Busy {
                self.push_local_log(LogLevel::Warn, format!("Injection blocked: {reason}"));
                cx.notify();
            }
            return;
        }
        let Some((pid, expected_creation_time)) =
            self.selected_process().map(|p| (p.pid, p.creation_time))
        else {
            self.push_local_log(
                LogLevel::Warn,
                "Select an active target process before injecting.",
            );
            cx.notify();
            return;
        };
        let trimmed = self.dll_path_text.trim();
        self.last_error = None;
        self.inject_generation = self.inject_generation.wrapping_add(1);
        let req_id = self.inject_generation;
        self.in_flight_inject_id = Some(req_id);

        let mut request =
            InjectionRequest::new(pid, PathBuf::from(trimmed), InjectionMethod::LoadLibraryW);
        request.timeout = self.selected_timeout;
        request.expected_creation_time = expected_creation_time;
        request.request_id = Some(req_id);
        if !self.dispatch(AppCommand::Inject(request)) {
            self.in_flight_inject_id = None;
        }
        cx.notify();
    }

    pub(crate) fn validate_watch_pe_ready(&self) -> Option<&'static str> {
        let PeInspectState::Ready(pe) = &self.pe_inspect_state else {
            return Some("Watch requires an inspected valid DLL before starting.");
        };
        if !pe.is_dll {
            return Some(
                "Watch blocked: selected PE binary is not a DLL (IMAGE_FILE_DLL missing).",
            );
        }
        if !Architecture::host().can_inject_into(pe.architecture) {
            return Some("Watch blocked: DLL architecture is unsupported by this host.");
        }
        if !matches!(
            pe.subsystem,
            PeSubsystem::WindowsGui | PeSubsystem::WindowsCui
        ) {
            return Some("Watch blocked: DLL subsystem is unsupported for LoadLibraryW.");
        }
        None
    }
}
