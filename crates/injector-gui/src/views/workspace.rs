//! Root GPUI workspace view uniting header, process list, PE panel, and tabbed diagnostics.

use gpui_kit::component::input::InputState;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::{
    App, AppContext, Context, Entity, FocusHandle, Focusable, InteractiveElement, IntoElement,
    ParentElement, Render, Styled, Subscription, UniformListScrollHandle, Window,
};

use crate::actions::{
    ClearLogs, FocusFilter, OpenDllDialog, RefreshProcesses, SelectNextProcess, SelectPrevProcess,
    ToggleTheme, TriggerInject,
};
use crate::app_state::AppState;
use crate::theme::toggle_condor_theme;
use crate::views::bottom_tabs::{BottomTabHandles, render_bottom_tabs};
use crate::views::dll_panel::render_dll_panel;
use crate::views::header::{ElevateCallback, render_header};
use crate::views::process_list::render_process_list;

/// Top-level Condor desktop workspace view.
pub struct CondorWorkspace {
    pub(super) state: Entity<AppState>,
    focus_handle: FocusHandle,
    filter_input: Entity<InputState>,
    pub(super) dll_input: Entity<InputState>,
    watch_input: Entity<InputState>,
    process_scroll: UniformListScrollHandle,
    log_scroll: UniformListScrollHandle,
    modules_scroll: UniformListScrollHandle,
    history_scroll: UniformListScrollHandle,
    last_seen_log_revision: u64,
    elevate_callback: Option<ElevateCallback>,
    _subscriptions: Vec<Subscription>,
}

impl std::fmt::Debug for CondorWorkspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CondorWorkspace").finish_non_exhaustive()
    }
}

impl CondorWorkspace {
    /// Constructs `CondorWorkspace` wired to an existing [`AppState`] entity.
    #[must_use]
    pub fn new(state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::with_elevator(state, None, window, cx)
    }

    /// Constructs `CondorWorkspace` with an optional UAC elevation callback (wired in `main.rs`).
    #[must_use]
    pub fn with_elevator(
        state: Entity<AppState>,
        elevate_callback: Option<ElevateCallback>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        let filter_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("Filter by process name or PID..."));
        let dll_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(r"C:\path\to\payload.dll"));
        let watch_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Process name to watch (e.g. ac_client.exe)")
        });
        let subscriptions =
            Self::wire_subscriptions(&state, &filter_input, &dll_input, &watch_input, window, cx);

        Self {
            state,
            focus_handle,
            filter_input,
            dll_input,
            watch_input,
            process_scroll: UniformListScrollHandle::new(),
            log_scroll: UniformListScrollHandle::new(),
            modules_scroll: UniformListScrollHandle::new(),
            history_scroll: UniformListScrollHandle::new(),
            last_seen_log_revision: 0,
            elevate_callback,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn sync_from_state(
        &mut self,
        state: &Entity<AppState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (expected_dll, expected_watch, log_rev, log_count) = {
            let snap = state.read(cx);
            (
                snap.dll_path_text().to_owned(),
                snap.watch_name_draft().to_owned(),
                snap.log_revision(),
                snap.log_count(),
            )
        };
        if self.dll_input.read(cx).value().as_str() != expected_dll.as_str() {
            self.dll_input
                .update(cx, |input, cx| input.set_value(expected_dll, window, cx));
        }
        if self.watch_input.read(cx).value().as_str() != expected_watch.as_str() {
            self.watch_input
                .update(cx, |input, cx| input.set_value(expected_watch, window, cx));
        }
        if log_rev != self.last_seen_log_revision {
            self.last_seen_log_revision = log_rev;
            if log_count > 0 {
                self.log_scroll.scroll_to_bottom();
            }
        }
        cx.notify();
    }

    /// Returns a reference to the backing [`AppState`] entity.
    #[must_use]
    pub const fn state(&self) -> &Entity<AppState> {
        &self.state
    }

    fn render_body(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let browse_for_panel = cx.listener(|this, (), window, cx| {
            this.open_dll_dialog(window, cx);
        });
        let handles = BottomTabHandles {
            logs: &self.log_scroll,
            modules: &self.modules_scroll,
            history: &self.history_scroll,
            watch_input: &self.watch_input,
        };

        h_flex()
            .flex_1()
            .w_full()
            .overflow_hidden()
            .child(render_process_list(
                &self.state,
                &self.filter_input,
                &self.process_scroll,
                cx,
            ))
            .child(
                v_flex()
                    .flex_1()
                    .h_full()
                    .overflow_hidden()
                    .child(render_dll_panel(
                        &self.state,
                        &self.dll_input,
                        move |window, cx| browse_for_panel(&(), window, cx),
                        cx,
                    ))
                    .child(render_bottom_tabs(&self.state, &handles, cx)),
            )
    }
}

impl Focusable for CondorWorkspace {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for CondorWorkspace {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (bg, fg) = {
            let theme = cx.theme();
            (theme.background, theme.foreground)
        };
        let browse_for_header = cx.listener(|this, (), window, cx| {
            this.open_dll_dialog(window, cx);
        });
        let elevate_cb = self.elevate_callback.clone();

        Self::bind_workspace_actions(v_flex().id("condor-workspace"), cx)
            .key_context("CondorWorkspace")
            .track_focus(&self.focus_handle)
            .on_drop(cx.listener(Self::handle_external_drop))
            .size_full()
            .bg(bg)
            .text_color(fg)
            .child(render_header(
                &self.state,
                move |window, cx| browse_for_header(&(), window, cx),
                elevate_cb,
                cx,
            ))
            .child(self.render_body(cx))
    }
}

impl CondorWorkspace {
    fn bind_workspace_actions(
        root: gpui_kit::Stateful<gpui_kit::Div>,
        cx: &mut Context<Self>,
    ) -> gpui_kit::Stateful<gpui_kit::Div> {
        root.on_action(cx.listener(|this, _: &RefreshProcesses, _window, cx| {
            this.state.update(cx, AppState::refresh_processes);
        }))
        .on_action(cx.listener(|this, _: &OpenDllDialog, window, cx| {
            this.open_dll_dialog(window, cx);
        }))
        .on_action(cx.listener(|this, _: &TriggerInject, _window, cx| {
            this.state.update(cx, AppState::trigger_inject);
        }))
        .on_action(cx.listener(|this, _: &ClearLogs, _window, cx| {
            this.state.update(cx, AppState::clear_logs);
        }))
        .on_action(cx.listener(|this, _: &FocusFilter, window, cx| {
            let handle = this.filter_input.read(cx).focus_handle(cx);
            window.focus(&handle, cx);
        }))
        .on_action(cx.listener(|_this, _: &ToggleTheme, _window, cx| {
            let _ = toggle_condor_theme(cx);
        }))
        .on_action(cx.listener(|this, _: &SelectPrevProcess, _window, cx| {
            this.state
                .update(cx, |s, cx| s.select_adjacent_process(-1, cx));
        }))
        .on_action(cx.listener(|this, _: &SelectNextProcess, _window, cx| {
            this.state
                .update(cx, |s, cx| s.select_adjacent_process(1, cx));
        }))
    }
}
