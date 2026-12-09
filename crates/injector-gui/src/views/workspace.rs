//! Root GPUI workspace view uniting header, process list, PE panel, and event console.

use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::{
    App, AppContext, Context, Entity, FocusHandle, Focusable, InteractiveElement, IntoElement,
    ParentElement, PathPromptOptions, Render, Styled, Subscription, UniformListScrollHandle,
    Window,
};

use crate::actions::{
    ClearLogs, FocusFilter, OpenDllDialog, RefreshProcesses, ToggleTheme, TriggerInject,
};
use crate::app_state::AppState;
use crate::theme::toggle_condor_theme;
use crate::views::dll_panel::render_dll_panel;
use crate::views::event_log::render_event_log;
use crate::views::header::render_header;
use crate::views::process_list::render_process_list;

/// Top-level Condor desktop workspace view.
pub struct CondorWorkspace {
    state: Entity<AppState>,
    focus_handle: FocusHandle,
    filter_input: Entity<InputState>,
    dll_input: Entity<InputState>,
    process_scroll: UniformListScrollHandle,
    log_scroll: UniformListScrollHandle,
    last_seen_log_revision: u64,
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
        let focus_handle = cx.focus_handle();
        let filter_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("Filter by process name or PID..."));
        let dll_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(r"C:\path\to\payload.dll"));
        let subscriptions = Self::wire_subscriptions(&state, &filter_input, &dll_input, window, cx);

        Self {
            state,
            focus_handle,
            filter_input,
            dll_input,
            process_scroll: UniformListScrollHandle::new(),
            log_scroll: UniformListScrollHandle::new(),
            last_seen_log_revision: 0,
            _subscriptions: subscriptions,
        }
    }

    fn wire_subscriptions(
        state: &Entity<AppState>,
        filter_input: &Entity<InputState>,
        dll_input: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Subscription> {
        let filter_sub = cx.subscribe_in(
            filter_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = input.read(cx).value().to_string();
                    this.state.update(cx, |s, cx| s.set_filter_query(query, cx));
                }
            },
        );
        let dll_sub = cx.subscribe_in(
            dll_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                let path_text = input.read(cx).value().to_string();
                match event {
                    InputEvent::Change => {
                        this.state
                            .update(cx, |s, cx| s.update_dll_path_draft(path_text, cx));
                    }
                    InputEvent::PressEnter { .. } => {
                        this.state
                            .update(cx, |s, cx| s.set_dll_path(path_text.into(), cx));
                    }
                    _ => {}
                }
            },
        );
        let state_sub = cx.observe_in(state, window, |this, state, window, cx| {
            this.sync_from_state(&state, window, cx);
        });
        vec![filter_sub, dll_sub, state_sub]
    }

    fn sync_from_state(
        &mut self,
        state: &Entity<AppState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (expected, log_rev, log_count) = {
            let snap = state.read(cx);
            (
                snap.dll_path_text().to_owned(),
                snap.log_revision(),
                snap.log_count(),
            )
        };
        if self.dll_input.read(cx).value().as_str() != expected.as_str() {
            self.dll_input
                .update(cx, |input, cx| input.set_value(expected, window, cx));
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

    /// Opens the native asynchronous file dialog to select a payload DLL.
    fn open_dll_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select DLL Payload".into()),
        });
        let state = self.state.clone();
        let dll_input = self.dll_input.clone();

        cx.spawn_in(window, async move |_this, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(chosen) = paths.into_iter().next() else {
                return;
            };
            let text = chosen.display().to_string();
            let _ = cx.update(|window, cx| {
                dll_input.update(cx, |input, cx| input.set_value(text, window, cx));
                state.update(cx, |s, cx| s.set_dll_path(chosen, cx));
            });
        })
        .detach();
    }

    fn render_body(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let browse_for_panel = cx.listener(|this, (), window, cx| {
            this.open_dll_dialog(window, cx);
        });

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
                    .child(render_event_log(&self.state, &self.log_scroll, cx)),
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
        let theme = cx.theme();
        let browse_for_header = cx.listener(|this, (), window, cx| {
            this.open_dll_dialog(window, cx);
        });

        v_flex()
            .id("condor-workspace")
            .key_context("CondorWorkspace")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &RefreshProcesses, _window, cx| {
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
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(render_header(
                &self.state,
                move |window, cx| browse_for_header(&(), window, cx),
                cx,
            ))
            .child(self.render_body(cx))
    }
}
