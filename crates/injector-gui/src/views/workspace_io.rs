//! Workspace input subscriptions, native file dialog, and Drag & Drop handlers.

use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::{Context, Entity, ExternalPaths, PathPromptOptions, Subscription, Window};

use crate::app_state::AppState;
use crate::state_types::format_display_path;
use crate::views::workspace::CondorWorkspace;

impl CondorWorkspace {
    pub(super) fn wire_subscriptions(
        state: &Entity<AppState>,
        filter_input: &Entity<InputState>,
        dll_input: &Entity<InputState>,
        watch_input: &Entity<InputState>,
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
        let watch_sub = cx.subscribe_in(
            watch_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    let name = input.read(cx).value().to_string();
                    this.state
                        .update(cx, |s, cx| s.set_watch_name_draft(name, cx));
                }
            },
        );
        let state_sub = cx.observe_in(state, window, |this, state, window, cx| {
            this.sync_from_state(&state, window, cx);
        });
        vec![filter_sub, dll_sub, watch_sub, state_sub]
    }

    pub(super) fn open_dll_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
            let text = format_display_path(&chosen);
            let _ = cx.update(|window, cx| {
                dll_input.update(cx, |input, cx| input.set_value(text, window, cx));
                state.update(cx, |s, cx| s.set_dll_path(chosen, cx));
            });
        })
        .detach();
    }

    pub(super) fn handle_external_drop(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(chosen) = paths.paths().first().cloned() else {
            return;
        };
        let text = format_display_path(&chosen);
        self.dll_input
            .update(cx, |input, cx| input.set_value(text, window, cx));
        self.state.update(cx, |s, cx| s.set_dll_path(chosen, cx));
    }
}
