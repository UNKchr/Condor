//! Watch & Auto-Inject diagnostics tab for monitoring target processes by executable name.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Disableable, Sizable, h_flex, v_flex};
use gpui_kit::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled, TestSupportExt,
    div, px,
};

use crate::app_state::AppState;
use crate::state_types::WATCH_DELAY_PRESET_MS;

/// Renders the Watch & Auto-Inject configuration and live status panel.
pub fn render_watch_tab(
    state: &Entity<AppState>,
    watch_input: &Entity<InputState>,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let (active_target, active_dll, settle_ms, dll_path, selected_name) = {
        let snap = state.read(cx);
        (
            snap.active_watch_target().map(str::to_owned),
            snap.active_watch_dll(),
            snap.watch_settle_ms(),
            snap.dll_path_text().to_owned(),
            snap.selected_process().map(|p| p.name.clone()),
        )
    };
    let is_watching = active_target.is_some();
    let shown_dll = active_dll.as_deref().unwrap_or(&dll_path);

    v_flex()
        .id("watch-tab-panel")
        .test_support()
        .flex_1()
        .w_full()
        .gap(px(10.0))
        .p(px(10.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.border)
        .bg(theme.muted)
        .child(render_watch_input_row(
            state,
            watch_input,
            selected_name.is_some(),
            is_watching,
        ))
        .child(render_watch_delay_row(state, settle_ms, is_watching, cx))
        .child(render_watch_status_row(
            active_target.as_deref(),
            shown_dll,
            cx,
        ))
}

fn render_watch_input_row(
    state: &Entity<AppState>,
    watch_input: &Entity<InputState>,
    has_selected_proc: bool,
    is_watching: bool,
) -> impl IntoElement {
    let use_sel_state = state.clone();
    let toggle_state = state.clone();
    let toggle_btn = if is_watching {
        Button::new("watch-toggle-btn")
            .danger()
            .small()
            .label("Stop Watch")
    } else {
        Button::new("watch-toggle-btn")
            .primary()
            .small()
            .label("Start Watch")
    };

    h_flex()
        .gap(px(8.0))
        .items_center()
        .child(
            div()
                .flex_1()
                .child(Input::new(watch_input).small().cleanable(true)),
        )
        .child(
            Button::new("watch-use-selected-btn")
                .outline()
                .small()
                .label("Use Selected")
                .disabled(!has_selected_proc || is_watching)
                .on_click(move |_, _, cx| {
                    use_sel_state.update(cx, AppState::use_selected_process_for_watch);
                }),
        )
        .child(toggle_btn.on_click(move |_, _, cx| {
            toggle_state.update(cx, AppState::toggle_watch);
        }))
}

fn render_watch_delay_row(
    state: &Entity<AppState>,
    active_ms: u64,
    is_watching: bool,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    h_flex()
        .gap(px(6.0))
        .items_center()
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child("Settle delay:"),
        )
        .children(WATCH_DELAY_PRESET_MS.iter().copied().map(|ms| {
            let st = state.clone();
            let id = ElementId::Name(format!("watch-delay-{ms}ms-btn").into());
            let btn = Button::new(id)
                .xsmall()
                .label(format!("{ms}ms"))
                .disabled(is_watching);
            let styled = if ms == active_ms {
                btn.primary()
            } else {
                btn.ghost()
            };
            styled.on_click(move |_, _, cx| {
                st.update(cx, |s, cx| s.set_watch_settle_ms(ms, cx));
            })
        }))
}

fn render_watch_status_row(
    active_target: Option<&str>,
    dll_path: &str,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let status_tag = if let Some(target) = active_target {
        Tag::success().xsmall().child(format!("Watching: {target}"))
    } else {
        Tag::secondary().xsmall().child("Idle")
    };
    let payload_note = if dll_path.trim().is_empty() {
        String::from("Payload DLL: not selected yet")
    } else {
        format!("Payload DLL: {dll_path}")
    };

    v_flex()
        .gap(px(4.0))
        .child(
            h_flex()
                .gap(px(8.0))
                .items_center()
                .child(status_tag)
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("Polls every 250ms; injects each new matching PID once."),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(payload_note),
        )
}
