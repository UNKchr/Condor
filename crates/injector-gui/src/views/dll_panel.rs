//! DLL payload selection and timeout configuration panel.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled, TestSupportExt,
    Window, div, px,
};
use injector_domain::error::DomainError;
use injector_domain::model::process::ProcessInfo;

use crate::app_state::AppState;
use crate::state_types::TIMEOUT_PRESET_SECS;
use crate::views::pe_card::render_pe_summary;
use crate::views::target_details::{render_outcome_card, render_target_details};

/// Renders the DLL selector, timeout presets, target details, PE inspector, and outcome card.
pub fn render_dll_panel(
    state: &Entity<AppState>,
    dll_input: &Entity<InputState>,
    on_browse: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let snap = state.read(cx);
    let selected_proc = snap.selected_process().cloned();
    let pe_meta = snap.inspected_pe().cloned();
    let last_outcome = snap.last_outcome().cloned();
    let last_error = snap.last_error().cloned();
    let timeout_secs = snap.selected_timeout().as_secs();

    v_flex()
        .id("pe-panel")
        .test_support()
        .w_full()
        .p(px(12.0))
        .gap(px(8.0))
        .border_b_1()
        .border_color(theme.border)
        .bg(theme.background)
        .child(render_panel_title(selected_proc.as_ref(), cx))
        .when_some(selected_proc.as_ref(), |this, proc_info| {
            this.child(render_target_details(proc_info, cx))
        })
        .child(render_path_bar(state, dll_input, on_browse))
        .child(render_timeout_bar(state, timeout_secs, cx))
        .child(render_pe_summary(
            state,
            pe_meta.as_ref(),
            selected_proc.as_ref().and_then(|p| p.architecture),
            cx,
        ))
        .when_some(last_outcome.as_ref(), |this, outcome| {
            this.child(render_outcome_card(state, outcome, cx))
        })
        .when_some(last_error, |this, err| {
            this.child(render_error_banner(&err, cx))
        })
}

fn render_panel_title(selected: Option<&ProcessInfo>, cx: &App) -> impl IntoElement {
    let theme = cx.theme();
    h_flex()
        .justify_between()
        .items_center()
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(theme.foreground)
                .child("Payload DLL & PE Inspector"),
        )
        .child(render_target_pill(selected))
}

fn render_path_bar(
    state: &Entity<AppState>,
    dll_input: &Entity<InputState>,
    on_browse: impl Fn(&mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let inspect_state = state.clone();
    let inspect_input = dll_input.clone();

    h_flex()
        .gap(px(8.0))
        .items_center()
        .child(
            div()
                .flex_1()
                .child(Input::new(dll_input).small().cleanable(true)),
        )
        .child(
            Button::new("inspect-pe-btn")
                .outline()
                .small()
                .label("Inspect")
                .on_click(move |_, _, cx| {
                    let path_str = inspect_input.read(cx).value().to_string();
                    inspect_state.update(cx, |s, cx| s.set_dll_path(path_str.into(), cx));
                }),
        )
        .child(
            Button::new("panel-browse-btn")
                .secondary()
                .small()
                .label("Browse")
                .on_click(move |_, window, cx| on_browse(window, cx)),
        )
}

fn render_timeout_bar(state: &Entity<AppState>, active_secs: u64, cx: &App) -> impl IntoElement {
    let theme = cx.theme();
    h_flex()
        .gap(px(6.0))
        .items_center()
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child("Timeout:"),
        )
        .children(TIMEOUT_PRESET_SECS.iter().copied().map(|secs| {
            let st = state.clone();
            let id = ElementId::Name(format!("timeout-{secs}s-btn").into());
            let btn = Button::new(id).xsmall().label(format!("{secs}s"));
            let styled = if secs == active_secs {
                btn.primary()
            } else {
                btn.ghost()
            };
            styled.on_click(move |_, _, cx| {
                st.update(cx, |s, cx| s.set_timeout_secs(secs, cx));
            })
        }))
}

fn render_error_banner(err: &DomainError, cx: &App) -> impl IntoElement {
    let theme = cx.theme();
    div()
        .id(ElementId::Name("error-banner".into()))
        .test_support()
        .w_full()
        .p(px(8.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.danger)
        .text_xs()
        .text_color(theme.danger)
        .child(err.to_string())
}

fn render_target_pill(selected: Option<&ProcessInfo>) -> impl IntoElement {
    match selected {
        Some(proc_info) => Tag::info().xsmall().child(format!(
            "Target: {} (PID {})",
            proc_info.name, proc_info.pid
        )),
        None => Tag::secondary().xsmall().child("No Target Selected"),
    }
}
