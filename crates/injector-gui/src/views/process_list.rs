//! Virtualized, filterable Windows process list panel backed by `gpui_kit::uniform_list`.

use gpui_kit::component::button::Button;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, TestSupportExt, UniformListScrollHandle, div, px,
    uniform_list,
};
use injector_domain::model::process::{Architecture, ProcessId, ProcessInfo};

use crate::app_state::AppState;

/// Renders the left-hand virtualized process list pane.
pub fn render_process_list(
    state: &Entity<AppState>,
    filter_input: &Entity<InputState>,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let snap = state.read(cx);
    let only_compat = snap.only_compatible_arch();
    let total = snap.total_process_count();
    let shown = snap.filtered_process_count();
    let exited_pid = snap
        .selected_target_exited()
        .then(|| snap.selected_pid())
        .flatten();

    v_flex()
        .id("process-panel")
        .w(px(400.0))
        .min_w(px(320.0))
        .h_full()
        .border_r_1()
        .border_color(theme.border)
        .bg(theme.background)
        .child(render_filter_header(
            state,
            filter_input,
            shown,
            total,
            only_compat,
            cx,
        ))
        .when_some(exited_pid, |this, pid| {
            this.child(render_exited_banner(pid, cx))
        })
        .child(render_virtual_rows(state, shown, scroll_handle))
}

fn render_exited_banner(pid: ProcessId, cx: &App) -> impl IntoElement {
    let theme = cx.theme();
    div()
        .id(ElementId::Name("target-exited-banner".into()))
        .test_support()
        .mx(px(8.0))
        .mt(px(6.0))
        .px(px(8.0))
        .py(px(5.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.warning)
        .text_xs()
        .text_color(theme.warning)
        .child(format!("Previously selected PID {pid} has exited."))
}

fn render_virtual_rows(
    state: &Entity<AppState>,
    shown: usize,
    scroll_handle: &UniformListScrollHandle,
) -> impl IntoElement {
    let list_state = state.clone();
    div().flex_1().w_full().overflow_hidden().p(px(6.0)).child(
        uniform_list("process-scroll-list", shown, move |range, _window, cx| {
            let snap = list_state.read(cx);
            let selected_pid = snap.selected_process().map(|p| p.pid);
            range
                .filter_map(|visible_idx| {
                    let proc_info = snap.filtered_process_at(visible_idx)?;
                    Some(div().w_full().pb(px(4.0)).child(render_process_row(
                        &list_state,
                        proc_info,
                        selected_pid,
                        cx,
                    )))
                })
                .collect()
        })
        .track_scroll(scroll_handle)
        .size_full(),
    )
}

fn render_filter_header(
    state: &Entity<AppState>,
    filter_input: &Entity<InputState>,
    shown: usize,
    total: usize,
    only_compat: bool,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let toggle_state = state.clone();
    let toggle_label = if only_compat {
        format!("{} Only", Architecture::host())
    } else {
        String::from("All Arches")
    };

    v_flex()
        .p(px(12.0))
        .gap(px(8.0))
        .border_b_1()
        .border_color(theme.border)
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .text_sm()
                        .font_semibold()
                        .text_color(theme.foreground)
                        .child(format!("Processes ({shown}/{total})")),
                )
                .child(
                    Button::new("compat-filter-btn")
                        .outline()
                        .xsmall()
                        .label(toggle_label)
                        .on_click(move |_, _, cx| {
                            toggle_state.update(cx, AppState::toggle_compatible_only);
                        }),
                ),
        )
        .child(Input::new(filter_input).small().cleanable(true))
}

fn render_process_row(
    state: &Entity<AppState>,
    proc_info: &ProcessInfo,
    selected_pid: Option<ProcessId>,
    cx: &App,
) -> impl IntoElement + use<> {
    let theme = cx.theme();
    let pid = proc_info.pid;
    let is_selected = selected_pid == Some(pid);
    let click_state = state.clone();
    let row_bg = if is_selected {
        theme.list_active
    } else {
        theme.colors.list
    };
    let border_color = if is_selected {
        theme.list_active_border
    } else {
        theme.border
    };
    let hover_bg = theme.list_hover;
    let hover_border = theme.muted_foreground.opacity(0.45);

    h_flex()
        .id(ElementId::Name(format!("process-row-{pid}").into()))
        .test_support()
        .w_full()
        .h(px(48.0))
        .px(px(10.0))
        .py(px(6.0))
        .rounded(px(6.0))
        .bg(row_bg)
        .border_1()
        .border_color(border_color)
        .justify_between()
        .items_center()
        .cursor_pointer()
        .hover(move |style| {
            if is_selected {
                style
            } else {
                style.bg(hover_bg).border_color(hover_border)
            }
        })
        .on_click(move |_, _, cx| {
            click_state.update(cx, |s, cx| s.select_process(pid, cx));
        })
        .child(render_process_label(proc_info, cx))
        .child(render_arch_tag(proc_info.architecture))
}

fn render_process_label(proc_info: &ProcessInfo, cx: &App) -> impl IntoElement + use<> {
    let theme = cx.theme();
    let access = if proc_info.injectable {
        "Injectable"
    } else if proc_info.accessible {
        "Elevated/Locked"
    } else {
        "Access Denied"
    };
    let integrity = proc_info
        .integrity_level
        .map_or_else(String::new, |lvl| format!("  •  {lvl}"));

    v_flex()
        .gap(px(2.0))
        .overflow_hidden()
        .child(
            div()
                .text_sm()
                .font_medium()
                .whitespace_nowrap()
                .text_color(theme.foreground)
                .child(proc_info.name.clone()),
        )
        .child(
            div()
                .text_xs()
                .whitespace_nowrap()
                .text_color(theme.muted_foreground)
                .child(format!("PID {}  •  {access}{integrity}", proc_info.pid)),
        )
}

fn render_arch_tag(arch: Option<Architecture>) -> impl IntoElement {
    let host = Architecture::host();
    match arch {
        Some(value) if value == host => Tag::success().xsmall().child(value.to_string()),
        Some(value) if value.is_wow64_from(host) => Tag::info().xsmall().child(value.to_string()),
        Some(value) => Tag::warning().xsmall().child(value.to_string()),
        None => Tag::secondary().xsmall().child("Locked"),
    }
}
