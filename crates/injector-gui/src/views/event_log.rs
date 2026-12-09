//! Virtualized live structured event and injection progress console panel.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled, TestSupportExt,
    UniformListScrollHandle, div, px, uniform_list,
};
use injector_app::event::{LogEntry, LogLevel};

use crate::app_state::AppState;

/// Renders the virtualized live event log console with uniform single-line rows.
pub fn render_event_log(
    state: &Entity<AppState>,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let count = state.read(cx).log_count();
    let log_state = state.clone();

    v_flex()
        .id("event-log-panel")
        .test_support()
        .flex_1()
        .w_full()
        .min_h(px(160.0))
        .p(px(14.0))
        .gap(px(8.0))
        .bg(theme.background)
        .child(render_log_header(state, count, cx))
        .child(
            div()
                .flex_1()
                .w_full()
                .overflow_hidden()
                .p(px(8.0))
                .rounded(px(6.0))
                .border_1()
                .border_color(theme.border)
                .bg(theme.muted)
                .child(
                    uniform_list("event-log-scroll", count, move |range, _window, cx| {
                        let snap = log_state.read(cx);
                        range
                            .filter_map(|idx| {
                                let entry = snap.log_at(idx)?;
                                Some(render_log_row(idx, entry, cx))
                            })
                            .collect()
                    })
                    .track_scroll(scroll_handle)
                    .size_full(),
                ),
        )
}

fn render_log_header(state: &Entity<AppState>, count: usize, cx: &App) -> impl IntoElement {
    let theme = cx.theme();
    let clear_state = state.clone();

    h_flex()
        .justify_between()
        .items_center()
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(theme.foreground)
                .child(format!("Event Console ({count})")),
        )
        .child(
            Button::new("clear-logs-btn")
                .ghost()
                .xsmall()
                .label("Clear")
                .on_click(move |_, _, cx| {
                    clear_state.update(cx, AppState::clear_logs);
                }),
        )
}

fn render_log_row(index: usize, entry: &LogEntry, cx: &App) -> impl IntoElement + use<> {
    let theme = cx.theme();
    let level_tag = match entry.level {
        LogLevel::Info => Tag::secondary().xsmall().child("INFO"),
        LogLevel::Success => Tag::success().xsmall().child("OK"),
        LogLevel::Warn => Tag::warning().xsmall().child("WARN"),
        LogLevel::Error => Tag::danger().xsmall().child("ERR"),
    };

    let stage_text = entry
        .stage
        .map_or_else(String::new, |stage| format!("[{stage}] "));

    h_flex()
        .id(ElementId::Name(format!("log-row-{index}").into()))
        .w_full()
        .h(px(24.0))
        .gap(px(8.0))
        .items_center()
        .overflow_hidden()
        .child(level_tag)
        .child(
            div()
                .flex_1()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_xs()
                .text_color(theme.foreground)
                .child(format!("{stage_text}{}", entry.message)),
        )
}
