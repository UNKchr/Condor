//! Virtualized live structured event console with timestamps, level filters, and clipboard export.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::{
    App, ClipboardItem, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled,
    TestSupportExt, UniformListScrollHandle, div, px, uniform_list,
};
use injector_app::event::{LogEntry, LogLevel};

use crate::app_state::AppState;
use crate::state_types::{LogFilter, format_utc_hms};

/// Renders the virtualized live event log console with uniform single-line rows.
pub fn render_event_log(
    state: &Entity<AppState>,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let (total_count, filtered_count, active_filter) = {
        let snap = state.read(cx);
        (
            snap.log_count(),
            snap.filtered_logs().len(),
            snap.log_filter(),
        )
    };

    v_flex()
        .id("event-log-panel")
        .test_support()
        .flex_1()
        .w_full()
        .min_h(px(140.0))
        .gap(px(8.0))
        .child(render_log_toolbar(state, total_count, active_filter))
        .child(render_log_list(state, filtered_count, scroll_handle, cx))
}

fn render_log_list(
    state: &Entity<AppState>,
    filtered_count: usize,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let log_state = state.clone();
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
            uniform_list(
                "event-log-scroll",
                filtered_count,
                move |range, _window, cx| {
                    let snap = log_state.read(cx);
                    let filtered = snap.filtered_logs();
                    range
                        .filter_map(|idx| Some(render_log_row(idx, filtered.get(idx)?, cx)))
                        .collect()
                },
            )
            .track_scroll(scroll_handle)
            .size_full(),
        )
}

fn render_log_toolbar(
    state: &Entity<AppState>,
    count: usize,
    active_filter: LogFilter,
) -> impl IntoElement {
    h_flex()
        .justify_between()
        .items_center()
        .child(render_log_filter_group(state, count, active_filter))
        .child(render_log_action_group(state))
}

fn render_log_filter_group(
    state: &Entity<AppState>,
    count: usize,
    active_filter: LogFilter,
) -> impl IntoElement {
    h_flex()
        .gap(px(4.0))
        .items_center()
        .child(render_filter_btn(
            state,
            "log-filter-all-btn",
            format!("All ({count})"),
            LogFilter::All,
            active_filter,
        ))
        .child(render_filter_btn(
            state,
            "log-filter-warn-btn",
            String::from("Warn+"),
            LogFilter::WarnAndError,
            active_filter,
        ))
        .child(render_filter_btn(
            state,
            "log-filter-err-btn",
            String::from("Errors"),
            LogFilter::ErrorsOnly,
            active_filter,
        ))
}

fn render_log_action_group(state: &Entity<AppState>) -> impl IntoElement {
    let copy_state = state.clone();
    let clear_state = state.clone();
    h_flex()
        .gap(px(6.0))
        .items_center()
        .child(
            Button::new("copy-logs-btn")
                .ghost()
                .xsmall()
                .label("Copy")
                .on_click(move |_, _, cx| {
                    let text = copy_state.read(cx).format_visible_logs_text();
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                }),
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

fn render_filter_btn(
    state: &Entity<AppState>,
    id: &'static str,
    label: String,
    target: LogFilter,
    active: LogFilter,
) -> impl IntoElement {
    let st = state.clone();
    let btn = Button::new(id).xsmall().label(label);
    let styled = if target == active {
        btn.secondary()
    } else {
        btn.ghost()
    };
    styled.on_click(move |_, _, cx| {
        st.update(cx, |s, cx| s.set_log_filter(target, cx));
    })
}

fn render_log_row(index: usize, entry: &LogEntry, cx: &App) -> impl IntoElement + use<> {
    let theme = cx.theme();
    let level_tag = match entry.level {
        LogLevel::Info => Tag::secondary().xsmall().child("INFO"),
        LogLevel::Success => Tag::success().xsmall().child("OK"),
        LogLevel::Warn => Tag::warning().xsmall().child("WARN"),
        LogLevel::Error => Tag::danger().xsmall().child("ERR"),
    };
    let ts = format_utc_hms(entry.timestamp);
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
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .whitespace_nowrap()
                .child(ts),
        )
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
