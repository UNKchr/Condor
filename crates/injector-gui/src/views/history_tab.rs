//! Virtualized injection history tab synchronized with `injector-app::history::EventHistory`.

use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled, TestSupportExt,
    UniformListScrollHandle, div, px, uniform_list,
};
use injector_app::history::InjectionRecord;

use crate::app_state::AppState;
use crate::state_types::format_utc_hms;

/// Renders the Injection History tab showing recorded attempts in reverse chronological order.
pub fn render_history_tab(
    state: &Entity<AppState>,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let count = state.read(cx).history().len();
    let caption = if count == 0 {
        String::from("No injection attempts recorded yet in this session.")
    } else {
        format!("{count} recorded injection attempts (newest first)")
    };

    v_flex()
        .id("history-tab-panel")
        .test_support()
        .flex_1()
        .w_full()
        .min_h(px(140.0))
        .gap(px(8.0))
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(caption),
        )
        .child(render_history_list(state, count, scroll_handle, cx))
}

fn render_history_list(
    state: &Entity<AppState>,
    count: usize,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let hist_state = state.clone();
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
            uniform_list("history-scroll-list", count, move |range, _window, cx| {
                let snap = hist_state.read(cx);
                let records = snap.history();
                let total = records.len();
                range
                    .filter_map(|idx| {
                        let rev_idx = total.checked_sub(1 + idx)?;
                        let record = records.get(rev_idx)?;
                        Some(render_history_row(idx, record, cx))
                    })
                    .collect()
            })
            .track_scroll(scroll_handle)
            .size_full(),
        )
}

fn render_history_row(
    index: usize,
    record: &InjectionRecord,
    cx: &App,
) -> impl IntoElement + use<> {
    let theme = cx.theme();
    let ts = format_utc_hms(record.timestamp);
    let status_tag = if record.succeeded {
        Tag::success().xsmall().child("OK")
    } else {
        Tag::danger().xsmall().child("ERR")
    };
    let dll_name = record.dll_path.file_name().map_or_else(
        || record.dll_path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );

    h_flex()
        .id(ElementId::Name(format!("history-row-{index}").into()))
        .test_support()
        .w_full()
        .h(px(26.0))
        .gap(px(8.0))
        .items_center()
        .overflow_hidden()
        .child(
            div()
                .text_xs()
                .whitespace_nowrap()
                .text_color(theme.muted_foreground)
                .child(ts),
        )
        .child(status_tag)
        .child(
            div()
                .text_xs()
                .font_medium()
                .whitespace_nowrap()
                .text_color(theme.foreground)
                .child(format!("PID {}  •  {dll_name}", record.target_pid)),
        )
        .child(
            div()
                .flex_1()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(record.summary.clone()),
        )
}
