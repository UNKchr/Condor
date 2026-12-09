//! Tabbed bottom diagnostics panel uniting Event Console, Loaded Modules, and History.

use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, v_flex};
use gpui_kit::{
    AnyElement, App, Entity, InteractiveElement, IntoElement, ParentElement, Styled,
    TestSupportExt, UniformListScrollHandle, px,
};

use crate::app_state::AppState;
use crate::state_types::BottomTab;
use crate::views::event_log::render_event_log;
use crate::views::history_tab::render_history_tab;
use crate::views::modules_tab::render_modules_tab;

/// Scroll handles owned by `CondorWorkspace` for the three virtualized bottom tabs.
#[derive(Debug)]
pub struct BottomScrollHandles<'a> {
    pub logs: &'a UniformListScrollHandle,
    pub modules: &'a UniformListScrollHandle,
    pub history: &'a UniformListScrollHandle,
}

/// Renders the tabbed diagnostics area below the PE Inspector panel.
pub fn render_bottom_tabs(
    state: &Entity<AppState>,
    scrolls: &BottomScrollHandles<'_>,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let (active_tab, log_count, mod_count, hist_count) = {
        let snap = state.read(cx);
        (
            snap.active_tab(),
            snap.log_count(),
            snap.loaded_modules().len(),
            snap.history().len(),
        )
    };
    let tab_state = state.clone();

    let body: AnyElement = match active_tab {
        BottomTab::Console => render_event_log(state, scrolls.logs, cx).into_any_element(),
        BottomTab::Modules => render_modules_tab(state, scrolls.modules, cx).into_any_element(),
        BottomTab::History => render_history_tab(state, scrolls.history, cx).into_any_element(),
    };

    v_flex()
        .id("bottom-tabs-panel")
        .test_support()
        .flex_1()
        .w_full()
        .overflow_hidden()
        .p(px(12.0))
        .gap(px(8.0))
        .bg(theme.background)
        .child(
            TabBar::new("diagnostics-tab-bar")
                .underline()
                .small()
                .selected_index(active_tab.index())
                .on_click(move |idx, _window, cx| {
                    let tab = BottomTab::from_index(*idx);
                    tab_state.update(cx, |s, cx| s.set_active_tab(tab, cx));
                })
                .child(Tab::new().label(format!("Event Console ({log_count})")))
                .child(Tab::new().label(format!("Loaded Modules ({mod_count})")))
                .child(Tab::new().label(format!("History ({hist_count})"))),
        )
        .child(body)
}
