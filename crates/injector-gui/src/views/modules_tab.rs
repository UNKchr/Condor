//! Virtualized loaded-modules inspector tab with remote `FreeLibrary` Eject action.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Disableable, Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::{
    AnyElement, App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled,
    TestSupportExt, UniformListScrollHandle, div, px, uniform_list,
};
use injector_domain::model::injection::LoadedModule;

use crate::app_state::AppState;

/// Renders the Loaded Modules tab for the selected target process.
pub fn render_modules_tab(
    state: &Entity<AppState>,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let (count, loading, error_msg, has_target) = {
        let snap = state.read(cx);
        (
            snap.loaded_modules().len(),
            snap.modules_loading(),
            snap.modules_error().map(str::to_owned),
            snap.selected_process().is_some(),
        )
    };

    v_flex()
        .id("modules-tab-panel")
        .test_support()
        .flex_1()
        .w_full()
        .min_h(px(140.0))
        .gap(px(8.0))
        .child(render_modules_header(
            state,
            has_target,
            loading,
            error_msg.as_deref(),
            count,
            cx,
        ))
        .child(render_modules_list(state, count, scroll_handle, cx))
}

fn render_modules_header(
    state: &Entity<AppState>,
    has_target: bool,
    loading: bool,
    error_msg: Option<&str>,
    count: usize,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let refresh_state = state.clone();
    let caption_color = if error_msg.is_some() {
        theme.danger
    } else {
        theme.muted_foreground
    };
    h_flex()
        .justify_between()
        .items_center()
        .child(
            div()
                .id(ElementId::Name("modules-status-caption".into()))
                .test_support()
                .text_xs()
                .text_color(caption_color)
                .child(status_caption(has_target, loading, error_msg, count)),
        )
        .child(
            Button::new("refresh-modules-btn")
                .ghost()
                .xsmall()
                .label("Refresh Modules")
                .disabled(!has_target || loading)
                .on_click(move |_, _, cx| {
                    refresh_state.update(cx, AppState::refresh_modules);
                }),
        )
}

fn render_modules_list(
    state: &Entity<AppState>,
    count: usize,
    scroll_handle: &UniformListScrollHandle,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let list_state = state.clone();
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
            uniform_list("modules-scroll-list", count, move |range, _window, cx| {
                let snap = list_state.read(cx);
                let eject_busy = snap.eject_in_flight() || snap.operation_state().is_busy();
                let modules = snap.loaded_modules();
                range
                    .filter_map(|idx| {
                        let module = modules.get(idx)?;
                        Some(render_module_row(&list_state, idx, module, eject_busy, cx))
                    })
                    .collect()
            })
            .track_scroll(scroll_handle)
            .size_full(),
        )
}

fn status_caption(
    has_target: bool,
    loading: bool,
    error_msg: Option<&str>,
    count: usize,
) -> String {
    if !has_target {
        String::from("Select an accessible target process to inspect loaded DLLs.")
    } else if loading {
        String::from("Loading remote module list…")
    } else if let Some(err) = error_msg {
        format!("Failed to load modules: {err}")
    } else {
        format!("{count} loaded modules (critical Windows DLLs are protected from Eject)")
    }
}

fn render_module_row(
    state: &Entity<AppState>,
    index: usize,
    module: &LoadedModule,
    eject_busy: bool,
    cx: &App,
) -> impl IntoElement + use<> {
    let theme = cx.theme();
    let base = module.base_address;
    let size_kib = module.image_size / 1024;

    h_flex()
        .id(ElementId::Name(format!("module-row-{index}").into()))
        .test_support()
        .w_full()
        .h(px(28.0))
        .gap(px(8.0))
        .justify_between()
        .items_center()
        .overflow_hidden()
        .child(
            h_flex()
                .flex_1()
                .gap(px(8.0))
                .items_center()
                .overflow_hidden()
                .child(
                    div()
                        .text_xs()
                        .font_medium()
                        .whitespace_nowrap()
                        .text_color(theme.foreground)
                        .child(module.name.clone()),
                )
                .child(
                    div()
                        .text_xs()
                        .whitespace_nowrap()
                        .text_color(theme.muted_foreground)
                        .child(format!("{base:#018x}  •  {size_kib} KiB")),
                ),
        )
        .child(render_eject_action(state, index, module, eject_busy))
}

fn render_eject_action(
    state: &Entity<AppState>,
    index: usize,
    module: &LoadedModule,
    eject_busy: bool,
) -> AnyElement {
    if module.is_system_critical {
        return Tag::secondary().xsmall().child("System").into_any_element();
    }
    let eject_state = state.clone();
    let base = module.base_address;
    let name = module.name.clone();
    Button::new(ElementId::Name(format!("eject-mod-{index}").into()))
        .danger()
        .xsmall()
        .label("Eject")
        .tooltip("Unload DLL from target process via FreeLibrary")
        .disabled(eject_busy)
        .on_click(move |_, _, cx| {
            eject_state.update(cx, |s, cx| s.eject_module(base, name.clone(), cx));
        })
        .into_any_element()
}
