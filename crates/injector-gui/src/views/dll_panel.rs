//! DLL payload selection and PE32/PE32+ metadata inspection panel.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled,
    TestSupportExt, Window, div, px,
};
use injector_domain::error::DomainError;
use injector_domain::model::pe::PeMetadata;
use injector_domain::model::process::{Architecture, ProcessInfo};

use crate::app_state::AppState;

/// Renders the DLL selector and PE metadata inspector panel.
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
    let last_error = snap.last_error().cloned();

    v_flex()
        .id("pe-panel")
        .test_support()
        .w_full()
        .p(px(14.0))
        .gap(px(10.0))
        .border_b_1()
        .border_color(theme.border)
        .bg(theme.background)
        .child(render_panel_title(selected_proc.as_ref(), cx))
        .child(render_path_bar(state, dll_input, on_browse))
        .child(render_pe_summary(pe_meta.as_ref(), cx))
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

fn render_pe_summary(pe: Option<&PeMetadata>, cx: &App) -> AnyElement {
    let theme = cx.theme();
    let Some(meta) = pe else {
        return div()
            .p(px(10.0))
            .rounded(px(6.0))
            .border_1()
            .border_color(theme.border)
            .text_xs()
            .text_color(theme.muted_foreground)
            .child("Select or enter a DLL path to inspect PE32/PE32+ headers.")
            .into_any_element();
    };

    v_flex()
        .id("pe-metadata-card")
        .test_support()
        .p(px(10.0))
        .gap(px(6.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.border)
        .bg(theme.muted)
        .child(render_pe_tags(meta))
        .child(div().text_xs().text_color(theme.foreground).child(format!(
            "Size: {} bytes  •  ImageSize: {:#x}  •  EntryPoint RVA: {:#x}  •  Sections: {}",
            meta.file_size, meta.image_size, meta.entry_point_rva, meta.section_count
        )))
        .into_any_element()
}

fn render_pe_tags(meta: &PeMetadata) -> impl IntoElement {
    let dll_tag = if meta.is_dll {
        Tag::success().xsmall().child("IMAGE_FILE_DLL")
    } else {
        Tag::danger().xsmall().child("NOT A DLL")
    };
    let arch_tag = if meta.architecture == Architecture::host() {
        Tag::success().xsmall().child(meta.architecture.to_string())
    } else {
        Tag::danger()
            .xsmall()
            .child(format!("Mismatch: {}", meta.architecture))
    };

    h_flex()
        .gap(px(6.0))
        .items_center()
        .child(dll_tag)
        .child(arch_tag)
        .child(Tag::secondary().xsmall().child(meta.format.to_string()))
        .child(Tag::secondary().xsmall().child(meta.subsystem.to_string()))
        .when(meta.is_dotnet, |this| {
            this.child(Tag::warning().xsmall().child("CLR/.NET"))
        })
}
