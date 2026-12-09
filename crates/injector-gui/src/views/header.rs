//! Top toolbar view: Condor branding, version, theme toggle, privilege status, and actions.

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Disableable, Sizable, StyledExt, h_flex};
use gpui_kit::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled, TestSupportExt,
    Window, div, img, px,
};
use injector_domain::model::process::{Architecture, PrivilegeLevel};
use injector_domain::model::progress::OperationState;

use crate::app_state::AppState;
use crate::theme::{APP_VERSION, condor_logo_image, toggle_condor_theme};

/// Renders the top application header bar.
pub fn render_header(
    state: &Entity<AppState>,
    on_browse: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let is_dark = theme.is_dark();
    let snap = state.read(cx);
    let privilege = snap.privilege();
    let op_state = snap.operation_state();
    let can_inject = snap.can_inject();

    h_flex()
        .id("condor-header")
        .w_full()
        .px(px(16.0))
        .py(px(10.0))
        .justify_between()
        .items_center()
        .bg(theme.sidebar)
        .border_b_1()
        .border_color(theme.border)
        .child(render_brand_badges(privilege, op_state, cx))
        .child(render_action_buttons(state, can_inject, is_dark, on_browse))
}

fn render_brand_badges(
    privilege: Option<PrivilegeLevel>,
    op_state: OperationState,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    h_flex()
        .gap(px(10.0))
        .items_center()
        .child(
            img(condor_logo_image())
                .id("condor-logo")
                .size(px(26.0))
                .rounded(px(6.0))
                .border_1()
                .border_color(theme.border),
        )
        .child(
            div()
                .text_base()
                .font_semibold()
                .text_color(theme.foreground)
                .child("Condor"),
        )
        .child(
            div()
                .id(ElementId::Name("version-badge".into()))
                .test_support()
                .child(
                    Tag::secondary()
                        .outline()
                        .xsmall()
                        .child(format!("v{APP_VERSION}")),
                ),
        )
        .child(
            Tag::secondary()
                .xsmall()
                .child(format!("Host {}", Architecture::host())),
        )
        .child(render_privilege_tag(privilege))
        .child(render_state_tag(op_state))
}

fn render_theme_toggle(is_dark: bool) -> impl IntoElement {
    let (theme_icon, theme_label) = if is_dark {
        (IconName::Sun, "Light")
    } else {
        (IconName::Moon, "Dark")
    };

    Button::new("theme-toggle-btn")
        .ghost()
        .small()
        .icon(theme_icon)
        .label(theme_label)
        .tooltip("Toggle Dark / Light mode (Ctrl+Shift+T)")
        .on_click(|_, _, cx| {
            let _ = toggle_condor_theme(cx);
        })
}

fn render_action_buttons(
    state: &Entity<AppState>,
    can_inject: bool,
    is_dark: bool,
    on_browse: impl Fn(&mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let refresh_state = state.clone();
    let inject_state = state.clone();

    h_flex()
        .gap(px(8.0))
        .items_center()
        .child(render_theme_toggle(is_dark))
        .child(
            Button::new("refresh-btn")
                .ghost()
                .small()
                .label("Refresh (F5)")
                .on_click(move |_, _, cx| {
                    refresh_state.update(cx, AppState::refresh_processes);
                }),
        )
        .child(
            Button::new("browse-dll-btn")
                .outline()
                .small()
                .label("Select DLL...")
                .on_click(move |_, window, cx| on_browse(window, cx)),
        )
        .child(
            Button::new("inject-btn")
                .primary()
                .small()
                .label("Inject DLL")
                .disabled(!can_inject)
                .on_click(move |_, _, cx| {
                    inject_state.update(cx, AppState::trigger_inject);
                }),
        )
}

fn render_privilege_tag(level: Option<PrivilegeLevel>) -> impl IntoElement {
    let (tag, label) = match level {
        Some(PrivilegeLevel::Elevated {
            se_debug_enabled: true,
        }) => (Tag::success(), "Elevated + SeDebug"),
        Some(PrivilegeLevel::Elevated {
            se_debug_enabled: false,
        }) => (Tag::warning(), "Elevated (No SeDebug)"),
        Some(PrivilegeLevel::Standard) => (Tag::secondary(), "Standard User"),
        None => (Tag::secondary(), "Token Pending"),
    };

    div()
        .id(ElementId::Name("privilege-badge".into()))
        .test_support()
        .child(tag.xsmall().child(label))
}

fn render_state_tag(state: OperationState) -> impl IntoElement {
    let (tag, label) = match state {
        OperationState::Idle => (Tag::secondary(), String::from("Idle")),
        OperationState::Inspecting => (Tag::info(), String::from("Inspecting PE")),
        OperationState::Injecting { pid, stage } => (Tag::info(), format!("PID {pid}: {stage}")),
        OperationState::Succeeded { pid } => (Tag::success(), format!("Injected PID {pid}")),
        OperationState::Failed => (Tag::danger(), String::from("Failed")),
    };

    div()
        .id(ElementId::Name("status-badge".into()))
        .test_support()
        .child(tag.xsmall().child(label))
}
