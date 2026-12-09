//! Top toolbar view: Condor branding, version, theme toggle, privilege status, UAC, and actions.

use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Disableable, Sizable, StyledExt, h_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled, TestSupportExt,
    Window, div, img, px,
};
use injector_app::event::LogLevel;
use injector_domain::error::DomainError;
use injector_domain::model::process::{Architecture, PrivilegeLevel};
use injector_domain::model::progress::OperationState;

use crate::app_state::AppState;
use crate::state_types::InjectReadiness;
use crate::theme::{APP_VERSION, condor_logo_image, toggle_condor_theme};

/// Optional callback invoked when the user clicks "Elevate (UAC)".
pub type ElevateCallback = Arc<dyn Fn() -> Result<(), DomainError> + Send + Sync>;

/// Renders the top application header bar.
pub fn render_header(
    state: &Entity<AppState>,
    on_browse: impl Fn(&mut Window, &mut App) + 'static,
    on_elevate: Option<ElevateCallback>,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let is_dark = theme.is_dark();
    let snap = state.read(cx);
    let privilege = snap.privilege();
    let op_state = snap.operation_state();
    let readiness = snap.inject_readiness();
    let show_elevate = privilege == Some(PrivilegeLevel::Standard) && on_elevate.is_some();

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
        .child(render_action_buttons(
            state,
            readiness,
            is_dark,
            show_elevate.then_some(on_elevate).flatten(),
            on_browse,
        ))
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

fn render_elevate_button(state: &Entity<AppState>, cb: ElevateCallback) -> impl IntoElement {
    let elevate_state = state.clone();
    Button::new("elevate-uac-btn")
        .warning()
        .small()
        .label("Elevate (UAC)")
        .tooltip("Relaunch Condor as Administrator")
        .on_click(move |_, _, cx| match cb() {
            Ok(()) => cx.quit(),
            Err(err) => {
                elevate_state.update(cx, |s, cx| {
                    s.record_local_notice(LogLevel::Warn, err.to_string(), cx);
                });
            }
        })
}

fn render_action_buttons(
    state: &Entity<AppState>,
    readiness: InjectReadiness,
    is_dark: bool,
    elevate_cb: Option<ElevateCallback>,
    on_browse: impl Fn(&mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let refresh_state = state.clone();
    let inject_state = state.clone();
    let (can_inject, inject_tooltip) = match readiness {
        InjectReadiness::Ready => (true, String::from("Inject payload DLL (Ctrl+Enter)")),
        InjectReadiness::Blocked(reason) => (false, reason.to_string()),
    };

    h_flex()
        .gap(px(8.0))
        .items_center()
        .when_some(elevate_cb, |this, cb| {
            this.child(render_elevate_button(state, cb))
        })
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
                .tooltip(inject_tooltip)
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
