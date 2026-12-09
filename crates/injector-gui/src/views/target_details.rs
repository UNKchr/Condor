//! Compact cards showing selected target process details and latest verified injection outcome.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::{
    App, ClipboardItem, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, Styled,
    TestSupportExt, div, px,
};
use injector_app::event::LogLevel;
use injector_domain::model::injection::{InjectionOutcome, ModuleVerification};
use injector_domain::model::process::ProcessInfo;

use crate::app_state::AppState;

/// Renders selected process metadata (full path, PID/PPID, session, integrity level).
pub fn render_target_details(proc_info: &ProcessInfo, cx: &App) -> impl IntoElement {
    let theme = cx.theme();
    let exe_text = proc_info.executable_path.as_ref().map_or_else(
        || String::from("<path unavailable>"),
        |p| p.display().to_string(),
    );
    let summary = format_target_summary(proc_info);

    v_flex()
        .id(ElementId::Name("target-details-card".into()))
        .test_support()
        .w_full()
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.border)
        .bg(theme.muted)
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(theme.foreground)
                        .child(summary),
                )
                .child(render_injectable_tag(proc_info.injectable)),
        )
        .child(
            div()
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(exe_text),
        )
}

fn format_target_summary(proc_info: &ProcessInfo) -> String {
    let ppid = proc_info
        .parent_pid
        .map_or_else(|| String::from("-"), |p| p.to_string());
    let session = proc_info
        .session_id
        .map_or_else(|| String::from("-"), |s| s.to_string());
    let integrity = proc_info
        .integrity_level
        .map_or_else(|| String::from("Restricted"), |lvl| lvl.to_string());
    format!(
        "PID {}  •  PPID {ppid}  •  Session {session}  •  Integrity: {integrity}",
        proc_info.pid
    )
}

fn render_injectable_tag(injectable: bool) -> impl IntoElement {
    if injectable {
        Tag::success().xsmall().child("Injectable")
    } else {
        Tag::warning().xsmall().child("Elevation Needed")
    }
}

/// Renders the latest successful injection outcome with 64-bit base address and Copy button.
pub fn render_outcome_card(
    state: &Entity<AppState>,
    outcome: &InjectionOutcome,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    let (badge, addr_text, copy_value) = describe_verification(outcome.verification);

    h_flex()
        .id(ElementId::Name("last-outcome-card".into()))
        .test_support()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .justify_between()
        .items_center()
        .gap(px(8.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.success)
        .bg(theme.muted)
        .child(
            h_flex()
                .gap(px(8.0))
                .items_center()
                .overflow_hidden()
                .child(badge)
                .child(
                    div()
                        .text_xs()
                        .font_medium()
                        .whitespace_nowrap()
                        .text_color(theme.foreground)
                        .child(format!(
                            "PID {}  •  {addr_text}  •  {}ms",
                            outcome.target_pid,
                            outcome.elapsed.as_millis()
                        )),
                ),
        )
        .child(render_copy_base_btn(state, copy_value))
}

fn describe_verification(verification: ModuleVerification) -> (impl IntoElement, String, String) {
    match verification {
        ModuleVerification::Verified { base_address } => (
            Tag::success().xsmall().child("Verified 64-bit"),
            format!("Base: {base_address:#018x}"),
            format!("{base_address:#018x}"),
        ),
        ModuleVerification::ExitCodeOnly { exit_code_low32 } => (
            Tag::warning().xsmall().child("ExitCode Low32"),
            format!("Low32: {exit_code_low32:#010x}"),
            format!("{exit_code_low32:#010x}"),
        ),
    }
}

fn render_copy_base_btn(state: &Entity<AppState>, copy_value: String) -> impl IntoElement {
    let copy_state = state.clone();
    Button::new("copy-outcome-base-btn")
        .ghost()
        .xsmall()
        .label("Copy Base")
        .on_click(move |_, _, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(copy_value.clone()));
            copy_state.update(cx, |s, cx| {
                s.record_local_notice(
                    LogLevel::Info,
                    format!("Copied {copy_value} to clipboard"),
                    cx,
                );
            });
        })
}
