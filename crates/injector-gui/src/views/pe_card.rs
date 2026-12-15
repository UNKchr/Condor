//! PE32/PE32+ metadata summary card (dependencies, CLR `IL-Only`, SHA-256 copy).

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::theme::ActiveTheme;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, App, ClipboardItem, Entity, InteractiveElement, IntoElement, ParentElement, Styled,
    TestSupportExt, div, px,
};
use injector_app::event::LogLevel;
use injector_domain::model::pe::{DependencyStatus, PeMetadata};
use injector_domain::model::process::Architecture;

use crate::app_state::AppState;

/// Renders the PE32/PE32+ header metadata card or an empty-state prompt.
pub fn render_pe_summary(
    state: &Entity<AppState>,
    pe: Option<&PeMetadata>,
    target_arch: Option<Architecture>,
    cx: &App,
) -> AnyElement {
    let theme = cx.theme();
    let Some(meta) = pe else {
        return div()
            .p(px(10.0))
            .rounded(px(6.0))
            .border_1()
            .border_color(theme.border)
            .text_xs()
            .text_color(theme.muted_foreground)
            .child("Select, enter, or drag & drop a DLL file to inspect PE32/PE32+ headers.")
            .into_any_element();
    };
    let missing_line = format_missing_deps(meta);

    v_flex()
        .id("pe-metadata-card")
        .test_support()
        .p(px(10.0))
        .gap(px(5.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(theme.border)
        .bg(theme.muted)
        .child(render_pe_tags(meta, target_arch))
        .child(div().text_xs().text_color(theme.foreground).child(format!(
            "Size: {} B  •  ImageSize: {:#x}  •  Entry RVA: {:#x}  •  Sections: {}  •  Imports: {}",
            meta.file_size,
            meta.image_size,
            meta.entry_point_rva,
            meta.section_count,
            meta.dependencies.len()
        )))
        .when_some(missing_line, |this, text| {
            this.child(div().text_xs().text_color(theme.danger).child(text))
        })
        .when_some(meta.sha256.clone(), |this, hash| {
            this.child(render_sha256_row(state, hash, cx))
        })
        .into_any_element()
}

fn format_missing_deps(meta: &PeMetadata) -> Option<String> {
    let missing: Vec<&str> = meta
        .dependencies
        .iter()
        .filter(|dep| dep.status == DependencyStatus::Missing)
        .map(|dep| dep.name.as_str())
        .collect();
    (!missing.is_empty()).then(|| format!("Missing dependencies: {}", missing.join(", ")))
}

fn render_sha256_row(state: &Entity<AppState>, hash: String, cx: &App) -> impl IntoElement {
    let theme = cx.theme();
    let copy_state = state.clone();
    let short: String = hash.chars().take(16).collect();
    h_flex()
        .justify_between()
        .items_center()
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(format!("SHA-256: {short}…")),
        )
        .child(
            Button::new("copy-sha256-btn")
                .ghost()
                .xsmall()
                .label("Copy SHA-256")
                .on_click(move |_, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(hash.clone()));
                    copy_state.update(cx, |s, cx| {
                        s.record_local_notice(
                            LogLevel::Info,
                            String::from("Copied PE SHA-256 digest to clipboard"),
                            cx,
                        );
                    });
                }),
        )
}

fn render_pe_tags(meta: &PeMetadata, target_arch: Option<Architecture>) -> impl IntoElement {
    let dll_tag = if meta.is_dll {
        Tag::success().xsmall().child("IMAGE_FILE_DLL")
    } else {
        Tag::danger().xsmall().child("NOT A DLL")
    };
    let arch_tag = build_pe_arch_tag(meta.architecture, target_arch);
    let missing_count = meta.missing_dependency_count();

    h_flex()
        .gap(px(6.0))
        .items_center()
        .child(dll_tag)
        .child(arch_tag)
        .child(Tag::secondary().xsmall().child(meta.format.to_string()))
        .child(Tag::secondary().xsmall().child(meta.subsystem.to_string()))
        .when(meta.is_dotnet_il_only, |this| {
            this.child(Tag::warning().xsmall().child("CLR IL-Only"))
        })
        .when(meta.is_dotnet && !meta.is_dotnet_il_only, |this| {
            this.child(Tag::warning().xsmall().child("CLR/.NET"))
        })
        .when(missing_count > 0, |this| {
            this.child(
                Tag::danger()
                    .xsmall()
                    .child(format!("{missing_count} Missing Deps")),
            )
        })
}

fn build_pe_arch_tag(
    dll_arch: Architecture,
    target_arch: Option<Architecture>,
) -> impl IntoElement {
    let host = Architecture::host();
    match target_arch {
        Some(target) if dll_arch == target && host.can_inject_into(target) => {
            let label = if target.is_wow64_from(host) {
                format!("{dll_arch} (WoW64)")
            } else {
                dll_arch.to_string()
            };
            Tag::success().xsmall().child(label)
        }
        Some(target) => Tag::danger()
            .xsmall()
            .child(format!("Mismatch: {dll_arch} != {target}")),
        None if host.can_inject_into(dll_arch) => {
            let label = if dll_arch.is_wow64_from(host) {
                format!("{dll_arch} (WoW64)")
            } else {
                dll_arch.to_string()
            };
            Tag::success().xsmall().child(label)
        }
        None => Tag::danger()
            .xsmall()
            .child(format!("Unsupported: {dll_arch}")),
    }
}
