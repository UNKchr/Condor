//! Condor visual identity: Obsidian Dark (default) & Crisp Light themes,
//! embedded brand logo image, and application version metadata.

use std::sync::{Arc, OnceLock};

use gpui_kit::component::theme::{ActiveTheme, Theme, ThemeColor, ThemeMode};
use gpui_kit::{App, Hsla, Image, ImageFormat, rgb, rgba};

/// Semantic version of Condor synchronized with the Cargo workspace.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded 128x128 Condor brand logo PNG bytes.
const CONDOR_LOGO_PNG: &[u8] = include_bytes!("../assets/condor-logo.png");

/// Returns a cached GPUI [`Image`] handle for the embedded Condor logo.
#[must_use]
pub fn condor_logo_image() -> Arc<Image> {
    static LOGO: OnceLock<Arc<Image>> = OnceLock::new();
    Arc::clone(LOGO.get_or_init(|| {
        Arc::new(Image::from_bytes(
            ImageFormat::Png,
            CONDOR_LOGO_PNG.to_vec(),
        ))
    }))
}

/// Initializes Condor's default Obsidian Dark theme on GPUI startup.
pub fn init_condor_theme(cx: &mut App) {
    apply_condor_theme(ThemeMode::Dark, cx);
}

/// Applies Condor's custom Dark or Light palette and refreshes all open windows.
pub fn apply_condor_theme(mode: ThemeMode, cx: &mut App) {
    Theme::change(mode, None, cx);
    Theme::update(cx, |theme| match mode {
        ThemeMode::Dark => apply_obsidian_dark(&mut theme.colors),
        ThemeMode::Light => apply_crisp_light(&mut theme.colors),
    });
}

/// Toggles between Obsidian Dark and Crisp Light modes, returning the active mode.
pub fn toggle_condor_theme(cx: &mut App) -> ThemeMode {
    let next = if cx.theme().is_dark() {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    };
    apply_condor_theme(next, cx);
    next
}

fn hex(code: u32) -> Hsla {
    rgb(code).into()
}

fn hexa(code: u32) -> Hsla {
    rgba(code).into()
}

/// Obsidian Dark palette inspired by the Condor emblem (`#0B0C10` + `#DF4F2B` accent).
fn apply_obsidian_dark(c: &mut ThemeColor) {
    c.background = hex(0x000B_0C10);
    c.foreground = hex(0x00F3_F4F6);
    c.sidebar = hex(0x0011_1319);
    c.sidebar_foreground = hex(0x00F3_F4F6);
    c.sidebar_border = hex(0x0022_2633);
    c.muted = hex(0x0015_1821);
    c.muted_foreground = hex(0x0094_9BAD);
    c.border = hex(0x0023_2836);
    c.input = hex(0x002C_3244);
    c.ring = hex(0x00DF_4F2B);
    c.accent = hex(0x001E_2330);
    c.accent_foreground = hex(0x00F8_FAFC);

    c.list = hex(0x0011_141B);
    c.list_hover = hex(0x001D_2230);
    c.list_active = hexa(0xDF4F_2B2B);
    c.list_active_border = hex(0x00DF_4F2B);

    c.primary = hex(0x00DF_4F2B);
    c.primary_hover = hex(0x00EC_5E3A);
    c.primary_active = hex(0x00C6_4120);
    c.primary_foreground = hex(0x00FF_FFFF);

    c.secondary = hex(0x001D_212D);
    c.secondary_hover = hex(0x0028_2E3E);
    c.secondary_active = hex(0x0017_1A24);
    c.secondary_foreground = hex(0x00E8_EBF2);

    sync_button_colors(c);
    apply_dark_status_colors(c);
}

fn apply_dark_status_colors(c: &mut ThemeColor) {
    c.success = hex(0x0016_A34A);
    c.success_foreground = hex(0x00F0_FDF4);
    c.info = hex(0x0002_84C7);
    c.info_foreground = hex(0x00F0_F9FF);
    c.warning = hex(0x00D9_7706);
    c.warning_foreground = hex(0x00FF_FBEB);
    c.danger = hex(0x00DC_2626);
    c.danger_foreground = hex(0x00FE_F2F2);
}

/// Crisp Light palette sharing Condor's vermilion accent and high-contrast row hover.
fn apply_crisp_light(c: &mut ThemeColor) {
    c.background = hex(0x00F8_F9FB);
    c.foreground = hex(0x0011_1318);
    c.sidebar = hex(0x00FF_FFFF);
    c.sidebar_foreground = hex(0x0011_1318);
    c.sidebar_border = hex(0x00E2_E6EE);
    c.muted = hex(0x00EF_F2F7);
    c.muted_foreground = hex(0x005B_6375);
    c.border = hex(0x00DC_E1EB);
    c.input = hex(0x00CB_D2E0);
    c.ring = hex(0x00D9_4826);
    c.accent = hex(0x00E9_EDF5);
    c.accent_foreground = hex(0x0011_1318);

    c.list = hex(0x00FF_FFFF);
    c.list_hover = hex(0x00EB_F0F8);
    c.list_active = hexa(0xDF4F_2B1C);
    c.list_active_border = hex(0x00D9_4826);

    c.primary = hex(0x00D9_4826);
    c.primary_hover = hex(0x00C2_3C1C);
    c.primary_active = hex(0x00AA_3216);
    c.primary_foreground = hex(0x00FF_FFFF);

    c.secondary = hex(0x00E6_EAF2);
    c.secondary_hover = hex(0x00D8_DEEA);
    c.secondary_active = hex(0x00CB_D2E0);
    c.secondary_foreground = hex(0x0016_1922);

    sync_button_colors(c);
    apply_light_status_colors(c);
}

fn sync_button_colors(c: &mut ThemeColor) {
    c.button = c.secondary;
    c.button_hover = c.secondary_hover;
    c.button_active = c.secondary_active;
    c.button_foreground = c.secondary_foreground;

    c.button_primary = c.primary;
    c.button_primary_hover = c.primary_hover;
    c.button_primary_active = c.primary_active;
    c.button_primary_foreground = c.primary_foreground;

    c.button_secondary = c.secondary;
    c.button_secondary_hover = c.secondary_hover;
    c.button_secondary_active = c.secondary_active;
    c.button_secondary_foreground = c.secondary_foreground;
}

fn apply_light_status_colors(c: &mut ThemeColor) {
    c.success = hex(0x0016_A34A);
    c.success_foreground = hex(0x00FF_FFFF);
    c.info = hex(0x0002_84C7);
    c.info_foreground = hex(0x00FF_FFFF);
    c.warning = hex(0x00D9_7706);
    c.warning_foreground = hex(0x00FF_FFFF);
    c.danger = hex(0x00DC_2626);
    c.danger_foreground = hex(0x00FF_FFFF);
}
