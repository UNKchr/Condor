//! GPUI keyboard actions and keybindings for Condor.

use gpui_kit::{App, KeyBinding};

gpui_kit::actions!(
    condor,
    [
        RefreshProcesses,
        OpenDllDialog,
        TriggerInject,
        ClearLogs,
        FocusFilter,
        ToggleTheme,
        SelectPrevProcess,
        SelectNextProcess,
    ]
);

/// Registers Condor's default keyboard shortcuts on the GPUI application.
pub fn register_keybindings(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("f5", RefreshProcesses, Some("CondorWorkspace")),
        KeyBinding::new("ctrl-r", RefreshProcesses, Some("CondorWorkspace")),
        KeyBinding::new("ctrl-o", OpenDllDialog, Some("CondorWorkspace")),
        KeyBinding::new("ctrl-enter", TriggerInject, Some("CondorWorkspace")),
        KeyBinding::new("ctrl-l", ClearLogs, Some("CondorWorkspace")),
        KeyBinding::new("ctrl-f", FocusFilter, Some("CondorWorkspace")),
        KeyBinding::new("ctrl-shift-t", ToggleTheme, Some("CondorWorkspace")),
        KeyBinding::new("up", SelectPrevProcess, Some("CondorWorkspace")),
        KeyBinding::new("down", SelectNextProcess, Some("CondorWorkspace")),
    ]);
}
