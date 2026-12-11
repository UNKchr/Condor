#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use injector_domain::model::injection::{
    InjectionMethod, InjectionRequest, is_system_critical_module,
};
use injector_domain::model::process::{Architecture, ProcessId};
use injector_domain::model::progress::{InjectionStage, OperationState};
use injector_domain::validation::{
    ValidationContext, validate_dll_path, validate_preliminary_request, validate_raw_path_hygiene,
};

fn sample_ctx() -> ValidationContext {
    ValidationContext {
        injector_arch: Architecture::X64,
        injector_pid: ProcessId::from_raw(1000),
    }
}

#[test]
fn break_state_machine_must_forbid_skipping_create_remote_thread_via_opening_process() {
    let pid = ProcessId::from_raw(4242);
    let opening = OperationState::Injecting {
        pid,
        stage: InjectionStage::OpeningProcess,
    };

    // Attack: jump straight from OpeningProcess -> Completed, bypassing memory alloc, write,
    // symbol resolution, CreateRemoteThread, Wait, and VerifyingModule, then transition to Succeeded.
    let jumped = opening.transition_to(OperationState::Injecting {
        pid,
        stage: InjectionStage::Completed,
    });
    assert!(
        jumped.is_err(),
        "State machine allowed skipping CreateRemoteThread entirely via OpeningProcess -> Completed: {jumped:?}"
    );
}

#[test]
fn break_is_system_critical_module_must_catch_paths_streams_trailing_dots_and_stems() {
    let disguised_critical = [
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\SysWOW64\ntdll.dll",
        r"\\?\C:\Windows\System32\kernelbase.dll",
        "kernel32.dll.",
        "kernel32.dll:hidden_stream",
        "kernel32",
        "NTDLL",
        "\"kernel32.dll\"",
    ];

    for input in disguised_critical {
        assert!(
            is_system_critical_module(input),
            "is_system_critical_module bypassed for disguised critical module '{input}'"
        );
    }
}

#[test]
fn break_validate_dll_path_must_reject_win32_illegal_and_control_characters() {
    let illegal_paths = [
        r"C:\Payloads\evil*.dll",
        r"C:\Payloads\evil?.dll",
        r"C:\Payloads\evil<bad>.dll",
        r"C:\Payloads\evil|pipe.dll",
        "C:\\Payloads\\evil\"quote\".dll",
        "C:\\Payloads\\evil\nline.dll",
        "C:\\Payloads\\evil\rtab.dll",
        "C:\\Payloads\\evil\x07bell.dll",
    ];

    for raw in illegal_paths {
        let res = validate_dll_path(Path::new(raw));
        assert!(
            res.is_err(),
            "validate_dll_path accepted Win32-illegal or control character path '{raw}': {res:?}"
        );
    }
}

#[test]
fn break_validate_raw_path_hygiene_must_reject_nt_object_namespace_and_forward_verbatim() {
    let hostile_raw = [
        r"\??\PIPE\condor_pipe",
        r"\??\GLOBALROOT\Device\HarddiskVolume1\evil.dll",
        r"//?/C:/Payloads/evil.dll",
    ];

    for raw in hostile_raw {
        let req = InjectionRequest::new(
            ProcessId::from_raw(2048),
            PathBuf::from(raw),
            InjectionMethod::LoadLibraryW,
        );
        let res_prelim = validate_preliminary_request(sample_ctx(), &req);
        let res_hygiene = validate_raw_path_hygiene(Path::new(raw));
        assert!(
            res_prelim.is_err() && res_hygiene.is_err(),
            "raw path hygiene accepted NT object / forward-verbatim path '{raw}': prelim={res_prelim:?}, hygiene={res_hygiene:?}"
        );
    }
}

#[test]
fn break_validate_dll_path_must_reject_paths_exceeding_win32_unicode_string_limit() {
    // Win32 UNICODE_STRING holds at most 32,767 UTF-16 code units (65,534 bytes).
    let oversized = format!(r"C:\{}\payload.dll", "a".repeat(40_000));
    let res = validate_dll_path(Path::new(&oversized));
    assert!(
        res.is_err(),
        "validate_dll_path accepted a 40,014-char path exceeding Win32 UNICODE_STRING limit (32,767): {res:?}"
    );
}
