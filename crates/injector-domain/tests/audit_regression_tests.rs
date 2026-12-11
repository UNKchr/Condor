#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use injector_domain::error::DomainError;
use injector_domain::model::injection::is_system_critical_module;
use injector_domain::model::process::ProcessId;
use injector_domain::model::progress::{InjectionStage, OperationState};
use injector_domain::validation::{validate_dll_path, validate_raw_path_hygiene};

#[test]
fn state_machine_forbids_skipping_create_remote_thread_via_early_stages() {
    let pid = ProcessId::from_raw(4242);
    for early_stage in [
        InjectionStage::Validating,
        InjectionStage::OpeningProcess,
        InjectionStage::AllocatingRemoteMemory,
        InjectionStage::WritingPayload,
        InjectionStage::ResolvingEntryPoint,
    ] {
        let state = OperationState::Injecting {
            pid,
            stage: early_stage,
        };
        let res = state.transition_to(OperationState::Injecting {
            pid,
            stage: InjectionStage::Completed,
        });
        assert!(matches!(
            res,
            Err(DomainError::InvalidStateTransition { .. })
        ));
    }

    let after_thread = OperationState::Injecting {
        pid,
        stage: InjectionStage::CreatingRemoteThread,
    };
    assert!(
        after_thread
            .transition_to(OperationState::Injecting {
                pid,
                stage: InjectionStage::Completed,
            })
            .is_ok()
    );
}

#[test]
fn is_system_critical_module_catches_paths_streams_trailing_dots_quotes_and_stems() {
    for disguised in [
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\SysWOW64\ntdll.dll",
        r"\\?\C:\Windows\System32\kernelbase.dll",
        "kernel32.dll.",
        "kernel32.dll:hidden_stream",
        "kernel32",
        "NTDLL",
        "\"kernel32.dll\"",
        r"C:\Games\ac_client.exe",
        "wow64cpu",
    ] {
        assert!(
            is_system_critical_module(disguised),
            "expected critical module guard to block '{disguised}'"
        );
    }
    assert!(!is_system_critical_module("ac_probe.dll"));
    assert!(!is_system_critical_module(r"C:\Lab\test_payload.dll"));
}

#[test]
fn path_rules_reject_win32_illegal_control_nt_namespace_and_overlong_paths() {
    for bad in [
        r"C:\Lab\evil*.dll",
        r"C:\Lab\evil?.dll",
        r"C:\Lab\evil<bad>.dll",
        r"C:\Lab\evil|pipe.dll",
        "C:\\Lab\\evil\"quote\".dll",
        "C:\\Lab\\bad\nline.dll",
        "C:\\Lab\\bad\rline.dll",
        "C:\\Lab\\bad\x07bell.dll",
    ] {
        assert!(
            validate_dll_path(Path::new(bad)).is_err(),
            "expected illegal char rejection for '{bad:?}'"
        );
    }

    for bad_ns in [
        r"\??\PIPE\condor_pipe",
        r"\??\GLOBALROOT\Device\HarddiskVolume1\a.dll",
        "//?/C:/Lab/payload.dll",
    ] {
        assert!(
            validate_raw_path_hygiene(Path::new(bad_ns)).is_err(),
            "expected namespace rejection for '{bad_ns}'"
        );
    }

    let overlong = format!(r"C:\Lab\{}.dll", "a".repeat(40_000));
    assert!(validate_dll_path(&PathBuf::from(overlong)).is_err());
}
