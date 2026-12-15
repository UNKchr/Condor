#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::time::Duration;

use common::{TempDirGuard, TestTargetGuard, ensure_e2e_artifacts, host_ctx, unique_temp_dir};
use injector_domain::error::DomainError;
use injector_domain::model::injection::{InjectionMethod, InjectionRequest, ModuleVerification};
use injector_domain::model::pe::DependencyStatus;
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::module_inspector::ModuleEjector;
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::{InjectionStrategy, NoopProgressSink};
use injector_domain::validation::validate_injection_request;
use injector_win32::pe::inspector::Win32PeInspector;
use injector_win32::process::enumerator::Win32ProcessEnumerator;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::strategy::eject::Win32ModuleEjector;
use injector_win32::strategy::load_library::LoadLibraryWStrategy;
use injector_win32::utf16::normalize_windows_path;

#[test]
fn e2e_extreme_ejector_must_not_unload_real_dll_when_caller_gives_mismatched_module_name()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_e2e_artifacts()?;
    let target = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let info = Win32ProcessEnumerator
        .find_by_pid(target.pid())?
        .ok_or(DomainError::ProcessNotFound { pid: target.pid() })?;

    let canonical_dll = normalize_windows_path(&artifacts.payload_dll)?;
    let pe_meta = Win32PeInspector.inspect(&canonical_dll)?;
    let req = InjectionRequest::new(
        target.pid(),
        canonical_dll.clone(),
        InjectionMethod::LoadLibraryW,
    );
    let validated = validate_injection_request(host_ctx(), &req, &info, &pe_meta, canonical_dll)?;
    let mut sink = NoopProgressSink;
    let outcome =
        LoadLibraryWStrategy::default().inject(&Win32ProcessOpener, &validated, &mut sink)?;
    let ModuleVerification::Verified { base_address } = outcome.verification else {
        return Err(String::from("expected Verified module base address").into());
    };

    // Pass the live base address of test_payload.dll, but request "completely_other.dll".
    let eject_res = Win32ModuleEjector::default().eject(
        &Win32ProcessOpener,
        target.pid(),
        base_address,
        "completely_other.dll",
        info.creation_time,
        Duration::from_secs(5),
    );
    assert!(
        eject_res.is_err(),
        "E2E Win32ModuleEjector unloaded real test_payload.dll even though caller requested \
         mismatched module name 'completely_other.dll': {eject_res:?}"
    );
    Ok(())
}

#[test]
fn e2e_extreme_win32_pe_inspector_on_disk_must_not_probe_absolute_import_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("e2e_import_probe");
    let _cleanup = TempDirGuard(dir.clone());
    fs::create_dir_all(&dir)?;

    let mut buf = vec![0_u8; 0x1000];
    buf[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(&0x0000_4550_u32.to_le_bytes());
    buf[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    buf[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    buf[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());
    buf[0x96..0x98].copy_from_slice(&0x2002_u16.to_le_bytes());
    let opt = 0x98;
    buf[opt..opt + 2].copy_from_slice(&0x020B_u16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x2000_u32.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x4000_u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x400_u32.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());
    buf[opt + 120..opt + 124].copy_from_slice(&0x2000_u32.to_le_bytes());
    buf[opt + 124..opt + 128].copy_from_slice(&0x40_u32.to_le_bytes());
    let sec = opt + 240;
    buf[sec + 8..sec + 12].copy_from_slice(&0x800_u32.to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&0x800_u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&0x400_u32.to_le_bytes());
    buf[0x400 + 12..0x400 + 16].copy_from_slice(&0x2060_u32.to_le_bytes());
    buf[0x460..0x460 + 19].copy_from_slice(b"C:\\Windows\\win.ini\0");

    let crafted = dir.join("crafted_import_probe.dll");
    fs::write(&crafted, &buf)?;

    let meta = Win32PeInspector.inspect(&crafted)?;
    let probed = meta
        .dependencies
        .iter()
        .find(|d| d.name == r"C:\Windows\win.ini" && d.status == DependencyStatus::Available);
    assert!(
        probed.is_none(),
        "E2E Win32PeInspector probed arbitrary host file C:\\Windows\\win.ini from crafted PE import \
         table and classified it as Available (same vector triggers SMB/NTLM leak for \\\\host\\share): {:?}",
        meta.dependencies
    );
    Ok(())
}
