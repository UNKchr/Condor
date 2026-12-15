#![forbid(unsafe_code)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{TestTargetGuard, ensure_e2e_artifacts, ensure_wow64_i686_artifacts};
use injector_domain::error::DomainError;
use injector_domain::model::injection::{LoadedModule, RemoteThreadOutcome};
use injector_domain::model::pe::PeValidationError;
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId};
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::{ProcessHandle, ProcessOpener, RemoteMemory};
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector};
use injector_win32::pe::exports::{ExportLookup, lookup_pe_export_in_bytes};
use injector_win32::pe::parser::parse_pe_bytes;
use injector_win32::process::enumerator::Win32ProcessEnumerator;
use injector_win32::process::handle::Win32ProcessOpener;
use injector_win32::strategy::eject::Win32ModuleEjector;
use injector_win32::strategy::module_check::Win32ModuleInspector;

fn build_base_pe64(section_count: u16) -> Vec<u8> {
    let mut b = vec![0_u8; 0x600];
    b[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    b[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(&0x0000_4550_u32.to_le_bytes());
    let coff = 0x84;
    b[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    b[coff + 2..coff + 4].copy_from_slice(&section_count.to_le_bytes());
    b[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
    b[coff + 18..coff + 20].copy_from_slice(&0x2002_u16.to_le_bytes());
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x020B_u16.to_le_bytes());
    b[opt + 16..opt + 20].copy_from_slice(&0x2000_u32.to_le_bytes());
    b[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    b[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    b[opt + 56..opt + 60].copy_from_slice(&0x8000_u32.to_le_bytes());
    b[opt + 60..opt + 64].copy_from_slice(&0x400_u32.to_le_bytes());
    b[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());
    b
}

fn write_sec(b: &mut [u8], idx: usize, v_size: u32, v_addr: u32, r_size: u32, r_ptr: u32) {
    let sec = 0x84 + 20 + 240 + idx * 40;
    b[sec + 8..sec + 12].copy_from_slice(&v_size.to_le_bytes());
    b[sec + 12..sec + 16].copy_from_slice(&v_addr.to_le_bytes());
    b[sec + 16..sec + 20].copy_from_slice(&r_size.to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&r_ptr.to_le_bytes());
}

#[test]
fn pe_rva_to_file_offset_survives_overflowing_section_zero()
-> Result<(), Box<dyn std::error::Error>> {
    let mut b = build_base_pe64(2);
    b.resize(0xA00, 0);
    // Section 0 overflows u32 virtual span (raw_size = 0); Section 1 holds real tables at 0x2000.
    write_sec(&mut b, 0, 0x2000, 0xFFFF_F000, 0, 0);
    write_sec(&mut b, 1, 0x400, 0x2000, 0x400, 0x600);

    let opt = 0x84 + 20;
    // DataDir[0] Export @ 0x2000, DataDir[1] Import @ 0x2100, DataDir[14] CLR @ 0x2200.
    b[opt + 112..opt + 116].copy_from_slice(&0x2000_u32.to_le_bytes());
    b[opt + 116..opt + 120].copy_from_slice(&0x100_u32.to_le_bytes());
    b[opt + 120..opt + 124].copy_from_slice(&0x2100_u32.to_le_bytes());
    b[opt + 124..opt + 128].copy_from_slice(&0x40_u32.to_le_bytes());
    b[opt + 112 + 14 * 8..opt + 116 + 14 * 8].copy_from_slice(&0x2200_u32.to_le_bytes());
    b[opt + 116 + 14 * 8..opt + 120 + 14 * 8].copy_from_slice(&0x48_u32.to_le_bytes());

    let r = 0x600;
    b[r + 20..r + 24].copy_from_slice(&1_u32.to_le_bytes());
    b[r + 24..r + 28].copy_from_slice(&1_u32.to_le_bytes());
    b[r + 28..r + 32].copy_from_slice(&0x2040_u32.to_le_bytes());
    b[r + 32..r + 36].copy_from_slice(&0x2044_u32.to_le_bytes());
    b[r + 36..r + 40].copy_from_slice(&0x2048_u32.to_le_bytes());
    b[r + 0x40..r + 0x44].copy_from_slice(&0x1337_u32.to_le_bytes());
    b[r + 0x44..r + 0x48].copy_from_slice(&0x2050_u32.to_le_bytes());
    b[r + 0x50..r + 0x59].copy_from_slice(b"SecretFn\0");
    // Import descriptor -> "KERNEL32.dll" at 0x2140; CLR ILONLY = 1 at 0x2210.
    b[r + 0x100 + 12..r + 0x100 + 16].copy_from_slice(&0x2140_u32.to_le_bytes());
    b[r + 0x140..r + 0x14D].copy_from_slice(b"KERNEL32.dll\0");
    b[r + 0x200 + 16..r + 0x200 + 20].copy_from_slice(&1_u32.to_le_bytes());

    // Overflowing Section 0 (VA=0xFFFF_F000 > SizeOfImage) is rejected as CorruptHeader.
    assert!(matches!(
        parse_pe_bytes(Path::new("overflow_sec0.dll"), &b),
        Err(PeValidationError::CorruptHeader { .. })
    ));

    // When Section 0 has valid virtual bounds, Section 1 tables parse cleanly.
    write_sec(&mut b, 0, 0x400, 0x1000, 0, 0);
    let meta = parse_pe_bytes(Path::new("valid_sec0.dll"), &b)?;
    assert!(meta.is_dotnet_il_only);
    assert_eq!(meta.dependencies.len(), 1);
    assert_eq!(
        lookup_pe_export_in_bytes(&b, "SecretFn")?,
        Some(ExportLookup::Rva(0x1337))
    );
    Ok(())
}

#[test]
fn pe_parser_rejects_header_overlap_and_unterminated_import_name()
-> Result<(), Box<dyn std::error::Error>> {
    // 2.2: PointerToRawData = 1 overlapping headers -> rejected.
    let mut overlap = build_base_pe64(1);
    write_sec(&mut overlap, 0, 0x200, 0x1000, 0x100, 1);
    assert!(matches!(
        parse_pe_bytes(Path::new("overlap.dll"), &overlap),
        Err(PeValidationError::CorruptHeader { .. })
    ));

    // 2.2: AddressOfEntryPoint = 2 inside DOS header -> rejected.
    let mut bad_ep = build_base_pe64(1);
    bad_ep[0x84 + 20 + 16..0x84 + 20 + 20].copy_from_slice(&2_u32.to_le_bytes());
    write_sec(&mut bad_ep, 0, 0x200, 0x1000, 0x200, 0x400);
    assert!(matches!(
        parse_pe_bytes(Path::new("bad_ep.dll"), &bad_ep),
        Err(PeValidationError::CorruptHeader { .. })
    ));

    // 2.4: Unterminated 300-byte import name without NUL must not fabricate 256-byte dependency.
    let mut no_nul = build_base_pe64(1);
    no_nul.resize(0xA00, b'A');
    write_sec(&mut no_nul, 0, 0x400, 0x2000, 0x400, 0x600);
    let opt = 0x84 + 20;
    no_nul[opt + 120..opt + 124].copy_from_slice(&0x2000_u32.to_le_bytes());
    no_nul[opt + 124..opt + 128].copy_from_slice(&0x40_u32.to_le_bytes());
    no_nul[0x600..0x628].fill(0);
    no_nul[0x600 + 12..0x600 + 16].copy_from_slice(&0x2040_u32.to_le_bytes());
    let meta = parse_pe_bytes(Path::new("no_nul.dll"), &no_nul)?;
    assert_eq!(meta.dependencies.len(), 0);
    Ok(())
}

#[test]
fn pe_exports_support_multidot_and_ordinal_forwarders() -> Result<(), Box<dyn std::error::Error>> {
    let mut b = build_base_pe64(1);
    b.resize(0xA00, 0);
    write_sec(&mut b, 0, 0x400, 0x2000, 0x400, 0x600);
    let opt = 0x84 + 20;
    b[opt + 112..opt + 116].copy_from_slice(&0x2000_u32.to_le_bytes());
    b[opt + 116..opt + 120].copy_from_slice(&0x200_u32.to_le_bytes());

    let r = 0x600;
    b[r + 20..r + 24].copy_from_slice(&2_u32.to_le_bytes());
    b[r + 24..r + 28].copy_from_slice(&2_u32.to_le_bytes());
    b[r + 28..r + 32].copy_from_slice(&0x2040_u32.to_le_bytes());
    b[r + 32..r + 36].copy_from_slice(&0x2050_u32.to_le_bytes());
    b[r + 36..r + 40].copy_from_slice(&0x2060_u32.to_le_bytes());
    b[r + 0x40..r + 0x44].copy_from_slice(&0x2140_u32.to_le_bytes());
    b[r + 0x44..r + 0x48].copy_from_slice(&0x2170_u32.to_le_bytes());
    b[r + 0x50..r + 0x54].copy_from_slice(&0x2100_u32.to_le_bytes());
    b[r + 0x54..r + 0x58].copy_from_slice(&0x2120_u32.to_le_bytes());
    b[r + 0x60..r + 0x62].copy_from_slice(&0_u16.to_le_bytes());
    b[r + 0x62..r + 0x64].copy_from_slice(&1_u16.to_le_bytes());
    b[r + 0x100..r + 0x109].copy_from_slice(b"MultiDot\0");
    b[r + 0x120..r + 0x127].copy_from_slice(b"OrdFwd\0");
    b[r + 0x140..r + 0x157].copy_from_slice(b"my.helper.mod.TargetFn\0");
    b[r + 0x170..r + 0x17F].copy_from_slice(b"KERNELBASE.#42\0");

    assert_eq!(
        lookup_pe_export_in_bytes(&b, "MultiDot")?,
        Some(ExportLookup::Forwarded {
            module: String::from("my.helper.mod.dll"),
            symbol: String::from("TargetFn"),
        })
    );
    assert_eq!(
        lookup_pe_export_in_bytes(&b, "OrdFwd")?,
        Some(ExportLookup::ForwardedOrdinal {
            module: String::from("KERNELBASE.dll"),
            ordinal: 42,
        })
    );
    Ok(())
}

struct MockEjectHandle(ProcessId);
impl ProcessHandle for MockEjectHandle {
    fn pid(&self) -> ProcessId {
        self.0
    }
    fn granted_access(&self) -> ProcessAccess {
        ProcessAccess::QUERY_LIMITED.union(ProcessAccess::CREATE_THREAD)
    }
    fn architecture(&self) -> Result<Architecture, DomainError> {
        Ok(Architecture::host())
    }
    fn is_alive(&self) -> Result<bool, DomainError> {
        Ok(true)
    }
    fn allocate_remote(&self, _: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        Err(DomainError::RemoteAllocationFailed {
            pid: self.0,
            size: 0,
            code: 0,
        })
    }
    fn write_remote(&self, _: usize, _: &[u8]) -> Result<(), DomainError> {
        Ok(())
    }
    fn spawn_remote_thread(
        &self,
        _: usize,
        _: usize,
        _: Duration,
    ) -> Result<RemoteThreadOutcome, DomainError> {
        Ok(RemoteThreadOutcome::Completed { exit_code: 1 })
    }
}

struct MockEjectOpener;
impl ProcessOpener for MockEjectOpener {
    fn open(
        &self,
        pid: ProcessId,
        _: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Ok(Box::new(MockEjectHandle(pid)))
    }
}

struct FlakyModInspector(AtomicUsize);
impl ModuleInspector for FlakyModInspector {
    fn find_module_base(&self, _: ProcessId, _: &Path) -> Option<u64> {
        None
    }
    fn list_modules(&self, pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(vec![
                LoadedModule {
                    name: String::from("kernel32.dll"),
                    path: PathBuf::from(r"C:\Windows\System32\kernel32.dll"),
                    base_address: 0x7FFA_1000_0000,
                    image_size: 0x1000,
                    is_system_critical: true,
                },
                LoadedModule {
                    name: String::from("user_plugin.dll"),
                    path: PathBuf::from(r"C:\Lab\user_plugin.dll"),
                    base_address: 0x7FFA_2000_0000,
                    image_size: 0x1000,
                    is_system_critical: false,
                },
            ])
        } else {
            Err(DomainError::AccessDenied {
                pid,
                operation: "list_modules",
            })
        }
    }
}

#[test]
fn ejector_verifies_live_base_and_reports_unverified_on_read_failure() -> Result<(), DomainError> {
    let pid = ProcessId::from_raw(std::process::id().saturating_add(77));
    // Spoofed name targeting kernel32 base -> blocked before CreateRemoteThread.
    let ejector_spoof =
        Win32ModuleEjector::with_module_inspector(Arc::new(FlakyModInspector(AtomicUsize::new(0))));
    assert!(matches!(
        ejector_spoof.eject(
            &MockEjectOpener,
            pid,
            0x7FFA_1000_0000,
            "benign_alias.dll",
            None,
            Duration::from_secs(2),
        ),
        Err(DomainError::InvalidTargetProcess { .. })
    ));

    // Bogus unmapped address 0xDEAD_BEEF -> blocked.
    let ejector_bogus =
        Win32ModuleEjector::with_module_inspector(Arc::new(FlakyModInspector(AtomicUsize::new(0))));
    assert!(matches!(
        ejector_bogus.eject(
            &MockEjectOpener,
            pid,
            0xDEAD_BEEF,
            "benign.dll",
            None,
            Duration::from_secs(2),
        ),
        Err(DomainError::InvalidTargetProcess { .. })
    ));

    // Post-eject list_modules failure must report Unverified (unloaded == false), never lie true.
    let ejector_flaky =
        Win32ModuleEjector::with_module_inspector(Arc::new(FlakyModInspector(AtomicUsize::new(0))));
    let out = ejector_flaky.eject(
        &MockEjectOpener,
        pid,
        0x7FFA_2000_0000,
        "user_plugin.dll",
        None,
        Duration::from_secs(2),
    )?;
    assert!(!out.unloaded);
    Ok(())
}

#[test]
fn find_by_pid_matches_list_processes_parent_pid_and_blocks_disguised_kernel32_eject()
-> Result<(), Box<dyn std::error::Error>> {
    // 2.6: find_by_pid returns the exact same parent_pid as list_processes.
    let self_pid = ProcessId::from_raw(std::process::id());
    let from_find = Win32ProcessEnumerator
        .find_by_pid(self_pid)?
        .ok_or(DomainError::ProcessNotFound { pid: self_pid })?;
    let from_list = Win32ProcessEnumerator
        .list_processes()?
        .into_iter()
        .find(|p| p.pid == self_pid)
        .ok_or(DomainError::ProcessNotFound { pid: self_pid })?;
    assert_eq!(from_find.parent_pid, from_list.parent_pid);

    // 2.5 real E2E: disguised kernel32 full path + spoofed alias both blocked on real target.
    let artifacts = ensure_e2e_artifacts()?;
    let guard = TestTargetGuard::spawn(&artifacts.target_exe)?;
    let modules = Win32ModuleInspector.list_modules(guard.pid())?;
    let k32 = modules
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case("kernel32.dll"))
        .ok_or("kernel32.dll missing from test-target")?;
    let res = Win32ModuleEjector::default().eject(
        &Win32ProcessOpener,
        guard.pid(),
        k32.base_address,
        "totally_harmless.dll",
        None,
        Duration::from_secs(2),
    );
    assert!(matches!(res, Err(DomainError::InvalidTargetProcess { .. })));
    assert!(guard.stop_cleanly()?);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[test]
fn wow64_suspended_process_is_not_advertised_as_injectable()
-> Result<(), Box<dyn std::error::Error>> {
    let artifacts = ensure_wow64_i686_artifacts()?;
    let suspended = TestTargetGuard::spawn_suspended(&artifacts.target_exe)?;
    let info = Win32ProcessEnumerator.find_by_pid(suspended.pid())?.ok_or(
        DomainError::ProcessNotFound {
            pid: suspended.pid(),
        },
    )?;
    assert_eq!(info.architecture, Some(Architecture::X86));
    assert!(!info.injectable);
    Ok(())
}
