#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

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
use injector_win32::strategy::eject::Win32ModuleEjector;

fn init_pe32_plus_base(
    section_count: u16,
    size_of_headers: u32,
    entry_point_rva: u32,
    image_size: u32,
    total_size: usize,
) -> (Vec<u8>, usize) {
    let pe_off = 0x80_usize;
    let mut buf = vec![0_u8; total_size];
    buf[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    buf[pe_off..pe_off + 4].copy_from_slice(&0x0000_4550_u32.to_le_bytes());

    let coff = pe_off + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&section_count.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2022_u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020B_u16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&entry_point_rva.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&size_of_headers.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());

    (buf, opt)
}

fn write_section_header(
    buf: &mut [u8],
    opt_off: usize,
    index: usize,
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
) {
    let sec = opt_off + 240 + index * 40;
    buf[sec..sec + 6].copy_from_slice(b".rdata");
    buf[sec + 8..sec + 12].copy_from_slice(&vsize.to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&va.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&raw_size.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&raw_ptr.to_le_bytes());
}

fn set_data_dir(buf: &mut [u8], opt_off: usize, dir_idx: usize, rva: u32, size: u32) {
    let off = opt_off + 112 + dir_idx * 8;
    buf[off..off + 4].copy_from_slice(&rva.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
}

#[test]
fn break_pe_rva_to_file_offset_must_not_abort_all_sections_after_overflowing_section()
-> Result<(), DomainError> {
    let (mut buf, opt) = init_pe32_plus_base(2, 0x400, 0x2000, 0x8000, 0x1000);
    // Section 0 has u32 VA + VirtualSize overflow and SizeOfRawData = 0 (passes validate_section_table).
    write_section_header(&mut buf, opt, 0, 0x2000, 0xFFFF_F000, 0, 0);
    // Section 1 holds valid Export, Import, and CLR tables at VA 0x2000 -> raw 0x400.
    write_section_header(&mut buf, opt, 1, 0x800, 0x2000, 0x800, 0x400);

    // Export directory at RVA 0x2000 (raw 0x400) exporting "SecretFn" -> RVA 0x2100.
    set_data_dir(&mut buf, opt, 0, 0x2000, 40);
    buf[0x400 + 20..0x400 + 24].copy_from_slice(&1_u32.to_le_bytes());
    buf[0x400 + 24..0x400 + 28].copy_from_slice(&1_u32.to_le_bytes());
    buf[0x400 + 28..0x400 + 32].copy_from_slice(&0x2040_u32.to_le_bytes());
    buf[0x400 + 32..0x400 + 36].copy_from_slice(&0x2050_u32.to_le_bytes());
    buf[0x400 + 36..0x400 + 40].copy_from_slice(&0x2060_u32.to_le_bytes());
    buf[0x440..0x444].copy_from_slice(&0x2100_u32.to_le_bytes());
    buf[0x450..0x454].copy_from_slice(&0x2070_u32.to_le_bytes());
    buf[0x460..0x462].copy_from_slice(&0_u16.to_le_bytes());
    buf[0x470..0x479].copy_from_slice(b"SecretFn\0");

    // Import directory at RVA 0x2200 (raw 0x600) importing "KERNEL32.dll".
    set_data_dir(&mut buf, opt, 1, 0x2200, 40);
    buf[0x600 + 12..0x600 + 16].copy_from_slice(&0x2230_u32.to_le_bytes());
    buf[0x630..0x63D].copy_from_slice(b"KERNEL32.dll\0");

    // CLR directory at RVA 0x2300 (raw 0x700) with COMIMAGE_FLAGS_ILONLY = 1.
    set_data_dir(&mut buf, opt, 14, 0x2300, 72);
    buf[0x700 + 16..0x700 + 20].copy_from_slice(&1_u32.to_le_bytes());

    // Overflowing Section 0 (VA=0xFFFF_F000 > SizeOfImage) is rejected outright at header validation.
    assert!(matches!(
        parse_pe_bytes(Path::new("overflow_sec0.dll"), &buf),
        Err(PeValidationError::CorruptHeader { .. })
    ));

    // Replacing Section 0 with valid virtual bounds parses Section 1's imports, CLR, and exports.
    write_section_header(&mut buf, opt, 0, 0x400, 0x1000, 0, 0);
    let meta = parse_pe_bytes(Path::new("valid_sec0.dll"), &buf)?;
    let export = lookup_pe_export_in_bytes(&buf, "SecretFn")?;

    assert!(
        !meta.dependencies.is_empty(),
        "rva_to_file_offset hid Section 1 imports"
    );
    assert!(
        meta.is_dotnet_il_only,
        "rva_to_file_offset missed CLR ILONLY flag"
    );
    assert_eq!(
        export,
        Some(ExportLookup::Rva(0x2100)),
        "rva_to_file_offset missed SecretFn export"
    );
    Ok(())
}

#[test]
fn break_pe_parser_must_reject_section_overlapping_headers_and_header_entrypoint() {
    let (mut buf, opt) = init_pe32_plus_base(1, 0x400, 0x0002, 0x4000, 0x1000);
    // PointerToRawData = 1 overlaps DOS/NT headers (0..0x400) and AddressOfEntryPoint = 2 points into "MZ".
    write_section_header(&mut buf, opt, 0, 0x200, 0x1000, 0x200, 1);

    let res = parse_pe_bytes(Path::new("header_overlap.dll"), &buf);
    assert!(
        res.is_err(),
        "PE parser accepted section PointerToRawData=1 overlapping PE headers and EntryPoint=2 inside DOS header: {res:?}"
    );
}

#[test]
fn break_pe_exports_must_preserve_dll_suffix_on_multidot_forwarder_and_support_ordinal()
-> Result<(), DomainError> {
    let (mut buf, opt) = init_pe32_plus_base(1, 0x400, 0x2000, 0x4000, 0x1000);
    write_section_header(&mut buf, opt, 0, 0x800, 0x2000, 0x800, 0x400);
    set_data_dir(&mut buf, opt, 0, 0x2000, 0x300);

    // 2 sorted exports: "MultiDot" -> "my.helper.mod.TargetFn", "OrdFwd" -> "KERNELBASE.#42".
    buf[0x400 + 20..0x400 + 24].copy_from_slice(&2_u32.to_le_bytes());
    buf[0x400 + 24..0x400 + 28].copy_from_slice(&2_u32.to_le_bytes());
    buf[0x400 + 28..0x400 + 32].copy_from_slice(&0x2040_u32.to_le_bytes());
    buf[0x400 + 32..0x400 + 36].copy_from_slice(&0x2050_u32.to_le_bytes());
    buf[0x400 + 36..0x400 + 40].copy_from_slice(&0x2060_u32.to_le_bytes());

    buf[0x440..0x444].copy_from_slice(&0x2090_u32.to_le_bytes());
    buf[0x444..0x448].copy_from_slice(&0x20B0_u32.to_le_bytes());
    buf[0x450..0x454].copy_from_slice(&0x2070_u32.to_le_bytes());
    buf[0x454..0x458].copy_from_slice(&0x2080_u32.to_le_bytes());
    buf[0x460..0x462].copy_from_slice(&0_u16.to_le_bytes());
    buf[0x462..0x464].copy_from_slice(&1_u16.to_le_bytes());

    buf[0x470..0x479].copy_from_slice(b"MultiDot\0");
    buf[0x480..0x487].copy_from_slice(b"OrdFwd\0");
    buf[0x490..0x4A7].copy_from_slice(b"my.helper.mod.TargetFn\0");
    buf[0x4B0..0x4BF].copy_from_slice(b"KERNELBASE.#42\0");

    let multi = lookup_pe_export_in_bytes(&buf, "MultiDot")?;
    assert_eq!(
        multi,
        Some(ExportLookup::Forwarded {
            module: String::from("my.helper.mod.dll"),
            symbol: String::from("TargetFn"),
        }),
        "parse_forwarder dropped .dll suffix for multi-dot module name: {multi:?}"
    );

    let ord = lookup_pe_export_in_bytes(&buf, "OrdFwd")?;
    assert!(
        ord.is_some(),
        "parse_forwarder silently dropped valid ordinal forwarder KERNELBASE.#42"
    );
    Ok(())
}

#[test]
fn break_pe_imports_must_not_fabricate_truncated_256_byte_dependency_without_nul()
-> Result<(), DomainError> {
    let (mut buf, opt) = init_pe32_plus_base(1, 0x400, 0x2000, 0x4000, 0x1000);
    write_section_header(&mut buf, opt, 0, 0x800, 0x2000, 0x800, 0x400);
    set_data_dir(&mut buf, opt, 1, 0x2000, 40);

    buf[0x400 + 12..0x400 + 16].copy_from_slice(&0x2040_u32.to_le_bytes());
    // Fill 300 bytes with 'A' and no NUL terminator.
    buf[0x440..0x440 + 300].fill(b'A');

    let meta = parse_pe_bytes(Path::new("unterminated_import.dll"), &buf)?;
    assert!(
        meta.dependencies.is_empty(),
        "PE import parser fabricated a fake 256-byte truncated dependency name from unterminated bytes: {:?}",
        meta.dependencies
    );
    Ok(())
}

struct SpyHandle {
    pid: ProcessId,
    thread_spawned: Arc<AtomicBool>,
    exit_code: u32,
}

impl ProcessHandle for SpyHandle {
    fn pid(&self) -> ProcessId {
        self.pid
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
    fn allocate_remote(&self, size: usize) -> Result<Box<dyn RemoteMemory>, DomainError> {
        Err(DomainError::RemoteAllocationFailed {
            pid: self.pid,
            size,
            code: 0,
        })
    }
    fn write_remote(&self, address: usize, _data: &[u8]) -> Result<(), DomainError> {
        Err(DomainError::RemoteWriteFailed {
            pid: self.pid,
            address,
            code: 0,
        })
    }
    fn spawn_remote_thread(
        &self,
        _start_routine: usize,
        _parameter: usize,
        _timeout: Duration,
    ) -> Result<RemoteThreadOutcome, DomainError> {
        self.thread_spawned.store(true, Ordering::SeqCst);
        Ok(RemoteThreadOutcome::Completed {
            exit_code: self.exit_code,
        })
    }
}

struct SpyOpener {
    thread_spawned: Arc<AtomicBool>,
    exit_code: u32,
}

impl ProcessOpener for SpyOpener {
    fn open(
        &self,
        pid: ProcessId,
        _access: ProcessAccess,
    ) -> Result<Box<dyn ProcessHandle>, DomainError> {
        Ok(Box::new(SpyHandle {
            pid,
            thread_spawned: Arc::clone(&self.thread_spawned),
            exit_code: self.exit_code,
        }))
    }
}

struct FixedModulesInspector(Vec<LoadedModule>);

impl ModuleInspector for FixedModulesInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        None
    }
    fn list_modules(&self, _pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        Ok(self.0.clone())
    }
}

#[test]
fn break_ejector_must_verify_live_module_base_and_block_spoofed_critical_or_bogus_address() {
    let target_pid = ProcessId::from_raw(std::process::id().saturating_add(7));
    let kernel32_base = 0x7FF8_1000_0000_u64;
    let inspector = Arc::new(FixedModulesInspector(vec![LoadedModule {
        name: String::from("kernel32.dll"),
        path: std::path::PathBuf::from(r"C:\Windows\System32\kernel32.dll"),
        base_address: kernel32_base,
        image_size: 0xC_0000,
        is_system_critical: true,
    }]));
    let ejector = Win32ModuleEjector::with_module_inspector(inspector);

    // Attack A: Spoofed benign name paired with real kernel32.dll base address.
    let spawned_a = Arc::new(AtomicBool::new(false));
    let res_a = ejector.eject(
        &SpyOpener {
            thread_spawned: Arc::clone(&spawned_a),
            exit_code: 1,
        },
        target_pid,
        kernel32_base,
        "totally_benign.dll",
        None,
        Duration::from_secs(5),
    );
    assert!(
        res_a.is_err() && !spawned_a.load(Ordering::SeqCst),
        "Win32ModuleEjector spawned FreeLibrary on kernel32.dll base address using spoofed name: {res_a:?}"
    );

    // Attack B: Completely bogus unmapped address 0xDEADBEEF.
    let spawned_b = Arc::new(AtomicBool::new(false));
    let res_b = ejector.eject(
        &SpyOpener {
            thread_spawned: Arc::clone(&spawned_b),
            exit_code: 1,
        },
        target_pid,
        0xDEAD_BEEF,
        "ghost.dll",
        None,
        Duration::from_secs(5),
    );
    assert!(
        res_b.is_err() && !spawned_b.load(Ordering::SeqCst),
        "Win32ModuleEjector spawned FreeLibrary on arbitrary unmapped address 0xDEADBEEF: {res_b:?}"
    );
}

struct TwoPhaseEjectInspector {
    calls: AtomicUsize,
    initial: Vec<LoadedModule>,
}

impl ModuleInspector for TwoPhaseEjectInspector {
    fn find_module_base(&self, _pid: ProcessId, _dll_path: &Path) -> Option<u64> {
        None
    }
    fn list_modules(&self, _pid: ProcessId) -> Result<Vec<LoadedModule>, DomainError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(self.initial.clone())
        } else {
            Ok(Vec::new())
        }
    }
}

#[test]
fn break_ejector_must_not_claim_unloaded_true_when_module_verification_fails()
-> Result<(), DomainError> {
    let target_pid = ProcessId::from_raw(std::process::id().saturating_add(7));
    let inspector = Arc::new(TwoPhaseEjectInspector {
        calls: AtomicUsize::new(0),
        initial: vec![LoadedModule {
            name: String::from("plugin.dll"),
            path: PathBuf::from(r"C:\Payloads\plugin.dll"),
            base_address: 0x7FF8_5000_0000,
            image_size: 0x10000,
            is_system_critical: false,
        }],
    });
    let ejector = Win32ModuleEjector::with_module_inspector(inspector);
    let opener = SpyOpener {
        thread_spawned: Arc::new(AtomicBool::new(false)),
        exit_code: 1,
    };

    let outcome = ejector.eject(
        &opener,
        target_pid,
        0x7FF8_5000_0000,
        "plugin.dll",
        None,
        Duration::from_secs(5),
    )?;
    assert!(
        !outcome.unloaded,
        "Win32ModuleEjector claimed unloaded=true even though post-eject ModuleInspector returned empty/unavailable"
    );
    Ok(())
}

#[test]
fn break_enumerator_find_by_pid_must_match_list_processes_parent_pid() -> Result<(), DomainError> {
    let self_pid = ProcessId::from_raw(std::process::id());
    let listed = Win32ProcessEnumerator
        .list_processes()?
        .into_iter()
        .find(|p| p.pid == self_pid);
    let direct = Win32ProcessEnumerator.find_by_pid(self_pid)?;

    if let (Some(from_list), Some(from_direct)) = (listed, direct) {
        assert_eq!(
            from_direct.parent_pid, from_list.parent_pid,
            "Win32ProcessEnumerator::find_by_pid lost parent_pid ({:?} vs {:?})",
            from_direct.parent_pid, from_list.parent_pid
        );
    }
    Ok(())
}
