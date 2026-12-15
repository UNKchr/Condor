#![forbid(unsafe_code)]

use std::path::Path;

use injector_domain::error::DomainError;
use injector_domain::model::pe::{DependencyStatus, PeFormat, PeSubsystem, PeValidationError};
use injector_domain::model::process::Architecture;
use injector_domain::validation::validate_pe_is_dll;
use injector_win32::pe::exports::{ExportLookup, lookup_pe_export_in_bytes};
use injector_win32::pe::parser::parse_pe_bytes;

struct SyntheticPeSpec {
    machine: u16,
    opt_magic: u16,
    is_dll: bool,
    with_clr: bool,
    subsystem: u16,
}

fn build_synthetic_pe(spec: &SyntheticPeSpec) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let is_pe32_plus = spec.opt_magic == 0x020B;
    let opt_size: usize = if is_pe32_plus { 240 } else { 224 };
    let section_count: u16 = 5;
    let headers_end = pe_offset + 4 + 20 + opt_size + usize::from(section_count) * 40;
    let size_of_headers = (headers_end + 0x1FF) & !0x1FF;
    let mut buf = vec![0_u8; size_of_headers];

    // DOS Header
    buf[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    let pe_off_u32 = u32::try_from(pe_offset).unwrap_or(0);
    buf[0x3C..0x40].copy_from_slice(&pe_off_u32.to_le_bytes());

    // NT Signature
    buf[pe_offset..pe_offset + 4].copy_from_slice(&0x0000_4550_u32.to_le_bytes());

    // COFF File Header
    let coff = pe_offset + 4;
    buf[coff..coff + 2].copy_from_slice(&spec.machine.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&section_count.to_le_bytes());
    let opt_size_u16 = u16::try_from(opt_size).unwrap_or(0);
    buf[coff + 16..coff + 18].copy_from_slice(&opt_size_u16.to_le_bytes());
    let characteristics: u16 = if spec.is_dll { 0x2022 } else { 0x0022 };
    buf[coff + 18..coff + 20].copy_from_slice(&characteristics.to_le_bytes());

    // Optional Header
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&spec.opt_magic.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x8000_u32.to_le_bytes());
    let hdr_u32 = u32::try_from(size_of_headers).unwrap_or(0);
    buf[opt + 60..opt + 64].copy_from_slice(&hdr_u32.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&spec.subsystem.to_le_bytes());

    let num_rva_off = if is_pe32_plus { 108 } else { 92 };
    let data_dir_off = if is_pe32_plus { 112 } else { 96 };
    buf[opt + num_rva_off..opt + num_rva_off + 4].copy_from_slice(&16_u32.to_le_bytes());

    if spec.with_clr {
        let clr_off = opt + data_dir_off + 14 * 8;
        buf[clr_off..clr_off + 4].copy_from_slice(&0x2008_u32.to_le_bytes());
        buf[clr_off + 4..clr_off + 8].copy_from_slice(&0x48_u32.to_le_bytes());
    }

    for idx in 0..usize::from(section_count) {
        let header_off = opt + opt_size + idx * 40;
        let va = u32::try_from((idx + 1) * 0x1000).unwrap_or(0x1000);
        buf[header_off + 8..header_off + 12].copy_from_slice(&0x1000_u32.to_le_bytes());
        buf[header_off + 12..header_off + 16].copy_from_slice(&va.to_le_bytes());
    }

    buf
}

#[test]
fn parses_valid_x64_x86_and_arm64_dll_fixtures() -> Result<(), PeValidationError> {
    let x64_bytes = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x8664,
        opt_magic: 0x020B,
        is_dll: true,
        with_clr: false,
        subsystem: 3,
    });
    let x64 = parse_pe_bytes(Path::new("x64.dll"), &x64_bytes)?;
    assert_eq!(x64.architecture, Architecture::X64);
    assert_eq!(x64.format, PeFormat::Pe32Plus);
    assert!(x64.is_dll);
    assert!(!x64.is_dotnet);
    assert_eq!(x64.subsystem, PeSubsystem::WindowsCui);
    assert_eq!(x64.entry_point_rva, 0x1000);
    assert_eq!(x64.image_size, 0x8000);
    assert_eq!(x64.section_count, 5);

    let x86_bytes = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x014C,
        opt_magic: 0x010B,
        is_dll: true,
        with_clr: false,
        subsystem: 2,
    });
    let x86 = parse_pe_bytes(Path::new("x86.dll"), &x86_bytes)?;
    assert_eq!(x86.architecture, Architecture::X86);
    assert_eq!(x86.format, PeFormat::Pe32);
    assert!(x86.is_dll);
    assert_eq!(x86.subsystem, PeSubsystem::WindowsGui);

    let arm64_bytes = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0xAA64,
        opt_magic: 0x020B,
        is_dll: true,
        with_clr: true,
        subsystem: 3,
    });
    let arm64 = parse_pe_bytes(Path::new("arm64.dll"), &arm64_bytes)?;
    assert_eq!(arm64.architecture, Architecture::Arm64);
    assert!(arm64.is_dotnet);
    Ok(())
}

#[test]
fn detects_exe_without_dll_flag() -> Result<(), PeValidationError> {
    let exe_bytes = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x8664,
        opt_magic: 0x020B,
        is_dll: false,
        with_clr: false,
        subsystem: 3,
    });
    let meta = parse_pe_bytes(Path::new("app.exe"), &exe_bytes)?;
    assert!(!meta.is_dll);
    assert_eq!(
        validate_pe_is_dll(&meta),
        Err(DomainError::PeValidation(PeValidationError::NotADll))
    );
    Ok(())
}

#[test]
fn rejects_invalid_dos_and_nt_headers() {
    assert!(matches!(
        parse_pe_bytes(Path::new("tiny.dll"), &[0_u8; 32]),
        Err(PeValidationError::FileTooSmall { actual: 32, .. })
    ));

    let mut bad_dos = vec![0_u8; 512];
    bad_dos[0..2].copy_from_slice(&0x1234_u16.to_le_bytes());
    assert_eq!(
        parse_pe_bytes(Path::new("bad_dos.dll"), &bad_dos),
        Err(PeValidationError::InvalidDosSignature { found: 0x1234 })
    );

    let mut bad_offset = vec![0_u8; 512];
    bad_offset[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    bad_offset[0x3C..0x40].copy_from_slice(&0xFFFF_u32.to_le_bytes());
    assert!(matches!(
        parse_pe_bytes(Path::new("bad_off.dll"), &bad_offset),
        Err(PeValidationError::InvalidPeOffset { offset: 0xFFFF, .. })
    ));

    let mut bad_nt = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x8664,
        opt_magic: 0x020B,
        is_dll: true,
        with_clr: false,
        subsystem: 3,
    });
    bad_nt[0x80..0x84].copy_from_slice(&0xDEAD_BEEF_u32.to_le_bytes());
    assert_eq!(
        parse_pe_bytes(Path::new("bad_nt.dll"), &bad_nt),
        Err(PeValidationError::InvalidNtSignature { found: 0xDEAD_BEEF })
    );
}

#[test]
fn rejects_conflicting_and_truncated_optional_headers() {
    let conflict = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x8664,
        opt_magic: 0x010B,
        is_dll: true,
        with_clr: false,
        subsystem: 3,
    });
    assert_eq!(
        parse_pe_bytes(Path::new("conflict.dll"), &conflict),
        Err(PeValidationError::FormatArchitectureConflict {
            machine: Architecture::X64,
            format: PeFormat::Pe32,
        })
    );

    let valid = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x8664,
        opt_magic: 0x020B,
        is_dll: true,
        with_clr: false,
        subsystem: 3,
    });
    assert!(matches!(
        parse_pe_bytes(Path::new("trunc.dll"), &valid[..0x80 + 30]),
        Err(PeValidationError::TruncatedHeader { .. })
    ));
}

#[test]
fn parses_synthetic_import_table_and_clr_il_only_flags() -> Result<(), PeValidationError> {
    let mut bytes = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x8664,
        opt_magic: 0x020B,
        is_dll: true,
        with_clr: true,
        subsystem: 3,
    });
    let rdata_raw: usize = bytes.len();
    let rdata_rva: u32 = 0x2000;
    let rdata_size: u32 = 0x400;
    bytes.resize(rdata_raw + rdata_size as usize, 0);

    // Point DataDirectory[1] (Import Table) to RVA 0x2100.
    let opt = 0x80 + 4 + 20;
    let imp_dir = opt + 112 + 8;
    bytes[imp_dir..imp_dir + 4].copy_from_slice(&0x2100_u32.to_le_bytes());
    bytes[imp_dir + 4..imp_dir + 8].copy_from_slice(&0x80_u32.to_le_bytes());

    // Populate second COFF section header (.rdata) covering RVA 0x2000..0x2400 -> raw rdata_raw.
    let sec1 = opt + 240 + 40;
    bytes[sec1 + 8..sec1 + 12].copy_from_slice(&rdata_size.to_le_bytes());
    bytes[sec1 + 12..sec1 + 16].copy_from_slice(&rdata_rva.to_le_bytes());
    bytes[sec1 + 16..sec1 + 20].copy_from_slice(&rdata_size.to_le_bytes());
    let raw_u32 = u32::try_from(rdata_raw).unwrap_or(0);
    bytes[sec1 + 20..sec1 + 24].copy_from_slice(&raw_u32.to_le_bytes());

    // Write CLR header at RVA 0x2008 with COMIMAGE_FLAGS_ILONLY (0x1) at +16.
    bytes[rdata_raw + 0x08 + 16..rdata_raw + 0x08 + 20].copy_from_slice(&1_u32.to_le_bytes());

    // Write 3 import descriptors at RVA 0x2100 with names at 0x2200, 0x2240, 0x2280.
    let names: &[(u32, &[u8])] = &[
        (0x2200, b"api-ms-win-core-synch-l1-2-0.dll\0"),
        (0x2240, b"kernel32.dll\0"),
        (0x2280, b"nonexistent_condor_dep_99999.dll\0"),
    ];
    for (idx, (name_rva, raw_name)) in names.iter().enumerate() {
        let desc = rdata_raw + 0x100 + idx * 20;
        bytes[desc + 12..desc + 16].copy_from_slice(&name_rva.to_le_bytes());
        let name_off = rdata_raw + usize::try_from(*name_rva - rdata_rva).unwrap_or(0);
        bytes[name_off..name_off + raw_name.len()].copy_from_slice(raw_name);
    }

    let meta = parse_pe_bytes(Path::new("synthetic_imports.dll"), &bytes)?;
    assert!(meta.is_dotnet);
    assert!(meta.is_dotnet_il_only);
    assert_eq!(meta.dependencies.len(), 3);
    assert_eq!(meta.dependencies[0].status, DependencyStatus::ApiSet);
    assert_eq!(meta.dependencies[1].status, DependencyStatus::Available);
    assert_eq!(meta.dependencies[2].status, DependencyStatus::Missing);
    assert_eq!(meta.missing_dependency_count(), 1);
    Ok(())
}

#[test]
fn parses_synthetic_pe32_export_table_direct_and_forwarded()
-> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = build_synthetic_pe(&SyntheticPeSpec {
        machine: 0x014C,
        opt_magic: 0x010B,
        is_dll: true,
        with_clr: false,
        subsystem: 2,
    });
    let rdata_raw = bytes.len();
    bytes.resize(rdata_raw + 0x400, 0);

    // DataDirectory[0] (Export Table) for PE32 sits at opt + 96 (RVA 0x2000, size 0x200).
    let opt = 0x80 + 4 + 20;
    bytes[opt + 96..opt + 100].copy_from_slice(&0x2000_u32.to_le_bytes());
    bytes[opt + 100..opt + 104].copy_from_slice(&0x200_u32.to_le_bytes());

    // Section 1 covers RVA 0x2000..0x2400 -> raw rdata_raw (Section 0 remains at 0x1000).
    let sec1 = opt + 224 + 40;
    let raw_u32 = u32::try_from(rdata_raw).unwrap_or(0);
    bytes[sec1 + 8..sec1 + 12].copy_from_slice(&0x400_u32.to_le_bytes());
    bytes[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
    bytes[sec1 + 16..sec1 + 20].copy_from_slice(&0x400_u32.to_le_bytes());
    bytes[sec1 + 20..sec1 + 24].copy_from_slice(&raw_u32.to_le_bytes());

    populate_synthetic_exports(&mut bytes, rdata_raw);

    assert_eq!(
        lookup_pe_export_in_bytes(&bytes, "AlphaDirect")?,
        Some(ExportLookup::Rva(0x1234))
    );
    assert_eq!(
        lookup_pe_export_in_bytes(&bytes, "BetaForwarded")?,
        Some(ExportLookup::Forwarded {
            module: String::from("KERNELBASE.dll"),
            symbol: String::from("LoadLibraryW"),
        })
    );
    assert_eq!(lookup_pe_export_in_bytes(&bytes, "MissingSymbol")?, None);
    Ok(())
}

fn populate_synthetic_exports(bytes: &mut [u8], base: usize) {
    // Export directory at RVA 0x2000: 2 functions, 2 names; EAT@0x2040, ENPT@0x2050, EOT@0x2060.
    bytes[base + 20..base + 24].copy_from_slice(&2_u32.to_le_bytes());
    bytes[base + 24..base + 28].copy_from_slice(&2_u32.to_le_bytes());
    bytes[base + 28..base + 32].copy_from_slice(&0x2040_u32.to_le_bytes());
    bytes[base + 32..base + 36].copy_from_slice(&0x2050_u32.to_le_bytes());
    bytes[base + 36..base + 40].copy_from_slice(&0x2060_u32.to_le_bytes());
    // EAT: [0] = 0x1234 (direct), [1] = 0x2140 (inside export dir 0x2000..0x2200 -> forwarded).
    bytes[base + 0x40..base + 0x44].copy_from_slice(&0x1234_u32.to_le_bytes());
    bytes[base + 0x44..base + 0x48].copy_from_slice(&0x2140_u32.to_le_bytes());
    // ENPT (sorted ASCII): [0] -> 0x2100 ("AlphaDirect"), [1] -> 0x2120 ("BetaForwarded").
    bytes[base + 0x50..base + 0x54].copy_from_slice(&0x2100_u32.to_le_bytes());
    bytes[base + 0x54..base + 0x58].copy_from_slice(&0x2120_u32.to_le_bytes());
    // EOT: [0] = 0, [1] = 1.
    bytes[base + 0x60..base + 0x62].copy_from_slice(&0_u16.to_le_bytes());
    bytes[base + 0x62..base + 0x64].copy_from_slice(&1_u16.to_le_bytes());
    // Strings.
    let s1 = b"AlphaDirect\0";
    let s2 = b"BetaForwarded\0";
    let fwd = b"KERNELBASE.LoadLibraryW\0";
    bytes[base + 0x100..base + 0x100 + s1.len()].copy_from_slice(s1);
    bytes[base + 0x120..base + 0x120 + s2.len()].copy_from_slice(s2);
    bytes[base + 0x140..base + 0x140 + fwd.len()].copy_from_slice(fwd);
}
