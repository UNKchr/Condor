#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use injector_domain::error::DomainError;
use injector_domain::model::pe::DependencyStatus;
use injector_win32::pe::exports::{ExportLookup, lookup_pe_export_in_bytes};
use injector_win32::pe::parser::{parse_pe_bytes, parse_pe_bytes_with_size};
use injector_win32::utf16::strip_verbatim_prefix_if_short;

fn build_pe64(
    section_count: u16,
    size_of_headers: u32,
    entry_rva: u32,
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
    buf[coff + 18..coff + 20].copy_from_slice(&0x2002_u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020B_u16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes()); // SectionAlignment
    buf[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&size_of_headers.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());
    (buf, opt)
}

fn build_pe32(total_size: usize) -> (Vec<u8>, usize) {
    let pe_off = 0x80_usize;
    let mut buf = vec![0_u8; total_size];
    buf[0..2].copy_from_slice(&0x5A4D_u16.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    buf[pe_off..pe_off + 4].copy_from_slice(&0x0000_4550_u32.to_le_bytes());

    let coff = pe_off + 4;
    buf[coff..coff + 2].copy_from_slice(&0x014C_u16.to_le_bytes()); // i386
    buf[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&224_u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2102_u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x010B_u16.to_le_bytes()); // PE32
    buf[opt + 16..opt + 20].copy_from_slice(&0x2000_u32.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x4000_u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x400_u32.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
    buf[opt + 92..opt + 96].copy_from_slice(&16_u32.to_le_bytes());
    (buf, opt)
}

#[derive(Clone, Copy)]
struct SecSpec {
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn write_sec(buf: &mut [u8], opt: usize, opt_size: usize, idx: usize, spec: SecSpec) {
    let base = opt + opt_size + idx * 40;
    buf[base..base + 6].copy_from_slice(b".rdata");
    buf[base + 8..base + 12].copy_from_slice(&spec.vsize.to_le_bytes());
    buf[base + 12..base + 16].copy_from_slice(&spec.va.to_le_bytes());
    buf[base + 16..base + 20].copy_from_slice(&spec.raw_size.to_le_bytes());
    buf[base + 20..base + 24].copy_from_slice(&spec.raw_ptr.to_le_bytes());
}

fn set_dir(buf: &mut [u8], opt: usize, dir_off: usize, idx: usize, rva: u32, size: u32) {
    let off = opt + dir_off + idx * 8;
    buf[off..off + 4].copy_from_slice(&rva.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
}

#[test]
fn extreme_utf16_strip_verbatim_must_not_convert_unc_dot_into_device_namespace() {
    let dot_unc = Path::new(r"\\?\UNC\.\pipe\evil");
    let stripped_dot = strip_verbatim_prefix_if_short(dot_unc);
    assert!(
        !stripped_dot.to_string_lossy().starts_with(r"\\.\"),
        "strip_verbatim_prefix_if_short mutated verbatim UNC path '{}' into Win32 device namespace '{}'",
        dot_unc.display(),
        stripped_dot.display()
    );

    let qmark_unc = Path::new(r"\\?\UNC\?\GLOBALROOT\Device\HarddiskVolume1\evil.dll");
    let stripped_qmark = strip_verbatim_prefix_if_short(qmark_unc);
    assert_eq!(
        stripped_qmark,
        PathBuf::from(qmark_unc),
        "strip_verbatim_prefix_if_short mutated malformed UNC server '?' into '{}'",
        stripped_qmark.display()
    );
}

#[test]
fn extreme_pe_imports_must_reject_absolute_paths_and_traversal_in_dll_names()
-> Result<(), DomainError> {
    let (mut buf, opt) = build_pe64(1, 0x400, 0x2000, 0x4000, 0x1000);
    write_sec(
        &mut buf,
        opt,
        240,
        0,
        SecSpec {
            vsize: 0x800,
            va: 0x2000,
            raw_size: 0x800,
            raw_ptr: 0x400,
        },
    );
    set_dir(&mut buf, opt, 112, 1, 0x2000, 0x60);

    // Import 0: absolute non-DLL file C:\Windows\win.ini (escapes search_dirs via Path::join!).
    buf[0x400 + 12..0x400 + 16].copy_from_slice(&0x2060_u32.to_le_bytes());
    // Import 1: relative directory traversal ..\..\Windows\win.ini
    buf[0x400 + 20 + 12..0x400 + 20 + 16].copy_from_slice(&0x2090_u32.to_le_bytes());

    let abs_name = b"C:\\Windows\\win.ini\0";
    buf[0x460..0x460 + abs_name.len()].copy_from_slice(abs_name);
    let trav_name = b"..\\..\\Windows\\win.ini\0";
    buf[0x490..0x490 + trav_name.len()].copy_from_slice(trav_name);

    let meta = parse_pe_bytes(Path::new(r"C:\Payloads\hostile_imports.dll"), &buf)?;
    let escaped: Vec<_> = meta
        .dependencies
        .iter()
        .filter(|d| d.name.contains('\\') || d.name.contains('/') || d.name.contains(':'))
        .collect();

    assert!(
        escaped.is_empty(),
        "PE import parser accepted path-traversal/absolute import names and probed filesystem \
         (risking outbound SMB/NTLM probing via \\\\attacker\\share): {escaped:?}"
    );
    Ok(())
}

fn find_64bit_only_system32_dll() -> Option<String> {
    let sys_root =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let sys32 = sys_root.join("System32");
    let syswow64 = sys_root.join("SysWOW64");
    std::fs::read_dir(&sys32).ok()?.flatten().find_map(|entry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dll = name.to_ascii_lowercase().ends_with(".dll");
        (is_dll && entry.path().is_file() && !syswow64.join(&name).exists()).then_some(name)
    })
}

#[test]
fn extreme_pe_imports_x86_must_not_report_64bit_only_system32_dll_as_available()
-> Result<(), DomainError> {
    let Some(dll_64_only) = find_64bit_only_system32_dll() else {
        return Ok(());
    };

    let (mut buf, opt) = build_pe32(0x1000);
    write_sec(
        &mut buf,
        opt,
        224,
        0,
        SecSpec {
            vsize: 0x800,
            va: 0x2000,
            raw_size: 0x800,
            raw_ptr: 0x400,
        },
    );
    set_dir(&mut buf, opt, 96, 1, 0x2000, 0x40);
    buf[0x400 + 12..0x400 + 16].copy_from_slice(&0x2050_u32.to_le_bytes());
    let name_bytes = dll_64_only.as_bytes();
    buf[0x450..0x450 + name_bytes.len()].copy_from_slice(name_bytes);
    buf[0x450 + name_bytes.len()] = 0;

    let meta = parse_pe_bytes(Path::new(r"C:\Payloads\x86_app.dll"), &buf)?;
    let dep = meta
        .dependencies
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(&dll_64_only));

    assert!(
        dep.is_some_and(|d| d.status == DependencyStatus::Missing),
        "32-bit x86 PE falsely classified 64-bit-only System32 DLL '{dll_64_only}' as {:?} \
         because %PATH% appends C:\\Windows\\System32 after SysWOW64",
        dep.map(|d| d.status)
    );
    Ok(())
}

#[test]
fn extreme_pe_parser_must_reject_zero_alignments() {
    // SectionAlignment = 0 and FileAlignment = 0 are rejected by the Windows PE loader.
    let (mut zero_align, opt_a) = build_pe64(1, 0x400, 0x1000, 0x4000, 0x1000);
    zero_align[opt_a + 32..opt_a + 36].copy_from_slice(&0_u32.to_le_bytes());
    zero_align[opt_a + 36..opt_a + 40].copy_from_slice(&0_u32.to_le_bytes());
    write_sec(
        &mut zero_align,
        opt_a,
        240,
        0,
        SecSpec {
            vsize: 0x200,
            va: 0x1000,
            raw_size: 0x200,
            raw_ptr: 0x400,
        },
    );
    assert!(
        parse_pe_bytes(Path::new("zero_align.dll"), &zero_align).is_err(),
        "PE parser accepted SectionAlignment=0 and FileAlignment=0"
    );
}

#[test]
fn extreme_pe_parser_must_reject_bogus_virtual_sections_and_unmapped_entry_point() {
    // Section VirtualAddress=0 overlapping headers with VirtualSize=u32::MAX,
    // and AddressOfEntryPoint=0x3500 in an unmapped virtual hole.
    let (mut bogus_va, opt_b) = build_pe64(1, 0x400, 0x3500, 0x4000, 0x1000);
    write_sec(
        &mut bogus_va,
        opt_b,
        240,
        0,
        SecSpec {
            vsize: 0xFFFF_FFFF,
            va: 0,
            raw_size: 0,
            raw_ptr: 0,
        },
    );
    assert!(
        parse_pe_bytes(Path::new("bogus_va.dll"), &bogus_va).is_err(),
        "PE parser accepted section VirtualAddress=0, VirtualSize=0xFFFFFFFF exceeding SizeOfImage=0x4000"
    );
}

#[test]
fn extreme_pe_parser_with_size_must_not_trust_spoofed_file_size_larger_than_slice() {
    // Only 0x400 bytes exist in memory, yet section claims raw_ptr=0x400, raw_size=0x0010_0000.
    let (mut buf, opt) = build_pe64(1, 0x400, 0x1000, 0x0020_0000, 0x400);
    write_sec(
        &mut buf,
        opt,
        240,
        0,
        SecSpec {
            vsize: 0x0010_0000,
            va: 0x1000,
            raw_size: 0x0010_0000,
            raw_ptr: 0x400,
        },
    );

    let res = parse_pe_bytes_with_size(Path::new("spoofed_len.dll"), 10_000_000, &buf);
    assert!(
        res.is_err(),
        "parse_pe_bytes_with_size accepted truncated 1024-byte slice when file_size was spoofed to 10 MB: {res:?}"
    );
}

#[test]
fn extreme_pe_imports_must_not_read_past_declared_import_directory_size() -> Result<(), DomainError>
{
    let (mut buf, opt) = build_pe64(1, 0x400, 0x2000, 0x4000, 0x1000);
    write_sec(
        &mut buf,
        opt,
        240,
        0,
        SecSpec {
            vsize: 0x800,
            va: 0x2000,
            raw_size: 0x800,
            raw_ptr: 0x400,
        },
    );
    // Import directory size is strictly 20 bytes (1 descriptor only), no zero terminator after.
    set_dir(&mut buf, opt, 112, 1, 0x2000, 20);

    buf[0x400 + 12..0x400 + 16].copy_from_slice(&0x2100_u32.to_le_bytes());
    buf[0x414 + 12..0x414 + 16].copy_from_slice(&0x2140_u32.to_le_bytes());
    buf[0x500..0x50D].copy_from_slice(b"KERNEL32.dll\0");
    buf[0x540..0x553].copy_from_slice(b"GHOST_OVERREAD.dll\0");

    let meta = parse_pe_bytes(Path::new("bounded_import.dll"), &buf)?;
    let has_ghost = meta
        .dependencies
        .iter()
        .any(|d| d.name == "GHOST_OVERREAD.dll");
    assert!(
        !has_ghost,
        "PE import parser ignored DataDirectory[IMPORT].Size=20 and bled into adjacent bytes: {:?}",
        meta.dependencies
    );
    Ok(())
}

#[test]
fn extreme_pe_exports_must_reject_oob_rva_traversal_forwarders_and_plus_ordinals()
-> Result<(), DomainError> {
    let (mut buf, opt) = build_pe64(1, 0x400, 0x2000, 0x4000, 0x1000);
    write_sec(
        &mut buf,
        opt,
        240,
        0,
        SecSpec {
            vsize: 0x800,
            va: 0x2000,
            raw_size: 0x800,
            raw_ptr: 0x400,
        },
    );
    set_dir(&mut buf, opt, 112, 0, 0x2000, 0x300);

    // 3 sorted exports: "BadRva" (0xFFFF_FFF0), "PlusOrd" ("KERNELBASE.#+42"), "TravFwd" ("..\\..\\evil.Run")
    buf[0x400 + 20..0x400 + 24].copy_from_slice(&3_u32.to_le_bytes());
    buf[0x400 + 24..0x400 + 28].copy_from_slice(&3_u32.to_le_bytes());
    buf[0x400 + 28..0x400 + 32].copy_from_slice(&0x2040_u32.to_le_bytes());
    buf[0x400 + 32..0x400 + 36].copy_from_slice(&0x2060_u32.to_le_bytes());
    buf[0x400 + 36..0x400 + 40].copy_from_slice(&0x2080_u32.to_le_bytes());

    buf[0x440..0x444].copy_from_slice(&0xFFFF_FFF0_u32.to_le_bytes());
    buf[0x444..0x448].copy_from_slice(&0x2180_u32.to_le_bytes());
    buf[0x448..0x44C].copy_from_slice(&0x21B0_u32.to_le_bytes());
    buf[0x460..0x464].copy_from_slice(&0x2100_u32.to_le_bytes());
    buf[0x464..0x468].copy_from_slice(&0x2120_u32.to_le_bytes());
    buf[0x468..0x46C].copy_from_slice(&0x2140_u32.to_le_bytes());
    buf[0x480..0x482].copy_from_slice(&0_u16.to_le_bytes());
    buf[0x482..0x484].copy_from_slice(&1_u16.to_le_bytes());
    buf[0x484..0x486].copy_from_slice(&2_u16.to_le_bytes());

    buf[0x500..0x507].copy_from_slice(b"BadRva\0");
    buf[0x520..0x528].copy_from_slice(b"PlusOrd\0");
    buf[0x540..0x548].copy_from_slice(b"TravFwd\0");
    buf[0x580..0x590].copy_from_slice(b"KERNELBASE.#+42\0");
    buf[0x5B0..0x5BF].copy_from_slice(b"..\\..\\evil.Run\0");

    let bad_rva = lookup_pe_export_in_bytes(&buf, "BadRva")?;
    let plus_ord = lookup_pe_export_in_bytes(&buf, "PlusOrd")?;
    let trav_fwd = lookup_pe_export_in_bytes(&buf, "TravFwd")?;

    assert!(
        bad_rva.is_none() && plus_ord.is_none() && trav_fwd.is_none(),
        "Export parser accepted invalid entries: BadRva={bad_rva:?}, PlusOrd={plus_ord:?}, TravFwd={trav_fwd:?}"
    );
    Ok(())
}

#[test]
fn extreme_pe_exports_long_cpp_mangled_midpoint_must_not_abort_binary_search()
-> Result<(), DomainError> {
    let (mut buf, opt) = build_pe64(1, 0x400, 0x2000, 0x6000, 0x2000);
    write_sec(
        &mut buf,
        opt,
        240,
        0,
        SecSpec {
            vsize: 0x1800,
            va: 0x2000,
            raw_size: 0x1800,
            raw_ptr: 0x400,
        },
    );
    set_dir(&mut buf, opt, 112, 0, 0x2000, 0x800);

    // 3 sorted exports: "Alpha", "Mangled_<300 X's>" (exceeds MAX_SYMBOL_NAME_BYTES=256), "Zebra".
    buf[0x400 + 20..0x400 + 24].copy_from_slice(&3_u32.to_le_bytes());
    buf[0x400 + 24..0x400 + 28].copy_from_slice(&3_u32.to_le_bytes());
    buf[0x400 + 28..0x400 + 32].copy_from_slice(&0x2040_u32.to_le_bytes());
    buf[0x400 + 32..0x400 + 36].copy_from_slice(&0x2060_u32.to_le_bytes());
    buf[0x400 + 36..0x400 + 40].copy_from_slice(&0x2080_u32.to_le_bytes());

    buf[0x440..0x444].copy_from_slice(&0x2900_u32.to_le_bytes());
    buf[0x444..0x448].copy_from_slice(&0x2910_u32.to_le_bytes());
    buf[0x448..0x44C].copy_from_slice(&0x2920_u32.to_le_bytes());
    buf[0x460..0x464].copy_from_slice(&0x2100_u32.to_le_bytes());
    buf[0x464..0x468].copy_from_slice(&0x2120_u32.to_le_bytes());
    buf[0x468..0x46C].copy_from_slice(&0x2300_u32.to_le_bytes());
    buf[0x480..0x482].copy_from_slice(&0_u16.to_le_bytes());
    buf[0x482..0x484].copy_from_slice(&1_u16.to_le_bytes());
    buf[0x484..0x486].copy_from_slice(&2_u16.to_le_bytes());

    buf[0x500..0x506].copy_from_slice(b"Alpha\0");
    let mangled = format!("Mangled_{}\0", "X".repeat(300));
    buf[0x520..0x520 + mangled.len()].copy_from_slice(mangled.as_bytes());
    buf[0x700..0x706].copy_from_slice(b"Zebra\0");

    let found = lookup_pe_export_in_bytes(&buf, "Alpha")?;
    assert_eq!(
        found,
        Some(ExportLookup::Rva(0x2900)),
        "A single >255-byte C++ mangled export at binary-search midpoint aborted lookup of valid export 'Alpha'"
    );
    Ok(())
}
