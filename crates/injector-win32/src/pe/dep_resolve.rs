//! Safe PE import DLL name validation and architecture-aware loader directory probing.

use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use injector_domain::model::pe::DependencyStatus;
use injector_domain::model::process::Architecture;
use injector_domain::validation::is_reserved_device_name;

/// Returns `true` if `name` is a safe, single-segment Windows DLL filename without path
/// separators, drive/ADS colons, traversal (`..`), illegal Win32 chars, or DOS device names.
#[must_use]
pub(super) fn is_safe_import_dll_name(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.starts_with(' ') || name.ends_with(' ') || name.ends_with('.') {
        return false;
    }
    if name.bytes().any(|b| b < 0x20) {
        return false;
    }
    if name
        .chars()
        .any(|ch| matches!(ch, '\\' | '/' | ':' | '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name);
    !is_reserved_device_name(stem)
}

/// Classifies an imported DLL name without ever escaping `search_dirs` or matching a DLL of
/// the wrong CPU architecture (e.g. 64-bit-only `System32` DLLs for an `x86` PE).
pub(super) fn classify_dependency(
    name: &str,
    arch: Architecture,
    search_dirs: &[PathBuf],
) -> DependencyStatus {
    if !is_safe_import_dll_name(name) {
        return DependencyStatus::Missing;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-win-") {
        return DependencyStatus::ApiSet;
    }
    let found = search_dirs.iter().any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file() && file_matches_pe_architecture(&candidate, arch)
    });
    if found {
        DependencyStatus::Available
    } else {
        DependencyStatus::Missing
    }
}

/// Builds the loader search directory list for `dll_path` and `arch`.
///
/// When inspecting a 32-bit `x86` PE on a 64-bit host, prioritizes `SysWOW64` and excludes
/// `%SystemRoot%\System32` from `%PATH%` (mirroring Windows `WoW64` filesystem redirection).
pub(super) fn build_loader_search_dirs(dll_path: &Path, arch: Architecture) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = dll_path.parent()
        && !parent.as_os_str().is_empty()
    {
        dirs.push(parent.to_path_buf());
    }
    let sys_root =
        env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let is_wow64_x86 = arch == Architecture::X86 && Architecture::host() != Architecture::X86;
    let sys_sub = if is_wow64_x86 { "SysWOW64" } else { "System32" };
    let sys32_norm = normalize_dir_key(&sys_root.join("System32"));

    dirs.push(sys_root.join(sys_sub));
    dirs.push(sys_root);
    if let Some(path_var) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_var).filter(|p| {
            !(p.as_os_str().is_empty() || (is_wow64_x86 && normalize_dir_key(p) == sys32_norm))
        }));
    }
    dirs
}

fn normalize_dir_key(path: &Path) -> String {
    path.to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

/// Lightweight COFF header check (70 bytes read) confirming a candidate DLL matches `expected`.
fn file_matches_pe_architecture(path: &Path, expected: Architecture) -> bool {
    if !expected.is_known() {
        return true;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut dos = [0_u8; 64];
    if file.read_exact(&mut dos).is_err() {
        return false;
    }
    if u16::from_le_bytes([dos[0], dos[1]]) != 0x5A4D {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]);
    if e_lfanew < 64 || file.seek(SeekFrom::Start(u64::from(e_lfanew))).is_err() {
        return false;
    }
    let mut nt = [0_u8; 6];
    if file.read_exact(&mut nt).is_err() {
        return false;
    }
    if u32::from_le_bytes([nt[0], nt[1], nt[2], nt[3]]) != 0x0000_4550 {
        return false;
    }
    let machine = u16::from_le_bytes([nt[4], nt[5]]);
    Architecture::from_pe_machine(machine) == expected
}
