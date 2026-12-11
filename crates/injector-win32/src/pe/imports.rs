//! Pure safe Rust PE Import Table dependency & CLR `ILONLY` flag inspector (zero `unsafe`).

use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use injector_domain::model::pe::{DependencyStatus, PeDependency};
use injector_domain::model::process::Architecture;

/// Hard upper bound on `IMAGE_IMPORT_DESCRIPTOR` entries to prevent `DoS` on crafted PEs.
pub const MAX_IMPORT_DESCRIPTORS: usize = 512;

const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const MAX_DLL_NAME_BYTES: usize = 256;
const CLR_HEADER_MIN_SIZE: u32 = 20;
const CLR_FLAGS_OFFSET: u32 = 16;
const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;

/// Minimal COFF section mapping needed to translate RVAs to raw file offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SectionMapping {
    pub(crate) virtual_address: u32,
    pub(crate) virtual_size: u32,
    pub(crate) raw_ptr: u32,
    pub(crate) raw_size: u32,
}

/// Abstract random-access byte reader supporting both `&[u8]` slices and `std::fs::File`.
pub(crate) trait PeByteSource {
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> usize;
}

impl PeByteSource for &[u8] {
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> usize {
        let Ok(start) = usize::try_from(offset) else {
            return 0;
        };
        let Some(slice) = self.get(start..) else {
            return 0;
        };
        let count = slice.len().min(out.len());
        out[..count].copy_from_slice(&slice[..count]);
        count
    }
}

impl PeByteSource for File {
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> usize {
        if self.seek(SeekFrom::Start(offset)).is_err() {
            return 0;
        }
        let mut total = 0_usize;
        while total < out.len() {
            match self.read(&mut out[total..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        total
    }
}

/// Translates an image RVA into a raw file offset using COFF section headers.
#[must_use]
pub(crate) fn rva_to_file_offset(rva: u32, sections: &[SectionMapping]) -> Option<u64> {
    let rva_u64 = u64::from(rva);
    for sec in sections {
        let span = u64::from(sec.virtual_size.max(sec.raw_size));
        let start = u64::from(sec.virtual_address);
        let end = start.saturating_add(span);
        if rva_u64 >= start && rva_u64 < end {
            let delta = rva_u64 - start;
            if delta < u64::from(sec.raw_size) {
                return u64::from(sec.raw_ptr).checked_add(delta);
            }
        }
    }
    None
}

/// Parses imported DLL dependencies and CLR `COMIMAGE_FLAGS_ILONLY` from `source`.
pub(crate) fn inspect_imports_and_clr<S: PeByteSource>(
    source: &mut S,
    dll_path: &Path,
    arch: Architecture,
    import_dir: Option<(u32, u32)>,
    clr_dir: Option<(u32, u32)>,
    sections: &[SectionMapping],
) -> (Vec<PeDependency>, bool) {
    let search_dirs = build_loader_search_dirs(dll_path, arch);
    let dependencies = import_dir
        .map(|(rva, _size)| parse_import_table(source, rva, sections, &search_dirs))
        .unwrap_or_default();
    let is_il_only = clr_dir.is_some_and(|(rva, size)| is_clr_il_only(source, rva, size, sections));
    (dependencies, is_il_only)
}

fn parse_import_table<S: PeByteSource>(
    source: &mut S,
    import_rva: u32,
    sections: &[SectionMapping],
    search_dirs: &[PathBuf],
) -> Vec<PeDependency> {
    let Some(base_offset) = rva_to_file_offset(import_rva, sections) else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut deps = Vec::new();
    let mut desc_buf = [0_u8; IMPORT_DESCRIPTOR_SIZE];

    for idx in 0..MAX_IMPORT_DESCRIPTORS {
        let offset = base_offset.saturating_add(
            u64::try_from(idx.saturating_mul(IMPORT_DESCRIPTOR_SIZE)).unwrap_or(u64::MAX),
        );
        if source.read_at(offset, &mut desc_buf) < IMPORT_DESCRIPTOR_SIZE {
            break;
        }
        if desc_buf.iter().all(|&b| b == 0) {
            break;
        }

        let name_rva = u32::from_le_bytes([desc_buf[12], desc_buf[13], desc_buf[14], desc_buf[15]]);
        if name_rva == 0 {
            continue;
        }
        let Some(name_offset) = rva_to_file_offset(name_rva, sections) else {
            continue;
        };
        let Some(name) = read_ascii_cstring(source, name_offset) else {
            continue;
        };
        let key = name.to_ascii_lowercase();
        if seen.insert(key) {
            let status = classify_dependency(&name, search_dirs);
            deps.push(PeDependency { name, status });
        }
    }

    deps
}

fn is_clr_il_only<S: PeByteSource>(
    source: &mut S,
    clr_rva: u32,
    clr_size: u32,
    sections: &[SectionMapping],
) -> bool {
    if clr_size < CLR_HEADER_MIN_SIZE {
        return false;
    }
    let Some(flags_rva) = clr_rva.checked_add(CLR_FLAGS_OFFSET) else {
        return false;
    };
    let Some(offset) = rva_to_file_offset(flags_rva, sections) else {
        return false;
    };
    let mut buf = [0_u8; 4];
    if source.read_at(offset, &mut buf) < 4 {
        return false;
    }
    (u32::from_le_bytes(buf) & COMIMAGE_FLAGS_ILONLY) != 0
}

fn read_ascii_cstring<S: PeByteSource>(source: &mut S, offset: u64) -> Option<String> {
    let mut buf = [0_u8; MAX_DLL_NAME_BYTES];
    let n = source.read_at(offset, &mut buf);
    if n == 0 {
        return None;
    }
    let end = buf[..n].iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    let bytes = &buf[..end];
    if !bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn classify_dependency(name: &str, search_dirs: &[PathBuf]) -> DependencyStatus {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-win-") {
        return DependencyStatus::ApiSet;
    }
    if search_dirs.iter().any(|dir| dir.join(name).is_file()) {
        DependencyStatus::Available
    } else {
        DependencyStatus::Missing
    }
}

fn build_loader_search_dirs(dll_path: &Path, arch: Architecture) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = dll_path.parent()
        && !parent.as_os_str().is_empty()
    {
        dirs.push(parent.to_path_buf());
    }
    let sys_root =
        env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let sys_sub = if arch == Architecture::X86 && Architecture::host() != Architecture::X86 {
        "SysWOW64"
    } else {
        "System32"
    };
    dirs.push(sys_root.join(sys_sub));
    dirs.push(sys_root);
    if let Some(path_var) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_var).filter(|p| !p.as_os_str().is_empty()));
    }
    dirs
}
