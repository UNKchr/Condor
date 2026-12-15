//! Remote 32-bit (`WoW64`) symbol resolution via `LIST_MODULES_32BIT` + safe PE32 export parsing.

use std::env;
use std::path::{Path, PathBuf};

use injector_domain::error::DomainError;
use injector_domain::model::injection::LoadedModule;
use injector_domain::model::process::{Architecture, ProcessId};

use crate::pe::exports::{
    ExportLookup, lookup_pe_export_in_file_for_arch, lookup_pe_export_ordinal_in_file_for_arch,
};
use crate::strategy::module_list::list_loaded_modules_32bit;

const MAX_FORWARDER_HOPS: usize = 4;

enum SymbolQuery {
    Name(String),
    Ordinal(u16),
}

/// Returns `true` if `pid` has already mapped 32-bit `kernel32.dll` (excluding newly created
/// suspended `WoW64` processes whose 32-bit loader has not initialized yet).
#[must_use]
pub(crate) fn is_wow64_loader_ready(pid: ProcessId) -> bool {
    list_loaded_modules_32bit(pid)
        .is_ok_and(|modules| find_module_32bit(&modules, "kernel32.dll").is_some())
}

/// Resolves the 32-bit virtual address of `symbol_name` exported by `module_name` inside a remote
/// `WoW64` (`x86`) target process `pid`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidTargetProcess`] if the 32-bit loader has not mapped
/// `kernel32.dll` yet (e.g. a suspended process), or [`DomainError::SymbolResolutionFailed`] if
/// the symbol cannot be resolved within 32-bit address bounds.
pub(crate) fn resolve_remote_wow64_symbol(
    pid: ProcessId,
    module_name: &'static str,
    symbol_name: &'static str,
) -> Result<usize, DomainError> {
    let modules =
        list_loaded_modules_32bit(pid).map_err(|_| symbol_err(module_name, symbol_name))?;
    if modules.is_empty() || find_module_32bit(&modules, module_name).is_none() {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "target WoW64 process has not initialized 32-bit kernel32.dll (process may be suspended)",
        });
    }

    let mut current_module = module_name.to_owned();
    let mut query = SymbolQuery::Name(symbol_name.to_owned());

    for _ in 0..MAX_FORWARDER_HOPS {
        let Some(loaded) = find_module_32bit(&modules, &current_module) else {
            return Err(symbol_err(module_name, symbol_name));
        };
        let host_path = translate_wow64_system_path(&loaded.path);
        let lookup = lookup_symbol_step(&host_path, &query)
            .map_err(|_| symbol_err(module_name, symbol_name))?;

        match lookup {
            Some(ExportLookup::Rva(rva)) => {
                return compute_validated_32bit_addr(loaded, rva, module_name, symbol_name);
            }
            Some(ExportLookup::Forwarded { module, symbol }) => {
                current_module = module;
                query = SymbolQuery::Name(symbol);
            }
            Some(ExportLookup::ForwardedOrdinal { module, ordinal }) => {
                current_module = module;
                query = SymbolQuery::Ordinal(ordinal);
            }
            None => return Err(symbol_err(module_name, symbol_name)),
        }
    }

    Err(symbol_err(module_name, symbol_name))
}

fn lookup_symbol_step(
    host_path: &Path,
    query: &SymbolQuery,
) -> Result<Option<ExportLookup>, DomainError> {
    match query {
        SymbolQuery::Name(name) => {
            lookup_pe_export_in_file_for_arch(host_path, name, Architecture::X86)
        }
        SymbolQuery::Ordinal(ord) => {
            lookup_pe_export_ordinal_in_file_for_arch(host_path, *ord, Architecture::X86)
        }
    }
}

/// Translates a path reported by a 32-bit `WoW64` process (`%SystemRoot%\System32\...`) to the
/// true 32-bit binary path (`%SystemRoot%\SysWOW64\...`) readable from a 64-bit host process.
fn translate_wow64_system_path(reported: &Path) -> PathBuf {
    let raw = reported.to_string_lossy();
    let sys_root = env::var("SystemRoot").unwrap_or_else(|_| String::from(r"C:\Windows"));
    let prefix = format!(
        r"{}\system32\",
        sys_root.trim_end_matches('\\').to_ascii_lowercase()
    );
    let lower = raw.to_ascii_lowercase();
    if let Some(rest_start) = lower.strip_prefix(&prefix).map(|r| raw.len() - r.len()) {
        return PathBuf::from(format!(
            r"{}\SysWOW64\{}",
            sys_root.trim_end_matches('\\'),
            &raw[rest_start..]
        ));
    }
    reported.to_path_buf()
}

/// Validates that the entire `[remote_addr, remote_addr + size)` buffer fits inside the 32-bit
/// `WoW64` user address space (`<= 4 GiB`).
///
/// # Errors
///
/// Returns [`DomainError::RemoteAllocationFailed`] if the remote buffer is null, empty, overflows,
/// or straddles the 4 GiB boundary.
pub(crate) fn ensure_wow64_pointer(
    pid: ProcessId,
    remote_addr: usize,
    size: usize,
) -> Result<(), DomainError> {
    let end = u64::try_from(remote_addr)
        .ok()
        .and_then(|start| start.checked_add(u64::try_from(size).ok()?));
    if remote_addr == 0 || size == 0 || end.is_none_or(|e| e > u64::from(u32::MAX) + 1) {
        return Err(DomainError::RemoteAllocationFailed { pid, size, code: 0 });
    }
    Ok(())
}

fn find_module_32bit<'a>(modules: &'a [LoadedModule], name: &str) -> Option<&'a LoadedModule> {
    modules
        .iter()
        .find(|m| u32::try_from(m.base_address).is_ok() && m.name.eq_ignore_ascii_case(name))
}

fn compute_validated_32bit_addr(
    loaded: &LoadedModule,
    rva: u32,
    module_name: &'static str,
    symbol_name: &'static str,
) -> Result<usize, DomainError> {
    if loaded.image_size != 0 && rva >= loaded.image_size {
        return Err(symbol_err(module_name, symbol_name));
    }
    let addr = loaded
        .base_address
        .checked_add(u64::from(rva))
        .ok_or_else(|| symbol_err(module_name, symbol_name))?;
    if addr == 0 || u32::try_from(addr).is_err() {
        return Err(symbol_err(module_name, symbol_name));
    }
    usize::try_from(addr).map_err(|_| symbol_err(module_name, symbol_name))
}

const fn symbol_err(module: &'static str, symbol: &'static str) -> DomainError {
    DomainError::SymbolResolutionFailed {
        module,
        symbol,
        code: 0,
    }
}
