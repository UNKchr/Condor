//! Safe PE export forwarder string parser (`MODULE.Symbol` / `MODULE.#Ordinal`).

use std::path::Path;

use injector_domain::validation::is_reserved_device_name;

use crate::pe::exports::ExportLookup;

pub(super) fn parse_forwarder(forwarder: &str) -> Option<ExportLookup> {
    let (raw_module, symbol) = forwarder.rsplit_once('.')?;
    if !is_safe_forwarder_module(raw_module) || symbol.is_empty() {
        return None;
    }
    let has_module_ext = Path::new(raw_module).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("dll")
            || ext.eq_ignore_ascii_case("drv")
            || ext.eq_ignore_ascii_case("sys")
            || ext.eq_ignore_ascii_case("ocx")
            || ext.eq_ignore_ascii_case("exe")
    });
    let module = if has_module_ext {
        raw_module.to_owned()
    } else {
        format!("{raw_module}.dll")
    };
    if let Some(ord_str) = symbol.strip_prefix('#') {
        if ord_str.is_empty() || !ord_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ordinal = ord_str.parse::<u16>().ok()?;
        if ordinal == 0 {
            return None;
        }
        return Some(ExportLookup::ForwardedOrdinal { module, ordinal });
    }
    if symbol
        .chars()
        .any(|ch| matches!(ch, '\\' | '/' | ':' | '\0'))
    {
        return None;
    }
    Some(ExportLookup::Forwarded {
        module,
        symbol: symbol.to_owned(),
    })
}

fn is_safe_forwarder_module(raw_module: &str) -> bool {
    if raw_module.is_empty()
        || raw_module == "."
        || raw_module.contains("..")
        || raw_module.starts_with('.')
        || raw_module.ends_with('.')
        || raw_module.starts_with(' ')
        || raw_module.ends_with(' ')
    {
        return false;
    }
    if raw_module.bytes().any(|b| b < 0x20)
        || raw_module
            .chars()
            .any(|ch| matches!(ch, '\\' | '/' | ':' | '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    let stem = raw_module.split('.').next().unwrap_or(raw_module);
    !is_reserved_device_name(stem)
}
