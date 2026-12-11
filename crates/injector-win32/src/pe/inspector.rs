//! Filesystem-backed [`PeInspector`] implementation using seek-based incremental header reads,
//! Import Table inspection, CLR `ILONLY` flag inspection, and streaming SHA-256 hashing.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use injector_domain::error::DomainError;
use injector_domain::model::pe::PeMetadata;
use injector_domain::ports::pe_inspector::PeInspector;

use crate::pe::hash::compute_file_sha256;
use crate::pe::imports::inspect_imports_and_clr;
use crate::pe::parser::{ParsedNtHeaders, parse_dos_offset, parse_pe_nt_headers_detailed};

/// Initial NT+COFF+Optional+section header read (covers >99% of PE images in one small read).
const INITIAL_NT_HEADERS_READ_BYTES: u64 = 4_096;

/// Upper bound on header bytes read after `e_lfanew` for unusually large section tables.
const MAX_NT_HEADERS_READ_BYTES: u64 = 1_048_576;

const NT_COFF_PREFIX_LEN: usize = 24;
const SECTION_HEADER_BYTES: usize = 40;

/// Concrete [`PeInspector`] performing seek-based incremental header reads in pure safe Rust.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32PeInspector;

/// Opens `path` and parses its DOS/COFF/Optional/Section headers incrementally.
pub(crate) fn open_and_parse_pe_headers(
    path: &Path,
) -> Result<(File, ParsedNtHeaders), DomainError> {
    let mut file = File::open(path).map_err(|err| io_err(path, &err))?;
    let file_size = file.metadata().map_err(|err| io_err(path, &err))?.len();

    let dos_len = usize::try_from(file_size.min(64)).unwrap_or(64);
    let mut dos_buf = vec![0_u8; dos_len];
    file.read_exact(&mut dos_buf)
        .map_err(|err| io_err(path, &err))?;

    let pe_offset = parse_dos_offset(&dos_buf, file_size)?;
    let nt_buf = read_nt_headers_incrementally(&mut file, path, file_size, pe_offset)?;
    let parsed = parse_pe_nt_headers_detailed(path, file_size, pe_offset, &nt_buf)?;
    Ok((file, parsed))
}

impl PeInspector for Win32PeInspector {
    fn inspect(&self, path: &Path) -> Result<PeMetadata, DomainError> {
        let (mut file, mut parsed) = open_and_parse_pe_headers(path)?;

        let (dependencies, is_il_only) = inspect_imports_and_clr(
            &mut file,
            path,
            parsed.metadata.architecture,
            parsed.import_dir,
            parsed.clr_dir,
            &parsed.sections,
        );
        parsed.metadata.dependencies = dependencies;
        parsed.metadata.is_dotnet_il_only = is_il_only;
        parsed.metadata.sha256 = Some(compute_file_sha256(&mut file, path)?);

        Ok(parsed.metadata)
    }
}

fn read_nt_headers_incrementally(
    file: &mut File,
    path: &Path,
    file_size: u64,
    pe_offset: usize,
) -> Result<Vec<u8>, DomainError> {
    let pe_offset_u64 = u64::try_from(pe_offset).unwrap_or(u64::MAX);
    file.seek(SeekFrom::Start(pe_offset_u64))
        .map_err(|err| io_err(path, &err))?;

    let remaining = file_size.saturating_sub(pe_offset_u64);
    let max_allowed = remaining.min(MAX_NT_HEADERS_READ_BYTES);
    let initial = max_allowed.min(INITIAL_NT_HEADERS_READ_BYTES);
    let mut nt_buf = Vec::with_capacity(usize::try_from(initial).unwrap_or(0));
    file.take(initial)
        .read_to_end(&mut nt_buf)
        .map_err(|err| io_err(path, &err))?;

    let needed = estimate_exact_headers_len(&nt_buf);
    let target = needed.min(max_allowed);
    if target > u64::try_from(nt_buf.len()).unwrap_or(u64::MAX) {
        let extra = target.saturating_sub(u64::try_from(nt_buf.len()).unwrap_or(0));
        file.take(extra)
            .read_to_end(&mut nt_buf)
            .map_err(|err| io_err(path, &err))?;
    }

    Ok(nt_buf)
}

fn estimate_exact_headers_len(nt_buf: &[u8]) -> u64 {
    if nt_buf.len() < NT_COFF_PREFIX_LEN {
        return 0;
    }
    let section_count = u16::from_le_bytes([nt_buf[6], nt_buf[7]]);
    let opt_size = u16::from_le_bytes([nt_buf[20], nt_buf[21]]);
    let total = NT_COFF_PREFIX_LEN
        .saturating_add(usize::from(opt_size))
        .saturating_add(usize::from(section_count).saturating_mul(SECTION_HEADER_BYTES));
    u64::try_from(total).unwrap_or(u64::MAX)
}

fn io_err(path: &Path, err: &std::io::Error) -> DomainError {
    DomainError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    }
}
