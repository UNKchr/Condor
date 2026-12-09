//! Portable Executable (PE) metadata and validation error types.

use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

use crate::model::process::Architecture;

/// PE optional header format variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeFormat {
    /// 32-bit PE (`0x10B`).
    Pe32,
    /// 64-bit PE32+ (`0x20B`).
    Pe32Plus,
}

impl fmt::Display for PeFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pe32 => f.write_str("PE32"),
            Self::Pe32Plus => f.write_str("PE32+"),
        }
    }
}

/// Windows PE subsystem identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeSubsystem {
    /// Native kernel/boot driver (`1`).
    Native,
    /// Windows GUI subsystem (`2`).
    WindowsGui,
    /// Windows console subsystem (`3`).
    WindowsCui,
    /// POSIX console subsystem (`7`).
    PosixCui,
    /// EFI application (`10`).
    EfiApplication,
    /// Any other valid numeric subsystem identifier.
    Other(u16),
}

impl PeSubsystem {
    /// Converts a raw PE `Subsystem` field value into [`PeSubsystem`].
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        match raw {
            1 => Self::Native,
            2 => Self::WindowsGui,
            3 => Self::WindowsCui,
            7 => Self::PosixCui,
            10 => Self::EfiApplication,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for PeSubsystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Native => f.write_str("Native"),
            Self::WindowsGui => f.write_str("Windows GUI"),
            Self::WindowsCui => f.write_str("Windows CUI"),
            Self::PosixCui => f.write_str("POSIX CUI"),
            Self::EfiApplication => f.write_str("EFI Application"),
            Self::Other(code) => write!(f, "Other({code})"),
        }
    }
}

/// Availability status of a DLL imported by a PE payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DependencyStatus {
    /// Located in the payload directory, Windows system directory, or `PATH`.
    Available,
    /// Virtual Windows API Set (`api-ms-win-*` / `ext-ms-win-*`) resolved by the OS loader.
    ApiSet,
    /// Not found in standard loader search locations (likely to cause `LoadLibraryW` failure).
    Missing,
}

impl fmt::Display for DependencyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Available => f.write_str("Available"),
            Self::ApiSet => f.write_str("API Set"),
            Self::Missing => f.write_str("Missing"),
        }
    }
}

/// Imported DLL dependency extracted from a PE image's Import Directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeDependency {
    /// Imported DLL name (e.g. `KERNEL32.dll`, `VCRUNTIME140D.dll`).
    pub name: String,
    /// Heuristically resolved availability status on this machine.
    pub status: DependencyStatus,
}

/// Extracted metadata from a validated PE image on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeMetadata {
    /// Path to the inspected binary.
    pub path: PathBuf,
    /// File size on disk in bytes.
    pub file_size: u64,
    /// CPU architecture encoded in the COFF header.
    pub architecture: Architecture,
    /// PE32 or PE32+ optional header format.
    pub format: PeFormat,
    /// Whether `IMAGE_FILE_DLL` (`0x2000`) is set in COFF characteristics.
    pub is_dll: bool,
    /// Whether the image contains a non-empty CLR/.NET runtime header directory.
    pub is_dotnet: bool,
    /// Whether the CLR header sets `COMIMAGE_FLAGS_ILONLY` (`0x1`, pure managed IL assembly).
    pub is_dotnet_il_only: bool,
    /// Image target subsystem.
    pub subsystem: PeSubsystem,
    /// Relative Virtual Address (RVA) of `DllMain` / entry point.
    pub entry_point_rva: u32,
    /// Size of the loaded image in memory (`SizeOfImage`).
    pub image_size: u32,
    /// Number of COFF sections.
    pub section_count: u16,
    /// Imported DLL dependencies extracted from the PE Import Table.
    pub dependencies: Vec<PeDependency>,
    /// Lowercase hex SHA-256 digest of the binary on disk, when computed.
    pub sha256: Option<String>,
}

impl PeMetadata {
    /// Returns the number of imported dependencies classified as [`DependencyStatus::Missing`].
    #[must_use]
    pub fn missing_dependency_count(&self) -> usize {
        self.dependencies
            .iter()
            .filter(|dep| dep.status == DependencyStatus::Missing)
            .count()
    }
}

/// Errors encountered while parsing or validating a PE binary.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PeValidationError {
    /// Input buffer is smaller than the minimum DOS header size.
    #[error("file is too small to be a valid PE image ({actual} bytes, minimum {minimum})")]
    FileTooSmall { actual: usize, minimum: usize },

    /// Missing `"MZ"` (`0x5A4D`) DOS header magic.
    #[error("invalid DOS header signature: found {found:#06x}, expected 0x5a4d")]
    InvalidDosSignature { found: u16 },

    /// `e_lfanew` points outside the file bounds or overlaps the DOS header.
    #[error("invalid PE header offset {offset:#x} for file of {file_size} bytes")]
    InvalidPeOffset { offset: u32, file_size: usize },

    /// Missing `"PE\0\0"` (`0x0000_4550`) NT signature.
    #[error("invalid NT signature: found {found:#010x}, expected 0x00004550")]
    InvalidNtSignature { found: u32 },

    /// Optional header magic is neither PE32 (`0x10B`) nor PE32+ (`0x20B`).
    #[error("invalid optional header magic: {magic:#06x}")]
    InvalidOptionalHeaderMagic { magic: u16 },

    /// COFF machine type conflicts with the PE32/PE32+ optional header magic.
    #[error("COFF machine {machine} conflicts with optional header format {format}")]
    FormatArchitectureConflict {
        machine: Architecture,
        format: PeFormat,
    },

    /// Header structure was truncated before required fields could be read.
    #[error("truncated PE structure while reading {section}")]
    TruncatedHeader { section: &'static str },

    /// PE header fields are structurally invalid or degenerate.
    #[error("corrupt PE header: {reason}")]
    CorruptHeader { reason: &'static str },

    /// PE subsystem is not loadable via user-mode `LoadLibraryW` (e.g. Native or EFI).
    #[error("unsupported PE subsystem for user-mode DLL injection: {subsystem}")]
    UnsupportedSubsystem { subsystem: PeSubsystem },

    /// Image is a valid PE file, but lacks the `IMAGE_FILE_DLL` characteristic.
    #[error("binary is a valid PE file, but is not a DLL (IMAGE_FILE_DLL flag missing)")]
    NotADll,
}
