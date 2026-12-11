//! Process metadata, architecture, privileges, and access rights models.

use std::fmt;
use std::path::PathBuf;

/// Strongly typed Windows process identifier (PID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessId(u32);

impl ProcessId {
    /// Creates a `ProcessId` from a raw Win32 PID.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw `u32` process identifier.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Returns `true` if this represents the Windows System Idle Process (PID 0).
    #[must_use]
    pub const fn is_system_idle(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for ProcessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// CPU architecture of a process or PE binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Architecture {
    /// 32-bit x86 (`IMAGE_FILE_MACHINE_I386`).
    X86,
    /// 64-bit x86-64 / AMD64 (`IMAGE_FILE_MACHINE_AMD64`).
    X64,
    /// 64-bit ARM (`IMAGE_FILE_MACHINE_ARM64`).
    Arm64,
    /// Unrecognized PE machine constant.
    Unknown(u16),
}

impl Architecture {
    /// Returns the architecture of the currently compiled injector binary.
    #[must_use]
    pub const fn host() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::X64
        }
        #[cfg(target_arch = "x86")]
        {
            Self::X86
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::Arm64
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
        {
            Self::Unknown(0)
        }
    }

    /// Maps a PE COFF `Machine` field value to an [`Architecture`].
    #[must_use]
    pub const fn from_pe_machine(machine: u16) -> Self {
        match machine {
            0x014c => Self::X86,
            0x8664 => Self::X64,
            0xaa64 => Self::Arm64,
            other => Self::Unknown(other),
        }
    }

    /// Returns `true` if the architecture is a recognized Windows target.
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }

    /// Returns `true` if an injector compiled for `self` can inject into a process of `target`
    /// architecture (native match, plus `x64 -> x86` `WoW64` cross-architecture support).
    #[must_use]
    pub const fn can_inject_into(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::X64, Self::X64 | Self::X86)
                | (Self::X86, Self::X86)
                | (Self::Arm64, Self::Arm64)
        )
    }

    /// Returns `true` when `self` represents a 32-bit `x86` `WoW64` target being operated on by a
    /// 64-bit `x64` injector.
    #[must_use]
    pub const fn is_wow64_from(self, injector: Self) -> bool {
        matches!((injector, self), (Self::X64, Self::X86))
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X86 => f.write_str("x86"),
            Self::X64 => f.write_str("x64"),
            Self::Arm64 => f.write_str("ARM64"),
            Self::Unknown(code) => write!(f, "Unknown({code:#06x})"),
        }
    }
}

/// Current privilege context of the injector process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeLevel {
    /// Standard non-elevated user token.
    Standard,
    /// Elevated administrator token, with optional `SeDebugPrivilege` state.
    Elevated { se_debug_enabled: bool },
}

/// Windows Mandatory Integrity Control (MIC) level of a process token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntegrityLevel {
    /// Untrusted (`RID < 0x1000`).
    Untrusted,
    /// Low integrity sandbox (`0x1000..0x2000`, e.g. browser renderers / `AppContainer`).
    Low,
    /// Medium integrity standard user (`0x2000..0x3000`).
    Medium,
    /// High integrity elevated administrator (`0x3000..0x4000`).
    High,
    /// System integrity (`0x4000..0x5000`).
    System,
    /// Protected Process / PPL (`>= 0x5000`).
    Protected,
}

impl IntegrityLevel {
    /// Classifies a Windows integrity RID (`SECURITY_MANDATORY_*_RID`) into [`IntegrityLevel`].
    #[must_use]
    pub const fn from_rid(rid: u32) -> Self {
        match rid {
            0..=0x0FFF => Self::Untrusted,
            0x1000..=0x1FFF => Self::Low,
            0x2000..=0x2FFF => Self::Medium,
            0x3000..=0x3FFF => Self::High,
            0x4000..=0x4FFF => Self::System,
            _ => Self::Protected,
        }
    }
}

impl fmt::Display for IntegrityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Untrusted => "Untrusted",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::System => "System",
            Self::Protected => "Protected",
        };
        f.write_str(label)
    }
}

/// Snapshot metadata for a running OS process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Process identifier.
    pub pid: ProcessId,
    /// Parent process identifier, if available.
    pub parent_pid: Option<ProcessId>,
    /// Executable file name (e.g. `notepad.exe`).
    pub name: String,
    /// Full executable image path when accessible.
    pub executable_path: Option<PathBuf>,
    /// Detected process architecture, or `None` if access was denied.
    pub architecture: Option<Architecture>,
    /// Windows session ID, when available.
    pub session_id: Option<u32>,
    /// Process creation timestamp (100ns FILETIME ticks since 1601) used to detect PID reuse.
    pub creation_time: Option<u64>,
    /// Windows integrity level of the process token, when queryable.
    pub integrity_level: Option<IntegrityLevel>,
    /// Whether the current injector token could open the process with limited query rights.
    pub accessible: bool,
    /// Whether the current injector token can open the process with injection rights
    /// (`PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD`).
    pub injectable: bool,
}

/// Bitmask of abstract process access rights requested by a strategy.
///
/// Mirrors minimal Win32 rights without coupling the domain crate to `windows`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessAccess(u32);

impl ProcessAccess {
    /// Query basic process attributes (`PROCESS_QUERY_LIMITED_INFORMATION`).
    pub const QUERY_LIMITED: Self = Self(1 << 0);
    /// Allocate/free/protect remote virtual memory (`PROCESS_VM_OPERATION`).
    pub const VM_OPERATION: Self = Self(1 << 1);
    /// Write into remote virtual memory (`PROCESS_VM_WRITE`).
    pub const VM_WRITE: Self = Self(1 << 2);
    /// Read from remote virtual memory (`PROCESS_VM_READ`).
    pub const VM_READ: Self = Self(1 << 3);
    /// Spawn a remote thread (`PROCESS_CREATE_THREAD`).
    pub const CREATE_THREAD: Self = Self(1 << 4);

    /// Minimal access set required for `LoadLibraryW` + `CreateRemoteThread` injection.
    pub const LOAD_LIBRARY_MINIMAL: Self = Self(
        Self::QUERY_LIMITED.0 | Self::VM_OPERATION.0 | Self::VM_WRITE.0 | Self::CREATE_THREAD.0,
    );

    /// Returns an empty access set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Combines two access masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if `self` includes all rights in `required`.
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Returns `true` if no access rights are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}
