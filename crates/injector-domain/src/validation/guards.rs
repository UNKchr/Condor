//! Secondary domain guards for PE metadata structural invariants and remote module ejection.

use std::time::Duration;

use crate::error::DomainError;
use crate::model::injection::is_system_critical_module;
use crate::model::pe::{PeMetadata, PeValidationError};
use crate::model::process::ProcessId;
use crate::validation::{ValidationContext, validate_timeout};

/// Windows NT Kernel `System` process ID (no user-mode address space or `kernel32.dll`).
pub(super) const KERNEL_SYSTEM_PID: u32 = 4;

/// Minimum DOS header size required for any valid PE binary.
const MIN_PE_FILE_SIZE: u64 = 64;

/// Windows virtual memory allocation granularity mask (`64 KiB - 1`).
const ALLOCATION_GRANULARITY_MASK: u64 = 0xFFFF;

/// Validates structural PE metadata invariants before allowing injection.
///
/// Guards against degenerate or manually constructed [`PeMetadata`] structs with zero file size,
/// zero image size, zero sections, or out-of-bounds `AddressOfEntryPoint`.
///
/// # Errors
///
/// Returns [`DomainError::PeValidation`].
pub fn validate_pe_metadata_invariants(pe: &PeMetadata) -> Result<(), DomainError> {
    if pe.file_size < MIN_PE_FILE_SIZE {
        return Err(DomainError::PeValidation(PeValidationError::FileTooSmall {
            actual: usize::try_from(pe.file_size).unwrap_or(usize::MAX),
            minimum: usize::try_from(MIN_PE_FILE_SIZE).unwrap_or(64),
        }));
    }
    if pe.image_size == 0 {
        return Err(DomainError::PeValidation(
            PeValidationError::CorruptHeader {
                reason: "SizeOfImage is zero",
            },
        ));
    }
    if pe.section_count == 0 {
        return Err(DomainError::PeValidation(
            PeValidationError::CorruptHeader {
                reason: "PE image declares zero sections",
            },
        ));
    }
    if pe.entry_point_rva >= pe.image_size {
        return Err(DomainError::PeValidation(
            PeValidationError::CorruptHeader {
                reason: "AddressOfEntryPoint is outside SizeOfImage",
            },
        ));
    }
    Ok(())
}

/// Validates all domain invariants for a remote module ejection request before any OS lookup.
///
/// # Errors
///
/// Returns [`DomainError::InvalidTargetProcess`], [`DomainError::InvalidTimeout`], or
/// [`DomainError::OsError`] if the PID, timeout, module base address, or module name is invalid.
pub fn validate_eject_request(
    ctx: ValidationContext,
    pid: ProcessId,
    base_address: u64,
    module_name: &str,
    timeout: Duration,
) -> Result<(), DomainError> {
    if pid.is_system_idle() {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "cannot eject module from System Idle Process (PID 0)",
        });
    }
    if pid.as_u32() == KERNEL_SYSTEM_PID {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "cannot eject module from Windows kernel System process (PID 4)",
        });
    }
    if pid.as_u32() == ctx.injector_pid.as_u32() {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "self-ejection from the injector process is forbidden",
        });
    }
    validate_timeout(timeout)?;
    if base_address == 0 {
        return Err(DomainError::OsError {
            operation: "validate_eject_request",
            code: 0,
            message: String::from("cannot eject module with null base address"),
        });
    }
    if (base_address & ALLOCATION_GRANULARITY_MASK) != 0 {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "module base address is not aligned to 64 KiB allocation granularity",
        });
    }
    if module_name.trim().is_empty() {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "module name must not be empty",
        });
    }
    if is_system_critical_module(module_name) {
        return Err(DomainError::InvalidTargetProcess {
            pid,
            reason: "ejecting critical Windows system or main executable modules is forbidden",
        });
    }
    Ok(())
}
