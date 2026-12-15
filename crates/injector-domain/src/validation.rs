//! Pure domain validation rules (Parse, don't validate).

mod guards;

use std::path::PathBuf;
use std::time::Duration;

use crate::error::DomainError;
use crate::model::injection::{
    InjectionRequest, MAX_INJECTION_TIMEOUT, MIN_INJECTION_TIMEOUT, ValidatedInjectionRequest,
};
use crate::model::pe::{PeMetadata, PeSubsystem, PeValidationError};
use crate::model::process::{Architecture, ProcessId, ProcessInfo};
pub use crate::path_rules::{
    format_display_windows_path, is_reserved_device_name, validate_dll_path,
    validate_raw_path_hygiene,
};
use guards::KERNEL_SYSTEM_PID;
pub use guards::{validate_eject_request, validate_pe_metadata_invariants};

/// Context describing the host injector environment for validation checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationContext {
    /// Architecture of the running injector binary.
    pub injector_arch: Architecture,
    /// PID of the running injector binary (used to reject accidental self-injection).
    pub injector_pid: ProcessId,
}

/// Validates cheap request invariants before performing any OS enumeration or filesystem I/O.
///
/// # Errors
///
/// Returns [`DomainError::InvalidTargetProcess`], [`DomainError::InvalidTimeout`], or
/// [`DomainError::InvalidDllPath`].
pub fn validate_preliminary_request(
    ctx: ValidationContext,
    request: &InjectionRequest,
) -> Result<(), DomainError> {
    validate_pid_invariants(ctx.injector_pid, request.target_pid)?;
    validate_timeout(request.timeout)?;
    validate_raw_path_hygiene(&request.dll_path)?;
    Ok(())
}

/// Validates a raw [`InjectionRequest`] against target process info and inspected PE metadata.
///
/// # Errors
///
/// Returns a specific [`DomainError`] if any security, architecture, path, PID, or timeout
/// invariant is violated.
pub fn validate_injection_request(
    ctx: ValidationContext,
    request: &InjectionRequest,
    target: &ProcessInfo,
    pe_metadata: &PeMetadata,
    canonical_dll_path: PathBuf,
) -> Result<ValidatedInjectionRequest, DomainError> {
    validate_target_pid(ctx.injector_pid, request.target_pid, target)?;
    if let Some(expected_ct) = request.expected_creation_time
        && target.creation_time != Some(expected_ct)
    {
        return Err(DomainError::ProcessExited { pid: target.pid });
    }
    if !target.accessible || !target.injectable {
        return Err(DomainError::AccessDenied {
            pid: target.pid,
            operation: "validate_injection_request",
        });
    }
    validate_timeout(request.timeout)?;
    validate_dll_path(&canonical_dll_path)?;
    validate_raw_path_hygiene(&request.dll_path)?;
    validate_pe_metadata_invariants(pe_metadata)?;
    validate_pe_is_dll(pe_metadata)?;
    validate_user_mode_subsystem(pe_metadata)?;
    if pe_metadata.path != canonical_dll_path {
        return Err(DomainError::InvalidDllPath {
            path: canonical_dll_path,
            reason: format!(
                "inspected PE path '{}' does not match canonical target path",
                pe_metadata.path.display()
            ),
        });
    }

    let target_arch = target
        .architecture
        .ok_or(DomainError::UnknownTargetArchitecture { pid: target.pid })?;
    validate_architectures(ctx.injector_arch, target_arch, pe_metadata.architecture)?;

    Ok(ValidatedInjectionRequest::new_unchecked(
        request.target_pid,
        target.creation_time,
        canonical_dll_path,
        request.method,
        request.timeout,
        target_arch,
        pe_metadata.clone(),
    ))
}

/// Validates target PID invariants (non-idle, non-self, matching snapshot).
///
/// # Errors
///
/// Returns [`DomainError::InvalidTargetProcess`] or [`DomainError::ProcessNotFound`].
pub fn validate_target_pid(
    injector_pid: ProcessId,
    requested_pid: ProcessId,
    target: &ProcessInfo,
) -> Result<(), DomainError> {
    validate_pid_invariants(injector_pid, requested_pid)?;
    if target.pid != requested_pid {
        return Err(DomainError::ProcessNotFound { pid: requested_pid });
    }
    Ok(())
}

const fn validate_pid_invariants(
    injector_pid: ProcessId,
    requested_pid: ProcessId,
) -> Result<(), DomainError> {
    if requested_pid.is_system_idle() {
        return Err(DomainError::InvalidTargetProcess {
            pid: requested_pid,
            reason: "cannot inject into System Idle Process (PID 0)",
        });
    }
    if requested_pid.as_u32() == KERNEL_SYSTEM_PID {
        return Err(DomainError::InvalidTargetProcess {
            pid: requested_pid,
            reason: "cannot inject into Windows kernel System process (PID 4)",
        });
    }
    if requested_pid.as_u32() == injector_pid.as_u32() {
        return Err(DomainError::InvalidTargetProcess {
            pid: requested_pid,
            reason: "self-injection into the injector process is forbidden",
        });
    }
    Ok(())
}

/// Validates that `injector` can inject into `target` (native match or `x64 -> x86` `WoW64`) and
/// that the payload DLL matches `target` exactly.
///
/// # Errors
///
/// Returns [`DomainError::UnsupportedArchitecture`],
/// [`DomainError::InjectorTargetArchMismatch`], or [`DomainError::TargetDllArchMismatch`].
pub const fn validate_architectures(
    injector: Architecture,
    target: Architecture,
    dll: Architecture,
) -> Result<(), DomainError> {
    if !injector.is_known() {
        return Err(DomainError::UnsupportedArchitecture { arch: injector });
    }
    if !target.is_known() {
        return Err(DomainError::UnsupportedArchitecture { arch: target });
    }
    if !dll.is_known() {
        return Err(DomainError::UnsupportedArchitecture { arch: dll });
    }
    if !injector.can_inject_into(target) {
        return Err(DomainError::InjectorTargetArchMismatch { injector, target });
    }
    if !arch_eq(target, dll) {
        return Err(DomainError::TargetDllArchMismatch { target, dll });
    }
    Ok(())
}

/// Validates that the inspected PE metadata carries the `IMAGE_FILE_DLL` characteristic.
///
/// # Errors
///
/// Returns [`DomainError::PeValidation`] with [`PeValidationError::NotADll`].
pub const fn validate_pe_is_dll(pe: &PeMetadata) -> Result<(), DomainError> {
    if !pe.is_dll {
        return Err(DomainError::PeValidation(PeValidationError::NotADll));
    }
    Ok(())
}

/// Validates that the PE image targets a user-mode Windows subsystem loadable via `LoadLibraryW`.
///
/// # Errors
///
/// Returns [`DomainError::PeValidation`] with [`PeValidationError::UnsupportedSubsystem`].
pub const fn validate_user_mode_subsystem(pe: &PeMetadata) -> Result<(), DomainError> {
    if !matches!(
        pe.subsystem,
        PeSubsystem::WindowsGui | PeSubsystem::WindowsCui
    ) {
        return Err(DomainError::PeValidation(
            PeValidationError::UnsupportedSubsystem {
                subsystem: pe.subsystem,
            },
        ));
    }
    Ok(())
}

/// Validates that `timeout` lies within [`MIN_INJECTION_TIMEOUT`]..=[`MAX_INJECTION_TIMEOUT`].
///
/// # Errors
///
/// Returns [`DomainError::InvalidTimeout`].
pub fn validate_timeout(timeout: Duration) -> Result<(), DomainError> {
    if timeout < MIN_INJECTION_TIMEOUT {
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        return Err(DomainError::InvalidTimeout {
            timeout_ms,
            reason: "timeout is below minimum operational threshold (100ms)",
        });
    }
    if timeout > MAX_INJECTION_TIMEOUT {
        let timeout_ms = u64::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
        return Err(DomainError::InvalidTimeout {
            timeout_ms,
            reason: "timeout exceeds maximum permitted threshold (60000ms)",
        });
    }
    Ok(())
}

const fn arch_eq(lhs: Architecture, rhs: Architecture) -> bool {
    matches!(
        (lhs, rhs),
        (Architecture::X86, Architecture::X86)
            | (Architecture::X64, Architecture::X64)
            | (Architecture::Arm64, Architecture::Arm64)
    )
}
