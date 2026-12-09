//! Injection progress events and operational state machine.

use std::fmt;
use std::time::SystemTime;

use crate::error::DomainError;
use crate::model::process::ProcessId;

/// Discrete stages of an injection pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InjectionStage {
    /// Checking process, path, PE headers, and architecture compatibility.
    Validating,
    /// Opening target process handle with minimal required rights.
    OpeningProcess,
    /// Allocating remote virtual memory in the target process.
    AllocatingRemoteMemory,
    /// Writing payload path or image into remote memory.
    WritingPayload,
    /// Resolving `LoadLibraryW` address in `kernel32.dll`.
    ResolvingEntryPoint,
    /// Spawning the remote execution thread.
    CreatingRemoteThread,
    /// Waiting for the remote thread to finish.
    WaitingForCompletion,
    /// Verifying module presence in the target process.
    VerifyingModule,
    /// Releasing remote allocations and OS handles.
    CleaningUp,
    /// Injection finished successfully.
    Completed,
    /// Injection aborted due to an error.
    Failed,
}

impl InjectionStage {
    /// Returns the monotonic pipeline order index for forward-progress validation.
    #[must_use]
    pub const fn ordinal(self) -> u8 {
        match self {
            Self::Validating => 0,
            Self::OpeningProcess => 1,
            Self::AllocatingRemoteMemory => 2,
            Self::WritingPayload => 3,
            Self::ResolvingEntryPoint => 4,
            Self::CreatingRemoteThread => 5,
            Self::WaitingForCompletion => 6,
            Self::CleaningUp => 7,
            Self::VerifyingModule => 8,
            Self::Completed => 9,
            Self::Failed => 10,
        }
    }
}

impl fmt::Display for InjectionStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Validating => "Validating",
            Self::OpeningProcess => "Opening Process",
            Self::AllocatingRemoteMemory => "Allocating Remote Memory",
            Self::WritingPayload => "Writing Payload",
            Self::ResolvingEntryPoint => "Resolving Entry Point",
            Self::CreatingRemoteThread => "Creating Remote Thread",
            Self::WaitingForCompletion => "Waiting For Completion",
            Self::VerifyingModule => "Verifying Module",
            Self::CleaningUp => "Cleaning Up",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
        };
        f.write_str(label)
    }
}

/// Progress event emitted during an injection operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionEvent {
    /// Current pipeline stage.
    pub stage: InjectionStage,
    /// Human-readable status detail.
    pub message: String,
    /// Wall-clock timestamp when the event was created.
    pub timestamp: SystemTime,
}

impl InjectionEvent {
    /// Creates a timestamped progress event.
    #[must_use]
    pub fn now(stage: InjectionStage, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
            timestamp: SystemTime::now(),
        }
    }
}

/// High-level state machine for the injector workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    /// Ready for user input.
    Idle,
    /// Inspecting a DLL or refreshing process metadata.
    Inspecting,
    /// Actively injecting into `pid` at `stage`.
    Injecting {
        pid: ProcessId,
        stage: InjectionStage,
    },
    /// Last operation succeeded.
    Succeeded { pid: ProcessId },
    /// Last operation failed.
    Failed,
}

impl OperationState {
    /// Validates and performs a state machine transition.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidStateTransition`] if transitioning from `self` to `next`
    /// violates the workflow lifecycle.
    pub const fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        let allowed = match (self, next) {
            (
                Self::Idle | Self::Succeeded { .. } | Self::Failed,
                Self::Idle | Self::Inspecting | Self::Failed,
            )
            | (Self::Inspecting, Self::Idle | Self::Failed)
            | (Self::Injecting { .. }, Self::Failed) => true,
            (
                Self::Idle | Self::Succeeded { .. } | Self::Failed,
                Self::Injecting {
                    pid,
                    stage: InjectionStage::Validating,
                },
            ) => !pid.is_system_idle(),
            (
                Self::Injecting {
                    pid: current,
                    stage: from,
                },
                Self::Injecting {
                    pid: target,
                    stage: to,
                },
            ) => Self::can_advance_stage(current, from, target, to),
            (
                Self::Injecting {
                    pid: current,
                    stage: from,
                },
                Self::Succeeded { pid: target },
            ) => Self::can_succeed(current, from, target),
            _ => false,
        };

        if allowed {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                from: self,
                to: next,
            })
        }
    }

    const fn can_advance_stage(
        current: ProcessId,
        from: InjectionStage,
        target: ProcessId,
        to: InjectionStage,
    ) -> bool {
        let skips_all_execution = matches!(
            (from, to),
            (InjectionStage::Validating, InjectionStage::Completed)
        );
        current.as_u32() == target.as_u32()
            && !target.is_system_idle()
            && !matches!(from, InjectionStage::Completed | InjectionStage::Failed)
            && !skips_all_execution
            && (matches!(to, InjectionStage::Failed) || to.ordinal() > from.ordinal())
    }

    const fn can_succeed(current: ProcessId, from: InjectionStage, target: ProcessId) -> bool {
        current.as_u32() == target.as_u32()
            && !target.is_system_idle()
            && !matches!(from, InjectionStage::Failed)
            && from.ordinal() >= InjectionStage::CreatingRemoteThread.ordinal()
    }

    /// Returns `true` if an injection is actively running.
    #[must_use]
    pub const fn is_busy(self) -> bool {
        matches!(self, Self::Inspecting | Self::Injecting { .. })
    }
}
