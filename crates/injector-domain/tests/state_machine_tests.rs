#![forbid(unsafe_code)]

use injector_domain::error::DomainError;
use injector_domain::model::pe::PeSubsystem;
use injector_domain::model::process::{Architecture, ProcessAccess, ProcessId};
use injector_domain::model::progress::{InjectionStage, OperationState};

#[test]
fn allows_valid_operation_state_lifecycle() -> Result<(), DomainError> {
    let pid = ProcessId::from_raw(4242);

    let state = OperationState::Idle;
    assert!(!state.is_busy());

    let state = state.transition_to(OperationState::Inspecting)?;
    assert!(state.is_busy());

    let state = state.transition_to(OperationState::Idle)?;
    let state = state.transition_to(OperationState::Injecting {
        pid,
        stage: InjectionStage::Validating,
    })?;
    assert!(state.is_busy());

    let state = state.transition_to(OperationState::Injecting {
        pid,
        stage: InjectionStage::CreatingRemoteThread,
    })?;
    let state = state.transition_to(OperationState::Succeeded { pid })?;
    assert!(!state.is_busy());

    let state = state.transition_to(OperationState::Idle)?;
    assert_eq!(state, OperationState::Idle);
    Ok(())
}

#[test]
fn rejects_illegal_state_transitions() {
    let pid_a = ProcessId::from_raw(100);
    let pid_b = ProcessId::from_raw(200);

    // Cannot start injecting at a mid-pipeline stage
    let skip_validating = OperationState::Idle.transition_to(OperationState::Injecting {
        pid: pid_a,
        stage: InjectionStage::WritingPayload,
    });
    assert!(matches!(
        skip_validating,
        Err(DomainError::InvalidStateTransition { .. })
    ));

    // Cannot switch PID mid-injection
    let injecting_a = OperationState::Injecting {
        pid: pid_a,
        stage: InjectionStage::Validating,
    };
    let switch_pid = injecting_a.transition_to(OperationState::Injecting {
        pid: pid_b,
        stage: InjectionStage::OpeningProcess,
    });
    assert!(matches!(
        switch_pid,
        Err(DomainError::InvalidStateTransition { .. })
    ));

    // Cannot succeed with a different PID
    let wrong_success = injecting_a.transition_to(OperationState::Succeeded { pid: pid_b });
    assert!(matches!(
        wrong_success,
        Err(DomainError::InvalidStateTransition { .. })
    ));

    // Cannot jump directly from Inspecting to Injecting
    let inspect_to_inject = OperationState::Inspecting.transition_to(OperationState::Injecting {
        pid: pid_a,
        stage: InjectionStage::Validating,
    });
    assert!(matches!(
        inspect_to_inject,
        Err(DomainError::InvalidStateTransition { .. })
    ));
}

#[test]
fn process_access_follows_least_privilege() {
    let minimal = ProcessAccess::LOAD_LIBRARY_MINIMAL;

    assert!(minimal.contains(ProcessAccess::QUERY_LIMITED));
    assert!(minimal.contains(ProcessAccess::VM_OPERATION));
    assert!(minimal.contains(ProcessAccess::VM_WRITE));
    assert!(minimal.contains(ProcessAccess::CREATE_THREAD));
    assert!(!minimal.contains(ProcessAccess::VM_READ));

    let with_read = minimal.union(ProcessAccess::VM_READ);
    assert!(with_read.contains(ProcessAccess::VM_READ));
    assert!(ProcessAccess::empty().is_empty());
}

#[test]
fn maps_pe_machine_and_subsystem_constants() {
    assert_eq!(Architecture::from_pe_machine(0x014c), Architecture::X86);
    assert_eq!(Architecture::from_pe_machine(0x8664), Architecture::X64);
    assert_eq!(Architecture::from_pe_machine(0xaa64), Architecture::Arm64);
    assert!(!Architecture::from_pe_machine(0x9999).is_known());

    assert_eq!(PeSubsystem::from_raw(2), PeSubsystem::WindowsGui);
    assert_eq!(PeSubsystem::from_raw(3), PeSubsystem::WindowsCui);
    assert_eq!(PeSubsystem::from_raw(99), PeSubsystem::Other(99));
}
