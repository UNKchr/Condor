//! Injection strategy and progress sink ports.

use crate::error::DomainError;
use crate::model::injection::{InjectionMethod, InjectionOutcome, ValidatedInjectionRequest};
use crate::model::process::ProcessAccess;
use crate::model::progress::InjectionEvent;
use crate::ports::handle::ProcessOpener;

/// Receiver for structured progress events emitted during injection.
pub trait ProgressSink: Send {
    /// Records or forwards a progress event.
    fn emit(&mut self, event: InjectionEvent);
}

/// No-op [`ProgressSink`] useful for headless callers and unit tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProgressSink;

impl ProgressSink for NoopProgressSink {
    fn emit(&mut self, _event: InjectionEvent) {}
}

/// Port representing a concrete DLL injection technique.
pub trait InjectionStrategy: Send + Sync {
    /// Identifies which technique this strategy implements.
    fn method(&self) -> InjectionMethod;

    /// Returns the minimal process access rights required by this strategy.
    fn required_access(&self) -> ProcessAccess;

    /// Executes the injection against a pre-validated request.
    ///
    /// # Errors
    ///
    /// Returns a typed [`DomainError`] describing the exact failure stage.
    fn inject(
        &self,
        opener: &dyn ProcessOpener,
        request: &ValidatedInjectionRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<InjectionOutcome, DomainError>;
}
