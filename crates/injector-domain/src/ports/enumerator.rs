//! Process enumeration port.

use crate::error::DomainError;
use crate::model::process::{PrivilegeLevel, ProcessId, ProcessInfo};

/// Port for enumerating running processes and inspecting current injector privileges.
pub trait ProcessEnumerator: Send + Sync {
    /// Captures a point-in-time snapshot of running OS processes.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if creating or iterating the process snapshot fails.
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, DomainError>;

    /// Looks up a single process by [`ProcessId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if the underlying snapshot query fails.
    fn find_by_pid(&self, pid: ProcessId) -> Result<Option<ProcessInfo>, DomainError> {
        let processes = self.list_processes()?;
        Ok(processes.into_iter().find(|proc_info| proc_info.pid == pid))
    }

    /// Returns the privilege level of the current injector process.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OsError`] if querying the current process token fails.
    fn current_privilege_level(&self) -> Result<PrivilegeLevel, DomainError>;
}
