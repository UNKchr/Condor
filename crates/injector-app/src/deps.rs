//! Dependency injection container and path resolution port for [`crate::service::InjectionService`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use injector_domain::error::DomainError;
use injector_domain::ports::enumerator::ProcessEnumerator;
use injector_domain::ports::handle::ProcessOpener;
use injector_domain::ports::module_inspector::{ModuleEjector, ModuleInspector};
use injector_domain::ports::pe_inspector::PeInspector;
use injector_domain::ports::strategy::InjectionStrategy;
use injector_domain::validation::ValidationContext;

/// Port for resolving/canonicalizing filesystem paths before validation and injection.
pub trait PathResolver: Send + Sync {
    /// Resolves `path` into an absolute canonical filesystem path.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Io`] if canonicalization fails.
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError>;
}

/// Default [`PathResolver`] backed by `std::fs::canonicalize`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPathResolver;

impl PathResolver for StdPathResolver {
    fn resolve(&self, path: &Path) -> Result<PathBuf, DomainError> {
        let canonical = std::fs::canonicalize(path).map_err(|err| DomainError::Io {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        let metadata = std::fs::metadata(&canonical).map_err(|err| DomainError::Io {
            path: canonical.clone(),
            message: err.to_string(),
        })?;
        if !metadata.is_file() {
            return Err(DomainError::InvalidDllPath {
                path: canonical,
                reason: String::from("resolved path is not a regular file"),
            });
        }
        Ok(canonical)
    }
}

/// Injected ports required by [`crate::service::InjectionService`].
pub struct ServiceDependencies {
    /// OS process enumerator and privilege inspector.
    pub enumerator: Box<dyn ProcessEnumerator>,
    /// Minimal-privilege process handle opener.
    pub opener: Box<dyn ProcessOpener>,
    /// PE32/PE32+ header inspector.
    pub pe_inspector: Box<dyn PeInspector>,
    /// Path canonicalizer.
    pub path_resolver: Box<dyn PathResolver>,
    /// Loaded-module inspector for target processes.
    pub module_inspector: Arc<dyn ModuleInspector>,
    /// Remote DLL ejector (`FreeLibrary`).
    pub module_ejector: Box<dyn ModuleEjector>,
    /// Available injection strategies indexed by `InjectionMethod`.
    pub strategies: Vec<Box<dyn InjectionStrategy>>,
    /// Host injector architecture and PID validation context.
    pub validation_ctx: ValidationContext,
}

impl fmt::Debug for ServiceDependencies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceDependencies")
            .field("strategy_count", &self.strategies.len())
            .field("validation_ctx", &self.validation_ctx)
            .finish_non_exhaustive()
    }
}
