//! Win32/NT API adapter implementations for `injector-domain`.
//!
//! All `unsafe` FFI calls in production code are strictly isolated within this crate and
//! accompanied by explicit `// SAFETY:` invariants.

pub mod error;
pub mod pe;
pub mod privilege;
pub mod process;
pub mod raii;
pub mod strategy;
pub mod utf16;
