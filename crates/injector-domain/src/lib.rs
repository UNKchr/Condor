#![forbid(unsafe_code)]
//! Pure domain models, port traits, error taxonomy, and validation rules for Condor.
//!
//! This crate has zero dependencies on Win32 APIs or GUI frameworks.

pub mod error;
pub mod model;
mod path_rules;
pub mod ports;
pub mod validation;
