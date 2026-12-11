#![forbid(unsafe_code)]
//! Application orchestration layer for Condor.
//!
//! Coordinates `injector-domain` ports on a dedicated background worker thread so the GPUI
//! foreground rendering thread never performs blocking OS operations.

pub mod command;
pub mod deps;
pub mod event;
pub mod history;
mod modules;
mod pipeline;
pub mod service;
pub mod watch;
pub mod worker;
