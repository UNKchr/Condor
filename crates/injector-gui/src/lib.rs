#![forbid(unsafe_code)]
//! GPUI desktop interface library for Condor.
//!
//! Strictly prohibits direct Win32 calls or blocking operations on the UI thread; all OS
//! interactions are mediated asynchronously through `injector-app`.

pub mod actions;
pub mod app_state;
mod backend;
mod state_actions;
mod state_events;
mod state_format;
mod state_inject;
mod state_queries;
pub mod state_types;
pub mod theme;
pub mod views;
