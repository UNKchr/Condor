//! Portable Executable (PE32 / PE32+) parsing and inspection.

mod coff;
mod dep_resolve;
mod export_table;
pub mod exports;
mod forwarder;
mod hash;
pub mod imports;
pub mod inspector;
pub mod parser;
mod reader;
mod sections;
