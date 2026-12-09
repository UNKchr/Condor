#![forbid(unsafe_code)]
//! Harmless target process used by Condor end-to-end injection tests.
//!
//! Signals readiness on stdout (`READY:<pid>`), blocks until stdin closes or receives a line,
//! and self-terminates via a failsafe watchdog timer so it can never leak as a zombie process.

use std::io::{self, BufRead, Write};
use std::thread;
use std::time::Duration;

const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(30);

fn main() {
    let pid = std::process::id();
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "READY:{pid}");
    let _ = stdout.flush();
    drop(stdout);

    thread::spawn(|| {
        thread::sleep(WATCHDOG_TIMEOUT);
        std::process::exit(0);
    });

    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);
}
