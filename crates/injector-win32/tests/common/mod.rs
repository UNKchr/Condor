//! Shared E2E artifact builder and RAII child-process/tempdir guards for Win32 E2E tests.

#![allow(dead_code)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use injector_domain::model::process::{Architecture, ProcessId};
use injector_domain::validation::ValidationContext;

const CREATE_SUSPENDED: u32 = 0x0000_0004;

#[derive(Debug, Clone)]
pub(crate) struct E2eArtifacts {
    pub(crate) target_exe: PathBuf,
    pub(crate) payload_dll: PathBuf,
}

static ARTIFACTS: OnceLock<Result<E2eArtifacts, String>> = OnceLock::new();
static WOW64_ARTIFACTS: OnceLock<Result<E2eArtifacts, String>> = OnceLock::new();

pub(crate) fn ensure_e2e_artifacts() -> Result<&'static E2eArtifacts, String> {
    ARTIFACTS
        .get_or_init(|| build_e2e_artifacts(None))
        .as_ref()
        .map_err(Clone::clone)
}

pub(crate) fn ensure_wow64_i686_artifacts() -> Result<&'static E2eArtifacts, String> {
    WOW64_ARTIFACTS
        .get_or_init(|| build_e2e_artifacts(Some("i686-pc-windows-msvc")))
        .as_ref()
        .map_err(Clone::clone)
}

fn build_e2e_artifacts(target_triple: Option<&str>) -> Result<E2eArtifacts, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| String::from("failed to resolve workspace root"))?;
    let e2e_target_dir = workspace_root.join("target").join("e2e-artifacts");

    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(workspace_root)
        .args([
            "build",
            "--package",
            "test-target",
            "--package",
            "test-payload",
            "--target-dir",
        ])
        .arg(&e2e_target_dir);
    if let Some(triple) = target_triple {
        cmd.args(["--target", triple]);
    }
    let status = cmd
        .status()
        .map_err(|err| format!("failed to invoke cargo build for E2E artifacts: {err}"))?;

    if !status.success() {
        return Err(format!(
            "cargo build for E2E artifacts ({target_triple:?}) failed with status {status}"
        ));
    }

    let debug_dir = match target_triple {
        Some(triple) => e2e_target_dir.join(triple).join("debug"),
        None => e2e_target_dir.join("debug"),
    };
    let target_exe = debug_dir.join("test-target.exe");
    let payload_dll = debug_dir.join("test_payload.dll");
    if !target_exe.is_file() || !payload_dll.is_file() {
        return Err(format!(
            "missing E2E binaries: target={}, payload={}",
            target_exe.display(),
            payload_dll.display()
        ));
    }

    Ok(E2eArtifacts {
        target_exe,
        payload_dll,
    })
}

/// RAII process guard ensuring `test-target` is always terminated cleanly even on test failure.
pub(crate) struct TestTargetGuard {
    pid: ProcessId,
    stdin: Option<ChildStdin>,
    child: Child,
}

impl TestTargetGuard {
    pub(crate) fn spawn(exe_path: &Path) -> Result<Self, String> {
        let mut child = Command::new(exe_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("failed to spawn test-target: {err}"))?;

        let pid = ProcessId::from_raw(child.id());
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| String::from("test-target stdout pipe missing"))?;

        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        reader
            .read_line(&mut ready_line)
            .map_err(|err| format!("failed reading READY banner from test-target: {err}"))?;

        let expected = format!("READY:{pid}");
        if ready_line.trim() != expected {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "unexpected test-target banner '{}', expected '{expected}'",
                ready_line.trim()
            ));
        }

        Ok(Self { pid, stdin, child })
    }

    pub(crate) fn spawn_suspended(exe_path: &Path) -> Result<Self, String> {
        let mut child = Command::new(exe_path)
            .creation_flags(CREATE_SUSPENDED)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("spawn suspended failed: {err}"))?;
        let pid = ProcessId::from_raw(child.id());
        let stdin = child.stdin.take();
        Ok(Self { pid, stdin, child })
    }

    pub(crate) const fn pid(&self) -> ProcessId {
        self.pid
    }

    pub(crate) fn stop_cleanly(mut self) -> Result<bool, String> {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(status)) => return Ok(status.success()),
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(err) => return Err(format!("try_wait failed on test-target: {err}")),
            }
        }
        Err(String::from("test-target did not exit cleanly within 3s"))
    }
}

impl Drop for TestTargetGuard {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(crate) struct TempDirGuard(pub(crate) PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn host_ctx() -> ValidationContext {
    ValidationContext {
        injector_arch: Architecture::host(),
        injector_pid: ProcessId::from_raw(std::process::id()),
    }
}

pub(crate) fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("condor_{tag}_{}_{nanos}", std::process::id()))
}
