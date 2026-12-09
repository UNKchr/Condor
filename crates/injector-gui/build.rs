#![forbid(unsafe_code)]
//! Embeds the Condor Windows icon (resource ID 1, loaded by GPUI's Win32 backend)
//! and `VS_VERSION_INFO` metadata into `condor-dll-injector.exe`.
//!
//! Note: `gpui-pre` already links `RT_MANIFEST` (ID 1) with `asInvoker`, `PerMonitorV2`,
//! `SegmentHeap`, and `Common-Controls` v6, so this script intentionally omits `RT_MANIFEST`
//! to avoid `CVT1100` duplicate-resource link errors.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/condor.ico");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    if let Err(err) = embed_windows_resources() {
        println!("cargo:warning=Condor Windows resource embedding skipped: {err}");
    }
}

fn embed_windows_resources() -> Result<(), String> {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?;
    let out_dir = env::var("OUT_DIR").map_err(|e| e.to_string())?;
    let icon_path = Path::new(&manifest_dir).join("assets").join("condor.ico");
    if !icon_path.is_file() {
        return Err(format!("missing icon asset at {}", icon_path.display()));
    }

    let version_str = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("0.1.0"));
    let (major, minor, patch) = parse_semver_triplet(&version_str);
    let rc_content = render_rc_script(&icon_path, &version_str, major, minor, patch);

    let rc_path = Path::new(&out_dir).join("condor.rc");
    let res_path = Path::new(&out_dir).join("condor.res");
    fs::write(&rc_path, rc_content).map_err(|e| format!("write condor.rc failed: {e}"))?;

    let rc_compiler = find_rc_compiler()
        .ok_or_else(|| String::from("neither Windows SDK rc.exe nor llvm-rc.exe found"))?;
    let status = Command::new(&rc_compiler)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .map_err(|e| format!("failed to execute {}: {e}", rc_compiler.display()))?;

    if !status.success() {
        return Err(format!(
            "resource compiler {} exited with {status}",
            rc_compiler.display()
        ));
    }

    println!(
        "cargo:rustc-link-arg-bin=condor-dll-injector={}",
        res_path.display()
    );
    Ok(())
}

fn parse_semver_triplet(version: &str) -> (u16, u16, u16) {
    let core = version.split('-').next().unwrap_or(version);
    let mut parts = core.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
    let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

fn escape_rc_path(path: &Path) -> String {
    path.display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\"\"")
}

fn render_rc_script(
    icon_path: &Path,
    version_str: &str,
    major: u16,
    minor: u16,
    patch: u16,
) -> String {
    let escaped_icon = escape_rc_path(icon_path);
    format!(
        r#"1 ICON "{escaped_icon}"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "Condor Contributors\0"
            VALUE "FileDescription", "Condor Native Windows DLL Injector\0"
            VALUE "FileVersion", "{version_str}\0"
            VALUE "InternalName", "condor-dll-injector\0"
            VALUE "OriginalFilename", "condor-dll-injector.exe\0"
            VALUE "ProductName", "Condor\0"
            VALUE "ProductVersion", "{version_str}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    )
}

fn find_rc_compiler() -> Option<PathBuf> {
    if let Some(sdk_rc) = find_windows_sdk_rc() {
        return Some(sdk_rc);
    }
    for candidate in ["rc.exe", "llvm-rc.exe"] {
        if Command::new(candidate).arg("/?").output().is_ok() {
            return Some(PathBuf::from(candidate));
        }
    }
    None
}

fn sdk_host_arch_candidates() -> &'static [&'static str] {
    #[cfg(target_arch = "aarch64")]
    {
        &["arm64", "x64", "x86"]
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        &["x64", "arm64", "x86"]
    }
}

fn find_rc_in_version_dir(version_dir: &Path) -> Option<PathBuf> {
    sdk_host_arch_candidates()
        .iter()
        .map(|arch| version_dir.join(arch).join("rc.exe"))
        .find(|path| path.is_file())
}

fn find_windows_sdk_rc() -> Option<PathBuf> {
    if let Ok(sdk_dir) = env::var("WindowsSdkDir") {
        let bin = Path::new(&sdk_dir).join("bin");
        if let Ok(ver) = env::var("WindowsSDKVersion") {
            let trimmed = ver.trim_end_matches(['\\', '/']);
            if let Some(rc) = find_rc_in_version_dir(&bin.join(trimmed)) {
                return Some(rc);
            }
        }
        if let Some(rc) = find_latest_rc_in_bin(&bin) {
            return Some(rc);
        }
    }
    find_latest_rc_in_bin(Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin"))
}

fn find_latest_rc_in_bin(kits_bin: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    versions.iter().find_map(|dir| find_rc_in_version_dir(dir))
}
