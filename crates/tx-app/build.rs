//! Embeds the application icon and version information into the Windows
//! executable.
//!
//! The resource is compiled with the Windows SDK `rc.exe` that ships with the
//! MSVC build tools. When the tool or the icon is missing the build continues
//! without a resource instead of failing: the diagnostics are independent of
//! the icon.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"),
    );
    let icon = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("icon.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    if !icon.is_file() {
        println!(
            "cargo:warning=icon {} is missing; the executable will have no icon",
            icon.display()
        );
        return;
    }

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let Some(rc) = find_rc(&arch) else {
        println!(
            "cargo:warning=rc.exe was not found; the executable will have no icon or version resource"
        );
        return;
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let mut numbers = version.split('.').map(|part| {
        part.split('-')
            .next()
            .and_then(|digits| digits.parse::<u16>().ok())
            .unwrap_or(0)
    });
    let major = numbers.next().unwrap_or(0);
    let minor = numbers.next().unwrap_or(0);
    let patch = numbers.next().unwrap_or(0);

    // Backslashes must be escaped inside an .rc string literal.
    let icon_path = icon.display().to_string().replace('\\', "\\\\");
    let rc_source = format!(
        r#"1 ICON "{icon_path}"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "TroubleshooterX contributors"
      VALUE "FileDescription", "TroubleshooterX - Windows diagnostics and repair"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "tx-app"
      VALUE "LegalCopyright", "MIT License"
      VALUE "OriginalFilename", "tx-app.exe"
      VALUE "ProductName", "TroubleshooterX"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );

    let rc_path = out_dir.join("tx-app.rc");
    let res_path = out_dir.join("tx-app.res");
    std::fs::write(&rc_path, rc_source).expect("writing the resource script");

    let status = Command::new(&rc)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status();
    match status {
        Ok(status) if status.success() && res_path.is_file() => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        Ok(status) => {
            println!("cargo:warning=rc.exe exited with {status}; the executable will have no icon");
        }
        Err(err) => {
            println!(
                "cargo:warning=could not run rc.exe ({err}); the executable will have no icon"
            );
        }
    }
}

/// Locate the resource compiler: `RC`, `PATH`, then the Windows SDK.
fn find_rc(arch: &str) -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("RC") {
        let candidate = PathBuf::from(value);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let arch_dir = match arch {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };
    let mut roots = Vec::new();
    for key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(value) = std::env::var_os(key) {
            roots.push(
                PathBuf::from(value)
                    .join("Windows Kits")
                    .join("10")
                    .join("bin"),
            );
        }
    }
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for version in versions {
            let candidate = version.join(arch_dir).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
