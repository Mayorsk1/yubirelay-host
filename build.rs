use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest.join("assets/logo.ico").canonicalize().unwrap();
    println!("cargo:rerun-if-changed={}", icon.display());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let rc = out.join("host-icon.rc");
    let version = env!("CARGO_PKG_VERSION");
    let file_version = format!(
        "{},{},{},0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH")
    );
    let icon_path = icon.display().to_string().replace('\\', "/");
    fs::write(
        &rc,
        format!(
            r#"1 ICON "{icon_path}"
1 VERSIONINFO
FILEVERSION {file_version}
PRODUCTVERSION {file_version}
FILEOS 0x40004
FILETYPE 1
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "FileDescription", "YubiKey Relay Host\0"
            VALUE "ProductName", "YubiKey Relay Host\0"
            VALUE "FileVersion", "{version}\0"
            VALUE "ProductVersion", "{version}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
        ),
    )
    .unwrap();
    let target = env::var("CARGO_CFG_TARGET_ENV").unwrap();
    let resource = if target == "gnu" {
        let file = out.join("host-icon.o");
        let status = Command::new("windres")
            .args(["-O", "coff", "-i"])
            .arg(&rc)
            .arg("-o")
            .arg(&file)
            .status()
            .expect("windres is required for the Windows GNU build");
        assert!(status.success(), "windres failed");
        file
    } else {
        let file = out.join("host-icon.res");
        let status = Command::new("rc.exe")
            .arg("/nologo")
            .arg(format!("/fo{}", file.display()))
            .arg(&rc)
            .status()
            .expect("Windows SDK rc.exe is required for the MSVC build");
        assert!(status.success(), "rc.exe failed");
        file
    };
    println!("cargo:rustc-link-arg-bins={}", resource.display());
}
