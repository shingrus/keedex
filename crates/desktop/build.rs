use slint_build::CompilerConfiguration;

fn main() {
    // Native-looking controls without Qt: Cupertino on macOS, Fluent elsewhere.
    let style = match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos") | Ok("ios") => "cupertino",
        _ => "fluent",
    };
    slint_build::compile_with_config(
        "ui/main.slint",
        CompilerConfiguration::new().with_style(style.into()),
    )
    .expect("the Slint files compile");
    #[cfg(windows)]
    windows_resources();
}

/// The icon and the version details of the .exe, which Explorer and the Task Manager show.
#[cfg(windows)]
fn windows_resources() {
    const ICON: &str = "packaging/windows/Keedex.ico";
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    // (The version numbers are the crate's: `winresource` takes them from cargo.)
    winresource::WindowsResource::new()
        .set_icon(ICON)
        .set("ProductName", "Keedex")
        // What the Task Manager and "Open with" call the program.
        .set("FileDescription", "Keedex")
        .set("CompanyName", "The Keedex authors")
        .set(
            "LegalCopyright",
            "Copyright © 2026 The Keedex authors. Licensed under the GNU General Public License, version 3 only.",
        )
        .set("InternalName", "keedex-desktop")
        .set("OriginalFilename", "keedex-desktop.exe")
        .compile()
        .expect("the resource compiler of the Windows SDK runs");
}
