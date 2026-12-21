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
}
