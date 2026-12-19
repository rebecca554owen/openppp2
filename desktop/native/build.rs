fn main() {
    slint_build::compile("ui/app.slint").unwrap();
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows" {
        winresource::WindowsResource::new()
            .set_icon("../client/src-tauri/icons/icon.ico")
            .set_manifest_file("app.manifest")
            .compile()
            .unwrap();
    }
}
