//! The icon of the executable on Windows: what the task bar, the file manager and a
//! pinned shortcut show. `resources/faramir.ico` is drawn by `src/ui/logo.rs`
//! (`FARAMIR_WRITE_ICON=1 cargo test --features ui --lib logo` writes it again).

fn main() {
    println!("cargo:rerun-if-changed=resources/faramir.ico");
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(windows)]
    {
        if std::path::Path::new("resources/faramir.ico").is_file() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("resources/faramir.ico");
            res.set("ProductName", "Faramir");
            res.set("FileDescription", "Faramir: persistence hunting for Windows and Linux evidence");
            if let Err(e) = res.compile() {
                println!("cargo:warning=the executable keeps no icon: {e}");
            }
        }
    }
}
