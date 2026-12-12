fn main() {
    println!("cargo:rerun-if-changed=ui/vulncore.slint");
    if std::env::var_os("CARGO_FEATURE_GUI").is_some() {
        slint_build::compile("ui/vulncore.slint").expect("failed to compile ui/vulncore.slint");
    }
}
