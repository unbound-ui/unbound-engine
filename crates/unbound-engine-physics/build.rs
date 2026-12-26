use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(rapier_simd8_enabled)");
    println!("cargo::rustc-check-cfg=cfg(feature, values(\"simd8\"))");
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=../../Cargo.toml");

    if env::var_os("CARGO_FEATURE_SIMD8").is_some() {
        println!("cargo::rustc-cfg=rapier_simd8_enabled");
        return;
    }

    if let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") {
        let workspace_toml = PathBuf::from(manifest_dir)
            .join("..")
            .join("..")
            .join("Cargo.toml");
        if let Ok(contents) = fs::read_to_string(workspace_toml)
            && workspace_enables_rapier_simd8(&contents)
        {
            println!("cargo::rustc-cfg=rapier_simd8_enabled");
        }
    }
}

fn workspace_enables_rapier_simd8(contents: &str) -> bool {
    for raw_line in contents.lines() {
        let line = match raw_line.split_once('#') {
            Some((code, _)) => code.trim(),
            None => raw_line.trim(),
        };
        if line.starts_with("rapier3d") && line.contains("\"simd8\"") {
            return true;
        }
    }
    false
}
