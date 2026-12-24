//! 构建脚本：提供编译期 `rapier3d` 确定性护栏检测。
//!
//! 当检测到工作区 `Cargo.toml` 或特性标志同时开启 `enhanced-determinism` 与 `simd8` 时，
//! 注入 `rapier_simd8_enabled` 编译标志以触发 `compile_error!` 静态阻断。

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

/// 扫描工作区 `Cargo.toml` 非注释行，检查 `rapier3d` 依赖声明是否开启 `simd8`。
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
