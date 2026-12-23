//! `survivor-demo` 3D 第三人称吸血鬼幸存者可执行入口。

use survivor_demo::{DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, SurvivorApp};
use unbound_engine::prelude::{WindowConfig, run_windowed};

fn main() {
    let config = WindowConfig {
        title: String::from("Unbound Survivor"),
        width: DEFAULT_WINDOW_WIDTH as u32,
        height: DEFAULT_WINDOW_HEIGHT as u32,
        ..WindowConfig::default()
    };
    if let Err(err) = run_windowed(SurvivorApp::default(), config) {
        eprintln!("Failed to launch Unbound Survivor: {err}");
        std::process::exit(1);
    }
}
