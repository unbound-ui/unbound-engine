//! `survivor-demo` 3D 第三人称吸血鬼幸存者可执行入口。

use survivor_demo::{DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, SurvivorApp};
use unbound_engine::prelude::{SurvivorStrings, WindowConfig, run_windowed};
use unbound_engine::ui::load_default_locale_preference;

fn main() {
    let locale_pref = load_default_locale_preference();
    let active_locale = locale_pref.apply_global();
    let strings = SurvivorStrings::for_locale(active_locale);
    let config = WindowConfig {
        title: String::from(strings.window_title),
        width: DEFAULT_WINDOW_WIDTH as u32,
        height: DEFAULT_WINDOW_HEIGHT as u32,
        ..WindowConfig::default()
    };
    let app = SurvivorApp::default().with_locale_preference(locale_pref);
    if let Err(err) = run_windowed(app, config) {
        eprintln!("Failed to launch Unbound Survivor: {err}");
        std::process::exit(1);
    }
}
