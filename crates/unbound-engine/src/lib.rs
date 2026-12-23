//! `unbound-engine`：统一聚合门面 crate，重导出核心仿真、渲染、音频与 UI 层。

pub use unbound_engine_audio as audio;
pub use unbound_engine_core as core;
pub use unbound_engine_render as render;
pub use unbound_engine_ui as ui;

#[cfg(test)]
mod tests {
    use super::{audio, core, render, ui};

    #[test]
    fn facade_reexports_all_engine_layers() {
        let clock = core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);

        let _batcher = render::ProceduralSceneBatcher::new();
        let _audio = audio::AudioEngine::default();
        let _ui = ui::SurvivorUiController::default();
    }
}
