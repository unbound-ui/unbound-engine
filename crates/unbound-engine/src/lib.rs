//! `unbound-engine`：统一聚合门面 crate，重导出引擎核心、渲染、音频、UI 基础设施、国际化与窗口/3D 视口宿主接口。

pub use unbound_3d_host as host_3d;
pub use unbound_3d_ui as ui_3d;
pub use unbound_app as app;
pub use unbound_app::crash;
pub use unbound_engine_audio as audio;
pub use unbound_engine_core as core;
pub use unbound_engine_render as render;
pub use unbound_engine_ui as ui;
pub use unbound_gpu as gpu;
pub use unbound_i18n as i18n;

/// 常用集成预导入集合，便于应用层一站式引入核心引擎层、国际化与 3D 视口宿主接口。
pub mod prelude {
    pub use unbound_3d_host::Viewport3DHostController;
    pub use unbound_3d_ui::{Viewport3DDesc, mount_viewport_3d_with_overlay};
    pub use unbound_app::crash::{CrashPreset, CrashRuntime, CrashRuntimeBuilder};
    pub use unbound_app::prelude::{
        AppContext, AppEvent, AppKey, Application, Dim, DirtyFlags, EventOutcome, Modifiers,
        RawNodeDesc, ViewBuilder, WindowConfig, run_windowed,
    };
    pub use unbound_engine_audio::{
        AudioBackend, AudioEngine, AudioMixEngine, AudioMixerState, AudioOutputHandle,
        NullAudioBackend, ProceduralSynth,
    };
    pub use unbound_engine_core::{
        CameraTarget, DeterministicRng, EventBus, FixedTimestepClock, InputState, SpatialHashGrid,
        SpatialHashGrid3D, Transform, Vec2, Vec3, World,
    };
    pub use unbound_engine_render::{
        FollowCameraConfig, FollowCameraRig, SceneRenderer, ShakePreset, ViewportBridge,
        ViewportBridgeConfig,
    };
    pub use unbound_engine_ui::{
        DashCooldownHud, DashCooldownTracker, InputMapper, LocalePreference,
    };
    pub use unbound_gpu::ViewportId;
    pub use unbound_i18n::{
        AUTO_LOCALE_TAG, LayoutDirection, Locale, LocalizedText, global_locale, set_global_locale,
    };
}

#[cfg(test)]
mod tests {
    use super::{audio, core, crash, i18n, prelude, render, ui};

    #[test]
    fn facade_reexports_all_engine_layers() {
        let clock = core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);

        let _rig = render::FollowCameraRig::with_config(render::FollowCameraConfig::default());
        let _audio = audio::AudioEngine::<()>::default();
        let _mapper = ui::InputMapper::new();
        assert_eq!(i18n::Locale::ALL.len(), 7);
        let _preset: crash::CrashPreset = prelude::CrashPreset::DesktopApp;
        let _builder: prelude::CrashRuntimeBuilder =
            prelude::CrashRuntime::builder("unbound-engine-test", std::env::temp_dir())
                .preset(_preset);
    }
}
