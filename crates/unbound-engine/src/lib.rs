//! `unbound-engine`：统一聚合门面 crate，重导出引擎核心、L1 子系统、可选调试编辑层、国际化与窗口/3D 视口宿主接口，
//! 并提供 L3 跨子系统组合桥接、标准 [`EngineApp`](core::EngineApp) 装配器、6 子层 [`LayeredWorldHash`](core::LayeredWorldHash)
//! 聚合助手与全 9 类隐式状态 PIE 零泄漏装配容器。

pub mod assembly;
pub mod bridge;
pub mod debug_viz;
pub mod game_host;
pub mod pie;

pub use unbound_3d_host as host_3d;
pub use unbound_3d_ui as ui_3d;
pub use unbound_app as app;
pub use unbound_app::crash;
pub use unbound_engine_animation as animation;
pub use unbound_engine_assets as assets;
pub use unbound_engine_audio as audio;
pub use unbound_engine_core as core;
pub use unbound_engine_input as input;
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub use unbound_engine_inspector as inspector;
pub use unbound_engine_macros as macros;
pub use unbound_engine_nav as nav;
pub use unbound_engine_persist as persist;
pub use unbound_engine_physics as physics;
pub use unbound_engine_render as render;
pub use unbound_engine_ui as ui;
pub use unbound_gpu as gpu;
pub use unbound_i18n as i18n;

pub use assembly::{
    DEFAULT_ENGINE_RNG_SEED, StandardEngineConfig, StandardEnginePlugins, assemble_headless_app,
    assemble_standard_app, compute_animation_layer_hash, compute_ecs_layer_hash,
    compute_input_layer_hash, compute_layered_world_hash, compute_layered_world_hash_with_ecs,
    compute_nav_layer_hash, compute_physics_layer_hash, compute_rng_clock_layer_hash,
};
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub use assembly::{collect_inspector_subsystem_hashes, compute_inspector_layered_world_hash};
pub use bridge::{
    PhysicsCameraObstacleAdapter, camera_state_view_proj, resolve_spring_arm_with_physics,
    sync_camera_state_to_ui,
};
pub use debug_viz::{
    DebugVizBridgeToggles, FlowFieldDebugVizConfig, KccDebugVizParams, NavAnimationLinkViz,
    SpringArmDebugVizParams, emit_flow_field_debug_wireframe, emit_kcc_debug_wireframe,
    emit_navmesh_debug_wireframe, emit_spring_arm_debug_wireframe,
};
pub use game_host::{
    DEFAULT_GAME_CRASH_PRESET, DEFAULT_GAME_WINDOW_HEIGHT, DEFAULT_GAME_WINDOW_MIN_HEIGHT,
    DEFAULT_GAME_WINDOW_MIN_WIDTH, DEFAULT_GAME_WINDOW_TITLE, DEFAULT_GAME_WINDOW_WIDTH,
    GAME_HOST_CONTROL_CLOSE_KEY, GAME_HOST_CONTROL_DRAG_KEY, GAME_HOST_CONTROL_MINIMIZE_KEY,
    GAME_HOST_CONTROLS_ROOT_KEY, GameCursorMode, GameHostApp, GameHostState, GameWindowConfig,
    GameWindowMode, HoverWindowControlsConfig, HoverWindowControlsState,
    default_game_crash_runtime_builder, run_game,
};
pub use pie::{
    AnimationPieParticipant, AssetsReloadPieParticipant, AudioPieParticipant,
    CoreRuntimePieParticipant, EnginePieParticipants, NavPieParticipant, PhysicsPieParticipant,
    RenderCameraPieParticipant, UiPieParticipant,
};

/// 常用集成预导入集合，便于应用层一站式引入核心引擎层、跨子系统桥接、国际化与 3D 视口宿主接口。
pub mod prelude {
    pub use crate::assembly::{
        StandardEngineConfig, StandardEnginePlugins, assemble_headless_app, assemble_standard_app,
        compute_layered_world_hash,
    };
    pub use crate::bridge::{
        PhysicsCameraObstacleAdapter, camera_state_view_proj, resolve_spring_arm_with_physics,
        sync_camera_state_to_ui,
    };
    pub use crate::debug_viz::{
        DebugVizBridgeToggles, FlowFieldDebugVizConfig, KccDebugVizParams, NavAnimationLinkViz,
        SpringArmDebugVizParams, emit_flow_field_debug_wireframe, emit_kcc_debug_wireframe,
        emit_navmesh_debug_wireframe, emit_spring_arm_debug_wireframe,
    };
    pub use crate::game_host::{
        DEFAULT_GAME_CRASH_PRESET, GameCursorMode, GameWindowConfig, GameWindowMode,
        HoverWindowControlsConfig, default_game_crash_runtime_builder, run_game,
    };
    pub use crate::pie::{
        AnimationPieParticipant, AssetsReloadPieParticipant, AudioPieParticipant,
        CoreRuntimePieParticipant, EnginePieParticipants, NavPieParticipant, PhysicsPieParticipant,
        RenderCameraPieParticipant, UiPieParticipant,
    };
    pub use unbound_3d_host::Viewport3DHostController;
    pub use unbound_3d_ui::{Viewport3DDesc, mount_viewport_3d_with_overlay};
    pub use unbound_app::crash::{CrashPreset, CrashRuntime, CrashRuntimeBuilder};
    pub use unbound_app::prelude::{
        AppContext, AppEvent, AppIcon, AppKey, Application, Dim, DirtyFlags, EventOutcome,
        HostCapabilities, HostProfile, Modifiers, PlatformError, RawNodeDesc, ViewBuilder,
    };
    pub use unbound_app::{
        ControlPlanePolicy, CursorKind, FramePacingConfig, FrameRateCap, PresentSyncMode,
    };
    pub use unbound_engine_audio::{
        AudioBackend, AudioEngine, AudioMixEngine, AudioMixerState, AudioOutputHandle,
        NullAudioBackend, ProceduralSynth,
    };
    pub use unbound_engine_core::{
        CameraTarget, DeterministicRng, EventBus, FixedTimestepClock, InputState, LayeredWorldHash,
        PieParticipant, SpatialHashGrid, SpatialHashGrid3D, Transform, Vec2, Vec3, World,
    };
    pub use unbound_engine_render::{
        CameraObstacleQuery, DEFAULT_PBR_STRATEGY_NAME, DefaultPbrConfig, DefaultPbrStrategy,
        FollowCameraConfig, FollowCameraRig, MaterialHandle, OutputColorContract, RenderLayerMask,
        RenderStrategy, SceneRenderer, ShakePreset, SharedAssetDiagnostics, SharedHostAssetPool,
        SpringArmConfig, SpringArmState, StrategyFrameInput, StrategyFramePlan, ViewportBridge,
        ViewportBridgeConfig, ViewportFrameCommit, ViewportSyncReport,
    };
    pub use unbound_engine_ui::{InputMapper, LocalePreference};
    pub use unbound_gpu::ViewportId;
    pub use unbound_i18n::{
        AUTO_LOCALE_TAG, LayoutDirection, Locale, LocalizedText, global_locale, set_global_locale,
    };
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{
        animation, assets, audio, core, crash, i18n, input, nav, persist, physics, prelude, render,
        ui,
    };

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root directory must exist")
            .to_path_buf()
    }

    #[test]
    fn facade_reexports_all_engine_layers() {
        let clock = core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);

        let _rig = render::FollowCameraRig::with_config(render::FollowCameraConfig::default());
        let _audio = audio::AudioEngine::<()>::default();
        let _mapper = ui::InputMapper::new();
        let _assets = assets::AssetsSubsystem;
        let _physics = physics::PhysicsSubsystem;
        let _animation = animation::AnimationSubsystem;
        let _input = input::InputSubsystem;
        let _nav = nav::NavSubsystem;
        let _persist = persist::PersistSubsystem;
        assert_eq!(i18n::Locale::ALL.len(), 7);
        let _bare_preset: crash::CrashPreset = prelude::DEFAULT_GAME_CRASH_PRESET;
        assert_eq!(_bare_preset, crash::CrashPreset::BareSurface);
        let _host_profile: prelude::HostProfile = prelude::HostProfile::BareSurface;
        let _game_cfg = prelude::GameWindowConfig::default();
        assert_eq!(_game_cfg.mode, prelude::GameWindowMode::BorderlessWindowed);
        assert_eq!(_game_cfg.crash_preset, crash::CrashPreset::BareSurface);
        let _builder: prelude::CrashRuntimeBuilder = prelude::default_game_crash_runtime_builder(
            "unbound-engine-test",
            std::env::temp_dir(),
        );
    }

    #[test]
    fn prelude_blocks_raw_desktop_window_entry_and_keeps_app_escape_hatch() {
        let facade_src = fs::read_to_string(
            workspace_root()
                .join("crates")
                .join("unbound-engine")
                .join("src")
                .join("lib.rs"),
        )
        .expect("facade lib.rs must be readable");
        let prelude_section = facade_src
            .split("pub mod prelude {")
            .nth(1)
            .and_then(|rest| rest.split("#[cfg(test)]").next())
            .expect("prelude module must exist in lib.rs");

        let prelude_tokens: BTreeSet<&str> = prelude_section
            .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .filter(|token| !token.is_empty())
            .collect();

        for required in ["GameWindowConfig", "GameWindowMode", "run_game"] {
            assert!(
                prelude_tokens.contains(required),
                "unbound_engine::prelude must export {required}"
            );
        }
        for forbidden in [
            "WindowConfig",
            "WindowedRunOptions",
            "run_windowed",
            "run_windowed_with_host",
            "run_windowed_with_options",
        ] {
            assert!(
                !prelude_tokens.contains(forbidden),
                "unbound_engine::prelude must not re-export raw desktop entry `{forbidden}`"
            );
        }
        // 确认保留 unbound_engine::app 作为显式逃生舱
        let _escape_hatch_cfg = crate::app::prelude::WindowConfig::default();
    }

    #[test]
    fn workspace_contains_exact_four_layer_fourteen_crates() {
        let crates_dir = workspace_root().join("crates");
        let mut actual = BTreeSet::new();
        let entries = fs::read_dir(&crates_dir).expect("crates directory must be readable");
        for entry in entries {
            let entry = entry.expect("directory entry must be readable");
            if entry.path().is_dir() {
                let name = entry
                    .file_name()
                    .into_string()
                    .expect("crate directory name must be valid utf-8");
                actual.insert(name);
            }
        }

        let expected: BTreeSet<String> = [
            "unbound-engine-macros",
            "unbound-engine-core",
            "unbound-engine-assets",
            "unbound-engine-render",
            "unbound-engine-physics",
            "unbound-engine-animation",
            "unbound-engine-audio",
            "unbound-engine-input",
            "unbound-engine-ui",
            "unbound-engine-nav",
            "unbound-engine-persist",
            "unbound-engine-inspector",
            "unbound-engine",
            "unbound-engine-hub",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        assert_eq!(actual.len(), 14);
        assert_eq!(actual, expected);
    }

    #[test]
    fn l1_subsystems_have_no_cross_or_upward_dependencies() {
        let l1_crates = [
            "unbound-engine-assets",
            "unbound-engine-render",
            "unbound-engine-physics",
            "unbound-engine-animation",
            "unbound-engine-audio",
            "unbound-engine-input",
            "unbound-engine-ui",
            "unbound-engine-nav",
            "unbound-engine-persist",
        ];
        let upper_crates = [
            "unbound-engine-inspector",
            "unbound-engine",
            "unbound-engine-hub",
        ];

        for crate_name in l1_crates {
            let manifest_path = workspace_root()
                .join("crates")
                .join(crate_name)
                .join("Cargo.toml");
            let content =
                fs::read_to_string(&manifest_path).expect("l1 crate Cargo.toml must be readable");

            for forbidden in l1_crates
                .iter()
                .filter(|other| **other != crate_name)
                .chain(upper_crates.iter())
            {
                let eq_dep = format!("{forbidden} =");
                let dot_dep = format!("{forbidden}.");
                assert!(
                    !content.contains(&eq_dep) && !content.contains(&dot_dep),
                    "crate {crate_name} must not depend on {forbidden}"
                );
            }

            if crate_name == "unbound-engine-ui" {
                assert!(
                    !content.contains("gilrs"),
                    "unbound-engine-ui must not depend on gilrs"
                );
            }
        }
    }

    #[test]
    fn workspace_locks_glam_and_m0_dependencies_with_guardrails() {
        let root_manifest = fs::read_to_string(workspace_root().join("Cargo.toml"))
            .expect("root Cargo.toml must be readable");

        for required in [
            r#"bytemuck = { version = "1.25", features = ["derive"] }"#,
            r#"serde = { version = "1", features = ["derive"] }"#,
            r#"glam = { version = "0.33", features = ["bytemuck", "serde"] }"#,
            r#"hecs = "0.11""#,
            r#"rapier3d = { version = "0.36","#,
            r#"features = ["enhanced-determinism", "serde-serialize"]"#,
            r#"gltf = { version = "1.4.1", features = ["extras", "names"] }"#,
            r#"kira = "=0.12.5""#,
            r#"gilrs = "0.11.2""#,
            r#"rerecast = "1.0.0""#,
            r#"landmass = "0.9.3""#,
            r#"ron = "0.12.3""#,
            r#"rmp-serde = "1.3""#,
            r#"tempfile = "3.27.0""#,
            r#"directories = "6.0.0""#,
            r#"crc32fast = "1.5""#,
            r#"blake3 = "1.8""#,
        ] {
            assert!(
                root_manifest.contains(required),
                "root Cargo.toml missing locked dependency: {required}"
            );
        }

        let has_simd8_config = root_manifest
            .lines()
            .map(|line| line.split('#').next().unwrap_or(""))
            .any(|line| line.contains("simd8"));
        assert!(
            !has_simd8_config,
            "rapier3d must not enable simd8 alongside enhanced-determinism"
        );

        let lockfile = fs::read_to_string(workspace_root().join("Cargo.lock"))
            .expect("Cargo.lock must be readable");
        assert!(
            !lockfile.contains("name = \"rkyv\"\nversion = \"0.7."),
            "Cargo.lock must not contain rkyv 0.7.x"
        );

        // 校验所有 workspace 成员 crate（unbound-engine*、unbound-3d*）仅直接依赖单一 glam 0.33.x 版本，
        // 同时允许 M0 锁定第三方依赖（如 nalgebra / landmass / dodgy_2d）在 Cargo.lock 中保留私有传递 glam 版本。
        let mut all_glam_versions = std::collections::BTreeSet::new();
        let mut workspace_glam_versions = std::collections::BTreeSet::new();
        for block in lockfile.split("[[package]]").skip(1) {
            let mut pkg_name = None;
            let mut pkg_version = None;
            let mut in_deps = false;
            let mut direct_glam_deps = Vec::new();
            for raw_line in block.lines() {
                let line = raw_line.trim();
                if let Some(rest) = line.strip_prefix("name = \"")
                    && let Some(name) = rest.strip_suffix('"')
                {
                    pkg_name = Some(name);
                } else if let Some(rest) = line.strip_prefix("version = \"")
                    && let Some(ver) = rest.strip_suffix('"')
                {
                    pkg_version = Some(ver);
                } else if line == "dependencies = [" {
                    in_deps = true;
                } else if in_deps {
                    if line == "]" {
                        in_deps = false;
                    } else {
                        let dep = line.trim_end_matches(',').trim_matches('"');
                        if dep == "glam" {
                            direct_glam_deps.push(None);
                        } else if let Some(ver_part) = dep.strip_prefix("glam ") {
                            let ver = ver_part.split_whitespace().next().unwrap_or(ver_part);
                            direct_glam_deps.push(Some(ver.to_string()));
                        }
                    }
                }
            }
            if pkg_name == Some("glam")
                && let Some(ver) = pkg_version
            {
                all_glam_versions.insert(ver.to_string());
            }
            if let Some(name) = pkg_name
                && (name.starts_with("unbound-engine") || name.starts_with("unbound-3d"))
            {
                for dep_ver in direct_glam_deps {
                    match dep_ver {
                        Some(ver) => {
                            assert!(
                                ver.starts_with("0.33."),
                                "workspace crate {name} must depend on glam 0.33.x, found {ver}"
                            );
                            workspace_glam_versions.insert(ver);
                        }
                        None => {
                            workspace_glam_versions.insert("SINGLE".to_string());
                        }
                    }
                }
            }
        }
        if workspace_glam_versions.remove("SINGLE") {
            assert_eq!(
                all_glam_versions.len(),
                1,
                "unversioned glam dependency requires a single glam package in Cargo.lock"
            );
            if let Some(only_ver) = all_glam_versions.iter().next() {
                assert!(
                    only_ver.starts_with("0.33."),
                    "single glam version in Cargo.lock must be 0.33.x, found {only_ver}"
                );
                workspace_glam_versions.insert(only_ver.clone());
            }
        }
        assert_eq!(
            workspace_glam_versions.len(),
            1,
            "all unbound-engine* and unbound-3d* crates must share a single glam 0.33.x version, found {workspace_glam_versions:?}"
        );
    }

    #[test]
    fn workspace_upstream_git_revs_are_consistent_per_repository() {
        let root_manifest = fs::read_to_string(workspace_root().join("Cargo.toml"))
            .expect("root Cargo.toml must be readable");

        let collect_revs = |repo_url: &str| -> (usize, BTreeSet<String>) {
            let mut count = 0usize;
            let mut revs = BTreeSet::new();
            for line in root_manifest.lines() {
                let code = line.split('#').next().unwrap_or("");
                if !code.contains(repo_url) {
                    continue;
                }
                count += 1;
                if let Some(after_rev) = code.split("rev = \"").nth(1)
                    && let Some(rev) = after_rev.split('"').next()
                {
                    revs.insert(rev.to_string());
                }
            }
            (count, revs)
        };

        let (ui_count, ui_revs) = collect_revs("https://github.com/unbound-ui/unbound-ui.git");
        assert!(
            ui_count >= 6,
            "expected at least 6 unbound-ui workspace dependencies"
        );
        assert_eq!(
            ui_revs.len(),
            1,
            "all unbound-ui dependencies must pin a single shared rev: {ui_revs:?}"
        );

        let (three_d_count, three_d_revs) =
            collect_revs("https://github.com/unbound-ui/unbound-3d.git");
        assert!(
            three_d_count >= 4,
            "expected at least 4 unbound-3d workspace dependencies"
        );
        assert_eq!(
            three_d_revs.len(),
            1,
            "all unbound-3d dependencies must pin a single shared rev: {three_d_revs:?}"
        );
    }

    #[test]
    fn workspace_contains_no_residual_gameplay_coupling_symbols() {
        let forbidden_symbols = [
            concat!("select_card_", "hotkey"),
            concat!("DashCooldown", "Hud"),
            concat!("DashCooldown", "Tracker"),
            concat!("DEFAULT_DASH_", "COOLDOWN_SECS"),
            concat!("pending_", "dash"),
            concat!("pending_card_", "hotkey"),
            concat!("dash_edge_", "pending"),
        ];
        let guarded_files = [
            "crates/unbound-engine-core/src/contracts.rs",
            "crates/unbound-engine-core/tests/integration/main.rs",
            "crates/unbound-engine-ui/src/input.rs",
            "crates/unbound-engine-ui/src/lib.rs",
            "crates/unbound-engine/src/lib.rs",
        ];

        for rel_path in guarded_files {
            let content = fs::read_to_string(workspace_root().join(rel_path))
                .expect("guarded source file must be readable");
            for symbol in forbidden_symbols {
                assert!(
                    !content.contains(symbol),
                    "forbidden gameplay-coupled symbol `{symbol}` found in {rel_path}"
                );
            }
        }
    }

    #[test]
    fn architecture_spec_declares_spirv_ui_shader_contract() {
        let spec = fs::read_to_string(workspace_root().join("docs/architecture-spec.md"))
            .expect("architecture spec must be readable");
        assert!(
            spec.contains("SPIR-V"),
            "architecture spec must specify the Vulkan 1.3 SPIR-V runtime UI shader contract"
        );
        assert!(
            !spec.contains("WGSL UI Shader"),
            "architecture spec must not claim a runtime WGSL UI shader hook"
        );
    }

    #[test]
    fn inspector_feature_gating_prevents_default_release_leakage() {
        let facade_manifest = fs::read_to_string(
            workspace_root()
                .join("crates")
                .join("unbound-engine")
                .join("Cargo.toml"),
        )
        .expect("facade Cargo.toml must be readable");
        assert!(facade_manifest.contains("default = []"));
        assert!(facade_manifest.contains("debug-overlay = ["));
        assert!(facade_manifest.contains("editor = ["));
        assert!(
            facade_manifest
                .contains("unbound-engine-inspector = { workspace = true, optional = true }")
        );

        let inspector_manifest = fs::read_to_string(
            workspace_root()
                .join("crates")
                .join("unbound-engine-inspector")
                .join("Cargo.toml"),
        )
        .expect("inspector Cargo.toml must be readable");
        assert!(inspector_manifest.contains("default = []"));
        assert!(inspector_manifest.contains("debug-overlay = []"));
        assert!(inspector_manifest.contains(r#"editor = ["debug-overlay"]"#));
    }
}
