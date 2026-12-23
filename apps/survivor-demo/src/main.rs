//! `survivor-demo`：Wave 1 无头烟雾入口，验证全部工作区 crate 契约与类型贯通。

use unbound_engine::audio::AudioEngine;
use unbound_engine::core::{
    AudioEvent, CameraTarget, EnemyKind, FixedTimestepClock, HudSnapshot, RenderEntityKind,
    RenderEntitySnapshot, RenderSceneSnapshot, Vec3,
};
use unbound_engine::render::{ProceduralSceneBatcher, SceneRenderer, ViewportBridgeConfig};
use unbound_engine::ui::{InputMapper, SurvivorUiController};

fn main() {
    let mut clock = FixedTimestepClock::default();
    let mut input_mapper = InputMapper::new();
    let mut ui_controller = SurvivorUiController::default();
    let mut renderer = ProceduralSceneBatcher::new();
    let mut audio = AudioEngine::default();
    let bridge_cfg = ViewportBridgeConfig::default();

    let steps = clock.advance(1.0 / 60.0);
    let input = input_mapper.sample_and_clear_edges();
    ui_controller.handle_input_edges(&input);

    let hud = HudSnapshot::default();
    ui_controller.sync_hud(&hud);

    let scene = RenderSceneSnapshot {
        phase: hud.phase,
        interpolation_alpha: clock.alpha(),
        arena_half_extent: 24.0,
        camera_target: CameraTarget::default(),
        entities: vec![
            RenderEntitySnapshot {
                id: 1,
                kind: RenderEntityKind::Player,
                position: Vec3::ZERO,
                yaw_rad: 0.0,
                radius: 0.5,
                hit_flash: 0.0,
                tint: [0.2, 0.7, 1.0],
            },
            RenderEntitySnapshot {
                id: 2,
                kind: RenderEntityKind::Enemy(EnemyKind::Swarmer),
                position: Vec3::new(4.0, 0.0, 3.0),
                yaw_rad: 0.0,
                radius: 0.4,
                hit_flash: 0.0,
                tint: [0.95, 0.25, 0.25],
            },
        ],
        ..RenderSceneSnapshot::default()
    };

    renderer.prepare_frame(&scene, clock.fixed_dt());
    let mesh = renderer.build_mesh_data(&scene);
    audio.submit_events(&[AudioEvent::UiConfirm]);

    println!(
        "survivor-demo smoke ok: steps={steps}, viewport={}, vertices={}, indices={}, audio_events={}",
        bridge_cfg.viewport_id,
        mesh.vertices.len(),
        mesh.indices.len(),
        audio.backend().recorded_events().len()
    );
}
