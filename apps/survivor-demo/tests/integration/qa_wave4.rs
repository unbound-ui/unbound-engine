//! Wave 4 自动化 QA 验收、无头渲染可读性与 200+ 实体性能基线回归套件。

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use super::{dispatch_click_node, dispatch_key, headless_harness};
use unbound_engine::app::InteractionDriver;
use unbound_engine::core::{
    CameraTarget, EnemyKind, GamePhase, GameSimulation, HudSnapshot, InputState, ParticleSnapshot,
    PassiveKind, ProjectileSnapshot, RenderEntityKind, RenderEntitySnapshot, RenderSceneSnapshot,
    SurvivorConfig, SurvivorSimulation, TelegraphRingSnapshot, UiAction, Vec2, Vec3, WeaponKind,
};
use unbound_engine::prelude::{AppEvent, AppKey};
use unbound_engine::render::{
    FollowCameraRig, MaterialSlot, ProceduralSceneBatcher, SceneRenderer, ShakePreset,
};
use unbound_engine::ui::{SurvivorUiController, UiScreen, widget_keys};

/// 运行一局完整的 5 分钟确定性回放并收集波次/敌种/Boss 里程碑。
struct FiveMinuteRunSummary {
    final_phase: GamePhase,
    elapsed_secs: f32,
    kills: u32,
    level: u32,
    wave: u32,
    player_pos: Vec2,
    waves_seen: BTreeSet<u32>,
    enemy_kinds_seen: BTreeSet<u8>,
    saw_elite: bool,
    saw_pickup_heal: bool,
    saw_boss_bar: bool,
    saw_boss_telegraph: bool,
    card_selections: u32,
}

fn run_five_minute_scripted_match(seed: u64) -> FiveMinuteRunSummary {
    let mut harness = headless_harness(SurvivorConfig {
        seed,
        // 保持常规 5 分钟波次曲线（Boss 在 240s 登场、300s 结束），抬高基础血量确保脚本走位能稳定走完全程。
        player_base_hp: 1500.0,
        ..SurvivorConfig::default()
    });
    dispatch_click_node(&mut harness, widget_keys::BTN_START_GAME);

    let mut waves_seen = BTreeSet::new();
    let mut enemy_kinds_seen = BTreeSet::new();
    let mut saw_elite = false;
    let mut saw_pickup_heal = false;
    let mut saw_boss_bar = false;
    let mut saw_boss_telegraph = false;
    let mut card_selections = 0_u32;

    // 使用 30Hz 步进覆盖完整 300 秒（9600 帧），每帧内部仍以固定 60Hz 子步推进以兼顾速度与精度。
    let dt = 1.0 / 30.0;
    let mut active_horiz = AppKey::Character('d');
    let mut active_vert = AppKey::Character('w');
    dispatch_key(&mut harness, active_horiz, true);
    dispatch_key(&mut harness, active_vert, true);

    for frame in 0..9_600_u32 {
        // 周期切换移动方向形成环形走位，并定期触发 Space 冲刺。
        if frame > 0 && frame % 90 == 0 {
            dispatch_key(&mut harness, active_horiz, false);
            dispatch_key(&mut harness, active_vert, false);
            match (frame / 90) % 4 {
                0 => {
                    active_horiz = AppKey::Character('d');
                    active_vert = AppKey::Character('w');
                }
                1 => {
                    active_horiz = AppKey::Character('a');
                    active_vert = AppKey::Character('w');
                }
                2 => {
                    active_horiz = AppKey::Character('a');
                    active_vert = AppKey::Character('s');
                }
                _ => {
                    active_horiz = AppKey::Character('d');
                    active_vert = AppKey::Character('s');
                }
            }
            dispatch_key(&mut harness, active_horiz, true);
            dispatch_key(&mut harness, active_vert, true);
        }

        if frame % 120 == 15 {
            dispatch_key(&mut harness, AppKey::Space, true);
            dispatch_key(&mut harness, AppKey::Space, false);
        }

        let _ = harness.step_frame(dt);

        if harness.runtime().state().phase() == GamePhase::LevelUp {
            // 交替使用键盘 1/2/3 与鼠标点击验证全部选卡通路。
            let card_count = harness.runtime().state().last_hud.upgrade_cards.len();
            assert!(
                (1..=3).contains(&card_count),
                "expected 1..=3 upgrade cards on LevelUp, got {card_count}"
            );
            let pick = (card_selections as usize) % card_count;
            if card_selections % 2 == 0 {
                let key = match pick {
                    0 => AppKey::Character('1'),
                    1 => AppKey::Character('2'),
                    _ => AppKey::Character('3'),
                };
                dispatch_key(&mut harness, key, true);
                dispatch_key(&mut harness, key, false);
            } else {
                let btn = match pick {
                    0 => widget_keys::BTN_UPGRADE_CARD_0,
                    1 => widget_keys::BTN_UPGRADE_CARD_1,
                    _ => widget_keys::BTN_UPGRADE_CARD_2,
                };
                dispatch_click_node(&mut harness, btn);
            }
            card_selections += 1;
            continue;
        }

        let state = harness.runtime().state();
        waves_seen.insert(state.last_hud.wave);
        if state.last_hud.boss_hp_ratio.is_some() {
            saw_boss_bar = true;
        }
        if state.simulation.elite_kills() > 0 {
            saw_elite = true;
        }
        for entity in &state.last_scene.entities {
            match entity.kind {
                RenderEntityKind::Enemy(kind) => {
                    let tag = match kind {
                        EnemyKind::Swarmer => 0,
                        EnemyKind::Sprinter => 1,
                        EnemyKind::Brute => 2,
                        EnemyKind::Spitter => 3,
                        EnemyKind::Boss => 4,
                    };
                    enemy_kinds_seen.insert(tag);
                    if !matches!(kind, EnemyKind::Boss) && entity.radius >= 0.85 {
                        saw_elite = true;
                    }
                }
                RenderEntityKind::PickupHeal => {
                    saw_pickup_heal = true;
                }
                _ => {}
            }
        }
        if saw_boss_bar
            && state
                .last_scene
                .telegraphs
                .iter()
                .any(|t| t.color[0] > 0.7 && t.color[1] < 0.35)
        {
            saw_boss_telegraph = true;
        }

        if matches!(state.phase(), GamePhase::Victory | GamePhase::Defeat) {
            break;
        }
    }

    dispatch_key(&mut harness, active_horiz, false);
    dispatch_key(&mut harness, active_vert, false);

    let state = harness.runtime().state();
    FiveMinuteRunSummary {
        final_phase: state.phase(),
        elapsed_secs: state.last_hud.elapsed_secs,
        kills: state.last_hud.kills,
        level: state.last_hud.level,
        wave: state.last_hud.wave,
        player_pos: state.simulation.player_position(),
        waves_seen,
        enemy_kinds_seen,
        saw_elite,
        saw_pickup_heal,
        saw_boss_bar,
        saw_boss_telegraph,
        card_selections,
    }
}

#[test]
fn qa_wave4_full_five_minute_deterministic_replay_and_wave_curve() {
    let run_a = run_five_minute_scripted_match(202_604);
    let run_b = run_five_minute_scripted_match(202_604);

    // 验证相同种子回放的完全确定性。
    assert_eq!(run_a.final_phase, run_b.final_phase);
    assert_eq!(run_a.elapsed_secs.to_bits(), run_b.elapsed_secs.to_bits());
    assert_eq!(run_a.kills, run_b.kills);
    assert_eq!(run_a.level, run_b.level);
    assert_eq!(run_a.wave, run_b.wave);
    assert_eq!(run_a.player_pos.x.to_bits(), run_b.player_pos.x.to_bits());
    assert_eq!(run_a.player_pos.y.to_bits(), run_b.player_pos.y.to_bits());
    assert_eq!(run_a.card_selections, run_b.card_selections);

    // 验证完整 5 分钟波次曲线、4 常规敌种 + 精英 + Boss 血条与红圈预警 + 胜利结算。
    assert_eq!(
        run_a.final_phase,
        GamePhase::Victory,
        "scripted 5-minute replay should reach Victory"
    );
    for wave in 1..=6 {
        assert!(
            run_a.waves_seen.contains(&wave),
            "expected wave {wave} during 5-minute curve, saw {:?}",
            run_a.waves_seen
        );
    }
    for kind_tag in 0..=4 {
        assert!(
            run_a.enemy_kinds_seen.contains(&kind_tag),
            "expected enemy kind tag {kind_tag}, saw {:?}",
            run_a.enemy_kinds_seen
        );
    }
    assert!(
        run_a.saw_elite,
        "periodic elite should appear in 5-minute run"
    );
    assert!(
        run_a.saw_boss_bar,
        "final Boss HP bar should appear around 240s"
    );
    assert!(
        run_a.saw_boss_telegraph,
        "final Boss should emit red ground telegraph rings"
    );
    assert!(
        run_a.card_selections >= 3,
        "expected multiple level-up card selections, got {}",
        run_a.card_selections
    );
    assert!(
        run_a.saw_pickup_heal || run_a.kills >= 20,
        "expected combat kills and drops during 5-minute run"
    );
}

#[test]
fn qa_wave4_all_weapons_passives_evolutions_and_ui_edge_guards() {
    let mut harness = headless_harness(SurvivorConfig {
        seed: 888,
        player_base_hp: 800.0,
        ..SurvivorConfig::default()
    });
    dispatch_click_node(&mut harness, widget_keys::BTN_START_GAME);
    let _ = harness.step_frame(1.0 / 60.0);

    // 装配全部 5 武器（含 3 组 6 级超武）与全部 6 被动，核验 HUD 与覆层无遮挡/无 panic。
    {
        let sim = &mut harness.runtime_mut().state_mut().simulation;
        sim.set_weapon_level(WeaponKind::ArcBolt, 6);
        sim.set_weapon_level(WeaponKind::OrbitBlade, 6);
        sim.set_weapon_level(WeaponKind::MeteorOrb, 6);
        sim.set_weapon_level(WeaponKind::PiercingLance, 5);
        sim.set_weapon_level(WeaponKind::PulseNova, 5);
        sim.set_passive_level(PassiveKind::Haste, 5);
        sim.set_passive_level(PassiveKind::Might, 5);
        sim.set_passive_level(PassiveKind::Magnet, 5);
        sim.set_passive_level(PassiveKind::Swiftness, 5);
        sim.set_passive_level(PassiveKind::Vitality, 5);
        sim.set_passive_level(PassiveKind::Armor, 5);
    }
    harness.step_frames(10, 1.0 / 60.0);
    {
        let state = harness.runtime().state();
        assert_eq!(state.last_hud.weapons.len(), 5);
        assert_eq!(state.last_hud.passives.len(), 6);
        let vm = state.ui_controller.build_hud_view_model(&state.last_hud);
        let evolved_count = vm.weapons.iter().filter(|w| w.evolved).count();
        assert_eq!(
            evolved_count, 3,
            "expected 3 evolved weapons in HUD view model"
        );
        harness.assert_overlay_stack_invariants();
    }

    // 验证窗口最小化自动暂停与恢复后重新请求动画帧。
    let _ = harness
        .runtime_mut()
        .dispatch(AppEvent::WindowMinimized(true));
    assert_eq!(harness.runtime().state().phase(), GamePhase::Paused);
    let _ = harness
        .runtime_mut()
        .dispatch(AppEvent::WindowMinimized(false));
    dispatch_click_node(&mut harness, widget_keys::BTN_RESUME_GAME);
    assert_eq!(harness.runtime().state().phase(), GamePhase::Playing);

    // 验证空升级卡边界下 UI 控制器不会放行越界选卡点击。
    let mut ui = SurvivorUiController::default();
    ui.sync_hud(&HudSnapshot {
        phase: GamePhase::LevelUp,
        upgrade_cards: Vec::new(),
        ..HudSnapshot::default()
    });
    assert_eq!(ui.active_screen(), UiScreen::LevelUpModal);
    assert_eq!(ui.on_widget_click(widget_keys::BTN_UPGRADE_CARD_0), None);
    assert!(ui.drain_actions().is_empty());

    // 验证核心仿真在未消费旧音效事件时执行 RestartGame 也能彻底清零旧事件。
    let mut sim = SurvivorSimulation::new(SurvivorConfig::default());
    sim.apply_action(UiAction::StartGame);
    let _ = sim.tick(0.2, &InputState::default());
    sim.apply_action(UiAction::PauseGame);
    sim.apply_action(UiAction::RestartGame);
    let restart_out = sim.tick(0.0, &InputState::default());
    assert_eq!(restart_out.hud.phase, GamePhase::Playing);
    assert_eq!(restart_out.hud.kills, 0);
    assert_eq!(restart_out.hud.weapons.len(), 1);
    assert!(restart_out.hud.passives.is_empty());
    assert!(
        restart_out.audio_events.len() <= 2,
        "restart should not leak stale audio events, got {:?}",
        restart_out.audio_events
    );
}

#[test]
fn qa_wave4_headless_render_readability_materials_and_camera_regression() {
    // 构造覆盖全部实体、精英饰件、Boss、敌我预警圈、敌我弹幕、受击闪白与碎裂粒子的高密度场景。
    let scene = RenderSceneSnapshot {
        phase: GamePhase::Playing,
        elapsed_secs: 120.0,
        interpolation_alpha: 0.5,
        arena_half_extent: 28.0,
        camera_target: CameraTarget {
            focus: Vec3::new(1.5, 0.0, -2.0),
            offset: Vec3::new(0.0, 18.0, 14.0),
            shake_intensity: 0.6,
        },
        entities: vec![
            RenderEntitySnapshot {
                id: 1,
                kind: RenderEntityKind::Player,
                position: Vec3::new(1.5, 0.0, -2.0),
                yaw_rad: 0.4,
                radius: 0.48,
                tint: [0.18, 0.78, 0.96],
                hit_flash: 0.0,
            },
            RenderEntitySnapshot {
                id: 2,
                kind: RenderEntityKind::Enemy(EnemyKind::Swarmer),
                position: Vec3::new(5.0, 0.0, 1.0),
                yaw_rad: 1.0,
                radius: 0.42,
                tint: [0.95, 0.35, 0.25],
                hit_flash: 0.0,
            },
            RenderEntitySnapshot {
                id: 3,
                kind: RenderEntityKind::Enemy(EnemyKind::Sprinter),
                position: Vec3::new(-4.0, 0.0, 2.0),
                yaw_rad: -0.5,
                radius: 0.44,
                tint: [0.98, 0.52, 0.18],
                hit_flash: 0.85,
            },
            RenderEntitySnapshot {
                id: 4,
                kind: RenderEntityKind::Enemy(EnemyKind::Brute),
                position: Vec3::new(6.0, 0.0, -5.0),
                yaw_rad: 2.1,
                radius: 1.05, // 精英半径，触发精英肩甲与饰件
                tint: [0.76, 0.22, 0.26],
                hit_flash: 0.0,
            },
            RenderEntitySnapshot {
                id: 5,
                kind: RenderEntityKind::Enemy(EnemyKind::Spitter),
                position: Vec3::new(-6.5, 0.0, -4.0),
                yaw_rad: 0.2,
                radius: 0.52,
                tint: [0.88, 0.24, 0.58],
                hit_flash: 0.0,
            },
            RenderEntitySnapshot {
                id: 6,
                kind: RenderEntityKind::Enemy(EnemyKind::Boss),
                position: Vec3::new(0.0, 0.0, -10.0),
                yaw_rad: 0.0,
                radius: 1.85,
                tint: [0.85, 0.16, 0.22],
                hit_flash: 0.0,
            },
            RenderEntitySnapshot {
                id: 7,
                kind: RenderEntityKind::XpGem,
                position: Vec3::new(2.5, 0.0, 0.5),
                yaw_rad: 0.3,
                radius: 0.22,
                tint: [0.22, 0.94, 0.62],
                hit_flash: 0.0,
            },
            RenderEntitySnapshot {
                id: 8,
                kind: RenderEntityKind::PickupHeal,
                position: Vec3::new(-2.0, 0.0, 0.8),
                yaw_rad: 0.0,
                radius: 0.36,
                tint: [0.96, 0.84, 0.24],
                hit_flash: 0.0,
            },
            RenderEntitySnapshot {
                id: 9,
                kind: RenderEntityKind::Prop,
                position: Vec3::new(12.0, 0.0, 12.0),
                yaw_rad: 0.0,
                radius: 0.8,
                tint: [0.45, 0.55, 0.66],
                hit_flash: 0.0,
            },
        ],
        projectiles: vec![
            ProjectileSnapshot {
                weapon: WeaponKind::ArcBolt,
                position: Vec3::new(3.0, 0.6, -1.0),
                direction: Vec3::new(1.0, 0.0, 0.0),
                radius: 0.16,
                color: [0.28, 0.88, 1.0],
            },
            ProjectileSnapshot {
                weapon: WeaponKind::OrbitBlade,
                position: Vec3::new(2.8, 0.7, -2.0),
                direction: Vec3::new(0.0, 0.0, 1.0),
                radius: 0.20,
                color: [1.0, 0.82, 0.28],
            },
            ProjectileSnapshot {
                weapon: WeaponKind::PiercingLance,
                position: Vec3::new(4.2, 0.65, -2.5),
                direction: Vec3::new(0.8, 0.0, -0.6),
                radius: 0.18,
                color: [0.35, 0.95, 1.0],
            },
            ProjectileSnapshot {
                weapon: WeaponKind::MeteorOrb,
                position: Vec3::new(6.0, 3.2, -5.0),
                direction: Vec3::new(0.0, -1.0, 0.0),
                radius: 0.35,
                color: [1.0, 0.58, 0.16],
            },
            ProjectileSnapshot {
                weapon: WeaponKind::ArcBolt,
                position: Vec3::new(-5.0, 0.7, -3.5),
                direction: Vec3::new(0.7, 0.0, 0.7),
                radius: 0.22,
                color: [0.98, 0.14, 0.18], // 敌方猩红弹幕
            },
        ],
        particles: vec![ParticleSnapshot {
            position: Vec3::new(4.5, 0.5, 1.2),
            size: 0.22,
            life_ratio: 0.65,
            color: [0.95, 0.62, 0.28],
        }],
        telegraphs: vec![
            TelegraphRingSnapshot {
                center: Vec3::new(0.0, 0.0, -6.0),
                radius: 3.4,
                progress: 0.72,
                color: [0.98, 0.16, 0.16], // 敌方 Boss 红圈预警
            },
            TelegraphRingSnapshot {
                center: Vec3::new(1.5, 0.0, -2.0),
                radius: 2.8,
                progress: 0.45,
                color: [0.25, 0.85, 1.0], // 我方冷色脉冲波
            },
        ],
    };

    let mut batcher = ProceduralSceneBatcher::new();
    batcher.prepare_frame(&scene, 1.0 / 60.0);
    let mut mesh = batcher.build_mesh_data(&scene);
    let stats = batcher.build_mesh_into(&scene, &mut mesh);

    // 全部 11 个语义材质槽均应被精确命中且每个材质至多 1 个 Submesh。
    assert_eq!(stats.submesh_count, MaterialSlot::COUNT);
    assert_eq!(mesh.submeshes.len(), MaterialSlot::COUNT);
    assert_eq!(stats.hit_flash_entities, 1);
    assert_eq!(stats.enemy_projectile_count, 1);
    assert_eq!(stats.telegraph_count, 2);

    // 验证无 NaN / Inf / 越界索引。
    for v in &mesh.vertices {
        assert!(v.position.iter().all(|c| c.is_finite()));
        assert!(v.normal.iter().all(|c| c.is_finite()));
        assert!(v.color.iter().all(|c| c.is_finite()));
        assert!(v.uv0.iter().all(|c| c.is_finite()));
    }
    let vert_len = mesh.vertices.len() as u32;
    for &idx in &mesh.indices {
        assert!(
            idx < vert_len,
            "vertex index {idx} out of bounds {vert_len}"
        );
    }
    for sub in &mesh.submeshes {
        assert!(sub.material_index < MaterialSlot::COUNT);
        assert!(sub.index_count > 0);
        assert!((sub.index_offset + sub.index_count) as usize <= mesh.indices.len());
    }
    let bounds = mesh
        .bounds
        .expect("non-empty scene mesh should have finite AABB");
    assert!(bounds.min.iter().all(|c| c.is_finite()));
    assert!(bounds.max.iter().all(|c| c.is_finite()));

    // 验证高对比材质调色板语义约束（深色哑光地面 vs 猩红预警/弹幕 vs 冷青友方特效）。
    let mats = &mesh.materials;
    let floor = &mats[MaterialSlot::ArenaFloor.index()];
    let danger = &mats[MaterialSlot::EnemyDangerFx.index()];
    let ring = &mats[MaterialSlot::TelegraphRing.index()];
    let ally = &mats[MaterialSlot::AllyEnergyFx.index()];
    assert!(floor.roughness >= 0.85, "arena floor must be matte");
    assert!(
        floor.base_color[0] < 0.3 && floor.base_color[1] < 0.3 && floor.base_color[2] < 0.35,
        "arena floor must stay dark for foreground contrast"
    );
    assert!(danger.emissive[0] > danger.emissive[1] * 2.0);
    assert!(ring.emissive[0] > ring.emissive[1] * 2.0);
    assert!(ally.emissive[2] > ally.emissive[0] * 2.0);

    // 验证相机跟随与震屏衰减及暂停静默。
    let mut rig = FollowCameraRig::default();
    rig.trigger_shake_preset(ShakePreset::HeavyHit);
    assert!(rig.shake_intensity() > 0.5);
    rig.update(scene.camera_target, 0.05);
    let cam = rig.camera_state();
    assert!(cam.position.iter().all(|c| c.is_finite()));
    assert!(cam.target.iter().all(|c| c.is_finite()));
    assert!(cam.near > 0.0 && cam.far > cam.near);

    let mut paused_scene = scene;
    paused_scene.phase = GamePhase::Paused;
    batcher.prepare_frame(&paused_scene, 1.0 / 60.0);
    assert_eq!(batcher.camera_rig().shake_intensity(), 0.0);
}

#[test]
fn qa_wave4_200_plus_entities_batching_and_simulation_perf_baseline() {
    let mut sim = SurvivorSimulation::new(SurvivorConfig {
        seed: 4096,
        max_enemies: 300,
        player_base_hp: 5000.0,
        ..SurvivorConfig::default()
    });
    sim.apply_action(UiAction::StartGame);
    sim.set_weapon_level(WeaponKind::ArcBolt, 6);
    sim.set_weapon_level(WeaponKind::OrbitBlade, 6);
    sim.set_weapon_level(WeaponKind::MeteorOrb, 6);
    sim.set_weapon_level(WeaponKind::PiercingLance, 5);
    sim.set_weapon_level(WeaponKind::PulseNova, 5);

    let kinds = [
        EnemyKind::Swarmer,
        EnemyKind::Sprinter,
        EnemyKind::Brute,
        EnemyKind::Spitter,
    ];
    for i in 0..240_usize {
        let ring = 7.5 + (i / 24) as f32 * 1.3;
        let angle = (i % 24) as f32 * (std::f32::consts::TAU / 24.0);
        let pos = Vec2::from_angle(angle).scale(ring);
        let _ = sim.spawn_enemy_at(kinds[i % kinds.len()], pos, i % 60 == 0);
    }

    let mut batcher = ProceduralSceneBatcher::new();
    let mut mesh = batcher.build_mesh_data(&sim.snapshot().scene);

    let mut peak_entities = 0_usize;
    let mut peak_projectiles = 0_usize;
    let mut peak_vertices = 0_usize;
    let mut peak_indices = 0_usize;
    let mut peak_submeshes = 0_usize;
    let mut sim_elapsed = Duration::ZERO;
    let mut batch_elapsed = Duration::ZERO;
    let mut last_scene = sim.snapshot().scene;
    let frames = 120_u32;

    for frame in 0..frames {
        let t0 = Instant::now();
        let out = sim.tick(
            1.0 / 60.0,
            &InputState {
                move_axis: Vec2::from_angle(frame as f32 * 0.12),
                ..InputState::default()
            },
        );
        sim_elapsed += t0.elapsed();
        if sim.phase() == GamePhase::LevelUp {
            sim.apply_action(UiAction::SelectUpgrade(0));
        }
        let t1 = Instant::now();
        batcher.prepare_frame(&out.scene, 1.0 / 60.0);
        let stats = batcher.build_mesh_into(&out.scene, &mut mesh);
        batch_elapsed += t1.elapsed();
        peak_entities = peak_entities.max(stats.entity_count);
        peak_projectiles = peak_projectiles.max(stats.projectile_count);
        peak_vertices = peak_vertices.max(stats.vertex_count);
        peak_indices = peak_indices.max(stats.index_count);
        peak_submeshes = peak_submeshes.max(stats.submesh_count);
        last_scene = out.scene;
    }

    let avg_sim_ms = sim_elapsed.as_secs_f64() * 1000.0 / f64::from(frames);
    let avg_batch_ms = batch_elapsed.as_secs_f64() * 1000.0 / f64::from(frames);
    eprintln!(
        "[perf-baseline] frames={frames} peak_entities={peak_entities} peak_projectiles={peak_projectiles} peak_verts={peak_vertices} peak_indices={peak_indices} peak_submeshes={peak_submeshes} avg_sim_ms={avg_sim_ms:.3} avg_batch_ms={avg_batch_ms:.3} avg_total_ms={:.3}",
        avg_sim_ms + avg_batch_ms
    );

    // 验证 200+ 同屏实体、DrawCall 压缩至 <= 11 个 Submesh，以及跨帧暂存缓冲零扩容复用。
    assert!(
        peak_entities >= 200,
        "expected >= 200 active entities, got {peak_entities}"
    );
    assert!(
        peak_submeshes <= MaterialSlot::COUNT,
        "submesh draw calls must stay <= {}, got {peak_submeshes}",
        MaterialSlot::COUNT
    );
    assert!(peak_vertices > 0);

    let cap_before = batcher.scratch_capacity();
    let _ = batcher.build_mesh_into(&last_scene, &mut mesh);
    let cap_after = batcher.scratch_capacity();
    assert_eq!(
        cap_before, cap_after,
        "steady-state scene rebuild should reuse scratch capacity without reallocating"
    );
}
