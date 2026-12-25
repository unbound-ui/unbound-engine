//! 品类 A 纯 CPU 无头垂直切片：大群割草（Swarm Action Vertical Slice）。
//!
//! 严格遵守引擎零玩法耦合红线：全部割草玩法状态（群集怪物、受击/击杀、经验球与升级）
//! 均仅存在于本示例文件内，通过 `unbound-engine` L3 门面装配以下引擎子系统：
//! - `FixedUpdate` 60Hz 确定性主循环与 `DeterministicRng`
//! - 全整数 `FlowFieldGrid` + `SpatialHashGrid` + `CrowdFlowScratch` 零分配百级群集驱动
//! - `AudioService` 4 语义总线（`BgmAmbience`/`WorldSfx`/`PlayerCritical`/`Ui`）冷却去重与限幅
//! - 高频 `HudFastPath` 飘字池与 `FollowCameraRig` 同源 3D-to-2D 挂点投影
//! - 稀疏 `.replay` 录制/二进制往返与双跑 `LayeredWorldHash` 逐比特一致性校验

use std::env;

use unbound_engine::audio::{
    AttenuationCurve, AudioBus, AudioCommandEvent, AudioListenerState, AudioPlayRequest,
    AudioService, Envelope, SfxPatch, SfxVoiceSpec, SpatialAudioParams, Waveform,
};
use unbound_engine::core::spatial::CircleBody;
use unbound_engine::core::{
    Blake3Hasher, CameraTarget, DeterministicRng, LayeredWorldHash, PreviousTransform,
    SpatialHashGrid, Transform, Vec2, Vec3,
};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputRuntime, InputSource, KeyCode, RawInputEvent, ReplayFile, ReplayHeader, ReplayPlayer,
    ReplayRecorder,
};
use unbound_engine::nav::{
    CrowdFlowScratch, FlowFieldGrid, GridCoord, IMPASSABLE_CELL, compute_crowd_velocities_into,
};
use unbound_engine::render::{CameraProjection, FollowCameraConfig, FollowCameraRig, ShakePreset};
use unbound_engine::ui::{HudAnimClockKind, UiRuntime, WorldAnchor3D};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash, sync_camera_state_to_ui};

const SWARM_SEED: u64 = 0x5A01_2026_0012;
const DEFAULT_TICKS: u64 = 360;
const CHECKPOINT_INTERVAL: u64 = 60;
const SWARM_UNIT_COUNT: usize = 128;
const ARENA_HALF_EXTENT: f32 = 28.0;
const FIXED_DT: f32 = 1.0 / 60.0;
const HERO_ANCHOR_ID: u64 = 1001;

#[derive(Debug, Clone)]
struct SwarmUnit {
    id: u64,
    pos: Vec2,
    hp: i32,
    radius: f32,
}

#[derive(Debug, Clone)]
struct HeroCombatState {
    pos: Vec2,
    hp: i32,
    xp: u32,
    level: u32,
    kills: u32,
    attack_cooldown_ticks: u32,
    hurt_invuln_ticks: u32,
}

impl HeroCombatState {
    fn new() -> Self {
        Self {
            pos: Vec2::ZERO,
            hp: 100,
            xp: 0,
            level: 1,
            kills: 0,
            attack_cooldown_ticks: 0,
            hurt_invuln_ticks: 0,
        }
    }
}

struct SwarmRunResult {
    hashes: Vec<LayeredWorldHash>,
    gameplay_hash: [u8; 32],
    replay_bytes: Option<Vec<u8>>,
    kills: u32,
    level: u32,
    hero_hp: i32,
    hero_pos: Vec2,
    audio_total_played: u64,
    audio_ui_played: u64,
    audio_critical_played: u64,
    audio_cooldown_dropped: u64,
    hud_floating_spawned: u64,
    visible_projection_ticks: u64,
}

struct SwarmActions {
    move_up: ActionId,
    move_down: ActionId,
    move_left: ActionId,
    move_right: ActionId,
    nova: ActionId,
}

fn parse_total_ticks() -> u64 {
    let mut args = env::args().skip(1);
    let mut ticks = DEFAULT_TICKS;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--ticks" => {
                if let Some(raw) = args.next() {
                    let parsed = raw.parse::<u64>().expect("valid u64 for --ticks");
                    assert!(parsed >= 300, "--ticks must be >= 300 for M2 verification");
                    ticks = parsed;
                }
            }
            _ => {}
        }
    }
    ticks
}

fn build_swarm_input_runtime() -> (InputRuntime, SwarmActions) {
    let actions = SwarmActions {
        move_up: ActionId::from_name("swarm_move_up"),
        move_down: ActionId::from_name("swarm_move_down"),
        move_left: ActionId::from_name("swarm_move_left"),
        move_right: ActionId::from_name("swarm_move_right"),
        nova: ActionId::from_name("swarm_nova"),
    };
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "swarm_combat", 0, false);
    ctx.add_binding(ActionBinding::key(actions.move_up, KeyCode::KeyW));
    ctx.add_binding(ActionBinding::key(actions.move_down, KeyCode::KeyS));
    ctx.add_binding(ActionBinding::key(actions.move_left, KeyCode::KeyA));
    ctx.add_binding(ActionBinding::key(actions.move_right, KeyCode::KeyD));
    ctx.add_binding(ActionBinding::key(actions.nova, KeyCode::Space));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);
    (InputRuntime::new(map, stack), actions)
}

fn build_sfx_patch(name: &'static str, start_hz: f32, end_hz: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: start_hz,
            end_freq_hz: end_hz,
            duration_secs: 0.18,
            delay_secs: 0.0,
            gain: 0.35,
            envelope: Envelope::percussive(0.005, 0.14),
        }],
    }
}

fn build_arena_flow_field() -> FlowFieldGrid {
    let mut grid = FlowFieldGrid::new(32, 32, Vec2::new(-32.0, -32.0), 2.0)
        .expect("valid 32x32 arena flow field");
    // 在竞技场四周内侧放置对称障碍柱，验证 FlowField 绕障而不切角。
    for offset in 10..14_u32 {
        grid.set_cost(GridCoord::new(offset, 10), IMPASSABLE_CELL);
        grid.set_cost(GridCoord::new(31 - offset, 21), IMPASSABLE_CELL);
    }
    grid.set_goals(&[GridCoord::new(16, 16)]);
    grid.rebuild();
    grid
}

fn spawn_initial_swarm(rng: &mut DeterministicRng) -> Vec<SwarmUnit> {
    let mut units = Vec::with_capacity(SWARM_UNIT_COUNT);
    for idx in 0..SWARM_UNIT_COUNT {
        let angle = (idx as f32) * (std::f32::consts::TAU / SWARM_UNIT_COUNT as f32);
        let ring = 9.0 + (rng.next_f32() * 14.0);
        let pos = Vec2::new(angle.cos() * ring, angle.sin() * ring);
        units.push(SwarmUnit {
            id: (idx as u64) + 1,
            pos,
            hp: 40,
            radius: 0.45,
        });
    }
    units
}

fn respawn_unit_on_perimeter(unit: &mut SwarmUnit, rng: &mut DeterministicRng, hero_pos: Vec2) {
    let quadrant = (rng.next_u64() % 4) as u32;
    let offset = (rng.next_f32() * 2.0 - 1.0) * 18.0;
    let spawn_pos = match quadrant {
        0 => Vec2::new(hero_pos.x + offset, hero_pos.y + 18.0),
        1 => Vec2::new(hero_pos.x + offset, hero_pos.y - 18.0),
        2 => Vec2::new(hero_pos.x + 18.0, hero_pos.y + offset),
        _ => Vec2::new(hero_pos.x - 18.0, hero_pos.y + offset),
    };
    unit.pos = Vec2::new(
        spawn_pos.x.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
        spawn_pos.y.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
    );
    unit.hp = 40;
}

fn push_scripted_swarm_input(input: &mut InputRuntime, tick: u64) {
    match tick {
        1 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyD,
            pressed: true,
        }),
        70 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            });
        }
        140 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyA,
                pressed: true,
            });
        }
        210 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyA,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyS,
                pressed: true,
            });
        }
        280 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyS,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: true,
            });
        }
        340 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyD,
            pressed: false,
        }),
        _ => {}
    }

    // 每 90 Tick 触发一次脉冲爆发技能（Space 按下 1 Tick 后释放）。
    if tick == 90 || tick == 180 || tick == 270 {
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
    } else if tick == 91 || tick == 181 || tick == 271 {
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        });
    }
}

fn compute_gameplay_state_hash(hero: &HeroCombatState, units: &[SwarmUnit]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_vec2(hero.pos);
    hasher.write_u64(hero.hp as u64);
    hasher.write_u64(u64::from(hero.xp));
    hasher.write_u64(u64::from(hero.level));
    hasher.write_u64(u64::from(hero.kills));
    hasher.write_u64(units.len() as u64);
    for unit in units {
        hasher.write_u64(unit.id);
        hasher.write_vec2(unit.pos);
        hasher.write_u64(unit.hp as u64);
    }
    hasher.finalize()
}

fn run_swarm_slice(seed: u64, total_ticks: u64, record_replay: bool) -> SwarmRunResult {
    let mut app = assemble_headless_app(seed);
    let (input_runtime, actions) = build_swarm_input_runtime();
    app.insert_resource(input_runtime);
    app.insert_resource(build_arena_flow_field());

    let hero_entity = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 0.5, 0.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(0.0, 0.5, 0.0))),
        WorldAnchor3D::new(HERO_ANCHOR_ID, Vec3::new(0.0, 2.2, 0.0)),
    ));

    let mut hero = HeroCombatState::new();
    let mut units = {
        let rng = app
            .resources_mut()
            .get_mut::<DeterministicRng>()
            .expect("DeterministicRng registered");
        spawn_initial_swarm(rng)
    };

    // 预分配零分配群集空间分离缓冲与速度输出缓冲。
    let mut spatial_grid = SpatialHashGrid::new(2.0);
    let mut crowd_scratch = CrowdFlowScratch::with_capacity(SWARM_UNIT_COUNT);
    let mut circle_bodies = Vec::with_capacity(SWARM_UNIT_COUNT);
    let mut crowd_velocities = Vec::with_capacity(SWARM_UNIT_COUNT);

    let mut camera_rig = FollowCameraRig::with_config(FollowCameraConfig::default());
    camera_rig.snap_to(CameraTarget {
        focus: Vec3::new(0.0, 0.5, 0.0),
        offset: Vec3::new(0.0, 14.0, 14.0),
        shake_intensity: 0.0,
    });

    // 开场注入 BGM 氛围音轨至 BgmAmbience 总线。
    let bgm_req = AudioPlayRequest::procedural(
        "swarm_bgm_loop",
        AudioBus::BgmAmbience,
        build_sfx_patch("bgm_pad", 110.0, 110.0),
    );
    app.events_mut()
        .send(AudioCommandEvent::play(0, 1, bgm_req));

    let initial_layered = compute_layered_world_hash(&app);
    let mut recorder = record_replay.then(|| {
        let header = ReplayHeader::new_layered(
            seed,
            "0.1.0",
            "swarm_slice",
            60,
            initial_layered,
            CHECKPOINT_INTERVAL,
        );
        ReplayRecorder::new(header)
    });

    let mut hashes = Vec::with_capacity(total_ticks as usize);
    let mut hud_floating_spawned = 0_u64;
    let mut visible_projection_ticks = 0_u64;
    let mut audio_seq = 2_u32;

    for tick in 1..=total_ticks {
        if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            push_scripted_swarm_input(input, tick);
        }

        // 推进 1 个 60Hz 固定仿真步（触发 Input -> Nav -> Audio -> UI RenderExtract）。
        app.step_fixed_ticks(1);

        // 1. 消费当前 Tick 输入快照驱动英雄水平移动与脉冲爆发。
        let (move_dir, nova_pressed) = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| {
                let mut dir = Vec2::ZERO;
                if input.current_snapshot.is_pressed(actions.move_up) {
                    dir.y -= 1.0;
                }
                if input.current_snapshot.is_pressed(actions.move_down) {
                    dir.y += 1.0;
                }
                if input.current_snapshot.is_pressed(actions.move_left) {
                    dir.x -= 1.0;
                }
                if input.current_snapshot.is_pressed(actions.move_right) {
                    dir.x += 1.0;
                }
                let norm = if dir.length_squared() > 1e-6 {
                    dir.normalize()
                } else {
                    Vec2::ZERO
                };
                let nova = input.current_snapshot.just_pressed(actions.nova);
                (norm, nova)
            })
            .unwrap_or((Vec2::ZERO, false));

        let prev_hero_pos = hero.pos;
        hero.pos += move_dir * (5.5 * FIXED_DT);
        hero.pos = Vec2::new(
            hero.pos.x.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
            hero.pos.y.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
        );

        // 同步英雄 ECS 位姿供 RenderExtract 3D 挂点投影与 LayeredWorldHash 校验。
        if let Ok(mut prev) = app.world_mut().get_mut::<PreviousTransform>(hero_entity) {
            prev.0 = Transform::from_translation(Vec3::new(prev_hero_pos.x, 0.5, prev_hero_pos.y));
        }
        if let Ok(mut tf) = app.world_mut().get_mut::<Transform>(hero_entity) {
            tf.translation = Vec3::new(hero.pos.x, 0.5, hero.pos.y);
        }

        // 2. 刷新全整数 FlowField 目标格并按预算重建，随后零分配驱动 128 个群集单位。
        if let Some(grid) = app.resources_mut().get_mut::<FlowFieldGrid>() {
            if let Some(goal_cell) = grid.world_to_grid(hero.pos) {
                grid.set_goals(&[goal_cell]);
            }
            let _ = grid.rebuild_if_needed(tick);

            circle_bodies.clear();
            for unit in &units {
                circle_bodies.push(CircleBody {
                    id: unit.id,
                    position: unit.pos,
                    radius: unit.radius,
                });
            }
            compute_crowd_velocities_into(
                grid,
                &mut spatial_grid,
                &circle_bodies,
                3.2,
                1.6,
                &mut crowd_scratch,
                &mut crowd_velocities,
            );
        }

        for (unit, vel) in units.iter_mut().zip(crowd_velocities.iter()) {
            unit.pos += *vel * FIXED_DT;
            unit.pos = Vec2::new(
                unit.pos.x.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
                unit.pos.y.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
            );
        }

        // 3. 割草玩法判定：自动范围攻击、脉冲爆发清屏、群集触碰受击与经验升级。
        hero.attack_cooldown_ticks = hero.attack_cooldown_ticks.saturating_sub(1);
        hero.hurt_invuln_ticks = hero.hurt_invuln_ticks.saturating_sub(1);

        let attack_radius = if nova_pressed { 11.0 } else { 4.2 };
        let attack_damage = if nova_pressed { 50 } else { 25 };
        let trigger_attack = nova_pressed || hero.attack_cooldown_ticks == 0;
        if trigger_attack && !nova_pressed {
            hero.attack_cooldown_ticks = 12;
        }

        let mut hit_count_this_tick = 0_u32;
        let mut kills_this_tick = 0_u32;
        let mut hero_took_damage = false;

        for unit in &mut units {
            let dist = unit.pos.distance(hero.pos);
            if trigger_attack && dist <= attack_radius {
                unit.hp -= attack_damage;
                hit_count_this_tick = hit_count_this_tick.saturating_add(1);
                if unit.hp <= 0 {
                    kills_this_tick = kills_this_tick.saturating_add(1);
                    hero.kills = hero.kills.saturating_add(1);
                    hero.xp = hero.xp.saturating_add(15);
                    if let Some(rng) = app.resources_mut().get_mut::<DeterministicRng>() {
                        respawn_unit_on_perimeter(unit, rng, hero.pos);
                    }
                }
            } else if dist < 0.95 && hero.hurt_invuln_ticks == 0 {
                hero.hp = (hero.hp - 4).max(10);
                hero.hurt_invuln_ticks = 20;
                hero_took_damage = true;
            }
        }

        let mut leveled_up = false;
        while hero.xp >= hero.level * 120 {
            hero.xp -= hero.level * 120;
            hero.level = hero.level.saturating_add(1);
            hero.hp = (hero.hp + 15).min(100);
            leveled_up = true;
        }

        // 4. 音频 4 总线限幅与冷却验证：批量注入 WorldSfx，同帧保护 PlayerCritical 与 Ui。
        if let Some(audio) = app.resources_mut().get_mut::<AudioService>() {
            audio.set_listener(AudioListenerState {
                position: Vec3::new(hero.pos.x, 1.5, hero.pos.y),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
            audio.advance_sim_tick(tick);
        }

        let burst_sfx = hit_count_this_tick.min(12);
        for sfx_i in 0..burst_sfx {
            let req = AudioPlayRequest::procedural(
                "swarm_hit",
                AudioBus::WorldSfx,
                build_sfx_patch("hit", 320.0, 180.0),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(hero.pos.x + (sfx_i as f32) * 0.2, 0.5, hero.pos.y),
                2.0,
                32.0,
                AttenuationCurve::InverseDistance,
            ));
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
            audio_seq = audio_seq.saturating_add(1);
        }

        if nova_pressed || hero_took_damage {
            let cue = if nova_pressed {
                "hero_nova"
            } else {
                "hero_hurt"
            };
            let req = AudioPlayRequest::procedural(
                cue,
                AudioBus::PlayerCritical,
                build_sfx_patch("critical", 520.0, 260.0),
            );
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
            audio_seq = audio_seq.saturating_add(1);
            camera_rig.trigger_shake_preset(ShakePreset::LightHit);
        }

        if leveled_up || tick == 120 {
            let req = AudioPlayRequest::procedural(
                "level_up_chime",
                AudioBus::Ui,
                build_sfx_patch("ui_chime", 660.0, 990.0),
            );
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
            audio_seq = audio_seq.saturating_add(1);
        }

        // 5. 高频 HUD 飘字池写入与同源相机矩阵 3D-to-2D 挂点投影。
        let hero_world = Vec3::new(hero.pos.x, 0.5, hero.pos.y);
        camera_rig.update(
            CameraTarget {
                focus: hero_world,
                offset: Vec3::new(0.0, 14.0, 14.0),
                shake_intensity: 0.0,
            },
            FIXED_DT,
        );
        let cam_state = camera_rig.camera_state();
        let cam_pos = Vec3::from_array(cam_state.position);
        let cam_target = Vec3::from_array(cam_state.target);

        if let Some(ui) = app.resources_mut().get_mut::<UiRuntime>() {
            let _vp = sync_camera_state_to_ui(
                ui,
                cam_pos,
                cam_target,
                Vec3::Y,
                0.1,
                200.0,
                CameraProjection::Perspective {
                    fov_y_rad: std::f32::consts::FRAC_PI_4,
                },
            );

            if kills_this_tick > 0 {
                let label = format!("-{attack_damage}");
                ui.hud.spawn_floating_text(
                    label,
                    Vec2::new(640.0, 320.0),
                    Vec2::new(0.0, -35.0),
                    0.65,
                    HudAnimClockKind::Scaled,
                );
                hud_floating_spawned = hud_floating_spawned.saturating_add(1);
            }
            if leveled_up {
                ui.hud.spawn_floating_text(
                    "LEVEL UP",
                    Vec2::new(640.0, 260.0),
                    Vec2::new(0.0, -25.0),
                    1.0,
                    HudAnimClockKind::Unscaled,
                );
                hud_floating_spawned = hud_floating_spawned.saturating_add(1);
            }
            if let Some(projected) = ui.projected_anchor(HERO_ANCHOR_ID)
                && projected.visible
                && projected.screen_position.x.is_finite()
                && projected.screen_position.y.is_finite()
            {
                visible_projection_ticks = visible_projection_ticks.saturating_add(1);
            }
        }

        // 6. 采集 6 子层 LayeredWorldHash 并写入稀疏 .replay 录制器。
        let layered = compute_layered_world_hash(&app);
        assert!(
            layered.verify_world_hash(),
            "LayeredWorldHash self-check failed at tick {tick}"
        );

        if let Some(rec) = recorder.as_mut() {
            let snap = app
                .resources()
                .get::<InputRuntime>()
                .map(|input| input.current_snapshot.clone())
                .unwrap_or_default();
            rec.record_tick(&snap).expect("record swarm tick");
            if tick % CHECKPOINT_INTERVAL == 0 {
                rec.record_layered_checkpoint(tick, layered)
                    .expect("record swarm layered checkpoint");
            }
        }

        hashes.push(layered);
    }

    let final_layered = *hashes.last().expect("non-empty swarm hash list");
    let replay_bytes = recorder.map(|rec| {
        rec.finish_layered(total_ticks, final_layered)
            .expect("finish swarm replay recording")
            .to_bytes()
    });

    let audio = app
        .resources()
        .get::<AudioService>()
        .expect("AudioService registered");
    let telemetry = audio.telemetry();
    let gameplay_hash = compute_gameplay_state_hash(&hero, &units);

    SwarmRunResult {
        hashes,
        gameplay_hash,
        replay_bytes,
        kills: hero.kills,
        level: hero.level,
        hero_hp: hero.hp,
        hero_pos: hero.pos,
        audio_total_played: telemetry.total_played(),
        audio_ui_played: telemetry.played_on(AudioBus::Ui),
        audio_critical_played: telemetry.played_on(AudioBus::PlayerCritical),
        audio_cooldown_dropped: telemetry.dropped_by_cooldown,
        hud_floating_spawned,
        visible_projection_ticks,
    }
}

fn format_hash_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn main() {
    let total_ticks = parse_total_ticks();

    // 首次独立无头运行并录制稀疏 .replay（含每 60 Tick 分层哈希检查点）。
    let run_a = run_swarm_slice(SWARM_SEED, total_ticks, true);
    // 第二次完全独立无头运行，验证双跑 6 子层 LayeredWorldHash 与玩法终态逐比特一致。
    let run_b = run_swarm_slice(SWARM_SEED, total_ticks, false);

    assert_eq!(run_a.hashes.len(), total_ticks as usize);
    assert_eq!(run_b.hashes.len(), total_ticks as usize);
    for (idx, (ha, hb)) in run_a.hashes.iter().zip(run_b.hashes.iter()).enumerate() {
        assert_eq!(
            ha,
            hb,
            "swarm_slice LayeredWorldHash diverged at tick {}",
            idx + 1
        );
    }
    assert_eq!(
        run_a.gameplay_hash, run_b.gameplay_hash,
        "swarm_slice gameplay state hash diverged across dual runs"
    );

    // 验证 .replay 二进制编解码往返、每 60 Tick 检查点与终态哈希零失步。
    let raw_bytes = run_a.replay_bytes.expect("run A recorded replay bytes");
    let decoded = ReplayFile::from_bytes(&raw_bytes).expect("decode swarm replay bytes");
    assert_eq!(decoded.header.seed, SWARM_SEED);
    assert_eq!(
        decoded.checkpoints.len() as u64,
        total_ticks / CHECKPOINT_INTERVAL
    );

    let mut player = ReplayPlayer::new(decoded);
    for tick in 1..=total_ticks {
        let _sampled = player.sample_tick(tick);
        if tick % CHECKPOINT_INTERVAL == 0 {
            let actual = &run_b.hashes[(tick - 1) as usize];
            player
                .verify_layered_checkpoint(tick, actual)
                .expect("swarm replay checkpoint must match bit-for-bit");
        }
    }
    let final_hash = run_b.hashes.last().expect("final swarm hash");
    player
        .verify_final_layered(final_hash)
        .expect("swarm replay final layered hash must match bit-for-bit");

    // 校验业务与子系统硬指标：群集击杀、4 总线音频保护、HUD 飘字池与 3D 挂点投影。
    assert!(run_a.kills > 0, "expected swarm hero to defeat swarm units");
    assert!(
        run_a.audio_total_played >= 4,
        "expected multi-bus audio playback"
    );
    assert!(
        run_a.audio_ui_played >= 1,
        "expected Ui bus audio to remain protected"
    );
    assert!(
        run_a.audio_critical_played >= 1,
        "expected PlayerCritical bus audio to play"
    );
    assert!(
        run_a.hud_floating_spawned >= 1,
        "expected HUD floating text pool to spawn entries"
    );
    assert!(
        run_a.visible_projection_ticks > total_ticks / 2,
        "expected hero 3D anchor to project visibly on screen"
    );

    println!(
        "swarm_slice OK | ticks={} | units={} | kills={} | level={} | hp={} | pos=({:.2},{:.2}) | audio_played={} (ui={}, crit={}, cd_drop={}) | hud_popups={} | replay_bytes={} | world_hash={}.. | gameplay_hash={}..",
        total_ticks,
        SWARM_UNIT_COUNT,
        run_a.kills,
        run_a.level,
        run_a.hero_hp,
        run_a.hero_pos.x,
        run_a.hero_pos.y,
        run_a.audio_total_played,
        run_a.audio_ui_played,
        run_a.audio_critical_played,
        run_a.audio_cooldown_dropped,
        run_a.hud_floating_spawned,
        raw_bytes.len(),
        format_hash_prefix(&final_hash.world_hash),
        format_hash_prefix(&run_a.gameplay_hash),
    );
}
