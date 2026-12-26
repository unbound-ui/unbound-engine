use std::env;
use std::fmt::Write as _;
use std::process;
use std::time::Instant;

use unbound_engine::core::perf::{PerfPercentiles, SimPerfRecorder};
use unbound_engine::core::{
    Blake3Hasher, CooldownPool, DirtyDomain, Entity, EventReaderCursor, FsmEvent, FsmState,
    HitstopDecay, HitstopRequest, LayeredTimeScale, LayeredWorldHash, PreviousTransform,
    StateMachine, TimeGroup, TimerPool, Transform, TransitionOutcome, Vec3, hash_to_hex,
};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputRuntime, KeyCode, RawInputEvent,
};
use unbound_engine::physics::{
    CharacterMotorConfig, CharacterMotorInput, CharacterMotorState, Collider, CollisionGroups,
    CollisionLayer, RigidBody, TriggerEvent, TriggerPhase,
};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};

const PLATFORMER_SEED: u64 = 0x91A7_F026_0001;
const DEFAULT_TICKS: u64 = 300;
const FIXED_DT: f32 = 1.0 / 60.0;
const PLAYER_HALF_HEIGHT: f32 = 0.5;
const PLAYER_RADIUS: f32 = 0.35;
const PLAYER_START_POS: Vec3 = Vec3::new(0.0, 0.87, 0.0);
const DASH_DURATION_SECS: f64 = 0.15;
const DASH_COOLDOWN_SECS: f64 = 0.65;
const INVULN_COOLDOWN_SECS: f64 = 0.50;
const HITSTOP_DURATION_SECS: f64 = 0.10;
const DASH_SPEED: f32 = 13.5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PlayerState {
    Idle,
    Run,
    Jump,
    Fall,
    Dash,
}

impl PlayerState {
    const fn bit(self) -> u8 {
        match self {
            Self::Idle => 1 << 0,
            Self::Run => 1 << 1,
            Self::Jump => 1 << 2,
            Self::Fall => 1 << 3,
            Self::Dash => 1 << 4,
        }
    }
}

impl FsmState for PlayerState {
    fn state_code(self) -> u64 {
        match self {
            Self::Idle => 1,
            Self::Run => 2,
            Self::Jump => 3,
            Self::Fall => 4,
            Self::Dash => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PlayerEvent {
    StartRun,
    StopRun,
    Jump,
    StartFall,
    Land,
    Dash,
    DashEnd,
    Respawn,
}

impl FsmEvent for PlayerEvent {
    fn event_code(self) -> u64 {
        match self {
            Self::StartRun => 10,
            Self::StopRun => 11,
            Self::Jump => 12,
            Self::StartFall => 13,
            Self::Land => 14,
            Self::Dash => 15,
            Self::DashEnd => 16,
            Self::Respawn => 17,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct PlayerFsmContext {
    dash_ready: bool,
    dash_count: u32,
    jump_count: u32,
    respawn_count: u32,
}

fn guard_can_dash(_state: PlayerState, _event: PlayerEvent, ctx: &PlayerFsmContext) -> bool {
    ctx.dash_ready
}

fn on_enter_dash(_state: PlayerState, ctx: &mut PlayerFsmContext) {
    ctx.dash_count = ctx.dash_count.saturating_add(1);
}

fn on_enter_jump(_state: PlayerState, ctx: &mut PlayerFsmContext) {
    ctx.jump_count = ctx.jump_count.saturating_add(1);
}

fn build_player_fsm() -> StateMachine<PlayerState, PlayerEvent, PlayerFsmContext> {
    let mut fsm = StateMachine::new(PlayerState::Idle);
    let unconditional = [
        (PlayerState::Idle, PlayerEvent::StartRun, PlayerState::Run),
        (PlayerState::Idle, PlayerEvent::Jump, PlayerState::Jump),
        (PlayerState::Idle, PlayerEvent::StartFall, PlayerState::Fall),
        (PlayerState::Idle, PlayerEvent::Respawn, PlayerState::Idle),
        (PlayerState::Run, PlayerEvent::StopRun, PlayerState::Idle),
        (PlayerState::Run, PlayerEvent::Jump, PlayerState::Jump),
        (PlayerState::Run, PlayerEvent::StartFall, PlayerState::Fall),
        (PlayerState::Run, PlayerEvent::Respawn, PlayerState::Idle),
        (PlayerState::Jump, PlayerEvent::StartFall, PlayerState::Fall),
        (PlayerState::Jump, PlayerEvent::Land, PlayerState::Idle),
        (PlayerState::Jump, PlayerEvent::Respawn, PlayerState::Idle),
        (PlayerState::Fall, PlayerEvent::Land, PlayerState::Idle),
        (PlayerState::Fall, PlayerEvent::Jump, PlayerState::Jump),
        (PlayerState::Fall, PlayerEvent::Respawn, PlayerState::Idle),
        (PlayerState::Dash, PlayerEvent::DashEnd, PlayerState::Fall),
        (PlayerState::Dash, PlayerEvent::Land, PlayerState::Idle),
        (PlayerState::Dash, PlayerEvent::Respawn, PlayerState::Idle),
    ];
    for (from, event, to) in unconditional {
        fsm.add_transition(from, event, to)
            .expect("register player fsm transition");
    }
    for from in [
        PlayerState::Idle,
        PlayerState::Run,
        PlayerState::Jump,
        PlayerState::Fall,
    ] {
        fsm.add_guarded_transition(from, PlayerEvent::Dash, PlayerState::Dash, guard_can_dash)
            .expect("register player fsm dash transition");
    }
    fsm.on_enter(PlayerState::Dash, on_enter_dash)
        .on_enter(PlayerState::Jump, on_enter_jump);
    fsm
}

#[derive(Debug, Clone)]
struct CliOptions {
    total_ticks: u64,
    contract_version: Option<u64>,
    scenario: Option<String>,
    seed: Option<u64>,
    tick_hz: Option<u32>,
    entities: Option<usize>,
}

struct PlatformerActions {
    move_left: ActionId,
    move_right: ActionId,
    jump: ActionId,
    dash: ActionId,
}

#[derive(Debug, Default, Clone)]
struct KeyHoldState {
    left: bool,
    right: bool,
    jump: bool,
    dash: bool,
}

impl KeyHoldState {
    fn sync(&mut self, input: &mut InputRuntime, left: bool, right: bool, jump: bool, dash: bool) {
        if self.left != left {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyA,
                pressed: left,
            });
            self.left = left;
        }
        if self.right != right {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: right,
            });
            self.right = right;
        }
        if self.jump != jump {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: jump,
            });
            self.jump = jump;
        }
        if self.dash != dash {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::ShiftLeft,
                pressed: dash,
            });
            self.dash = dash;
        }
    }
}

#[derive(Debug, Clone)]
struct PlatformerMetrics {
    visited_states_mask: u8,
    fsm_transitions: u64,
    coyote_jump_count: u32,
    jump_buffer_observed: bool,
    buffered_jump_count: u32,
    dash_count: u32,
    dash_blocked_by_cooldown: u32,
    hitstop_ticks: u32,
    ui_exempt_hitstop_ticks: u32,
    checkpoint_enters: u32,
    hazard_enters: u32,
    goal_enters: u32,
    respawns: u32,
    timer_events_fired: u32,
    cooldowns_recovered: u32,
    won: bool,
}

impl PlatformerMetrics {
    const fn new() -> Self {
        Self {
            visited_states_mask: PlayerState::Idle.bit(),
            fsm_transitions: 0,
            coyote_jump_count: 0,
            jump_buffer_observed: false,
            buffered_jump_count: 0,
            dash_count: 0,
            dash_blocked_by_cooldown: 0,
            hitstop_ticks: 0,
            ui_exempt_hitstop_ticks: 0,
            checkpoint_enters: 0,
            hazard_enters: 0,
            goal_enters: 0,
            respawns: 0,
            timer_events_fired: 0,
            cooldowns_recovered: 0,
            won: false,
        }
    }

    const fn all_fsm_states_visited(&self) -> bool {
        let required = PlayerState::Idle.bit()
            | PlayerState::Run.bit()
            | PlayerState::Jump.bit()
            | PlayerState::Fall.bit()
            | PlayerState::Dash.bit();
        (self.visited_states_mask & required) == required
    }
}

struct PlatformerRunResult {
    hashes: Vec<LayeredWorldHash>,
    gameplay_hash: [u8; 32],
    metrics: PlatformerMetrics,
    player_pos: Vec3,
    perf_recorder: SimPerfRecorder,
}

fn fail_cli(message: &str) -> ! {
    eprintln!("platformer_slice error: {message}");
    process::exit(2);
}

fn parse_required_arg<T: std::str::FromStr>(
    args: &mut std::iter::Skip<env::Args>,
    flag: &str,
) -> T {
    let raw = args
        .next()
        .unwrap_or_else(|| fail_cli(&format!("missing value for `{flag}`")));
    raw.parse::<T>()
        .unwrap_or_else(|_| fail_cli(&format!("invalid value `{raw}` for `{flag}`")))
}

fn parse_cli_options() -> CliOptions {
    let mut args = env::args().skip(1);
    let mut explicit_ticks: Option<u64> = None;
    let mut opts = CliOptions {
        total_ticks: DEFAULT_TICKS,
        contract_version: None,
        scenario: None,
        seed: None,
        tick_hz: None,
        entities: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--contract-version" => {
                opts.contract_version = Some(parse_required_arg(&mut args, "--contract-version"));
            }
            "--scenario" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail_cli("missing value for `--scenario`"));
                if raw.trim().is_empty() {
                    fail_cli("`--scenario` must not be empty");
                }
                opts.scenario = Some(raw);
            }
            "--seed" => {
                opts.seed = Some(parse_required_arg(&mut args, "--seed"));
            }
            "--tick-hz" => {
                let parsed: u32 = parse_required_arg(&mut args, "--tick-hz");
                if parsed == 0 {
                    fail_cli("`--tick-hz` must be greater than 0");
                }
                opts.tick_hz = Some(parsed);
            }
            "--entities" => {
                let parsed: usize = parse_required_arg(&mut args, "--entities");
                if parsed == 0 {
                    fail_cli("`--entities` must be greater than 0");
                }
                opts.entities = Some(parsed);
            }
            "--ticks" => {
                explicit_ticks = Some(parse_required_arg(&mut args, "--ticks"));
            }
            _ => {}
        }
    }
    if let Some(version) = opts.contract_version
        && version != 1
    {
        fail_cli(&format!(
            "unsupported `--contract-version` {version} (expected 1)"
        ));
    }
    if let Some(parsed) = explicit_ticks {
        if parsed == 0 {
            fail_cli("`--ticks` must be greater than 0");
        }
        opts.total_ticks = parsed;
    }
    opts
}

fn build_platformer_input_runtime() -> (InputRuntime, PlatformerActions) {
    let actions = PlatformerActions {
        move_left: ActionId::from_name("platformer_left"),
        move_right: ActionId::from_name("platformer_right"),
        jump: ActionId::from_name("platformer_jump"),
        dash: ActionId::from_name("platformer_dash"),
    };
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "platformer_action", 0, false);
    ctx.add_binding(ActionBinding::key(actions.move_left, KeyCode::KeyA));
    ctx.add_binding(ActionBinding::key(actions.move_right, KeyCode::KeyD));
    ctx.add_binding(ActionBinding::key(actions.jump, KeyCode::Space));
    ctx.add_binding(ActionBinding::key(actions.dash, KeyCode::ShiftLeft));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);
    (InputRuntime::new(map, stack), actions)
}

fn spawn_level_geometry(app: &mut unbound_engine::core::EngineApp) -> (Entity, Entity, Entity) {
    let _platform_start = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(1.5, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(3.5, 0.5, 2.0).with_collision_groups(CollisionGroups::environment()),
    ));

    let _platform_mid = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(14.5, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(6.5, 0.5, 2.0).with_collision_groups(CollisionGroups::environment()),
    ));

    let _platform_goal = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(24.5, -0.2, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(3.5, 0.8, 2.0).with_collision_groups(CollisionGroups::environment()),
    ));

    let checkpoint_trigger = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(10.8, 1.0, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(0.8, 1.2, 1.5)
            .with_sensor(true)
            .with_collision_groups(CollisionGroups::sensor(CollisionLayer::PLAYER)),
    ));

    let hazard_trigger = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(15.6, 0.55, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(0.65, 0.55, 1.5)
            .with_sensor(true)
            .with_collision_groups(CollisionGroups::sensor(CollisionLayer::PLAYER)),
    ));

    let goal_trigger = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(22.8, 1.6, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(1.2, 1.5, 1.5)
            .with_sensor(true)
            .with_collision_groups(CollisionGroups::sensor(CollisionLayer::PLAYER)),
    ));

    (checkpoint_trigger, hazard_trigger, goal_trigger)
}

fn compute_gameplay_hash(
    player_pos: Vec3,
    metrics: &PlatformerMetrics,
    fsm: &StateMachine<PlayerState, PlayerEvent, PlayerFsmContext>,
    time_scale: &LayeredTimeScale,
    cooldowns: &CooldownPool,
    timers: &TimerPool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_vec3(player_pos);
    hasher.write_u32(u32::from(metrics.visited_states_mask));
    hasher.write_u64(metrics.fsm_transitions);
    hasher.write_u32(metrics.coyote_jump_count);
    hasher.write_bool(metrics.jump_buffer_observed);
    hasher.write_u32(metrics.buffered_jump_count);
    hasher.write_u32(metrics.dash_count);
    hasher.write_u32(metrics.dash_blocked_by_cooldown);
    hasher.write_u32(metrics.hitstop_ticks);
    hasher.write_u32(metrics.ui_exempt_hitstop_ticks);
    hasher.write_u32(metrics.checkpoint_enters);
    hasher.write_u32(metrics.hazard_enters);
    hasher.write_u32(metrics.goal_enters);
    hasher.write_u32(metrics.respawns);
    hasher.write_u32(metrics.timer_events_fired);
    hasher.write_u32(metrics.cooldowns_recovered);
    hasher.write_bool(metrics.won);
    hasher.write_bytes(&fsm.state_hash());
    hasher.write_bytes(&time_scale.state_hash());
    hasher.write_bytes(&cooldowns.state_hash());
    hasher.write_bytes(&timers.state_hash());
    hasher.finalize()
}

fn run_platformer_slice(seed: u64, total_ticks: u64, tick_hz: u32) -> PlatformerRunResult {
    let fixed_dt = if tick_hz == 60 {
        FIXED_DT
    } else {
        1.0 / (tick_hz as f32)
    };
    let fixed_dt_f64 = f64::from(fixed_dt);

    let mut app = assemble_headless_app(seed);
    let (input_runtime, actions) = build_platformer_input_runtime();
    app.insert_resource(input_runtime);

    let (checkpoint_trigger, hazard_trigger, goal_trigger) = spawn_level_geometry(&mut app);

    let player = app.world_mut().spawn((
        Transform::from_translation(PLAYER_START_POS),
        PreviousTransform(Transform::from_translation(PLAYER_START_POS)),
        RigidBody::kinematic_position(),
        Collider::capsule_y(PLAYER_HALF_HEIGHT, PLAYER_RADIUS)
            .with_collision_groups(CollisionGroups::player()),
        CharacterMotorConfig::platformer(),
        CharacterMotorInput::default(),
        CharacterMotorState::default(),
    ));

    let mut fsm = build_player_fsm();
    let mut fsm_ctx = PlayerFsmContext::default();
    let mut time_scale = LayeredTimeScale::new();
    time_scale.set_exempt_from_global(TimeGroup::Ui, true);

    let mut cooldowns = CooldownPool::new();
    cooldowns
        .register("dash", DASH_COOLDOWN_SECS)
        .expect("register dash cooldown");
    cooldowns
        .register("invuln", INVULN_COOLDOWN_SECS)
        .expect("register invuln cooldown");
    let mut timers = TimerPool::new();
    let mut trigger_cursor = EventReaderCursor::<TriggerEvent>::new();
    let mut keys = KeyHoldState::default();

    let mut respawn_pos = PLAYER_START_POS;
    let mut pending_respawn = false;
    let mut pre_hazard_hop_done = false;
    let mut buffer_jump_queued = false;
    let mut dash_over_hazard_done = false;
    let mut dash_retry_probe_done = false;
    let mut goal_jump_done = false;

    let mut metrics = PlatformerMetrics::new();
    let mut hashes = Vec::with_capacity(total_ticks as usize);
    let mut perf_recorder = SimPerfRecorder::with_capacity(total_ticks as usize);

    for tick in 1..=total_ticks {
        let player_pos = app
            .world()
            .get::<Transform>(player)
            .expect("player transform")
            .translation;
        let (grounded, coyote_rem, jump_buf_rem, vert_vel) = app
            .world()
            .get::<CharacterMotorState>(player)
            .map(|state| {
                (
                    state.kcc.grounded,
                    state.kcc.coyote_ticks_remaining,
                    state.kcc.jump_buffer_ticks_remaining,
                    state.kcc.vertical_velocity,
                )
            })
            .unwrap_or((false, 0, 0, 0.0));

        let in_hitstop = time_scale.is_in_hitstop(TimeGroup::Player);

        let want_right = !metrics.won && !in_hitstop && player_pos.x < 23.0;
        let want_coyote_jump = !in_hitstop
            && !grounded
            && coyote_rem > 0
            && player_pos.x >= 5.0
            && player_pos.x <= 7.0;
        let want_pre_hazard_hop = !in_hitstop
            && metrics.respawns >= 1
            && !pre_hazard_hop_done
            && grounded
            && player_pos.x >= 12.0
            && player_pos.x <= 13.0;
        let want_buffered_jump = !in_hitstop
            && pre_hazard_hop_done
            && !buffer_jump_queued
            && !grounded
            && vert_vel < -2.0
            && player_pos.y <= 1.75
            && player_pos.x >= 12.5
            && player_pos.x <= 19.5;
        let want_goal_jump = !in_hitstop
            && metrics.respawns >= 1
            && !goal_jump_done
            && grounded
            && player_pos.x >= 19.6
            && player_pos.x <= 21.2;

        if want_pre_hazard_hop {
            pre_hazard_hop_done = true;
        }
        if want_buffered_jump {
            buffer_jump_queued = true;
        }
        if want_goal_jump {
            goal_jump_done = true;
        }

        let hold_coyote_jump = !in_hitstop
            && !grounded
            && vert_vel > 0.0
            && !pre_hazard_hop_done
            && player_pos.x >= 5.0
            && player_pos.x <= 9.0;
        let hold_pre_hazard_hop = !in_hitstop
            && pre_hazard_hop_done
            && !buffer_jump_queued
            && (grounded || vert_vel > 0.0)
            && player_pos.x >= 12.0
            && player_pos.x <= 16.5;
        let hold_buffered_jump = !in_hitstop
            && buffer_jump_queued
            && !dash_over_hazard_done
            && (metrics.buffered_jump_count == 0 || vert_vel > 0.0)
            && player_pos.x >= 12.5
            && player_pos.x <= 21.5;
        let hold_goal_jump = !in_hitstop
            && goal_jump_done
            && !metrics.won
            && (grounded || vert_vel > 0.0)
            && player_pos.x >= 19.6
            && player_pos.x <= 22.5;

        let want_jump = want_coyote_jump
            || want_pre_hazard_hop
            || want_buffered_jump
            || want_goal_jump
            || hold_coyote_jump
            || hold_pre_hazard_hop
            || hold_buffered_jump
            || hold_goal_jump;

        let want_dash_over_hazard = !in_hitstop
            && metrics.respawns >= 1
            && metrics.buffered_jump_count >= 1
            && !dash_over_hazard_done
            && !grounded
            && cooldowns.is_ready("dash")
            && player_pos.x >= 14.0
            && player_pos.x <= 21.5;
        if want_dash_over_hazard {
            dash_over_hazard_done = true;
        }

        let want_dash_retry_probe = !in_hitstop
            && dash_over_hazard_done
            && !dash_retry_probe_done
            && !cooldowns.is_ready("dash")
            && fsm.current_state() != PlayerState::Dash;
        if want_dash_retry_probe {
            dash_retry_probe_done = true;
        }

        let want_dash = want_dash_over_hazard || want_dash_retry_probe;

        if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            keys.sync(input, false, want_right, want_jump, want_dash);
        }

        let (move_left, move_right, jump_edge, jump_held, dash_edge) = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| {
                let snap = &input.current_snapshot;
                (
                    snap.is_pressed(actions.move_left),
                    snap.is_pressed(actions.move_right),
                    snap.just_pressed(actions.jump),
                    snap.is_pressed(actions.jump),
                    snap.just_pressed(actions.dash),
                )
            })
            .unwrap_or((false, false, false, false, false));

        let step_report = time_scale
            .tick(fixed_dt_f64)
            .expect("step layered time scale");
        let player_scaled_dt = step_report
            .group_scaled_dt
            .get(&TimeGroup::Player)
            .copied()
            .unwrap_or(fixed_dt_f64);
        let ui_scaled_dt = step_report
            .group_scaled_dt
            .get(&TimeGroup::Ui)
            .copied()
            .unwrap_or(fixed_dt_f64);

        if step_report
            .active_hitstop_groups
            .contains(&TimeGroup::Player)
        {
            metrics.hitstop_ticks = metrics.hitstop_ticks.saturating_add(1);
            if ui_scaled_dt >= fixed_dt_f64 * 0.99 {
                metrics.ui_exempt_hitstop_ticks = metrics.ui_exempt_hitstop_ticks.saturating_add(1);
            }
        }

        let mut respawn_motor_cfg: Option<CharacterMotorConfig> = None;
        if pending_respawn && step_report.global_hitstop_completed {
            pending_respawn = false;
            metrics.respawns = metrics.respawns.saturating_add(1);
            fsm_ctx.respawn_count = fsm_ctx.respawn_count.saturating_add(1);
            if let Ok(mut tr) = app.world_mut().get_mut::<Transform>(player) {
                tr.translation = respawn_pos;
            }
            if let Ok(mut prev) = app.world_mut().get_mut::<PreviousTransform>(player) {
                prev.0.translation = respawn_pos;
            }
            if let Ok(mut motor_state) = app.world_mut().get_mut::<CharacterMotorState>(player) {
                motor_state.horizontal_velocity = Vec3::ZERO;
                motor_state.kcc.vertical_velocity = 0.0;
                motor_state.kcc.grounded = false;
                motor_state.kcc.coyote_ticks_remaining = 0;
                motor_state.kcc.jump_buffer_ticks_remaining = 0;
            }
            app.dirty_mut().mark(DirtyDomain::Transform, player);
            respawn_motor_cfg = app
                .world_mut()
                .remove_one::<CharacterMotorConfig>(player)
                .ok();
            let _ = fsm.trigger(PlayerEvent::Respawn, &mut fsm_ctx);
            let _ = timers
                .schedule_once(0.10, "respawn_recovery")
                .expect("schedule respawn recovery timer");
        }

        let ready_cooldowns = cooldowns
            .tick(player_scaled_dt)
            .expect("tick cooldown pool");
        metrics.cooldowns_recovered = metrics
            .cooldowns_recovered
            .saturating_add(ready_cooldowns.len() as u32);

        let timer_events = timers.tick(player_scaled_dt).expect("tick timer pool");
        for ev in &timer_events {
            metrics.timer_events_fired = metrics.timer_events_fired.saturating_add(1);
            if ev.tag == "dash_end" && fsm.current_state() == PlayerState::Dash {
                let _ = fsm.trigger(PlayerEvent::DashEnd, &mut fsm_ctx);
            }
        }
        timers.prune_finished();
        fsm.tick(player_scaled_dt).expect("tick player fsm");

        if dash_edge && !in_hitstop {
            fsm_ctx.dash_ready = cooldowns.is_ready("dash");
            match fsm.trigger(PlayerEvent::Dash, &mut fsm_ctx) {
                TransitionOutcome::Transitioned(_) => {
                    let used = cooldowns.try_use("dash").expect("use dash cooldown");
                    assert!(used, "dash cooldown must be ready when guard passed");
                    let _ = timers
                        .schedule_once(DASH_DURATION_SECS, "dash_end")
                        .expect("schedule dash_end timer");
                }
                TransitionOutcome::BlockedByGuard { .. } => {
                    metrics.dash_blocked_by_cooldown =
                        metrics.dash_blocked_by_cooldown.saturating_add(1);
                }
                TransitionOutcome::NoTransition { .. } => {}
            }
        }

        let was_coyote_air = !grounded && coyote_rem > 0;
        let was_buffered_before_step = !grounded && jump_buf_rem > 0;

        let move_x = if in_hitstop {
            0.0
        } else if fsm.current_state() == PlayerState::Dash {
            1.0
        } else {
            let right_val = if move_right { 1.0 } else { 0.0 };
            let left_val = if move_left { 1.0 } else { 0.0 };
            right_val - left_val
        };

        if in_hitstop {
            if let Ok(mut motor_state) = app.world_mut().get_mut::<CharacterMotorState>(player) {
                motor_state.horizontal_velocity = Vec3::ZERO;
                motor_state.kcc.vertical_velocity = 0.0;
            }
            if let Ok(mut motor_in) = app.world_mut().get_mut::<CharacterMotorInput>(player) {
                *motor_in = CharacterMotorInput::default();
            }
        } else {
            if fsm.current_state() == PlayerState::Dash
                && let Ok(mut motor_state) = app.world_mut().get_mut::<CharacterMotorState>(player)
            {
                motor_state.horizontal_velocity = Vec3::new(DASH_SPEED, 0.0, 0.0);
                motor_state.kcc.vertical_velocity = 0.0;
            }
            if let Ok(mut motor_in) = app.world_mut().get_mut::<CharacterMotorInput>(player) {
                motor_in.move_direction = Vec3::new(move_x, 0.0, 0.0);
                motor_in.jump_pressed = jump_edge;
                motor_in.jump_held = jump_held;
            }
        }

        let frozen_pos = player_pos;
        let step_start = Instant::now();
        app.step_fixed_ticks(1);
        perf_recorder.record_sample_us(step_start.elapsed().as_micros() as u64);
        if let Some(cfg) = respawn_motor_cfg {
            app.world_mut()
                .insert_one(player, cfg)
                .expect("restore player motor config after respawn");
        }

        if in_hitstop {
            if let Ok(mut tr) = app.world_mut().get_mut::<Transform>(player) {
                tr.translation = frozen_pos;
            }
            if let Ok(mut motor_state) = app.world_mut().get_mut::<CharacterMotorState>(player) {
                motor_state.horizontal_velocity = Vec3::ZERO;
                motor_state.kcc.vertical_velocity = 0.0;
            }
            app.dirty_mut().mark(DirtyDomain::Transform, player);
        }

        let (post_grounded, post_vert_vel, post_jump_buf, post_horiz_speed) = app
            .world()
            .get::<CharacterMotorState>(player)
            .map(|state| {
                (
                    state.kcc.grounded,
                    state.kcc.vertical_velocity,
                    state.kcc.jump_buffer_ticks_remaining,
                    state.horizontal_velocity.length(),
                )
            })
            .unwrap_or((false, 0.0, 0, 0.0));

        if post_jump_buf > 0 && !post_grounded {
            metrics.jump_buffer_observed = true;
        }
        if was_coyote_air && jump_edge && post_vert_vel > 5.0 {
            metrics.coyote_jump_count = metrics.coyote_jump_count.saturating_add(1);
        }
        if was_buffered_before_step && post_vert_vel > 5.0 {
            metrics.buffered_jump_count = metrics.buffered_jump_count.saturating_add(1);
        }

        let trigger_events: Vec<TriggerEvent> = trigger_cursor
            .read_from_registry(app.events())
            .copied()
            .collect();
        for ev in trigger_events {
            if ev.other_entity != player || ev.phase != TriggerPhase::Enter {
                continue;
            }
            if ev.trigger_entity == checkpoint_trigger {
                metrics.checkpoint_enters = metrics.checkpoint_enters.saturating_add(1);
                respawn_pos = Vec3::new(10.8, 0.87, 0.0);
            } else if ev.trigger_entity == hazard_trigger && cooldowns.is_ready("invuln") {
                metrics.hazard_enters = metrics.hazard_enters.saturating_add(1);
                let _ = cooldowns.try_use("invuln").expect("use invuln cooldown");
                time_scale.trigger_global_hitstop(
                    HitstopRequest::new(HITSTOP_DURATION_SECS, 0.0, HitstopDecay::Linear)
                        .expect("valid hitstop request"),
                );
                pending_respawn = true;
            } else if ev.trigger_entity == goal_trigger {
                metrics.goal_enters = metrics.goal_enters.saturating_add(1);
                metrics.won = true;
            }
        }

        if !in_hitstop && fsm.current_state() != PlayerState::Dash {
            if !post_grounded && post_vert_vel > 0.5 {
                let _ = fsm.trigger(PlayerEvent::Jump, &mut fsm_ctx);
            } else if !post_grounded && post_vert_vel <= 0.5 {
                let _ = fsm.trigger(PlayerEvent::StartFall, &mut fsm_ctx);
            } else if post_grounded {
                if matches!(fsm.current_state(), PlayerState::Jump | PlayerState::Fall) {
                    let _ = fsm.trigger(PlayerEvent::Land, &mut fsm_ctx);
                }
                if post_horiz_speed > 0.2 {
                    let _ = fsm.trigger(PlayerEvent::StartRun, &mut fsm_ctx);
                } else {
                    let _ = fsm.trigger(PlayerEvent::StopRun, &mut fsm_ctx);
                }
            }
        }

        metrics.visited_states_mask |= fsm.current_state().bit();
        metrics.fsm_transitions = fsm.transition_count();
        metrics.dash_count = fsm_ctx.dash_count;

        let layered = compute_layered_world_hash(&app);
        assert!(
            layered.verify_world_hash(),
            "platformer_slice LayeredWorldHash self-check failed at tick {tick}"
        );
        hashes.push(layered);
    }

    let final_pos = app
        .world()
        .get::<Transform>(player)
        .expect("final player transform")
        .translation;
    let gameplay_hash =
        compute_gameplay_hash(final_pos, &metrics, &fsm, &time_scale, &cooldowns, &timers);

    PlatformerRunResult {
        hashes,
        gameplay_hash,
        metrics,
        player_pos: final_pos,
        perf_recorder,
    }
}

fn format_hash_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

struct ContractV1Report<'a> {
    seed: u64,
    survived_ticks: u64,
    total_ticks: u64,
    won: bool,
    assertion_failed: Option<&'a str>,
    final_layered: &'a LayeredWorldHash,
    percentiles: PerfPercentiles,
    wall_elapsed_us: u64,
}

fn format_contract_v1_json(report: &ContractV1Report<'_>) -> String {
    let assertion_json = match report.assertion_failed {
        Some(msg) => format!("\"{}\"", json_escape(msg)),
        None => String::from("null"),
    };
    format!(
        "{{\"contract_version\":1,\"seed\":{},\"survived_ticks\":{},\"total_ticks\":{},\"won\":{},\"assertion_failed\":{},\"final_layered_hash\":{{\"ecs\":\"{}\",\"physics\":\"{}\",\"nav\":\"{}\",\"input\":\"{}\",\"rng_clock\":\"{}\",\"animation\":\"{}\"}},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"max_us\":{},\"wall_elapsed_us\":{}}}",
        report.seed,
        report.survived_ticks,
        report.total_ticks,
        report.won,
        assertion_json,
        hash_to_hex(&report.final_layered.ecs_hash),
        hash_to_hex(&report.final_layered.physics_hash),
        hash_to_hex(&report.final_layered.nav_hash),
        hash_to_hex(&report.final_layered.input_hash),
        hash_to_hex(&report.final_layered.rng_clock_hash),
        hash_to_hex(&report.final_layered.animation_hash),
        report.percentiles.p50_us,
        report.percentiles.p95_us,
        report.percentiles.p99_us,
        report.percentiles.max_us,
        report.wall_elapsed_us,
    )
}

fn run_contract_v1_mode(opts: &CliOptions) {
    let seed = opts.seed.unwrap_or(PLATFORMER_SEED);
    let total_ticks = opts.total_ticks;
    let tick_hz = opts.tick_hz.unwrap_or(60);
    let _entities = opts.entities.unwrap_or(1);
    let _scenario = opts.scenario.as_deref().unwrap_or("platformer_slice");

    let wall_start = Instant::now();
    let run = run_platformer_slice(seed, total_ticks, tick_hz);
    let wall_elapsed_us = u64::try_from(wall_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let survived_ticks = run.hashes.len() as u64;
    let final_layered = *run.hashes.last().expect("non-empty platformer hash list");
    let percentiles = run.perf_recorder.percentiles();

    let assertion_failed = if !run.player_pos.x.is_finite()
        || !run.player_pos.y.is_finite()
        || !run.player_pos.z.is_finite()
    {
        Some(String::from("player position became non-finite"))
    } else if !final_layered.verify_world_hash() {
        Some(String::from("final layered world hash verification failed"))
    } else {
        None
    };
    let won = assertion_failed.is_none() && (total_ticks < DEFAULT_TICKS || run.metrics.won);

    let report = ContractV1Report {
        seed,
        survived_ticks,
        total_ticks,
        won,
        assertion_failed: assertion_failed.as_deref(),
        final_layered: &final_layered,
        percentiles,
        wall_elapsed_us,
    };
    println!("{}", format_contract_v1_json(&report));
}

fn main() {
    let opts = parse_cli_options();
    if opts.contract_version.is_some() {
        run_contract_v1_mode(&opts);
        return;
    }

    let seed = opts.seed.unwrap_or(PLATFORMER_SEED);
    let total_ticks = opts.total_ticks;
    let tick_hz = opts.tick_hz.unwrap_or(60);

    let run_a = run_platformer_slice(seed, total_ticks, tick_hz);
    let run_b = run_platformer_slice(seed, total_ticks, tick_hz);

    assert_eq!(run_a.hashes.len(), total_ticks as usize);
    assert_eq!(run_b.hashes.len(), total_ticks as usize);
    for (idx, (ha, hb)) in run_a.hashes.iter().zip(run_b.hashes.iter()).enumerate() {
        assert_eq!(
            ha,
            hb,
            "platformer_slice LayeredWorldHash diverged at tick {}",
            idx + 1
        );
    }
    assert_eq!(
        run_a.gameplay_hash, run_b.gameplay_hash,
        "platformer_slice gameplay state hash diverged across dual runs"
    );

    if total_ticks >= DEFAULT_TICKS {
        let m = &run_a.metrics;
        let diag = format!(
            "pos=({:.2},{:.2},{:.2}) mask=0b{:05b} coyote={} buf=({},{}) dash=({},{}) hs=({},{}) trig=({},{},{}) resp={} timers={} cd_rec={} won={}",
            run_a.player_pos.x,
            run_a.player_pos.y,
            run_a.player_pos.z,
            m.visited_states_mask,
            m.coyote_jump_count,
            m.jump_buffer_observed,
            m.buffered_jump_count,
            m.dash_count,
            m.dash_blocked_by_cooldown,
            m.hitstop_ticks,
            m.ui_exempt_hitstop_ticks,
            m.checkpoint_enters,
            m.hazard_enters,
            m.goal_enters,
            m.respawns,
            m.timer_events_fired,
            m.cooldowns_recovered,
            m.won,
        );
        assert!(
            m.all_fsm_states_visited(),
            "expected all 5 FSM states (Idle/Run/Jump/Fall/Dash): {diag}"
        );
        assert!(
            m.coyote_jump_count >= 1,
            "expected at least 1 coyote-time jump in platformer_slice: {diag}"
        );
        assert!(
            m.jump_buffer_observed && m.buffered_jump_count >= 1,
            "expected jump input buffer to trigger landing jump: {diag}"
        );
        assert!(
            m.dash_count >= 1 && m.dash_blocked_by_cooldown >= 1,
            "expected dash + cooldown guard rejection: {diag}"
        );
        assert!(
            m.hitstop_ticks >= 4 && m.ui_exempt_hitstop_ticks >= 4,
            "expected hitstop freeze with UI exemption: {diag}"
        );
        assert!(
            m.checkpoint_enters >= 1 && m.hazard_enters >= 1 && m.goal_enters >= 1,
            "expected checkpoint/hazard/goal trigger volumes to fire: {diag}"
        );
        assert!(
            m.respawns >= 1 && m.timer_events_fired >= 2 && m.cooldowns_recovered >= 1,
            "expected respawn, timer events, and cooldown recovery: {diag}"
        );
        assert!(
            m.won,
            "expected player to reach goal trigger volume: {diag}"
        );
    }

    let final_hash = run_a.hashes.last().expect("final platformer hash");
    let perf = run_a.perf_recorder.percentiles();
    println!(
        "platformer_slice OK | seed={} | ticks={} | pos=({:.2},{:.2},{:.2}) | fsm_tx={} | coyote={} | buf_jump={} | dash={} | hitstop={} | triggers=({}/{}/{}) | respawns={} | p50_p95={}us/{}us | world_hash={}.. | gameplay_hash={}..",
        seed,
        total_ticks,
        run_a.player_pos.x,
        run_a.player_pos.y,
        run_a.player_pos.z,
        run_a.metrics.fsm_transitions,
        run_a.metrics.coyote_jump_count,
        run_a.metrics.buffered_jump_count,
        run_a.metrics.dash_count,
        run_a.metrics.hitstop_ticks,
        run_a.metrics.checkpoint_enters,
        run_a.metrics.hazard_enters,
        run_a.metrics.goal_enters,
        run_a.metrics.respawns,
        perf.p50_us,
        perf.p95_us,
        format_hash_prefix(&final_hash.world_hash),
        format_hash_prefix(&run_a.gameplay_hash),
    );
}
