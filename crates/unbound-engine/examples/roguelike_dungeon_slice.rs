use std::env;
use std::process;

use unbound_engine::core::{
    Blake3Hasher, DeterministicRng, Entity, FsmEvent, FsmState, GameplayTag, GameplayTagSet,
    LayeredWorldHash, ModifierOp, PreviousTransform, StatId, StatModifier, StatSet, StateMachine,
    Transform, TransitionOutcome, Vec2, Vec3, hash_to_hex,
};
use unbound_engine::nav::{DEFAULT_WALKABLE_COST, FlowFieldGrid, GridCoord, IMPASSABLE_CELL};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};

const DEFAULT_SEED: u64 = 0xD006_E011_2026_0228;
const DEFAULT_MAX_TURNS: u32 = 48;
const GRID_WIDTH: u32 = 24;
const GRID_HEIGHT: u32 = 24;
const TARGET_ROOM_COUNT: usize = 5;
const HAZARD_TILE_COST: u8 = 4;
const CHECKPOINT_INTERVAL_TURNS: u32 = 4;
const FIXED_DT_SECS: f64 = 1.0 / 60.0;

#[derive(Debug, Clone, Copy)]
struct CliConfig {
    seed: u64,
    max_turns: u32,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_SEED,
            max_turns: DEFAULT_MAX_TURNS,
        }
    }
}

fn fail_cli(message: &str) -> ! {
    eprintln!("roguelike_dungeon_slice error: {message}");
    process::exit(2);
}

fn parse_cli() -> CliConfig {
    let mut cfg = CliConfig::default();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--seed" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail_cli("missing value for `--seed`"));
                cfg.seed = raw
                    .parse::<u64>()
                    .unwrap_or_else(|_| fail_cli(&format!("invalid value `{raw}` for `--seed`")));
            }
            "--turns" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail_cli("missing value for `--turns`"));
                let parsed = raw
                    .parse::<u32>()
                    .unwrap_or_else(|_| fail_cli(&format!("invalid value `{raw}` for `--turns`")));
                if parsed == 0 {
                    fail_cli("`--turns` must be greater than 0");
                }
                cfg.max_turns = parsed;
            }
            _ => {}
        }
    }
    cfg
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TurnPhase {
    HeroAction,
    CombatResolve,
    EnemyAction,
    StatusTick,
    FloorCleared,
    HeroDefeated,
}

impl TurnPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::HeroAction => "HeroAction",
            Self::CombatResolve => "CombatResolve",
            Self::EnemyAction => "EnemyAction",
            Self::StatusTick => "StatusTick",
            Self::FloorCleared => "FloorCleared",
            Self::HeroDefeated => "HeroDefeated",
        }
    }

    const fn is_terminal(self) -> bool {
        matches!(self, Self::FloorCleared | Self::HeroDefeated)
    }
}

impl FsmState for TurnPhase {
    fn state_code(self) -> u64 {
        match self {
            Self::HeroAction => 1,
            Self::CombatResolve => 2,
            Self::EnemyAction => 3,
            Self::StatusTick => 4,
            Self::FloorCleared => 5,
            Self::HeroDefeated => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TurnEvent {
    HeroActed,
    CombatResolved,
    EnemiesActed,
    TickFinished,
    ReachedExit,
    Defeated,
}

impl FsmEvent for TurnEvent {
    fn event_code(self) -> u64 {
        match self {
            Self::HeroActed => 1,
            Self::CombatResolved => 2,
            Self::EnemiesActed => 3,
            Self::TickFinished => 4,
            Self::ReachedExit => 5,
            Self::Defeated => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TurnContext {
    hero_alive: bool,
    at_exit: bool,
    turns_completed: u32,
    phase_entries: u64,
}

fn guard_hero_at_exit(_from: TurnPhase, _event: TurnEvent, ctx: &TurnContext) -> bool {
    ctx.hero_alive && ctx.at_exit
}

fn guard_hero_defeated(_from: TurnPhase, _event: TurnEvent, ctx: &TurnContext) -> bool {
    !ctx.hero_alive
}

fn on_enter_phase(state: TurnPhase, ctx: &mut TurnContext) {
    ctx.phase_entries = ctx.phase_entries.saturating_add(1);
    if state == TurnPhase::HeroAction {
        ctx.turns_completed = ctx.turns_completed.saturating_add(1);
    }
}

fn build_turn_fsm() -> StateMachine<TurnPhase, TurnEvent, TurnContext> {
    let mut fsm = StateMachine::new(TurnPhase::HeroAction);
    fsm.add_transition(
        TurnPhase::HeroAction,
        TurnEvent::HeroActed,
        TurnPhase::CombatResolve,
    )
    .expect("register HeroAction -> CombatResolve");
    fsm.add_guarded_transition(
        TurnPhase::CombatResolve,
        TurnEvent::ReachedExit,
        TurnPhase::FloorCleared,
        guard_hero_at_exit,
    )
    .expect("register CombatResolve -> FloorCleared");
    fsm.add_transition(
        TurnPhase::CombatResolve,
        TurnEvent::CombatResolved,
        TurnPhase::EnemyAction,
    )
    .expect("register CombatResolve -> EnemyAction");
    fsm.add_guarded_transition(
        TurnPhase::EnemyAction,
        TurnEvent::Defeated,
        TurnPhase::HeroDefeated,
        guard_hero_defeated,
    )
    .expect("register EnemyAction -> HeroDefeated");
    fsm.add_transition(
        TurnPhase::EnemyAction,
        TurnEvent::EnemiesActed,
        TurnPhase::StatusTick,
    )
    .expect("register EnemyAction -> StatusTick");
    fsm.add_transition(
        TurnPhase::StatusTick,
        TurnEvent::TickFinished,
        TurnPhase::HeroAction,
    )
    .expect("register StatusTick -> HeroAction");

    fsm.on_enter(TurnPhase::HeroAction, on_enter_phase);
    fsm.on_enter(TurnPhase::CombatResolve, on_enter_phase);
    fsm.on_enter(TurnPhase::EnemyAction, on_enter_phase);
    fsm.on_enter(TurnPhase::StatusTick, on_enter_phase);
    fsm.on_enter(TurnPhase::FloorCleared, on_enter_phase);
    fsm.on_enter(TurnPhase::HeroDefeated, on_enter_phase);
    fsm
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RoomRect {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl RoomRect {
    const fn center(self) -> GridCoord {
        GridCoord::new(self.x + self.w / 2, self.y + self.h / 2)
    }

    const fn overlaps_with_padding(self, other: Self, pad: u32) -> bool {
        let ax0 = self.x.saturating_sub(pad);
        let ay0 = self.y.saturating_sub(pad);
        let ax1 = self.x + self.w + pad;
        let ay1 = self.y + self.h + pad;
        let bx0 = other.x;
        let by0 = other.y;
        let bx1 = other.x + other.w;
        let by1 = other.y + other.h;
        ax0 < bx1 && ax1 > bx0 && ay0 < by1 && ay1 > by0
    }
}

struct DungeonLayout {
    grid: FlowFieldGrid,
    rooms: Vec<RoomRect>,
    spawn_coord: GridCoord,
    shrine_coord: GridCoord,
    exit_coord: GridCoord,
    hazard_coords: Vec<GridCoord>,
    walkable_cells: u32,
}

fn carve_room(grid: &mut FlowFieldGrid, room: RoomRect) {
    for y in room.y..(room.y + room.h) {
        for x in room.x..(room.x + room.w) {
            let _ = grid.set_blocked(GridCoord::new(x, y), false);
        }
    }
}

fn carve_corridor(grid: &mut FlowFieldGrid, from: GridCoord, to: GridCoord) -> GridCoord {
    let mut x = from.x;
    let mut y = from.y;
    while x != to.x {
        let _ = grid.set_blocked(GridCoord::new(x, y), false);
        if x < to.x {
            x += 1;
        } else {
            x -= 1;
        }
    }
    let elbow = GridCoord::new(x, y);
    while y != to.y {
        let _ = grid.set_blocked(GridCoord::new(x, y), false);
        if y < to.y {
            y += 1;
        } else {
            y -= 1;
        }
    }
    let _ = grid.set_blocked(to, false);
    elbow
}

fn generate_dungeon(rng: &mut DeterministicRng) -> DungeonLayout {
    let mut grid = FlowFieldGrid::new(GRID_WIDTH, GRID_HEIGHT, Vec2::ZERO, 1.0)
        .expect("valid dungeon flow field grid");
    grid.fill_rect_blocked(
        GridCoord::new(0, 0),
        GridCoord::new(GRID_WIDTH - 1, GRID_HEIGHT - 1),
        true,
    );

    let mut rooms: Vec<RoomRect> = Vec::with_capacity(TARGET_ROOM_COUNT);
    for _ in 0..80 {
        if rooms.len() >= TARGET_ROOM_COUNT {
            break;
        }
        let w = 4 + (rng.next_usize(3) as u32);
        let h = 4 + (rng.next_usize(3) as u32);
        let max_x = GRID_WIDTH - w - 1;
        let max_y = GRID_HEIGHT - h - 1;
        let x = 1 + (rng.next_usize(max_x as usize) as u32);
        let y = 1 + (rng.next_usize(max_y as usize) as u32);
        let candidate = RoomRect { x, y, w, h };
        if rooms
            .iter()
            .all(|existing| !existing.overlaps_with_padding(candidate, 1))
        {
            carve_room(&mut grid, candidate);
            rooms.push(candidate);
        }
    }

    if rooms.len() < 4 {
        let fallback_rooms = [
            RoomRect {
                x: 2,
                y: 2,
                w: 4,
                h: 4,
            },
            RoomRect {
                x: 9,
                y: 3,
                w: 4,
                h: 4,
            },
            RoomRect {
                x: 16,
                y: 9,
                w: 5,
                h: 4,
            },
            RoomRect {
                x: 10,
                y: 16,
                w: 5,
                h: 5,
            },
        ];
        for room in fallback_rooms {
            if rooms.len() >= 4 {
                break;
            }
            carve_room(&mut grid, room);
            rooms.push(room);
        }
    }

    rooms.sort_by_key(|room| (room.x + room.y, room.x, room.y));

    let mut hazard_coords = Vec::new();
    for pair in rooms.windows(2) {
        let elbow = carve_corridor(&mut grid, pair[0].center(), pair[1].center());
        if elbow != pair[0].center() && elbow != pair[1].center() {
            let _ = grid.set_cost(elbow, HAZARD_TILE_COST);
            hazard_coords.push(elbow);
        }
    }
    hazard_coords.sort_unstable();
    hazard_coords.dedup();

    let spawn_coord = rooms[0].center();
    let shrine_coord = rooms[1].center();
    let exit_coord = rooms[rooms.len() - 1].center();

    let _ = grid.set_cost(spawn_coord, DEFAULT_WALKABLE_COST);
    let _ = grid.set_cost(shrine_coord, DEFAULT_WALKABLE_COST);
    let _ = grid.set_cost(exit_coord, DEFAULT_WALKABLE_COST);
    grid.set_goals(&[exit_coord]);
    grid.rebuild();
    assert!(
        grid.is_reachable(spawn_coord),
        "generated dungeon must connect spawn to exit"
    );

    let mut walkable_cells = 0_u32;
    for y in 0..GRID_HEIGHT {
        for x in 0..GRID_WIDTH {
            let coord = GridCoord::new(x, y);
            if grid.cost(coord) != Some(IMPASSABLE_CELL) {
                walkable_cells = walkable_cells.saturating_add(1);
            }
        }
    }

    DungeonLayout {
        grid,
        rooms,
        spawn_coord,
        shrine_coord,
        exit_coord,
        hazard_coords,
        walkable_cells,
    }
}

struct CombatStatIds {
    attack: StatId,
    defense: StatId,
    crit_chance: StatId,
}

impl CombatStatIds {
    fn new() -> Self {
        Self {
            attack: StatId::new("attack").expect("valid attack stat id"),
            defense: StatId::new("defense").expect("valid defense stat id"),
            crit_chance: StatId::new("crit_chance").expect("valid crit_chance stat id"),
        }
    }
}

struct CombatTags {
    hero_faction: GameplayTag,
    shrine_blessing: GameplayTag,
    battle_cry: GameplayTag,
    guard_stance: GameplayTag,
    cc_prefix: GameplayTag,
    cc_burn: GameplayTag,
    expose_prefix: GameplayTag,
    expose_vulnerable: GameplayTag,
}

impl CombatTags {
    fn new() -> Self {
        Self {
            hero_faction: GameplayTag::new("faction.hero").expect("valid tag"),
            shrine_blessing: GameplayTag::new("buff.shrine.blessing").expect("valid tag"),
            battle_cry: GameplayTag::new("buff.combat.battle_cry").expect("valid tag"),
            guard_stance: GameplayTag::new("status.stance.guard").expect("valid tag"),
            cc_prefix: GameplayTag::new("status.cc").expect("valid tag"),
            cc_burn: GameplayTag::new("status.cc.burn").expect("valid tag"),
            expose_prefix: GameplayTag::new("status.expose").expect("valid tag"),
            expose_vulnerable: GameplayTag::new("status.expose.vulnerable").expect("valid tag"),
        }
    }
}

struct Combatant {
    id: u64,
    entity: Entity,
    coord: GridCoord,
    hp: i32,
    max_hp: i32,
    stats: StatSet,
    tags: GameplayTagSet,
}

impl Combatant {
    fn is_alive(&self) -> bool {
        self.hp > 0
    }

    fn attack_value(&self, ids: &CombatStatIds) -> f64 {
        self.stats.get_value(&ids.attack).unwrap_or(1.0)
    }

    fn defense_value(&self, ids: &CombatStatIds) -> f64 {
        self.stats.get_value(&ids.defense).unwrap_or(0.0)
    }

    fn crit_chance(&self, ids: &CombatStatIds) -> f32 {
        self.stats
            .get_value(&ids.crit_chance)
            .unwrap_or(0.0)
            .clamp(0.0, 1.0) as f32
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SliceSummary {
    seed: u64,
    rooms: usize,
    walkable_cells: u32,
    hazard_cells: usize,
    turns_executed: u32,
    fixed_ticks: u64,
    fsm_transitions: u64,
    hero_hits: u32,
    hero_crits: u32,
    enemy_hits: u32,
    enemies_slain: u32,
    shrine_claimed: bool,
    modifiers_applied: u32,
    modifiers_expired: u32,
    cc_dispelled: u32,
    hero_final_hp: i32,
    hero_final_coord: GridCoord,
    exit_coord: GridCoord,
    final_phase: TurnPhase,
}

struct SliceRunResult {
    summary: SliceSummary,
    checkpoint_hashes: Vec<(u32, LayeredWorldHash, [u8; 32])>,
    final_layered_hash: LayeredWorldHash,
    final_domain_hash: [u8; 32],
}

fn chebyshev_distance(a: GridCoord, b: GridCoord) -> u32 {
    a.x.abs_diff(b.x).max(a.y.abs_diff(b.y))
}

fn manhattan_distance(a: GridCoord, b: GridCoord) -> u32 {
    a.x.abs_diff(b.x) + a.y.abs_diff(b.y)
}

fn coord_to_world_vec3(grid: &FlowFieldGrid, coord: GridCoord) -> Vec3 {
    let center = grid
        .grid_to_world_center(coord)
        .unwrap_or_else(|| Vec2::new(coord.x as f32 + 0.5, coord.y as f32 + 0.5));
    Vec3::new(center.x, 0.5, center.y)
}

fn step_along_flow(
    grid: &FlowFieldGrid,
    from: GridCoord,
    occupied: &[GridCoord],
) -> Option<GridCoord> {
    let dir = grid.flow_dir(from)?;
    if dir.is_zero() {
        return None;
    }
    let nx = from.x as i64 + i64::from(dir.dx);
    let ny = from.y as i64 + i64::from(dir.dy);
    if nx < 0 || ny < 0 {
        return None;
    }
    let next = GridCoord::new(nx as u32, ny as u32);
    if !grid.is_walkable(next) || occupied.contains(&next) {
        return None;
    }
    Some(next)
}

fn compute_damage(
    attacker: &Combatant,
    defender: &Combatant,
    ids: &CombatStatIds,
    tags: &CombatTags,
    rng: &mut DeterministicRng,
) -> (i32, bool) {
    let atk = attacker.attack_value(ids);
    let def = defender.defense_value(ids);
    let is_crit = rng.chance(attacker.crit_chance(ids));
    let crit_mult = if is_crit { 1.5 } else { 1.0 };
    let vuln_mult = if defender.tags.has_tag_or_child(&tags.expose_prefix) {
        1.25
    } else {
        1.0
    };
    let raw = ((atk * crit_mult) - (def * 0.6)).max(2.0) * vuln_mult;
    (raw.round() as i32, is_crit)
}

fn hash_combatant(hasher: &mut Blake3Hasher, unit: &Combatant) {
    hasher.write_u64(unit.id);
    hasher.write_u32(unit.coord.x);
    hasher.write_u32(unit.coord.y);
    hasher.write_i32(unit.hp);
    hasher.write_i32(unit.max_hp);
    hasher.write_bytes(&unit.stats.state_hash());
    hasher.write_bytes(&unit.tags.state_hash());
}

fn compute_domain_state_hash(
    grid: &FlowFieldGrid,
    fsm: &StateMachine<TurnPhase, TurnEvent, TurnContext>,
    hero: &Combatant,
    enemies: &[Combatant],
    summary: &SliceSummary,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(summary.seed);
    hasher.write_u32(summary.turns_executed);
    hasher.write_u64(summary.fixed_ticks);
    hasher.write_u32(summary.hero_hits);
    hasher.write_u32(summary.hero_crits);
    hasher.write_u32(summary.enemy_hits);
    hasher.write_u32(summary.enemies_slain);
    hasher.write_bool(summary.shrine_claimed);
    hasher.write_u32(summary.modifiers_applied);
    hasher.write_u32(summary.modifiers_expired);
    hasher.write_u32(summary.cc_dispelled);
    hasher.write_bytes(&grid.deterministic_hash());
    hasher.write_bytes(&fsm.state_hash());
    hash_combatant(&mut hasher, hero);
    hasher.write_u64(enemies.len() as u64);
    for enemy in enemies {
        hash_combatant(&mut hasher, enemy);
    }
    hasher.finalize()
}

fn run_roguelike_slice(seed: u64, max_turns: u32) -> SliceRunResult {
    let mut app = assemble_headless_app(seed);
    let stat_ids = CombatStatIds::new();
    let tags = CombatTags::new();

    let (mut layout_rng, mut combat_rng) = {
        let root_rng = app
            .resources()
            .get::<DeterministicRng>()
            .expect("DeterministicRng registered by assemble_headless_app");
        (root_rng.fork_stream(0x1001), root_rng.fork_stream(0x2002))
    };

    let layout = generate_dungeon(&mut layout_rng);
    let room_count = layout.rooms.len();
    let walkable_cells = layout.walkable_cells;
    let hazard_coords = layout.hazard_coords;
    let spawn_coord = layout.spawn_coord;
    let shrine_coord = layout.shrine_coord;
    let exit_coord = layout.exit_coord;
    let rooms = layout.rooms;

    let hero_world_pos = coord_to_world_vec3(&layout.grid, spawn_coord);
    let hero_entity = app.world_mut().spawn((
        Transform::from_translation(hero_world_pos),
        PreviousTransform(Transform::from_translation(hero_world_pos)),
    ));

    let mut hero_stats = StatSet::new();
    hero_stats
        .set_base(stat_ids.attack.clone(), 16.0)
        .expect("set hero attack");
    hero_stats
        .set_base(stat_ids.defense.clone(), 7.0)
        .expect("set hero defense");
    hero_stats
        .set_base(stat_ids.crit_chance.clone(), 0.25)
        .expect("set hero crit");
    let mut hero_tags = GameplayTagSet::new();
    hero_tags.insert(tags.hero_faction.clone());

    let mut hero = Combatant {
        id: 1,
        entity: hero_entity,
        coord: spawn_coord,
        hp: 100,
        max_hp: 100,
        stats: hero_stats,
        tags: hero_tags,
    };

    let enemy_specs: [(&str, i32, f64, f64, f64); 3] = [
        ("faction.enemy.skeleton", 36, 10.0, 4.0, 0.10),
        ("faction.enemy.imp", 32, 12.0, 3.0, 0.20),
        ("faction.enemy.warden", 48, 13.0, 6.0, 0.15),
    ];

    let mut enemies = Vec::with_capacity(enemy_specs.len());
    for (idx, &(tag_name, hp, atk, def, crit)) in enemy_specs.iter().enumerate() {
        let room_idx = (idx + 1).min(rooms.len() - 1);
        let mut coord = rooms[room_idx].center();
        if coord == spawn_coord || coord == shrine_coord || coord == exit_coord {
            let shifted = GridCoord::new(coord.x.saturating_add(1), coord.y);
            if layout.grid.is_walkable(shifted) {
                coord = shifted;
            }
        }
        let world_pos = coord_to_world_vec3(&layout.grid, coord);
        let entity = app.world_mut().spawn((
            Transform::from_translation(world_pos),
            PreviousTransform(Transform::from_translation(world_pos)),
        ));

        let mut stats = StatSet::new();
        stats
            .set_base(stat_ids.attack.clone(), atk)
            .expect("set enemy attack");
        stats
            .set_base(stat_ids.defense.clone(), def)
            .expect("set enemy defense");
        stats
            .set_base(stat_ids.crit_chance.clone(), crit)
            .expect("set enemy crit");
        let mut unit_tags = GameplayTagSet::new();
        unit_tags.insert(GameplayTag::new(tag_name).expect("valid enemy tag"));

        enemies.push(Combatant {
            id: (idx as u64) + 100,
            entity,
            coord,
            hp,
            max_hp: hp,
            stats,
            tags: unit_tags,
        });
    }

    app.insert_resource(layout.grid);

    let mut fsm = build_turn_fsm();
    let mut fsm_ctx = TurnContext {
        hero_alive: true,
        at_exit: false,
        turns_completed: 0,
        phase_entries: 0,
    };

    let mut hero_hits = 0_u32;
    let mut hero_crits = 0_u32;
    let mut enemy_hits = 0_u32;
    let mut enemies_slain = 0_u32;
    let mut shrine_claimed = false;
    let mut modifiers_applied = 0_u32;
    let mut modifiers_expired = 0_u32;
    let mut cc_dispelled = 0_u32;
    let mut turns_executed = 0_u32;
    let mut checkpoint_hashes = Vec::new();

    for turn in 1..=max_turns {
        if fsm.current_state().is_terminal() {
            break;
        }
        turns_executed = turn;

        // Phase 1: HeroAction (FixedUpdate tick)
        app.step_fixed_ticks(1);
        fsm.tick(FIXED_DT_SECS).expect("tick fsm in HeroAction");

        if hero.tags.has_tag_or_child(&tags.cc_prefix) {
            let removed = hero.stats.remove_by_source_tag(&tags.cc_prefix);
            hero.tags.remove(&tags.cc_burn);
            if !removed.is_empty() {
                cc_dispelled = cc_dispelled.saturating_add(removed.len() as u32);
            }
        }

        let adjacent_enemy_idx = enemies
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_alive() && chebyshev_distance(hero.coord, e.coord) <= 1)
            .min_by_key(|(_, e)| (e.hp, e.id))
            .map(|(idx, _)| idx);

        let mut queued_target: Option<usize> = None;
        if let Some(target_idx) = adjacent_enemy_idx {
            if !hero.tags.contains(&tags.battle_cry) {
                let mod_id = hero.stats.allocate_modifier_id();
                let buff = StatModifier::timed(
                    mod_id,
                    stat_ids.attack.clone(),
                    ModifierOp::Multiplicative,
                    1.35,
                    3.0,
                )
                .expect("valid battle cry modifier")
                .with_source_tag(tags.battle_cry.clone());
                hero.stats.add_modifier(buff).expect("apply battle cry");
                hero.tags.insert(tags.battle_cry.clone());
                modifiers_applied = modifiers_applied.saturating_add(1);
            }
            queued_target = Some(target_idx);
        } else {
            let occupied: Vec<GridCoord> = enemies
                .iter()
                .filter(|e| e.is_alive())
                .map(|e| e.coord)
                .collect();
            let next_coord = app
                .resources_mut()
                .get_mut::<FlowFieldGrid>()
                .and_then(|grid| {
                    grid.set_goals(&[exit_coord]);
                    grid.rebuild();
                    step_along_flow(grid, hero.coord, &occupied)
                });
            if let Some(dest) = next_coord {
                hero.coord = dest;
                if !shrine_claimed && hero.coord == shrine_coord {
                    let mod_id = hero.stats.allocate_modifier_id();
                    let blessing = StatModifier::permanent(
                        mod_id,
                        stat_ids.attack.clone(),
                        ModifierOp::Additive,
                        6.0,
                    )
                    .expect("valid shrine blessing modifier")
                    .with_source_tag(tags.shrine_blessing.clone());
                    hero.stats
                        .add_modifier(blessing)
                        .expect("apply shrine blessing");
                    hero.tags.insert(tags.shrine_blessing.clone());
                    shrine_claimed = true;
                    modifiers_applied = modifiers_applied.saturating_add(1);
                }
                if hazard_coords.contains(&hero.coord) && !hero.tags.contains(&tags.cc_burn) {
                    let mod_id = hero.stats.allocate_modifier_id();
                    let burn = StatModifier::timed(
                        mod_id,
                        stat_ids.defense.clone(),
                        ModifierOp::Multiplicative,
                        0.85,
                        2.0,
                    )
                    .expect("valid burn debuff modifier")
                    .with_source_tag(tags.cc_burn.clone());
                    hero.stats.add_modifier(burn).expect("apply burn debuff");
                    hero.tags.insert(tags.cc_burn.clone());
                    modifiers_applied = modifiers_applied.saturating_add(1);
                }
            }
        }

        let outcome = fsm.trigger(TurnEvent::HeroActed, &mut fsm_ctx);
        assert!(
            matches!(outcome, TransitionOutcome::Transitioned(_)),
            "expected HeroAction -> CombatResolve transition"
        );

        // Phase 2: CombatResolve (FixedUpdate tick)
        app.step_fixed_ticks(1);
        fsm.tick(FIXED_DT_SECS).expect("tick fsm in CombatResolve");

        if let Some(target_idx) = queued_target {
            let (damage, is_crit) = compute_damage(
                &hero,
                &enemies[target_idx],
                &stat_ids,
                &tags,
                &mut combat_rng,
            );
            let target = &mut enemies[target_idx];
            target.hp = (target.hp - damage).max(0);
            hero_hits = hero_hits.saturating_add(1);
            if is_crit {
                hero_crits = hero_crits.saturating_add(1);
                if target.is_alive() && !target.tags.contains(&tags.expose_vulnerable) {
                    let mod_id = target.stats.allocate_modifier_id();
                    let shred = StatModifier::timed(
                        mod_id,
                        stat_ids.defense.clone(),
                        ModifierOp::Override,
                        1.0,
                        2.0,
                    )
                    .expect("valid armor shred override")
                    .with_priority(10)
                    .with_source_tag(tags.expose_vulnerable.clone());
                    target.stats.add_modifier(shred).expect("apply armor shred");
                    target.tags.insert(tags.expose_vulnerable.clone());
                    modifiers_applied = modifiers_applied.saturating_add(1);
                }
            }
            if !target.is_alive() {
                enemies_slain = enemies_slain.saturating_add(1);
            }
        }

        fsm_ctx.at_exit = hero.coord == exit_coord;
        if fsm_ctx.at_exit {
            let outcome = fsm.trigger(TurnEvent::ReachedExit, &mut fsm_ctx);
            assert!(
                matches!(outcome, TransitionOutcome::Transitioned(_)),
                "expected CombatResolve -> FloorCleared transition"
            );
            break;
        }
        let outcome = fsm.trigger(TurnEvent::CombatResolved, &mut fsm_ctx);
        assert!(
            matches!(outcome, TransitionOutcome::Transitioned(_)),
            "expected CombatResolve -> EnemyAction transition"
        );

        // Phase 3: EnemyAction (FixedUpdate tick)
        app.step_fixed_ticks(1);
        fsm.tick(FIXED_DT_SECS).expect("tick fsm in EnemyAction");

        if let Some(grid) = app.resources_mut().get_mut::<FlowFieldGrid>() {
            grid.set_goals(&[hero.coord]);
            grid.rebuild();
        }

        for idx in 0..enemies.len() {
            if !enemies[idx].is_alive() {
                continue;
            }
            let dist = chebyshev_distance(enemies[idx].coord, hero.coord);
            if dist <= 1 {
                if hero.hp < 60 && !hero.tags.contains(&tags.guard_stance) {
                    let mod_id = hero.stats.allocate_modifier_id();
                    let guard = StatModifier::timed(
                        mod_id,
                        stat_ids.defense.clone(),
                        ModifierOp::Override,
                        14.0,
                        2.0,
                    )
                    .expect("valid guard stance override")
                    .with_priority(5)
                    .with_source_tag(tags.guard_stance.clone());
                    hero.stats.add_modifier(guard).expect("apply guard stance");
                    hero.tags.insert(tags.guard_stance.clone());
                    modifiers_applied = modifiers_applied.saturating_add(1);
                }
                let (damage, _crit) =
                    compute_damage(&enemies[idx], &hero, &stat_ids, &tags, &mut combat_rng);
                hero.hp = (hero.hp - damage).max(0);
                enemy_hits = enemy_hits.saturating_add(1);
            } else if manhattan_distance(enemies[idx].coord, hero.coord) <= 10 {
                let mut occupied = Vec::with_capacity(enemies.len() + 1);
                occupied.push(hero.coord);
                for (other_idx, other) in enemies.iter().enumerate() {
                    if other_idx != idx && other.is_alive() {
                        occupied.push(other.coord);
                    }
                }
                let next = app
                    .resources()
                    .get::<FlowFieldGrid>()
                    .and_then(|grid| step_along_flow(grid, enemies[idx].coord, &occupied));
                if let Some(dest) = next {
                    enemies[idx].coord = dest;
                }
            }
        }

        fsm_ctx.hero_alive = hero.is_alive();
        if !fsm_ctx.hero_alive {
            let outcome = fsm.trigger(TurnEvent::Defeated, &mut fsm_ctx);
            assert!(
                matches!(outcome, TransitionOutcome::Transitioned(_)),
                "expected EnemyAction -> HeroDefeated transition"
            );
            break;
        }
        let outcome = fsm.trigger(TurnEvent::EnemiesActed, &mut fsm_ctx);
        assert!(
            matches!(outcome, TransitionOutcome::Transitioned(_)),
            "expected EnemyAction -> StatusTick transition"
        );

        // Phase 4: StatusTick (FixedUpdate tick + ECS Transform sync)
        app.step_fixed_ticks(1);
        fsm.tick(FIXED_DT_SECS).expect("tick fsm in StatusTick");

        let hero_expired = hero.stats.tick(1.0).expect("tick hero modifiers");
        if !hero_expired.is_empty() {
            modifiers_expired = modifiers_expired.saturating_add(hero_expired.len() as u32);
            hero.tags.remove(&tags.battle_cry);
            hero.tags.remove(&tags.guard_stance);
            hero.tags.remove(&tags.cc_burn);
        }
        for enemy in &mut enemies {
            if !enemy.is_alive() {
                continue;
            }
            let expired = enemy.stats.tick(1.0).expect("tick enemy modifiers");
            if !expired.is_empty() {
                modifiers_expired = modifiers_expired.saturating_add(expired.len() as u32);
                enemy.tags.remove(&tags.expose_vulnerable);
            }
        }

        let hero_world = app
            .resources()
            .get::<FlowFieldGrid>()
            .map(|grid| coord_to_world_vec3(grid, hero.coord))
            .unwrap_or(Vec3::ZERO);
        let prev_hero_tf = app.world().get::<Transform>(hero.entity).ok().map(|tf| *tf);
        if let Some(prev_tf) = prev_hero_tf
            && let Ok(mut prev) = app.world_mut().get_mut::<PreviousTransform>(hero.entity)
        {
            prev.0 = prev_tf;
        }
        if let Ok(mut tf) = app.world_mut().get_mut::<Transform>(hero.entity) {
            tf.translation = hero_world;
        }

        for enemy in &enemies {
            let enemy_world = app
                .resources()
                .get::<FlowFieldGrid>()
                .map(|grid| coord_to_world_vec3(grid, enemy.coord))
                .unwrap_or(Vec3::ZERO);
            let prev_enemy_tf = app
                .world()
                .get::<Transform>(enemy.entity)
                .ok()
                .map(|tf| *tf);
            if let Some(prev_tf) = prev_enemy_tf
                && let Ok(mut prev) = app.world_mut().get_mut::<PreviousTransform>(enemy.entity)
            {
                prev.0 = prev_tf;
            }
            if let Ok(mut tf) = app.world_mut().get_mut::<Transform>(enemy.entity) {
                tf.translation = enemy_world;
            }
        }

        let outcome = fsm.trigger(TurnEvent::TickFinished, &mut fsm_ctx);
        assert!(
            matches!(outcome, TransitionOutcome::Transitioned(_)),
            "expected StatusTick -> HeroAction transition"
        );

        if turn % CHECKPOINT_INTERVAL_TURNS == 0 {
            let layered = compute_layered_world_hash(&app);
            let snapshot_summary = SliceSummary {
                seed,
                rooms: room_count,
                walkable_cells,
                hazard_cells: hazard_coords.len(),
                turns_executed,
                fixed_ticks: app.tick(),
                fsm_transitions: fsm.transition_count(),
                hero_hits,
                hero_crits,
                enemy_hits,
                enemies_slain,
                shrine_claimed,
                modifiers_applied,
                modifiers_expired,
                cc_dispelled,
                hero_final_hp: hero.hp,
                hero_final_coord: hero.coord,
                exit_coord,
                final_phase: fsm.current_state(),
            };
            let grid = app
                .resources()
                .get::<FlowFieldGrid>()
                .expect("FlowFieldGrid resource present");
            let domain = compute_domain_state_hash(grid, &fsm, &hero, &enemies, &snapshot_summary);
            checkpoint_hashes.push((turn, layered, domain));
        }
    }

    let summary = SliceSummary {
        seed,
        rooms: room_count,
        walkable_cells,
        hazard_cells: hazard_coords.len(),
        turns_executed,
        fixed_ticks: app.tick(),
        fsm_transitions: fsm.transition_count(),
        hero_hits,
        hero_crits,
        enemy_hits,
        enemies_slain,
        shrine_claimed,
        modifiers_applied,
        modifiers_expired,
        cc_dispelled,
        hero_final_hp: hero.hp,
        hero_final_coord: hero.coord,
        exit_coord,
        final_phase: fsm.current_state(),
    };
    let final_layered_hash = compute_layered_world_hash(&app);
    let grid = app
        .resources()
        .get::<FlowFieldGrid>()
        .expect("FlowFieldGrid resource present");
    let final_domain_hash = compute_domain_state_hash(grid, &fsm, &hero, &enemies, &summary);

    SliceRunResult {
        summary,
        checkpoint_hashes,
        final_layered_hash,
        final_domain_hash,
    }
}

fn main() {
    let cfg = parse_cli();

    let run_a = run_roguelike_slice(cfg.seed, cfg.max_turns);
    let run_b = run_roguelike_slice(cfg.seed, cfg.max_turns);

    assert_eq!(
        run_a.summary, run_b.summary,
        "roguelike dungeon slice summary diverged across deterministic runs"
    );
    assert_eq!(
        run_a.checkpoint_hashes, run_b.checkpoint_hashes,
        "roguelike dungeon slice checkpoint hashes diverged across deterministic runs"
    );
    assert_eq!(
        run_a.final_layered_hash, run_b.final_layered_hash,
        "roguelike dungeon slice LayeredWorldHash diverged across deterministic runs"
    );
    assert_eq!(
        run_a.final_domain_hash, run_b.final_domain_hash,
        "roguelike dungeon slice domain state hash diverged across deterministic runs"
    );

    let s = &run_a.summary;
    println!("=== Unbound Engine Roguelike Dungeon Vertical Slice (Headless) ===");
    println!(
        "dungeon: seed=0x{:016x} grid={}x{} rooms={} walkable_cells={} hazard_cells={}",
        s.seed, GRID_WIDTH, GRID_HEIGHT, s.rooms, s.walkable_cells, s.hazard_cells
    );
    println!(
        "simulation: turns={} fixed_ticks={} fsm_transitions={} final_phase={}",
        s.turns_executed,
        s.fixed_ticks,
        s.fsm_transitions,
        s.final_phase.as_str()
    );
    println!(
        "combat: hero_hits={} hero_crits={} enemy_hits={} enemies_slain={} shrine_claimed={}",
        s.hero_hits, s.hero_crits, s.enemy_hits, s.enemies_slain, s.shrine_claimed
    );
    println!(
        "modifiers: applied={} expired={} cc_dispelled={} hero_hp={} hero_pos=({},{}) exit=({},{})",
        s.modifiers_applied,
        s.modifiers_expired,
        s.cc_dispelled,
        s.hero_final_hp,
        s.hero_final_coord.x,
        s.hero_final_coord.y,
        s.exit_coord.x,
        s.exit_coord.y
    );
    println!(
        "hashes: checkpoints={} layered_world_hash={} domain_state_hash={}",
        run_a.checkpoint_hashes.len(),
        hash_to_hex(&run_a.final_layered_hash.world_hash),
        hash_to_hex(&run_a.final_domain_hash)
    );
    println!("determinism_check: PASS (zero drift across 2 independent runs)");
}
