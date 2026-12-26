use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::process;
use std::time::Instant;

use unbound_engine::assets::{
    ComponentData, EntityBlueprint, LocalId, SceneAsset, SerializedFieldValue,
};
use unbound_engine::core::{
    Blake3Hasher, CooldownPool, DeterministicRng, Entity, EntityFlags, GameplayTag, GameplayTagSet,
    LayeredWorldHash, ModifierId, ModifierOp, PerfPercentiles, PreviousTransform, SimPerfRecorder,
    StatId, StatModifier, StatSet, TimerPool, Transform, Vec2, Vec3, hash_to_hex,
};
use unbound_engine::nav::{
    AgentState, FlowFieldGrid, FormationConfig, FormationPattern, FormationPlanner, GridCoord,
    IMPASSABLE_CELL, NavAgentConfig, NavMeshAsset, NavMeshBakeConfig, NavMeshInputGeometry,
    NavRuntime, assign_units_to_slots_deterministic, bake_navmesh,
};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};

const TACTICAL_SEED: u64 = 0x7AC7_2026_0011;
const DEFAULT_TICKS: u64 = 300;
const DEFAULT_TICK_HZ: u32 = 60;
const DEFAULT_UNIT_COUNT: usize = 6;
const ARENA_SIZE: f32 = 24.0;
const FLOW_GRID_DIM: u32 = 48;
const FLOW_CELL_SIZE: f32 = 0.5;
const FIXED_DT: f32 = 1.0 / 60.0;

#[derive(Debug, Clone)]
struct CliConfig {
    total_ticks: u64,
    seed: Option<u64>,
    contract_version: Option<u64>,
    scenario: Option<String>,
    tick_hz: Option<u32>,
    entities: Option<usize>,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            total_ticks: DEFAULT_TICKS,
            seed: None,
            contract_version: None,
            scenario: None,
            tick_hz: None,
            entities: None,
        }
    }
}

fn fail_cli(message: &str) -> ! {
    eprintln!("tactical_slice error: {message}");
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

fn parse_cli() -> CliConfig {
    let mut cfg = CliConfig::default();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--contract-version" => {
                cfg.contract_version = Some(parse_required_arg(&mut args, "--contract-version"));
            }
            "--scenario" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail_cli("missing value for `--scenario`"));
                if raw.trim().is_empty() {
                    fail_cli("`--scenario` must not be empty");
                }
                cfg.scenario = Some(raw);
            }
            "--seed" => {
                cfg.seed = Some(parse_required_arg(&mut args, "--seed"));
            }
            "--ticks" => {
                let parsed: u64 = parse_required_arg(&mut args, "--ticks");
                if parsed == 0 {
                    fail_cli("`--ticks` must be greater than 0");
                }
                cfg.total_ticks = parsed;
            }
            "--tick-hz" => {
                let parsed: u32 = parse_required_arg(&mut args, "--tick-hz");
                if parsed == 0 {
                    fail_cli("`--tick-hz` must be greater than 0");
                }
                cfg.tick_hz = Some(parsed);
            }
            "--entities" => {
                let parsed: usize = parse_required_arg(&mut args, "--entities");
                if parsed == 0 {
                    fail_cli("`--entities` must be greater than 0");
                }
                cfg.entities = Some(parsed);
            }
            _ => {}
        }
    }
    if let Some(version) = cfg.contract_version
        && version != 1
    {
        fail_cli(&format!(
            "unsupported `--contract-version` {version} (expected 1)"
        ));
    }
    cfg
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Faction {
    Vanguard,
    Raider,
}

impl Faction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Vanguard => "vanguard",
            Self::Raider => "raider",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitRole {
    Tank,
    Striker,
    Support,
}

impl UnitRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tank => "tank",
            Self::Striker => "striker",
            Self::Support => "support",
        }
    }

    const fn base_hp(self) -> f64 {
        match self {
            Self::Tank => 240.0,
            Self::Striker => 165.0,
            Self::Support => 180.0,
        }
    }

    const fn base_attack(self) -> f64 {
        match self {
            Self::Tank => 22.0,
            Self::Striker => 34.0,
            Self::Support => 18.0,
        }
    }

    const fn base_armor(self) -> f64 {
        match self {
            Self::Tank => 42.0,
            Self::Striker => 18.0,
            Self::Support => 24.0,
        }
    }

    const fn base_speed(self) -> f64 {
        match self {
            Self::Tank => 2.8,
            Self::Striker => 3.7,
            Self::Support => 3.2,
        }
    }

    const fn attack_range(self) -> f32 {
        match self {
            Self::Tank => 2.4,
            Self::Striker => 3.6,
            Self::Support => 5.2,
        }
    }
}

struct StatIds {
    attack: StatId,
    armor: StatId,
    move_speed: StatId,
    cooldown_haste: StatId,
}

impl StatIds {
    fn new() -> Self {
        Self {
            attack: StatId::new("attack").expect("valid attack stat id"),
            armor: StatId::new("armor").expect("valid armor stat id"),
            move_speed: StatId::new("move_speed").expect("valid move_speed stat id"),
            cooldown_haste: StatId::new("cooldown_haste").expect("valid cooldown_haste stat id"),
        }
    }
}

struct TagCatalog {
    faction_vanguard: GameplayTag,
    faction_raider: GameplayTag,
    role_tank: GameplayTag,
    role_striker: GameplayTag,
    role_support: GameplayTag,
    state_alive: GameplayTag,
    state_defeated: GameplayTag,
    buff_war_banner: GameplayTag,
    buff_fortify: GameplayTag,
    debuff_prefix: GameplayTag,
    debuff_armor_shred: GameplayTag,
    debuff_crippled: GameplayTag,
}

impl TagCatalog {
    fn new() -> Self {
        Self {
            faction_vanguard: GameplayTag::new("faction.vanguard").expect("valid tag"),
            faction_raider: GameplayTag::new("faction.raider").expect("valid tag"),
            role_tank: GameplayTag::new("role.tank").expect("valid tag"),
            role_striker: GameplayTag::new("role.striker").expect("valid tag"),
            role_support: GameplayTag::new("role.support").expect("valid tag"),
            state_alive: GameplayTag::new("state.alive").expect("valid tag"),
            state_defeated: GameplayTag::new("state.defeated").expect("valid tag"),
            buff_war_banner: GameplayTag::new("status.buff.war_banner").expect("valid tag"),
            buff_fortify: GameplayTag::new("status.buff.fortify").expect("valid tag"),
            debuff_prefix: GameplayTag::new("status.debuff").expect("valid tag"),
            debuff_armor_shred: GameplayTag::new("status.debuff.armor_shred").expect("valid tag"),
            debuff_crippled: GameplayTag::new("status.debuff.crippled").expect("valid tag"),
        }
    }
}

struct TacticalUnit {
    id: u64,
    name: String,
    faction: Faction,
    role: UnitRole,
    entity: Entity,
    nav_agent: u64,
    pos: Vec3,
    hp: f64,
    max_hp: f64,
    tags: GameplayTagSet,
    stats: StatSet,
    cooldowns: CooldownPool,
    modifier_tags: BTreeMap<ModifierId, GameplayTag>,
}

impl TacticalUnit {
    fn is_alive(&self) -> bool {
        self.hp > 0.0
    }

    fn apply_timed_modifier(
        &mut self,
        stat: &StatId,
        op: ModifierOp,
        value: f64,
        duration: f64,
        source_tag: &GameplayTag,
    ) {
        let mod_id = self.stats.allocate_modifier_id();
        let modifier = StatModifier::timed(mod_id, stat.clone(), op, value, duration)
            .expect("valid timed stat modifier")
            .with_source_tag(source_tag.clone());
        self.stats
            .add_modifier(modifier)
            .expect("insert timed stat modifier");
        self.modifier_tags.insert(mod_id, source_tag.clone());
        self.tags.insert(source_tag.clone());
    }

    fn sync_expired_modifiers(&mut self, expired: &[ModifierId]) {
        for mod_id in expired {
            if let Some(tag) = self.modifier_tags.remove(mod_id) {
                let still_present = self.modifier_tags.values().any(|active| active == &tag);
                if !still_present {
                    self.tags.remove(&tag);
                }
            }
        }
    }

    fn cleanse_debuffs(&mut self, catalog: &TagCatalog) -> usize {
        let removed = self.stats.remove_by_source_tag(&catalog.debuff_prefix);
        for mod_id in &removed {
            self.modifier_tags.remove(mod_id);
        }
        self.tags.remove(&catalog.debuff_armor_shred);
        self.tags.remove(&catalog.debuff_crippled);
        removed.len()
    }
}

#[derive(Debug, Default, Clone)]
struct BattleMetrics {
    rounds_completed: u32,
    strikes_landed: u32,
    buffs_applied: u32,
    debuffs_applied: u32,
    dispels_performed: u32,
    rally_triggered: bool,
    total_damage_dealt: f64,
    nav_paths_found: u32,
    formation_slots_assigned: u32,
}

struct TacticalRunResult {
    hashes: Vec<LayeredWorldHash>,
    tactical_hash: [u8; 32],
    scene_ron: String,
    metrics: BattleMetrics,
    vanguard_alive: usize,
    raider_alive: usize,
    perf: PerfPercentiles,
    all_positions_finite: bool,
}

fn build_tactical_navmesh() -> NavMeshAsset {
    let mut geom = NavMeshInputGeometry::new();
    geom.add_horizontal_plate(0.0, ARENA_SIZE, 0.0, ARENA_SIZE, 0.0);
    geom.add_box(Vec3::new(9.5, 0.0, 8.5), Vec3::new(11.5, 2.5, 11.5));
    geom.add_box(Vec3::new(12.5, 0.0, 12.5), Vec3::new(14.5, 2.5, 15.5));

    let cfg = NavMeshBakeConfig {
        agent_radius: 0.4,
        agent_height: 1.8,
        walkable_climb: 0.4,
        walkable_slope_angle_rad: 45.0_f32.to_radians(),
        cell_size_fraction: 2.0,
        cell_height_fraction: 4.0,
        min_region_size: 4,
        merge_region_size: 12,
        max_vertices_per_polygon: 6,
        detail_sample_dist: 6.0,
        detail_sample_max_error: 1.0,
    };
    let baked = bake_navmesh(&geom, &cfg).expect("tactical arena navmesh bake");
    let raw = baked.to_bytes();
    let decoded = NavMeshAsset::from_bytes(&raw).expect("tactical navmesh binary roundtrip");
    assert_eq!(baked.deterministic_hash(), decoded.deterministic_hash());
    decoded
}

fn build_tactical_flow_grid() -> FlowFieldGrid {
    let mut grid = FlowFieldGrid::new(FLOW_GRID_DIM, FLOW_GRID_DIM, Vec2::ZERO, FLOW_CELL_SIZE)
        .expect("valid tactical flow grid");
    for gx in 19..=23 {
        for gy in 17..=23 {
            grid.set_cost(GridCoord::new(gx, gy), IMPASSABLE_CELL);
        }
    }
    for gx in 25..=29 {
        for gy in 25..=31 {
            grid.set_cost(GridCoord::new(gx, gy), IMPASSABLE_CELL);
        }
    }
    grid.set_goals(&[GridCoord::new(24, 24)]);
    grid.rebuild();
    grid
}

fn role_for_index(slot: usize) -> UnitRole {
    match slot % 3 {
        0 => UnitRole::Tank,
        1 => UnitRole::Striker,
        _ => UnitRole::Support,
    }
}

fn spawn_tactical_squads(
    app: &mut unbound_engine::core::EngineApp,
    stat_ids: &StatIds,
    catalog: &TagCatalog,
    requested_units: usize,
) -> Vec<TacticalUnit> {
    let total_units = requested_units.clamp(2, 32);
    let vanguard_count = total_units.div_ceil(2);
    let raider_count = total_units - vanguard_count;
    let mut units = Vec::with_capacity(total_units);
    let mut next_id = 1_u64;

    for (faction, count) in [
        (Faction::Vanguard, vanguard_count),
        (Faction::Raider, raider_count),
    ] {
        for idx in 0..count {
            let role = role_for_index(idx);
            let lane_span = 16.0_f32;
            let z = if count <= 1 {
                12.0
            } else {
                4.0 + lane_span * (idx as f32 / (count - 1) as f32)
            };
            let x = match faction {
                Faction::Vanguard => {
                    if role == UnitRole::Tank {
                        4.8
                    } else {
                        3.2
                    }
                }
                Faction::Raider => {
                    if role == UnitRole::Tank {
                        19.2
                    } else {
                        20.8
                    }
                }
            };
            let pos = Vec3::new(x, 0.0, z);
            let entity = app.world_mut().spawn((
                Transform::from_translation(pos),
                PreviousTransform(Transform::from_translation(pos)),
                EntityFlags::DEFAULT_ALIVE,
            ));

            let nav_agent = {
                let nav = app
                    .resources_mut()
                    .get_mut::<NavRuntime>()
                    .expect("NavRuntime registered");
                let base_speed = role.base_speed() as f32;
                nav.add_agent(
                    pos,
                    NavAgentConfig {
                        radius: 0.4,
                        desired_speed: base_speed,
                        max_speed: base_speed * 1.4,
                        target_reached_distance: Some(0.8),
                    },
                )
            };

            let mut tags = GameplayTagSet::new();
            tags.insert(match faction {
                Faction::Vanguard => catalog.faction_vanguard.clone(),
                Faction::Raider => catalog.faction_raider.clone(),
            });
            tags.insert(match role {
                UnitRole::Tank => catalog.role_tank.clone(),
                UnitRole::Striker => catalog.role_striker.clone(),
                UnitRole::Support => catalog.role_support.clone(),
            });
            tags.insert(catalog.state_alive.clone());

            let mut stats = StatSet::new();
            stats
                .set_base(stat_ids.attack.clone(), role.base_attack())
                .expect("base attack");
            stats
                .set_base(stat_ids.armor.clone(), role.base_armor())
                .expect("base armor");
            stats
                .set_base(stat_ids.move_speed.clone(), role.base_speed())
                .expect("base speed");
            stats
                .set_base(stat_ids.cooldown_haste.clone(), 1.0)
                .expect("base haste");

            if faction == Faction::Vanguard && role == UnitRole::Tank {
                let mod_id = stats.allocate_modifier_id();
                stats
                    .add_modifier(
                        StatModifier::permanent(
                            mod_id,
                            stat_ids.armor.clone(),
                            ModifierOp::Additive,
                            8.0,
                        )
                        .expect("vanguard shield passive"),
                    )
                    .expect("insert shield passive");
            }

            let mut cooldowns = CooldownPool::new();
            cooldowns
                .register("basic_strike", 0.9)
                .expect("register basic_strike");
            cooldowns
                .register("armor_shred", 2.2)
                .expect("register armor_shred");
            cooldowns
                .register("war_banner", 2.8)
                .expect("register war_banner");
            cooldowns
                .register("cleanse_fortify", 3.0)
                .expect("register cleanse_fortify");

            let max_hp = role.base_hp();
            let name = format!("{}_{}_{}", faction.as_str(), role.as_str(), idx + 1);
            units.push(TacticalUnit {
                id: next_id,
                name,
                faction,
                role,
                entity,
                nav_agent,
                pos,
                hp: max_hp,
                max_hp,
                tags,
                stats,
                cooldowns,
                modifier_tags: BTreeMap::new(),
            });
            next_id = next_id.saturating_add(1);
        }
    }

    units
}

fn find_nearest_enemy(units: &[TacticalUnit], actor_idx: usize) -> Option<(usize, f32)> {
    let actor = &units[actor_idx];
    let mut best: Option<(usize, f32, u64)> = None;
    for (idx, candidate) in units.iter().enumerate() {
        if !candidate.is_alive() || candidate.faction == actor.faction {
            continue;
        }
        let dist = actor.pos.distance(candidate.pos);
        let better = match best {
            None => true,
            Some((_, best_dist, best_id)) => {
                dist < best_dist - 1e-4
                    || ((dist - best_dist).abs() <= 1e-4 && candidate.id < best_id)
            }
        };
        if better {
            best = Some((idx, dist, candidate.id));
        }
    }
    best.map(|(idx, dist, _)| (idx, dist))
}

fn find_most_injured_ally(units: &[TacticalUnit], actor_idx: usize) -> Option<usize> {
    let faction = units[actor_idx].faction;
    let mut best: Option<(usize, f64, u64)> = None;
    for (idx, candidate) in units.iter().enumerate() {
        if !candidate.is_alive() || candidate.faction != faction {
            continue;
        }
        let ratio = candidate.hp / candidate.max_hp;
        let better = match best {
            None => true,
            Some((_, best_ratio, best_id)) => {
                ratio < best_ratio - 1e-6
                    || ((ratio - best_ratio).abs() <= 1e-6 && candidate.id < best_id)
            }
        };
        if better {
            best = Some((idx, ratio, candidate.id));
        }
    }
    best.map(|(idx, _, _)| idx)
}

fn assign_formation_targets(
    app: &mut unbound_engine::core::EngineApp,
    planner: &mut FormationPlanner,
    units: &[TacticalUnit],
    metrics: &mut BattleMetrics,
) {
    for faction in [Faction::Vanguard, Faction::Raider] {
        let enemy_positions: Vec<Vec3> = units
            .iter()
            .filter(|u| u.is_alive() && u.faction != faction)
            .map(|u| u.pos)
            .collect();
        if enemy_positions.is_empty() {
            continue;
        }
        let mut centroid = Vec3::ZERO;
        for pos in &enemy_positions {
            centroid += *pos;
        }
        centroid /= enemy_positions.len() as f32;

        let ally_indices: Vec<usize> = units
            .iter()
            .enumerate()
            .filter(|(_, u)| u.is_alive() && u.faction == faction)
            .map(|(idx, _)| idx)
            .collect();
        if ally_indices.is_empty() {
            continue;
        }
        let ally_positions_2d: Vec<Vec2> = ally_indices
            .iter()
            .map(|&idx| Vec2::new(units[idx].pos.x, units[idx].pos.z))
            .collect();

        let anchor = Vec2::new(centroid.x, centroid.z);
        let facing = match faction {
            Faction::Vanguard => Vec2::X,
            Faction::Raider => Vec2::NEG_X,
        };
        let pattern = match faction {
            Faction::Vanguard => FormationPattern::Wedge,
            Faction::Raider => FormationPattern::Grid { columns: 2 },
        };
        let config = FormationConfig {
            pattern,
            spacing: 1.8,
            unit_radius: 0.4,
            max_projection_radius_cells: 16,
            enforce_connectivity_to_anchor: false,
        };

        let slots = {
            let grid = app
                .resources()
                .get::<FlowFieldGrid>()
                .expect("FlowFieldGrid registered");
            planner
                .allocate_slots(grid, None, anchor, facing, ally_indices.len(), config)
                .to_vec()
        };
        let assignments = assign_units_to_slots_deterministic(&ally_positions_2d, &slots);

        let nav = app
            .resources_mut()
            .get_mut::<NavRuntime>()
            .expect("NavRuntime registered");
        for (local_i, &unit_idx) in ally_indices.iter().enumerate() {
            let target_pos = match assignments.get(local_i).copied().flatten() {
                Some(slot_idx) => {
                    metrics.formation_slots_assigned =
                        metrics.formation_slots_assigned.saturating_add(1);
                    let slot = slots[slot_idx];
                    Vec3::new(slot.world_pos.x, 0.0, slot.world_pos.y)
                }
                None => centroid,
            };
            let _ = nav.set_agent_target(units[unit_idx].nav_agent, Some(target_pos));
        }
    }
}

fn resolve_turn_pulse(
    units: &mut [TacticalUnit],
    stat_ids: &StatIds,
    catalog: &TagCatalog,
    metrics: &mut BattleMetrics,
) {
    metrics.rounds_completed = metrics.rounds_completed.saturating_add(1);

    let mut order: Vec<(usize, u64, u64)> = units
        .iter()
        .enumerate()
        .filter(|(_, u)| u.is_alive())
        .map(|(idx, u)| {
            let speed = u.stats.get_value(&stat_ids.move_speed).unwrap_or(1.0);
            (idx, (speed * 1000.0) as u64, u.id)
        })
        .collect();
    order.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));

    for (actor_idx, _, _) in order {
        if !units[actor_idx].is_alive() {
            continue;
        }
        let actor_faction = units[actor_idx].faction;
        let actor_role = units[actor_idx].role;

        if actor_role == UnitRole::Support
            && units[actor_idx]
                .cooldowns
                .try_use("cleanse_fortify")
                .unwrap_or(false)
            && let Some(ally_idx) = find_most_injured_ally(units, actor_idx)
        {
            let dispelled = units[ally_idx].cleanse_debuffs(catalog);
            if dispelled > 0 {
                metrics.dispels_performed =
                    metrics.dispels_performed.saturating_add(dispelled as u32);
            }
            units[ally_idx].apply_timed_modifier(
                &stat_ids.armor,
                ModifierOp::Additive,
                16.0,
                3.0,
                &catalog.buff_fortify,
            );
            units[ally_idx].hp = (units[ally_idx].hp + 18.0).min(units[ally_idx].max_hp);
            metrics.buffs_applied = metrics.buffs_applied.saturating_add(1);
        }

        if matches!(actor_role, UnitRole::Support | UnitRole::Tank)
            && units[actor_idx]
                .cooldowns
                .try_use("war_banner")
                .unwrap_or(false)
        {
            for ally in units.iter_mut() {
                if ally.is_alive() && ally.faction == actor_faction {
                    ally.apply_timed_modifier(
                        &stat_ids.attack,
                        ModifierOp::Additive,
                        8.0,
                        2.5,
                        &catalog.buff_war_banner,
                    );
                    ally.apply_timed_modifier(
                        &stat_ids.cooldown_haste,
                        ModifierOp::Multiplicative,
                        1.15,
                        2.5,
                        &catalog.buff_war_banner,
                    );
                    metrics.buffs_applied = metrics.buffs_applied.saturating_add(1);
                }
            }
        }
    }
}

fn resolve_combat_cadence(
    app: &mut unbound_engine::core::EngineApp,
    units: &mut [TacticalUnit],
    stat_ids: &StatIds,
    catalog: &TagCatalog,
    metrics: &mut BattleMetrics,
) {
    let unit_count = units.len();
    for actor_idx in 0..unit_count {
        if !units[actor_idx].is_alive() {
            continue;
        }
        let Some((target_idx, dist)) = find_nearest_enemy(units, actor_idx) else {
            continue;
        };
        let range = units[actor_idx].role.attack_range();
        if dist > range {
            continue;
        }

        if matches!(units[actor_idx].role, UnitRole::Striker | UnitRole::Tank)
            && units[actor_idx]
                .cooldowns
                .try_use("armor_shred")
                .unwrap_or(false)
        {
            units[target_idx].apply_timed_modifier(
                &stat_ids.armor,
                ModifierOp::Additive,
                -14.0,
                2.5,
                &catalog.debuff_armor_shred,
            );
            units[target_idx].apply_timed_modifier(
                &stat_ids.move_speed,
                ModifierOp::Multiplicative,
                0.72,
                2.0,
                &catalog.debuff_crippled,
            );
            metrics.debuffs_applied = metrics.debuffs_applied.saturating_add(1);
        }

        if !units[actor_idx]
            .cooldowns
            .try_use("basic_strike")
            .unwrap_or(false)
        {
            continue;
        }

        let raw_attack = units[actor_idx]
            .stats
            .get_value(&stat_ids.attack)
            .unwrap_or(15.0);
        let crit_chance = if units[actor_idx].role == UnitRole::Striker {
            0.25
        } else {
            0.10
        };
        let is_crit = app
            .resources_mut()
            .get_mut::<DeterministicRng>()
            .is_some_and(|rng| rng.chance(crit_chance));
        let crit_mult = if is_crit { 1.45 } else { 1.0 };
        let effective_armor = units[target_idx]
            .stats
            .get_value(&stat_ids.armor)
            .unwrap_or(0.0)
            .max(0.0);
        let mitigation = 100.0 / (100.0 + effective_armor);
        let damage = (raw_attack * crit_mult * mitigation).max(1.0);

        units[target_idx].hp = (units[target_idx].hp - damage).max(0.0);
        metrics.strikes_landed = metrics.strikes_landed.saturating_add(1);
        metrics.total_damage_dealt += damage;

        if !units[target_idx].is_alive() {
            units[target_idx].tags.remove(&catalog.state_alive);
            units[target_idx]
                .tags
                .insert(catalog.state_defeated.clone());
            let target_entity = units[target_idx].entity;
            let target_agent = units[target_idx].nav_agent;
            if let Ok(mut flags) = app.world_mut().get_mut::<EntityFlags>(target_entity) {
                flags.remove(EntityFlags::ACTIVE);
                flags.insert(EntityFlags::DEAD);
            }
            if let Some(nav) = app.resources_mut().get_mut::<NavRuntime>() {
                let _ = nav.cancel_agent_for_death(target_agent);
            }
        }
    }
}

fn build_tactical_scene_snapshot(
    units: &[TacticalUnit],
    stat_ids: &StatIds,
    metrics: &BattleMetrics,
    seed: u64,
    total_ticks: u64,
) -> SceneAsset {
    let mut scene = SceneAsset::new("tactical_arena");
    for unit in units {
        let mut components = BTreeMap::new();
        components.insert(
            "TacticalUnitSnapshot".to_owned(),
            ComponentData::new()
                .with_field(
                    "faction",
                    SerializedFieldValue::String(unit.faction.as_str().to_owned()),
                )
                .with_field(
                    "role",
                    SerializedFieldValue::String(unit.role.as_str().to_owned()),
                )
                .with_field("hp", SerializedFieldValue::F64(unit.hp))
                .with_field("max_hp", SerializedFieldValue::F64(unit.max_hp))
                .with_field(
                    "attack",
                    SerializedFieldValue::F64(
                        unit.stats.get_value(&stat_ids.attack).unwrap_or(0.0),
                    ),
                )
                .with_field(
                    "armor",
                    SerializedFieldValue::F64(unit.stats.get_value(&stat_ids.armor).unwrap_or(0.0)),
                )
                .with_field(
                    "move_speed",
                    SerializedFieldValue::F64(
                        unit.stats.get_value(&stat_ids.move_speed).unwrap_or(0.0),
                    ),
                )
                .with_field("alive", SerializedFieldValue::Bool(unit.is_alive()))
                .with_field(
                    "position",
                    SerializedFieldValue::Vec3([unit.pos.x, unit.pos.y, unit.pos.z]),
                )
                .with_field(
                    "active_modifiers",
                    SerializedFieldValue::Usize(unit.stats.modifier_count()),
                )
                .with_field("tag_count", SerializedFieldValue::Usize(unit.tags.len())),
        );
        scene.entities.push(EntityBlueprint {
            local_id: LocalId(unit.id),
            name: unit.name.clone(),
            parent: None,
            components,
        });
    }

    let mut summary_components = BTreeMap::new();
    summary_components.insert(
        "TacticalBattleSummary".to_owned(),
        ComponentData::new()
            .with_field("seed", SerializedFieldValue::U64(seed))
            .with_field("total_ticks", SerializedFieldValue::U64(total_ticks))
            .with_field(
                "rounds",
                SerializedFieldValue::U32(metrics.rounds_completed),
            )
            .with_field("strikes", SerializedFieldValue::U32(metrics.strikes_landed))
            .with_field("buffs", SerializedFieldValue::U32(metrics.buffs_applied))
            .with_field(
                "debuffs",
                SerializedFieldValue::U32(metrics.debuffs_applied),
            )
            .with_field(
                "dispels",
                SerializedFieldValue::U32(metrics.dispels_performed),
            )
            .with_field(
                "total_damage",
                SerializedFieldValue::F64(metrics.total_damage_dealt),
            )
            .with_field(
                "nav_paths_found",
                SerializedFieldValue::U32(metrics.nav_paths_found),
            ),
    );
    scene.entities.push(EntityBlueprint {
        local_id: LocalId(10_000),
        name: "battle_summary".to_owned(),
        parent: None,
        components: summary_components,
    });
    scene
}

fn compute_tactical_state_hash(
    units: &[TacticalUnit],
    timer_pool: &TimerPool,
    metrics: &BattleMetrics,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&timer_pool.state_hash());
    hasher.write_u32(metrics.rounds_completed);
    hasher.write_u32(metrics.strikes_landed);
    hasher.write_u32(metrics.buffs_applied);
    hasher.write_u32(metrics.debuffs_applied);
    hasher.write_u32(metrics.dispels_performed);
    hasher.write_bool(metrics.rally_triggered);
    hasher.write_f64(metrics.total_damage_dealt);
    hasher.write_u64(units.len() as u64);
    for unit in units {
        hasher.write_u64(unit.id);
        hasher.write_vec3(unit.pos);
        hasher.write_f64(unit.hp);
        hasher.write_bytes(&unit.tags.state_hash());
        hasher.write_bytes(&unit.stats.state_hash());
        hasher.write_bytes(&unit.cooldowns.state_hash());
    }
    hasher.finalize()
}

fn run_tactical_slice(
    seed: u64,
    total_ticks: u64,
    tick_hz: u32,
    unit_count: usize,
) -> TacticalRunResult {
    let fixed_dt = if tick_hz == DEFAULT_TICK_HZ {
        FIXED_DT
    } else {
        1.0 / (tick_hz as f32)
    };
    let fixed_dt_f64 = f64::from(fixed_dt);

    let mut app = assemble_headless_app(seed);
    let stat_ids = StatIds::new();
    let catalog = TagCatalog::new();

    let navmesh_asset = build_tactical_navmesh();
    let flow_grid = build_tactical_flow_grid();
    app.insert_resource(flow_grid);

    let mut metrics = BattleMetrics::default();
    {
        let nav = app
            .resources_mut()
            .get_mut::<NavRuntime>()
            .expect("NavRuntime registered");
        nav.add_island(&navmesh_asset, Vec3::ZERO, 0.0)
            .expect("add tactical arena nav island");
        nav.step(fixed_dt);
        let probe_path = nav
            .find_path(Vec3::new(3.2, 0.0, 12.0), Vec3::new(20.8, 0.0, 12.0))
            .expect("navmesh path across cover pillars");
        if !probe_path.is_empty() {
            metrics.nav_paths_found = metrics.nav_paths_found.saturating_add(1);
        }
    }

    let mut units = spawn_tactical_squads(&mut app, &stat_ids, &catalog, unit_count);
    let mut planner = FormationPlanner::new();
    assign_formation_targets(&mut app, &mut planner, &units, &mut metrics);

    let mut timer_pool = TimerPool::new();
    timer_pool
        .schedule_repeating(1.0, "tactical_turn_pulse")
        .expect("schedule tactical turn timer");
    timer_pool
        .schedule_repeating(0.5, "combat_cadence")
        .expect("schedule combat cadence timer");
    timer_pool
        .schedule_once(2.0, "vanguard_rally")
        .expect("schedule vanguard rally timer");

    let mut perf_recorder = SimPerfRecorder::with_capacity(total_ticks as usize);
    let mut hashes = Vec::with_capacity(total_ticks as usize);

    for tick in 1..=total_ticks {
        let tick_start = Instant::now();
        app.step_fixed_ticks(1);

        for unit in &mut units {
            if !unit.is_alive() {
                continue;
            }
            let expired = unit.stats.tick(fixed_dt_f64).expect("tick unit stats");
            unit.sync_expired_modifiers(&expired);
            let haste = unit
                .stats
                .get_value(&stat_ids.cooldown_haste)
                .unwrap_or(1.0)
                .clamp(0.25, 3.0);
            let _ = unit
                .cooldowns
                .tick(fixed_dt_f64 * haste)
                .expect("tick unit cooldowns");
        }

        let timer_events = timer_pool
            .tick(fixed_dt_f64)
            .expect("tick tactical timer pool");
        for event in timer_events {
            match event.tag.as_str() {
                "tactical_turn_pulse" => {
                    for _ in 0..event.trigger_count {
                        resolve_turn_pulse(&mut units, &stat_ids, &catalog, &mut metrics);
                        assign_formation_targets(&mut app, &mut planner, &units, &mut metrics);
                    }
                }
                "combat_cadence" => {
                    for _ in 0..event.trigger_count {
                        resolve_combat_cadence(
                            &mut app,
                            &mut units,
                            &stat_ids,
                            &catalog,
                            &mut metrics,
                        );
                    }
                }
                "vanguard_rally" => {
                    metrics.rally_triggered = true;
                    for unit in &mut units {
                        if unit.is_alive() && unit.faction == Faction::Vanguard {
                            unit.apply_timed_modifier(
                                &stat_ids.attack,
                                ModifierOp::Multiplicative,
                                1.2,
                                3.0,
                                &catalog.buff_war_banner,
                            );
                            metrics.buffs_applied = metrics.buffs_applied.saturating_add(1);
                        }
                    }
                }
                _ => {}
            }
        }
        let _ = timer_pool.prune_finished();

        let unit_count_now = units.len();
        for idx in 0..unit_count_now {
            if !units[idx].is_alive() {
                continue;
            }
            let enemy_info = find_nearest_enemy(&units, idx);
            let attack_range = units[idx].role.attack_range();
            let base_speed = units[idx].role.base_speed().max(0.1);
            let effective_speed = units[idx]
                .stats
                .get_value(&stat_ids.move_speed)
                .unwrap_or(base_speed)
                .max(0.4);
            let speed_scale = (effective_speed / base_speed) as f32;
            let agent_handle = units[idx].nav_agent;
            let prev_pos = units[idx].pos;

            let next_pos = {
                let nav = app
                    .resources_mut()
                    .get_mut::<NavRuntime>()
                    .expect("NavRuntime registered");
                if let Some((target_idx, dist)) = enemy_info {
                    if dist <= attack_range * 0.9 {
                        let _ = nav.sync_agent_state_clamped(agent_handle, prev_pos, Vec3::ZERO);
                        prev_pos
                    } else {
                        if tick % 15 == 0
                            || nav.agent_state(agent_handle) != Some(AgentState::Moving)
                        {
                            let target_pos = units[target_idx].pos;
                            let _ = nav.set_agent_target(agent_handle, Some(target_pos));
                            if nav
                                .find_path(prev_pos, target_pos)
                                .is_ok_and(|path| !path.is_empty())
                            {
                                metrics.nav_paths_found = metrics.nav_paths_found.saturating_add(1);
                            }
                        }
                        let raw_vel = nav.desired_velocity(agent_handle).unwrap_or(Vec3::ZERO);
                        let scaled_vel = raw_vel * speed_scale;
                        let candidate = prev_pos + scaled_vel * fixed_dt;
                        nav.sync_agent_state_clamped(agent_handle, candidate, scaled_vel)
                            .unwrap_or(prev_pos)
                    }
                } else {
                    prev_pos
                }
            };

            units[idx].pos = next_pos;
            let entity = units[idx].entity;
            if let Ok(mut prev_tf) = app.world_mut().get_mut::<PreviousTransform>(entity) {
                prev_tf.0 = Transform::from_translation(prev_pos);
            }
            if let Ok(mut tf) = app.world_mut().get_mut::<Transform>(entity) {
                tf.translation = next_pos;
            }
        }

        let layered = compute_layered_world_hash(&app);
        assert!(
            layered.verify_world_hash(),
            "tactical_slice LayeredWorldHash self-check failed at tick {tick}"
        );
        hashes.push(layered);
        perf_recorder.record_sample_us(tick_start.elapsed().as_micros() as u64);
    }

    let scene = build_tactical_scene_snapshot(&units, &stat_ids, &metrics, seed, total_ticks);
    let scene_ron = scene
        .to_ron_pretty()
        .expect("serialize tactical arena scene snapshot to RON");
    let decoded_scene = SceneAsset::from_ron_str("scenes/tactical_arena.scene.ron", &scene_ron)
        .expect("deserialize tactical arena scene snapshot from RON");
    assert_eq!(
        scene, decoded_scene,
        "tactical arena RON scene roundtrip must preserve exact equality"
    );

    let tactical_hash = compute_tactical_state_hash(&units, &timer_pool, &metrics);
    let vanguard_alive = units
        .iter()
        .filter(|u| u.faction == Faction::Vanguard && u.is_alive())
        .count();
    let raider_alive = units
        .iter()
        .filter(|u| u.faction == Faction::Raider && u.is_alive())
        .count();
    let all_positions_finite = units.iter().all(|u| u.pos.is_finite() && u.hp.is_finite());

    TacticalRunResult {
        hashes,
        tactical_hash,
        scene_ron,
        metrics,
        vanguard_alive,
        raider_alive,
        perf: perf_recorder.percentiles(),
        all_positions_finite,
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

fn run_contract_v1_mode(cli: &CliConfig) {
    let seed = cli.seed.unwrap_or(TACTICAL_SEED);
    let total_ticks = cli.total_ticks;
    let tick_hz = cli.tick_hz.unwrap_or(DEFAULT_TICK_HZ);
    let unit_count = cli.entities.unwrap_or(DEFAULT_UNIT_COUNT);
    let _scenario = cli.scenario.as_deref().unwrap_or("tactical_slice");

    let wall_start = Instant::now();
    let run = run_tactical_slice(seed, total_ticks, tick_hz, unit_count);
    let wall_elapsed_us = u64::try_from(wall_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let survived_ticks = run.hashes.len() as u64;
    let final_layered = *run.hashes.last().expect("non-empty tactical hash list");
    let assertion_failed = if !run.all_positions_finite {
        Some(String::from("tactical unit state became non-finite"))
    } else if !final_layered.verify_world_hash() {
        Some(String::from("final layered world hash verification failed"))
    } else if run.scene_ron.is_empty() {
        Some(String::from("RON scene snapshot was empty"))
    } else {
        None
    };
    let won = assertion_failed.is_none() && run.vanguard_alive > 0;

    let report = ContractV1Report {
        seed,
        survived_ticks,
        total_ticks,
        won,
        assertion_failed: assertion_failed.as_deref(),
        final_layered: &final_layered,
        percentiles: run.perf,
        wall_elapsed_us,
    };
    println!("{}", format_contract_v1_json(&report));
}

fn main() {
    let cli = parse_cli();
    if cli.contract_version.is_some() {
        run_contract_v1_mode(&cli);
        return;
    }

    let seed = cli.seed.unwrap_or(TACTICAL_SEED);
    let total_ticks = cli.total_ticks;
    let tick_hz = cli.tick_hz.unwrap_or(DEFAULT_TICK_HZ);
    let unit_count = cli.entities.unwrap_or(DEFAULT_UNIT_COUNT);

    let run_a = run_tactical_slice(seed, total_ticks, tick_hz, unit_count);
    let run_b = run_tactical_slice(seed, total_ticks, tick_hz, unit_count);

    assert_eq!(run_a.hashes.len(), total_ticks as usize);
    assert_eq!(run_b.hashes.len(), total_ticks as usize);
    for (idx, (ha, hb)) in run_a.hashes.iter().zip(run_b.hashes.iter()).enumerate() {
        assert_eq!(
            ha,
            hb,
            "tactical_slice LayeredWorldHash diverged at tick {}",
            idx + 1
        );
    }
    assert_eq!(
        run_a.tactical_hash, run_b.tactical_hash,
        "tactical_slice gameplay state hash diverged across dual runs"
    );
    assert_eq!(
        run_a.scene_ron, run_b.scene_ron,
        "tactical_slice RON scene snapshot diverged across dual runs"
    );
    assert!(
        run_a.all_positions_finite,
        "tactical unit positions and health must remain finite"
    );
    assert!(
        run_a.metrics.nav_paths_found >= 1,
        "expected NavRuntime to compute valid paths across cover pillars"
    );
    assert!(
        run_a.metrics.formation_slots_assigned >= 1,
        "expected FormationPlanner to assign tactical slots"
    );
    if total_ticks >= u64::from(tick_hz) * 2 {
        assert!(
            run_a.metrics.rounds_completed >= 2,
            "expected deterministic turn timer to advance multiple rounds"
        );
        assert!(
            run_a.metrics.buffs_applied >= 1,
            "expected GameplayTag/StatModifier buffs to trigger"
        );
        assert!(
            run_a.metrics.rally_triggered,
            "expected one-shot vanguard_rally timer to trigger"
        );
    }
    if total_ticks >= u64::from(tick_hz) * 4 {
        assert!(
            run_a.metrics.strikes_landed >= 1 && run_a.metrics.total_damage_dealt > 0.0,
            "expected tactical squads to engage and deal armor-mitigated damage"
        );
        assert!(
            run_a.metrics.debuffs_applied >= 1,
            "expected armor_shred/crippled debuffs to apply during combat"
        );
    }

    let final_hash = run_a.hashes.last().expect("final tactical hash");
    println!(
        "tactical_slice OK | seed={} | ticks={} | units={} | rounds={} | strikes={} | dmg={:.1} | buffs={} | debuffs={} | dispels={} | nav_paths={} | alive={}/{} | ron_bytes={} | p95={}us | world_hash={}.. | tactical_hash={}..",
        seed,
        total_ticks,
        unit_count,
        run_a.metrics.rounds_completed,
        run_a.metrics.strikes_landed,
        run_a.metrics.total_damage_dealt,
        run_a.metrics.buffs_applied,
        run_a.metrics.debuffs_applied,
        run_a.metrics.dispels_performed,
        run_a.metrics.nav_paths_found,
        run_a.vanguard_alive,
        run_a.raider_alive,
        run_a.scene_ron.len(),
        run_a.perf.p95_us,
        format_hash_prefix(&final_hash.world_hash),
        format_hash_prefix(&run_a.tactical_hash),
    );
}
