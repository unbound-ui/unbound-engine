use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{
    Blake3Hasher, DEFAULT_FIXED_DT, DesyncSearchStrategy, DesyncStatus, DeterministicRng,
    DirtyDomain, EcsError, EngineApp, Entity, EventBus, EventOverflowPolicy, EventReaderCursor,
    EvictionPolicy, FixedTimestepClock, HashLayer, KeyframeSnapshot, LayeredWorldHash,
    PieParticipant, SnapshotTimeline, Stage, TimeMachineDriver, TimeMachineError,
    TimeMachineParticipant, TimeScale, TimelineConfig, Vec3, World, WorldCommandQueue, blake3_hash,
    capture_keyframe_from_participants, diff_snapshot_timelines, diff_timelines, hash_rng_clock,
    restore_keyframe_to_participants,
};

#[derive(Debug, Clone, Copy, PartialEq)]
struct StressPos(Vec3);

#[derive(Debug, Clone, Copy, PartialEq)]
struct StressVel(Vec3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GenMarker {
    wave: u32,
    payload_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EnergyTag(i64);

fn entity_slot_index(entity: Entity) -> u32 {
    (entity.to_bits().get() & 0xFFFF_FFFF) as u32
}

fn entity_generation_bits(entity: Entity) -> u32 {
    (entity.to_bits().get() >> 32) as u32
}

fn run_ten_thousand_entity_churn(seed: u64) -> ([u8; 32], [u8; 32], u64, usize, usize) {
    const INITIAL_ENTITIES: usize = 12_000;
    const CHURN_PER_WAVE: usize = 4_000;
    const WAVES: u32 = 4;

    let mut world = World::new();
    let mut rng = DeterministicRng::new(seed);
    let mut next_payload_id = 1_u64;

    let initial_batch = (0..INITIAL_ENTITIES).map(|idx| {
        let id = next_payload_id;
        next_payload_id += 1;
        let x = (idx % 200) as f32 * 0.25;
        let z = (idx / 200) as f32 * 0.25;
        (
            StressPos(Vec3::new(x, 0.0, z)),
            StressVel(Vec3::new(0.5, 0.0, -0.25)),
            GenMarker {
                wave: 0,
                payload_id: id,
            },
        )
    });

    let mut live: Vec<Entity> = world.spawn_batch(initial_batch);
    assert_eq!(live.len(), INITIAL_ENTITIES);
    assert_eq!(world.alive_count(), INITIAL_ENTITIES);

    let cached_initial = world.query_entities_cached::<&GenMarker>().to_vec();
    assert_eq!(cached_initial.len(), INITIAL_ENTITIES);
    for pair in cached_initial.windows(2) {
        assert!(pair[0].to_bits().get() < pair[1].to_bits().get());
    }

    let mut all_stale: Vec<Entity> = Vec::with_capacity(CHURN_PER_WAVE * WAVES as usize);
    let mut all_stale_bits: BTreeSet<u64> = BTreeSet::new();
    let mut total_reused_slots = 0_usize;
    let mut total_skipped_stale = 0_usize;
    let mut total_skipped_dups = 0_usize;

    for wave in 1..=WAVES {
        rng.shuffle(&mut live);
        let victims: Vec<Entity> = live.drain(..CHURN_PER_WAVE).collect();
        let mut freed_slots: BTreeSet<u32> = BTreeSet::new();

        let mut queue = WorldCommandQueue::new();
        for (idx, &entity) in victims.iter().enumerate() {
            freed_slots.insert(entity_slot_index(entity));
            queue.despawn(entity);
            if idx % 500 == 0 {
                queue.despawn(entity);
            }
        }
        for &stale in all_stale.iter().take(64) {
            queue.despawn(stale);
            queue.insert_one(stale, EnergyTag(i64::from(wave)));
        }

        let report = world.flush_command_queue(&mut queue);
        assert_eq!(report.despawned_entities.len(), CHURN_PER_WAVE);
        assert_eq!(report.skipped_duplicate_despawns, CHURN_PER_WAVE / 500);
        assert_eq!(report.skipped_stale_handles, all_stale.len().min(64) * 2);
        total_skipped_stale += report.skipped_stale_handles;
        total_skipped_dups += report.skipped_duplicate_despawns;
        assert_eq!(world.alive_count(), INITIAL_ENTITIES - CHURN_PER_WAVE);

        for &victim in &victims {
            assert!(!world.is_alive(victim));
            assert!(!world.contains(victim));
            assert!(matches!(
                world.get::<GenMarker>(victim),
                Err(EcsError::NoSuchEntity(e)) if e == victim
            ));
            assert!(matches!(
                world.despawn(victim),
                Err(EcsError::NoSuchEntity(e)) if e == victim
            ));
            assert!(all_stale_bits.insert(victim.to_bits().get()));
            all_stale.push(victim);
        }

        let respawn_batch = (0..CHURN_PER_WAVE).map(|i| {
            let id = next_payload_id;
            next_payload_id += 1;
            let vx = rng.range_f32(-2.0, 2.0);
            let vz = rng.range_f32(-2.0, 2.0);
            (
                StressPos(Vec3::new(i as f32 * 0.1, wave as f32, 0.0)),
                StressVel(Vec3::new(vx, 0.0, vz)),
                GenMarker {
                    wave,
                    payload_id: id,
                },
            )
        });
        let respawned = world.spawn_batch(respawn_batch);
        assert_eq!(respawned.len(), CHURN_PER_WAVE);
        assert_eq!(world.alive_count(), INITIAL_ENTITIES);

        let mut reused_this_wave = 0_usize;
        for &entity in &respawned {
            let bits = entity.to_bits().get();
            assert!(
                !all_stale_bits.contains(&bits),
                "ABA violation: respawned entity reused exact stale handle bits"
            );
            if freed_slots.contains(&entity_slot_index(entity)) {
                reused_this_wave += 1;
                assert!(entity_generation_bits(entity) > 0);
            }
            let marker = *world.get::<GenMarker>(entity).expect("live marker");
            assert_eq!(marker.wave, wave);
        }
        assert!(
            reused_this_wave > 0,
            "expected slot reuse after batch despawn"
        );
        total_reused_slots += reused_this_wave;
        live.extend(respawned);

        for &stale in all_stale.iter().step_by(17) {
            assert!(!world.is_alive(stale));
            assert!(matches!(
                world.get::<GenMarker>(stale),
                Err(EcsError::NoSuchEntity(e)) if e == stale
            ));
            assert!(matches!(
                world.get_mut::<StressPos>(stale),
                Err(EcsError::NoSuchEntity(e)) if e == stale
            ));
            assert!(matches!(
                world.insert_one(stale, EnergyTag(999)),
                Err(EcsError::NoSuchEntity(e)) if e == stale
            ));
            assert!(matches!(
                world.remove_one::<GenMarker>(stale),
                Err(EcsError::NoSuchEntity(e)) if e == stale
            ));
        }

        let cached = world
            .query_entities_cached::<(&StressPos, &GenMarker)>()
            .to_vec();
        assert_eq!(cached.len(), INITIAL_ENTITIES);
        for pair in cached.windows(2) {
            assert!(pair[0].to_bits().get() < pair[1].to_bits().get());
        }
    }

    for &stale in &all_stale {
        assert!(!world.is_alive(stale));
    }

    let sorted = world
        .query_entities_cached::<(&StressPos, &StressVel, &GenMarker)>()
        .to_vec();
    assert_eq!(sorted.len(), INITIAL_ENTITIES);

    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(world.structural_epoch());
    hasher.write_u64(sorted.len() as u64);
    for &entity in &sorted {
        let pos = *world.get::<StressPos>(entity).expect("pos");
        let vel = *world.get::<StressVel>(entity).expect("vel");
        let marker = *world.get::<GenMarker>(entity).expect("marker");
        hasher.write_u64(entity.to_bits().get());
        hasher.write_vec3(pos.0);
        hasher.write_vec3(vel.0);
        hasher.write_u32(marker.wave);
        hasher.write_u64(marker.payload_id);
    }

    assert!(total_reused_slots >= CHURN_PER_WAVE);
    assert!(total_skipped_stale > 0);
    assert!(total_skipped_dups > 0);

    (
        hasher.finalize(),
        world.query_cache().state_hash(),
        world.structural_epoch(),
        total_reused_slots,
        all_stale.len(),
    )
}

#[test]
fn ecs_ten_thousand_entity_churn_aba_guard_and_slot_reuse() {
    let seed = 0xABA0_2026_1200_0001;
    let (hash_a, cache_a, epoch_a, reused_a, stale_a) = run_ten_thousand_entity_churn(seed);
    let (hash_b, cache_b, epoch_b, reused_b, stale_b) = run_ten_thousand_entity_churn(seed);

    assert_eq!(hash_a, hash_b);
    assert_eq!(cache_a, cache_b);
    assert_eq!(epoch_a, epoch_b);
    assert_eq!(reused_a, reused_b);
    assert_eq!(stale_a, 16_000);
    assert_eq!(stale_b, 16_000);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PipeCommand {
    target_slot: usize,
    impulse_millimeters: i32,
    energy_delta: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PipeOutcome {
    tick: u64,
    active_count: u32,
    checksum: u64,
}

#[derive(Default)]
struct PipeTrace {
    entries: Vec<(u64, &'static str)>,
    tick_hashes: BTreeMap<u64, LayeredWorldHash>,
    cmd_cursor: EventReaderCursor<PipeCommand>,
    outcome_cursor: EventReaderCursor<PipeOutcome>,
    observed_outcomes: u64,
    render_frames: u64,
}

fn hash_pipe_world(world: &World) -> [u8; 32] {
    let entities = world.query_entities_sorted::<(&StressPos, &StressVel, &EnergyTag)>();
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(entities.len() as u64);
    for entity in entities {
        let pos = *world.get::<StressPos>(entity).expect("pos");
        let vel = *world.get::<StressVel>(entity).expect("vel");
        let energy = *world.get::<EnergyTag>(entity).expect("energy");
        hasher.write_u64(entity.to_bits().get());
        hasher.write_vec3(pos.0);
        hasher.write_vec3(vel.0);
        hasher.write_i64(energy.0);
    }
    hasher.finalize()
}

type PipelineRunOutput = (
    [u8; 32],
    Vec<(u64, &'static str)>,
    BTreeMap<u64, LayeredWorldHash>,
    [u8; 32],
    [u8; 32],
    u64,
);

fn run_multi_stage_pipeline(seed: u64) -> PipelineRunOutput {
    let clock = FixedTimestepClock::new(DEFAULT_FIXED_DT, 0.05);
    let mut app = EngineApp::with_clock(clock);
    app.insert_resource(DeterministicRng::new(seed))
        .insert_resource(PipeTrace::default())
        .register_event_with_policy::<PipeCommand>(Some(128), EventOverflowPolicy::DropOldest)
        .register_event_with_policy::<PipeOutcome>(Some(32), EventOverflowPolicy::DropOldest);

    app.add_system_with_order(Stage::RenderExtract, 10, "render_late", |ctx| {
        let trace = ctx.resources.get_mut::<PipeTrace>().expect("trace");
        trace.entries.push((ctx.time.tick, "render_late"));
        trace.render_frames += 1;
    })
    .add_system_with_order(Stage::RenderExtract, -10, "render_early", |ctx| {
        let trace = ctx.resources.get_mut::<PipeTrace>().expect("trace");
        trace.entries.push((ctx.time.tick, "render_early"));
    })
    .add_system_with_order(Stage::Update, 5, "update_consume_outcomes", |ctx| {
        let trace = ctx.resources.get_mut::<PipeTrace>().expect("trace");
        trace
            .entries
            .push((ctx.time.tick, "update_consume_outcomes"));
        let count = trace.outcome_cursor.read_from_registry(ctx.events).count() as u64;
        trace.observed_outcomes += count;
    })
    .add_system_with_order(Stage::Update, -5, "update_prepare", |ctx| {
        let trace = ctx.resources.get_mut::<PipeTrace>().expect("trace");
        trace.entries.push((ctx.time.tick, "update_prepare"));
    })
    .add_system_with_order(Stage::FixedUpdate, i32::MAX, "fixed_snapshot_hash", |ctx| {
        let ecs_hash = hash_pipe_world(ctx.world);
        let input_hash = ctx
            .events
            .state_hash_of::<PipeCommand, _>(|h, cmd| {
                h.write_u64(cmd.target_slot as u64);
                h.write_i32(cmd.impulse_millimeters);
                h.write_i64(cmd.energy_delta);
            })
            .unwrap_or([0; 32]);
        let outcome_hash = ctx
            .events
            .state_hash_of::<PipeOutcome, _>(|h, out| {
                h.write_u64(out.tick);
                h.write_u32(out.active_count);
                h.write_u64(out.checksum);
            })
            .unwrap_or([0; 32]);
        let rng_state = ctx
            .resources
            .get::<DeterministicRng>()
            .expect("rng")
            .state();
        let mut rng_hasher = Blake3Hasher::new();
        rng_hasher.write_u64(rng_state);
        rng_hasher.write_u64(ctx.time.tick);
        let layered = LayeredWorldHash::from_layers(
            ecs_hash,
            outcome_hash,
            blake3_hash(b"pipe-nav"),
            input_hash,
            rng_hasher.finalize(),
            blake3_hash(b"pipe-anim"),
        );
        let trace = ctx.resources.get_mut::<PipeTrace>().expect("trace");
        trace.entries.push((ctx.time.tick, "fixed_snapshot_hash"));
        trace.tick_hashes.insert(ctx.time.tick, layered);
    })
    .add_system_with_order(Stage::FixedUpdate, 50, "fixed_emit_outcomes", |ctx| {
        let entities = ctx.world.query_entities_cached::<&EnergyTag>().to_vec();
        let mut checksum = 0_u64;
        for &entity in &entities {
            let energy = ctx.world.get::<EnergyTag>(entity).expect("energy").0;
            checksum = checksum.wrapping_add(energy as u64 ^ entity.to_bits().get());
            ctx.dirty.mark(DirtyDomain::Transform, entity);
        }
        ctx.events.send(PipeOutcome {
            tick: ctx.time.tick,
            active_count: entities.len() as u32,
            checksum,
        });
        ctx.resources
            .get_mut::<PipeTrace>()
            .expect("trace")
            .entries
            .push((ctx.time.tick, "fixed_emit_outcomes"));
    })
    .add_system_with_order(Stage::FixedUpdate, 0, "fixed_integrate_tie_a", |ctx| {
        let dt = ctx.time.fixed_dt;
        let entities = ctx
            .world
            .query_entities_cached::<(&StressPos, &StressVel)>()
            .to_vec();
        for entity in entities {
            let vel = *ctx.world.get::<StressVel>(entity).expect("vel");
            let mut pos = ctx.world.get_mut::<StressPos>(entity).expect("pos");
            pos.0 += vel.0 * dt;
        }
        ctx.resources
            .get_mut::<PipeTrace>()
            .expect("trace")
            .entries
            .push((ctx.time.tick, "fixed_integrate_tie_a"));
    })
    .add_system_with_order(Stage::FixedUpdate, 0, "fixed_clamp_tie_b", |ctx| {
        ctx.world.for_each_cached_mut::<StressPos>(|_, pos| {
            pos.0.x = pos.0.x.clamp(-256.0, 256.0);
            pos.0.y = pos.0.y.clamp(-256.0, 256.0);
            pos.0.z = pos.0.z.clamp(-256.0, 256.0);
        });
        ctx.resources
            .get_mut::<PipeTrace>()
            .expect("trace")
            .entries
            .push((ctx.time.tick, "fixed_clamp_tie_b"));
    })
    .add_system_with_order(Stage::FixedUpdate, -50, "fixed_apply_forces", |ctx| {
        let mut rng_copy = *ctx.resources.get::<DeterministicRng>().expect("rng");
        ctx.world.for_each_cached_mut::<StressVel>(|_, vel| {
            let ax = rng_copy.range_f32(-0.5, 0.5);
            let az = rng_copy.range_f32(-0.5, 0.5);
            vel.0.x = (vel.0.x + ax) * 0.98;
            vel.0.z = (vel.0.z + az) * 0.98;
        });
        *ctx.resources.get_mut::<DeterministicRng>().expect("rng") = rng_copy;
        ctx.resources
            .get_mut::<PipeTrace>()
            .expect("trace")
            .entries
            .push((ctx.time.tick, "fixed_apply_forces"));
    })
    .add_system_with_order(Stage::FixedUpdate, i32::MIN, "fixed_ingest_cmds", |ctx| {
        let cmds: Vec<PipeCommand> = {
            let trace = ctx.resources.get_mut::<PipeTrace>().expect("trace");
            trace.entries.push((ctx.time.tick, "fixed_ingest_cmds"));
            trace
                .cmd_cursor
                .read_from_registry(ctx.events)
                .copied()
                .collect()
        };
        let entities = ctx
            .world
            .query_entities_cached::<(&StressVel, &EnergyTag)>()
            .to_vec();
        if !entities.is_empty() {
            for cmd in cmds {
                let target = entities[cmd.target_slot % entities.len()];
                let impulse = cmd.impulse_millimeters as f32 * 0.001;
                ctx.world.get_mut::<StressVel>(target).expect("vel").0.x += impulse;
                ctx.world.get_mut::<EnergyTag>(target).expect("energy").0 += cmd.energy_delta;
            }
        }
    })
    .add_system_with_order(Stage::Init, 0, "init_spawn_actors", |ctx| {
        let batch = (0..64_u32).map(|idx| {
            (
                StressPos(Vec3::new(idx as f32, 0.0, -(idx as f32))),
                StressVel(Vec3::new(0.25, 0.0, 0.125)),
                EnergyTag(100 + i64::from(idx)),
            )
        });
        let _ = ctx.world.spawn_batch(batch);
        ctx.resources
            .get_mut::<PipeTrace>()
            .expect("trace")
            .entries
            .push((ctx.time.tick, "init_spawn_actors"));
    });

    let diag = app.schedule_diagnostics();
    assert!(!diag.has_duplicates());
    assert!(diag.empty_stages.is_empty());
    assert_eq!(
        diag.stage_system_names(Stage::FixedUpdate),
        vec![
            "fixed_ingest_cmds",
            "fixed_apply_forces",
            "fixed_integrate_tie_a",
            "fixed_clamp_tie_b",
            "fixed_emit_outcomes",
            "fixed_snapshot_hash",
        ]
    );
    assert_eq!(
        diag.stage_system_names(Stage::Update),
        vec!["update_prepare", "update_consume_outcomes"]
    );
    assert_eq!(
        diag.stage_system_names(Stage::RenderExtract),
        vec!["render_early", "render_late"]
    );

    let schedule_hash = app.schedule_hash();
    let mut feeder = DeterministicRng::new(seed ^ 0xFEED_0001);
    let frame_deltas: [f32; 28] = [
        0.008,
        0.010,
        DEFAULT_FIXED_DT,
        0.033_333_335,
        0.0,
        0.25,
        0.016_666_668,
        0.004,
        0.025,
        0.050,
        0.016_666_668,
        0.016_666_668,
        0.005,
        0.040,
        0.016_666_668,
        0.016_666_668,
        0.016_666_668,
        0.008,
        0.012,
        0.020,
        0.035,
        0.016_666_668,
        0.016_666_668,
        0.050,
        0.006,
        0.018,
        0.016_666_668,
        0.016_666_668,
    ];

    for (frame_idx, &dt) in frame_deltas.iter().enumerate() {
        if frame_idx == 10 {
            app.clock_mut().set_time_scale_typed(TimeScale::new(0.5));
        } else if frame_idx == 16 {
            app.clock_mut().set_time_scale_typed(TimeScale::new(2.0));
        } else if frame_idx == 22 {
            app.clock_mut().set_time_scale_typed(TimeScale::NORMAL);
        }

        let burst = 2 + feeder.next_usize(6);
        for _ in 0..burst {
            app.events_mut().send(PipeCommand {
                target_slot: feeder.next_usize(64),
                impulse_millimeters: (feeder.next_u64() % 401) as i32 - 200,
                energy_delta: (feeder.next_u64() % 21) as i64 - 10,
            });
        }
        let _ = app.step_frame(dt);
    }

    app.step_fixed_ticks(16);

    let event_hash = app
        .events()
        .state_hash_of::<PipeOutcome, _>(|h, out| {
            h.write_u64(out.tick);
            h.write_u32(out.active_count);
            h.write_u64(out.checksum);
        })
        .expect("outcome bus");
    let cache_hash = app.world().query_cache().state_hash();
    let trace = app.resources().get::<PipeTrace>().expect("trace");

    assert!(trace.tick_hashes.len() >= 45);
    assert!(trace.observed_outcomes > 0);
    assert_eq!(trace.render_frames, app.frame_count());

    (
        schedule_hash,
        trace.entries.clone(),
        trace.tick_hashes.clone(),
        event_hash,
        cache_hash,
        app.tick(),
    )
}

#[test]
fn multi_stage_fixed_update_schedule_topology_and_dual_run_zero_drift() {
    let seed = 0x5C4E_D01E_2026_7777;
    let (sched_a, trace_a, hashes_a, ev_a, cache_a, ticks_a) = run_multi_stage_pipeline(seed);
    let (sched_b, trace_b, hashes_b, ev_b, cache_b, ticks_b) = run_multi_stage_pipeline(seed);

    assert_eq!(sched_a, sched_b);
    assert_eq!(ticks_a, ticks_b);
    assert_eq!(trace_a, trace_b);
    assert_eq!(ev_a, ev_b);
    assert_eq!(cache_a, cache_b);
    assert_eq!(hashes_a.len(), hashes_b.len());

    let diff_identical = diff_timelines(&hashes_a, &hashes_b, DesyncSearchStrategy::Binary);
    assert_eq!(diff_identical.status, DesyncStatus::Synchronized);
    assert_eq!(diff_identical.first_divergent_tick, None);
    assert_eq!(diff_identical.first_divergent_layer, None);

    assert_eq!(trace_a[0], (0, "init_spawn_actors"));
    let fixed_for_tick_1: Vec<&'static str> = trace_a
        .iter()
        .filter(|(t, name)| *t == 1 && name.starts_with("fixed_"))
        .map(|(_, name)| *name)
        .collect();
    assert_eq!(
        fixed_for_tick_1,
        vec![
            "fixed_ingest_cmds",
            "fixed_apply_forces",
            "fixed_integrate_tie_a",
            "fixed_clamp_tie_b",
            "fixed_emit_outcomes",
            "fixed_snapshot_hash",
        ]
    );

    let (_, _, hashes_perturbed, _, _, _) = run_multi_stage_pipeline(seed ^ 1);
    let diff_diverged = diff_timelines(&hashes_a, &hashes_perturbed, DesyncSearchStrategy::Binary);
    assert_eq!(diff_diverged.status, DesyncStatus::Diverged);
    assert_eq!(diff_diverged.first_divergent_tick, Some(1));
    assert!(diff_diverged.first_divergent_layer.is_some());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StableId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StormActor {
    px: i64,
    py: i64,
    vx: i32,
    vy: i32,
    energy: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StormEvent {
    Spawn { id: u64, px: i64, py: i64 },
    Despawn { slot_pick: u32 },
    Impulse { slot_pick: u32, dvx: i32, dvy: i32 },
    EnergyPulse { slot_pick: u32, delta: i64 },
}

impl StormEvent {
    fn encode_into(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Spawn { id, px, py } => {
                out.push(1);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&px.to_le_bytes());
                out.extend_from_slice(&py.to_le_bytes());
            }
            Self::Despawn { slot_pick } => {
                out.push(2);
                out.extend_from_slice(&slot_pick.to_le_bytes());
            }
            Self::Impulse {
                slot_pick,
                dvx,
                dvy,
            } => {
                out.push(3);
                out.extend_from_slice(&slot_pick.to_le_bytes());
                out.extend_from_slice(&dvx.to_le_bytes());
                out.extend_from_slice(&dvy.to_le_bytes());
            }
            Self::EnergyPulse { slot_pick, delta } => {
                out.push(4);
                out.extend_from_slice(&slot_pick.to_le_bytes());
                out.extend_from_slice(&delta.to_le_bytes());
            }
        }
    }
}

fn encode_event_batch(events: &[StormEvent]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + events.len() * 25);
    out.extend_from_slice(&(events.len() as u32).to_le_bytes());
    for event in events {
        event.encode_into(&mut out);
    }
    out
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("u32"))
}

fn read_i32_le(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("i32"))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("u64"))
}

fn read_i64_le(bytes: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("i64"))
}

fn decode_event_batch(bytes: &[u8]) -> Result<Vec<StormEvent>, TimeMachineError> {
    if bytes.len() < 4 {
        return Err(TimeMachineError::DriverError {
            tick: 0,
            detail: "truncated event batch header".to_owned(),
        });
    }
    let count = read_u32_le(bytes, 0) as usize;
    let mut cursor = 4_usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor >= bytes.len() {
            return Err(TimeMachineError::DriverError {
                tick: 0,
                detail: "unexpected EOF decoding event".to_owned(),
            });
        }
        let tag = bytes[cursor];
        cursor += 1;
        let event = match tag {
            1 => {
                if cursor + 24 > bytes.len() {
                    return Err(TimeMachineError::DriverError {
                        tick: 0,
                        detail: "truncated Spawn event".to_owned(),
                    });
                }
                let id = read_u64_le(bytes, cursor);
                let px = read_i64_le(bytes, cursor + 8);
                let py = read_i64_le(bytes, cursor + 16);
                cursor += 24;
                StormEvent::Spawn { id, px, py }
            }
            2 => {
                if cursor + 4 > bytes.len() {
                    return Err(TimeMachineError::DriverError {
                        tick: 0,
                        detail: "truncated Despawn event".to_owned(),
                    });
                }
                let slot_pick = read_u32_le(bytes, cursor);
                cursor += 4;
                StormEvent::Despawn { slot_pick }
            }
            3 => {
                if cursor + 12 > bytes.len() {
                    return Err(TimeMachineError::DriverError {
                        tick: 0,
                        detail: "truncated Impulse event".to_owned(),
                    });
                }
                let slot_pick = read_u32_le(bytes, cursor);
                let dvx = read_i32_le(bytes, cursor + 4);
                let dvy = read_i32_le(bytes, cursor + 8);
                cursor += 12;
                StormEvent::Impulse {
                    slot_pick,
                    dvx,
                    dvy,
                }
            }
            4 => {
                if cursor + 12 > bytes.len() {
                    return Err(TimeMachineError::DriverError {
                        tick: 0,
                        detail: "truncated EnergyPulse event".to_owned(),
                    });
                }
                let slot_pick = read_u32_le(bytes, cursor);
                let delta = read_i64_le(bytes, cursor + 4);
                cursor += 12;
                StormEvent::EnergyPulse { slot_pick, delta }
            }
            other => {
                return Err(TimeMachineError::DriverError {
                    tick: 0,
                    detail: format!("unknown event tag {other}"),
                });
            }
        };
        out.push(event);
    }
    Ok(out)
}

fn generate_seeded_event_burst(
    rng: &mut DeterministicRng,
    next_id: &mut u64,
    tick: u64,
) -> Vec<StormEvent> {
    let count = 35 + rng.next_usize(45);
    let mut batch = Vec::with_capacity(count);
    for _ in 0..count {
        let roll = rng.next_usize(100);
        let ev = if roll < 22 {
            let id = *next_id;
            *next_id += 1;
            let px = (rng.next_u64() % 2001) as i64 - 1000;
            let py = (rng.next_u64() % 2001) as i64 - 1000;
            StormEvent::Spawn { id, px, py }
        } else if roll < 36 {
            StormEvent::Despawn {
                slot_pick: (rng.next_u64() as u32).wrapping_add(tick as u32),
            }
        } else if roll < 70 {
            StormEvent::Impulse {
                slot_pick: rng.next_u64() as u32,
                dvx: (rng.next_u64() % 19) as i32 - 9,
                dvy: (rng.next_u64() % 19) as i32 - 9,
            }
        } else {
            StormEvent::EnergyPulse {
                slot_pick: rng.next_u64() as u32,
                delta: (rng.next_u64() % 31) as i64 - 15,
            }
        };
        batch.push(ev);
    }
    batch
}

struct EcsStormParticipant {
    world: World,
    index: BTreeMap<u64, Entity>,
}

impl EcsStormParticipant {
    fn new() -> Self {
        Self {
            world: World::new(),
            index: BTreeMap::new(),
        }
    }

    fn spawn_actor(&mut self, id: u64, actor: StormActor) {
        if let Some(old) = self.index.remove(&id) {
            let _ = self.world.despawn(old);
        }
        let entity = self.world.spawn((StableId(id), actor));
        self.index.insert(id, entity);
    }

    fn despawn_by_pick(&mut self, slot_pick: u32) {
        if self.index.is_empty() {
            return;
        }
        let pos = (slot_pick as usize) % self.index.len();
        if let Some(&id) = self.index.keys().nth(pos)
            && let Some(entity) = self.index.remove(&id)
        {
            let _ = self.world.despawn(entity);
        }
    }

    fn mutate_by_pick(&mut self, slot_pick: u32, f: impl FnOnce(&mut StormActor)) {
        if self.index.is_empty() {
            return;
        }
        let pos = (slot_pick as usize) % self.index.len();
        if let Some(&id) = self.index.keys().nth(pos)
            && let Some(&entity) = self.index.get(&id)
            && let Ok(mut actor) = self.world.get_mut::<StormActor>(entity)
        {
            f(&mut actor);
        }
    }

    fn integrate_all(&mut self, rng: &mut DeterministicRng) {
        let ids: Vec<u64> = self.index.keys().copied().collect();
        for id in ids {
            let drift = (rng.next_u64() % 5) as i64 - 2;
            if let Some(&entity) = self.index.get(&id)
                && let Ok(mut actor) = self.world.get_mut::<StormActor>(entity)
            {
                actor.px = actor.px.wrapping_add(i64::from(actor.vx) + drift);
                actor.py = actor.py.wrapping_add(i64::from(actor.vy) - drift);
                actor.energy = actor.energy.wrapping_add(1);
            }
        }
    }
}

impl PieParticipant for EcsStormParticipant {
    fn participant_name(&self) -> &'static str {
        "storm_ecs"
    }

    fn capture_pie_snapshot(&mut self) {}

    fn reset_pie_state(&mut self) {
        self.world.clear();
        self.index.clear();
    }

    fn restore_pie_snapshot(&mut self) {}

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.index.len() as u64);
        for (&id, &entity) in &self.index {
            let actor = *self.world.get::<StormActor>(entity).expect("actor");
            hasher.write_u64(id);
            hasher.write_i64(actor.px);
            hasher.write_i64(actor.py);
            hasher.write_i32(actor.vx);
            hasher.write_i32(actor.vy);
            hasher.write_i64(actor.energy);
        }
        hasher.finalize()
    }
}

impl TimeMachineParticipant for EcsStormParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Ecs
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.index.len() * 40);
        out.extend_from_slice(&(self.index.len() as u64).to_le_bytes());
        for (&id, &entity) in &self.index {
            let actor = *self.world.get::<StormActor>(entity).expect("actor");
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&actor.px.to_le_bytes());
            out.extend_from_slice(&actor.py.to_le_bytes());
            out.extend_from_slice(&actor.vx.to_le_bytes());
            out.extend_from_slice(&actor.vy.to_le_bytes());
            out.extend_from_slice(&actor.energy.to_le_bytes());
        }
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.len() < 8 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: "storm_ecs".to_owned(),
                detail: "missing count header".to_owned(),
            });
        }
        let count = read_u64_le(bytes, 0) as usize;
        if bytes.len() != 8 + count * 40 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: "storm_ecs".to_owned(),
                detail: format!("expected {} bytes, got {}", 8 + count * 40, bytes.len()),
            });
        }
        self.world.clear();
        self.index.clear();
        let mut cursor = 8_usize;
        for _ in 0..count {
            let id = read_u64_le(bytes, cursor);
            let px = read_i64_le(bytes, cursor + 8);
            let py = read_i64_le(bytes, cursor + 16);
            let vx = read_i32_le(bytes, cursor + 24);
            let vy = read_i32_le(bytes, cursor + 28);
            let energy = read_i64_le(bytes, cursor + 32);
            cursor += 40;
            self.spawn_actor(
                id,
                StormActor {
                    px,
                    py,
                    vx,
                    vy,
                    energy,
                },
            );
        }
        Ok(())
    }
}

struct EventStormState {
    bus: EventBus<StormEvent>,
    cursor: EventReaderCursor<StormEvent>,
    processed_total: u64,
    dropped_observed: u64,
}

impl EventStormState {
    fn new() -> Self {
        Self {
            bus: EventBus::with_capacity_limit(48, EventOverflowPolicy::DropOldest),
            cursor: EventReaderCursor::new(),
            processed_total: 0,
            dropped_observed: 0,
        }
    }
}

struct CanonicalEventParticipant {
    processed_total: u64,
    dropped_observed: u64,
}

impl PieParticipant for CanonicalEventParticipant {
    fn participant_name(&self) -> &'static str {
        "storm_events_canonical"
    }

    fn capture_pie_snapshot(&mut self) {}

    fn reset_pie_state(&mut self) {
        self.processed_total = 0;
        self.dropped_observed = 0;
    }

    fn restore_pie_snapshot(&mut self) {}

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.processed_total);
        hasher.write_u64(self.dropped_observed);
        hasher.finalize()
    }
}

impl TimeMachineParticipant for CanonicalEventParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Input
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&self.processed_total.to_le_bytes());
        out.extend_from_slice(&self.dropped_observed.to_le_bytes());
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.len() != 16 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: "storm_events_canonical".to_owned(),
                detail: format!("expected 16 bytes, got {}", bytes.len()),
            });
        }
        self.processed_total = read_u64_le(bytes, 0);
        self.dropped_observed = read_u64_le(bytes, 8);
        Ok(())
    }
}

struct RngClockParticipant {
    rng: DeterministicRng,
    clock: FixedTimestepClock,
}

impl RngClockParticipant {
    fn new(seed: u64) -> Self {
        Self {
            rng: DeterministicRng::new(seed),
            clock: FixedTimestepClock::default(),
        }
    }
}

impl PieParticipant for RngClockParticipant {
    fn participant_name(&self) -> &'static str {
        "storm_rng_clock"
    }

    fn capture_pie_snapshot(&mut self) {}

    fn reset_pie_state(&mut self) {
        self.clock.reset();
    }

    fn restore_pie_snapshot(&mut self) {}

    fn state_hash(&self) -> [u8; 32] {
        hash_rng_clock(&self.rng, &self.clock)
    }
}

impl TimeMachineParticipant for RngClockParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::RngClock
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&self.rng.state().to_le_bytes());
        out.extend_from_slice(&self.clock.step_count().to_le_bytes());
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.len() != 16 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: "storm_rng_clock".to_owned(),
                detail: format!("expected 16 bytes, got {}", bytes.len()),
            });
        }
        let rng_state = read_u64_le(bytes, 0);
        let steps = read_u64_le(bytes, 8);
        self.rng = DeterministicRng::new(rng_state);
        self.clock = FixedTimestepClock::default();
        for _ in 0..steps {
            self.clock.advance_one_fixed_step();
        }
        Ok(())
    }
}

struct EventStormSim {
    ecs: EcsStormParticipant,
    events: EventStormState,
    rng_clock: RngClockParticipant,
}

impl EventStormSim {
    fn new(seed: u64) -> Self {
        let mut sim = Self {
            ecs: EcsStormParticipant::new(),
            events: EventStormState::new(),
            rng_clock: RngClockParticipant::new(seed),
        };
        for id in 1..=24_u64 {
            sim.ecs.spawn_actor(
                id,
                StormActor {
                    px: (id as i64) * 10,
                    py: -(id as i64) * 5,
                    vx: 1,
                    vy: -1,
                    energy: 100,
                },
            );
        }
        sim
    }

    fn apply_tick_events(&mut self, events: &[StormEvent]) -> LayeredWorldHash {
        self.rng_clock.clock.advance_one_fixed_step();
        self.events.bus.extend(events.iter().copied());
        let accepted_batch: Vec<StormEvent> =
            self.events.cursor.read(&self.events.bus).copied().collect();
        self.events.processed_total += accepted_batch.len() as u64;
        self.events.dropped_observed += self.events.bus.dropped_current();

        for event in accepted_batch {
            match event {
                StormEvent::Spawn { id, px, py } => {
                    self.ecs.spawn_actor(
                        id,
                        StormActor {
                            px,
                            py,
                            vx: 0,
                            vy: 0,
                            energy: 50,
                        },
                    );
                }
                StormEvent::Despawn { slot_pick } => {
                    self.ecs.despawn_by_pick(slot_pick);
                }
                StormEvent::Impulse {
                    slot_pick,
                    dvx,
                    dvy,
                } => {
                    self.ecs.mutate_by_pick(slot_pick, |actor| {
                        actor.vx = actor.vx.saturating_add(dvx);
                        actor.vy = actor.vy.saturating_add(dvy);
                    });
                }
                StormEvent::EnergyPulse { slot_pick, delta } => {
                    self.ecs.mutate_by_pick(slot_pick, |actor| {
                        actor.energy = actor.energy.saturating_add(delta);
                    });
                }
            }
        }

        self.ecs.integrate_all(&mut self.rng_clock.rng);
        self.events.bus.swap_buffers();
        self.current_world_hash()
    }

    fn compute_hash_components(&self) -> LayeredWorldHash {
        let mut layers = BTreeMap::new();
        layers.insert(HashLayer::Ecs, self.ecs.state_hash());
        layers.insert(HashLayer::RngClock, self.rng_clock.state_hash());
        let mut ev_hasher = Blake3Hasher::new();
        ev_hasher.write_u64(self.events.processed_total);
        ev_hasher.write_u64(self.events.dropped_observed);
        layers.insert(HashLayer::Input, ev_hasher.finalize());
        LayeredWorldHash::from_layer_map(&layers)
    }
}

impl TimeMachineDriver for EventStormSim {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        let mut ev_proxy = CanonicalEventParticipant {
            processed_total: 0,
            dropped_observed: 0,
        };
        let mut participants: [&mut dyn TimeMachineParticipant; 3] =
            [&mut self.ecs, &mut ev_proxy, &mut self.rng_clock];
        let _ = restore_keyframe_to_participants(snapshot, &mut participants)?;
        self.events.bus = EventBus::with_capacity_limit(48, EventOverflowPolicy::DropOldest);
        self.events.cursor = EventReaderCursor::new();
        self.events.processed_total = ev_proxy.processed_total;
        self.events.dropped_observed = ev_proxy.dropped_observed;
        Ok(())
    }

    fn step_tick(
        &mut self,
        _tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        let events = match recorded_input {
            Some(bytes) => decode_event_batch(bytes)?,
            None => Vec::new(),
        };
        Ok(self.apply_tick_events(&events))
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        self.compute_hash_components()
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        let mut ev_proxy = CanonicalEventParticipant {
            processed_total: self.events.processed_total,
            dropped_observed: self.events.dropped_observed,
        };
        let mut participants: [&mut dyn TimeMachineParticipant; 3] =
            [&mut self.ecs, &mut ev_proxy, &mut self.rng_clock];
        capture_keyframe_from_participants(tick, &mut participants)
    }
}

#[test]
fn seeded_event_storm_time_machine_replay_and_snapshot_restore_consistency() {
    const TOTAL_TICKS: u64 = 120;
    let sim_seed = 0x570A_2026_CAFE_BEEF;
    let event_seed = 0xE7E0_2026_1234_5678;

    let cfg = TimelineConfig::new(
        12,
        8,
        4 * 1024 * 1024,
        EvictionPolicy::SparseMinGap {
            min_protected_recent: 3,
        },
        true,
    );
    let mut timeline = SnapshotTimeline::new(1, cfg).expect("valid timeline config");
    let mut sim = EventStormSim::new(sim_seed);

    let kf0 = sim.capture_keyframe(0).expect("capture kf 0");
    let _ = timeline.record_keyframe(kf0).expect("record kf 0");

    let mut event_rng = DeterministicRng::new(event_seed);
    let mut next_spawn_id = 1_000_u64;
    let mut total_injected_events = 0_usize;

    for tick in 1..=TOTAL_TICKS {
        let batch = generate_seeded_event_burst(&mut event_rng, &mut next_spawn_id, tick);
        total_injected_events += batch.len();
        let encoded = encode_event_batch(&batch);
        timeline.record_input(tick, encoded.clone());
        let hash = sim
            .step_tick(tick, Some(&encoded))
            .expect("step storm tick");
        timeline.record_tick_hash(tick, hash).expect("record hash");
        if timeline.should_capture_keyframe(tick) {
            let kf = sim.capture_keyframe(tick).expect("capture kf");
            let _ = timeline.record_keyframe(kf).expect("record kf");
        }
    }

    assert!(total_injected_events >= 4_500);
    assert!(sim.events.processed_total > 0);
    assert!(sim.events.dropped_observed > 0);
    assert!(timeline.evicted_count() > 0);
    assert_eq!(timeline.earliest_keyframe_tick(), Some(0));
    assert_eq!(timeline.latest_tick(), Some(TOTAL_TICKS));

    let mut replay_driver = EventStormSim::new(sim_seed ^ 0xFFFF);
    for &target_tick in &[120_u64, 0, 47, 83, 12, 119, 60, 1, 95, 120] {
        let outcome = timeline
            .seek_to_tick(target_tick, &mut replay_driver)
            .expect("deterministic seek");
        assert_eq!(outcome.target_tick, target_tick);
        assert_eq!(Some(outcome.verified_hash), timeline.hash_at(target_tick));
    }

    let mut clean_replay_timeline = SnapshotTimeline::new(2, cfg).expect("replay timeline");
    let mut clean_sim = EventStormSim::new(sim_seed);
    let clean_kf0 = clean_sim.capture_keyframe(0).expect("clean kf 0");
    let _ = clean_replay_timeline
        .record_keyframe(clean_kf0)
        .expect("record clean kf 0");
    for tick in 1..=TOTAL_TICKS {
        let input = timeline.input_tape().get(&tick).map(Vec::as_slice);
        let hash = clean_sim.step_tick(tick, input).expect("clean step");
        clean_replay_timeline
            .record_tick_hash(tick, hash)
            .expect("record clean hash");
    }
    let full_diff = diff_snapshot_timelines(
        &timeline,
        &clean_replay_timeline,
        DesyncSearchStrategy::Binary,
    );
    assert_eq!(full_diff.status, DesyncStatus::Synchronized);
    assert_eq!(full_diff.first_divergent_tick, None);

    let fork_tick = 47_u64;
    let mut branch_driver = EventStormSim::new(sim_seed);
    let takeover = timeline
        .branch_takeover(fork_tick, 99, &mut branch_driver)
        .expect("branch takeover");
    assert_eq!(takeover.branch_id, 99);
    assert_eq!(takeover.parent_branch_id, 1);
    assert_eq!(takeover.forked_from_tick, fork_tick);
    assert!(takeover.branched_timeline.keyframe_at(fork_tick).is_some());

    let mut branched = takeover.branched_timeline;
    let mut alt_rng = DeterministicRng::new(event_seed).fork_stream(99);
    let mut alt_spawn_id = 500_000_u64;
    for tick in (fork_tick + 1)..=70 {
        let batch = generate_seeded_event_burst(&mut alt_rng, &mut alt_spawn_id, tick);
        let encoded = encode_event_batch(&batch);
        branched.record_input(tick, encoded.clone());
        let hash = branch_driver
            .step_tick(tick, Some(&encoded))
            .expect("branch step");
        branched
            .record_tick_hash(tick, hash)
            .expect("record branch hash");
    }

    let prefix_parent: BTreeMap<u64, LayeredWorldHash> = timeline
        .hash_timeline()
        .range(..=fork_tick)
        .map(|(&t, &h)| (t, h))
        .collect();
    let prefix_branch: BTreeMap<u64, LayeredWorldHash> = branched
        .hash_timeline()
        .range(..=fork_tick)
        .map(|(&t, &h)| (t, h))
        .collect();
    assert_eq!(
        diff_timelines(&prefix_parent, &prefix_branch, DesyncSearchStrategy::Binary).status,
        DesyncStatus::Synchronized
    );

    let branch_vs_parent =
        diff_snapshot_timelines(&timeline, &branched, DesyncSearchStrategy::Binary);
    assert_eq!(branch_vs_parent.status, DesyncStatus::Diverged);
    assert_eq!(branch_vs_parent.first_divergent_tick, Some(fork_tick + 1));

    let mut branch_verifier = EventStormSim::new(sim_seed ^ 0x1111);
    let seek_branch = branched
        .seek_to_tick(65, &mut branch_verifier)
        .expect("seek on branched timeline");
    assert_eq!(Some(seek_branch.verified_hash), branched.hash_at(65));

    let mut tampered_snapshot = timeline.keyframe_at(0).expect("kf 0").clone();
    tampered_snapshot.world_hash.world_hash[0] ^= 0x80;
    let mut tamper_driver = EventStormSim::new(sim_seed);
    assert!(matches!(
        tamper_driver.restore_keyframe(&tampered_snapshot),
        Err(TimeMachineError::TamperedWorldHash { tick: 0 })
    ));
}
