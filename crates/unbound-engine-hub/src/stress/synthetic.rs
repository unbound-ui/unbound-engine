use std::time::Instant;

use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, FixedTimestepClock, LayeredWorldHash, Quat, SimPerfRecorder,
    Transform, Vec2, Vec3, World, hash_rng_clock,
};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, ReplayHeader,
    ReplayRecorder, fold_blake3_to_u64,
};

use crate::stress::contract::{StressRunSpec, StressRunner, StressSeedOutcome};

pub const DEFAULT_SYNTHETIC_SCENARIO: &str = "synthetic-core";

#[derive(Debug, Clone, Copy)]
struct SyntheticKinematic {
    velocity: Vec3,
    energy: f32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SyntheticCoreRunner;

impl StressRunner for SyntheticCoreRunner {
    fn name(&self) -> &str {
        DEFAULT_SYNTHETIC_SCENARIO
    }

    fn run_seed(&self, spec: &StressRunSpec) -> Result<StressSeedOutcome, String> {
        if spec.ticks == 0 {
            return Err(String::from("ticks must be greater than 0"));
        }
        if spec.tick_hz == 0 {
            return Err(String::from("tick_hz must be greater than 0"));
        }
        if spec.entity_count == 0 {
            return Err(String::from("entity_count must be greater than 0"));
        }
        if spec.scenario != DEFAULT_SYNTHETIC_SCENARIO {
            return Err(format!(
                "unknown built-in stress scenario `{}` (supported: `{DEFAULT_SYNTHETIC_SCENARIO}`)",
                spec.scenario
            ));
        }

        let total_start = Instant::now();
        let fixed_dt = 1.0_f32 / (spec.tick_hz as f32);
        let mut clock = FixedTimestepClock::new(fixed_dt, 0.25);
        let mut rng = DeterministicRng::new(spec.seed);
        let mut world = World::new();

        for idx in 0..spec.entity_count {
            let phase = (idx as f32) * 0.25;
            let pos = Vec3::new(
                rng.range_f32(-16.0, 16.0),
                phase.sin() * 0.5,
                rng.range_f32(-16.0, 16.0),
            );
            let vel = Vec3::new(rng.range_f32(-2.0, 2.0), 0.0, rng.range_f32(-2.0, 2.0));
            let energy = rng.range_f32(0.75, 1.35);
            world.spawn((
                Transform {
                    translation: pos,
                    rotation: Quat::IDENTITY,
                    scale: Vec3::ONE,
                },
                SyntheticKinematic {
                    velocity: vel,
                    energy,
                },
            ));
        }

        let move_action = ActionId::from_name("synthetic_steer");
        let pulse_action = ActionId::from_name("synthetic_pulse");
        let initial_layered = compute_layered_hash(&world, &rng, &clock, Vec2::ZERO, false);

        let mut recorder = spec.record_replay.then(|| {
            let header = ReplayHeader::new_layered(
                spec.seed,
                env!("CARGO_PKG_VERSION"),
                &spec.scenario,
                spec.tick_hz,
                initial_layered,
                spec.checkpoint_interval_ticks,
            );
            ReplayRecorder::new(header)
        });

        let mut perf =
            SimPerfRecorder::with_capacity(usize::try_from(spec.ticks).unwrap_or(4096).min(65_536));
        let mut survived_ticks = 0_u64;
        let mut mean_energy = 1.0_f32;
        let mut last_layered = initial_layered;
        let mut assertion_failed: Option<String> = None;

        for tick in 0..spec.ticks {
            let step_start = Instant::now();
            let steer_dir = rng.unit_circle_dir();
            let pulse = (tick % 15) == 0 && rng.chance(0.5);

            if let Some(rec) = recorder.as_mut() {
                let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
                snap.actions
                    .insert(move_action, ActionValue::Axis2D(steer_dir));
                snap.actions.insert(
                    pulse_action,
                    ActionValue::Digital(DigitalState {
                        pressed: pulse,
                        just_pressed: pulse,
                        just_released: false,
                    }),
                );
                rec.record_tick(&snap)
                    .map_err(|err| format!("failed to record replay tick {tick}: {err}"))?;
            }

            let entities = world.query_entities_sorted::<(&Transform, &SyntheticKinematic)>();
            let mut energy_sum = 0.0_f32;
            for entity in &entities {
                let Ok((transform, kin)) =
                    world.query_one_mut::<(&mut Transform, &mut SyntheticKinematic)>(*entity)
                else {
                    continue;
                };
                let accel = Vec3::new(steer_dir.x * 1.5, 0.0, steer_dir.y * 1.5);
                kin.velocity = (kin.velocity + accel * fixed_dt) * 0.985;
                transform.translation += kin.velocity * fixed_dt;
                if transform.translation.x.abs() > 32.0 {
                    transform.translation.x = transform.translation.x.clamp(-32.0, 32.0);
                    kin.velocity.x = -kin.velocity.x * 0.75;
                }
                if transform.translation.z.abs() > 32.0 {
                    transform.translation.z = transform.translation.z.clamp(-32.0, 32.0);
                    kin.velocity.z = -kin.velocity.z * 0.75;
                }
                let pulse_boost = if pulse { 0.045 } else { -0.0025 };
                kin.energy = (kin.energy + pulse_boost).clamp(0.0, 2.0);
                energy_sum += kin.energy;
            }

            clock.advance_one_fixed_step();
            survived_ticks = tick + 1;
            mean_energy = if entities.is_empty() {
                0.0
            } else {
                energy_sum / (entities.len() as f32)
            };

            if !mean_energy.is_finite() {
                assertion_failed = Some(format!("non-finite mean energy at tick {tick}"));
                last_layered = compute_layered_hash(&world, &rng, &clock, steer_dir, pulse);
                break;
            }

            let is_checkpoint = spec.checkpoint_interval_ticks > 0
                && (tick + 1) % spec.checkpoint_interval_ticks == 0;
            let is_last = tick + 1 == spec.ticks || mean_energy <= 0.05;
            if is_checkpoint || is_last {
                last_layered = compute_layered_hash(&world, &rng, &clock, steer_dir, pulse);
                if is_checkpoint && let Some(rec) = recorder.as_mut() {
                    rec.record_layered_checkpoint(tick, last_layered)
                        .map_err(|err| {
                            format!("failed to record checkpoint at tick {tick}: {err}")
                        })?;
                }
            }

            let step_us = u64::try_from(step_start.elapsed().as_micros()).unwrap_or(u64::MAX);
            perf.record_sample_us(step_us);

            if mean_energy <= 0.05 {
                break;
            }
        }

        let wall_elapsed_us = u64::try_from(total_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let final_tick = survived_ticks.saturating_sub(1);
        let replay = match recorder {
            Some(rec) => Some(
                rec.finish_layered(final_tick, last_layered)
                    .map_err(|err| format!("failed to finalize replay: {err}"))?,
            ),
            None => None,
        };

        let won = assertion_failed.is_none() && survived_ticks == spec.ticks && mean_energy >= 0.60;

        Ok(StressSeedOutcome {
            seed: spec.seed,
            survived_ticks,
            total_ticks: spec.ticks,
            won,
            assertion_failed,
            final_layered_hash: last_layered,
            final_world_hash: fold_blake3_to_u64(&last_layered.world_hash),
            step_percentiles: perf.percentiles(),
            wall_elapsed_us,
            replay,
        })
    }
}

fn compute_layered_hash(
    world: &World,
    rng: &DeterministicRng,
    clock: &FixedTimestepClock,
    steer_dir: Vec2,
    pulse: bool,
) -> LayeredWorldHash {
    let entities = world.query_entities_sorted::<(&Transform, &SyntheticKinematic)>();

    let mut ecs_hasher = Blake3Hasher::new();
    ecs_hasher.write_u64(entities.len() as u64);
    let mut phys_hasher = Blake3Hasher::new();
    for entity in entities {
        let mut query = world.query_one::<(&Transform, &SyntheticKinematic)>(entity);
        if let Ok((transform, kin)) = query.get() {
            let bits = entity.to_bits().get();
            ecs_hasher.write_u64(bits);
            ecs_hasher.write_transform(transform);
            ecs_hasher.write_f32(kin.energy);
            phys_hasher.write_u64(bits);
            phys_hasher.write_vec3(kin.velocity);
        }
    }

    let mut nav_hasher = Blake3Hasher::new();
    nav_hasher.write_bytes(b"synthetic-core:nav:v1");

    let mut input_hasher = Blake3Hasher::new();
    input_hasher.write_vec2(steer_dir);
    input_hasher.write_bool(pulse);

    let mut anim_hasher = Blake3Hasher::new();
    anim_hasher.write_bytes(b"synthetic-core:anim:v1");
    anim_hasher.write_u64(clock.step_count());

    LayeredWorldHash::from_layers(
        ecs_hasher.finalize(),
        phys_hasher.finalize(),
        nav_hasher.finalize(),
        input_hasher.finalize(),
        hash_rng_clock(rng, clock),
        anim_hasher.finalize(),
    )
}
