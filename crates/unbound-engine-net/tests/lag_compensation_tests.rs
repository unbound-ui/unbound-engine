use unbound_engine_net::{
    ALPHA_BPS_SCALE, EntityHitVolume, EntityHitVolumeFrame, HistoryTickBracket, HitVolumeShape,
    LagCompensationConfig, LagCompensationError, LagCompensationSolver, LagCompensationStats,
    LagHistoryBuffer, LagRewindQuery, MAX_HIT_VOLUME_RADIUS, MAX_QUANTIZED_COORD, NetEntityId,
    QuantizedPosition, QuantizedRay, RewindClampReason,
};

fn aabb_centered(cx: i64, cy: i64, cz: i64, half: i64) -> HitVolumeShape {
    HitVolumeShape::Aabb {
        min: QuantizedPosition::new(cx - half, cy - half, cz - half),
        max: QuantizedPosition::new(cx + half, cy + half, cz + half),
    }
}

#[test]
fn history_ring_buffer_eviction_update_and_sparse_bracketing() {
    let mut buffer = LagHistoryBuffer::new(4).unwrap();
    assert_eq!(buffer.capacity(), 4);
    assert!(buffer.is_empty());
    assert_eq!(buffer.oldest_tick(), None);
    assert_eq!(buffer.latest_tick(), None);

    // Record sparse ticks: 10, 12, 15, 18, 22 (evicts tick 10)
    for tick in [10_u64, 12, 15, 18, 22] {
        let mut frame = EntityHitVolumeFrame::new(tick);
        frame
            .insert_entity(EntityHitVolume::new(
                NetEntityId(100),
                aabb_centered((tick as i64) * 1_000, 0, 0, 500),
            ))
            .unwrap();
        buffer.record_frame(frame).unwrap();
    }

    assert_eq!(buffer.len(), 4);
    assert_eq!(buffer.evicted_frames(), 1);
    assert_eq!(buffer.total_recorded_frames(), 5);
    assert_eq!(buffer.oldest_tick(), Some(12));
    assert_eq!(buffer.latest_tick(), Some(22));
    assert!(buffer.frame_at(10).is_none());
    assert!(buffer.frame_at(12).is_some());
    assert!(buffer.frame_at(15).is_some());

    // Exact match in sparse history
    match buffer.bracket_ticks(15).unwrap() {
        HistoryTickBracket::Exact(frame) => assert_eq!(frame.tick, 15),
        other => panic!("expected Exact(15), got {other:?}"),
    }

    // Between two sparse frames (15 and 18)
    match buffer.bracket_ticks(16).unwrap() {
        HistoryTickBracket::Between { earlier, later } => {
            assert_eq!(earlier.tick, 15);
            assert_eq!(later.tick, 18);
        }
        other => panic!("expected Between(15, 18), got {other:?}"),
    }

    // In-place overwrite of latest tick (22) succeeds without eviction
    let mut updated_22 = EntityHitVolumeFrame::new(22);
    updated_22
        .insert_entity(EntityHitVolume::new(
            NetEntityId(200),
            HitVolumeShape::Sphere {
                center: QuantizedPosition::new(22_000, 1_000, 0),
                radius: 400,
            },
        ))
        .unwrap();
    buffer.record_frame(updated_22).unwrap();
    assert_eq!(buffer.len(), 4);
    assert_eq!(buffer.evicted_frames(), 1);
    assert!(buffer.frame_at(22).unwrap().get(NetEntityId(200)).is_some());
    assert!(buffer.frame_at(22).unwrap().get(NetEntityId(100)).is_none());

    // Ascending tick iteration
    let ticks: Vec<u64> = buffer.iter().map(|f| f.tick).collect();
    assert_eq!(ticks, vec![12, 15, 18, 22]);
}

#[test]
fn exact_and_interpolated_rewind_tracks_moving_aabb_sphere_and_capsule() {
    let mut solver = LagCompensationSolver::new(LagCompensationConfig::default()).unwrap();

    // Tick 10: entity 1 (AABB) at x=0, entity 2 (Sphere) at x=0, entity 3 (Capsule) at x=0
    let mut f10 = EntityHitVolumeFrame::new(10);
    f10.insert_entity(EntityHitVolume::new(
        NetEntityId(1),
        aabb_centered(0, 0, 0, 500),
    ))
    .unwrap();
    f10.insert_entity(EntityHitVolume::new(
        NetEntityId(2),
        HitVolumeShape::Sphere {
            center: QuantizedPosition::new(0, 5_000, 0),
            radius: 500,
        },
    ))
    .unwrap();
    f10.insert_entity(EntityHitVolume::new(
        NetEntityId(3),
        HitVolumeShape::Capsule {
            start: QuantizedPosition::new(0, 10_000, -1_000),
            end: QuantizedPosition::new(0, 10_000, 1_000),
            radius: 500,
        },
    ))
    .unwrap();
    solver.record_frame(f10).unwrap();

    // Tick 11: all three moved +10_000 mm along +X
    let mut f11 = EntityHitVolumeFrame::new(11);
    f11.insert_entity(EntityHitVolume::new(
        NetEntityId(1),
        aabb_centered(10_000, 0, 0, 500),
    ))
    .unwrap();
    f11.insert_entity(EntityHitVolume::new(
        NetEntityId(2),
        HitVolumeShape::Sphere {
            center: QuantizedPosition::new(10_000, 5_000, 0),
            radius: 500,
        },
    ))
    .unwrap();
    f11.insert_entity(EntityHitVolume::new(
        NetEntityId(3),
        HitVolumeShape::Capsule {
            start: QuantizedPosition::new(10_000, 10_000, -1_000),
            end: QuantizedPosition::new(10_000, 10_000, 1_000),
            radius: 500,
        },
    ))
    .unwrap();
    solver.record_frame(f11).unwrap();

    // At tick 10 + 50% (alpha_bps = 5_000), all three should be centered at x = 5_000!
    // Fire a vertical ray at x = 5_000 from y = -2_000 to y = 15_000 (z = 0)
    let ray = QuantizedRay::new(
        QuantizedPosition::new(5_000, -2_000, 0),
        QuantizedPosition::new(5_000, 15_000, 0),
    );
    let report = solver
        .verify_ray_hit(LagRewindQuery::interpolated(12, 10, 5_000, ray))
        .unwrap();

    assert_eq!(report.resolved.tick_a, 10);
    assert_eq!(report.resolved.tick_b, 11);
    assert_eq!(report.resolved.alpha_bps, 5_000);
    assert_eq!(report.resolved.clamp_reason, RewindClampReason::None);
    assert_eq!(report.evaluated_entities, 3);
    assert_eq!(report.hits.len(), 3);

    // Ordered by ascending distance along +Y: entity 1 (y=-500 -> d=1500), entity 2 (y=4500 -> d=6500), entity 3 (y=9500 -> d=11500)
    assert_eq!(report.hits[0].entity_id, NetEntityId(1));
    assert_eq!(report.hits[0].distance_mm, 1_500);
    assert_eq!(report.hits[1].entity_id, NetEntityId(2));
    assert_eq!(report.hits[1].distance_mm, 6_500);
    assert_eq!(report.hits[2].entity_id, NetEntityId(3));
    assert!((11_495..=11_505).contains(&report.hits[2].distance_mm));

    // At exact tick 10, x = 5_000 misses all three entities
    let miss_report = solver
        .verify_ray_hit(LagRewindQuery::exact_tick(12, 10, ray))
        .unwrap();
    assert!(miss_report.hits.is_empty());
}

#[test]
fn rewind_clamping_covers_anti_cheat_min_valid_future_and_buffer_bounds() {
    let config = LagCompensationConfig {
        history_capacity: 10,
        max_rewind_ticks: 6,
        jitter_tolerance_ticks: 2,
        min_valid_tick: 15,
        tick_duration_us: 20_000,
    };
    let mut solver = LagCompensationSolver::new(config).unwrap();

    // Record ticks 10..=30 -> ring retains 21..=30 (capacity 10)
    for tick in 10..=30 {
        let mut frame = EntityHitVolumeFrame::new(tick);
        frame
            .insert_entity(EntityHitVolume::new(
                NetEntityId(1),
                aabb_centered((tick as i64) * 1_000, 0, 0, 200),
            ))
            .unwrap();
        solver.record_frame(frame).unwrap();
    }

    let dummy_ray = QuantizedRay::new(
        QuantizedPosition::new(0, 0, 0),
        QuantizedPosition::new(100, 0, 0),
    );

    // 1) Anti-cheat max rewind: server_tick = 30, max allowed = 6 + 2 = 8 -> floor = 22
    // Client claims 800 ms RTT (way beyond 8 ticks)
    let cheater_query =
        LagRewindQuery::from_rtt_and_interp_us(30, 800_000, 40_000, 20_000, dummy_ray).unwrap();
    assert!(cheater_query.requested_tick < 22);
    let r_cheat = solver.verify_ray_hit(cheater_query).unwrap();
    assert_eq!(
        r_cheat.resolved.clamp_reason,
        RewindClampReason::ExceededMaxRewindWindow
    );
    assert_eq!(r_cheat.resolved.tick_a, 22);
    assert_eq!(r_cheat.resolved.alpha_bps, 0);

    // 2) Future tick clamped to server_tick
    let r_future = solver
        .verify_ray_hit(LagRewindQuery::interpolated(30, 30, 2_500, dummy_ray))
        .unwrap();
    assert_eq!(
        r_future.resolved.clamp_reason,
        RewindClampReason::FutureTickClampedToServer
    );
    assert_eq!(r_future.resolved.tick_a, 30);
    assert_eq!(r_future.resolved.alpha_bps, 0);

    // 3) AfterLatestHistory: server_tick = 35 while latest recorded frame is 30
    let r_after = solver
        .verify_ray_hit(LagRewindQuery::exact_tick(35, 33, dummy_ray))
        .unwrap();
    assert_eq!(
        r_after.resolved.clamp_reason,
        RewindClampReason::AfterLatestHistory
    );
    assert_eq!(r_after.resolved.tick_a, 30);

    // 4) BeforeOldestHistory: server_tick = 26 (anti-cheat floor = 18), request tick 19,
    //    but buffer oldest tick is 21
    let r_before = solver
        .verify_ray_hit(LagRewindQuery::exact_tick(26, 19, dummy_ray))
        .unwrap();
    assert_eq!(
        r_before.resolved.clamp_reason,
        RewindClampReason::BeforeOldestHistory
    );
    assert_eq!(r_before.resolved.tick_a, 21);

    // 5) BelowMinValidTick: fresh solver with min_valid_tick = 15, server_tick = 20 (anti-cheat floor = 12 < 15)
    let mut solver2 = LagCompensationSolver::new(config).unwrap();
    for tick in 12..=20 {
        solver2
            .record_frame(EntityHitVolumeFrame::new(tick))
            .unwrap();
    }
    let r_min = solver2
        .verify_ray_hit(LagRewindQuery::exact_tick(20, 13, dummy_ray))
        .unwrap();
    assert_eq!(
        r_min.resolved.clamp_reason,
        RewindClampReason::BelowMinValidTick
    );
    assert_eq!(r_min.resolved.tick_a, 15);
}

#[test]
fn multi_entity_same_distance_tie_break_and_filtering_are_deterministic() {
    let mut solver = LagCompensationSolver::new(LagCompensationConfig::default()).unwrap();
    let mut frame = EntityHitVolumeFrame::new(50);

    // Insert entities in unsorted order; entities 42, 7, and 19 share the exact same AABB at x = 5_000
    for id in [42_u64, 7, 19] {
        frame
            .insert_entity(
                EntityHitVolume::new(NetEntityId(id), aabb_centered(5_000, 0, 0, 500))
                    .with_layer_mask(0b0011)
                    .with_hit_zone((id % 3) as u16),
            )
            .unwrap();
    }
    // Closer entity at x = 2_000
    frame
        .insert_entity(
            EntityHitVolume::new(NetEntityId(99), aabb_centered(2_000, 0, 0, 500))
                .with_layer_mask(0b0010),
        )
        .unwrap();
    // Masked-out entity at x = 1_000
    frame
        .insert_entity(
            EntityHitVolume::new(NetEntityId(1), aabb_centered(1_000, 0, 0, 500))
                .with_layer_mask(0b1000),
        )
        .unwrap();

    solver.record_frame(frame).unwrap();

    let ray = QuantizedRay::new(
        QuantizedPosition::new(0, 0, 0),
        QuantizedPosition::new(10_000, 0, 0),
    );
    let query = LagRewindQuery::exact_tick(50, 50, ray)
        .with_layer_mask(0b0011)
        .with_ignore_entity(NetEntityId(19));

    let report = solver.verify_ray_hit(query).unwrap();
    // Entity 1 masked out, entity 19 ignored -> 3 entities evaluated (7, 42, 99)
    assert_eq!(report.evaluated_entities, 3);
    assert_eq!(report.hits.len(), 3);
    // Closest is entity 99 (d = 1_500), then tied pair at d = 4_500 sorted by ascending entity_id: 7 then 42
    let hit_ids: Vec<NetEntityId> = report.hits.iter().map(|h| h.entity_id).collect();
    assert_eq!(
        hit_ids,
        vec![NetEntityId(99), NetEntityId(7), NetEntityId(42)]
    );
    assert_eq!(report.hits[0].distance_mm, 1_500);
    assert_eq!(report.hits[1].distance_mm, 4_500);
    assert_eq!(report.hits[2].distance_mm, 4_500);
    assert_eq!(report.closest_hit().unwrap().entity_id, NetEntityId(99));
}

#[test]
fn replay_repeatability_and_pie_reset_produce_identical_hashes() {
    let config = LagCompensationConfig {
        history_capacity: 32,
        max_rewind_ticks: 10,
        jitter_tolerance_ticks: 1,
        min_valid_tick: 0,
        tick_duration_us: 16_667,
    };

    let run_scenario =
        |solver: &mut LagCompensationSolver, reverse_insert: bool| -> Vec<[u8; 32]> {
            for tick in 0..=25 {
                let mut frame = EntityHitVolumeFrame::new(tick);
                let ids: &[u64] = if reverse_insert {
                    &[30, 20, 10]
                } else {
                    &[10, 20, 30]
                };
                for &id in ids {
                    let offset = (tick as i64) * 500 + (id as i64) * 100;
                    let shape = match id {
                        10 => aabb_centered(offset, 0, 0, 400),
                        20 => HitVolumeShape::Sphere {
                            center: QuantizedPosition::new(offset, 0, 0),
                            radius: 400,
                        },
                        _ => HitVolumeShape::Capsule {
                            start: QuantizedPosition::new(offset, -500, 0),
                            end: QuantizedPosition::new(offset, 500, 0),
                            radius: 400,
                        },
                    };
                    frame
                        .insert_entity(EntityHitVolume::new(NetEntityId(id), shape))
                        .unwrap();
                }
                solver.record_frame(frame).unwrap();
            }

            let queries = [
                LagRewindQuery::exact_tick(
                    25,
                    20,
                    QuantizedRay::new(
                        QuantizedPosition::new(0, 0, 0),
                        QuantizedPosition::new(30_000, 0, 0),
                    ),
                ),
                LagRewindQuery::interpolated(
                    25,
                    18,
                    3_750,
                    QuantizedRay::new(
                        QuantizedPosition::new(0, 100, 0),
                        QuantizedPosition::new(30_000, 100, 0),
                    ),
                ),
                LagRewindQuery::exact_tick(
                    25,
                    2,
                    QuantizedRay::new(
                        QuantizedPosition::new(0, 0, 0),
                        QuantizedPosition::new(30_000, 0, 0),
                    ),
                ),
            ];

            queries
                .into_iter()
                .map(|q| solver.verify_ray_hit(q).unwrap().verification_hash)
                .collect()
        };

    let mut solver_a = LagCompensationSolver::new(config).unwrap();
    let mut solver_b = LagCompensationSolver::new(config).unwrap();
    let initial_hash = solver_a.state_hash();
    assert_eq!(initial_hash, solver_b.state_hash());

    let hashes_a = run_scenario(&mut solver_a, false);
    let hashes_b = run_scenario(&mut solver_b, true);
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());

    // PIE reset restores initial state hash completely
    solver_a.reset();
    assert!(solver_a.history().is_empty());
    assert_eq!(solver_a.stats(), LagCompensationStats::default());
    assert_eq!(solver_a.state_hash(), initial_hash);

    // Re-running after PIE reset yields the exact same hashes
    let hashes_after_reset = run_scenario(&mut solver_a, false);
    assert_eq!(hashes_after_reset, hashes_a);
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());
}

#[test]
fn validation_rejects_invalid_configs_shapes_and_queries() {
    assert!(matches!(
        LagCompensationSolver::new(LagCompensationConfig {
            history_capacity: 0,
            ..LagCompensationConfig::default()
        }),
        Err(LagCompensationError::InvalidHistoryCapacity { capacity: 0 })
    ));

    assert!(matches!(
        LagCompensationSolver::new(LagCompensationConfig {
            max_rewind_ticks: 999,
            ..LagCompensationConfig::default()
        }),
        Err(LagCompensationError::InvalidMaxRewindTicks {
            max_rewind_ticks: 999
        })
    ));

    let mut frame = EntityHitVolumeFrame::new(1);
    assert!(matches!(
        frame.insert_entity(EntityHitVolume::new(
            NetEntityId(1),
            HitVolumeShape::Aabb {
                min: QuantizedPosition::new(10, 0, 0),
                max: QuantizedPosition::new(5, 0, 0),
            }
        )),
        Err(LagCompensationError::InvalidAabbBounds { .. })
    ));
    assert!(matches!(
        frame.insert_entity(EntityHitVolume::new(
            NetEntityId(1),
            HitVolumeShape::Sphere {
                center: QuantizedPosition::new(MAX_QUANTIZED_COORD + 1, 0, 0),
                radius: 100,
            }
        )),
        Err(LagCompensationError::CoordinateOutOfRange { .. })
    ));
    assert!(matches!(
        frame.insert_entity(EntityHitVolume::new(
            NetEntityId(1),
            HitVolumeShape::Sphere {
                center: QuantizedPosition::new(0, 0, 0),
                radius: MAX_HIT_VOLUME_RADIUS + 1,
            }
        )),
        Err(LagCompensationError::RadiusOutOfRange { .. })
    ));

    let mut solver = LagCompensationSolver::new(LagCompensationConfig::default()).unwrap();
    let ray = QuantizedRay::new(
        QuantizedPosition::new(0, 0, 0),
        QuantizedPosition::new(1_000, 0, 0),
    );
    assert_eq!(
        solver.verify_ray_hit(LagRewindQuery::exact_tick(1, 1, ray)),
        Err(LagCompensationError::EmptyHistory)
    );

    solver.record_frame(EntityHitVolumeFrame::new(1)).unwrap();
    assert_eq!(
        solver.verify_ray_hit(LagRewindQuery::interpolated(1, 1, ALPHA_BPS_SCALE + 1, ray)),
        Err(LagCompensationError::InvalidAlphaBps {
            alpha_bps: ALPHA_BPS_SCALE + 1
        })
    );
}
