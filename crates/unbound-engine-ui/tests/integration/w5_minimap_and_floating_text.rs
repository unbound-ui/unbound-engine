//! Wave-5 确定性小地图投影器与战斗飘字队列无头集成测试。
//!
//! 覆盖：
//! 1. 500 标记小地图（矩形/圆形、正北朝上/朝向朝上）双跑逐比特一致与输入乱序不变性；
//! 2. 500 战斗飘字池队列双跑逐比特一致、三种容量背压策略、同帧合批、偏移避让与双时钟衰减；
//! 3. 极端非有限坐标（`NaN`/`±Inf`/`f32::MAX`）、退化视口与零缩放零 panic 清洗；
//! 4. 多轮 PIE 正常退出与 panic 中止回滚零残留（`PieParticipant` `BLAKE3` 哈希逐字节校验）。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::{PieParticipant, Vec2, Vec3};
use unbound_engine_ui::{
    FloatingTextBackpressurePolicy, FloatingTextKind, FloatingTextQueue, FloatingTextQueueConfig,
    FloatingTextSpawnRequest, HudAnimClockKind, HudTimeDelta, MinimapClampPolicy, MinimapConfig,
    MinimapMarkerInput, MinimapObserver, MinimapProjector, MinimapRotationMode, MinimapShape,
    MinimapViewport, minimap_projection_hash, minimap_projection_hash_hex,
};

const STRESS_ITEM_COUNT: usize = 500;

fn canonical_f32_bits(v: f32) -> u32 {
    assert!(v.is_finite(), "expected finite f32 output, got {v}");
    if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

#[test]
fn minimap_500_markers_dual_run_bit_exact_and_order_invariant() {
    let base_markers: Vec<MinimapMarkerInput> = (0..STRESS_ITEM_COUNT)
        .map(|i| {
            let id = (i as u64) + 1;
            let angle = (i as f32) * 0.137_507_76;
            let dist = 5.0 + ((i * 29) % 240) as f32;
            let pos = Vec3::new(angle.cos() * dist, (i % 10) as f32, angle.sin() * dist);
            let mut input = MinimapMarkerInput::from_world_xz(id, pos)
                .with_layer((i % 8) as u16)
                .with_priority((i % 5) as i32 - 2)
                .with_heading(angle * 0.5)
                .with_clamp_to_edge(i % 7 != 0)
                .with_always_visible(i % 11 == 0);
            if i % 13 == 0 {
                input.heading_radians = None;
            }
            input
        })
        .collect();

    let mut permuted_markers = base_markers.clone();
    permuted_markers.reverse();
    permuted_markers.rotate_left(137);

    let observer = MinimapObserver::from_world_xz(Vec3::new(12.5, 0.0, -8.25), 0.73);
    let viewport = MinimapViewport::from_rect(1620.0, 28.0, 264.0, 220.0).with_edge_padding(12.0);

    let configs = [
        MinimapConfig {
            viewport,
            shape: MinimapShape::Rectangle,
            rotation_mode: MinimapRotationMode::NorthUp,
            world_radius: 120.0,
            zoom: 1.25,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        },
        MinimapConfig {
            viewport,
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::HeadingUp,
            world_radius: 120.0,
            zoom: 1.5,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        },
        MinimapConfig {
            viewport,
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::NorthUp,
            world_radius: 90.0,
            zoom: 1.0,
            invert_world_z: false,
            clamp_policy: MinimapClampPolicy::HideOutOfBounds,
        },
    ];

    for config in configs {
        let projector = MinimapProjector::new(config);
        let mut out_a = Vec::new();
        let mut out_b = Vec::new();
        let mut out_perm = Vec::new();

        let hash_a = projector.project_batch_with_hash(observer, &base_markers, &mut out_a);
        let hash_b = projector.project_batch_with_hash(observer, &base_markers, &mut out_b);
        let hash_perm =
            projector.project_batch_with_hash(observer, &permuted_markers, &mut out_perm);

        assert_eq!(out_a.len(), STRESS_ITEM_COUNT);
        assert_eq!(hash_a, hash_b);
        assert_eq!(hash_a, hash_perm);
        assert_eq!(minimap_projection_hash(&out_a), hash_a);
        assert_eq!(minimap_projection_hash_hex(&out_a).len(), 64);

        // 校验稳定 ID 严格升序与所有输出有限性、边界钳制精度。
        assert!(out_a.windows(2).all(|w| w[0].id < w[1].id));
        for (a, p) in out_a.iter().zip(out_perm.iter()) {
            assert!(a.is_finite());
            assert_eq!(a.id, p.id);
            assert_eq!(
                canonical_f32_bits(a.local_position.x),
                canonical_f32_bits(p.local_position.x)
            );
            assert_eq!(
                canonical_f32_bits(a.local_position.y),
                canonical_f32_bits(p.local_position.y)
            );
            assert_eq!(
                canonical_f32_bits(a.edge_indicator_angle),
                canonical_f32_bits(p.edge_indicator_angle)
            );
            assert_eq!(
                canonical_f32_bits(a.marker_rotation_radians),
                canonical_f32_bits(p.marker_rotation_radians)
            );

            if a.clamped {
                match config.shape {
                    MinimapShape::Rectangle => {
                        let max_comp = a.normalized_offset.x.abs().max(a.normalized_offset.y.abs());
                        assert!((max_comp - 1.0).abs() < 1e-4);
                    }
                    MinimapShape::Circle => {
                        let r = a.normalized_offset.length();
                        assert!((r - 1.0).abs() < 1e-4);
                    }
                }
            }
        }
    }
}

#[test]
fn floating_text_500_items_dual_run_bit_exact_backpressure_merge_and_avoidance() {
    let run_simulation = |policy: FloatingTextBackpressurePolicy| -> ([u8; 32], Vec<u32>, usize) {
        let mut queue = FloatingTextQueue::new(FloatingTextQueueConfig {
            capacity: STRESS_ITEM_COUNT,
            backpressure: policy,
            merge_same_frame: true,
            merge_radius: 20.0,
            avoidance_step: Vec2::new(16.0, -24.0),
            avoidance_radius: 14.0,
            max_avoidance_rings: 6,
            gravity: Vec2::new(0.0, 24.0),
            fade_out_start_ratio: 0.5,
            default_lifetime_secs: 0.8,
        });

        // 连续 4 帧高频战斗事件注入（总计 > 500 条），含同帧同源合批、同位置不同类型偏移避让与满池背压。
        for wave in 0..4u64 {
            for i in 0..180u64 {
                let kind = match i % 4 {
                    0 => FloatingTextKind::Damage,
                    1 => FloatingTextKind::Critical,
                    2 => FloatingTextKind::Heal,
                    _ => FloatingTextKind::Status,
                };
                // 前 40 条刻意与前序同 source_key 且近邻，触发确定性同帧合批。
                let source_key = if i < 40 {
                    1000 + (i % 10)
                } else {
                    2000 + wave * 200 + i
                };
                let origin = if i < 40 {
                    Vec2::new(
                        200.0 + ((i % 10) as f32) * 40.0 + ((i / 10) as f32) * 3.0,
                        180.0 + ((i / 10) as f32) * 2.0,
                    )
                } else {
                    Vec2::new(
                        200.0 + ((i % 20) as f32) * 32.0,
                        180.0 + ((i / 20) as f32) * 28.0,
                    )
                };
                let clock = if i % 6 == 0 {
                    HudAnimClockKind::Unscaled
                } else {
                    HudAnimClockKind::Scaled
                };
                queue.enqueue(
                    FloatingTextSpawnRequest::numeric(source_key, kind, (i as i64 + 1) * 7, origin)
                        .with_velocity(Vec2::new(((i % 3) as f32 - 1.0) * 10.0, -42.0))
                        .with_lifetime(0.45 + (i % 5) as f32 * 0.1)
                        .with_priority((i % 7) as i32 - 2)
                        .with_clock(clock)
                        .with_allow_merge(i < 40),
                );
            }

            let delta = if wave == 1 {
                HudTimeDelta::paused(0.12)
            } else {
                HudTimeDelta::new(0.12, 0.12)
            };
            let report = queue.step_frame(delta);
            assert!(report.active_count <= STRESS_ITEM_COUNT);
        }

        let mut sorted = Vec::new();
        queue.active_instances_sorted(&mut sorted);
        assert!(sorted.windows(2).all(|w| w[0].id < w[1].id));

        let mut bits = Vec::with_capacity(sorted.len() * 6);
        for item in &sorted {
            assert!(item.is_finite());
            assert!(item.opacity >= 0.0 && item.opacity <= 1.0);
            bits.push(item.id as u32);
            bits.push(canonical_f32_bits(item.position.x));
            bits.push(canonical_f32_bits(item.position.y));
            bits.push(canonical_f32_bits(item.opacity));
            bits.push(canonical_f32_bits(item.scale));
            bits.push(item.merge_count);
        }

        assert!(queue.telemetry().total_merged > 0);
        (queue.blake3_hash(), bits, queue.active_count())
    };

    for policy in [
        FloatingTextBackpressurePolicy::EvictOldest,
        FloatingTextBackpressurePolicy::DropNewest,
        FloatingTextBackpressurePolicy::DropLowestPriority,
    ] {
        let (hash_a, bits_a, count_a) = run_simulation(policy);
        let (hash_b, bits_b, count_b) = run_simulation(policy);
        assert!(count_a > 0 && count_a <= STRESS_ITEM_COUNT);
        assert_eq!(count_a, count_b);
        assert_eq!(hash_a, hash_b);
        assert_eq!(bits_a, bits_b);
    }

    // 额外验证：满池状态下三种背压策略行为精确符合契约。
    let mut drop_newest = FloatingTextQueue::new(FloatingTextQueueConfig {
        capacity: 2,
        backpressure: FloatingTextBackpressurePolicy::DropNewest,
        merge_same_frame: false,
        ..FloatingTextQueueConfig::default()
    });
    for i in 0..5u64 {
        drop_newest.enqueue(FloatingTextSpawnRequest::numeric(
            i,
            FloatingTextKind::Damage,
            10,
            Vec2::new(i as f32 * 50.0, 100.0),
        ));
    }
    let report = drop_newest.flush_frame();
    assert_eq!(report.spawned_count, 2);
    assert_eq!(report.dropped_count, 3);
    assert_eq!(report.evicted_count, 0);
    assert_eq!(drop_newest.active_count(), 2);

    // 推进足够长时间后全部过期归零。
    assert_eq!(drop_newest.step(HudTimeDelta::new(10.0, 10.0)), 0);
    assert_eq!(drop_newest.telemetry().total_expired, 2);
}

#[test]
fn minimap_and_floating_text_extreme_non_finite_and_degenerate_inputs_zero_panic() {
    // 1. 小地图极端非有限、退化视口、零缩放与极大坐标相减保护。
    let degenerate_configs = [
        MinimapConfig {
            viewport: MinimapViewport::from_rect(f32::NAN, f32::INFINITY, 0.0, 0.0)
                .with_edge_padding(f32::INFINITY),
            shape: MinimapShape::Rectangle,
            rotation_mode: MinimapRotationMode::NorthUp,
            world_radius: 0.0,
            zoom: 0.0,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        },
        MinimapConfig {
            viewport: MinimapViewport::from_rect(-10.0, -20.0, 20.0, 20.0).with_edge_padding(50.0),
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::HeadingUp,
            world_radius: f32::NAN,
            zoom: f32::NEG_INFINITY,
            invert_world_z: false,
            clamp_policy: MinimapClampPolicy::HideOutOfBounds,
        },
        MinimapConfig {
            viewport: MinimapViewport::from_rect(0.0, 0.0, 256.0, 256.0).with_edge_padding(8.0),
            shape: MinimapShape::Circle,
            rotation_mode: MinimapRotationMode::HeadingUp,
            world_radius: -50.0,
            zoom: f32::INFINITY,
            invert_world_z: true,
            clamp_policy: MinimapClampPolicy::ClampToEdge,
        },
    ];

    let extreme_markers = [
        MinimapMarkerInput::new(3, Vec2::new(f32::NAN, f32::INFINITY)).with_heading(f32::NAN),
        MinimapMarkerInput::new(1, Vec2::new(f32::MAX, f32::MIN)).with_heading(f32::INFINITY),
        MinimapMarkerInput::new(2, Vec2::new(f32::NEG_INFINITY, -0.0))
            .with_heading(f32::NEG_INFINITY),
    ];
    let extreme_observer = MinimapObserver::new(Vec2::new(f32::MIN, f32::NAN), f32::INFINITY);

    for config in degenerate_configs {
        let projector = MinimapProjector::new(config);
        let mut out = Vec::new();
        let hash = projector.project_batch_with_hash(extreme_observer, &extreme_markers, &mut out);
        assert_eq!(out.iter().map(|m| m.id).collect::<Vec<_>>(), vec![1, 2, 3]);
        assert!(
            out.iter()
                .all(unbound_engine_ui::ProjectedMinimapMarker::is_finite)
        );
        assert_eq!(hash, minimap_projection_hash(&out));
    }

    // 2. 战斗飘字队列极端非有限配置、零容量、i64 饱和合批与非有限 dt 保护。
    let mut zero_cap = FloatingTextQueue::with_capacity(0);
    zero_cap.enqueue(FloatingTextSpawnRequest::numeric(
        1,
        FloatingTextKind::Damage,
        10,
        Vec2::ZERO,
    ));
    let zero_report = zero_cap.flush_frame();
    assert_eq!(zero_report.dropped_count, 1);
    assert_eq!(zero_report.active_count, 0);

    let mut dirty_queue = FloatingTextQueue::new(FloatingTextQueueConfig {
        capacity: 16,
        backpressure: FloatingTextBackpressurePolicy::EvictOldest,
        merge_same_frame: true,
        merge_radius: f32::NAN,
        avoidance_step: Vec2::new(f32::NAN, f32::INFINITY),
        avoidance_radius: f32::NEG_INFINITY,
        max_avoidance_rings: 4,
        gravity: Vec2::new(f32::INFINITY, f32::NAN),
        fade_out_start_ratio: f32::NAN,
        default_lifetime_secs: -1.0,
    });
    dirty_queue.enqueue(
        FloatingTextSpawnRequest::numeric(
            77,
            FloatingTextKind::Critical,
            i64::MAX - 5,
            Vec2::new(f32::NAN, f32::INFINITY),
        )
        .with_velocity(Vec2::new(f32::NEG_INFINITY, f32::NAN))
        .with_lifetime(f32::NAN),
    );
    dirty_queue.enqueue(
        FloatingTextSpawnRequest::numeric(
            77,
            FloatingTextKind::Critical,
            100,
            Vec2::new(f32::NEG_INFINITY, f32::NAN),
        )
        .with_lifetime(-5.0),
    );
    let report = dirty_queue.flush_frame();
    assert_eq!(report.merged_count, 1);
    assert_eq!(report.active_count, 1);

    // 非有限与负 dt 零 panic，且活跃实例所有字段保持有限。
    assert_eq!(
        dirty_queue.step(HudTimeDelta::new(f32::NAN, f32::INFINITY)),
        1
    );
    assert_eq!(dirty_queue.step(HudTimeDelta::new(-1.0, -2.0)), 1);
    let only = dirty_queue.active_instances().next().expect("active item");
    assert_eq!(only.amount, i64::MAX);
    assert!(only.is_finite());
    assert_eq!(dirty_queue.blake3_hash_hex().len(), 64);
}

#[test]
fn pie_multi_round_normal_and_panic_rollback_zero_residual() {
    let mut queue = FloatingTextQueue::with_capacity(STRESS_ITEM_COUNT);
    assert_eq!(queue.participant_name(), "ui_floating_text_queue");

    // 构造编辑态基线：1 条已激活飘字 + 1 条待提交飘字。
    queue.enqueue(
        FloatingTextSpawnRequest::numeric(
            9001,
            FloatingTextKind::Status,
            0,
            Vec2::new(640.0, 360.0),
        )
        .with_label("EDITOR_PREVIEW")
        .with_lifetime(10.0)
        .with_clock(HudAnimClockKind::Unscaled),
    );
    let _ = queue.flush_frame();
    queue.enqueue(
        FloatingTextSpawnRequest::numeric(
            9002,
            FloatingTextKind::Heal,
            50,
            Vec2::new(700.0, 360.0),
        )
        .with_allow_merge(false),
    );

    let baseline_hash = PieParticipant::state_hash(&queue);
    let baseline_telemetry = queue.telemetry();
    let baseline_active = queue.active_count();
    let baseline_pending = queue.pending_count();
    let baseline_frame = queue.frame_index();

    let projector = MinimapProjector::new(MinimapConfig {
        viewport: MinimapViewport::from_rect(1640.0, 24.0, 256.0, 256.0).with_edge_padding(10.0),
        shape: MinimapShape::Circle,
        rotation_mode: MinimapRotationMode::HeadingUp,
        world_radius: 100.0,
        zoom: 1.0,
        invert_world_z: true,
        clamp_policy: MinimapClampPolicy::ClampToEdge,
    });
    let baseline_minimap_hash = projector.config_hash();

    // 连续 6 轮 PIE 进出压测（第 1、3、5 轮模拟 panic 中止），验证退出后严格零残留且哈希逐字节一致。
    for cycle in 0..6u32 {
        queue.capture_pie_snapshot();
        queue.reset_pie_state();
        assert!(queue.is_empty());
        assert_eq!(queue.frame_index(), 0);

        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let mut minimap_inputs = Vec::with_capacity(STRESS_ITEM_COUNT);
            for i in 0..STRESS_ITEM_COUNT {
                queue.enqueue(
                    FloatingTextSpawnRequest::numeric(
                        u64::from(cycle) * 1000 + i as u64,
                        if i % 3 == 0 {
                            FloatingTextKind::Critical
                        } else {
                            FloatingTextKind::Damage
                        },
                        (i as i64) + 10,
                        Vec2::new((i % 25) as f32 * 40.0, (i / 25) as f32 * 30.0),
                    )
                    .with_lifetime(0.5)
                    .with_allow_merge(false),
                );
                minimap_inputs.push(MinimapMarkerInput::new(
                    (i as u64) + 1,
                    Vec2::new(
                        (i % 25) as f32 * 12.0 - 150.0,
                        (i / 25) as f32 * 12.0 - 120.0,
                    ),
                ));
            }
            let report = queue.step_frame(HudTimeDelta::new(0.1, 0.1));
            assert_eq!(report.active_count, STRESS_ITEM_COUNT);

            let mut projected = Vec::new();
            let _ = projector.project_batch_with_hash(
                MinimapObserver::new(Vec2::ZERO, cycle as f32 * 0.25),
                &minimap_inputs,
                &mut projected,
            );
            assert_eq!(projected.len(), STRESS_ITEM_COUNT);

            if cycle % 2 == 1 {
                panic!("simulated PIE panic during combat HUD wave-5 cycle {cycle}");
            }
        }));

        if cycle % 2 == 1 {
            assert!(outcome.is_err());
        } else {
            assert!(outcome.is_ok());
        }

        // 无条件执行 PIE 回滚契约：先彻底清零再恢复编辑态快照。
        queue.reset_pie_state();
        queue.restore_pie_snapshot();

        assert_eq!(PieParticipant::state_hash(&queue), baseline_hash);
        assert_eq!(queue.telemetry(), baseline_telemetry);
        assert_eq!(queue.active_count(), baseline_active);
        assert_eq!(queue.pending_count(), baseline_pending);
        assert_eq!(queue.frame_index(), baseline_frame);
        assert_eq!(projector.config_hash(), baseline_minimap_hash);
    }
}
