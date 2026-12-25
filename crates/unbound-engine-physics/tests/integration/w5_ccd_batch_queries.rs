//! `unbound-engine-physics` Wave-5 物理深化无头集成测试套件。
//!
//! 覆盖：
//! 1. 高速投射物（200..500 m/s）CCD 防穿透薄墙与多障碍反弹确定性；
//! 2. 确定性批量空间查询（`raycast_batch` / `sweep_sphere_batch` / `shapecast_batch`）
//!    乱序/并发输入双跑逐比特一致、层级掩码过滤与非有限/零方向/负距离零 panic 清洗；
//! 3. 极端质量比与零/非有限/超大冲量、外力、速度注入零 panic 与全实体有限性守卫；
//! 4. `PieParticipant` 高频物理状态变更正常退出与异常 panic 回滚零残留、逐比特哈希一致。

use glam::{Quat, Vec3};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread;
use unbound_engine_core::{DirtyDomain, DirtySet, Entity, PieParticipant, Transform, World};
use unbound_engine_physics::{
    BatchRaycastQuery, BatchRaycastResult, BatchShapecastQuery, BatchSphereSweepQuery,
    BatchSweepResult, Collider, ColliderShape, CollisionEventKind, CollisionGroups, ExternalForce,
    PhysicsConfig, PhysicsWorld, QueryFilterConfig, RigidBody, det_quat_from_axis_angle,
};

const LAYER_TERRAIN: u32 = 1 << 0;
const LAYER_PROP: u32 = 1 << 1;
const LAYER_SENSOR: u32 = 1 << 2;

type RaycastResultKey = (u64, Option<(u64, u32, [u32; 3], [u32; 3])>);
type SweepResultKey = (u64, Option<(u64, u32, [u32; 3], [u32; 3])>);

fn encode_raycast_batch(results: &[BatchRaycastResult]) -> Vec<RaycastResultKey> {
    results
        .iter()
        .map(|entry| {
            let hit_key = entry.hit.map(|h| {
                (
                    h.entity.to_bits().get(),
                    h.distance.to_bits(),
                    [
                        h.point.x.to_bits(),
                        h.point.y.to_bits(),
                        h.point.z.to_bits(),
                    ],
                    [
                        h.normal.x.to_bits(),
                        h.normal.y.to_bits(),
                        h.normal.z.to_bits(),
                    ],
                )
            });
            (entry.query_id, hit_key)
        })
        .collect()
}

fn encode_sweep_batch(results: &[BatchSweepResult]) -> Vec<SweepResultKey> {
    results
        .iter()
        .map(|entry| {
            let hit_key = entry.hit.map(|h| {
                (
                    h.entity.to_bits().get(),
                    h.distance.to_bits(),
                    [
                        h.point.x.to_bits(),
                        h.point.y.to_bits(),
                        h.point.z.to_bits(),
                    ],
                    [
                        h.normal.x.to_bits(),
                        h.normal.y.to_bits(),
                        h.normal.z.to_bits(),
                    ],
                )
            });
            (entry.query_id, hit_key)
        })
        .collect()
}

#[test]
fn ccd_high_speed_projectiles_prevent_thin_wall_tunneling_at_200_to_500_mps() {
    let run_once = || -> ([u8; 32], Vec<u8>, Vec<[u32; 3]>) {
        let dt = 1.0 / 60.0;
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::new(PhysicsConfig {
            gravity: Vec3::ZERO,
            fixed_dt: dt,
            max_ccd_substeps: 1,
            num_solver_iterations: 4,
        });

        let wall_x = 4.0_f32;
        let wall_half_thickness = 0.025_f32; // 5cm 超薄墙。
        let speeds = [200.0_f32, 350.0_f32, 500.0_f32];
        let mut projectiles: Vec<(Entity, Entity, f32)> = Vec::new();

        for (lane, &speed) in speeds.iter().enumerate() {
            let lane_z = (lane as f32) * 6.0;
            let wall = world.spawn((
                Transform::from_xyz(wall_x, 1.0, lane_z),
                RigidBody::fixed(),
                Collider::cuboid(wall_half_thickness, 3.0, 2.0)
                    .with_restitution(0.75)
                    .with_friction(0.1),
            ));
            let bullet = world.spawn((
                Transform::from_xyz(0.0, 1.0, lane_z),
                RigidBody::dynamic()
                    .with_ccd(true)
                    .with_can_sleep(false)
                    .with_linear_velocity(Vec3::new(speed, 0.0, 0.0)),
                Collider::ball(0.15)
                    .with_restitution(0.75)
                    .with_friction(0.1),
            ));
            projectiles.push((bullet, wall, speed));
        }

        physics.sync_from_ecs(&mut world, &mut dirty);

        let mut hit_wall = [false; 3];
        for tick in 0..30_u32 {
            let events = physics.step(dt);
            for ev in &events.collisions {
                if ev.kind != CollisionEventKind::Started {
                    continue;
                }
                for (idx, &(bullet, wall, _)) in projectiles.iter().enumerate() {
                    let matched = (ev.entity_a == bullet && ev.entity_b == wall)
                        || (ev.entity_a == wall && ev.entity_b == bullet);
                    if matched {
                        hit_wall[idx] = true;
                    }
                }
            }

            for &(bullet, _, speed) in &projectiles {
                let pose = physics
                    .body_transform(bullet)
                    .expect("projectile body must remain registered");
                let vel = physics
                    .body_linear_velocity(bullet)
                    .expect("projectile velocity must remain readable");
                assert!(
                    pose.translation.is_finite() && pose.rotation.is_finite() && vel.is_finite(),
                    "non-finite state for speed={speed} at tick={tick}"
                );
                assert!(
                    pose.translation.x < wall_x,
                    "CCD projectile at {speed} m/s tunneled through 5cm thin wall at x={wall_x}: got x={} on tick={tick}",
                    pose.translation.x
                );
            }
        }

        for (idx, &(_, _, speed)) in projectiles.iter().enumerate() {
            assert!(
                hit_wall[idx],
                "CCD projectile at {speed} m/s must collide with thin wall and emit Started event"
            );
        }

        let final_positions = projectiles
            .iter()
            .map(|&(bullet, _, _)| {
                let t = physics
                    .body_transform(bullet)
                    .expect("projectile transform must exist")
                    .translation;
                [t.x.to_bits(), t.y.to_bits(), t.z.to_bits()]
            })
            .collect();
        let hash = physics.state_hash().expect("state_hash must succeed");
        let snapshot = physics
            .to_snapshot_bytes()
            .expect("to_snapshot_bytes must succeed");
        (hash, snapshot, final_positions)
    };

    let (hash_a, snap_a, pos_a) = run_once();
    let (hash_b, snap_b, pos_b) = run_once();
    assert_eq!(hash_a, hash_b, "CCD dual-run state_hash must be bit-exact");
    assert_eq!(
        snap_a, snap_b,
        "CCD dual-run snapshot bytes must be identical"
    );
    assert_eq!(
        pos_a, pos_b,
        "CCD dual-run final projectile positions must be bit-exact"
    );
}

#[test]
fn ccd_high_speed_multi_obstacle_ricochet_and_determinism() {
    let run_ricochet = || -> ([u8; 32], usize, Vec3) {
        let dt = 1.0 / 60.0;
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::new(PhysicsConfig {
            gravity: Vec3::ZERO,
            fixed_dt: dt,
            max_ccd_substeps: 1,
            num_solver_iterations: 4,
        });

        // 封闭薄壁走廊（x ∈ [-3.0, 3.0], z ∈ [-3.0, 3.0]）+ 中心 45° 斜向薄挡板。
        let wall_specs = [
            (Vec3::new(3.0, 1.0, 0.0), Vec3::new(0.03, 2.0, 3.2)),
            (Vec3::new(-3.0, 1.0, 0.0), Vec3::new(0.03, 2.0, 3.2)),
            (Vec3::new(0.0, 1.0, 3.0), Vec3::new(3.2, 2.0, 0.03)),
            (Vec3::new(0.0, 1.0, -3.0), Vec3::new(3.2, 2.0, 0.03)),
        ];
        for (pos, half_extents) in wall_specs {
            world.spawn((
                Transform::from_position(pos),
                RigidBody::fixed(),
                Collider::cuboid(half_extents.x, half_extents.y, half_extents.z)
                    .with_restitution(0.92)
                    .with_friction(0.0),
            ));
        }

        // 斜向薄挡板，迫使高速球体在多面障碍间连续反弹。
        world.spawn((
            Transform {
                translation: Vec3::new(1.1, 1.0, 0.2),
                rotation: det_quat_from_axis_angle(Vec3::Y, 35.0_f32.to_radians()),
                scale: Vec3::ONE,
            },
            RigidBody::fixed(),
            Collider::cuboid(0.03, 2.0, 1.2)
                .with_restitution(0.92)
                .with_friction(0.0),
        ));

        let orb = world.spawn((
            Transform::from_xyz(-2.0, 1.0, -0.5),
            RigidBody::dynamic()
                .with_ccd(true)
                .with_can_sleep(false)
                .with_lock_rotations(true)
                .with_linear_velocity(Vec3::new(300.0, 0.0, 85.0)),
            Collider::ball(0.16)
                .with_restitution(0.92)
                .with_friction(0.0),
        ));

        physics.sync_from_ecs(&mut world, &mut dirty);

        let mut started_collisions = 0usize;
        for tick in 0..45_u32 {
            let events = physics.step(dt);
            started_collisions += events
                .collisions
                .iter()
                .filter(|ev| ev.kind == CollisionEventKind::Started)
                .count();
            let pose = physics
                .body_transform(orb)
                .expect("ricochet orb must exist");
            let vel = physics
                .body_linear_velocity(orb)
                .expect("ricochet orb velocity must exist");
            assert!(
                pose.translation.is_finite() && pose.rotation.is_finite() && vel.is_finite(),
                "ricochet state must stay finite at tick={tick}"
            );
            assert!(
                pose.translation.x.abs() < 3.05 && pose.translation.z.abs() < 3.05,
                "ricochet orb escaped 6cm thin enclosure at tick={tick}: pos={:?}",
                pose.translation
            );
        }

        let final_pos = physics
            .body_transform(orb)
            .expect("ricochet orb must exist")
            .translation;
        let hash = physics.state_hash().expect("ricochet hash must succeed");
        (hash, started_collisions, final_pos)
    };

    let (hash_a, collisions_a, pos_a) = run_ricochet();
    let (hash_b, collisions_b, pos_b) = run_ricochet();

    assert!(
        collisions_a >= 2,
        "high-speed CCD orb must rebound off multiple obstacles, got {collisions_a} started events"
    );
    assert_eq!(hash_a, hash_b, "multi-obstacle ricochet hash must match");
    assert_eq!(collisions_a, collisions_b);
    assert_eq!(pos_a.x.to_bits(), pos_b.x.to_bits());
    assert_eq!(pos_a.y.to_bits(), pos_b.y.to_bits());
    assert_eq!(pos_a.z.to_bits(), pos_b.z.to_bits());
}

#[test]
fn batch_raycast_and_sweep_order_independent_layer_masked_and_dual_run_bit_exact() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    // 同距 PROP 对，校验同距按 entity_id 确定性决胜。
    let prop_a = world.spawn((
        Transform::from_xyz(-0.35, 1.0, -3.5),
        RigidBody::fixed(),
        Collider::cuboid(0.3, 0.5, 0.5)
            .with_collision_groups(CollisionGroups::new(LAYER_PROP, u32::MAX)),
    ));
    let prop_b = world.spawn((
        Transform::from_xyz(0.35, 1.0, -3.5),
        RigidBody::fixed(),
        Collider::cuboid(0.3, 0.5, 0.5)
            .with_collision_groups(CollisionGroups::new(LAYER_PROP, u32::MAX)),
    ));
    let min_prop = prop_a.min(prop_b);

    let sensor_plate = world.spawn((
        Transform::from_xyz(0.0, 1.0, -2.0),
        Collider::cuboid(2.0, 1.0, 0.2)
            .with_sensor(true)
            .with_collision_groups(CollisionGroups::new(LAYER_SENSOR, u32::MAX)),
    ));
    let terrain_wall = world.spawn((
        Transform::from_xyz(0.0, 1.0, -6.5),
        RigidBody::fixed(),
        Collider::cuboid(4.0, 2.0, 0.5)
            .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
    ));
    let side_prop = world.spawn((
        Transform::from_xyz(5.0, 1.0, 0.0),
        RigidBody::fixed(),
        Collider::ball(0.6).with_collision_groups(CollisionGroups::new(LAYER_PROP, u32::MAX)),
    ));

    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(1.0 / 60.0);

    let ray_queries = vec![
        BatchRaycastQuery::new(10, Vec3::new(0.0, 1.0, 0.0), Vec3::NEG_Z, 20.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN)),
        BatchRaycastQuery::new(20, Vec3::new(0.0, 1.0, 0.0), Vec3::NEG_Z, 20.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_SENSOR)),
        BatchRaycastQuery::new(30, Vec3::new(-0.35, 1.0, 0.0), Vec3::NEG_Z, 20.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_PROP)),
        BatchRaycastQuery::new(40, Vec3::new(0.0, 1.0, 0.0), Vec3::X, 20.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_PROP)),
        BatchRaycastQuery::new(50, Vec3::new(0.0, 1.0, 0.0), Vec3::NEG_X, 20.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN | LAYER_PROP)),
    ];

    let sweep_queries = vec![
        BatchSphereSweepQuery::new(101, Vec3::new(0.0, 1.0, 0.0), 0.5, Vec3::NEG_Z, 12.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_PROP)),
        BatchSphereSweepQuery::new(202, Vec3::new(0.0, 1.0, 0.0), 0.5, Vec3::NEG_Z, 12.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN)),
        BatchSphereSweepQuery::new(303, Vec3::new(0.0, 1.0, 0.0), 0.5, Vec3::NEG_Z, 12.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_SENSOR)),
        BatchSphereSweepQuery::new(404, Vec3::new(0.0, 1.0, 0.0), 0.4, Vec3::X, 10.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_PROP)),
        BatchSphereSweepQuery::new(505, Vec3::new(0.0, 1.0, 0.0), 0.4, Vec3::Y, 10.0)
            .with_filter(QueryFilterConfig::default().exclude_sensors()),
    ];

    let shape_queries = vec![
        BatchShapecastQuery::new(
            1,
            ColliderShape::CapsuleY {
                half_height: 0.3,
                radius: 0.25,
            },
            Vec3::new(0.0, 1.0, 0.0),
            Quat::IDENTITY,
            Vec3::NEG_Z,
            12.0,
        )
        .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN)),
        BatchShapecastQuery::new(
            2,
            ColliderShape::Cuboid {
                half_extents: Vec3::splat(0.4),
            },
            Vec3::new(0.0, 1.0, 0.0),
            Quat::IDENTITY,
            Vec3::NEG_Z,
            12.0,
        )
        .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_PROP)),
        BatchShapecastQuery::new(
            3,
            ColliderShape::Ball { radius: 0.3 },
            Vec3::new(0.0, 1.0, 0.0),
            Quat::IDENTITY,
            Vec3::X,
            12.0,
        )
        .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_PROP)),
    ];

    // 基准顺序执行并验证层掩码过滤与同距决胜。
    let ray_base = physics.raycast_batch(&ray_queries);
    let sweep_base = physics.sweep_sphere_batch(&sweep_queries);
    let shape_base = physics.shapecast_batch(&shape_queries);

    assert_eq!(ray_base.len(), 5);
    assert_eq!(ray_base[0].query_id, 10);
    assert_eq!(
        ray_base[0].hit.expect("terrain ray must hit").entity,
        terrain_wall
    );
    assert_eq!(
        ray_base[1].hit.expect("sensor ray must hit").entity,
        sensor_plate
    );
    assert_eq!(ray_base[2].hit.expect("prop_a ray must hit").entity, prop_a);
    assert_eq!(
        ray_base[3].hit.expect("side_prop ray must hit").entity,
        side_prop
    );
    assert!(ray_base[4].hit.is_none());

    assert_eq!(sweep_base.len(), 5);
    assert_eq!(
        sweep_base[0].hit.expect("equidistant prop sweep").entity,
        min_prop
    );
    assert_eq!(
        sweep_base[1].hit.expect("terrain sweep").entity,
        terrain_wall
    );
    assert_eq!(
        sweep_base[2].hit.expect("sensor sweep").entity,
        sensor_plate
    );
    assert_eq!(
        sweep_base[3].hit.expect("side_prop sweep").entity,
        side_prop
    );
    assert!(sweep_base[4].hit.is_none());

    assert_eq!(shape_base.len(), 3);
    assert_eq!(
        shape_base[0].hit.expect("capsule terrain shapecast").entity,
        terrain_wall
    );
    assert_eq!(
        shape_base[1].hit.expect("cuboid prop shapecast").entity,
        min_prop
    );
    assert_eq!(
        shape_base[2].hit.expect("ball side shapecast").entity,
        side_prop
    );

    let ray_base_key = encode_raycast_batch(&ray_base);
    let sweep_base_key = encode_sweep_batch(&sweep_base);
    let shape_base_key = encode_sweep_batch(&shape_base);

    // 乱序（反转 + 交错）验证输出逐比特一致。
    let mut ray_rev = ray_queries.clone();
    ray_rev.reverse();
    let ray_shuf = vec![
        ray_queries[3],
        ray_queries[0],
        ray_queries[4],
        ray_queries[2],
        ray_queries[1],
    ];
    let mut sweep_rev = sweep_queries.clone();
    sweep_rev.reverse();
    let sweep_shuf = vec![
        sweep_queries[4],
        sweep_queries[2],
        sweep_queries[0],
        sweep_queries[3],
        sweep_queries[1],
    ];
    let shape_shuf = vec![
        shape_queries[2].clone(),
        shape_queries[0].clone(),
        shape_queries[1].clone(),
    ];

    assert_eq!(
        encode_raycast_batch(&physics.raycast_batch(&ray_rev)),
        ray_base_key
    );
    assert_eq!(
        encode_raycast_batch(&physics.raycast_batch(&ray_shuf)),
        ray_base_key
    );
    assert_eq!(
        encode_sweep_batch(&physics.sweep_sphere_batch(&sweep_rev)),
        sweep_base_key
    );
    assert_eq!(
        encode_sweep_batch(&physics.sweep_sphere_batch(&sweep_shuf)),
        sweep_base_key
    );
    assert_eq!(
        encode_sweep_batch(&physics.shapecast_batch(&shape_shuf)),
        shape_base_key
    );

    // 并发多线程只读查询不同排列输入，验证双跑与跨线程逐比特一致。
    let physics_ref = &physics;
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..4_usize {
            let rq = if worker % 2 == 0 {
                ray_rev.clone()
            } else {
                ray_shuf.clone()
            };
            let sq = if worker % 2 == 0 {
                sweep_shuf.clone()
            } else {
                sweep_rev.clone()
            };
            let shq = shape_shuf.clone();
            handles.push(scope.spawn(move || {
                let r = encode_raycast_batch(&physics_ref.raycast_batch(&rq));
                let s = encode_sweep_batch(&physics_ref.sweep_sphere_batch(&sq));
                let sh = encode_sweep_batch(&physics_ref.shapecast_batch(&shq));
                (r, s, sh)
            }));
        }
        for handle in handles {
            let (r, s, sh) = handle
                .join()
                .expect("concurrent batch query worker must not panic");
            assert_eq!(r, ray_base_key);
            assert_eq!(s, sweep_base_key);
            assert_eq!(sh, shape_base_key);
        }
    });
}

#[test]
fn batch_queries_non_finite_zero_dir_and_negative_distance_zero_panic() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    let target = world.spawn((
        Transform::from_xyz(0.0, 0.0, -4.0),
        RigidBody::fixed(),
        Collider::cuboid(1.0, 1.0, 0.5),
    ));
    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(1.0 / 60.0);

    let ray_batch = vec![
        BatchRaycastQuery::new(5, Vec3::ZERO, Vec3::NEG_Z, 10.0),
        BatchRaycastQuery::new(1, Vec3::NAN, Vec3::NEG_Z, 10.0),
        BatchRaycastQuery::new(2, Vec3::ZERO, Vec3::ZERO, 10.0),
        BatchRaycastQuery::new(3, Vec3::ZERO, Vec3::INFINITY, 10.0),
        BatchRaycastQuery::new(4, Vec3::ZERO, Vec3::NEG_Z, -5.0),
        BatchRaycastQuery::new(6, Vec3::ZERO, Vec3::NEG_Z, f32::NAN),
        BatchRaycastQuery::new(7, Vec3::NEG_INFINITY, Vec3::NEG_Z, f32::INFINITY),
    ];
    let ray_res = physics.raycast_batch(&ray_batch);
    assert_eq!(ray_res.len(), 7);
    for (idx, entry) in ray_res.iter().enumerate() {
        assert_eq!(entry.query_id, (idx as u64) + 1);
        if entry.query_id == 5 {
            assert_eq!(entry.hit.expect("valid ray must hit target").entity, target);
        } else {
            assert!(
                entry.hit.is_none(),
                "invalid ray query_id={} must safely return None",
                entry.query_id
            );
        }
    }

    let sweep_batch = vec![
        BatchSphereSweepQuery::new(4, Vec3::ZERO, 0.3, Vec3::NEG_Z, 10.0),
        BatchSphereSweepQuery::new(1, Vec3::NAN, 0.3, Vec3::NEG_Z, 10.0),
        BatchSphereSweepQuery::new(2, Vec3::ZERO, -0.5, Vec3::NEG_Z, 10.0),
        BatchSphereSweepQuery::new(3, Vec3::ZERO, f32::INFINITY, Vec3::NEG_Z, 10.0),
        BatchSphereSweepQuery::new(5, Vec3::ZERO, 0.3, Vec3::ZERO, 10.0),
        BatchSphereSweepQuery::new(6, Vec3::ZERO, 0.3, Vec3::NEG_Z, -1.0),
        BatchSphereSweepQuery::new(7, Vec3::ZERO, 0.3, Vec3::NEG_INFINITY, f32::NAN),
    ];
    let sweep_res = physics.sweep_sphere_batch(&sweep_batch);
    assert_eq!(sweep_res.len(), 7);
    for (idx, entry) in sweep_res.iter().enumerate() {
        assert_eq!(entry.query_id, (idx as u64) + 1);
        if entry.query_id == 4 {
            assert_eq!(
                entry
                    .hit
                    .expect("valid sphere sweep must hit target")
                    .entity,
                target
            );
        } else {
            assert!(
                entry.hit.is_none(),
                "invalid sphere sweep query_id={} must safely return None",
                entry.query_id
            );
        }
    }

    let shape_batch = vec![
        BatchShapecastQuery::new(
            3,
            ColliderShape::Ball { radius: 0.25 },
            Vec3::ZERO,
            Quat::IDENTITY,
            Vec3::NEG_Z,
            10.0,
        ),
        BatchShapecastQuery::new(
            1,
            ColliderShape::Ball { radius: -0.25 },
            Vec3::ZERO,
            Quat::IDENTITY,
            Vec3::NEG_Z,
            10.0,
        ),
        BatchShapecastQuery::new(
            2,
            ColliderShape::Ball { radius: 0.25 },
            Vec3::ZERO,
            Quat::from_xyzw(f32::NAN, 0.0, 0.0, 1.0),
            Vec3::NEG_Z,
            10.0,
        ),
        BatchShapecastQuery::new(
            4,
            ColliderShape::TriMesh {
                vertices: vec![Vec3::NAN, Vec3::X, Vec3::Y],
                indices: vec![[0, 1, 2]],
            },
            Vec3::ZERO,
            Quat::IDENTITY,
            Vec3::NEG_Z,
            10.0,
        ),
    ];
    let shape_res = physics.shapecast_batch(&shape_batch);
    assert_eq!(shape_res.len(), 4);
    assert!(shape_res[0].hit.is_none());
    assert!(shape_res[1].hit.is_none());
    assert_eq!(
        shape_res[2].hit.expect("valid shapecast must hit").entity,
        target
    );
    assert!(shape_res[3].hit.is_none());
}

#[test]
fn extreme_mass_ratios_and_non_finite_impulse_force_guards_stay_finite() {
    let run_extreme = || -> [u8; 32] {
        let dt = 1.0 / 60.0;
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::default();

        world.spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(30.0, 0.5, 30.0),
        ));

        // 极轻刚体（极小密度与极小附加质量）与极重刚体（超大质量）直接相撞。
        let feather = world.spawn((
            Transform::from_xyz(0.0, 0.5, 0.0),
            RigidBody::dynamic()
                .with_additional_mass(1.0e-9)
                .with_can_sleep(false),
            Collider::ball(0.25)
                .with_density(1.0e-12)
                .with_restitution(50.0)
                .with_friction(1.0e8),
            ExternalForce {
                force: Vec3::new(1.0e35, f32::NAN, f32::NEG_INFINITY),
                torque: Vec3::splat(1.0e35),
                impulse: Vec3::new(1.0e35, f32::INFINITY, 0.0),
                angular_impulse: Vec3::new(f32::NAN, 1.0e35, 0.0),
            },
        ));
        let anvil = world.spawn((
            Transform::from_xyz(0.0, 2.2, 0.0),
            RigidBody::dynamic()
                .with_additional_mass(1.0e12)
                .with_linear_velocity(Vec3::new(0.0, -35.0, 0.0))
                .with_can_sleep(false),
            Collider::cuboid(0.8, 0.8, 0.8).with_density(1.0e12),
        ));
        let bystander = world.spawn((
            Transform::from_xyz(1.2, 1.0, 0.0),
            RigidBody::dynamic().with_can_sleep(false),
            Collider::ball(0.4),
        ));

        physics.sync_from_ecs(&mut world, &mut dirty);

        // 注入零冲量、非有限冲量/外力/速度以及超大有限冲量，验证零 panic 且无 NaN 传播。
        for target in [feather, anvil, bystander] {
            physics
                .apply_impulse(target, Vec3::ZERO)
                .expect("zero impulse must succeed");
            physics
                .apply_impulse(target, Vec3::NAN)
                .expect("NaN impulse must be sanitized");
            physics
                .apply_impulse(target, Vec3::INFINITY)
                .expect("Inf impulse must be sanitized");
            physics
                .apply_torque_impulse(target, Vec3::NEG_INFINITY)
                .expect("-Inf torque impulse must be sanitized");
            physics
                .apply_force(target, Vec3::ZERO)
                .expect("zero force must succeed");
            physics
                .apply_force(target, Vec3::NAN)
                .expect("NaN force must be sanitized");
        }
        physics
            .apply_impulse(feather, Vec3::new(1.0e38, 1.0e38, 0.0))
            .expect("extreme finite impulse must clamp safely");
        physics
            .apply_torque_impulse(feather, Vec3::new(1.0e38, 0.0, 0.0))
            .expect("extreme finite torque impulse must clamp safely");
        physics
            .set_linear_velocity(bystander, Vec3::new(1.0e30, 0.0, 0.0))
            .expect("extreme linear velocity must clamp safely");
        physics
            .set_angular_velocity(bystander, Vec3::new(0.0, 1.0e30, 0.0))
            .expect("extreme angular velocity must clamp safely");

        for tick in 0..60_u32 {
            let step_dt = if tick == 10 { f32::NAN } else { dt };
            let _ = physics.step(step_dt);
            physics.sync_to_ecs(&mut world, &mut dirty);

            for entity in [feather, anvil, bystander] {
                let pose = physics
                    .body_transform(entity)
                    .expect("entity transform must remain valid");
                let linvel = physics
                    .body_linear_velocity(entity)
                    .expect("entity linvel must remain valid");
                let angvel = physics
                    .body_angular_velocity(entity)
                    .expect("entity angvel must remain valid");
                assert!(
                    pose.translation.is_finite()
                        && pose.rotation.is_finite()
                        && linvel.is_finite()
                        && angvel.is_finite(),
                    "entity {entity:?} produced non-finite physics state on tick {tick}"
                );
                let ecs_t = world
                    .get::<Transform>(entity)
                    .expect("ECS transform must exist");
                assert!(
                    ecs_t.translation.is_finite() && ecs_t.rotation.is_finite(),
                    "ECS transform became non-finite on tick {tick}"
                );
            }
        }

        physics
            .state_hash()
            .expect("state_hash after extreme stress must succeed")
    };

    let hash_a = run_extreme();
    let hash_b = run_extreme();
    assert_eq!(
        hash_a, hash_b,
        "extreme mass/impulse guarded simulation must remain dual-run bit-exact"
    );
}

#[test]
fn pie_participant_high_frequency_ccd_and_batch_mutations_normal_and_panic_rollback() {
    let dt = 1.0 / 60.0;
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0)
            .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
    ));
    world.spawn((
        Transform::from_xyz(5.0, 1.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.04, 2.0, 4.0)
            .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
    ));
    let baseline_orb = world.spawn((
        Transform::from_xyz(0.0, 2.0, 0.0),
        RigidBody::dynamic()
            .with_ccd(true)
            .with_linear_velocity(Vec3::new(12.0, 0.0, 0.5)),
        Collider::ball(0.35)
            .with_restitution(0.6)
            .with_collision_groups(CollisionGroups::new(LAYER_PROP, u32::MAX)),
    ));

    physics.sync_from_ecs(&mut world, &mut dirty);
    for _ in 0..5 {
        let _ = physics.step(dt);
    }

    let probe_rays = vec![
        BatchRaycastQuery::new(1, Vec3::new(-2.0, 1.5, 0.0), Vec3::X, 20.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN)),
        BatchRaycastQuery::new(2, Vec3::new(0.0, 5.0, 0.0), Vec3::NEG_Y, 10.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN)),
    ];
    let probe_sweeps = vec![
        BatchSphereSweepQuery::new(10, Vec3::new(-2.0, 1.5, 0.0), 0.25, Vec3::X, 20.0)
            .with_filter(QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN)),
    ];

    let baseline_hash = <PhysicsWorld as PieParticipant>::state_hash(&physics);
    let baseline_snapshot = physics
        .to_snapshot_bytes()
        .expect("baseline snapshot must serialize");
    let baseline_bodies = physics.body_count();
    let baseline_colliders = physics.collider_count();
    let baseline_steps = physics.step_count();
    let baseline_orb_pose = physics
        .body_transform(baseline_orb)
        .expect("baseline orb must exist");
    let baseline_ray_key = encode_raycast_batch(&physics.raycast_batch(&probe_rays));
    let baseline_sweep_key = encode_sweep_batch(&physics.sweep_sphere_batch(&probe_sweeps));

    // 构建干净参考基线，用于验证回滚后再步进 30 步完全一致。
    let mut reference = physics
        .clone_for_pie()
        .expect("reference clone must succeed");
    for _ in 0..30 {
        let _ = reference.step(dt);
    }
    let expected_post_hash = reference.state_hash().expect("reference post hash");

    // 路径 1：高频 CCD 投射 + 动态增删实体 + 批量查询 -> 正常退出 PIE 回滚。
    {
        let participant: &mut dyn PieParticipant = &mut physics;
        assert_eq!(participant.participant_name(), "physics");
        participant.capture_pie_snapshot();
    }

    let mut pie_world = World::new();
    let mut pie_dirty = DirtySet::new();
    pie_world.spawn((
        Transform::from_xyz(4.0, 1.0, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.03, 3.0, 4.0),
    ));
    let mut transient_bullets = Vec::new();
    for i in 0..24_u32 {
        let ent = pie_world.spawn((
            Transform::from_xyz(-1.0, 0.5 + (i % 4) as f32 * 0.4, (i as f32) * 0.2 - 2.0),
            RigidBody::dynamic()
                .with_ccd(true)
                .with_linear_velocity(Vec3::new(260.0 + (i as f32) * 5.0, 0.0, 0.0)),
            Collider::ball(0.12).with_restitution(0.8),
        ));
        transient_bullets.push(ent);
    }
    physics.sync_from_ecs(&mut pie_world, &mut pie_dirty);
    for tick in 0..40_u32 {
        if tick == 15 {
            for &ent in &transient_bullets[..8] {
                pie_dirty.mark(DirtyDomain::Physics, ent);
                let _ = physics.apply_impulse(ent, Vec3::new(50.0, 10.0, -5.0));
            }
            physics.sync_from_ecs(&mut pie_world, &mut pie_dirty);
        }
        let _ = physics.step(dt);
        let _ = physics.raycast_batch(&probe_rays);
    }
    assert_ne!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash,
        "high-frequency PIE mutations must diverge from editor baseline"
    );

    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.reset_pie_state();
    }
    assert_eq!(physics.body_count(), 0);
    assert_eq!(physics.collider_count(), 0);
    assert_eq!(physics.step_count(), 0);

    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.restore_pie_snapshot();
    }
    assert_eq!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash,
        "normal PIE exit must restore bit-exact state_hash"
    );
    assert_eq!(
        physics.to_snapshot_bytes().expect("restored snapshot"),
        baseline_snapshot,
        "normal PIE exit must restore byte-identical snapshot"
    );
    assert_eq!(physics.body_count(), baseline_bodies);
    assert_eq!(physics.collider_count(), baseline_colliders);
    assert_eq!(physics.step_count(), baseline_steps);
    assert_eq!(
        physics.body_transform(baseline_orb),
        Some(baseline_orb_pose)
    );
    assert_eq!(
        encode_raycast_batch(&physics.raycast_batch(&probe_rays)),
        baseline_ray_key
    );
    assert_eq!(
        encode_sweep_batch(&physics.sweep_sphere_batch(&probe_sweeps)),
        baseline_sweep_key
    );

    // 路径 2：高频 CCD + 非有限注入过程中发生异常 panic -> 兜底回滚零残留。
    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.capture_pie_snapshot();
    }

    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _ = physics.set_ccd_enabled(baseline_orb, true);
        let _ = physics.set_linear_velocity(baseline_orb, Vec3::new(420.0, 0.0, 0.0));
        let _ = physics.apply_impulse(baseline_orb, Vec3::NAN);
        for _ in 0..20 {
            let _ = physics.step(dt);
            let _ = physics.sweep_sphere_batch(&probe_sweeps);
        }
        panic!("simulated high-frequency physics panic during PIE");
    }));
    assert!(panic_res.is_err(), "simulated PIE panic must be caught");

    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    assert_eq!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash,
        "panic PIE rollback must restore bit-exact state_hash"
    );
    assert_eq!(
        physics.to_snapshot_bytes().expect("post-panic snapshot"),
        baseline_snapshot,
        "panic PIE rollback must restore byte-identical snapshot"
    );
    assert_eq!(physics.body_count(), baseline_bodies);
    assert_eq!(physics.collider_count(), baseline_colliders);
    assert_eq!(physics.step_count(), baseline_steps);
    assert_eq!(
        encode_raycast_batch(&physics.raycast_batch(&probe_rays)),
        baseline_ray_key
    );
    assert_eq!(
        encode_sweep_batch(&physics.sweep_sphere_batch(&probe_sweeps)),
        baseline_sweep_key
    );

    // 验证异常回滚后继续步进 30 步与干净基线逐比特一致。
    for _ in 0..30 {
        let _ = physics.step(dt);
    }
    assert_eq!(
        physics.state_hash().expect("post-rollback hash"),
        expected_post_hash,
        "post-panic-rollback simulation must stay bit-exact with clean reference"
    );
}
