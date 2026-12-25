//! `unbound-engine-physics` Wave-5 触发器事件确定性、碰撞层掩码与刚体休眠/唤醒无头集成测试套件。
//!
//! 覆盖：
//! 1. 碰撞与触发器（Sensor/Trigger）进入/停留/离开全生命周期，以及同帧多对接触/穿越按规范实体键严格全序输出；
//! 2. 实体乱序注册（反向/交错写入物理世界句柄槽位）下，碰撞/触发器事件流与停留查询 100% 逐帧一致；
//! 3. 碰撞层掩码（非对称掩码、零掩码全忽略、动态切换层掩码与触发器/刚体混合交互）一致性与零 panic 清洗；
//! 4. 刚体静止堆叠稳定进入休眠，以及外力、冲量、邻体移除触发确定性唤醒与双跑逐比特 `state_hash()` 一致；
//! 5. `PieParticipant` 正常退出与异常 panic 退出后，休眠态、层掩码与事件缓冲零残留逐比特回滚。

use glam::Vec3;
use std::panic::{AssertUnwindSafe, catch_unwind};
use unbound_engine_core::{DirtyDomain, DirtySet, Entity, PieParticipant, Transform, World};
use unbound_engine_physics::{
    ActiveContact, ActiveSensorOverlap, Collider, CollisionEvent, CollisionEventKind,
    CollisionGroups, ExternalForce, PhysicsConfig, PhysicsError, PhysicsWorld, QueryFilterConfig,
    RigidBody, SensorEvent,
};

const LAYER_A: u32 = 1 << 0;
const LAYER_B: u32 = 1 << 1;
const LAYER_C: u32 = 1 << 2;
const LAYER_SENSOR: u32 = 1 << 3;

fn assert_strictly_sorted_unique<T: Ord + std::fmt::Debug>(items: &[T], label: &str) {
    for pair in items.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label} must be strictly sorted and deduplicated: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
}

#[test]
fn contact_and_sensor_events_total_order_and_enter_stay_exit_lifecycle() {
    type EventRecord = (u32, Vec<CollisionEvent>, Vec<SensorEvent>);
    type ActiveRecord = (u32, Vec<ActiveContact>, Vec<ActiveSensorOverlap>);

    let run_once = || -> ([u8; 32], Vec<EventRecord>, Vec<ActiveRecord>) {
        let dt = 1.0 / 60.0;
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::new(PhysicsConfig::default());

        // 地面，位于 y = 0 表面。
        let floor = world.spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(20.0, 0.5, 20.0),
        ));

        // 两个水平排列的静态传感器（位于 y = 1.8，半高 0.35），供多颗球同帧同时穿越。
        let sensor_left = world.spawn((
            Transform::from_xyz(-1.5, 1.8, 0.0),
            Collider::cuboid(0.8, 0.35, 0.8).with_sensor(true),
        ));
        let sensor_right = world.spawn((
            Transform::from_xyz(1.5, 1.8, 0.0),
            Collider::cuboid(0.8, 0.35, 0.8).with_sensor(true),
        ));

        // 两个重叠的传感器（一个动态传感器穿过静态传感器），验证 Sensor-vs-Sensor 规范排序。
        let sensor_dyn = world.spawn((
            Transform::from_xyz(-1.5, 3.0, 0.0),
            RigidBody::dynamic().with_can_sleep(false),
            Collider::ball(0.3).with_sensor(true),
        ));

        // 两个动态刚体球，从完全相同的高度下落，同帧进入各自传感器并同帧落到地面。
        let ball_left = world.spawn((
            Transform::from_xyz(-1.5, 3.0, 0.4),
            RigidBody::dynamic().with_can_sleep(false),
            Collider::ball(0.3).with_restitution(0.0),
        ));
        let ball_right = world.spawn((
            Transform::from_xyz(1.5, 3.0, 0.0),
            RigidBody::dynamic().with_can_sleep(false),
            Collider::ball(0.3).with_restitution(0.0),
        ));

        physics.sync_from_ecs(&mut world, &mut dirty);

        let mut saw_sensor_enter = [false; 3];
        let mut saw_sensor_stay = [false; 3];
        let mut saw_sensor_exit = [false; 3];
        let mut saw_floor_enter = [false; 2];
        let mut saw_floor_stay = [false; 2];
        let mut event_trace = Vec::new();
        let mut active_trace = Vec::new();

        let (dyn_s_a, dyn_s_b) = if sensor_left <= sensor_dyn {
            (sensor_left, sensor_dyn)
        } else {
            (sensor_dyn, sensor_left)
        };

        for tick in 0..90_u32 {
            let events = physics.step(dt);
            let active_contacts = physics.active_contacts();
            let active_overlaps = physics.active_sensor_overlaps();

            // 校验所有事件与停留态输出均严格全序且满足规范实体顺序。
            assert_strictly_sorted_unique(&events.collisions, "step_events.collisions");
            assert_strictly_sorted_unique(&events.sensors, "step_events.sensors");
            assert_strictly_sorted_unique(&active_contacts, "active_contacts");
            assert_strictly_sorted_unique(&active_overlaps, "active_sensor_overlaps");

            for ev in &events.collisions {
                assert!(
                    ev.entity_a < ev.entity_b,
                    "collision event must satisfy entity_a < entity_b: {ev:?}"
                );
                let is_left = (ev.entity_a == floor && ev.entity_b == ball_left)
                    || (ev.entity_a == ball_left && ev.entity_b == floor);
                let is_right = (ev.entity_a == floor && ev.entity_b == ball_right)
                    || (ev.entity_a == ball_right && ev.entity_b == floor);
                if is_left && ev.kind == CollisionEventKind::Started {
                    saw_floor_enter[0] = true;
                }
                if is_right && ev.kind == CollisionEventKind::Started {
                    saw_floor_enter[1] = true;
                }
            }

            for c in &active_contacts {
                assert!(
                    c.entity_a < c.entity_b,
                    "active contact must satisfy entity_a < entity_b: {c:?}"
                );
            }
            if physics.is_in_contact(floor, ball_left) {
                saw_floor_stay[0] = true;
            }
            if physics.is_in_contact(floor, ball_right) {
                saw_floor_stay[1] = true;
            }

            for ev in &events.sensors {
                if ev.sensor_entity == sensor_left && ev.other_entity == ball_left {
                    match ev.kind {
                        CollisionEventKind::Started => saw_sensor_enter[0] = true,
                        CollisionEventKind::Stopped => saw_sensor_exit[0] = true,
                    }
                }
                if ev.sensor_entity == sensor_right && ev.other_entity == ball_right {
                    match ev.kind {
                        CollisionEventKind::Started => saw_sensor_enter[1] = true,
                        CollisionEventKind::Stopped => saw_sensor_exit[1] = true,
                    }
                }
                if ev.sensor_entity == dyn_s_a && ev.other_entity == dyn_s_b {
                    match ev.kind {
                        CollisionEventKind::Started => saw_sensor_enter[2] = true,
                        CollisionEventKind::Stopped => saw_sensor_exit[2] = true,
                    }
                }
            }

            if physics.is_sensor_overlapping(sensor_left, ball_left) {
                saw_sensor_stay[0] = true;
            }
            if physics.is_sensor_overlapping(sensor_right, ball_right) {
                saw_sensor_stay[1] = true;
            }
            if physics.is_sensor_overlapping(sensor_left, sensor_dyn) {
                saw_sensor_stay[2] = true;
            }

            if !events.collisions.is_empty() || !events.sensors.is_empty() {
                event_trace.push((tick, events.collisions, events.sensors));
            }
            if !active_contacts.is_empty() || !active_overlaps.is_empty() {
                active_trace.push((tick, active_contacts, active_overlaps));
            }
        }

        assert!(
            saw_sensor_enter.iter().all(|&v| v),
            "all sensors must emit Started"
        );
        assert!(
            saw_sensor_stay.iter().all(|&v| v),
            "all sensors must report active Stay overlap"
        );
        assert!(
            saw_sensor_exit.iter().all(|&v| v),
            "all sensors must emit Stopped on exit"
        );
        assert!(
            saw_floor_enter.iter().all(|&v| v),
            "both balls must collide with floor"
        );
        assert!(
            saw_floor_stay.iter().all(|&v| v),
            "both balls must maintain active floor contact"
        );

        let hash = physics.state_hash().expect("state_hash must succeed");
        (hash, event_trace, active_trace)
    };

    let (hash_a, events_a, active_a) = run_once();
    let (hash_b, events_b, active_b) = run_once();
    assert_eq!(hash_a, hash_b, "dual-run state_hash must be bit-exact");
    assert_eq!(events_a, events_b, "dual-run event stream must match");
    assert_eq!(
        active_a, active_b,
        "dual-run active contact/sensor stay stream must match"
    );
}

#[test]
fn out_of_order_registration_produces_identical_canonical_event_streams() {
    type TraceFrame = (
        u32,
        Vec<CollisionEvent>,
        Vec<SensorEvent>,
        Vec<ActiveContact>,
        Vec<ActiveSensorOverlap>,
    );

    let run_with_registration_order = |reverse_register: bool| -> Vec<TraceFrame> {
        let dt = 1.0 / 60.0;
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::new(PhysicsConfig::default());

        // 预先分配相同的 Entity ID 序列，随后按正序或逆序分批注册刚体/碰撞体，
        // 迫使 Rapier 内部 RigidBodyHandle/ColliderHandle 槽位分配顺序完全相反。
        let e_floor = world.spawn(());
        let e_sensor_1 = world.spawn(());
        let e_sensor_2 = world.spawn(());
        let e_sensor_dyn = world.spawn(());
        let e_ball_1 = world.spawn(());
        let e_ball_2 = world.spawn(());

        let specs: Vec<(Entity, Transform, Option<RigidBody>, Collider)> = vec![
            (
                e_floor,
                Transform::from_xyz(0.0, -0.5, 0.0),
                Some(RigidBody::fixed()),
                Collider::cuboid(15.0, 0.5, 15.0),
            ),
            (
                e_sensor_1,
                Transform::from_xyz(-1.2, 1.6, 0.0),
                None,
                Collider::cuboid(0.7, 0.3, 0.7).with_sensor(true),
            ),
            (
                e_sensor_2,
                Transform::from_xyz(1.2, 1.6, 0.0),
                None,
                Collider::cuboid(0.7, 0.3, 0.7).with_sensor(true),
            ),
            (
                e_sensor_dyn,
                Transform::from_xyz(-1.2, 2.7, 0.0),
                Some(RigidBody::dynamic().with_can_sleep(false)),
                Collider::ball(0.25).with_sensor(true),
            ),
            (
                e_ball_1,
                Transform::from_xyz(-1.2, 2.7, 0.35),
                Some(RigidBody::dynamic().with_can_sleep(false)),
                Collider::ball(0.25),
            ),
            (
                e_ball_2,
                Transform::from_xyz(1.2, 2.7, 0.0),
                Some(RigidBody::dynamic().with_can_sleep(false)),
                Collider::ball(0.25),
            ),
        ];

        let mut ordered = specs;
        if reverse_register {
            ordered.reverse();
        }
        for (entity, transform, maybe_rb, collider) in ordered {
            world
                .insert_one(entity, transform)
                .expect("insert transform");
            if let Some(rb) = maybe_rb {
                world.insert_one(entity, rb).expect("insert rigid body");
            }
            world.insert_one(entity, collider).expect("insert collider");
            // 每插入一个实体即同步一次，使 Rapier 句柄索引严格按插入顺序分配。
            physics.sync_from_ecs(&mut world, &mut dirty);
        }

        let mut trace = Vec::new();
        for tick in 0..80_u32 {
            let events = physics.step(dt);
            let active_contacts = physics.active_contacts();
            let active_overlaps = physics.active_sensor_overlaps();
            assert_strictly_sorted_unique(&events.collisions, "ooo collisions");
            assert_strictly_sorted_unique(&events.sensors, "ooo sensors");
            assert_strictly_sorted_unique(&active_contacts, "ooo active_contacts");
            assert_strictly_sorted_unique(&active_overlaps, "ooo active_overlaps");
            trace.push((
                tick,
                events.collisions,
                events.sensors,
                active_contacts,
                active_overlaps,
            ));
        }
        trace
    };

    let forward_trace = run_with_registration_order(false);
    let reverse_trace = run_with_registration_order(true);

    let total_events: usize = forward_trace
        .iter()
        .map(|(_, c, s, _, _)| c.len() + s.len())
        .sum();
    assert!(
        total_events >= 6,
        "test scene must emit multiple collision and sensor events, got {total_events}"
    );
    assert_eq!(
        forward_trace, reverse_trace,
        "forward vs reversed Rapier handle registration must yield 100% identical canonical event & stay streams"
    );
}

#[test]
fn collision_groups_asymmetric_zero_mask_dynamic_switch_and_sensor_mix() {
    // 1. 静态掩码语义校验（对称、非对称、零掩码）。
    let g_ab = CollisionGroups::new(LAYER_A, LAYER_B);
    let g_bc = CollisionGroups::new(LAYER_B, LAYER_C);
    let g_ba = CollisionGroups::new(LAYER_B, LAYER_A);
    let g_zero_mem = CollisionGroups::new(0, u32::MAX);
    let g_zero_flt = CollisionGroups::new(u32::MAX, 0);

    assert!(
        !g_ab.interacts_with(g_bc),
        "asymmetric masks must not interact"
    );
    assert!(g_ab.interacts_with(g_ba), "reciprocal masks must interact");
    assert!(CollisionGroups::NONE.ignores_all());
    assert!(g_zero_mem.ignores_all());
    assert!(g_zero_flt.ignores_all());
    assert!(!CollisionGroups::NONE.interacts_with(CollisionGroups::ALL));
    assert!(!g_zero_mem.interacts_with(CollisionGroups::ALL));
    assert!(!g_zero_flt.interacts_with(CollisionGroups::ALL));

    let run_layer_scenario = || -> [u8; 32] {
        let dt = 1.0 / 60.0;
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::new(PhysicsConfig::default());

        // 通道 1（x = -6）：非对称掩码 —— 地板 (B, C) vs 球 (A, B) -> 互不碰撞，球直接穿透。
        world.spawn((
            Transform::from_xyz(-6.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(1.5, 0.25, 1.5).with_collision_groups(g_bc),
        ));
        let asym_ball = world.spawn((
            Transform::from_xyz(-6.0, 1.5, 0.0),
            RigidBody::dynamic().with_can_sleep(false),
            Collider::ball(0.3).with_collision_groups(g_ab),
        ));

        // 通道 2（x = -2）：零掩码 —— 地板 ALL vs 零掩码球 NONE + 传感器 ALL -> 零碰撞、零触发器事件。
        world.spawn((
            Transform::from_xyz(-2.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(1.5, 0.25, 1.5).with_collision_groups(CollisionGroups::ALL),
        ));
        let zero_sensor = world.spawn((
            Transform::from_xyz(-2.0, 0.8, 0.0),
            Collider::cuboid(1.5, 0.3, 1.5)
                .with_sensor(true)
                .with_collision_groups(CollisionGroups::ALL),
        ));
        let zero_ball = world.spawn((
            Transform::from_xyz(-2.0, 1.5, 0.0),
            RigidBody::dynamic().with_can_sleep(false),
            Collider::ball(0.3).with_collision_groups(CollisionGroups::NONE),
        ));

        // 通道 3（x = 2）：双向匹配 (A, B) <-> (B, A)，球静止后动态切换为零掩码应立刻唤醒并穿透下落。
        let dyn_floor = world.spawn((
            Transform::from_xyz(2.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(1.5, 0.25, 1.5).with_collision_groups(g_ba),
        ));
        let dyn_box = world.spawn((
            Transform::from_xyz(2.0, 0.6, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.35, 0.35, 0.35).with_collision_groups(g_ab),
        ));

        // 通道 4（x = 6）：刚体/传感器混合与通过 ECS DirtyDomain::Physics 动态切换层掩码。
        let mix_sensor = world.spawn((
            Transform::from_xyz(6.0, 0.0, 0.0),
            Collider::cuboid(1.5, 0.4, 1.5)
                .with_sensor(true)
                .with_collision_groups(CollisionGroups::new(LAYER_SENSOR, LAYER_C)),
        ));
        let mix_body = world.spawn((
            Transform::from_xyz(6.0, 0.0, 0.0),
            RigidBody::dynamic()
                .with_gravity_scale(0.0)
                .with_can_sleep(false),
            Collider::ball(0.3).with_collision_groups(CollisionGroups::new(LAYER_A, LAYER_SENSOR)),
        ));

        physics.sync_from_ecs(&mut world, &mut dirty);

        // 查询未注册实体的层掩码与修改应安全返回 None / Err，零 panic。
        let ghost = world.spawn(());
        assert_eq!(physics.collision_groups(ghost), None);
        assert_eq!(
            physics.set_collision_groups(ghost, CollisionGroups::NONE),
            Err(PhysicsError::EntityNotRegistered(ghost))
        );
        assert_eq!(
            physics.set_collider_sensor(ghost, true),
            Err(PhysicsError::EntityNotRegistered(ghost))
        );

        // 零层掩码空间查询应零 panic 返回空。
        let zero_filter = QueryFilterConfig::default().with_layer_mask(0);
        assert!(
            physics
                .raycast(
                    Vec3::new(2.0, 3.0, 0.0),
                    Vec3::NEG_Y,
                    10.0,
                    true,
                    &zero_filter
                )
                .is_none()
        );
        assert!(
            physics
                .overlap_sphere(Vec3::new(2.0, 0.5, 0.0), 5.0, &zero_filter)
                .is_empty()
        );
        assert!(
            physics
                .sweep_sphere(
                    Vec3::new(2.0, 3.0, 0.0),
                    0.3,
                    Vec3::NEG_Y,
                    10.0,
                    &zero_filter
                )
                .is_none()
        );

        let mut zero_ball_triggered_any = false;
        let mut mix_sensor_triggered_before_switch = false;

        // 推进 90 步让通道 1/2 自由穿透，通道 3 落稳在地板上。
        for _ in 0..90 {
            let events = physics.step(dt);
            for ev in &events.collisions {
                if ev.entity_a == zero_ball || ev.entity_b == zero_ball {
                    zero_ball_triggered_any = true;
                }
            }
            for ev in &events.sensors {
                if ev.other_entity == zero_ball || ev.sensor_entity == zero_sensor {
                    zero_ball_triggered_any = true;
                }
                if ev.sensor_entity == mix_sensor && ev.other_entity == mix_body {
                    mix_sensor_triggered_before_switch = true;
                }
            }
        }

        let asym_y = physics
            .body_transform(asym_ball)
            .expect("asym_ball exists")
            .translation
            .y;
        let zero_y = physics
            .body_transform(zero_ball)
            .expect("zero_ball exists")
            .translation
            .y;
        let dyn_box_y_before = physics
            .body_transform(dyn_box)
            .expect("dyn_box exists")
            .translation
            .y;

        assert!(
            asym_y < -2.0,
            "asymmetric-mask ball must pass through floor, got y={asym_y}"
        );
        assert!(
            zero_y < -2.0,
            "zero-mask ball must pass through floor, got y={zero_y}"
        );
        assert!(
            !zero_ball_triggered_any,
            "zero-mask ball must never emit collision or sensor events"
        );
        assert!(
            dyn_box_y_before > 0.45 && dyn_box_y_before < 0.75,
            "matching-mask box must rest on floor, got y={dyn_box_y_before}"
        );
        assert!(
            physics.is_in_contact(dyn_floor, dyn_box),
            "matching-mask box must be in active contact with floor"
        );
        assert!(
            !mix_sensor_triggered_before_switch,
            "mismatched sensor/body mask must not trigger before dynamic switch"
        );

        // 动态切换通道 3 刚体掩码为零掩码，应立即唤醒并穿透地板。
        physics
            .set_collision_groups(dyn_box, CollisionGroups::NONE)
            .expect("dynamic collision_groups switch must succeed");
        assert_eq!(
            physics.collision_groups(dyn_box),
            Some(CollisionGroups::NONE)
        );

        // 通过 ECS 组件 + DirtyDomain::Physics 动态将通道 4 传感器过滤器切换为包含 LAYER_A。
        if let Ok(mut col) = world.get_mut::<Collider>(mix_sensor) {
            col.collision_groups = CollisionGroups::new(LAYER_SENSOR, LAYER_A);
        }
        dirty.mark(DirtyDomain::Physics, mix_sensor);
        physics.sync_from_ecs(&mut world, &mut dirty);
        assert_eq!(
            physics.collision_groups(mix_sensor),
            Some(CollisionGroups::new(LAYER_SENSOR, LAYER_A))
        );

        let mut saw_dyn_box_stopped = false;
        let mut saw_mix_sensor_started = false;
        for _ in 0..45 {
            let events = physics.step(dt);
            for ev in &events.collisions {
                let involves = (ev.entity_a == dyn_floor && ev.entity_b == dyn_box)
                    || (ev.entity_a == dyn_box && ev.entity_b == dyn_floor);
                if involves && ev.kind == CollisionEventKind::Stopped {
                    saw_dyn_box_stopped = true;
                }
            }
            for ev in &events.sensors {
                if ev.sensor_entity == mix_sensor
                    && ev.other_entity == mix_body
                    && ev.kind == CollisionEventKind::Started
                {
                    saw_mix_sensor_started = true;
                }
            }
        }

        let dyn_box_y_after = physics
            .body_transform(dyn_box)
            .expect("dyn_box exists")
            .translation
            .y;
        assert!(
            saw_dyn_box_stopped,
            "switching resting box to zero mask must emit Stopped contact event"
        );
        assert!(
            dyn_box_y_after < -1.0,
            "box switched to zero mask must wake and fall through floor, got y={dyn_box_y_after}"
        );
        assert!(
            saw_mix_sensor_started && physics.is_sensor_overlapping(mix_sensor, mix_body),
            "dynamically updated sensor mask via ECS dirty must start overlapping mix_body"
        );

        // 动态将 mix_sensor 切换为实体碰撞体再切回传感器，验证零 panic 与状态一致。
        physics
            .set_collider_sensor(mix_sensor, false)
            .expect("toggle sensor off must succeed");
        let _ = physics.step(dt);
        physics
            .set_collider_sensor(mix_sensor, true)
            .expect("toggle sensor on must succeed");
        let _ = physics.step(dt);

        physics.state_hash().expect("state_hash must succeed")
    };

    let hash_a = run_layer_scenario();
    let hash_b = run_layer_scenario();
    assert_eq!(
        hash_a, hash_b,
        "collision layer mask scenario must be dual-run bit-exact"
    );
}

#[test]
fn rigid_body_sleep_stack_and_deterministic_wake_by_force_impulse_and_neighbor_removal() {
    let run_sleep_wake = || -> ([u8; 32], u32, [u32; 3], [u32; 3], [u32; 3]) {
        let dt = 1.0 / 60.0;
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::new(PhysicsConfig::default());

        // 基础大地面（位于 y = -3.0），用于承接下方支撑体移除后坠落的堆叠体。
        world.spawn((
            Transform::from_xyz(0.0, -3.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(30.0, 0.5, 30.0),
        ));

        // 堆叠 A（x = -4.0）：固定平台 + 2 个堆叠方块，验证邻体（固定平台）移除触发休眠体确定性唤醒。
        let support_a = world.spawn((
            Transform::from_xyz(-4.0, -0.25, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(1.5, 0.25, 1.5).with_friction(0.8),
        ));
        let stack_a_low = world.spawn((
            Transform::from_xyz(-4.0, 0.4, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.4, 0.4, 0.4).with_friction(0.8),
        ));
        let stack_a_top = world.spawn((
            Transform::from_xyz(-4.0, 1.2, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.4, 0.4, 0.4).with_friction(0.8),
        ));

        // 堆叠 B（x = 0.0）：固定平台 + 方块，验证外力（apply_force）触发休眠唤醒。
        world.spawn((
            Transform::from_xyz(0.0, -0.25, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(1.5, 0.25, 1.5).with_friction(0.8),
        ));
        let box_force = world.spawn((
            Transform::from_xyz(0.0, 0.4, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.4, 0.4, 0.4).with_friction(0.5),
            ExternalForce::default(),
        ));

        // 堆叠 C（x = 4.0）：固定平台 + 方块，验证冲量（apply_impulse）触发休眠唤醒。
        world.spawn((
            Transform::from_xyz(4.0, -0.25, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(1.5, 0.25, 1.5).with_friction(0.8),
        ));
        let box_impulse = world.spawn((
            Transform::from_xyz(4.0, 0.4, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.4, 0.4, 0.4).with_friction(0.5),
        ));

        physics.sync_from_ecs(&mut world, &mut dirty);

        let dynamic_bodies = [stack_a_low, stack_a_top, box_force, box_impulse];
        let mut all_slept_tick = None;
        for tick in 1..=300_u32 {
            let _ = physics.step(dt);
            if dynamic_bodies
                .iter()
                .all(|&e| physics.is_body_sleeping(e) == Some(true))
            {
                all_slept_tick = Some(tick);
                break;
            }
        }
        let sleep_tick =
            all_slept_tick.expect("resting stacks must stably enter sleep within 300 ticks");

        // 零冲量/非有限外力不应误唤醒已休眠刚体且零 panic。
        physics
            .apply_impulse(box_impulse, Vec3::ZERO)
            .expect("zero impulse ok");
        physics
            .apply_impulse(box_impulse, Vec3::NAN)
            .expect("NaN impulse sanitized");
        physics
            .apply_force(box_force, Vec3::ZERO)
            .expect("zero force ok");
        physics
            .apply_force(box_force, Vec3::INFINITY)
            .expect("Inf force sanitized");
        assert_eq!(
            physics.is_body_sleeping(box_impulse),
            Some(true),
            "zero/NaN impulse must not wake sleeping body"
        );
        assert_eq!(
            physics.is_body_sleeping(box_force),
            Some(true),
            "zero/Inf force must not wake sleeping body"
        );

        let a_top_y_before = physics
            .body_transform(stack_a_top)
            .expect("stack_a_top exists")
            .translation
            .y;
        let force_x_before = physics
            .body_transform(box_force)
            .expect("box_force exists")
            .translation
            .x;
        let impulse_x_before = physics
            .body_transform(box_impulse)
            .expect("box_impulse exists")
            .translation
            .x;

        // 1. 邻体移除唤醒：移除堆叠 A 下方的固定支撑平台并同步 ECS。
        world.despawn(support_a).expect("despawn support_a");
        // 2. 外力唤醒：通过 ECS ExternalForce 施加水平推力。
        if let Ok(mut ext) = world.get_mut::<ExternalForce>(box_force) {
            ext.force = Vec3::new(40.0, 0.0, 0.0);
        }
        physics.sync_from_ecs(&mut world, &mut dirty);

        // 3. 冲量唤醒：通过直接 API 对休眠体施加瞬时冲量。
        physics
            .apply_impulse(box_impulse, Vec3::new(6.0, 2.0, 0.0))
            .expect("apply_impulse must wake body");

        assert_eq!(
            physics.is_body_sleeping(stack_a_low),
            Some(false),
            "removing supporting neighbor must wake resting lower body immediately"
        );
        assert_eq!(
            physics.is_body_sleeping(box_force),
            Some(false),
            "non-zero ExternalForce must wake sleeping body immediately"
        );
        assert_eq!(
            physics.is_body_sleeping(box_impulse),
            Some(false),
            "non-zero apply_impulse must wake sleeping body immediately"
        );

        for _ in 0..45 {
            let _ = physics.step(dt);
        }

        let a_top_pos = physics
            .body_transform(stack_a_top)
            .expect("stack_a_top exists")
            .translation;
        let force_pos = physics
            .body_transform(box_force)
            .expect("box_force exists")
            .translation;
        let impulse_pos = physics
            .body_transform(box_impulse)
            .expect("box_impulse exists")
            .translation;

        assert!(
            a_top_pos.y < a_top_y_before - 0.5,
            "upper stacked box must wake and fall after support removal: before={a_top_y_before}, after={}",
            a_top_pos.y
        );
        assert!(
            force_pos.x > force_x_before + 0.5,
            "force-woken box must translate along +X: before={force_x_before}, after={}",
            force_pos.x
        );
        assert!(
            impulse_pos.x > impulse_x_before + 0.5,
            "impulse-woken box must translate along +X: before={impulse_x_before}, after={}",
            impulse_pos.x
        );

        let hash = physics.state_hash().expect("state_hash must succeed");
        (
            hash,
            sleep_tick,
            [
                a_top_pos.x.to_bits(),
                a_top_pos.y.to_bits(),
                a_top_pos.z.to_bits(),
            ],
            [
                force_pos.x.to_bits(),
                force_pos.y.to_bits(),
                force_pos.z.to_bits(),
            ],
            [
                impulse_pos.x.to_bits(),
                impulse_pos.y.to_bits(),
                impulse_pos.z.to_bits(),
            ],
        )
    };

    let (hash_a, sleep_tick_a, a_pos_a, f_pos_a, i_pos_a) = run_sleep_wake();
    let (hash_b, sleep_tick_b, a_pos_b, f_pos_b, i_pos_b) = run_sleep_wake();

    assert_eq!(
        sleep_tick_a, sleep_tick_b,
        "sleep entry tick must be deterministic"
    );
    assert_eq!(
        a_pos_a, a_pos_b,
        "neighbor-removal wake trajectory must be bit-exact"
    );
    assert_eq!(f_pos_a, f_pos_b, "force-wake trajectory must be bit-exact");
    assert_eq!(
        i_pos_a, i_pos_b,
        "impulse-wake trajectory must be bit-exact"
    );
    assert_eq!(
        hash_a, hash_b,
        "sleep/wake dual-run state_hash must be bit-exact"
    );
}

#[test]
fn pie_participant_sleep_state_and_event_buffer_zero_residual_normal_and_panic_rollback() {
    let dt = 1.0 / 60.0;
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    let floor = world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0)
            .with_collision_groups(CollisionGroups::new(LAYER_A, LAYER_A | LAYER_B)),
    ));
    let sleeping_box = world.spawn((
        Transform::from_xyz(0.0, 0.4, 0.0),
        RigidBody::dynamic(),
        Collider::cuboid(0.4, 0.4, 0.4)
            .with_friction(0.8)
            .with_collision_groups(CollisionGroups::new(LAYER_B, LAYER_A | LAYER_SENSOR)),
    ));
    let overlap_sensor = world.spawn((
        Transform::from_xyz(0.0, 0.4, 0.0),
        Collider::cuboid(0.6, 0.6, 0.6)
            .with_sensor(true)
            .with_collision_groups(CollisionGroups::new(LAYER_SENSOR, LAYER_B)),
    ));

    physics.sync_from_ecs(&mut world, &mut dirty);

    // 推进直至 sleeping_box 稳定进入休眠且与 floor 保持接触、与 overlap_sensor 保持停留重叠。
    for _ in 0..240 {
        let _ = physics.step(dt);
        if physics.is_body_sleeping(sleeping_box) == Some(true) {
            break;
        }
    }
    assert_eq!(
        physics.is_body_sleeping(sleeping_box),
        Some(true),
        "baseline box must be sleeping before PIE capture"
    );
    assert!(
        physics.is_in_contact(floor, sleeping_box),
        "baseline box must have active contact with floor"
    );
    assert!(
        physics.is_sensor_overlapping(overlap_sensor, sleeping_box),
        "baseline box must overlap sensor"
    );

    let baseline_hash = <PhysicsWorld as PieParticipant>::state_hash(&physics);
    let baseline_snapshot = physics
        .to_snapshot_bytes()
        .expect("baseline snapshot must serialize");
    let baseline_contacts = physics.active_contacts();
    let baseline_overlaps = physics.active_sensor_overlaps();
    let baseline_groups = physics.collision_groups(sleeping_box);

    // 干净参考副本：用于校验回滚后再步进 30 步零残留事件与逐比特哈希一致。
    let mut reference = physics
        .clone_for_pie()
        .expect("reference clone must succeed");
    let mut expected_events = Vec::new();
    for _ in 0..30 {
        expected_events.push(reference.step(dt));
    }
    let expected_post_hash = reference.state_hash().expect("reference post hash");

    // 路径 1：正常 PIE 期间唤醒刚体、切换掩码、触发大量碰撞/触发器事件 -> 退出回滚零残留。
    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.capture_pie_snapshot();
    }
    physics
        .apply_impulse(sleeping_box, Vec3::new(12.0, 15.0, -4.0))
        .expect("PIE impulse must succeed");
    physics
        .set_collision_groups(sleeping_box, CollisionGroups::NONE)
        .expect("PIE mask change must succeed");
    assert_eq!(physics.is_body_sleeping(sleeping_box), Some(false));
    for _ in 0..35 {
        let _ = physics.step(dt);
    }
    assert_ne!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash
    );

    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    assert_eq!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash,
        "normal PIE rollback must restore bit-exact state_hash"
    );
    assert_eq!(
        physics.to_snapshot_bytes().expect("restored snapshot"),
        baseline_snapshot
    );
    assert_eq!(
        physics.is_body_sleeping(sleeping_box),
        Some(true),
        "normal PIE rollback must restore sleeping state"
    );
    assert_eq!(physics.collision_groups(sleeping_box), baseline_groups);
    assert_eq!(physics.active_contacts(), baseline_contacts);
    assert_eq!(physics.active_sensor_overlaps(), baseline_overlaps);

    // 路径 2：PIE 期间发生异常 panic（唤醒 + 掩码切换 + 显式 sleep/wake 交错）-> 兜底回滚零残留。
    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.capture_pie_snapshot();
    }

    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _ = physics.wake_up_body(sleeping_box);
        let _ = physics.apply_impulse(sleeping_box, Vec3::new(-8.0, 10.0, 5.0));
        let _ = physics.set_collider_sensor(overlap_sensor, false);
        for _ in 0..20 {
            let _ = physics.step(dt);
        }
        let _ = physics.sleep_body(sleeping_box);
        panic!("simulated PIE panic after sleep/mask/event mutations");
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
        physics.is_body_sleeping(sleeping_box),
        Some(true),
        "panic PIE rollback must restore sleeping state"
    );
    assert_eq!(physics.collision_groups(sleeping_box), baseline_groups);
    assert_eq!(physics.active_contacts(), baseline_contacts);
    assert_eq!(physics.active_sensor_overlaps(), baseline_overlaps);

    // 回滚后继续步进 30 步，验证事件缓冲零残留且逐比特哈希与干净基线一致。
    let mut actual_events = Vec::new();
    for _ in 0..30 {
        actual_events.push(physics.step(dt));
    }
    assert_eq!(
        actual_events, expected_events,
        "post-panic-rollback event stream must have zero residual events"
    );
    assert_eq!(
        physics.state_hash().expect("post-rollback hash"),
        expected_post_hash,
        "post-panic-rollback state_hash must match clean reference"
    );
}
