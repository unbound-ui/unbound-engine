use std::collections::BTreeMap;
use std::f32::consts::{FRAC_PI_3, FRAC_PI_4, FRAC_PI_6};

use glam::{Quat, Vec3};
use unbound_engine_animation::{
    SPRING_BONE_SNAPSHOT_VERSION, SpringBoneChainConfig, SpringBoneDynamics, SpringBoneError,
    SpringBoneNodeConfig, SpringBoneSolver, SpringBoneSolverConfig, SpringCapsuleCollider,
    SpringChainAnchor, SpringCollider, SpringSphereCollider,
};
use unbound_engine_core::PieParticipant;

fn build_cape_chain(chain_id: u64) -> SpringBoneChainConfig {
    let dyn_upper = SpringBoneDynamics::new(22.0, 0.14, 1.0, 1.2, FRAC_PI_3, 0.04).expect("upper");
    let dyn_lower = SpringBoneDynamics::new(14.0, 0.10, 1.0, 1.5, FRAC_PI_3, 0.04).expect("lower");
    let nodes = vec![
        SpringBoneNodeConfig::root(chain_id * 100, 0.03).expect("root"),
        SpringBoneNodeConfig::child(
            chain_id * 100 + 1,
            0,
            Vec3::new(0.0, -0.35, -0.05),
            dyn_upper,
        )
        .expect("n1"),
        SpringBoneNodeConfig::child(
            chain_id * 100 + 2,
            1,
            Vec3::new(0.0, -0.35, -0.05),
            dyn_lower,
        )
        .expect("n2"),
        SpringBoneNodeConfig::child(
            chain_id * 100 + 3,
            2,
            Vec3::new(0.0, -0.35, -0.05),
            dyn_lower,
        )
        .expect("n3"),
    ];
    SpringBoneChainConfig::new(chain_id, nodes).expect("cape chain")
}

fn build_branching_hair_chain(chain_id: u64) -> SpringBoneChainConfig {
    let dyn_hair = SpringBoneDynamics::new(30.0, 0.18, 0.8, 1.4, FRAC_PI_4, 0.025).expect("hair");
    let nodes = vec![
        SpringBoneNodeConfig::root(chain_id * 100, 0.02).expect("root"),
        SpringBoneNodeConfig::child(
            chain_id * 100 + 1,
            0,
            Vec3::new(-0.12, -0.25, -0.04),
            dyn_hair,
        )
        .expect("left1"),
        SpringBoneNodeConfig::child(
            chain_id * 100 + 2,
            1,
            Vec3::new(-0.08, -0.25, -0.04),
            dyn_hair,
        )
        .expect("left2"),
        SpringBoneNodeConfig::child(
            chain_id * 100 + 3,
            0,
            Vec3::new(0.12, -0.25, -0.04),
            dyn_hair,
        )
        .expect("right1"),
        SpringBoneNodeConfig::child(
            chain_id * 100 + 4,
            3,
            Vec3::new(0.08, -0.25, -0.04),
            dyn_hair,
        )
        .expect("right2"),
    ];
    SpringBoneChainConfig::new(chain_id, nodes).expect("hair chain")
}

fn build_accessory_chain(chain_id: u64) -> SpringBoneChainConfig {
    let dyn_acc = SpringBoneDynamics::new(40.0, 0.22, 1.1, 0.6, FRAC_PI_6, 0.02).expect("acc");
    let nodes = vec![
        SpringBoneNodeConfig::root(chain_id * 100, 0.015).expect("root"),
        SpringBoneNodeConfig::child(chain_id * 100 + 1, 0, Vec3::new(0.0, -0.2, 0.0), dyn_acc)
            .expect("a1"),
        SpringBoneNodeConfig::child(chain_id * 100 + 2, 1, Vec3::new(0.0, -0.2, 0.0), dyn_acc)
            .expect("a2"),
    ];
    SpringBoneChainConfig::new(chain_id, nodes).expect("accessory chain")
}

fn run_500_tick_scenario(reverse_registration: bool) -> (Vec<[u8; 32]>, [u8; 32], u64) {
    let cfg = SpringBoneSolverConfig::new(
        Vec3::new(0.0, -9.81, 0.0),
        Vec3::new(3.5, 0.0, -1.5),
        2.5,
        4,
    )
    .expect("solver cfg");
    let mut solver = SpringBoneSolver::new(cfg).expect("solver");

    let chains = if reverse_registration {
        vec![
            build_accessory_chain(30),
            build_branching_hair_chain(20),
            build_cape_chain(10),
        ]
    } else {
        vec![
            build_cape_chain(10),
            build_branching_hair_chain(20),
            build_accessory_chain(30),
        ]
    };
    for chain in chains {
        solver.register_chain(chain).expect("register chain");
    }

    let sphere = SpringCollider::Sphere(
        SpringSphereCollider::new(Vec3::new(0.0, 1.0, 0.05), 0.28).expect("sphere"),
    );
    let capsule = SpringCollider::Capsule(
        SpringCapsuleCollider::new(Vec3::new(0.0, 0.6, 0.0), Vec3::new(0.0, 1.35, 0.0), 0.22)
            .expect("capsule"),
    );

    if reverse_registration {
        solver.register_collider(200, capsule).expect("cap");
        solver.register_collider(100, sphere).expect("sph");
    } else {
        solver.register_collider(100, sphere).expect("sph");
        solver.register_collider(200, capsule).expect("cap");
    }

    let dt = 1.0_f32 / 60.0_f32;
    let mut tick_hashes = Vec::with_capacity(500);
    for tick in 0..500u32 {
        let t = (tick as f32) * dt;
        let wind = Vec3::new((t * 1.7).sin() * 6.0, 0.5 * (t * 0.9).cos(), -2.0);
        solver.set_wind_force(wind).expect("wind");

        let base_pos = if tick < 250 {
            Vec3::new((t * 1.2).sin() * 0.4, 1.5, t * 0.35)
        } else {
            Vec3::new(20.0 + (t * 1.2).sin() * 0.4, 1.5, -10.0 + t * 0.35)
        };
        let yaw = Quat::from_rotation_y((t * 0.8).sin() * 0.6);

        let mut anchors = BTreeMap::new();
        anchors.insert(
            10,
            SpringChainAnchor::new(base_pos + Vec3::new(0.0, 0.0, -0.15), yaw).expect("a10"),
        );
        anchors.insert(
            20,
            SpringChainAnchor::new(base_pos + Vec3::new(0.0, 0.35, 0.0), yaw).expect("a20"),
        );
        anchors.insert(
            30,
            SpringChainAnchor::new(base_pos + Vec3::new(0.18, -0.1, 0.08), yaw).expect("a30"),
        );

        let report = solver.step(dt, &anchors).expect("step");
        assert_eq!(report.chains_updated, 3);
        assert_eq!(report.nodes_updated, 4 + 5 + 3);
        tick_hashes.push(report.state_hash);
    }

    (
        tick_hashes,
        solver.state_hash(),
        solver.teleport_reset_count(),
    )
}

#[test]
fn spring_bone_dual_run_500_ticks_and_out_of_order_registration_are_bit_identical() {
    let (hashes_a, final_a, teleports_a) = run_500_tick_scenario(false);
    let (hashes_b, final_b, teleports_b) = run_500_tick_scenario(false);
    let (hashes_rev, final_rev, teleports_rev) = run_500_tick_scenario(true);

    assert_eq!(teleports_a, 3);
    assert_eq!(teleports_a, teleports_b);
    assert_eq!(teleports_a, teleports_rev);
    assert_eq!(final_a, final_b);
    assert_eq!(final_a, final_rev);
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(hashes_a, hashes_rev);
}

#[test]
fn spring_bone_cone_angle_and_collider_constraints_hold_under_extreme_wind() {
    let max_cone = FRAC_PI_6;
    let dyn_cfg = SpringBoneDynamics::new(4.0, 0.05, 1.0, 1.0, max_cone, 0.05).expect("dyn");
    let cfg = SpringBoneSolverConfig::new(
        Vec3::new(0.0, -9.81, 0.0),
        Vec3::new(120.0, 0.0, 0.0),
        5.0,
        6,
    )
    .expect("cfg");
    let mut solver = SpringBoneSolver::new(cfg).expect("solver");

    let nodes = vec![
        SpringBoneNodeConfig::root(1, 0.02).expect("root"),
        SpringBoneNodeConfig::child(2, 0, Vec3::new(0.0, -0.5, 0.0), dyn_cfg).expect("c1"),
        SpringBoneNodeConfig::child(3, 1, Vec3::new(0.0, -0.5, 0.0), dyn_cfg).expect("c2"),
    ];
    solver
        .register_chain(SpringBoneChainConfig::new(1, nodes).expect("chain"))
        .expect("reg");

    let mut anchors = BTreeMap::new();
    anchors.insert(
        1,
        SpringChainAnchor::new(Vec3::new(0.0, 2.0, 0.0), Quat::IDENTITY).expect("anchor"),
    );

    for _ in 0..90 {
        solver.step(1.0 / 60.0, &anchors).expect("step");
        let states = solver.chain_node_states(1).expect("states");
        let dir_1 = (states[1].current_position - states[0].current_position).normalize();
        let angle_1 = dir_1.dot(Vec3::NEG_Y).clamp(-1.0, 1.0).acos();
        assert!(
            angle_1 <= max_cone + 1e-3,
            "node 1 cone angle {angle_1} exceeded limit {max_cone}"
        );
        let len_1 = (states[1].current_position - states[0].current_position).length();
        let len_2 = (states[2].current_position - states[1].current_position).length();
        assert!((len_1 - 0.5).abs() <= 1e-4);
        assert!((len_2 - 0.5).abs() <= 1e-4);
    }
    let final_states = solver.chain_node_states(1).expect("final states");
    assert!(final_states[1].current_position.x > 0.15);
}

#[test]
fn spring_bone_failed_step_is_atomic_and_preserves_state_hash() {
    let cfg =
        SpringBoneSolverConfig::new(Vec3::new(0.0, -9.81, 0.0), Vec3::ZERO, 2.0, 4).expect("cfg");
    let mut solver = SpringBoneSolver::new(cfg).expect("solver");
    solver
        .register_chain(build_cape_chain(1))
        .expect("reg cape");
    solver
        .register_chain(build_accessory_chain(2))
        .expect("reg acc");

    let mut valid_anchors = BTreeMap::new();
    valid_anchors.insert(
        1,
        SpringChainAnchor::new(Vec3::new(0.0, 1.5, 0.0), Quat::IDENTITY).expect("a1"),
    );
    valid_anchors.insert(
        2,
        SpringChainAnchor::new(Vec3::new(0.5, 1.5, 0.0), Quat::IDENTITY).expect("a2"),
    );
    solver.step(1.0 / 60.0, &valid_anchors).expect("step 1");
    let hash_before_fail = solver.state_hash();

    let mut broken_anchors = BTreeMap::new();
    broken_anchors.insert(
        1,
        SpringChainAnchor::new(Vec3::new(0.1, 1.5, 0.0), Quat::IDENTITY).expect("a1"),
    );
    broken_anchors.insert(
        2,
        SpringChainAnchor {
            position: Vec3::NAN,
            rotation: Quat::IDENTITY,
        },
    );
    assert_eq!(
        solver.step(1.0 / 60.0, &broken_anchors),
        Err(SpringBoneError::NonFiniteValue { field: "position" })
    );
    assert_eq!(solver.state_hash(), hash_before_fail);
}

#[test]
fn spring_bone_pie_participant_and_snapshot_roundtrip_zero_residue() {
    let cfg = SpringBoneSolverConfig::new(
        Vec3::new(0.0, -9.81, 0.0),
        Vec3::new(5.0, 0.0, -3.0),
        3.0,
        4,
    )
    .expect("cfg");
    let mut solver = SpringBoneSolver::new(cfg).expect("solver");
    solver
        .register_chain(build_cape_chain(10))
        .expect("reg cape");
    solver
        .register_chain(build_branching_hair_chain(20))
        .expect("reg hair");

    assert_eq!(solver.participant_name(), "spring_bone_solver");
    let initial_hash = PieParticipant::state_hash(&solver);

    for cycle in 0..2u32 {
        solver.capture_pie_snapshot();
        for tick in 0..80u32 {
            let t = (tick as f32) / 60.0;
            let mut anchors = BTreeMap::new();
            anchors.insert(
                10,
                SpringChainAnchor::new(
                    Vec3::new((t * 2.0).sin(), 1.5, t * 0.4),
                    Quat::from_rotation_y(t * 0.5),
                )
                .expect("a10"),
            );
            anchors.insert(
                20,
                SpringChainAnchor::new(
                    Vec3::new((t * 2.0).sin(), 1.85, t * 0.4),
                    Quat::from_rotation_y(t * 0.5),
                )
                .expect("a20"),
            );
            solver.step(1.0 / 60.0, &anchors).expect("pie step");
        }
        assert_ne!(
            PieParticipant::state_hash(&solver),
            initial_hash,
            "cycle {cycle}: state must diverge during PIE"
        );

        let mid_snap = solver.capture_snapshot();
        assert_eq!(mid_snap.version(), SPRING_BONE_SNAPSHOT_VERSION);
        assert_eq!(mid_snap.state_hash(), solver.state_hash());

        solver.restore_pie_snapshot();
        assert_eq!(
            PieParticipant::state_hash(&solver),
            initial_hash,
            "cycle {cycle}: PIE exit must restore exact pre-PIE hash"
        );
        assert_eq!(solver.tick_count(), 0);
        for chain_id in [10u64, 20u64] {
            for node in solver.chain_node_states(chain_id).expect("states") {
                assert_eq!(node.velocity, Vec3::ZERO);
                assert_eq!(node.current_position, node.previous_position);
            }
        }

        solver.restore_snapshot(&mid_snap).expect("restore mid");
        assert_eq!(solver.state_hash(), mid_snap.state_hash());
        solver.reset_pie_state();
        assert_eq!(PieParticipant::state_hash(&solver), initial_hash);
    }
}
