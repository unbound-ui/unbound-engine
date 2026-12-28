use unbound_engine_audio::{
    AcousticPortalConfig, AcousticPortalDirection, AcousticPortalGraph, AcousticPortalId,
    AcousticPortalSpec, AcousticPropagationQuery, AcousticPropagationStatus,
    AcousticRoomEnvironment, AcousticRoomId, AcousticRoomSpec, MAX_APERTURE_BPS, MAX_LPF_CUTOFF_HZ,
    MIN_LPF_CUTOFF_HZ,
};
use unbound_engine_core::{PieParticipant, Vec3};

fn build_demo_graph(reverse_registration: bool) -> AcousticPortalGraph {
    let mut graph = AcousticPortalGraph::new(AcousticPortalConfig::default());
    let mut rooms = vec![
        AcousticRoomSpec::from_vec3(
            AcousticRoomId::new(1),
            AcousticRoomEnvironment::Indoor,
            Vec3::new(0.0, 0.0, 0.0),
            600,
            0,
        ),
        AcousticRoomSpec::from_vec3(
            AcousticRoomId::new(2),
            AcousticRoomEnvironment::Indoor,
            Vec3::new(10.0, 0.0, 0.0),
            400,
            0,
        ),
        AcousticRoomSpec::from_vec3(
            AcousticRoomId::new(3),
            AcousticRoomEnvironment::SemiOpen,
            Vec3::new(10.0, 10.0, 0.0),
            300,
            0,
        ),
        AcousticRoomSpec::from_vec3(
            AcousticRoomId::new(4),
            AcousticRoomEnvironment::Outdoor,
            Vec3::new(20.0, 10.0, 0.0),
            100,
            0,
        ),
    ];
    let mut portals = vec![
        AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(101),
            AcousticRoomId::new(1),
            AcousticRoomId::new(2),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(5.0, 0.0, 0.0),
            MAX_APERTURE_BPS,
        )
        .with_transmission_losses(1_000, 24_000),
        AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(102),
            AcousticRoomId::new(2),
            AcousticRoomId::new(3),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(10.0, 5.0, 0.0),
            7_500,
        )
        .with_transmission_losses(1_500, 22_000),
        AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(103),
            AcousticRoomId::new(3),
            AcousticRoomId::new(4),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(15.0, 10.0, 0.0),
            9_000,
        )
        .with_transmission_losses(1_000, 20_000),
        AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(104),
            AcousticRoomId::new(1),
            AcousticRoomId::new(4),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(10.0, 5.0, 0.0),
            1_000,
        )
        .with_transmission_losses(2_000, 40_000),
    ];

    if reverse_registration {
        rooms.reverse();
        portals.reverse();
    }

    for room in rooms {
        graph.register_room(room);
    }
    for portal in portals {
        graph.register_portal(portal);
    }
    graph
}

#[test]
fn acoustic_portal_out_of_order_registration_and_dual_run_blake3_determinism() {
    let mut graph_a = build_demo_graph(false);
    let mut graph_b = build_demo_graph(true);
    assert_eq!(graph_a.topology_hash(), graph_b.topology_hash());
    assert_eq!(graph_a.state_hash(), graph_b.state_hash());

    let queries = [
        AcousticPropagationQuery::from_vec3(
            AcousticRoomId::new(1),
            Vec3::new(1.0, 0.0, 0.0),
            AcousticRoomId::new(4),
            Vec3::new(19.0, 10.0, 0.0),
        ),
        AcousticPropagationQuery::from_vec3(
            AcousticRoomId::new(1),
            Vec3::new(0.0, 0.0, 0.0),
            AcousticRoomId::new(3),
            Vec3::new(10.0, 9.0, 0.0),
        ),
        AcousticPropagationQuery::from_vec3(
            AcousticRoomId::new(2),
            Vec3::new(9.0, 1.0, 0.0),
            AcousticRoomId::new(2),
            Vec3::new(11.0, -1.0, 0.0),
        ),
    ];

    for tick in 1..=10 {
        graph_a.begin_tick(tick);
        graph_b.begin_tick(tick);
        let aperture = ((tick * 1_000) % 10_001) as u16;
        assert!(graph_a.set_portal_aperture(AcousticPortalId::new(104), aperture));
        assert!(graph_b.set_portal_aperture(AcousticPortalId::new(104), aperture));

        for query in queries {
            let sol_a = graph_a.solve(query);
            let sol_b = graph_b.solve(query);
            assert_eq!(sol_a, sol_b);
            assert_eq!(sol_a.solution_hash, sol_b.solution_hash);
            assert_eq!(sol_a.solution_hash, sol_a.compute_solution_hash());
        }
        assert_eq!(graph_a.state_hash(), graph_b.state_hash());
    }
}

#[test]
fn acoustic_portal_aperture_affects_route_attenuation_lpf_and_virtual_direction() {
    let mut graph = build_demo_graph(false);
    let query = AcousticPropagationQuery::from_vec3(
        AcousticRoomId::new(1),
        Vec3::new(0.0, 0.0, 0.0),
        AcousticRoomId::new(4),
        Vec3::new(20.0, 10.0, 0.0),
    );

    assert!(graph.set_portal_aperture(AcousticPortalId::new(104), 0));
    let hallway = graph.solve(query);
    assert_eq!(hallway.status, AcousticPropagationStatus::Propagated);
    assert_eq!(
        hallway.traversed_portals,
        vec![
            AcousticPortalId::new(101),
            AcousticPortalId::new(102),
            AcousticPortalId::new(103),
        ]
    );
    assert!((hallway.virtual_source_direction.x + 1.0).abs() < 1e-4);
    assert!(hallway.virtual_source_direction.y.abs() < 1e-4);
    assert!((MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&hallway.diffraction_lpf_hz));

    assert!(graph.set_portal_aperture(AcousticPortalId::new(104), MAX_APERTURE_BPS));
    let shortcut = graph.solve(query);
    assert_eq!(shortcut.status, AcousticPropagationStatus::Propagated);
    assert_eq!(shortcut.traversed_portals, vec![AcousticPortalId::new(104)]);
    assert!(shortcut.cost_units < hallway.cost_units);
    assert!(shortcut.total_attenuation_mdb < hallway.total_attenuation_mdb);
    assert!(shortcut.diffraction_lpf_hz > hallway.diffraction_lpf_hz);
    assert!(shortcut.virtual_source_direction.x < 0.0);
    assert!(shortcut.virtual_source_direction.y < 0.0);
}

#[test]
fn acoustic_portal_single_tick_cache_and_dirty_room_incremental_recomputation() {
    let mut graph = AcousticPortalGraph::default();
    for id in [1, 2, 10, 11] {
        graph.register_room(AcousticRoomSpec::from_vec3(
            AcousticRoomId::new(id),
            AcousticRoomEnvironment::Indoor,
            Vec3::new(id as f32 * 4.0, 0.0, 0.0),
            200,
            0,
        ));
    }
    graph.register_portal(AcousticPortalSpec::from_vec3(
        AcousticPortalId::new(1),
        AcousticRoomId::new(1),
        AcousticRoomId::new(2),
        AcousticPortalDirection::Bidirectional,
        Vec3::new(6.0, 0.0, 0.0),
        MAX_APERTURE_BPS,
    ));
    graph.register_portal(AcousticPortalSpec::from_vec3(
        AcousticPortalId::new(2),
        AcousticRoomId::new(10),
        AcousticRoomId::new(11),
        AcousticPortalDirection::Bidirectional,
        Vec3::new(42.0, 0.0, 0.0),
        MAX_APERTURE_BPS,
    ));

    let q_wing_a = AcousticPropagationQuery::from_vec3(
        AcousticRoomId::new(1),
        Vec3::new(4.0, 0.0, 0.0),
        AcousticRoomId::new(2),
        Vec3::new(8.0, 0.0, 0.0),
    );
    let q_wing_b = AcousticPropagationQuery::from_vec3(
        AcousticRoomId::new(10),
        Vec3::new(40.0, 0.0, 0.0),
        AcousticRoomId::new(11),
        Vec3::new(44.0, 0.0, 0.0),
    );

    graph.begin_tick(1);
    let _ = graph.solve(q_wing_a);
    let _ = graph.solve(q_wing_b);
    assert_eq!(graph.cache_stats().recomputations, 2);
    assert_eq!(graph.cache_stats().cache_hits, 0);

    let _ = graph.solve(q_wing_a);
    let _ = graph.solve(q_wing_b);
    assert_eq!(graph.cache_stats().recomputations, 2);
    assert_eq!(graph.cache_stats().cache_hits, 2);

    assert!(graph.set_portal_aperture(AcousticPortalId::new(1), 2_000));
    let _ = graph.solve(q_wing_b);
    assert_eq!(graph.cache_stats().cache_hits, 3);
    assert_eq!(graph.cache_stats().recomputations, 2);

    let _ = graph.solve(q_wing_a);
    assert_eq!(graph.cache_stats().recomputations, 3);

    graph.begin_tick(2);
    assert_eq!(graph.cache_stats().cached_entries, 0);
    let _ = graph.solve(q_wing_b);
    assert_eq!(graph.cache_stats().recomputations, 4);
}

#[test]
fn acoustic_portal_disconnected_cycles_and_non_finite_coords_never_panic() {
    let mut graph = AcousticPortalGraph::default();
    let r1 = AcousticRoomId::new(1);
    let r2 = AcousticRoomId::new(2);
    let r3 = AcousticRoomId::new(3);
    graph.register_room(AcousticRoomSpec::from_vec3(
        r1,
        AcousticRoomEnvironment::Indoor,
        Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
        u16::MAX,
        u32::MAX,
    ));
    graph.register_room(AcousticRoomSpec::from_vec3(
        r2,
        AcousticRoomEnvironment::Outdoor,
        Vec3::new(10.0, 0.0, 0.0),
        0,
        0,
    ));
    graph.register_room(AcousticRoomSpec::from_vec3(
        r3,
        AcousticRoomEnvironment::Indoor,
        Vec3::new(50.0, 0.0, 0.0),
        0,
        0,
    ));
    graph.register_portal(AcousticPortalSpec::from_vec3(
        AcousticPortalId::new(1),
        r1,
        r2,
        AcousticPortalDirection::Bidirectional,
        Vec3::new(f32::NAN, 0.0, f32::INFINITY),
        u16::MAX,
    ));
    graph.register_portal(AcousticPortalSpec::from_vec3(
        AcousticPortalId::new(2),
        r2,
        r1,
        AcousticPortalDirection::Bidirectional,
        Vec3::new(5.0, 0.0, 0.0),
        MAX_APERTURE_BPS,
    ));

    let disconnected = graph.solve(AcousticPropagationQuery::from_vec3(
        r1,
        Vec3::new(f32::NAN, f32::INFINITY, 0.0),
        r3,
        Vec3::new(f32::NEG_INFINITY, f32::NAN, 0.0),
    ));
    assert_eq!(disconnected.status, AcousticPropagationStatus::Unreachable);
    assert_eq!(disconnected.transmission_gain, 0.0);
    assert_eq!(disconnected.virtual_source_direction, Vec3::ZERO);
    assert!(disconnected.diffraction_lpf_hz.is_finite());

    let unregistered = graph.solve(AcousticPropagationQuery::from_vec3(
        AcousticRoomId::new(999),
        Vec3::ZERO,
        r2,
        Vec3::ZERO,
    ));
    assert_eq!(unregistered.status, AcousticPropagationStatus::Unreachable);
}

#[test]
fn acoustic_portal_pie_participant_rollback_leaves_zero_residual_state() {
    let mut graph = build_demo_graph(false);
    let query = AcousticPropagationQuery::from_vec3(
        AcousticRoomId::new(1),
        Vec3::ZERO,
        AcousticRoomId::new(4),
        Vec3::new(20.0, 10.0, 0.0),
    );
    graph.begin_tick(1);
    let baseline_solution = graph.solve(query);
    let baseline_hash = graph.state_hash();

    let participant: &mut dyn PieParticipant = &mut graph;
    assert_eq!(participant.participant_name(), "acoustic_portal_graph");
    assert_eq!(participant.state_hash(), baseline_hash);
    participant.capture_pie_snapshot();

    graph.begin_tick(42);
    assert!(graph.set_portal_aperture(AcousticPortalId::new(101), 0));
    assert!(graph.set_portal_aperture(AcousticPortalId::new(104), MAX_APERTURE_BPS));
    graph.register_room(AcousticRoomSpec::from_vec3(
        AcousticRoomId::new(99),
        AcousticRoomEnvironment::Outdoor,
        Vec3::new(100.0, 0.0, 0.0),
        0,
        0,
    ));
    let mutated_solution = graph.solve(query);
    assert_ne!(
        mutated_solution.solution_hash,
        baseline_solution.solution_hash
    );
    assert_ne!(graph.state_hash(), baseline_hash);

    let participant: &mut dyn PieParticipant = &mut graph;
    participant.reset_pie_state();
    participant.restore_pie_snapshot();
    assert_eq!(participant.state_hash(), baseline_hash);

    assert_eq!(graph.current_tick(), 1);
    assert_eq!(graph.room_count(), 4);
    assert!(graph.room(AcousticRoomId::new(99)).is_none());
    assert_eq!(
        graph
            .portal(AcousticPortalId::new(101))
            .map(|p| p.aperture_bps),
        Some(MAX_APERTURE_BPS)
    );
    assert_eq!(
        graph
            .portal(AcousticPortalId::new(104))
            .map(|p| p.aperture_bps),
        Some(1_000)
    );
    let restored_solution = graph.solve(query);
    assert_eq!(restored_solution, baseline_solution);
}
