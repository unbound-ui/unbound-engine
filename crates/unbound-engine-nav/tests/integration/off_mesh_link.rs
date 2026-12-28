use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec3;
use unbound_engine_nav::{
    AgentLinkCapabilities, LinkDirection, LinkTraversalCost, LinkTraversalDirection, NavAreaId,
    NavAreaMask, NavIslandId, NavIslandNode, NavLayerId, NavNodeId, OffMeshLink,
    OffMeshLinkEndpoint, OffMeshLinkError, OffMeshLinkId, OffMeshLinkKind, OffMeshLinkKindMask,
    OffMeshLinkPlanner, StitchedNavSegment,
};

fn build_multi_layer_facility(reverse_insertion: bool) -> OffMeshLinkPlanner {
    let mut planner = OffMeshLinkPlanner::new();
    let ground = NavLayerId::new(0);
    let mezzanine = NavLayerId::new(1);
    let roof = NavLayerId::new(2);

    let security_area = NavAreaId::new(4)
        .unwrap_or_else(|err| panic!("valid area id 4 failed: {err}"))
        .mask();

    let mut nodes = vec![
        // Ground island 0
        NavIslandNode::new(
            NavNodeId::new(1),
            ground,
            NavIslandId::new(0),
            Vec3::new(0.0, 0.0, 0.0),
        ),
        NavIslandNode::new(
            NavNodeId::new(2),
            ground,
            NavIslandId::new(0),
            Vec3::new(4.0, 0.0, 0.0),
        ),
        NavIslandNode::new(
            NavNodeId::new(3),
            ground,
            NavIslandId::new(0),
            Vec3::new(4.0, 0.0, 6.0),
        ),
        // Mezzanine island 1
        NavIslandNode::new(
            NavNodeId::new(10),
            mezzanine,
            NavIslandId::new(1),
            Vec3::new(6.0, 2.0, 0.0),
        ),
        NavIslandNode::new(
            NavNodeId::new(11),
            mezzanine,
            NavIslandId::new(1),
            Vec3::new(10.0, 2.0, 0.0),
        ),
        // Mezzanine island 2 (separated by gap or security door)
        NavIslandNode::new(
            NavNodeId::new(12),
            mezzanine,
            NavIslandId::new(2),
            Vec3::new(13.0, 2.0, 0.0),
        ),
        // Roof island 3
        NavIslandNode::new(
            NavNodeId::new(20),
            roof,
            NavIslandId::new(3),
            Vec3::new(13.0, 6.0, 0.0),
        ),
        NavIslandNode::new(
            NavNodeId::new(21),
            roof,
            NavIslandId::new(3),
            Vec3::new(25.0, 6.0, 0.0),
        ),
    ];

    if reverse_insertion {
        nodes.reverse();
    }
    for node in nodes {
        planner
            .graph_mut()
            .add_node(node)
            .unwrap_or_else(|err| panic!("add_node failed: {err}"));
    }

    let walk_edges = [
        (1, 2, 4.0, 1.0, NavAreaMask::DEFAULT, true),
        (2, 3, 6.0, 1.5, NavAreaMask::DEFAULT, true),
        (10, 11, 4.0, 1.0, NavAreaMask::DEFAULT, true),
        (20, 21, 12.0, 3.0, NavAreaMask::DEFAULT, true),
    ];
    for &(a, b, cost, dur, mask, bidir) in &walk_edges {
        planner
            .graph_mut()
            .add_walk_edge(NavNodeId::new(a), NavNodeId::new(b), cost, dur, mask, bidir)
            .unwrap_or_else(|err| panic!("add_walk_edge failed: {err}"));
    }

    let mut links = vec![
        // Link 100: Jump from ground (2) to mezzanine (10): dy = +2.0, dx = 2.0
        OffMeshLink::new(
            OffMeshLinkId::new(100),
            OffMeshLinkEndpoint::new(NavNodeId::new(2), ground, Vec3::new(4.0, 0.0, 0.0)),
            OffMeshLinkEndpoint::new(NavNodeId::new(10), mezzanine, Vec3::new(6.0, 2.0, 0.0)),
            OffMeshLinkKind::Jump,
            LinkDirection::OneWay,
        )
        .with_cost(LinkTraversalCost::new(2.5, 1.0, 0.7))
        .with_handoff_tag("vault_jump_mezzanine"),
        // Link 101: Climb ladder from ground (3) to mezzanine (10): dy = +2.0
        OffMeshLink::new(
            OffMeshLinkId::new(101),
            OffMeshLinkEndpoint::new(NavNodeId::new(3), ground, Vec3::new(4.0, 0.0, 6.0)),
            OffMeshLinkEndpoint::new(NavNodeId::new(10), mezzanine, Vec3::new(6.0, 2.0, 0.0)),
            OffMeshLinkKind::Climb,
            LinkDirection::Bidirectional,
        )
        .with_cost(LinkTraversalCost::new(4.0, 1.0, 1.8))
        .with_handoff_tag("ladder_mezzanine"),
        // Link 102: One-way Drop from mezzanine (10) back down to ground (2): dy = -2.0
        OffMeshLink::new(
            OffMeshLinkId::new(102),
            OffMeshLinkEndpoint::new(NavNodeId::new(10), mezzanine, Vec3::new(6.0, 2.0, 0.0)),
            OffMeshLinkEndpoint::new(NavNodeId::new(2), ground, Vec3::new(4.0, 0.0, 0.0)),
            OffMeshLinkKind::Drop,
            LinkDirection::OneWay,
        )
        .with_cost(LinkTraversalCost::new(1.5, 1.0, 0.4))
        .with_handoff_tag("ledge_drop_ground"),
        // Link 103: Security Door between mezzanine islands (11 <-> 12), requires security_area
        OffMeshLink::new(
            OffMeshLinkId::new(103),
            OffMeshLinkEndpoint::new(NavNodeId::new(11), mezzanine, Vec3::new(10.0, 2.0, 0.0)),
            OffMeshLinkEndpoint::new(NavNodeId::new(12), mezzanine, Vec3::new(13.0, 2.0, 0.0)),
            OffMeshLinkKind::Door,
            LinkDirection::Bidirectional,
        )
        .with_area_mask(security_area)
        .with_cost(LinkTraversalCost::new(1.0, 1.0, 0.5))
        .with_handoff_tag("security_blast_door"),
        // Link 104: Alternate Gap Jump between mezzanine islands (11 <-> 12): dx = 3.0, dy = 0.0
        OffMeshLink::new(
            OffMeshLinkId::new(104),
            OffMeshLinkEndpoint::new(NavNodeId::new(11), mezzanine, Vec3::new(10.0, 2.0, 0.0)),
            OffMeshLinkEndpoint::new(NavNodeId::new(12), mezzanine, Vec3::new(13.0, 2.0, 0.0)),
            OffMeshLinkKind::Jump,
            LinkDirection::Bidirectional,
        )
        .with_cost(LinkTraversalCost::new(5.0, 1.0, 0.9))
        .with_handoff_tag("catwalk_gap_jump"),
        // Link 105: Elevator from mezzanine (12) to roof (20): dy = +4.0
        OffMeshLink::new(
            OffMeshLinkId::new(105),
            OffMeshLinkEndpoint::new(NavNodeId::new(12), mezzanine, Vec3::new(13.0, 2.0, 0.0)),
            OffMeshLinkEndpoint::new(NavNodeId::new(20), roof, Vec3::new(13.0, 6.0, 0.0)),
            OffMeshLinkKind::Elevator,
            LinkDirection::Bidirectional,
        )
        .with_cost(LinkTraversalCost::new(3.0, 1.0, 2.5))
        .with_handoff_tag("freight_elevator"),
        // Link 106: Portal shortcut from ground (3) directly to roof (21)
        OffMeshLink::new(
            OffMeshLinkId::new(106),
            OffMeshLinkEndpoint::new(NavNodeId::new(3), ground, Vec3::new(4.0, 0.0, 6.0)),
            OffMeshLinkEndpoint::new(NavNodeId::new(21), roof, Vec3::new(25.0, 6.0, 0.0)),
            OffMeshLinkKind::Portal,
            LinkDirection::OneWay,
        )
        .with_cost(LinkTraversalCost::new(35.0, 1.0, 0.2))
        .with_handoff_tag("roof_warp_portal"),
    ];

    if reverse_insertion {
        links.reverse();
    }
    for link in links {
        planner
            .registry_mut()
            .add(link)
            .unwrap_or_else(|err| panic!("registry.add failed: {err}"));
    }

    planner
}

#[test]
fn one_way_and_bidirectional_links_enforce_direction_and_stitch_layers() {
    let mut planner = build_multi_layer_facility(false);
    let agile = AgentLinkCapabilities {
        max_jump_height: 2.2,
        max_jump_distance: 3.5,
        max_safe_drop_height: 2.5,
        max_climb_height: 3.0,
        allowed_kinds: OffMeshLinkKindMask::ALL.without_kind(OffMeshLinkKind::Portal),
        allowed_areas: NavAreaMask::ALL,
    };

    // Forward multi-layer route: 1 -> 2 (Walk) -> 10 (Jump) -> 11 (Walk) -> 12 (Door) -> 20 (Elevator) -> 21 (Walk)
    let path = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &agile)
        .unwrap_or_else(|err| panic!("multi-layer forward path failed: {err}"));

    assert_eq!(path.off_mesh_link_count, 3);
    assert_eq!(path.segments.len(), 6);
    assert!(matches!(
        &path.segments[0],
        StitchedNavSegment::Walk(seg) if seg.from_node == NavNodeId::new(1) && seg.to_node == NavNodeId::new(2)
    ));
    assert!(matches!(
        &path.segments[1],
        StitchedNavSegment::OffMeshLink(seg)
            if seg.link_id == OffMeshLinkId::new(100)
                && seg.kind == OffMeshLinkKind::Jump
                && seg.traversal_direction == LinkTraversalDirection::Forward
                && seg.start_layer == NavLayerId::new(0)
                && seg.end_layer == NavLayerId::new(1)
                && seg.handoff_tag == "vault_jump_mezzanine"
    ));
    assert!(matches!(
        &path.segments[3],
        StitchedNavSegment::OffMeshLink(seg)
            if seg.link_id == OffMeshLinkId::new(103)
                && seg.kind == OffMeshLinkKind::Door
                && seg.handoff_tag == "security_blast_door"
    ));
    assert!(matches!(
        &path.segments[4],
        StitchedNavSegment::OffMeshLink(seg)
            if seg.link_id == OffMeshLinkId::new(105)
                && seg.kind == OffMeshLinkKind::Elevator
                && seg.start_layer == NavLayerId::new(1)
                && seg.end_layer == NavLayerId::new(2)
                && seg.handoff_tag == "freight_elevator"
    ));
    assert_eq!(path.path_hash(), planner.path_hash(&path));

    // Return trip roof (21) -> ground (1): uses Elevator Reverse, Door Reverse, and OneWay Drop (102) instead of OneWay Jump (100).
    let return_path = planner
        .plan_path(NavNodeId::new(21), NavNodeId::new(1), &agile)
        .unwrap_or_else(|err| panic!("return multi-layer path failed: {err}"));

    assert_eq!(return_path.off_mesh_link_count, 3);
    assert!(matches!(
        &return_path.segments[1],
        StitchedNavSegment::OffMeshLink(seg)
            if seg.link_id == OffMeshLinkId::new(105)
                && seg.traversal_direction == LinkTraversalDirection::Reverse
                && seg.start_layer == NavLayerId::new(2)
                && seg.end_layer == NavLayerId::new(1)
    ));
    assert!(matches!(
        &return_path.segments[2],
        StitchedNavSegment::OffMeshLink(seg)
            if seg.link_id == OffMeshLinkId::new(103)
                && seg.traversal_direction == LinkTraversalDirection::Reverse
    ));
    assert!(matches!(
        &return_path.segments[4],
        StitchedNavSegment::OffMeshLink(seg)
            if seg.link_id == OffMeshLinkId::new(102)
                && seg.kind == OffMeshLinkKind::Drop
                && seg.traversal_direction == LinkTraversalDirection::Forward
    ));

    // Disable Drop (102) and Ladder (101): OneWay Jump (100) must NOT be usable in reverse.
    assert_eq!(
        planner
            .registry_mut()
            .set_enabled(OffMeshLinkId::new(102), false),
        Ok(true)
    );
    assert_eq!(
        planner
            .registry_mut()
            .set_enabled(OffMeshLinkId::new(101), false),
        Ok(true)
    );
    let err = planner.plan_path(NavNodeId::new(10), NavNodeId::new(2), &agile);
    assert_eq!(
        err,
        Err(OffMeshLinkError::NoPathFound {
            start: NavNodeId::new(10),
            goal: NavNodeId::new(2),
        })
    );
}

#[test]
fn agent_capabilities_filter_jump_climb_and_area_flags_deterministically() {
    let mut planner = build_multi_layer_facility(false);

    // Low-jump agent without security clearance (only DEFAULT area):
    // - Cannot use Jump 100 (dy=2.0 > 1.0), must climb Ladder 101 via node 3
    // - Cannot use Security Door 103 (area bit 4), must use Gap Jump 104 (dx=3.0 <= 3.2)
    let grunt = AgentLinkCapabilities {
        max_jump_height: 1.0,
        max_jump_distance: 3.2,
        max_safe_drop_height: 2.0,
        max_climb_height: 2.5,
        allowed_kinds: OffMeshLinkKindMask::ALL.without_kind(OffMeshLinkKind::Portal),
        allowed_areas: NavAreaMask::DEFAULT,
    };

    let grunt_path = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(20), &grunt)
        .unwrap_or_else(|err| panic!("grunt path failed: {err}"));

    let used_links: Vec<OffMeshLinkId> = grunt_path
        .segments
        .iter()
        .filter_map(|seg| match seg {
            StitchedNavSegment::OffMeshLink(link_seg) => Some(link_seg.link_id),
            StitchedNavSegment::Walk(_) => None,
        })
        .collect();
    assert_eq!(
        used_links,
        vec![
            OffMeshLinkId::new(101),
            OffMeshLinkId::new(104),
            OffMeshLinkId::new(105),
        ]
    );

    // Agent that cannot climb AND cannot jump high AND cannot use portals has no way to reach mezzanine.
    let grounded_bot = AgentLinkCapabilities {
        max_jump_height: 0.5,
        max_jump_distance: 1.0,
        max_safe_drop_height: 1.0,
        max_climb_height: 0.0,
        allowed_kinds: OffMeshLinkKindMask::ALL
            .without_kind(OffMeshLinkKind::Climb)
            .without_kind(OffMeshLinkKind::Portal),
        allowed_areas: NavAreaMask::ALL,
    };
    assert_eq!(
        planner.plan_path(NavNodeId::new(1), NavNodeId::new(10), &grounded_bot),
        Err(OffMeshLinkError::NoPathFound {
            start: NavNodeId::new(1),
            goal: NavNodeId::new(10),
        })
    );
}

#[test]
fn dynamic_door_and_elevator_outages_trigger_detour_or_explicit_no_path() {
    let mut planner = build_multi_layer_facility(false);
    let caps = AgentLinkCapabilities {
        max_jump_height: 2.2,
        max_jump_distance: 3.5,
        max_safe_drop_height: 3.0,
        max_climb_height: 3.0,
        allowed_kinds: OffMeshLinkKindMask::ALL,
        allowed_areas: NavAreaMask::ALL,
    };

    // Baseline uses Security Door (103) and Elevator (105).
    let baseline = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("baseline failed: {err}"));
    assert!(baseline.segments.iter().any(|seg| matches!(
        seg,
        StitchedNavSegment::OffMeshLink(l) if l.link_id == OffMeshLinkId::new(103)
    )));

    // 1. Lock security door (103) -> detours through Gap Jump (104).
    assert_eq!(
        planner
            .registry_mut()
            .set_enabled(OffMeshLinkId::new(103), false),
        Ok(true)
    );
    let door_closed_path = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("door detour failed: {err}"));
    assert!(door_closed_path.segments.iter().any(|seg| matches!(
        seg,
        StitchedNavSegment::OffMeshLink(l) if l.link_id == OffMeshLinkId::new(104)
    )));
    assert_ne!(door_closed_path.path_hash(), baseline.path_hash());

    // 2. Elevator outage (105 disabled) -> detours through Roof Warp Portal (106).
    assert_eq!(
        planner
            .registry_mut()
            .set_enabled(OffMeshLinkId::new(105), false),
        Ok(true)
    );
    let portal_detour = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("portal detour failed: {err}"));
    assert!(portal_detour.segments.iter().any(|seg| matches!(
        seg,
        StitchedNavSegment::OffMeshLink(l)
            if l.link_id == OffMeshLinkId::new(106) && l.kind == OffMeshLinkKind::Portal
    )));

    // 3. Portal also offline (106 disabled) -> explicit NoPathFound without panic.
    assert_eq!(
        planner
            .registry_mut()
            .set_enabled(OffMeshLinkId::new(106), false),
        Ok(true)
    );
    assert_eq!(
        planner.plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps),
        Err(OffMeshLinkError::NoPathFound {
            start: NavNodeId::new(1),
            goal: NavNodeId::new(21),
        })
    );
}

#[test]
fn dual_run_blake3_hashes_are_bit_exact_and_insertion_order_independent_for_paths() {
    let mut planner_a = build_multi_layer_facility(false);
    let mut planner_b = build_multi_layer_facility(false);
    let mut planner_rev = build_multi_layer_facility(true);

    let caps = AgentLinkCapabilities {
        max_jump_height: 2.2,
        max_jump_distance: 3.5,
        max_safe_drop_height: 3.0,
        max_climb_height: 3.0,
        allowed_kinds: OffMeshLinkKindMask::ALL,
        allowed_areas: NavAreaMask::ALL,
    };

    assert_eq!(planner_a.state_hash(), planner_b.state_hash());

    let path_a = planner_a
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("path_a failed: {err}"));
    let path_b = planner_b
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("path_b failed: {err}"));
    let path_rev = planner_rev
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("path_rev failed: {err}"));

    assert_eq!(path_a.path_hash(), path_b.path_hash());
    assert_eq!(path_a.path_hash(), path_rev.path_hash());
    assert_eq!(path_a, path_b);
    assert_eq!(path_a.segments, path_rev.segments);
    assert_eq!(planner_a.state_hash(), planner_b.state_hash());
}

#[test]
fn pie_session_rollback_restores_dynamic_link_gates_with_zero_residue() {
    let mut planner = build_multi_layer_facility(false);
    let caps = AgentLinkCapabilities {
        max_jump_height: 2.2,
        max_jump_distance: 3.5,
        max_safe_drop_height: 3.0,
        max_climb_height: 3.0,
        allowed_kinds: OffMeshLinkKindMask::ALL.without_kind(OffMeshLinkKind::Portal),
        allowed_areas: NavAreaMask::ALL,
    };

    let pre_pie_path = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("pre-PIE path failed: {err}"));
    let pre_pie_hash = planner.state_hash();

    assert_eq!(
        planner.participant_name(),
        "unbound_engine_nav::off_mesh_link::planner"
    );
    planner.capture_pie_snapshot();

    // Mutate runtime state during PIE: lock door, disable elevator, remove a link, plan again.
    assert_eq!(
        planner
            .registry_mut()
            .set_enabled(OffMeshLinkId::new(103), false),
        Ok(true)
    );
    assert_eq!(
        planner
            .registry_mut()
            .set_enabled(OffMeshLinkId::new(105), false),
        Ok(true)
    );
    assert!(
        planner
            .registry_mut()
            .remove(OffMeshLinkId::new(104))
            .is_some()
    );
    assert_eq!(
        planner.plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps),
        Err(OffMeshLinkError::NoPathFound {
            start: NavNodeId::new(1),
            goal: NavNodeId::new(21),
        })
    );
    assert_ne!(planner.state_hash(), pre_pie_hash);

    // Reset PIE state clears everything cleanly.
    planner.reset_pie_state();
    assert!(planner.graph().is_empty());
    assert!(planner.registry().is_empty());
    assert_eq!(planner.plan_count(), 0);

    // Restore snapshot brings back exact bit-identical state and dynamic door/elevator gates.
    planner.restore_pie_snapshot();
    assert_eq!(planner.state_hash(), pre_pie_hash);
    assert!(
        planner
            .registry()
            .get(OffMeshLinkId::new(103))
            .is_some_and(|link| link.enabled)
    );
    assert!(
        planner
            .registry()
            .get(OffMeshLinkId::new(105))
            .is_some_and(|link| link.enabled)
    );
    assert!(planner.registry().contains(OffMeshLinkId::new(104)));

    let post_pie_path = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(21), &caps)
        .unwrap_or_else(|err| panic!("post-PIE path failed: {err}"));
    assert_eq!(post_pie_path.path_hash(), pre_pie_path.path_hash());
}

#[test]
fn non_finite_inputs_across_graph_registry_and_planner_never_panic() {
    let mut planner = OffMeshLinkPlanner::new();
    let bad_node = NavIslandNode {
        id: NavNodeId::new(1),
        layer: NavLayerId::DEFAULT,
        island: NavIslandId::DEFAULT,
        position: Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
        area_mask: NavAreaMask::DEFAULT,
    };
    assert!(matches!(
        planner.graph_mut().add_node(bad_node),
        Err(OffMeshLinkError::InvalidPosition(_))
    ));

    // Sanitized upsert cleans NaN/Inf safely.
    planner.graph_mut().upsert_node_sanitized(bad_node);
    let stored = planner
        .graph()
        .node(NavNodeId::new(1))
        .unwrap_or_else(|| panic!("sanitized node missing"));
    assert_eq!(stored.position, Vec3::ZERO);

    planner
        .graph_mut()
        .add_node(NavIslandNode::new(
            NavNodeId::new(2),
            NavLayerId::DEFAULT,
            NavIslandId::DEFAULT,
            Vec3::new(2.0, 0.0, 0.0),
        ))
        .unwrap_or_else(|err| panic!("add node 2 failed: {err}"));

    assert!(matches!(
        planner.graph_mut().add_walk_edge(
            NavNodeId::new(1),
            NavNodeId::new(2),
            f32::NAN,
            1.0,
            NavAreaMask::DEFAULT,
            true,
        ),
        Err(OffMeshLinkError::InvalidCost(_))
    ));
    assert!(matches!(
        planner.graph_mut().add_walk_edge(
            NavNodeId::new(1),
            NavNodeId::new(2),
            -2.0,
            1.0,
            NavAreaMask::DEFAULT,
            true,
        ),
        Err(OffMeshLinkError::InvalidCost(_))
    ));

    // Upsert sanitized link with NaN positions and negative cost.
    let dirty_link = OffMeshLink {
        id: OffMeshLinkId::new(7),
        start_node: NavNodeId::new(1),
        end_node: NavNodeId::new(2),
        start_layer: NavLayerId::DEFAULT,
        end_layer: NavLayerId::DEFAULT,
        start_pos: Vec3::new(f32::NAN, 0.0, 0.0),
        end_pos: Vec3::new(2.0, f32::INFINITY, 0.0),
        kind: OffMeshLinkKind::Door,
        direction: LinkDirection::Bidirectional,
        cost: LinkTraversalCost {
            base_cost: -5.0,
            cost_multiplier: f32::NAN,
            estimated_duration_secs: f32::INFINITY,
        },
        area_mask: NavAreaMask::DEFAULT,
        enabled: true,
        handoff_tag: String::new(),
        revision: 0,
    };
    planner
        .registry_mut()
        .upsert_sanitized(dirty_link)
        .unwrap_or_else(|err| panic!("upsert_sanitized failed: {err}"));

    let bad_caps = AgentLinkCapabilities {
        max_jump_height: f32::NAN,
        max_jump_distance: f32::NEG_INFINITY,
        max_safe_drop_height: -10.0,
        max_climb_height: f32::INFINITY,
        allowed_kinds: OffMeshLinkKindMask::ALL,
        allowed_areas: NavAreaMask::ALL,
    };
    let path = planner
        .plan_path(NavNodeId::new(1), NavNodeId::new(2), &bad_caps)
        .unwrap_or_else(|err| panic!("sanitized door link path failed: {err}"));
    assert!(path.total_cost.is_finite());
    assert!(path.total_estimated_duration_secs.is_finite());
    assert_eq!(path.off_mesh_link_count, 1);
}
