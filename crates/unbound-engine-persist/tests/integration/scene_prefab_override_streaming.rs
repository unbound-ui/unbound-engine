use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_persist::{
    CellCoord, ComponentData, ComponentOverride, FieldOverride, NodeOverride, OverrideOperation,
    OverrideTargetPath, PersistError, PrefabDepthPolicy, PrefabInstance, PrefabLibrary,
    PrefabOverrideEntry, PrefabOverridePatch, PrefabTemplate, PropertyValue, SceneDocument,
    SceneNode, SceneStreamingController, SceneTransform, StreamingAnchor, StreamingBudgetPolicy,
    StreamingCellDescriptor, StreamingCellId, StreamingCellState, StreamingError,
    StreamingPlanStep, StreamingRegionId, analyze_prefab_library, guard_scene_prefab_instantiation,
};

fn make_template(id: &str, nested_child_prefabs: &[(&str, &str)]) -> PrefabTemplate {
    let mut nodes = BTreeMap::new();
    let mut root = SceneNode::new("root", id);
    root.components.insert(
        String::from("Stats"),
        ComponentData::new()
            .with_field("hp", PropertyValue::Int(100))
            .with_field("speed", PropertyValue::Float(4.0)),
    );
    nodes.insert(String::from("root"), root);

    for (child_id, target_prefab) in nested_child_prefabs {
        let mut child = SceneNode::new(*child_id, *child_id);
        child.parent = Some(String::from("root"));
        child.prefab = Some(PrefabInstance::new(*target_prefab));
        nodes.insert((*child_id).to_owned(), child);
    }

    PrefabTemplate {
        schema_version: 1,
        id: id.to_owned(),
        name: id.to_owned(),
        root_node_id: String::from("root"),
        nodes,
        metadata: BTreeMap::new(),
    }
}

#[test]
fn prefab_static_cycle_detection_deduplicates_cycles_and_allows_diamond_dag() {
    let mut cyclic_lib = PrefabLibrary::new();
    cyclic_lib.insert(make_template("prefabs/alpha", &[("link", "prefabs/beta")]));
    cyclic_lib.insert(make_template("prefabs/beta", &[("link", "prefabs/gamma")]));
    cyclic_lib.insert(make_template("prefabs/gamma", &[("link", "prefabs/alpha")]));
    cyclic_lib.insert(make_template(
        "prefabs/self_loop",
        &[("self", "prefabs/self_loop")],
    ));

    let analysis = analyze_prefab_library(&cyclic_lib, PrefabDepthPolicy::engine_default());
    assert!(!analysis.is_valid());
    assert!(analysis.has_cycles());
    assert_eq!(analysis.cycles.len(), 2);
    assert_eq!(
        analysis.cycles[0].canonical_cycle,
        vec![
            String::from("prefabs/alpha"),
            String::from("prefabs/beta"),
            String::from("prefabs/gamma"),
            String::from("prefabs/alpha"),
        ]
    );
    assert_eq!(
        analysis.cycles[1].canonical_cycle,
        vec![
            String::from("prefabs/self_loop"),
            String::from("prefabs/self_loop"),
        ]
    );
    let diag = analysis.to_diagnostic_report("library.ron");
    assert!(diag.has_errors());

    let mut diamond_lib = PrefabLibrary::new();
    diamond_lib.insert(make_template(
        "prefabs/root",
        &[("left", "prefabs/branch_a"), ("right", "prefabs/branch_b")],
    ));
    diamond_lib.insert(make_template(
        "prefabs/branch_a",
        &[("leaf", "prefabs/shared_leaf")],
    ));
    diamond_lib.insert(make_template(
        "prefabs/branch_b",
        &[("leaf", "prefabs/shared_leaf")],
    ));
    diamond_lib.insert(make_template("prefabs/shared_leaf", &[]));

    let diamond = analyze_prefab_library(&diamond_lib, PrefabDepthPolicy::new(4));
    assert!(diamond.is_valid());
    assert!(!diamond.has_cycles());
    assert_eq!(diamond.observed_max_depth, 2);
    assert_eq!(diamond.template_depths.get("prefabs/shared_leaf"), Some(&0));
    assert_eq!(diamond.template_depths.get("prefabs/branch_a"), Some(&1));
    assert_eq!(diamond.template_depths.get("prefabs/branch_b"), Some(&1));
    assert_eq!(diamond.template_depths.get("prefabs/root"), Some(&2));
    assert_eq!(
        diamond.topological_order.first().map(String::as_str),
        Some("prefabs/shared_leaf")
    );
    assert_eq!(
        diamond.topological_order.last().map(String::as_str),
        Some("prefabs/root")
    );
}

#[test]
fn prefab_depth_guard_enforces_exact_limit_on_library_and_scene() {
    let mut lib = PrefabLibrary::new();
    lib.insert(make_template("prefabs/d0", &[]));
    lib.insert(make_template("prefabs/d1", &[("c", "prefabs/d0")]));
    lib.insert(make_template("prefabs/d2", &[("c", "prefabs/d1")]));
    lib.insert(make_template("prefabs/d3", &[("c", "prefabs/d2")]));

    let ok_at_3 = analyze_prefab_library(&lib, PrefabDepthPolicy::new(3));
    assert!(ok_at_3.is_valid());
    assert_eq!(ok_at_3.observed_max_depth, 3);

    let fail_at_2 = analyze_prefab_library(&lib, PrefabDepthPolicy::new(2));
    assert!(!fail_at_2.is_valid());
    assert!(fail_at_2.has_depth_violations());
    assert_eq!(fail_at_2.depth_violations.len(), 1);
    assert_eq!(fail_at_2.depth_violations[0].root_template, "prefabs/d3");
    assert_eq!(fail_at_2.depth_violations[0].depth, 3);

    let mut scene = SceneDocument::new("levels/depth_check", "DepthCheck");
    let mut node = SceneNode::new("inst_d3", "InstD3");
    node.prefab = Some(PrefabInstance::new("prefabs/d3"));
    scene.insert_node(node);

    assert!(
        guard_scene_prefab_instantiation(
            &scene,
            &lib,
            PrefabDepthPolicy::new(3),
            "depth.scene.ron"
        )
        .is_err()
    );
    assert!(
        guard_scene_prefab_instantiation(
            &scene,
            &lib,
            PrefabDepthPolicy::new(4),
            "depth.scene.ron"
        )
        .is_ok()
    );
}

#[test]
fn prefab_override_patch_merge_sort_apply_and_selective_revert_are_deterministic() {
    let mut template = make_template("prefabs/guard", &[]);
    let mut weapon = SceneNode::new("weapon", "Spear");
    weapon.parent = Some(String::from("root"));
    weapon.tags.insert(String::from("melee"));
    weapon.components.insert(
        String::from("Damage"),
        ComponentData::new()
            .with_field("base", PropertyValue::Int(25))
            .with_field("crit", PropertyValue::Float(1.5)),
    );
    template.nodes.insert(String::from("weapon"), weapon);

    let base_layer = PrefabOverridePatch::new(
        "prefabs/guard",
        vec![
            PrefabOverrideEntry {
                path: OverrideTargetPath::ChildTag {
                    child_id: String::from("weapon"),
                    tag: String::from("blessed"),
                },
                operation: OverrideOperation::AddTag,
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::RootComponentField {
                    component: String::from("Stats"),
                    field: String::from("hp"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(180)),
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::ChildComponentField {
                    child_id: String::from("weapon"),
                    component: String::from("Damage"),
                    field: String::from("base"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(40)),
            },
        ],
    );

    let top_layer = PrefabOverridePatch::new(
        "prefabs/guard",
        vec![
            PrefabOverrideEntry {
                path: OverrideTargetPath::RootComponentField {
                    component: String::from("Stats"),
                    field: String::from("hp"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(300)),
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::ChildTag {
                    child_id: String::from("weapon"),
                    tag: String::from("blessed"),
                },
                operation: OverrideOperation::RemoveTag,
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::ChildTransform {
                    child_id: String::from("weapon"),
                },
                operation: OverrideOperation::SetTransform(SceneTransform::from_translation([
                    0.5, 1.0, 0.0,
                ])),
            },
        ],
    );

    let Ok(merged_a) = PrefabOverridePatch::merge_deterministic(&base_layer, &top_layer) else {
        panic!("merge_deterministic must succeed");
    };
    let Ok(merged_b) = PrefabOverridePatch::merge_deterministic(&base_layer, &top_layer) else {
        panic!("second merge_deterministic must succeed");
    };
    assert_eq!(merged_a, merged_b);
    assert_eq!(
        merged_a.content_digest().ok(),
        merged_b.content_digest().ok()
    );

    for pair in merged_a.entries.windows(2) {
        assert!(pair[0].path < pair[1].path);
    }

    let wrong_template_patch = PrefabOverridePatch::new("prefabs/other", Vec::new());
    assert!(matches!(
        PrefabOverridePatch::merge_deterministic(&base_layer, &wrong_template_patch),
        Err(PersistError::SnapshotDiffConflict { .. })
    ));

    let empty_inst = PrefabInstance::new("prefabs/guard");
    let Ok(applied) = merged_a.apply_to_instance(&empty_inst) else {
        panic!("apply_to_instance must succeed");
    };
    assert_eq!(
        applied.overrides.get("Stats"),
        Some(&ComponentOverride::Patch(BTreeMap::from([(
            String::from("hp"),
            FieldOverride::Set(PropertyValue::Int(300)),
        )])))
    );

    let Ok(diff_from_empty) = PrefabOverridePatch::diff_instances(&empty_inst, &applied) else {
        panic!("diff_instances must succeed");
    };
    assert_eq!(diff_from_empty, merged_a);

    let mut noisy_inst = applied.clone();
    noisy_inst.overrides.insert(
        String::from("Stats"),
        ComponentOverride::Patch(BTreeMap::from([
            (
                String::from("hp"),
                FieldOverride::Set(PropertyValue::Int(300)),
            ),
            (
                String::from("speed"),
                FieldOverride::Set(PropertyValue::Float(4.0)),
            ),
        ])),
    );
    let Ok(pruned) = PrefabOverridePatch::diff_against_template(&template, &noisy_inst) else {
        panic!("diff_against_template must succeed");
    };
    assert!(!pruned.entries.iter().any(|entry| {
        entry.path
            == OverrideTargetPath::RootComponentField {
                component: String::from("Stats"),
                field: String::from("speed"),
            }
    }));

    let reverted_partial = PrefabOverridePatch::revert_paths(
        &applied,
        &[
            OverrideTargetPath::RootComponentField {
                component: String::from("Stats"),
                field: String::from("hp"),
            },
            OverrideTargetPath::ChildTransform {
                child_id: String::from("weapon"),
            },
            OverrideTargetPath::ChildTag {
                child_id: String::from("weapon"),
                tag: String::from("blessed"),
            },
            OverrideTargetPath::ChildComponentField {
                child_id: String::from("weapon"),
                component: String::from("Damage"),
                field: String::from("base"),
            },
        ],
    );
    assert!(reverted_partial.overrides.is_empty());
    assert!(reverted_partial.child_overrides.is_empty());

    let dummy_child = NodeOverride {
        name: Some(String::from("Halberd")),
        ..Default::default()
    };
    let mut with_child = PrefabInstance::new("prefabs/guard");
    with_child
        .child_overrides
        .insert(String::from("weapon"), dummy_child);
    let fully_reverted = PrefabOverridePatch::revert_all(&with_child);
    assert!(fully_reverted.child_overrides.is_empty());
    assert_eq!(fully_reverted.template_id, "prefabs/guard");
}

fn make_cell(
    id: &str,
    region: &str,
    coord: CellCoord,
    priority_bias: i32,
    pinned: bool,
    deps: &[&str],
) -> StreamingCellDescriptor {
    let Ok(cell_id) = StreamingCellId::new(id) else {
        panic!("valid cell id");
    };
    let Ok(region_id) = StreamingRegionId::new(region) else {
        panic!("valid region id");
    };
    let dependencies: BTreeSet<StreamingCellId> = deps
        .iter()
        .map(|dep| {
            let Ok(dep_id) = StreamingCellId::new(*dep) else {
                panic!("valid dep id");
            };
            dep_id
        })
        .collect();
    StreamingCellDescriptor {
        cell_id,
        region_id,
        coord,
        scene_asset_path: format!("scenes/{id}.scene.ron"),
        priority_bias,
        pinned,
        dependencies,
    }
}

#[test]
fn streaming_controller_enforces_lifecycle_hysteresis_dependencies_pin_and_retry() {
    assert!(matches!(
        StreamingBudgetPolicy::new(3, 2, 2, 2, 8),
        Err(StreamingError::InvalidBudget { .. })
    ));
    assert!(matches!(
        StreamingBudgetPolicy::new(1, 2, 0, 2, 8),
        Err(StreamingError::InvalidBudget { .. })
    ));

    let Ok(policy) = StreamingBudgetPolicy::new(1, 2, 2, 2, 4) else {
        panic!("valid budget policy");
    };
    let mut ctrl = SceneStreamingController::new(policy);

    assert!(
        ctrl.register_cell(make_cell(
            "cell_core",
            "region_a",
            CellCoord::new(0, 0, 0),
            10,
            false,
            &[],
        ))
        .is_ok()
    );
    assert!(
        ctrl.register_cell(make_cell(
            "cell_props",
            "region_a",
            CellCoord::new(1, 0, 0),
            0,
            false,
            &["cell_core"],
        ))
        .is_ok()
    );
    assert!(
        ctrl.register_cell(make_cell(
            "cell_pinned",
            "region_b",
            CellCoord::new(10, 0, 0),
            0,
            true,
            &[],
        ))
        .is_ok()
    );

    let Ok(anchor) = StreamingAnchor::new("player", CellCoord::new(0, 0, 0), None) else {
        panic!("valid anchor");
    };
    assert!(ctrl.upsert_anchor(anchor).is_ok());

    let Ok(core_id) = StreamingCellId::new("cell_core") else {
        panic!("core id");
    };
    let Ok(props_id) = StreamingCellId::new("cell_props") else {
        panic!("props id");
    };
    let Ok(pinned_id) = StreamingCellId::new("cell_pinned") else {
        panic!("pinned id");
    };
    let Ok(region_a) = StreamingRegionId::new("region_a") else {
        panic!("region_a");
    };

    let Ok(step1) = ctrl.evaluate_streaming_tick() else {
        panic!("tick 1 must succeed");
    };
    assert_eq!(
        step1,
        vec![
            StreamingPlanStep::BeginLoad(core_id.clone()),
            StreamingPlanStep::BeginLoad(props_id.clone()),
        ]
    );
    assert_eq!(
        ctrl.cell_state(&pinned_id),
        Some(StreamingCellState::QueuedLoad)
    );

    assert!(matches!(
        ctrl.notify_activate_succeeded(&core_id),
        Err(StreamingError::InvalidTransition { .. })
    ));

    assert!(ctrl.notify_load_succeeded(&props_id).is_ok());
    assert!(ctrl.notify_load_failed(&core_id, "io timeout").is_ok());
    assert_eq!(ctrl.cell_state(&core_id), Some(StreamingCellState::Failed));
    assert_eq!(ctrl.cell_failure_reason(&core_id), Some("io timeout"));

    let Ok(step2) = ctrl.evaluate_streaming_tick() else {
        panic!("tick 2 must succeed");
    };
    assert_eq!(step2, vec![StreamingPlanStep::BeginLoad(pinned_id.clone())]);
    assert_eq!(ctrl.cell_state(&props_id), Some(StreamingCellState::Loaded));

    assert!(ctrl.retry_failed_cell(&core_id).is_ok());
    assert_eq!(ctrl.cell_failure_reason(&core_id), None);
    let Ok(step3) = ctrl.evaluate_streaming_tick() else {
        panic!("tick 3 must succeed");
    };
    assert_eq!(step3, vec![StreamingPlanStep::BeginLoad(core_id.clone())]);

    assert!(ctrl.notify_load_succeeded(&core_id).is_ok());
    assert!(ctrl.notify_load_succeeded(&pinned_id).is_ok());
    let Ok(step4) = ctrl.evaluate_streaming_tick() else {
        panic!("tick 4 must succeed");
    };
    assert_eq!(
        step4,
        vec![
            StreamingPlanStep::BeginActivate(core_id.clone()),
            StreamingPlanStep::BeginActivate(pinned_id.clone()),
        ]
    );
    assert!(ctrl.notify_activate_succeeded(&core_id).is_ok());
    assert!(ctrl.notify_activate_succeeded(&pinned_id).is_ok());

    let Ok(step5) = ctrl.evaluate_streaming_tick() else {
        panic!("tick 5 must succeed");
    };
    assert_eq!(
        step5,
        vec![StreamingPlanStep::BeginActivate(props_id.clone())]
    );
    assert!(ctrl.notify_activate_succeeded(&props_id).is_ok());
    assert!(ctrl.region_all_active(&region_a));
    assert_eq!(ctrl.region_active_cells(&region_a).len(), 2);

    let Ok(hysteresis_anchor) = StreamingAnchor::new("player", CellCoord::new(2, 0, 0), None)
    else {
        panic!("valid hysteresis anchor");
    };
    assert!(ctrl.upsert_anchor(hysteresis_anchor).is_ok());
    let Ok(step_hysteresis) = ctrl.evaluate_streaming_tick() else {
        panic!("hysteresis tick must succeed");
    };
    assert!(step_hysteresis.is_empty());
    assert_eq!(ctrl.cell_state(&core_id), Some(StreamingCellState::Active));

    let Ok(far_anchor) = StreamingAnchor::new("player", CellCoord::new(50, 0, 0), None) else {
        panic!("valid far anchor");
    };
    assert!(ctrl.upsert_anchor(far_anchor).is_ok());
    let Ok(step_deact_1) = ctrl.evaluate_streaming_tick() else {
        panic!("deact 1 tick must succeed");
    };
    assert_eq!(
        step_deact_1,
        vec![StreamingPlanStep::BeginDeactivate(props_id.clone())]
    );
    assert_eq!(ctrl.cell_state(&core_id), Some(StreamingCellState::Active));
    assert_eq!(
        ctrl.cell_state(&pinned_id),
        Some(StreamingCellState::Active)
    );

    assert!(ctrl.notify_deactivate_succeeded(&props_id).is_ok());
    let Ok(step_unload_1) = ctrl.evaluate_streaming_tick() else {
        panic!("unload 1 tick must succeed");
    };
    assert_eq!(
        step_unload_1,
        vec![
            StreamingPlanStep::BeginDeactivate(core_id.clone()),
            StreamingPlanStep::BeginUnload(props_id.clone()),
        ]
    );
    assert!(ctrl.notify_unload_succeeded(&props_id).is_ok());
    assert!(ctrl.notify_deactivate_succeeded(&core_id).is_ok());

    let Ok(step_unload_2) = ctrl.evaluate_streaming_tick() else {
        panic!("unload 2 tick must succeed");
    };
    assert_eq!(
        step_unload_2,
        vec![StreamingPlanStep::BeginUnload(core_id.clone())]
    );
    assert!(ctrl.notify_unload_succeeded(&core_id).is_ok());
    assert_eq!(
        ctrl.cell_state(&core_id),
        Some(StreamingCellState::Unloaded)
    );
    assert_eq!(
        ctrl.cell_state(&pinned_id),
        Some(StreamingCellState::Active)
    );

    let events = ctrl.drain_events();
    assert!(!events.is_empty());
    for pair in events.windows(2) {
        assert_eq!(pair[0].sequence + 1, pair[1].sequence);
    }
    assert!(ctrl.state_digest().is_ok());
}

#[test]
fn streaming_controller_rejects_dependency_cycles_and_missing_dependencies() {
    let Ok(policy) = StreamingBudgetPolicy::new(1, 2, 2, 2, 4) else {
        panic!("valid budget policy");
    };

    let mut missing_ctrl = SceneStreamingController::new(policy);
    assert!(
        missing_ctrl
            .register_cell(make_cell(
                "cell_a",
                "reg",
                CellCoord::new(0, 0, 0),
                0,
                false,
                &["cell_ghost"],
            ))
            .is_ok()
    );
    assert!(matches!(
        missing_ctrl.validate_dependencies(),
        Err(StreamingError::MissingDependency { .. })
    ));

    let mut cycle_ctrl = SceneStreamingController::new(policy);
    assert!(
        cycle_ctrl
            .register_cell(make_cell(
                "cell_a",
                "reg",
                CellCoord::new(0, 0, 0),
                0,
                false,
                &["cell_b"],
            ))
            .is_ok()
    );
    assert!(
        cycle_ctrl
            .register_cell(make_cell(
                "cell_b",
                "reg",
                CellCoord::new(1, 0, 0),
                0,
                false,
                &["cell_a"],
            ))
            .is_ok()
    );
    assert!(matches!(
        cycle_ctrl.validate_dependencies(),
        Err(StreamingError::DependencyCycle { .. })
    ));
}
