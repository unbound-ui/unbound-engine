use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_persist::{
    ComponentData, ComponentOverride, FieldOverride, NodeOverride, OverrideOperation,
    OverrideTargetPath, PREFAB_SCHEMA_VERSION, PrefabConflictKind, PrefabConflictPolicy,
    PrefabConflictResolution, PrefabInheritanceRegistry, PrefabInstance, PrefabMergeError,
    PrefabMergeResult, PrefabOverrideEntry, PrefabSceneInstanceInput, PrefabTemplate,
    PrefabVariant, PropertyValue, SceneNode, SceneTransform,
};

fn build_enemy_base_template() -> PrefabTemplate {
    let mut root = SceneNode::new("root", "EnemyBase");
    root.components.insert(
        String::from("Stats"),
        ComponentData::new()
            .with_field("hp", PropertyValue::Int(100))
            .with_field("speed", PropertyValue::Float(4.0))
            .with_field("armor", PropertyValue::Int(5)),
    );
    root.components.insert(
        String::from("AI"),
        ComponentData::new()
            .with_field("behavior", PropertyValue::String(String::from("patrol")))
            .with_field("aggro_range", PropertyValue::Float(12.0)),
    );

    let mut weapon = SceneNode::new("weapon_slot", "RustySword");
    weapon.parent = Some(String::from("root"));
    weapon.tags.insert(String::from("melee"));
    weapon.components.insert(
        String::from("Damage"),
        ComponentData::new()
            .with_field("amount", PropertyValue::Int(10))
            .with_field("element", PropertyValue::String(String::from("physical"))),
    );

    let mut nodes = BTreeMap::new();
    nodes.insert(String::from("root"), root);
    nodes.insert(String::from("weapon_slot"), weapon);

    PrefabTemplate {
        schema_version: PREFAB_SCHEMA_VERSION,
        id: String::from("prefabs/enemy_base"),
        name: String::from("EnemyBase"),
        root_node_id: String::from("root"),
        nodes,
        metadata: BTreeMap::new(),
    }
}

fn build_multi_layer_registry() -> PrefabInheritanceRegistry {
    let mut registry = PrefabInheritanceRegistry::new();
    registry.insert(PrefabVariant::root(
        "enemy_base",
        build_enemy_base_template(),
    ));
    registry.insert(PrefabVariant::derived(
        "enemy_elite",
        "enemy_base",
        vec![
            PrefabOverrideEntry {
                path: OverrideTargetPath::RootComponentField {
                    component: String::from("Stats"),
                    field: String::from("hp"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(250)),
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::ChildName {
                    child_id: String::from("weapon_slot"),
                },
                operation: OverrideOperation::SetName(String::from("SteelBlade")),
            },
        ],
    ));
    registry.insert(PrefabVariant::derived(
        "enemy_boss",
        "enemy_elite",
        vec![
            PrefabOverrideEntry {
                path: OverrideTargetPath::RootComponentField {
                    component: String::from("Stats"),
                    field: String::from("armor"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(25)),
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::ChildComponentField {
                    child_id: String::from("weapon_slot"),
                    component: String::from("Damage"),
                    field: String::from("amount"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(45)),
            },
        ],
    ));
    registry
}

#[test]
fn multi_layer_inheritance_flattening_and_non_conflicting_three_way_merge() {
    let registry = build_multi_layer_registry();
    let validation = registry.validate();
    assert!(validation.is_valid());
    assert_eq!(validation.observed_max_depth, 2);

    let Ok(chain) = registry.resolve_inheritance_chain("enemy_boss") else {
        panic!("resolve_inheritance_chain should succeed");
    };
    assert_eq!(chain, vec!["enemy_base", "enemy_elite", "enemy_boss"]);

    let instance = PrefabSceneInstanceInput::new(
        "arena_boss_01",
        "enemy_boss",
        vec![
            PrefabOverrideEntry {
                path: OverrideTargetPath::RootComponentField {
                    component: String::from("AI"),
                    field: String::from("aggro_range"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Float(24.0)),
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::ChildTag {
                    child_id: String::from("weapon_slot"),
                    tag: String::from("boss_drop"),
                },
                operation: OverrideOperation::AddTag,
            },
        ],
    );

    let Ok(merged) = registry.merge_instance(&instance, PrefabConflictPolicy::FailOnConflict)
    else {
        panic!("non-conflicting merge should succeed under FailOnConflict");
    };

    assert!(!merged.has_conflicts());
    assert_eq!(merged.stats.parent_only_entries, 4);
    assert_eq!(merged.stats.instance_only_entries, 2);
    assert_eq!(merged.stats.convergent_entries, 0);
    assert_eq!(merged.stats.conflict_count, 0);

    let Some(root) = merged.resolved_template.nodes.get("root") else {
        panic!("root node missing");
    };
    assert_eq!(
        root.components.get("Stats").and_then(|c| c.get("hp")),
        Some(&PropertyValue::Int(250))
    );
    assert_eq!(
        root.components.get("Stats").and_then(|c| c.get("armor")),
        Some(&PropertyValue::Int(25))
    );
    assert_eq!(
        root.components.get("AI").and_then(|c| c.get("aggro_range")),
        Some(&PropertyValue::Float(24.0))
    );

    let Some(weapon) = merged.resolved_template.nodes.get("weapon_slot") else {
        panic!("weapon_slot node missing");
    };
    assert_eq!(weapon.name, "SteelBlade");
    assert!(weapon.tags.contains("boss_drop"));
    assert_eq!(
        weapon
            .components
            .get("Damage")
            .and_then(|c| c.get("amount")),
        Some(&PropertyValue::Int(45))
    );

    let Ok(doc) = merged.verify_ron_roundtrip("prefab_merge.non_conflicting.ron") else {
        panic!("canonical RON roundtrip must be byte-stable");
    };
    let Ok(decoded) = PrefabMergeResult::from_canonical_ron(doc.as_str(), "roundtrip.ron") else {
        panic!("from_canonical_ron should decode");
    };
    assert_eq!(decoded, merged);
}

#[test]
fn conflict_policies_keep_instance_accept_parent_and_fail_on_conflict() {
    let registry = build_multi_layer_registry();

    let instance = PrefabSceneInstanceInput::new(
        "boss_conflict_inst",
        "enemy_boss",
        vec![
            PrefabOverrideEntry {
                path: OverrideTargetPath::RootComponentField {
                    component: String::from("Stats"),
                    field: String::from("hp"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(999)),
            },
            PrefabOverrideEntry {
                path: OverrideTargetPath::RootComponentField {
                    component: String::from("Stats"),
                    field: String::from("armor"),
                },
                operation: OverrideOperation::SetField(PropertyValue::Int(25)),
            },
        ],
    );

    let fail_res = registry.merge_instance(&instance, PrefabConflictPolicy::FailOnConflict);
    let Err(PrefabMergeError::ConflictsDetected { conflicts, .. }) = fail_res else {
        panic!("FailOnConflict must return ConflictsDetected");
    };
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].kind, PrefabConflictKind::DivergentOverride);
    assert_eq!(
        conflicts[0].resolution,
        PrefabConflictResolution::Unresolved
    );
    assert_eq!(
        conflicts[0].base_operation,
        Some(OverrideOperation::SetField(PropertyValue::Int(100)))
    );

    let Ok(keep_inst) = registry.merge_instance(&instance, PrefabConflictPolicy::KeepInstance)
    else {
        panic!("KeepInstance should succeed");
    };
    assert_eq!(keep_inst.conflicts.len(), 1);
    assert_eq!(
        keep_inst.conflicts[0].resolution,
        PrefabConflictResolution::KeptInstance
    );
    assert_eq!(keep_inst.stats.convergent_entries, 1);
    assert_eq!(
        keep_inst
            .resolved_template
            .nodes
            .get("root")
            .and_then(|n| n.components.get("Stats"))
            .and_then(|c| c.get("hp")),
        Some(&PropertyValue::Int(999))
    );
    assert!(
        keep_inst
            .verify_ron_roundtrip("prefab_merge.keep_instance.ron")
            .is_ok()
    );

    let Ok(accept_parent) = registry.merge_instance(&instance, PrefabConflictPolicy::AcceptParent)
    else {
        panic!("AcceptParent should succeed");
    };
    assert_eq!(accept_parent.conflicts.len(), 1);
    assert_eq!(
        accept_parent.conflicts[0].resolution,
        PrefabConflictResolution::AcceptedParent
    );
    assert_eq!(
        accept_parent
            .resolved_template
            .nodes
            .get("root")
            .and_then(|n| n.components.get("Stats"))
            .and_then(|c| c.get("hp")),
        Some(&PropertyValue::Int(250))
    );
    assert!(
        accept_parent
            .verify_ron_roundtrip("prefab_merge.accept_parent.ron")
            .is_ok()
    );
}

#[test]
fn component_removal_vs_field_patch_conflict_is_detected_and_resolved() {
    let mut registry = PrefabInheritanceRegistry::new();
    registry.insert(PrefabVariant::root(
        "enemy_base",
        build_enemy_base_template(),
    ));
    registry.insert(PrefabVariant::derived(
        "enemy_no_ai",
        "enemy_base",
        vec![PrefabOverrideEntry {
            path: OverrideTargetPath::RootComponent {
                component: String::from("AI"),
            },
            operation: OverrideOperation::RemoveComponent,
        }],
    ));

    let instance = PrefabSceneInstanceInput::new(
        "inst_ai_tweak",
        "enemy_no_ai",
        vec![PrefabOverrideEntry {
            path: OverrideTargetPath::RootComponentField {
                component: String::from("AI"),
                field: String::from("aggro_range"),
            },
            operation: OverrideOperation::SetField(PropertyValue::Float(30.0)),
        }],
    );

    let err = registry.merge_instance(&instance, PrefabConflictPolicy::FailOnConflict);
    assert!(matches!(
        err,
        Err(PrefabMergeError::ConflictsDetected { ref conflicts, .. })
            if conflicts.len() == 1
                && conflicts[0].kind == PrefabConflictKind::ComponentRemovedVsFieldModified
    ));

    let Ok(accepted_parent) =
        registry.merge_instance(&instance, PrefabConflictPolicy::AcceptParent)
    else {
        panic!("AcceptParent should resolve component removal conflict");
    };
    assert!(
        !accepted_parent
            .resolved_template
            .nodes
            .get("root")
            .is_some_and(|n| n.components.contains_key("AI"))
    );

    let Ok(kept_instance) = registry.merge_instance(&instance, PrefabConflictPolicy::KeepInstance)
    else {
        panic!("KeepInstance should resolve component removal conflict");
    };
    assert_eq!(
        kept_instance
            .resolved_template
            .nodes
            .get("root")
            .and_then(|n| n.components.get("AI"))
            .and_then(|c| c.get("aggro_range")),
        Some(&PropertyValue::Float(30.0))
    );
}

#[test]
fn cycle_detection_dangling_parent_and_depth_limit_zero_panic() {
    let mut cyclic = PrefabInheritanceRegistry::new();
    cyclic.insert(PrefabVariant::derived("var_a", "var_b", Vec::new()));
    cyclic.insert(PrefabVariant::derived("var_b", "var_c", Vec::new()));
    cyclic.insert(PrefabVariant::derived("var_c", "var_a", Vec::new()));

    let validation = cyclic.validate();
    assert!(!validation.is_valid());
    assert_eq!(validation.cycles.len(), 1);
    assert_eq!(
        validation.cycles[0].canonical_cycle,
        vec!["var_a", "var_b", "var_c", "var_a"]
    );
    let diag = validation.to_diagnostic_report("cyclic_registry");
    assert!(diag.has_errors());
    assert!(
        diag.diagnostics()
            .iter()
            .any(|d| d.code == "PREFAB_MERGE_INHERITANCE_CYCLE")
    );

    let err = cyclic.resolve_inheritance_chain("var_b");
    assert!(matches!(
        err,
        Err(PrefabMergeError::InheritanceCycle { .. })
    ));

    let mut dangling = PrefabInheritanceRegistry::new();
    dangling.insert(PrefabVariant::derived("orphan", "ghost_parent", Vec::new()));
    let dangling_val = dangling.validate();
    assert!(!dangling_val.is_valid());
    assert_eq!(dangling_val.dangling_parents.len(), 1);
    let dangling_err = dangling.resolve_inheritance_chain("orphan");
    assert!(matches!(
        dangling_err,
        Err(PrefabMergeError::DanglingParent {
            ref variant_id,
            ref missing_parent_id,
        }) if variant_id == "orphan" && missing_parent_id == "ghost_parent"
    ));

    let mut deep = PrefabInheritanceRegistry::with_max_depth(1);
    deep.insert(PrefabVariant::root("l0", build_enemy_base_template()));
    deep.insert(PrefabVariant::derived("l1", "l0", Vec::new()));
    deep.insert(PrefabVariant::derived("l2", "l1", Vec::new()));
    let deep_val = deep.validate();
    assert!(!deep_val.is_valid());
    assert_eq!(deep_val.depth_violations.len(), 1);
    assert!(matches!(
        deep.resolve_inheritance_chain("l2"),
        Err(PrefabMergeError::MaxInheritanceDepthExceeded {
            depth: 2,
            max_depth: 1,
            ..
        })
    ));
}

#[test]
fn shuffled_override_tables_produce_identical_blake3_content_hash_and_ron() {
    let entries_ordered = vec![
        PrefabOverrideEntry {
            path: OverrideTargetPath::RootComponentField {
                component: String::from("Stats"),
                field: String::from("hp"),
            },
            operation: OverrideOperation::SetField(PropertyValue::Int(420)),
        },
        PrefabOverrideEntry {
            path: OverrideTargetPath::RootComponentField {
                component: String::from("AI"),
                field: String::from("behavior"),
            },
            operation: OverrideOperation::SetField(PropertyValue::String(String::from("berserk"))),
        },
        PrefabOverrideEntry {
            path: OverrideTargetPath::ChildEnabled {
                child_id: String::from("weapon_slot"),
            },
            operation: OverrideOperation::SetEnabled(false),
        },
        PrefabOverrideEntry {
            path: OverrideTargetPath::ChildTransform {
                child_id: String::from("weapon_slot"),
            },
            operation: OverrideOperation::SetTransform(SceneTransform {
                translation: [1.0, 2.0, 3.0],
                rotation: [0.0, 0.0, 0.0, 1.0],
                scale: [1.5, 1.5, 1.5],
            }),
        },
        PrefabOverrideEntry {
            path: OverrideTargetPath::ChildTag {
                child_id: String::from("weapon_slot"),
                tag: String::from("cursed"),
            },
            operation: OverrideOperation::AddTag,
        },
    ];

    let entries_shuffled = vec![
        entries_ordered[4].clone(),
        entries_ordered[1].clone(),
        entries_ordered[3].clone(),
        entries_ordered[0].clone(),
        entries_ordered[2].clone(),
    ];

    let mut reg_a = PrefabInheritanceRegistry::new();
    reg_a.insert(PrefabVariant::root(
        "enemy_base",
        build_enemy_base_template(),
    ));
    reg_a.insert(PrefabVariant::derived(
        "enemy_var",
        "enemy_base",
        entries_ordered.clone(),
    ));

    let mut reg_b = PrefabInheritanceRegistry::new();
    reg_b.insert(PrefabVariant::root(
        "enemy_base",
        build_enemy_base_template(),
    ));
    reg_b.insert(PrefabVariant::derived(
        "enemy_var",
        "enemy_base",
        entries_shuffled.clone(),
    ));

    let inst_a = PrefabSceneInstanceInput::new("inst_1", "enemy_var", entries_ordered);
    let inst_b = PrefabSceneInstanceInput::new("inst_1", "enemy_var", entries_shuffled);

    let Ok(res_a) = reg_a.merge_instance(&inst_a, PrefabConflictPolicy::KeepInstance) else {
        panic!("merge A failed");
    };
    let Ok(res_b) = reg_b.merge_instance(&inst_b, PrefabConflictPolicy::KeepInstance) else {
        panic!("merge B failed");
    };

    assert_eq!(res_a, res_b);

    let Ok(hash_a) = res_a.content_hash() else {
        panic!("content_hash A failed");
    };
    let Ok(hash_b) = res_b.content_hash() else {
        panic!("content_hash B failed");
    };
    assert_eq!(hash_a, hash_b);

    let Ok(hex_a) = res_a.content_hash_hex() else {
        panic!("content_hash_hex A failed");
    };
    let Ok(hex_b) = res_b.content_hash_hex() else {
        panic!("content_hash_hex B failed");
    };
    assert_eq!(hex_a, hex_b);
    assert_eq!(hex_a.len(), 64);

    let Ok(ron_a) = res_a.to_canonical_ron() else {
        panic!("to_canonical_ron A failed");
    };
    let Ok(ron_b) = res_b.to_canonical_ron() else {
        panic!("to_canonical_ron B failed");
    };
    assert_eq!(ron_a.text, ron_b.text);
    assert_eq!(ron_a.digest, hash_a);
}

#[test]
fn prefab_instance_adapter_and_non_finite_guard() {
    let registry = build_multi_layer_registry();

    let mut raw_inst = PrefabInstance::new("enemy_boss");
    let mut ai_patch = BTreeMap::new();
    ai_patch.insert(
        String::from("behavior"),
        FieldOverride::Set(PropertyValue::String(String::from("guard"))),
    );
    raw_inst
        .overrides
        .insert(String::from("AI"), ComponentOverride::Patch(ai_patch));
    raw_inst.child_overrides.insert(
        String::from("weapon_slot"),
        NodeOverride {
            name: None,
            enabled: Some(true),
            transform: None,
            add_tags: BTreeSet::from([String::from("glowing")]),
            remove_tags: BTreeSet::new(),
            components: BTreeMap::new(),
        },
    );

    let input = PrefabSceneInstanceInput::from_prefab_instance("adapted_inst", &raw_inst);
    let Ok(merged) = registry.merge_instance(&input, PrefabConflictPolicy::FailOnConflict) else {
        panic!("adapted PrefabInstance merge failed");
    };
    assert!(!merged.has_conflicts());
    assert!(
        merged
            .verify_ron_roundtrip("prefab_merge.adapted.ron")
            .is_ok()
    );

    let nan_input = PrefabSceneInstanceInput::new(
        "nan_inst",
        "enemy_boss",
        vec![PrefabOverrideEntry {
            path: OverrideTargetPath::RootComponentField {
                component: String::from("Stats"),
                field: String::from("speed"),
            },
            operation: OverrideOperation::SetField(PropertyValue::Float(f64::NAN)),
        }],
    );
    assert!(matches!(
        registry.merge_instance(&nan_input, PrefabConflictPolicy::KeepInstance),
        Err(PrefabMergeError::NonFiniteValue { .. })
    ));
}
