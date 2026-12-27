use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    ActiveModRecord, CONFIG_PATCH_SCHEMA_VERSION, ConfigPatchConflictKind, ConfigPatchError,
    ConfigPatchOp, ConfigPatchOrigin, ConfigPatchValue, MAX_ACTIVE_MODS, MAX_CONFIG_PATCH_DEPTH,
    MOD_MANIFEST_SCHEMA_VERSION, MOD_STACK_FINGERPRINT_SCHEMA_VERSION, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_MOD, MemoryMount, ModCapability, ModConfigPatch, ModDependency, ModFileDigest,
    ModFingerprintEntry, ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder,
    ModManifest, ModMountInput, ModSemVer, ModStackController, ModStackFingerprint,
    ModStackFingerprintError, ModValidationOptions, VirtualMountStack, blake3_hex,
    merge_mod_config_patches, merge_mod_config_patches_for_active_mods, sha256_hex,
};

fn build_memory_mod(
    id: &str,
    version: ModSemVer,
    files: &[(&str, &[u8])],
    deps: &[(&str, ModLoadOrder)],
    with_config_patch_cap: bool,
) -> ModMountInput {
    let mut mount = MemoryMount::new();
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
        mount.insert(*path, bytes.to_vec()).expect("insert");
        integrity_files.insert(
            (*path).to_owned(),
            ModFileDigest {
                bytes: bytes.len() as u64,
                sha256: sha256_hex(bytes),
                blake3: Some(blake3_hex(bytes)),
            },
        );
    }
    let mut dependencies = BTreeMap::new();
    for (dep_id, order) in deps {
        dependencies.insert(
            ModId::parse(*dep_id).expect("dep id"),
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    if with_config_patch_cap {
        capabilities.insert(ModCapability::ConfigPatch);
    }
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("mod id"),
        name: format!("Mod {id}"),
        version,
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        game_compat: None,
        dependencies,
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: integrity_files,
            bundle_sha256: None,
        },
    };
    let manifest_sha256 = sha256_hex(manifest.to_ron_pretty().expect("ron").as_bytes());
    ModMountInput {
        manifest,
        manifest_sha256,
        backend: Box::new(mount),
    }
}

fn make_patch(
    patch_id: &str,
    mod_id: &str,
    priority: i32,
    ops: Vec<ConfigPatchOp>,
) -> ModConfigPatch {
    ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: patch_id.to_owned(),
        mod_id: ModId::parse(mod_id).expect("mod id"),
        priority,
        target_config: String::from("config/gameplay.ron"),
        extends: BTreeSet::new(),
        ops,
    }
}

#[test]
fn multi_mod_config_patch_priority_lex_order_and_conflict_audit() {
    let mut base = BTreeMap::new();
    let mut combat = BTreeMap::new();
    combat.insert(String::from("damage"), ConfigPatchValue::Int(100));
    combat.insert(String::from("armor"), ConfigPatchValue::Int(20));
    combat.insert(String::from("legacy_flag"), ConfigPatchValue::Bool(true));
    base.insert(String::from("combat"), ConfigPatchValue::Map(combat));

    let mut economy = BTreeMap::new();
    economy.insert(
        String::from("gold_rate"),
        ConfigPatchValue::from_f64(1.0).expect("f64"),
    );
    base.insert(String::from("economy"), ConfigPatchValue::Map(economy));

    let mut merge_entries = BTreeMap::new();
    merge_entries.insert(String::from("zeta"), ConfigPatchValue::Uint(9));
    merge_entries.insert(String::from("alpha"), ConfigPatchValue::Uint(1));

    let patch_low = make_patch(
        "balance.low",
        "community.balance",
        MOUNT_PRIORITY_MOD,
        vec![
            ConfigPatchOp::Set {
                path: String::from("combat.damage"),
                value: ConfigPatchValue::Int(125),
            },
            ConfigPatchOp::MergeMap {
                path: String::from("loot"),
                entries: merge_entries,
            },
        ],
    );

    let patch_mid = make_patch(
        "overhaul.mid",
        "community.overhaul",
        MOUNT_PRIORITY_MOD + 1,
        vec![
            ConfigPatchOp::Set {
                path: String::from("combat.damage"),
                value: ConfigPatchValue::String(String::from("scaling")),
            },
            ConfigPatchOp::Remove {
                path: String::from("combat.legacy_flag"),
            },
            ConfigPatchOp::CopyFrom {
                path: String::from("combat.backup_armor"),
                source_path: String::from("combat.armor"),
            },
        ],
    );

    let mut patch_high = make_patch(
        "tweak.high",
        "community.tweak",
        MOUNT_PRIORITY_MOD + 2,
        vec![ConfigPatchOp::Set {
            path: String::from("combat.damage"),
            value: ConfigPatchValue::Int(180),
        }],
    );
    patch_high.extends.insert(String::from("overhaul.mid"));

    let report_1 = merge_mod_config_patches(
        "config/gameplay.ron",
        &base,
        &[patch_low.clone(), patch_mid.clone(), patch_high.clone()],
    )
    .expect("merge 1");
    let report_2 = merge_mod_config_patches(
        "config/gameplay.ron",
        &base,
        &[patch_high, patch_low, patch_mid],
    )
    .expect("merge 2");

    assert_eq!(report_1.merged_digest_blake3, report_2.merged_digest_blake3);
    assert_eq!(report_1.merged_digest_hex(), report_2.merged_digest_hex());
    assert_eq!(report_1.conflicts, report_2.conflicts);

    let keys: Vec<&String> = report_1.flattened.keys().collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort();
    assert_eq!(keys, sorted_keys);

    assert_eq!(
        report_1.flattened.get("combat.damage"),
        Some(&ConfigPatchValue::Int(180))
    );
    assert_eq!(
        report_1.flattened.get("combat.backup_armor"),
        Some(&ConfigPatchValue::Int(20))
    );
    assert!(!report_1.flattened.contains_key("combat.legacy_flag"));
    assert_eq!(
        report_1.flattened.get("loot.alpha"),
        Some(&ConfigPatchValue::Uint(1))
    );

    let damage_conflicts = report_1
        .conflicts_by_path()
        .get("combat.damage")
        .cloned()
        .expect("damage conflicts");
    assert_eq!(damage_conflicts.len(), 3);
    assert_eq!(
        damage_conflicts[0].kind,
        ConfigPatchConflictKind::ValueOverridden
    );
    assert_eq!(damage_conflicts[0].previous_origin, ConfigPatchOrigin::Base);
    assert_eq!(damage_conflicts[0].winning_priority, MOUNT_PRIORITY_MOD);

    assert_eq!(
        damage_conflicts[1].kind,
        ConfigPatchConflictKind::TypeReplaced
    );
    assert_eq!(
        damage_conflicts[1].winning_mod_id.as_str(),
        "community.overhaul"
    );
    assert_eq!(damage_conflicts[1].winning_priority, MOUNT_PRIORITY_MOD + 1);

    assert_eq!(
        damage_conflicts[2].kind,
        ConfigPatchConflictKind::TypeReplaced
    );
    assert_eq!(
        damage_conflicts[2].winning_mod_id.as_str(),
        "community.tweak"
    );
    assert_eq!(damage_conflicts[2].winning_priority, MOUNT_PRIORITY_MOD + 2);

    let overhaul_conflicts =
        report_1.conflicts_for_mod(&ModId::parse("community.overhaul").expect("id"));
    assert!(overhaul_conflicts.iter().any(|c| {
        c.path == "combat.legacy_flag" && c.kind == ConfigPatchConflictKind::KeyRemoved
    }));

    let mut canonical_a = Vec::from(b"stale".as_slice());
    let mut canonical_b = Vec::new();
    report_1.write_canonical_bytes_into(&mut canonical_a);
    report_2.write_canonical_bytes_into(&mut canonical_b);
    assert_eq!(canonical_a, canonical_b);
}

#[test]
fn active_mod_capability_and_priority_alignment_enforced() {
    let mut base = BTreeMap::new();
    base.insert(String::from("difficulty"), ConfigPatchValue::Int(1));

    let mut cap_overlay_only = BTreeSet::new();
    cap_overlay_only.insert(ModCapability::AssetsOverlay);
    let mut cap_with_patch = BTreeSet::new();
    cap_with_patch.insert(ModCapability::AssetsOverlay);
    cap_with_patch.insert(ModCapability::ConfigPatch);

    let active_mods = vec![
        ActiveModRecord {
            id: ModId::parse("community.no_patch").expect("id"),
            version: ModSemVer::new(1, 0, 0),
            manifest_sha256: sha256_hex(b"m1"),
            mount_id: String::from("mod:community.no_patch"),
            priority: MOUNT_PRIORITY_MOD,
            capabilities: cap_overlay_only,
        },
        ActiveModRecord {
            id: ModId::parse("community.patch_a").expect("id"),
            version: ModSemVer::new(1, 0, 0),
            manifest_sha256: sha256_hex(b"m2"),
            mount_id: String::from("mod:community.patch_a"),
            priority: MOUNT_PRIORITY_MOD + 1,
            capabilities: cap_with_patch.clone(),
        },
        ActiveModRecord {
            id: ModId::parse("community.patch_b").expect("id"),
            version: ModSemVer::new(1, 0, 0),
            manifest_sha256: sha256_hex(b"m3"),
            mount_id: String::from("mod:community.patch_b"),
            priority: MOUNT_PRIORITY_MOD + 2,
            capabilities: cap_with_patch,
        },
    ];

    let unauthorized = make_patch(
        "p.unauth",
        "community.no_patch",
        MOUNT_PRIORITY_MOD,
        vec![ConfigPatchOp::Set {
            path: String::from("difficulty"),
            value: ConfigPatchValue::Int(9),
        }],
    );
    assert!(matches!(
        merge_mod_config_patches_for_active_mods(
            "config/gameplay.ron",
            &base,
            &active_mods,
            &[unauthorized],
        ),
        Err(ConfigPatchError::MissingCapability { .. })
    ));

    let inactive = make_patch(
        "p.ghost",
        "community.ghost",
        MOUNT_PRIORITY_MOD,
        vec![ConfigPatchOp::Set {
            path: String::from("difficulty"),
            value: ConfigPatchValue::Int(9),
        }],
    );
    assert!(matches!(
        merge_mod_config_patches_for_active_mods(
            "config/gameplay.ron",
            &base,
            &active_mods,
            &[inactive],
        ),
        Err(ConfigPatchError::InactiveMod { .. })
    ));

    let patch_a = make_patch(
        "p.a",
        "community.patch_a",
        999,
        vec![ConfigPatchOp::Set {
            path: String::from("difficulty"),
            value: ConfigPatchValue::Int(3),
        }],
    );
    let patch_b = make_patch(
        "p.b",
        "community.patch_b",
        1,
        vec![ConfigPatchOp::Set {
            path: String::from("difficulty"),
            value: ConfigPatchValue::Int(5),
        }],
    );
    let merged = merge_mod_config_patches_for_active_mods(
        "config/gameplay.ron",
        &base,
        &active_mods,
        &[patch_a, patch_b],
    )
    .expect("aligned merge");
    assert_eq!(
        merged.flattened.get("difficulty"),
        Some(&ConfigPatchValue::Int(5))
    );
    assert_eq!(merged.applied_order[0].priority, MOUNT_PRIORITY_MOD + 1);
    assert_eq!(merged.applied_order[1].priority, MOUNT_PRIORITY_MOD + 2);
}

#[test]
fn config_patch_fault_injection_rejects_malformed_and_cyclic_inputs() {
    let base = BTreeMap::new();

    for bad_path in [
        "",
        ".leading",
        "trailing.",
        "a..b",
        "a/b",
        "a b",
        "../escape",
    ] {
        let patch = make_patch(
            "p.badpath",
            "community.fault",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: bad_path.to_owned(),
                value: ConfigPatchValue::Int(1),
            }],
        );
        assert!(matches!(
            merge_mod_config_patches("config/gameplay.ron", &base, &[patch]),
            Err(ConfigPatchError::MalformedPath { .. })
        ));
    }

    assert!(matches!(
        ConfigPatchValue::from_f64(f64::NAN),
        Err(ConfigPatchError::NonFiniteFloat { .. })
    ));
    assert!(matches!(
        ConfigPatchValue::from_f64(f64::INFINITY),
        Err(ConfigPatchError::NonFiniteFloat { .. })
    ));

    let mut nested = ConfigPatchValue::Int(1);
    for _ in 0..=MAX_CONFIG_PATCH_DEPTH {
        nested = ConfigPatchValue::List(vec![nested]);
    }
    let deep_patch = make_patch(
        "p.deep",
        "community.fault",
        MOUNT_PRIORITY_MOD,
        vec![ConfigPatchOp::Set {
            path: String::from("deep.value"),
            value: nested,
        }],
    );
    assert!(matches!(
        merge_mod_config_patches("config/gameplay.ron", &base, &[deep_patch]),
        Err(ConfigPatchError::MaxDepthExceeded { .. })
    ));

    let mut self_cycle = make_patch("p.self", "community.a", MOUNT_PRIORITY_MOD, vec![]);
    self_cycle.extends.insert(String::from("p.self"));
    assert!(matches!(
        merge_mod_config_patches("config/gameplay.ron", &base, &[self_cycle]),
        Err(ConfigPatchError::CyclicPatch { .. })
    ));

    let mut c1 = make_patch("p.c1", "community.a", MOUNT_PRIORITY_MOD, vec![]);
    c1.extends.insert(String::from("p.c2"));
    let mut c2 = make_patch("p.c2", "community.b", MOUNT_PRIORITY_MOD + 1, vec![]);
    c2.extends.insert(String::from("p.c3"));
    let mut c3 = make_patch("p.c3", "community.c", MOUNT_PRIORITY_MOD + 2, vec![]);
    c3.extends.insert(String::from("p.c1"));
    assert!(matches!(
        merge_mod_config_patches("config/gameplay.ron", &base, &[c1, c2, c3]),
        Err(ConfigPatchError::CyclicPatch { .. })
    ));

    let copy_cycle = make_patch(
        "p.copy_cycle",
        "community.a",
        MOUNT_PRIORITY_MOD,
        vec![
            ConfigPatchOp::CopyFrom {
                path: String::from("a.x"),
                source_path: String::from("b.y"),
            },
            ConfigPatchOp::CopyFrom {
                path: String::from("b.y"),
                source_path: String::from("a.x"),
            },
        ],
    );
    assert!(matches!(
        merge_mod_config_patches("config/gameplay.ron", &base, &[copy_cycle]),
        Err(ConfigPatchError::CyclicPatch { .. })
    ));

    let valid = make_patch(
        "p.ron",
        "community.a",
        MOUNT_PRIORITY_MOD,
        vec![ConfigPatchOp::Set {
            path: String::from("gameplay.speed"),
            value: ConfigPatchValue::Int(2),
        }],
    );
    let ron_text = valid.to_ron_pretty().expect("serialize");
    assert!(!ron_text.contains('\r'));
    let parsed = ModConfigPatch::from_ron_str(&ron_text).expect("deserialize");
    assert_eq!(parsed, valid);

    let unknown_field = ron_text.replace("schema_version: 1,", "schema_version: 1, rogue: true,");
    assert!(matches!(
        ModConfigPatch::from_ron_str(&unknown_field),
        Err(ConfigPatchError::Deserialize { .. })
    ));
}

#[test]
fn mod_stack_fingerprint_determinism_cross_order_and_buffer_reuse() {
    let mut stack_a = VirtualMountStack::new();
    let mut base_a = MemoryMount::new();
    base_a
        .insert("config/gameplay.ron", b"(damage: 10)".to_vec())
        .expect("base");
    stack_a
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_a)
        .expect("mount base");

    let mut stack_b = VirtualMountStack::new();
    let mut base_b = MemoryMount::new();
    base_b
        .insert("config/gameplay.ron", b"(damage: 10)".to_vec())
        .expect("base");
    stack_b
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_b)
        .expect("mount base");

    let mod_core_a = build_memory_mod(
        "community.core",
        ModSemVer::new(1, 0, 0),
        &[("data/core.ron", b"(core: true)")],
        &[],
        true,
    );
    let mod_ext_a = build_memory_mod(
        "community.ext",
        ModSemVer::new(1, 1, 0),
        &[("data/ext.ron", b"(ext: true)")],
        &[("community.core", ModLoadOrder::LoadAfter)],
        true,
    );

    let mod_core_b = build_memory_mod(
        "community.core",
        ModSemVer::new(1, 0, 0),
        &[("data/core.ron", b"(core: true)")],
        &[],
        true,
    );
    let mod_ext_b = build_memory_mod(
        "community.ext",
        ModSemVer::new(1, 1, 0),
        &[("data/ext.ron", b"(ext: true)")],
        &[("community.core", ModLoadOrder::LoadAfter)],
        true,
    );

    let mut ctrl_a = ModStackController::new();
    let snap_a = ctrl_a
        .mount_mods(
            &mut stack_a,
            vec![mod_core_a, mod_ext_a],
            &ModValidationOptions::default(),
        )
        .expect("mount a");

    let mut ctrl_b = ModStackController::new();
    let snap_b = ctrl_b
        .mount_mods(
            &mut stack_b,
            vec![mod_ext_b, mod_core_b],
            &ModValidationOptions::default(),
        )
        .expect("mount b");

    let mut content_digests = BTreeMap::new();
    content_digests.insert(
        ModId::parse("community.core").expect("id"),
        blake3_hex(b"core-bundle"),
    );
    content_digests.insert(
        ModId::parse("community.ext").expect("id"),
        blake3_hex(b"ext-bundle"),
    );

    let fp_a = snap_a
        .to_fingerprint_with_content_digests(&content_digests)
        .expect("fp a");
    let fp_b = snap_b
        .to_fingerprint_with_content_digests(&content_digests)
        .expect("fp b");
    assert!(fp_a.matches_fingerprint(&fp_b));
    assert_eq!(fp_a.stack_digest_blake3, fp_b.stack_digest_blake3);
    assert_eq!(fp_a.to_canonical_bytes(), fp_b.to_canonical_bytes());

    let mut scratch_bytes = Vec::with_capacity(512);
    let mut scratch_hex = String::with_capacity(64);
    let mut scratch_text = String::with_capacity(512);
    let mut scratch_ron = String::with_capacity(512);

    let baseline_digest = fp_a.compute_digest_blake3_into(&mut scratch_bytes);
    fp_a.encode_digest_hex_into(&mut scratch_hex);
    let baseline_hex = scratch_hex.clone();
    fp_a.encode_canonical_text_into(&mut scratch_text);
    let baseline_text = scratch_text.clone();
    fp_a.to_canonical_ron_into(&mut scratch_ron)
        .expect("ron into");
    let baseline_ron = scratch_ron.clone();

    for _ in 0..8 {
        let digest = fp_b.compute_digest_blake3_into(&mut scratch_bytes);
        assert_eq!(digest, baseline_digest);
        fp_b.encode_digest_hex_into(&mut scratch_hex);
        assert_eq!(scratch_hex, baseline_hex);
        fp_b.encode_canonical_text_into(&mut scratch_text);
        assert_eq!(scratch_text, baseline_text);
        fp_b.to_canonical_ron_into(&mut scratch_ron)
            .expect("ron into repeat");
        assert_eq!(scratch_ron, baseline_ron);
    }

    let roundtrip = ModStackFingerprint::from_ron_str(&baseline_ron).expect("from ron");
    assert!(fp_a.matches_fingerprint(&roundtrip));

    let mut tampered = fp_a.clone();
    tampered.stack_digest_blake3[0] ^= 0xff;
    assert!(matches!(
        tampered.validate(),
        Err(ModStackFingerprintError::DigestMismatch { .. })
    ));

    let mut too_many = Vec::with_capacity(MAX_ACTIVE_MODS + 1);
    for idx in 0..=MAX_ACTIVE_MODS {
        too_many.push(ModFingerprintEntry {
            id: ModId::parse(format!("community.m{idx:03}")).expect("id"),
            version: ModSemVer::new(1, 0, 0),
            manifest_sha256: sha256_hex(format!("m{idx}").as_bytes()),
            content_blake3: None,
            priority: MOUNT_PRIORITY_MOD + (idx as i32),
        });
    }
    assert!(matches!(
        ModStackFingerprint::from_entries(too_many, snap_a.vfs_snapshot_blake3),
        Err(ModStackFingerprintError::TooManyActiveMods { .. })
    ));

    let vanilla = ModStackFingerprint::vanilla(snap_a.vfs_snapshot_blake3);
    assert!(vanilla.is_vanilla());
    assert_eq!(vanilla.schema_version, MOD_STACK_FINGERPRINT_SCHEMA_VERSION);
    assert_ne!(vanilla.stack_digest_blake3, fp_a.stack_digest_blake3);
}
