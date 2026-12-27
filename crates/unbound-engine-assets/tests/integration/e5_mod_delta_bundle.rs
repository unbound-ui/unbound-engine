use unbound_engine_assets::{
    MOD_DELTA_MANIFEST_DIGEST_DOMAIN, MOD_DELTA_PLAN_DIGEST_DOMAIN, MOD_DELTA_SCHEMA_VERSION,
    MOD_DELTA_VERIFICATION_DIGEST_DOMAIN, ModDeltaError, ModDeltaFileDigest, ModDeltaManifest,
    ModDeltaOpKind, ModDeltaPlan, ModId, ModSemVer, apply_mod_delta, apply_mod_delta_cloned,
    plan_mod_delta, validate_mod_delta_path, verify_mod_delta,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn manifest(id: &str, version: ModSemVer, files: &[(&str, &[u8])]) -> ModDeltaManifest {
    ModDeltaManifest::build(
        mod_id(id),
        version,
        files
            .iter()
            .map(|(path, bytes)| ModDeltaFileDigest::from_bytes(*path, bytes)),
    )
    .expect("valid manifest")
}

#[test]
fn mod_delta_add_modify_remove_plan_verify_and_atomic_apply_roundtrip() {
    assert_eq!(MOD_DELTA_SCHEMA_VERSION, 1);
    assert!(MOD_DELTA_MANIFEST_DIGEST_DOMAIN.ends_with(b"\0"));
    assert!(MOD_DELTA_PLAN_DIGEST_DOMAIN.ends_with(b"\0"));
    assert!(MOD_DELTA_VERIFICATION_DIGEST_DOMAIN.ends_with(b"\0"));

    let base = manifest(
        "gameplay.combat",
        ModSemVer::new(1, 0, 0),
        &[
            ("data/weapons.ron", b"sword: 10, bow: 8"),
            ("data/unchanged.ron", b"stable-config"),
            ("textures/legacy_icon.png", b"old-icon-bytes-123456"),
        ],
    );
    let target = manifest(
        "gameplay.combat",
        ModSemVer::new(1, 2, 0),
        &[
            ("data/weapons.ron", b"sword: 15, bow: 12, spear: 14"),
            ("data/unchanged.ron", b"stable-config"),
            ("audio/parry.ogg", b"parry-sfx-payload"),
        ],
    );

    let plan = plan_mod_delta(&base, &target).expect("plan delta");
    assert!(plan.verify_self_digest());
    assert!(!plan.is_no_op());
    assert_eq!(
        plan.base_manifest_digest_blake3,
        base.manifest_digest_blake3
    );
    assert_eq!(
        plan.target_manifest_digest_blake3,
        target.manifest_digest_blake3
    );
    assert_eq!(plan.stats.added_count, 1);
    assert_eq!(plan.stats.modified_count, 1);
    assert_eq!(plan.stats.removed_count, 1);
    assert_eq!(plan.stats.unchanged_count, 1);
    assert_eq!(plan.stats.base_total_bytes, base.total_bytes());
    assert_eq!(plan.stats.target_total_bytes, target.total_bytes());
    assert_eq!(
        plan.stats.patch_payload_bytes,
        (b"parry-sfx-payload".len() + b"sword: 15, bow: 12, spear: 14".len()) as u64
    );
    assert_eq!(
        plan.stats.net_byte_delta,
        target.total_bytes() as i64 - base.total_bytes() as i64
    );

    let ops: Vec<(&str, ModDeltaOpKind)> = plan
        .entries
        .iter()
        .map(|entry| (entry.virtual_path.as_str(), entry.op))
        .collect();
    assert_eq!(
        ops,
        vec![
            ("audio/parry.ogg", ModDeltaOpKind::Add),
            ("data/weapons.ron", ModDeltaOpKind::Modify),
            ("textures/legacy_icon.png", ModDeltaOpKind::Remove),
        ]
    );

    let dry_run = verify_mod_delta(&base, &plan).expect("dry-run verify");
    assert!(dry_run.verify_self_digest());
    assert_eq!(dry_run.entries_verified, 3);
    assert_eq!(
        dry_run.actual_base_digest_blake3,
        base.manifest_digest_blake3
    );
    assert_eq!(
        dry_run.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    let (cloned_next, cloned_report) = apply_mod_delta_cloned(&base, &plan).expect("cloned apply");
    assert_eq!(cloned_next, target);
    assert_eq!(cloned_report, dry_run);

    let mut mutable = base.clone();
    let applied_report = apply_mod_delta(&mut mutable, &plan).expect("in-place atomic apply");
    assert_eq!(mutable, target);
    assert_eq!(applied_report, dry_run);
}

#[test]
fn mod_delta_rejects_drift_tampering_and_reserved_paths_without_mutating_state() {
    // Path validation rejects traversal, absolute, and reserved namespaces.
    for bad in [
        "../escape.ron",
        "assets/../../outside.png",
        "/abs/path.ron",
        "D:\\windows\\system.ini",
    ] {
        assert!(matches!(
            validate_mod_delta_path(bad),
            Err(ModDeltaError::InvalidVirtualPath { .. })
        ));
    }
    for reserved in [
        "engine/internal/core.ron",
        "ENGINE/INTERNAL/override.slang",
        "meta/package-manifest.json",
        "crash-bundle/dump.bin",
    ] {
        assert!(matches!(
            validate_mod_delta_path(reserved),
            Err(ModDeltaError::ReservedVirtualPath { .. })
        ));
        let err = ModDeltaManifest::build(
            mod_id("bad.mod"),
            ModSemVer::new(1, 0, 0),
            [ModDeltaFileDigest::from_bytes(reserved, b"payload")],
        )
        .expect_err("reserved path must be rejected");
        assert!(matches!(err, ModDeltaError::ReservedVirtualPath { .. }));
    }

    // Duplicate paths after normalization are rejected.
    let dup_err = ModDeltaManifest::build(
        mod_id("dup.mod"),
        ModSemVer::new(1, 0, 0),
        [
            ModDeltaFileDigest::from_bytes("textures/hero.png", b"a"),
            ModDeltaFileDigest::from_bytes("./textures\\hero.png", b"b"),
        ],
    )
    .expect_err("duplicate normalized path must fail");
    assert!(matches!(
        dup_err,
        ModDeltaError::DuplicateVirtualPath { .. }
    ));

    let base = manifest(
        "ui.theme",
        ModSemVer::new(1, 0, 0),
        &[
            ("ui/panel.ron", b"panel-v1"),
            ("ui/font.ron", b"font-v1"),
            ("ui/obsolete.ron", b"obsolete-v1"),
        ],
    );
    let target = manifest(
        "ui.theme",
        ModSemVer::new(1, 1, 0),
        &[
            ("ui/panel.ron", b"panel-v2"),
            ("ui/font.ron", b"font-v1"),
            ("ui/badge.png", b"badge-v2"),
        ],
    );
    let plan = plan_mod_delta(&base, &target).expect("plan");

    // 1. Precondition drift on Modify target.
    let mut drifted_modify = manifest(
        "ui.theme",
        ModSemVer::new(1, 0, 0),
        &[
            ("ui/panel.ron", b"panel-tampered"),
            ("ui/font.ron", b"font-v1"),
            ("ui/obsolete.ron", b"obsolete-v1"),
        ],
    );
    let before = drifted_modify.clone();
    assert!(matches!(
        apply_mod_delta(&mut drifted_modify, &plan),
        Err(ModDeltaError::PreconditionDrift { .. })
    ));
    assert_eq!(drifted_modify, before);

    // 2. Precondition drift on Add (path already exists).
    let mut drifted_add = manifest(
        "ui.theme",
        ModSemVer::new(1, 0, 0),
        &[
            ("ui/panel.ron", b"panel-v1"),
            ("ui/font.ron", b"font-v1"),
            ("ui/obsolete.ron", b"obsolete-v1"),
            ("ui/badge.png", b"unexpected-existing"),
        ],
    );
    let before_add = drifted_add.clone();
    assert!(matches!(
        apply_mod_delta(&mut drifted_add, &plan),
        Err(ModDeltaError::PreconditionDrift { .. })
    ));
    assert_eq!(drifted_add, before_add);

    // 3. Untouched file drift triggers BaseDigestMismatch.
    let mut drifted_unchanged = manifest(
        "ui.theme",
        ModSemVer::new(1, 0, 0),
        &[
            ("ui/panel.ron", b"panel-v1"),
            ("ui/font.ron", b"font-drifted"),
            ("ui/obsolete.ron", b"obsolete-v1"),
        ],
    );
    let before_unchanged = drifted_unchanged.clone();
    assert!(matches!(
        apply_mod_delta(&mut drifted_unchanged, &plan),
        Err(ModDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(drifted_unchanged, before_unchanged);

    // 4. Target digest mismatch (even with recomputed plan digest) is rejected atomically.
    let mut forged_target_plan = plan.clone();
    forged_target_plan.target_manifest_digest_blake3[0] ^= 0x5a;
    let mut scratch = Vec::new();
    forged_target_plan.plan_digest_blake3 =
        forged_target_plan.compute_digest_blake3_into(&mut scratch);
    let mut clean = base.clone();
    assert!(matches!(
        apply_mod_delta(&mut clean, &forged_target_plan),
        Err(ModDeltaError::TargetDigestMismatch { .. })
    ));
    assert_eq!(clean, base);

    // 5. Base version mismatch is rejected atomically.
    let mut wrong_ver = manifest(
        "ui.theme",
        ModSemVer::new(0, 9, 0),
        &[
            ("ui/panel.ron", b"panel-v1"),
            ("ui/font.ron", b"font-v1"),
            ("ui/obsolete.ron", b"obsolete-v1"),
        ],
    );
    let wrong_ver_before = wrong_ver.clone();
    assert!(matches!(
        apply_mod_delta(&mut wrong_ver, &plan),
        Err(ModDeltaError::BaseVersionMismatch { .. })
    ));
    assert_eq!(wrong_ver, wrong_ver_before);

    // 6. Mod ID mismatch during planning is rejected.
    let other_mod = manifest("other.theme", ModSemVer::new(1, 1, 0), &[]);
    assert!(matches!(
        plan_mod_delta(&base, &other_mod),
        Err(ModDeltaError::ModIdMismatch { .. })
    ));
}

#[test]
fn mod_delta_ron_json_roundtrip_reusable_buffers_and_input_order_determinism() {
    let base_order_a = manifest(
        "world.biomes",
        ModSemVer::new(2, 0, 0),
        &[
            ("./textures\\snow.png", b"snow-v1"),
            ("data/biomes.ron", b"biomes-v1"),
            ("meshes/pine.glb", b"pine-v1"),
        ],
    );
    let base_order_b = manifest(
        "world.biomes",
        ModSemVer::new(2, 0, 0),
        &[
            ("meshes/pine.glb", b"pine-v1"),
            ("textures/snow.png", b"snow-v1"),
            ("./data//biomes.ron", b"biomes-v1"),
        ],
    );
    assert_eq!(base_order_a, base_order_b);

    let target_order_a = manifest(
        "world.biomes",
        ModSemVer::new(2, 1, 0),
        &[
            ("audio/wind.ogg", b"wind-v2"),
            ("data/biomes.ron", b"biomes-v2-expanded"),
            ("textures/snow.png", b"snow-v1"),
        ],
    );
    let target_order_b = manifest(
        "world.biomes",
        ModSemVer::new(2, 1, 0),
        &[
            ("textures/snow.png", b"snow-v1"),
            ("audio/wind.ogg", b"wind-v2"),
            ("data/biomes.ron", b"biomes-v2-expanded"),
        ],
    );
    assert_eq!(target_order_a, target_order_b);

    let plan_a = plan_mod_delta(&base_order_a, &target_order_a).expect("plan a");
    let plan_b = plan_mod_delta(&base_order_b, &target_order_b).expect("plan b");
    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a.plan_digest_blake3, plan_b.plan_digest_blake3);

    // Manifest RON & JSON roundtrip + *_into byte identity.
    let manifest_ron = base_order_a.to_canonical_ron().expect("manifest ron");
    let mut ron_reuse = String::from("dirty-prefix");
    base_order_b
        .to_canonical_ron_into(&mut ron_reuse)
        .expect("manifest ron into");
    assert_eq!(manifest_ron, ron_reuse);
    assert_eq!(
        ModDeltaManifest::from_ron_str(&manifest_ron).expect("manifest ron decode"),
        base_order_a
    );

    let manifest_json = base_order_a.to_deterministic_json(true);
    let mut json_reuse = String::from("dirty-json");
    base_order_b.to_deterministic_json_into(&mut json_reuse, true);
    assert_eq!(manifest_json, json_reuse);
    assert_eq!(
        ModDeltaManifest::from_json_str(&manifest_json).expect("manifest json decode"),
        base_order_a
    );

    // Plan RON & JSON (pretty + compact) roundtrip + *_into byte identity.
    let plan_ron = plan_a.to_canonical_ron().expect("plan ron");
    plan_b
        .to_canonical_ron_into(&mut ron_reuse)
        .expect("plan ron into");
    assert_eq!(plan_ron, ron_reuse);
    assert_eq!(
        ModDeltaPlan::from_ron_str(&plan_ron).expect("plan ron decode"),
        plan_a
    );

    for pretty in [true, false] {
        let plan_json = plan_a.to_deterministic_json(pretty);
        plan_b.to_deterministic_json_into(&mut json_reuse, pretty);
        assert_eq!(plan_json, json_reuse);
        assert_eq!(
            ModDeltaPlan::from_json_str(&plan_json).expect("plan json decode"),
            plan_a
        );
    }

    // Verification report RON & JSON *_into byte identity.
    let report_a = verify_mod_delta(&base_order_a, &plan_a).expect("verify a");
    let report_b = verify_mod_delta(&base_order_b, &plan_b).expect("verify b");
    assert_eq!(report_a, report_b);

    let report_ron = report_a.to_canonical_ron().expect("report ron");
    report_b
        .to_canonical_ron_into(&mut ron_reuse)
        .expect("report ron into");
    assert_eq!(report_ron, ron_reuse);

    let report_json = report_a.to_deterministic_json(true);
    report_b.to_deterministic_json_into(&mut json_reuse, true);
    assert_eq!(report_json, json_reuse);

    // Reject unknown fields in both RON and JSON.
    let bad_ron = plan_ron.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    extra: 42,",
        1,
    );
    assert!(matches!(
        ModDeltaPlan::from_ron_str(&bad_ron),
        Err(ModDeltaError::Deserialize { .. })
    ));

    let bad_json = plan_a.to_deterministic_json(false).replacen(
        "\"schema_version\":1,",
        "\"schema_version\":1,\"extra\":42,",
        1,
    );
    assert!(matches!(
        ModDeltaPlan::from_json_str(&bad_json),
        Err(ModDeltaError::Deserialize { .. })
    ));
}
