use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    MOD_LOCKFILE_DIFF_DIGEST_DOMAIN, MOD_LOCKFILE_MOD_DIGEST_DOMAIN,
    MOD_LOCKFILE_VERIFICATION_DIGEST_DOMAIN, MOD_MANIFEST_LOCKFILE_DIGEST_DOMAIN,
    MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION, MOD_MANIFEST_SCHEMA_VERSION, ModCapability,
    ModDependency, ModFileDigest, ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder,
    ModLockedAssetEntry, ModLockfileAssetChangeKind, ModLockfileError, ModLockfileModChangeKind,
    ModLockfileModInput, ModLockfileObservedMod, ModLockfileVerificationStatus,
    ModLockfileVerifyOptions, ModLockfileViolationKind, ModManifest, ModManifestLockfile,
    ModResolveInput, ModResolveOptions, ModSemVer, blake3_hex, build_mod_lockfile,
    build_mod_lockfile_from_plan, diff_mod_lockfiles, resolve_mod_plan, sha256_hex,
    verify_mod_lockfile, verify_mod_lockfile_with_options,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn build_manifest(
    id: &str,
    version: ModSemVer,
    files: &[(&str, &[u8])],
    deps: &[(&str, ModLoadOrder)],
) -> ModManifest {
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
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
            mod_id(dep_id),
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }

    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);

    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: mod_id(id),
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
    }
}

#[test]
fn lockfile_built_from_resolved_plan_passes_strict_verification() {
    let core_files: &[(&str, &[u8])] = &[
        ("data/core.ron", b"core-v1"),
        ("textures/atlas.png", b"atlas-v1"),
    ];
    let combat_files: &[(&str, &[u8])] = &[
        ("data/combat.ron", b"combat-v1"),
        ("audio/slash.ogg", b"slash-v1"),
    ];
    let ui_files: &[(&str, &[u8])] = &[("ui/hud.ron", b"hud-v1")];

    let core_manifest = build_manifest("core.base", ModSemVer::new(1, 0, 0), core_files, &[]);
    let combat_manifest = build_manifest(
        "gameplay.combat",
        ModSemVer::new(1, 2, 0),
        combat_files,
        &[("core.base", ModLoadOrder::LoadAfter)],
    );
    let ui_manifest = build_manifest(
        "ui.hud",
        ModSemVer::new(1, 0, 3),
        ui_files,
        &[("gameplay.combat", ModLoadOrder::LoadAfter)],
    );

    let report = resolve_mod_plan(
        &[
            ModResolveInput::from_manifest(ui_manifest.clone()),
            ModResolveInput::from_manifest(combat_manifest.clone()),
            ModResolveInput::from_manifest(core_manifest.clone()),
        ],
        &ModResolveOptions::default(),
    );
    assert!(
        report.is_ok(),
        "resolve diagnostics: {:?}",
        report.diagnostics
    );
    let plan = report.plan.expect("resolved plan");

    let mut mod_assets: BTreeMap<ModId, Vec<ModLockedAssetEntry>> = BTreeMap::new();
    mod_assets.insert(
        mod_id("core.base"),
        core_files
            .iter()
            .map(|(path, bytes)| ModLockedAssetEntry::from_bytes(*path, bytes))
            .collect(),
    );
    mod_assets.insert(
        mod_id("gameplay.combat"),
        combat_files
            .iter()
            .map(|(path, bytes)| ModLockedAssetEntry::from_bytes(*path, bytes))
            .collect(),
    );
    mod_assets.insert(
        mod_id("ui.hud"),
        ui_files
            .iter()
            .map(|(path, bytes)| ModLockedAssetEntry::from_bytes(*path, bytes))
            .collect(),
    );

    let core_ron = core_manifest.to_ron_pretty().expect("core ron");
    let combat_ron = combat_manifest.to_ron_pretty().expect("combat ron");
    let ui_ron = ui_manifest.to_ron_pretty().expect("ui ron");

    let mut manifest_digests = BTreeMap::new();
    manifest_digests.insert(
        mod_id("core.base"),
        *blake3::hash(core_ron.as_bytes()).as_bytes(),
    );
    manifest_digests.insert(
        mod_id("gameplay.combat"),
        *blake3::hash(combat_ron.as_bytes()).as_bytes(),
    );
    manifest_digests.insert(
        mod_id("ui.hud"),
        *blake3::hash(ui_ron.as_bytes()).as_bytes(),
    );

    let lockfile = build_mod_lockfile_from_plan(&plan, &mod_assets, &manifest_digests)
        .expect("build lockfile");
    assert_eq!(
        lockfile.schema_version,
        MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION
    );
    assert!(lockfile.verify_self_digest());
    assert_eq!(
        lockfile.mod_ids(),
        vec![
            mod_id("core.base"),
            mod_id("gameplay.combat"),
            mod_id("ui.hud")
        ]
    );
    assert_eq!(lockfile.total_asset_count(), 5);

    let observed_forward = vec![
        ModLockfileObservedMod::new(mod_id("core.base"), ModSemVer::new(1, 0, 0))
            .with_load_order(0)
            .with_manifest_bytes(core_ron.as_bytes())
            .with_asset_bytes("data/core.ron", b"core-v1")
            .with_asset_bytes("textures/atlas.png", b"atlas-v1"),
        ModLockfileObservedMod::new(mod_id("gameplay.combat"), ModSemVer::new(1, 2, 0))
            .with_load_order(1)
            .with_manifest_bytes(combat_ron.as_bytes())
            .with_asset_bytes("data/combat.ron", b"combat-v1")
            .with_asset_bytes("audio/slash.ogg", b"slash-v1"),
        ModLockfileObservedMod::new(mod_id("ui.hud"), ModSemVer::new(1, 0, 3))
            .with_load_order(2)
            .with_manifest_bytes(ui_ron.as_bytes())
            .with_asset_bytes("ui/hud.ron", b"hud-v1"),
    ];
    let mut observed_reverse = observed_forward.clone();
    observed_reverse.reverse();

    let report_fwd = verify_mod_lockfile(&lockfile, observed_forward);
    let report_rev = verify_mod_lockfile(&lockfile, observed_reverse);

    assert_eq!(report_fwd.status, ModLockfileVerificationStatus::Passed);
    assert!(report_fwd.is_passed());
    assert_eq!(report_fwd.checked_mod_count, 3);
    assert_eq!(report_fwd.checked_asset_count, 5);
    assert_eq!(report_fwd, report_rev);
    assert_eq!(
        report_fwd.to_deterministic_json(true),
        report_rev.to_deterministic_json(true)
    );
}

#[test]
fn strict_verifier_intercepts_all_tamper_and_drift_classes_and_honors_options() {
    let lockfile = build_mod_lockfile([
        ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
            .with_manifest_bytes(b"core-manifest-v1")
            .with_asset_bytes("data/core.ron", b"core-v1")
            .with_asset_bytes("textures/hero.png", b"hero-v1"),
        ModLockfileModInput::new(mod_id("pack.quests"), ModSemVer::new(2, 0, 0), 1)
            .with_asset_bytes("quests/main.ron", b"quest-v1"),
    ])
    .expect("build lockfile");

    let observed_tampered = vec![
        ModLockfileObservedMod::new(mod_id("core.base"), ModSemVer::new(1, 0, 2))
            .with_load_order(4)
            .with_manifest_bytes(b"core-manifest-mutated")
            .with_asset_bytes("data/core.ron", b"core-corrupted")
            .with_asset_bytes("scripts/sneaky.lua", b"evil-payload"),
        ModLockfileObservedMod::new(mod_id("extra.unofficial"), ModSemVer::new(0, 9, 0))
            .with_asset_bytes("data/cheat.ron", b"cheat"),
    ];

    let strict_report = verify_mod_lockfile(&lockfile, observed_tampered.clone());
    assert!(strict_report.is_failed());
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::MissingMod),
        1
    );
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::ExtraMod),
        1
    );
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::VersionDrift),
        1
    );
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::LoadOrderDrift),
        1
    );
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::ManifestHashMismatch),
        1
    );
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::MissingAsset),
        1
    );
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::AssetHashTampered),
        1
    );
    assert_eq!(
        strict_report.count_by_kind(ModLockfileViolationKind::ExtraUnregisteredAsset),
        1
    );

    let relaxed = ModLockfileVerifyOptions {
        check_load_order: false,
        allow_extra_mods: true,
        allow_extra_assets: true,
        verify_lockfile_self_digest: true,
    };
    let relaxed_report = verify_mod_lockfile_with_options(&lockfile, observed_tampered, &relaxed);
    assert!(relaxed_report.is_failed());
    assert_eq!(
        relaxed_report.count_by_kind(ModLockfileViolationKind::ExtraMod),
        0
    );
    assert_eq!(
        relaxed_report.count_by_kind(ModLockfileViolationKind::ExtraUnregisteredAsset),
        0
    );
    assert_eq!(
        relaxed_report.count_by_kind(ModLockfileViolationKind::LoadOrderDrift),
        0
    );
    assert_eq!(
        relaxed_report.count_by_kind(ModLockfileViolationKind::AssetHashTampered),
        1
    );

    let mut tampered_lockfile = lockfile.clone();
    tampered_lockfile.lockfile_digest_blake3[0] ^= 0xff;
    assert!(!tampered_lockfile.verify_self_digest());
    let self_tamper_report = verify_mod_lockfile(
        &tampered_lockfile,
        [
            ModLockfileObservedMod::new(mod_id("core.base"), ModSemVer::new(1, 0, 0))
                .with_load_order(0)
                .with_manifest_bytes(b"core-manifest-v1")
                .with_asset_bytes("data/core.ron", b"core-v1")
                .with_asset_bytes("textures/hero.png", b"hero-v1"),
            ModLockfileObservedMod::new(mod_id("pack.quests"), ModSemVer::new(2, 0, 0))
                .with_load_order(1)
                .with_asset_bytes("quests/main.ron", b"quest-v1"),
        ],
    );
    assert!(self_tamper_report.is_failed());
    assert_eq!(
        self_tamper_report.count_by_kind(ModLockfileViolationKind::LockfileDigestMismatch),
        1
    );
}

#[test]
fn diff_mod_lockfiles_and_deterministic_ron_json_exports_are_byte_stable() {
    let lock_v1 = build_mod_lockfile([
        ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
            .with_manifest_bytes(b"core-m1")
            .with_asset_bytes("data/rules.ron", b"rules-v1")
            .with_asset_bytes("data/deprecated.ron", b"deprecated-v1"),
        ModLockfileModInput::new(mod_id("legacy.pack"), ModSemVer::new(1, 0, 0), 1)
            .with_asset_bytes("legacy/a.bin", b"a"),
    ])
    .expect("lock v1");

    let lock_v2 = build_mod_lockfile([
        ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 1, 0), 0)
            .with_manifest_bytes(b"core-m2")
            .with_asset_bytes("data/rules.ron", b"rules-v2-longer")
            .with_asset_bytes("data/new_feature.ron", b"feature-v1"),
        ModLockfileModInput::new(mod_id("expansion.ice"), ModSemVer::new(0, 8, 0), 1)
            .with_asset_bytes("ice/biome.ron", b"biome-v1")
            .with_asset_bytes("ice/snow.png", b"snow-v1"),
    ])
    .expect("lock v2");

    let diff = diff_mod_lockfiles(&lock_v1, &lock_v2);
    assert!(diff.has_changes());
    assert_eq!(diff.added_mods, 1);
    assert_eq!(diff.removed_mods, 1);
    assert_eq!(diff.modified_mods, 1);
    assert_eq!(diff.added_assets, 3);
    assert_eq!(diff.removed_assets, 2);
    assert_eq!(diff.modified_assets, 1);

    let core_change = diff
        .mod_changes
        .iter()
        .find(|entry| entry.id == mod_id("core.base"))
        .expect("core.base change");
    assert_eq!(core_change.kind, ModLockfileModChangeKind::Modified);
    assert_eq!(core_change.asset_changes.len(), 3);
    assert!(core_change.asset_changes.iter().any(|item| {
        item.virtual_path == "data/deprecated.ron"
            && item.kind == ModLockfileAssetChangeKind::Removed
    }));
    assert!(core_change.asset_changes.iter().any(|item| {
        item.virtual_path == "data/new_feature.ron"
            && item.kind == ModLockfileAssetChangeKind::Added
    }));
    assert!(core_change.asset_changes.iter().any(|item| {
        item.virtual_path == "data/rules.ron" && item.kind == ModLockfileAssetChangeKind::Modified
    }));

    let mut ron_buf = String::from("garbage-prior-buffer");
    lock_v2
        .to_canonical_ron_into(&mut ron_buf)
        .expect("lock ron into");
    assert!(!ron_buf.contains('\r'));
    assert!(ron_buf.ends_with('\n'));
    assert_eq!(ron_buf, lock_v2.to_canonical_ron().expect("lock ron"));

    let decoded = ModManifestLockfile::from_ron_str(&ron_buf).expect("roundtrip ron");
    assert_eq!(decoded, lock_v2);

    let mut json_buf = String::from("garbage-json");
    diff.to_deterministic_json_into(&mut json_buf, true);
    assert!(!json_buf.contains('\r'));
    assert!(json_buf.ends_with('\n'));
    assert_eq!(json_buf, diff.to_deterministic_json(true));

    let mut diff_ron_buf = String::from("garbage-diff-ron");
    diff.to_canonical_ron_into(&mut diff_ron_buf)
        .expect("diff ron into");
    assert_eq!(diff_ron_buf, diff.to_canonical_ron().expect("diff ron"));

    let mut scratch = vec![0xaa_u8; 64];
    assert_eq!(
        diff.compute_digest_blake3_into(&mut scratch),
        diff.diff_digest_blake3
    );

    let bad_schema_ron = ron_buf.replacen("schema_version: 1", "schema_version: 99", 1);
    assert!(matches!(
        ModManifestLockfile::from_ron_str(&bad_schema_ron),
        Err(ModLockfileError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99
        })
    ));

    let domains = [
        MOD_MANIFEST_LOCKFILE_DIGEST_DOMAIN,
        MOD_LOCKFILE_MOD_DIGEST_DOMAIN,
        MOD_LOCKFILE_VERIFICATION_DIGEST_DOMAIN,
        MOD_LOCKFILE_DIFF_DIGEST_DOMAIN,
    ];
    let unique_domains: BTreeSet<&[u8]> = domains.into_iter().collect();
    assert_eq!(unique_domains.len(), 4);
}
