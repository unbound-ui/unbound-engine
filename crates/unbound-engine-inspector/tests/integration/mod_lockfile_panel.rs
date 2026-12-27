use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModId, ModIntegrityAlgorithm, ModIntegrityManifest,
    ModLockfileModInput, ModLockfileObservedMod, ModLockfileVerificationStatus,
    ModLockfileVerifyOptions, ModManifest, ModManifestLockfile, ModSemVer, build_mod_lockfile,
    diff_mod_lockfiles, verify_mod_lockfile,
};
use unbound_engine_inspector::{
    MOD_LOCKFILE_PANEL_DIGEST_DOMAIN, MOD_LOCKFILE_PANEL_SCHEMA_VERSION, ModLockfileDriftKind,
    ModLockfileFilter, ModLockfileIntegrityState, ModLockfileLaunchVerdict, ModLockfilePanel,
    ModLockfilePanelInput, ModLockfilePanelSnapshot, ModLockfileSeverity, ModLockfileSortOrder,
    classify_drift_kind_severity, classify_lockfile_violation_severity,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn build_manifest(
    id: &str,
    name: &str,
    version: ModSemVer,
    capabilities: &[ModCapability],
) -> ModManifest {
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: mod_id(id),
        name: name.to_owned(),
        version,
        engine_compat: String::from("^0.1.0"),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities: capabilities.iter().copied().collect(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

fn build_baseline_fixture() -> (
    ModManifestLockfile,
    Vec<ModLockfileObservedMod>,
    Vec<ModManifest>,
) {
    let lockfile = build_mod_lockfile([
        ModLockfileModInput::new(mod_id("base.ui"), ModSemVer::new(1, 0, 0), 0)
            .with_manifest_bytes(b"manifest-base-ui-v1")
            .with_asset_bytes("ui/theme.ron", b"theme-dark-v1")
            .with_asset_bytes("textures/icons.png", b"icons-v1"),
        ModLockfileModInput::new(mod_id("combat.rebalance"), ModSemVer::new(2, 3, 1), 1)
            .with_manifest_bytes(b"manifest-combat-v2")
            .with_asset_bytes("config/damage.ron", b"damage-table-v2")
            .with_asset_bytes("scripts/combat.cha", b"fn hit() { 42 }"),
        ModLockfileModInput::new(mod_id("world.weather"), ModSemVer::new(1, 4, 0), 2)
            .with_manifest_bytes(b"manifest-weather-v1")
            .with_asset_bytes("config/weather.ron", b"rain=true"),
    ])
    .expect("build baseline lockfile");

    let observed = vec![
        ModLockfileObservedMod::new(mod_id("base.ui"), ModSemVer::new(1, 0, 0))
            .with_load_order(0)
            .with_manifest_bytes(b"manifest-base-ui-v1")
            .with_asset_bytes("ui/theme.ron", b"theme-dark-v1")
            .with_asset_bytes("textures/icons.png", b"icons-v1"),
        ModLockfileObservedMod::new(mod_id("combat.rebalance"), ModSemVer::new(2, 3, 1))
            .with_load_order(1)
            .with_manifest_bytes(b"manifest-combat-v2")
            .with_asset_bytes("config/damage.ron", b"damage-table-v2")
            .with_asset_bytes("scripts/combat.cha", b"fn hit() { 42 }"),
        ModLockfileObservedMod::new(mod_id("world.weather"), ModSemVer::new(1, 4, 0))
            .with_load_order(2)
            .with_manifest_bytes(b"manifest-weather-v1")
            .with_asset_bytes("config/weather.ron", b"rain=true"),
    ];

    let manifests = vec![
        build_manifest(
            "base.ui",
            "Base UI Pack",
            ModSemVer::new(1, 0, 0),
            &[ModCapability::AssetsOverlay],
        ),
        build_manifest(
            "combat.rebalance",
            "Combat Rebalance",
            ModSemVer::new(2, 3, 1),
            &[ModCapability::ConfigPatch, ModCapability::ScriptCha],
        ),
        build_manifest(
            "world.weather",
            "Dynamic Weather",
            ModSemVer::new(1, 4, 0),
            &[ModCapability::ConfigPatch, ModCapability::AssetsOverlay],
        ),
    ];

    (lockfile, observed, manifests)
}

#[test]
fn full_green_lockfile_projection_allows_launch_and_preserves_metadata() {
    let (lockfile, observed, manifests) = build_baseline_fixture();
    let verification = verify_mod_lockfile(&lockfile, observed.clone());

    let input = ModLockfilePanelInput::new(&lockfile, &observed)
        .with_profile_name("coop-release")
        .with_verification_report(&verification)
        .with_manifests(&manifests);
    let panel = ModLockfilePanel::from_input(&input);
    let snap = panel.snapshot();

    assert_eq!(snap.schema_version, MOD_LOCKFILE_PANEL_SCHEMA_VERSION);
    assert_eq!(
        MOD_LOCKFILE_PANEL_DIGEST_DOMAIN,
        b"unbound-engine-inspector:mod-lockfile-panel:v1\0"
    );
    assert_eq!(snap.profile_name.as_deref(), Some("coop-release"));
    assert_eq!(snap.lockfile_digest_blake3, lockfile.lockfile_digest_hex());
    assert!(snap.lockfile_self_digest_valid);
    assert_eq!(
        snap.verification_status,
        ModLockfileVerificationStatus::Passed
    );
    assert_eq!(
        snap.verification_report_digest_blake3.as_deref(),
        Some(verification.report_digest_hex().as_str())
    );
    assert_eq!(snap.mods.len(), 3);
    assert_eq!(snap.mods[0].mod_id, mod_id("base.ui"));
    assert_eq!(snap.mods[0].display_name.as_deref(), Some("Base UI Pack"));
    assert_eq!(snap.mods[1].mod_id, mod_id("combat.rebalance"));
    assert_eq!(snap.mods[2].mod_id, mod_id("world.weather"));
    assert!(
        snap.mods
            .iter()
            .all(|m| m.integrity_state == ModLockfileIntegrityState::Verified)
    );
    assert!(snap.drift_items.is_empty());
    assert_eq!(
        panel.launch_verdict(),
        ModLockfileLaunchVerdict::AllowLaunch
    );
    assert!(panel.allow_launch());
    assert!(!panel.requires_relock());
    assert_eq!(snap.summary.verified_mod_count, 3);
    assert_eq!(snap.summary.lockfile_mod_count, 3);
    assert_eq!(snap.summary.lockfile_asset_count, 5);
    assert_eq!(snap.summary.observed_mod_count, 3);
    assert_eq!(snap.summary.observed_asset_count, 5);
    assert!(snap.verify_self_digest());

    let summary_text = snap.one_click_diagnostic_summary();
    assert!(summary_text.contains("allow_launch"));
    assert!(summary_text.contains(&snap.state_hash_blake3));
    assert!(!summary_text.contains('\r'));
}

#[test]
fn detects_missing_tampered_unregistered_and_order_drift_accurately() {
    let (lockfile, _, manifests) = build_baseline_fixture();

    let drifted_observed = vec![
        // Swapped load order + tampered asset + unregistered extra file
        ModLockfileObservedMod::new(mod_id("base.ui"), ModSemVer::new(1, 0, 0))
            .with_load_order(2)
            .with_manifest_bytes(b"manifest-base-ui-v1")
            .with_asset_bytes("ui/theme.ron", b"theme-tampered-bytes")
            .with_asset_bytes("textures/icons.png", b"icons-v1")
            .with_asset_bytes("ui/unregistered_debug.ron", b"extra-file"),
        // Missing asset + version drift + manifest hash mismatch
        ModLockfileObservedMod::new(mod_id("combat.rebalance"), ModSemVer::new(2, 4, 0))
            .with_load_order(0)
            .with_manifest_bytes(b"manifest-combat-tampered")
            .with_asset_bytes("config/damage.ron", b"damage-table-v2"),
        // world.weather is missing from profile; add an extra unregistered mod instead
        ModLockfileObservedMod::new(mod_id("sound.overhaul"), ModSemVer::new(0, 9, 0))
            .with_load_order(1)
            .with_asset_bytes("audio/bgm.ogg", b"ogg-bytes"),
    ];

    let input = ModLockfilePanelInput::new(&lockfile, &drifted_observed)
        .with_profile_name("drifted-dev")
        .with_manifests(&manifests)
        .with_declared_capabilities(mod_id("sound.overhaul"), [ModCapability::AssetsOverlay]);
    let snap = ModLockfilePanel::project(&input);

    assert_eq!(
        snap.verification_status,
        ModLockfileVerificationStatus::Failed
    );
    assert_eq!(
        snap.summary.launch_verdict,
        ModLockfileLaunchVerdict::BlockedTampered
    );
    assert!(!snap.summary.allow_launch);
    assert!(snap.summary.requires_relock);
    assert_eq!(snap.summary.health_status, "blocked_tampered");
    assert_eq!(snap.mods.len(), 4);

    let by_id: BTreeMap<ModId, _> = snap
        .mods
        .iter()
        .map(|entry| (entry.mod_id.clone(), entry))
        .collect();

    let base_ui = by_id.get(&mod_id("base.ui")).expect("base.ui");
    assert_eq!(
        base_ui.integrity_state,
        ModLockfileIntegrityState::DigestTampered
    );
    assert_eq!(base_ui.tampered_asset_count, 1);
    assert_eq!(base_ui.unregistered_asset_count, 1);
    assert!(base_ui.has_load_order_drift);

    let combat = by_id
        .get(&mod_id("combat.rebalance"))
        .expect("combat.rebalance");
    assert_eq!(
        combat.integrity_state,
        ModLockfileIntegrityState::DigestTampered
    );
    assert!(combat.has_manifest_mismatch);
    assert!(combat.has_version_drift);
    assert!(combat.has_load_order_drift);
    assert_eq!(combat.missing_asset_count, 1);

    let weather = by_id.get(&mod_id("world.weather")).expect("world.weather");
    assert_eq!(
        weather.integrity_state,
        ModLockfileIntegrityState::MissingFiles
    );
    assert!(weather.is_missing_from_profile);

    let sound = by_id
        .get(&mod_id("sound.overhaul"))
        .expect("sound.overhaul");
    assert_eq!(
        sound.integrity_state,
        ModLockfileIntegrityState::UnregisteredFiles
    );
    assert!(sound.is_extra_in_profile);

    assert_eq!(
        classify_drift_kind_severity(ModLockfileDriftKind::AssetTampered),
        ModLockfileSeverity::Critical
    );
    assert_eq!(
        classify_lockfile_violation_severity(
            unbound_engine_assets::ModLockfileViolationKind::LoadOrderDrift
        ),
        ModLockfileSeverity::Warning
    );
}

#[test]
fn filtering_and_sorting_cover_severity_drift_kind_mod_id_and_capabilities() {
    let (lockfile, _, manifests) = build_baseline_fixture();
    let drifted = vec![
        ModLockfileObservedMod::new(mod_id("base.ui"), ModSemVer::new(1, 0, 0))
            .with_load_order(0)
            .with_manifest_bytes(b"manifest-base-ui-v1")
            .with_asset_bytes("ui/theme.ron", b"theme-dark-v1")
            .with_asset_bytes("textures/icons.png", b"icons-v1"),
        ModLockfileObservedMod::new(mod_id("combat.rebalance"), ModSemVer::new(2, 4, 0))
            .with_load_order(2)
            .with_manifest_bytes(b"manifest-combat-v2")
            .with_asset_bytes("config/damage.ron", b"tampered-damage")
            .with_asset_bytes("scripts/combat.cha", b"fn hit() { 42 }"),
        ModLockfileObservedMod::new(mod_id("world.weather"), ModSemVer::new(1, 4, 0))
            .with_load_order(1)
            .with_manifest_bytes(b"manifest-weather-v1")
            .with_asset_bytes("config/weather.ron", b"rain=true")
            .with_asset_bytes("config/fog.ron", b"fog=1"),
    ];

    let mut panel = ModLockfilePanel::from_input(
        &ModLockfilePanelInput::new(&lockfile, &drifted).with_manifests(&manifests),
    );

    // Only drifted mods sorted by drift count descending
    let drifted_only = panel.filtered_snapshot(
        &ModLockfileFilter::new()
            .with_only_drifted_mods(true)
            .with_sort_order(ModLockfileSortOrder::DriftCountDescending),
    );
    assert_eq!(drifted_only.mods.len(), 2);
    assert_eq!(drifted_only.mods[0].mod_id, mod_id("combat.rebalance"));
    assert_eq!(drifted_only.mods[1].mod_id, mod_id("world.weather"));
    assert!(drifted_only.verify_self_digest());

    // Filter by drift kind = LoadOrderChanged sorted by ModIdAscending
    let order_only = panel.filtered_snapshot(
        &ModLockfileFilter::new()
            .with_drift_kind(ModLockfileDriftKind::LoadOrderChanged)
            .with_sort_order(ModLockfileSortOrder::ModIdAscending),
    );
    assert_eq!(order_only.mods.len(), 2);
    assert_eq!(order_only.mods[0].mod_id, mod_id("combat.rebalance"));
    assert_eq!(order_only.mods[1].mod_id, mod_id("world.weather"));
    assert!(
        order_only
            .drift_items
            .iter()
            .all(|d| d.kind == ModLockfileDriftKind::LoadOrderChanged)
    );

    // Filter by capability requiring ALL of (ConfigPatch, ScriptCha)
    let script_and_patch = panel.filtered_snapshot(
        &ModLockfileFilter::new()
            .with_capability(ModCapability::ConfigPatch)
            .with_capability(ModCapability::ScriptCha)
            .with_require_all_capabilities(true),
    );
    assert_eq!(script_and_patch.mods.len(), 1);
    assert_eq!(script_and_patch.mods[0].mod_id, mod_id("combat.rebalance"));

    // Filter by Mod ID prefix + stateful active_snapshot
    panel.set_filter(
        ModLockfileFilter::new()
            .with_mod_id_prefix("world.")
            .with_sort_order(ModLockfileSortOrder::SeverityDescending),
    );
    let active = panel.active_snapshot();
    assert_eq!(active.mods.len(), 1);
    assert_eq!(active.mods[0].mod_id, mod_id("world.weather"));
    assert_eq!(
        active.summary.launch_verdict,
        ModLockfileLaunchVerdict::RelockRequired
    );
}

#[test]
fn ron_and_json_roundtrip_into_buffer_reuse_and_input_order_determinism() {
    let (lockfile, observed_a, manifests_a) = build_baseline_fixture();
    let mut observed_b = observed_a.clone();
    observed_b.reverse();
    for obs in &mut observed_b {
        obs.assets.reverse();
    }
    let mut manifests_b = manifests_a.clone();
    manifests_b.reverse();

    let after_lockfile = build_mod_lockfile([
        ModLockfileModInput::new(mod_id("base.ui"), ModSemVer::new(1, 0, 0), 0)
            .with_manifest_bytes(b"manifest-base-ui-v1")
            .with_asset_bytes("ui/theme.ron", b"theme-dark-v1")
            .with_asset_bytes("textures/icons.png", b"icons-v1"),
        ModLockfileModInput::new(mod_id("combat.rebalance"), ModSemVer::new(2, 3, 1), 1)
            .with_manifest_bytes(b"manifest-combat-v2")
            .with_asset_bytes("config/damage.ron", b"damage-table-v2")
            .with_asset_bytes("scripts/combat.cha", b"fn hit() { 42 }"),
        ModLockfileModInput::new(mod_id("world.weather"), ModSemVer::new(1, 4, 0), 2)
            .with_manifest_bytes(b"manifest-weather-v1")
            .with_asset_bytes("config/weather.ron", b"rain=true"),
    ])
    .expect("after lockfile");
    let diff = diff_mod_lockfiles(&lockfile, &after_lockfile);

    let snap_a = ModLockfilePanel::project(
        &ModLockfilePanelInput::new(&lockfile, &observed_a)
            .with_profile_name("determinism")
            .with_profile_diff(&diff)
            .with_manifests(&manifests_a)
            .with_verify_options(ModLockfileVerifyOptions::default()),
    );
    let snap_b = ModLockfilePanel::project(
        &ModLockfilePanelInput::new(&lockfile, &observed_b)
            .with_profile_name("determinism")
            .with_profile_diff(&diff)
            .with_manifests(&manifests_b)
            .with_verify_options(ModLockfileVerifyOptions::default()),
    );

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);

    let ron_a = snap_a.to_canonical_ron().expect("ron_a");
    let mut ron_reused = String::from("stale-buffer-content-12345");
    snap_b
        .to_canonical_ron_into(&mut ron_reused)
        .expect("ron_into");
    assert_eq!(ron_a, ron_reused);
    assert_eq!(
        ModLockfilePanelSnapshot::from_ron_str(&ron_reused).expect("from_ron"),
        snap_a
    );

    let json_pretty_a = snap_a.to_canonical_json().expect("json_pretty_a");
    let mut json_pretty_reused = String::from("{\"stale\":true}");
    snap_b
        .to_canonical_json_into(&mut json_pretty_reused)
        .expect("json_pretty_into");
    assert_eq!(json_pretty_a, json_pretty_reused);
    assert_eq!(
        ModLockfilePanelSnapshot::from_json_str(&json_pretty_reused).expect("from_json_pretty"),
        snap_a
    );

    let json_compact_a = snap_a.to_deterministic_json(false).expect("json_compact_a");
    let mut json_compact_reused = String::from("garbage");
    snap_b
        .to_deterministic_json_into(&mut json_compact_reused, false)
        .expect("json_compact_into");
    assert_eq!(json_compact_a, json_compact_reused);
    assert_eq!(
        ModLockfilePanelSnapshot::from_json_str(&json_compact_reused).expect("from_json_compact"),
        snap_a
    );
}
