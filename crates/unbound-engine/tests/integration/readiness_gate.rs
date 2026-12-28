use std::collections::{BTreeMap, BTreeSet};

use unbound_engine::assets::{
    AssetVariantEntry, AssetVariantKind, BaseI18nCatalog, I18nAssetVariantCatalog,
    MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MemoryMount, ModCapability, ModDependency,
    ModI18nOverlay, ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder, ModManifest,
    ModOverlaySnapshot, ModResolveInput, ModSemVer, MountLayerOrigin, MountLayerTier,
    VirtualMountStack, audit_mod_overlay_stack, blake3_hex, sha256_hex,
};
use unbound_engine::core::Blake3Hasher;
use unbound_engine::prelude::{
    ModRuntimeBootstrapSpec, ModRuntimeEntryInput, NarrativeAssetSlotRef, NarrativeChoiceSpec,
    NarrativeGraphSpec, NarrativeNodeSpec, NarrativeSessionStatus, READINESS_GATE_SCHEMA_VERSION,
    ReadinessGateRunner, ReadinessLocaleSwitchStep, ReadinessModExpectation,
    ReadinessNarrativeAction, ReadinessNarrativeExpectation, ReadinessScenario, ReadinessStage,
    ReadinessStageStatus, ReadinessVerdict, ReadinessViolationCode,
};

fn base_origin() -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from("base"),
        tier: MountLayerTier::Base,
        priority: MOUNT_PRIORITY_BASE,
    }
}

fn make_manifest(id: &str, version: (u32, u32, u32), deps: Vec<(&str, &str)>) -> ModManifest {
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: format!("Mod {id}"),
        version: ModSemVer::new(version.0, version.1, version.2),
        engine_compat: ">=0.1.0".to_owned(),
        game_compat: None,
        capabilities: [ModCapability::AssetsOverlay, ModCapability::ConfigPatch]
            .into_iter()
            .collect(),
        dependencies: deps
            .into_iter()
            .map(|(dep_id, req)| {
                (
                    ModId::parse(dep_id).expect("valid dep id"),
                    ModDependency {
                        version_req: req.to_owned(),
                        optional: false,
                        order: ModLoadOrder::LoadAfter,
                    },
                )
            })
            .collect(),
        conflicts: BTreeSet::new(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

fn build_overlay_snapshot() -> (ModOverlaySnapshot, [u8; 32]) {
    let mut stack = VirtualMountStack::new();

    let mut base = MemoryMount::new();
    base.insert("data/world.ron", b"base_world_v1".to_vec())
        .expect("insert base world");
    stack
        .mount_memory_tier("base", MountLayerTier::Base, base)
        .expect("mount base");

    let mut core_mod = MemoryMount::new();
    core_mod
        .insert("data/world.ron", b"core_mod_world_v1".to_vec())
        .expect("insert core mod world");
    stack
        .mount_memory_tier("mod:core_lib", MountLayerTier::Mod(100), core_mod)
        .expect("mount core mod");

    let mut story_mod = MemoryMount::new();
    story_mod
        .insert("data/dialogue.ron", b"story_mod_dialogue_v1".to_vec())
        .expect("insert story mod dialogue");
    stack
        .mount_memory_tier("mod:story_pack", MountLayerTier::Mod(200), story_mod)
        .expect("mount story mod");

    let snapshot = audit_mod_overlay_stack(&stack, &[]).expect("audit overlay stack");
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"readiness-gate-vfs-snapshot");
    hasher.write_bytes(b"core_mod_world_v1");
    hasher.write_bytes(b"story_mod_dialogue_v1");
    (snapshot, hasher.finalize())
}

fn build_base_i18n_catalog() -> BaseI18nCatalog {
    let mut base = BaseI18nCatalog::new("en");
    base.insert_entry("en", "npc.elder.name", "Elder Rowan");
    base.insert_entry("en", "npc.smith.name", "Blacksmith Kael");
    base.insert_entry("en", "dlg.intro.body", "The northern beacon has gone dark.");
    base.insert_entry("en", "dlg.forge.body", "Take this lantern before dusk.");
    base.insert_entry("en", "dlg.choice.visit_smith", "Visit the blacksmith");
    base.insert_entry("en", "ui.banner.title", "Base Beacon");

    base.insert_entry("zh-Hans", "npc.elder.name", "长老罗文");
    base.insert_entry("zh-Hans", "npc.smith.name", "铁匠凯尔");
    base.insert_entry("zh-Hans", "dlg.intro.body", "北方烽火台已经熄灭。");
    base.insert_entry("zh-Hans", "dlg.forge.body", "入夜前带上这盏提灯。");
    base.insert_entry("zh-Hans", "dlg.choice.visit_smith", "前往铁匠铺");
    base.insert_entry("zh-Hans", "ui.banner.title", "基础烽火");

    base.insert_entry("ja", "npc.elder.name", "長老ローワン");
    base.insert_entry("ja", "npc.smith.name", "鍛冶屋カエル");
    base.insert_entry(
        "ja",
        "dlg.forge.body",
        "夕暮れ前にこのランタンを持っていけ。",
    );
    base
}

fn build_variant_catalog() -> I18nAssetVariantCatalog {
    I18nAssetVariantCatalog::builder()
        .with_default_locale("en")
        .add_variants([
            AssetVariantEntry::new(
                "audio/dlg/forge_voice.ogg",
                AssetVariantKind::Audio,
                "en",
                "audio/en/forge_voice.ogg",
                base_origin(),
                blake3_hex(b"voice-en-forge"),
                4096,
            )
            .expect("en forge voice"),
            AssetVariantEntry::new(
                "audio/dlg/forge_voice.ogg",
                AssetVariantKind::Audio,
                "zh-Hans",
                "audio/zh-Hans/forge_voice.ogg",
                base_origin(),
                blake3_hex(b"voice-zh-hans-forge"),
                4096,
            )
            .expect("zh-Hans forge voice"),
            AssetVariantEntry::new(
                "audio/dlg/forge_voice.ogg",
                AssetVariantKind::Audio,
                "ja",
                "audio/ja/forge_voice.ogg",
                base_origin(),
                blake3_hex(b"voice-ja-forge"),
                4096,
            )
            .expect("ja forge voice"),
        ])
        .build()
        .expect("build variant catalog")
}

fn build_narrative_graph() -> NarrativeGraphSpec {
    let intro = NarrativeNodeSpec::new("node_intro", "elder", "npc.elder.name", "dlg.intro.body")
        .with_enter_quest_tag("quest.beacon.started")
        .with_choice(
            NarrativeChoiceSpec::new(
                "choice_forge",
                "dlg.choice.visit_smith",
                Some(String::from("node_forge")),
            )
            .grant_quest_tag("quest.forge.unlocked"),
        );

    let forge = NarrativeNodeSpec::new("node_forge", "smith", "npc.smith.name", "dlg.forge.body")
        .with_enter_quest_tag("quest.lantern.offered")
        .with_asset_slot(NarrativeAssetSlotRef::new(
            "voice",
            "audio/dlg/forge_voice.ogg",
            AssetVariantKind::Audio,
        ));

    NarrativeGraphSpec::new("beacon_prologue", "node_intro")
        .with_node(intro)
        .with_node(forge)
}

fn build_valid_bootstrap_spec() -> ModRuntimeBootstrapSpec {
    let (overlay_snapshot, vfs_digest) = build_overlay_snapshot();
    let base_i18n = build_base_i18n_catalog();

    let core_manifest = make_manifest("core_lib", (1, 0, 0), vec![]);
    let story_manifest = make_manifest("story_pack", (1, 2, 0), vec![("core_lib", ">=1.0.0")]);

    let mut story_overlay = ModI18nOverlay::new(ModId::parse("story_pack").expect("mod id"), 200);
    story_overlay.insert_entry("en", "ui.banner.title", "Story Pack Beacon");
    story_overlay.insert_entry("zh-Hans-CN", "ui.banner.title", "剧情扩展包烽火");

    let core_entry = ModRuntimeEntryInput::new(
        ModResolveInput::from_manifest(core_manifest).with_priority(100),
        sha256_hex(b"core_lib-manifest"),
    )
    .with_mount_id("mod:core_lib");

    let story_entry = ModRuntimeEntryInput::new(
        ModResolveInput::from_manifest(story_manifest).with_priority(200),
        sha256_hex(b"story_pack-manifest"),
    )
    .with_mount_id("mod:story_pack")
    .with_i18n_overlay(story_overlay);

    ModRuntimeBootstrapSpec::new(vfs_digest, overlay_snapshot, base_i18n)
        .with_mods(vec![core_entry, story_entry])
}

fn build_valid_scenario() -> ReadinessScenario {
    ReadinessScenario::new(
        "e4-mod-i18n-narrative-pie-gate",
        "en",
        build_valid_bootstrap_spec(),
        build_narrative_graph(),
    )
    .with_rng_seed(0xE400_0700)
    .with_baseline_tick(0)
    .with_variant_catalog(build_variant_catalog())
    .with_narrative_start_tick(1)
    .with_narrative_action(ReadinessNarrativeAction::select_choice(2, "choice_forge"))
    .with_mod_expectation(
        ReadinessModExpectation::default()
            .with_active_mods(["core_lib", "story_pack"])
            .expect_i18n_value("ui.banner.title", "Story Pack Beacon"),
    )
    .with_narrative_expectation(
        ReadinessNarrativeExpectation::default()
            .with_node_id("node_forge")
            .with_session_status(NarrativeSessionStatus::Active)
            .require_quest_tag("quest.beacon.started")
            .require_quest_tag("quest.forge.unlocked")
            .require_quest_tag("quest.lantern.offered")
            .forbid_quest_tag("quest.invalid.tag"),
    )
    .with_locale_switch(
        ReadinessLocaleSwitchStep::new(3, "zh-Hans-CN")
            .expect_i18n_value("ui.banner.title", "剧情扩展包烽火")
            .expect_narrative_speaker("铁匠凯尔")
            .expect_narrative_body("入夜前带上这盏提灯。")
            .expect_variant_path("voice", "audio/zh-Hans/forge_voice.ogg"),
    )
    .with_locale_switch(
        ReadinessLocaleSwitchStep::new(4, "ja")
            .expect_narrative_speaker("鍛冶屋カエル")
            .expect_narrative_body("夕暮れ前にこのランタンを持っていけ。")
            .expect_variant_path("voice", "audio/ja/forge_voice.ogg"),
    )
    .with_locale_switch(
        ReadinessLocaleSwitchStep::new(5, "en")
            .expect_i18n_value("ui.banner.title", "Story Pack Beacon")
            .expect_narrative_speaker("Blacksmith Kael")
            .expect_narrative_body("Take this lantern before dusk.")
            .expect_variant_path("voice", "audio/en/forge_voice.ogg"),
    )
}

#[test]
fn readiness_gate_end_to_end_passes_with_dual_run_determinism_and_exports() {
    let scenario = build_valid_scenario();
    let report = scenario
        .verify()
        .expect("end-to-end readiness scenario must pass");

    assert_eq!(report.schema_version, READINESS_GATE_SCHEMA_VERSION);
    assert_eq!(report.verdict, ReadinessVerdict::Passed);
    assert!(report.is_passed());
    assert!(report.dual_run_verified);
    assert!(report.dual_run_bit_exact);
    assert!(report.violations.is_empty());
    assert!(report.verify_report_digest());
    assert_eq!(report.active_mods, vec!["core_lib", "story_pack"]);

    assert_eq!(report.stages.len(), 5);
    let expected_order = [
        ReadinessStage::ModStackLoad,
        ReadinessStage::NarrativeAdvance,
        ReadinessStage::LocaleHotSwitch,
        ReadinessStage::PieRollbackZeroLeak,
        ReadinessStage::DualRunConsistency,
    ];
    for (record, expected_stage) in report.stages.iter().zip(expected_order) {
        assert_eq!(record.stage, expected_stage);
        assert_eq!(record.status, ReadinessStageStatus::Passed);
        assert_eq!(record.stage_digest_hex.len(), 64);
    }

    for domain in [
        "mod_stack",
        "i18n_runtime",
        "narrative_runtime",
        "pie_engine",
        "pie_time_machine",
    ] {
        let hex = report
            .subsystem_fingerprints_hex
            .get(domain)
            .expect("subsystem fingerprint must exist");
        assert_eq!(hex.len(), 64);
    }

    assert_eq!(report.locale_switches.len(), 3);
    assert!(
        report
            .locale_switches
            .iter()
            .all(|sw| sw.committed && sw.narrative_synced)
    );

    assert!(report.pie_participant_checks.len() >= 14);
    assert!(report.pie_participant_checks.values().all(|r| !r.leaked));
    assert!(
        report
            .pie_participant_checks
            .values()
            .any(|r| r.mutated_during_pie)
    );

    let json_pretty = report.to_canonical_json(true);
    let json_compact = report.to_canonical_json(false);
    let parsed: serde_json::Value =
        serde_json::from_str(&json_pretty).expect("canonical JSON must be valid");
    assert_eq!(parsed["schema_version"], READINESS_GATE_SCHEMA_VERSION);
    assert_eq!(parsed["verdict"], "passed");
    assert_eq!(parsed["passed"], true);
    assert_eq!(parsed["dual_run_bit_exact"], true);
    assert_eq!(parsed["report_digest_hex"], report.report_digest_hex);

    let report_second = ReadinessGateRunner::execute(&scenario);
    assert_eq!(
        report.aggregate_digest_blake3,
        report_second.aggregate_digest_blake3
    );
    assert_eq!(
        report.report_digest_blake3,
        report_second.report_digest_blake3
    );
    assert_eq!(json_pretty, report_second.to_canonical_json(true));
    assert_eq!(json_compact, report_second.to_canonical_json(false));

    let markdown = report.to_markdown();
    assert!(!markdown.contains('\r'));
    assert!(markdown.contains("# Product Readiness Gate Report: `e4-mod-i18n-narrative-pie-gate`"));
    assert!(markdown.contains("## Stages"));
    assert!(markdown.contains("## Subsystem BLAKE3 Fingerprints"));
    assert!(markdown.contains("## Locale Hot-Switches"));
    assert!(markdown.contains("## PIE Rollback Zero-Leak Checks"));
    assert!(markdown.contains("## Violations (0)"));
    assert_eq!(markdown, report_second.to_markdown());
}

#[test]
fn readiness_gate_reports_structured_violation_on_mod_bootstrap_failure_without_panic() {
    let (overlay_snapshot, vfs_digest) = build_overlay_snapshot();
    let broken_manifest = make_manifest("orphan_mod", (1, 0, 0), vec![("missing_dep", ">=1.0.0")]);
    let entry = ModRuntimeEntryInput::new(
        ModResolveInput::from_manifest(broken_manifest).with_priority(100),
        sha256_hex(b"orphan-manifest"),
    );
    let bootstrap =
        ModRuntimeBootstrapSpec::new(vfs_digest, overlay_snapshot, build_base_i18n_catalog())
            .with_mods(vec![entry]);

    let scenario =
        ReadinessScenario::new("broken-mod-stack", "en", bootstrap, build_narrative_graph());

    let err = scenario
        .verify()
        .expect_err("broken mod stack must fail readiness gate");
    let report = err.report();
    assert_eq!(report.verdict, ReadinessVerdict::Failed);
    assert!(report.verify_report_digest());
    assert!(report.violations.iter().any(|v| {
        v.stage == ReadinessStage::ModStackLoad
            && v.code == ReadinessViolationCode::ModStackBootstrapFailed
    }));
    let parsed: serde_json::Value =
        serde_json::from_str(&report.to_canonical_json(false)).expect("failed report valid JSON");
    assert_eq!(parsed["verdict"], "failed");
    assert_eq!(parsed["passed"], false);
}

#[test]
fn readiness_gate_reports_structured_violation_on_narrative_and_locale_failures() {
    let scenario = build_valid_scenario()
        .with_narrative_action(ReadinessNarrativeAction::select_choice(
            3,
            "nonexistent_choice",
        ))
        .with_locale_switch(
            ReadinessLocaleSwitchStep::new(6, "fr-FR").with_require_exact_pack(true),
        );

    let report = scenario.execute();
    assert_eq!(report.verdict, ReadinessVerdict::Failed);
    assert!(report.dual_run_bit_exact);
    assert!(report.violations.iter().any(|v| {
        v.stage == ReadinessStage::NarrativeAdvance
            && v.code == ReadinessViolationCode::NarrativeSessionFailed
    }));
    assert!(report.violations.iter().any(|v| {
        v.stage == ReadinessStage::LocaleHotSwitch
            && v.code == ReadinessViolationCode::LocaleSwitchRolledBack
    }));
    assert!(report.pie_participant_checks.values().all(|r| !r.leaked));
}

#[test]
fn readiness_gate_reports_invalid_scenario_and_dual_run_divergence() {
    let invalid = ReadinessScenario::new(
        "   ",
        "",
        build_valid_bootstrap_spec(),
        build_narrative_graph(),
    );
    let invalid_report = invalid.execute();
    assert_eq!(invalid_report.verdict, ReadinessVerdict::Failed);
    assert!(
        invalid_report
            .violations
            .iter()
            .filter(|v| v.code == ReadinessViolationCode::InvalidScenario)
            .count()
            >= 2
    );

    let valid_report = build_valid_scenario().execute();
    let run_a = unbound_engine::ReadinessRunSnapshot {
        stages: valid_report.stages.clone(),
        subsystem_fingerprints: valid_report.subsystem_fingerprints.clone(),
        subsystem_fingerprints_hex: valid_report.subsystem_fingerprints_hex.clone(),
        pie_participant_checks: valid_report.pie_participant_checks.clone(),
        locale_switches: valid_report.locale_switches.clone(),
        active_mods: valid_report.active_mods.clone(),
        aggregate_digest_blake3: valid_report.aggregate_digest_blake3,
        aggregate_digest_hex: valid_report.aggregate_digest_hex.clone(),
        violations: Vec::new(),
    };
    let mut run_b = run_a.clone();
    run_b.aggregate_digest_blake3[0] ^= 0xFF;
    run_b.aggregate_digest_hex = unbound_engine::core::hash_to_hex(&run_b.aggregate_digest_blake3);
    if let Some(mod_digest) = run_b.subsystem_fingerprints.get_mut("mod_stack") {
        mod_digest[31] ^= 0x01;
    }

    let diffs = ReadinessGateRunner::compare_runs(&run_a, &run_b);
    assert!(diffs.len() >= 2);
    assert!(
        diffs
            .iter()
            .all(|v| v.code == ReadinessViolationCode::DualRunDeterminismDivergence)
    );
}
