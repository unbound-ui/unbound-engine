use unbound_engine::assets::{
    AssetVariantEntry, AssetVariantKind, AssetVariantPolicy, BaseI18nCatalog,
    I18nAssetVariantCatalog, I18nMergeOptions, MOUNT_PRIORITY_BASE, ModI18nOverlay, ModId,
    MountLayerOrigin, MountLayerTier, blake3_hex, merge_mod_i18n_overlays,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::prelude::{
    NARRATIVE_BRIDGE_PARTICIPANT_NAME, NARRATIVE_BRIDGE_SCHEMA_VERSION, NarrativeAssetSlotRef,
    NarrativeChoiceSpec, NarrativeDiagnosticKind, NarrativeGraphSpec, NarrativeNodeSpec,
    NarrativeResolutionStatus, NarrativeRuntimeBridge, NarrativeRuntimeBridgeError,
    NarrativeRuntimePolicy, NarrativeRuntimeSnapshot, NarrativeSessionStatus,
};

fn base_origin() -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from("base"),
        tier: MountLayerTier::Base,
        priority: MOUNT_PRIORITY_BASE,
    }
}

fn mod_origin(id: &str, priority: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: id.to_owned(),
        tier: MountLayerTier::Mod(priority),
        priority,
    }
}

fn build_base_catalog() -> BaseI18nCatalog {
    let mut base = BaseI18nCatalog::new("en");
    // English baseline
    base.insert_entry("en", "npc.elder.name", "Elder Rowan");
    base.insert_entry("en", "npc.smith.name", "Blacksmith Kael");
    base.insert_entry("en", "dlg.intro.body", "The northern beacon has gone dark.");
    base.insert_entry("en", "dlg.forge.body", "Take this lantern before dusk.");
    base.insert_entry(
        "en",
        "dlg.secret.body",
        "Only the sworn know the hidden gate.",
    );
    base.insert_entry("en", "dlg.end.body", "Safe travels, ranger.");
    base.insert_entry("en", "dlg.choice.ask_smith", "Visit the blacksmith");
    base.insert_entry("en", "dlg.choice.secret_route", "Ask about the hidden gate");
    base.insert_entry("en", "dlg.choice.depart", "Depart immediately");

    // Simplified Chinese (zh-Hans) + regional zh-Hans-CN overrides
    base.insert_entry("zh-Hans", "npc.elder.name", "长老罗文");
    base.insert_entry("zh-Hans", "npc.smith.name", "铁匠凯尔");
    base.insert_entry("zh-Hans", "dlg.intro.body", "北方烽火台已经熄灭。");
    base.insert_entry("zh-Hans", "dlg.forge.body", "入夜前带上这盏提灯。");
    base.insert_entry("zh-Hans", "dlg.end.body", "一路平安，游侠。");
    base.insert_entry("zh-Hans", "dlg.choice.ask_smith", "前往铁匠铺");
    base.insert_entry("zh-Hans-CN", "dlg.choice.secret_route", "询问隐秘之门");
    base.insert_entry("zh-Hans-CN", "dlg.choice.depart", "立刻启程");
    // Deliberately omit zh-Hans/zh-Hans-CN for dlg.secret.body so it falls back to `en`.

    // Japanese partial coverage to test fallback chain
    base.insert_entry("ja", "npc.elder.name", "長老ローワン");
    base.insert_entry("ja", "dlg.intro.body", "北の狼煙が消えた。");
    base
}

fn build_variant_catalog(reverse_insert: bool) -> I18nAssetVariantCatalog {
    let entries = vec![
        AssetVariantEntry::new(
            "audio/dlg/intro_voice.ogg",
            AssetVariantKind::Audio,
            "en",
            "audio/en/intro_voice.ogg",
            base_origin(),
            blake3_hex(b"voice-en-intro"),
            4096,
        )
        .expect("en intro voice"),
        AssetVariantEntry::new(
            "audio/dlg/intro_voice.ogg",
            AssetVariantKind::Audio,
            "zh-Hans",
            "audio/zh-Hans/intro_voice.ogg",
            base_origin(),
            blake3_hex(b"voice-zh-hans-intro"),
            4096,
        )
        .expect("zh-Hans intro voice"),
        AssetVariantEntry::new(
            "subtitles/dlg/intro.srt",
            AssetVariantKind::Subtitle,
            "en",
            "subtitles/en/intro.srt",
            base_origin(),
            blake3_hex(b"sub-en-intro"),
            512,
        )
        .expect("en intro subtitle"),
        AssetVariantEntry::new(
            "subtitles/dlg/intro.srt",
            AssetVariantKind::Subtitle,
            "zh-Hans-CN",
            "subtitles/zh-Hans-CN/intro.srt",
            base_origin(),
            blake3_hex(b"sub-zh-cn-intro"),
            512,
        )
        .expect("zh-Hans-CN intro subtitle"),
        AssetVariantEntry::new(
            "textures/portraits/elder.png",
            AssetVariantKind::Texture,
            "en",
            "textures/en/elder.png",
            base_origin(),
            blake3_hex(b"portrait-en-elder"),
            2048,
        )
        .expect("en elder portrait"),
        AssetVariantEntry::new(
            "textures/portraits/elder.png",
            AssetVariantKind::Texture,
            "ja-JP",
            "textures/ja-JP/elder.png",
            mod_origin("jp_hd_pack", 200),
            blake3_hex(b"portrait-ja-jp-elder"),
            2048,
        )
        .expect("ja-JP elder portrait"),
    ];

    let mut builder = I18nAssetVariantCatalog::builder()
        .with_default_locale("en")
        .register_logical_asset("audio/dlg/intro_voice.ogg", AssetVariantKind::Audio)
        .register_logical_asset("subtitles/dlg/intro.srt", AssetVariantKind::Subtitle)
        .register_logical_asset("textures/portraits/elder.png", AssetVariantKind::Texture);

    if reverse_insert {
        for entry in entries.into_iter().rev() {
            builder = builder.add_variant(entry);
        }
    } else {
        for entry in entries {
            builder = builder.add_variant(entry);
        }
    }
    builder.build().expect("build variant catalog")
}

fn build_demo_graph(reverse_order: bool) -> NarrativeGraphSpec {
    let intro_slots = vec![
        NarrativeAssetSlotRef::new(
            "voice",
            "audio/dlg/intro_voice.ogg",
            AssetVariantKind::Audio,
        ),
        NarrativeAssetSlotRef::new(
            "subtitle",
            "subtitles/dlg/intro.srt",
            AssetVariantKind::Subtitle,
        ),
        NarrativeAssetSlotRef::new(
            "portrait",
            "textures/portraits/elder.png",
            AssetVariantKind::Texture,
        ),
    ];

    let intro = NarrativeNodeSpec::new("n_intro", "elder", "npc.elder.name", "dlg.intro.body")
        .with_enter_quest_tag("quest.beacon.started")
        .with_asset_slots(if reverse_order {
            intro_slots.into_iter().rev().collect()
        } else {
            intro_slots
        })
        .with_choice(
            NarrativeChoiceSpec::new(
                "go_forge",
                "dlg.choice.ask_smith",
                Some(String::from("n_forge")),
            )
            .grant_quest_tag("quest.beacon.met_smith"),
        )
        .with_choice(
            NarrativeChoiceSpec::new(
                "secret_gate",
                "dlg.choice.secret_route",
                Some(String::from("n_secret")),
            )
            .require_quest_tag("quest.sworn_oath"),
        );

    let forge = NarrativeNodeSpec::new("n_forge", "smith", "npc.smith.name", "dlg.forge.body")
        .with_enter_quest_tag("quest.beacon.has_lantern")
        .with_auto_next("n_end");

    let secret = NarrativeNodeSpec::new("n_secret", "elder", "npc.elder.name", "dlg.secret.body")
        .with_choice(
            NarrativeChoiceSpec::new("depart", "dlg.choice.depart", None)
                .clear_quest_tag("quest.beacon.started")
                .grant_quest_tag("quest.beacon.secret_cleared"),
        );

    let end = NarrativeNodeSpec::new("n_end", "elder", "npc.elder.name", "dlg.end.body")
        .with_choice(
            NarrativeChoiceSpec::new("depart", "dlg.choice.depart", None)
                .grant_quest_tag("quest.beacon.departed"),
        );

    let nodes = vec![intro, forge, secret, end];
    let graph = NarrativeGraphSpec::new("beacon_prologue", "n_intro");
    if reverse_order {
        graph.with_nodes(nodes.into_iter().rev())
    } else {
        graph.with_nodes(nodes)
    }
}

#[test]
fn dialogue_progression_branching_quest_tags_and_bounded_history() {
    let base = build_base_catalog();
    let catalog = build_variant_catalog(false);
    let policy = NarrativeRuntimePolicy::default().with_max_history_len(2);
    let mut bridge = NarrativeRuntimeBridge::from_catalogs(
        "zh-Hans-CN",
        &base,
        Vec::new(),
        &I18nMergeOptions::default(),
        catalog,
        policy,
    )
    .expect("construct narrative bridge");

    assert_eq!(bridge.session_status(), NarrativeSessionStatus::Idle);
    assert_eq!(bridge.active_locale(), "zh-Hans-CN");
    assert_eq!(
        bridge.fallback_chain(),
        &["zh-Hans-CN", "zh-Hans", "zh", "en"]
    );

    let proj = bridge
        .start_session(10, build_demo_graph(false))
        .expect("start session");
    assert_eq!(bridge.session_status(), NarrativeSessionStatus::Active);
    assert_eq!(bridge.current_node_id(), Some("n_intro"));
    assert_eq!(bridge.active_speaker_id(), Some("elder"));
    assert!(bridge.has_quest_tag("quest.beacon.started"));
    assert_eq!(proj.speaker_name.text, "长老罗文");
    assert_eq!(proj.body.text, "北方烽火台已经熄灭。");
    assert_eq!(proj.choices.len(), 2);
    assert!(proj.choices[0].available);
    assert!(!proj.choices[1].available);

    // Locked choice must be rejected without mutating progress.
    let err = bridge
        .select_choice(11, "secret_gate")
        .expect_err("locked choice must fail");
    assert_eq!(
        err,
        NarrativeRuntimeBridgeError::ChoiceLocked {
            node_id: String::from("n_intro"),
            choice_id: String::from("secret_gate"),
            missing_tags: vec![String::from("quest.sworn_oath")],
        }
    );
    assert_eq!(bridge.current_node_id(), Some("n_intro"));
    assert!(bridge.history().is_empty());

    // Branch to forge node.
    let forge_proj = bridge
        .select_choice(12, "go_forge")
        .expect("select go_forge")
        .expect("forge projection");
    assert_eq!(forge_proj.node_id, "n_forge");
    assert_eq!(bridge.active_speaker_id(), Some("smith"));
    assert_eq!(forge_proj.speaker_name.text, "铁匠凯尔");
    assert!(bridge.has_quest_tag("quest.beacon.met_smith"));
    assert!(bridge.has_quest_tag("quest.beacon.has_lantern"));
    assert_eq!(bridge.history().len(), 1);
    assert_eq!(bridge.history()[0].node_id, "n_intro");
    assert_eq!(
        bridge.history()[0].chosen_choice_id.as_deref(),
        Some("go_forge")
    );

    // Linear advance from forge to end.
    let end_proj = bridge
        .advance_linear(13)
        .expect("advance linear")
        .expect("end projection");
    assert_eq!(end_proj.node_id, "n_end");
    assert_eq!(bridge.history().len(), 2);
    assert_eq!(bridge.history()[1].node_id, "n_forge");
    assert_eq!(bridge.history()[1].chosen_choice_id, None);

    // Final choice completes session and evicts oldest history entry (max_history_len = 2).
    let after_end = bridge.select_choice(14, "depart").expect("select depart");
    assert!(after_end.is_none());
    assert_eq!(bridge.session_status(), NarrativeSessionStatus::Completed);
    assert!(bridge.has_quest_tag("quest.beacon.departed"));
    assert_eq!(bridge.history().len(), 2);
    assert_eq!(bridge.history()[0].sequence, 2);
    assert_eq!(bridge.history()[0].node_id, "n_forge");
    assert_eq!(bridge.history()[1].sequence, 3);
    assert_eq!(bridge.history()[1].node_id, "n_end");
    assert_eq!(
        bridge.history()[1].chosen_choice_id.as_deref(),
        Some("depart")
    );
}

#[test]
fn live_locale_switch_fallback_chain_and_hot_catalog_updates_preserve_progress() {
    let base = build_base_catalog();
    let catalog = build_variant_catalog(false);
    let mut bridge = NarrativeRuntimeBridge::from_catalogs(
        "zh-Hans-CN",
        &base,
        Vec::new(),
        &I18nMergeOptions::default(),
        catalog,
        NarrativeRuntimePolicy::default(),
    )
    .expect("construct bridge");

    bridge.set_quest_tag(1, "quest.sworn_oath");
    let proj_zh = bridge
        .start_session(2, build_demo_graph(false))
        .expect("start session");
    // Asset slots are sorted canonically by slot_name: portrait, subtitle, voice.
    assert_eq!(proj_zh.asset_variants.len(), 3);
    assert_eq!(proj_zh.asset_variants[0].slot_name, "portrait");
    assert_eq!(
        proj_zh.asset_variants[0].status,
        NarrativeResolutionStatus::Fallback
    );
    assert_eq!(
        proj_zh.asset_variants[0].matched_locale.as_deref(),
        Some("en")
    );
    assert_eq!(proj_zh.asset_variants[1].slot_name, "subtitle");
    assert_eq!(
        proj_zh.asset_variants[1].status,
        NarrativeResolutionStatus::Exact
    );
    assert_eq!(
        proj_zh.asset_variants[1].variant_path.as_deref(),
        Some("subtitles/zh-Hans-CN/intro.srt")
    );
    assert_eq!(proj_zh.asset_variants[2].slot_name, "voice");
    assert_eq!(
        proj_zh.asset_variants[2].status,
        NarrativeResolutionStatus::Fallback
    );
    assert_eq!(
        proj_zh.asset_variants[2].matched_locale.as_deref(),
        Some("zh-Hans")
    );

    // Invalid locale switch must fail atomically with zero fingerprint mutation.
    let before_bad_switch = bridge.state_digest_blake3();
    let invalid_err = bridge
        .switch_locale(3, "!!!bad-locale!!!")
        .expect_err("invalid locale must be rejected");
    assert!(matches!(
        invalid_err,
        NarrativeRuntimeBridgeError::InvalidLocale { .. }
    ));
    assert_eq!(bridge.active_locale(), "zh-Hans-CN");
    assert_eq!(bridge.state_digest_blake3(), before_bad_switch);

    // Switch live to ja-JP: speaker & body fall back to `ja`, portrait hits exact `ja-JP`.
    let proj_ja = bridge
        .switch_locale(4, "ja_jp")
        .expect("switch to ja-JP")
        .expect("active projection");
    assert_eq!(bridge.active_locale(), "ja-JP");
    assert_eq!(bridge.current_node_id(), Some("n_intro"));
    assert_eq!(proj_ja.speaker_name.text, "長老ローワン");
    assert_eq!(proj_ja.speaker_name.resolved_locale.as_deref(), Some("ja"));
    assert_eq!(
        proj_ja.speaker_name.status,
        NarrativeResolutionStatus::Fallback
    );
    assert_eq!(proj_ja.asset_variants[0].slot_name, "portrait");
    assert_eq!(
        proj_ja.asset_variants[0].status,
        NarrativeResolutionStatus::Exact
    );
    assert_eq!(
        proj_ja.asset_variants[0].variant_path.as_deref(),
        Some("textures/ja-JP/elder.png")
    );

    // Take secret branch (unlocked via quest.sworn_oath) and verify hot i18n overlay update.
    let secret_proj = bridge
        .select_choice(5, "secret_gate")
        .expect("enter secret node")
        .expect("secret projection");
    assert_eq!(secret_proj.node_id, "n_secret");
    assert_eq!(
        secret_proj.body.text,
        "Only the sworn know the hidden gate."
    );
    assert_eq!(secret_proj.body.resolved_locale.as_deref(), Some("en"));

    let mut ja_mod =
        ModI18nOverlay::new(ModId::parse("jp_story_patch").expect("valid mod id"), 100);
    ja_mod.insert_entry("ja-JP", "dlg.secret.body", "誓約者のみが隠し門を知る。");
    let updated_snapshot = merge_mod_i18n_overlays(&base, &[ja_mod], &I18nMergeOptions::default())
        .expect("merge jp mod");
    let refreshed = bridge
        .update_i18n_snapshot(6, updated_snapshot)
        .expect("hot update i18n snapshot")
        .expect("active projection");
    assert_eq!(bridge.current_node_id(), Some("n_secret"));
    assert_eq!(bridge.history().len(), 1);
    assert_eq!(refreshed.body.text, "誓約者のみが隠し門を知る。");
    assert_eq!(refreshed.body.status, NarrativeResolutionStatus::Exact);
}

#[test]
fn missing_keys_missing_variants_and_kind_mismatch_diagnostics() {
    let mut base = BaseI18nCatalog::new("en");
    base.insert_entry("en", "npc.guide.name", "Guide");
    // Omit `dlg.missing.body` and `dlg.choice.missing` on purpose.

    let catalog = I18nAssetVariantCatalog::builder()
        .with_default_locale("en")
        .register_logical_asset("audio/dlg/guide.ogg", AssetVariantKind::Audio)
        .add_variant(
            AssetVariantEntry::new(
                "audio/dlg/guide.ogg",
                AssetVariantKind::Audio,
                "en",
                "audio/en/guide.ogg",
                base_origin(),
                blake3_hex(b"guide-en-audio"),
                128,
            )
            .expect("guide audio"),
        )
        .add_variant(
            AssetVariantEntry::new(
                "audio/dlg/guide.ogg",
                AssetVariantKind::Audio,
                "fr-FR",
                "audio/fr-FR/guide.ogg",
                base_origin(),
                blake3_hex(b"guide-fr-audio"),
                128,
            )
            .expect("guide fr audio"),
        )
        .build()
        .expect("catalog");

    let policy = NarrativeRuntimePolicy::default()
        .with_variant_policy(AssetVariantPolicy::RequireExactLocale)
        .with_missing_text_marker("[UNTRANSLATED]");
    let mut bridge = NarrativeRuntimeBridge::from_catalogs(
        "fr-FR",
        &base,
        Vec::new(),
        &I18nMergeOptions::default(),
        catalog,
        policy,
    )
    .expect("construct bridge");

    let graph = NarrativeGraphSpec::new("diag_arc", "n_diag").with_node(
        NarrativeNodeSpec::new("n_diag", "guide", "npc.guide.name", "dlg.missing.body")
            // Expected Subtitle, but catalog registered Audio -> KindMismatch!
            .with_asset_slot(NarrativeAssetSlotRef::new(
                "bad_slot",
                "audio/dlg/guide.ogg",
                AssetVariantKind::Subtitle,
            ))
            // Completely unregistered asset -> MissingAssetVariant!
            .with_asset_slot(NarrativeAssetSlotRef::new(
                "ghost_voice",
                "audio/dlg/nonexistent.ogg",
                AssetVariantKind::Audio,
            ))
            .with_choice(NarrativeChoiceSpec::new(
                "c_missing",
                "dlg.choice.missing",
                None,
            )),
    );

    let proj = bridge.start_session(20, graph).expect("start diag session");
    assert_eq!(
        proj.speaker_name.status,
        NarrativeResolutionStatus::Fallback
    );
    assert_eq!(proj.body.status, NarrativeResolutionStatus::Missing);
    assert_eq!(proj.body.text, "[UNTRANSLATED]:dlg.missing.body");
    assert_eq!(
        proj.choices[0].label.status,
        NarrativeResolutionStatus::Missing
    );
    assert_eq!(
        proj.choices[0].label.text,
        "[UNTRANSLATED]:dlg.choice.missing"
    );

    assert_eq!(proj.asset_variants[0].slot_name, "bad_slot");
    assert_eq!(
        proj.asset_variants[0].status,
        NarrativeResolutionStatus::Exact
    );
    assert_eq!(proj.asset_variants[1].slot_name, "ghost_voice");
    assert_eq!(
        proj.asset_variants[1].status,
        NarrativeResolutionStatus::Missing
    );

    let stats = bridge.diagnostic_stats();
    assert_eq!(stats.fallback_text_keys, 1);
    assert_eq!(stats.missing_text_keys, 2);
    assert_eq!(stats.kind_mismatch_variants, 1);
    assert_eq!(stats.missing_asset_variants, 1);

    let kinds: Vec<NarrativeDiagnosticKind> = bridge.diagnostics().iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&NarrativeDiagnosticKind::FallbackTextKey));
    assert!(kinds.contains(&NarrativeDiagnosticKind::MissingTextKey));
    assert!(kinds.contains(&NarrativeDiagnosticKind::AssetVariantKindMismatch));
    assert!(kinds.contains(&NarrativeDiagnosticKind::MissingAssetVariant));
}

#[test]
fn pie_enter_exit_and_participant_trait_zero_residue_rollback() {
    let base = build_base_catalog();
    let catalog = build_variant_catalog(false);
    let mut bridge = NarrativeRuntimeBridge::from_catalogs(
        "zh-Hans-CN",
        &base,
        Vec::new(),
        &I18nMergeOptions::default(),
        catalog,
        NarrativeRuntimePolicy::default(),
    )
    .expect("construct bridge");

    assert_eq!(bridge.participant_name(), NARRATIVE_BRIDGE_PARTICIPANT_NAME);
    assert_eq!(
        bridge.exit_pie_session(),
        Err(NarrativeRuntimeBridgeError::PieSessionNotActive)
    );

    let _ = bridge
        .start_session(1, build_demo_graph(false))
        .expect("start session");
    let pre_pie_snapshot = bridge.export_snapshot();
    let pre_pie_digest = bridge.enter_pie_session().expect("enter PIE");
    assert!(bridge.is_in_pie_session());
    assert_eq!(bridge.state_hash(), pre_pie_digest);
    assert_eq!(
        bridge.enter_pie_session(),
        Err(NarrativeRuntimeBridgeError::PieSessionAlreadyActive)
    );

    // Heavily mutate state inside PIE: switch locale, add quest tag, advance, complete.
    let _ = bridge.switch_locale(2, "en").expect("switch in PIE");
    bridge.set_quest_tag(3, "quest.pie_temp_tag");
    let _ = bridge.select_choice(4, "go_forge").expect("choose in PIE");
    let _ = bridge.advance_linear(5).expect("advance in PIE");
    let _ = bridge.select_choice(6, "depart").expect("complete in PIE");
    assert_eq!(bridge.session_status(), NarrativeSessionStatus::Completed);
    assert_ne!(bridge.state_digest_blake3(), pre_pie_digest);

    // Explicit exit restores zero-residue pre-PIE state & fingerprint.
    let restored = bridge.exit_pie_session().expect("exit PIE");
    assert!(!bridge.is_in_pie_session());
    assert_eq!(restored, pre_pie_digest);
    assert_eq!(bridge.export_snapshot(), pre_pie_snapshot);

    // Also test PieParticipant trait lifecycle: capture -> mutate -> reset (keeps snapshot) -> mutate -> restore.
    bridge.capture_pie_snapshot();
    assert!(bridge.is_in_pie_session());
    let in_pie_initial_snapshot = bridge.export_snapshot();
    let _ = bridge.switch_locale(7, "en").expect("switch in PIE trait");
    bridge.set_quest_tag(8, "quest.pie_trait_temp");
    bridge.end_session();
    assert_eq!(bridge.session_status(), NarrativeSessionStatus::Completed);
    assert_ne!(bridge.state_hash(), pre_pie_digest);

    bridge.reset_pie_state();
    assert!(bridge.is_in_pie_session());
    assert_eq!(bridge.session_status(), NarrativeSessionStatus::Active);
    assert_eq!(bridge.state_hash(), pre_pie_digest);
    assert_eq!(bridge.export_snapshot(), in_pie_initial_snapshot);

    bridge.set_quest_tag(9, "quest.pie_trait_temp_2");
    assert_ne!(bridge.state_hash(), pre_pie_digest);

    bridge.restore_pie_snapshot();
    assert!(!bridge.is_in_pie_session());
    assert_eq!(bridge.state_hash(), pre_pie_digest);
    assert_eq!(bridge.export_snapshot(), pre_pie_snapshot);
}

#[test]
fn cross_input_order_determinism_and_canonical_ron_json_roundtrip() {
    let base = build_base_catalog();

    let mut mod_a = ModI18nOverlay::new(ModId::parse("mod_alpha").expect("valid mod id"), 10);
    mod_a.insert_entry("zh-Hans-CN", "dlg.intro.body", "烽火台已灭（Alpha）。");
    let mut mod_b = ModI18nOverlay::new(ModId::parse("mod_beta").expect("valid mod id"), 20);
    mod_b.insert_entry("zh-Hans-CN", "dlg.intro.body", "烽火台已灭（Beta）。");

    let mut bridge_forward = NarrativeRuntimeBridge::from_catalogs(
        "zh-Hans-CN",
        &base,
        vec![mod_a.clone(), mod_b.clone()],
        &I18nMergeOptions::default(),
        build_variant_catalog(false),
        NarrativeRuntimePolicy::default(),
    )
    .expect("forward bridge");

    let mut bridge_reversed = NarrativeRuntimeBridge::from_catalogs(
        "zh_hans_cn",
        &base,
        vec![mod_b, mod_a],
        &I18nMergeOptions::default(),
        build_variant_catalog(true),
        NarrativeRuntimePolicy::default(),
    )
    .expect("reversed bridge");

    let proj_fwd = bridge_forward
        .start_session(100, build_demo_graph(false))
        .expect("start forward");
    let proj_rev = bridge_reversed
        .start_session(100, build_demo_graph(true))
        .expect("start reversed");

    assert_eq!(proj_fwd, proj_rev);
    assert_eq!(proj_fwd.body.text, "烽火台已灭（Beta）。");
    assert_eq!(
        bridge_forward.state_digest_blake3(),
        bridge_reversed.state_digest_blake3()
    );

    let _ = bridge_forward
        .select_choice(101, "go_forge")
        .expect("forward choose");
    let _ = bridge_reversed
        .select_choice(101, "go_forge")
        .expect("reversed choose");

    let snap_fwd = bridge_forward.export_snapshot();
    let snap_rev = bridge_reversed.export_snapshot();
    assert_eq!(snap_fwd.schema_version, NARRATIVE_BRIDGE_SCHEMA_VERSION);
    assert_eq!(snap_fwd, snap_rev);

    // Canonical LF JSON & RON roundtrip (both pretty and compact) + `*_into` byte-for-byte identity.
    for pretty in [false, true] {
        let json_alloc = bridge_forward.export_canonical_json(pretty);
        let mut json_buf = String::from("DIRTY_PREFILL_CONTENT\r\n");
        bridge_forward.export_canonical_json_into(&mut json_buf, pretty);
        assert_eq!(json_buf.as_bytes(), json_alloc.as_bytes());
        assert!(!json_alloc.contains('\r'));
        assert!(json_alloc.ends_with('\n'));
        assert_eq!(bridge_reversed.export_canonical_json(pretty), json_alloc);
        let decoded_json =
            NarrativeRuntimeSnapshot::from_canonical_json(&json_alloc).expect("parse json");
        assert_eq!(decoded_json, snap_fwd);

        let ron_alloc = bridge_forward.export_canonical_ron(pretty);
        let mut ron_buf = String::from("DIRTY_RON_BUFFER\r\n");
        bridge_forward.export_canonical_ron_into(&mut ron_buf, pretty);
        assert_eq!(ron_buf.as_bytes(), ron_alloc.as_bytes());
        assert!(!ron_alloc.contains('\r'));
        assert!(ron_alloc.ends_with('\n'));
        assert_eq!(bridge_reversed.export_canonical_ron(pretty), ron_alloc);
        let decoded_ron =
            NarrativeRuntimeSnapshot::from_canonical_ron(&ron_alloc).expect("parse ron");
        assert_eq!(decoded_ron, snap_fwd);
    }
}
