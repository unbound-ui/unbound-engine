use unbound_engine_assets::{
    AssetKind, AssetResidencyEntry, BudgetScope, EvictionPlan, EvictionReason,
    ResidencyBudgetConfig, ResidencyBudgetGovernor, ResidencyError, ResidencyPriority,
};
use unbound_engine_core::PieParticipant;

fn build_standard_scenario() -> ResidencyBudgetGovernor {
    let config = ResidencyBudgetConfig::new(1_000)
        .with_kind_limit(AssetKind::Texture, 600)
        .with_kind_limit(AssetKind::Audio, 500);
    let mut governor = ResidencyBudgetGovernor::new(config);
    governor.set_logical_tick(100);

    let entries = [
        AssetResidencyEntry::new(
            "textures/z_bg.png",
            AssetKind::Texture,
            300,
            10,
            ResidencyPriority::Low,
            false,
        ),
        AssetResidencyEntry::new(
            "textures/a_bg.png",
            AssetKind::Texture,
            300,
            10,
            ResidencyPriority::Low,
            false,
        ),
        AssetResidencyEntry::new(
            "textures/m_mid.png",
            AssetKind::Texture,
            250,
            5,
            ResidencyPriority::Normal,
            false,
        ),
        AssetResidencyEntry::new(
            "audio/ui_click.wav",
            AssetKind::Audio,
            200,
            8,
            ResidencyPriority::Low,
            false,
        ),
        AssetResidencyEntry::new(
            "audio/boss_theme.ogg",
            AssetKind::Audio,
            200,
            2,
            ResidencyPriority::Normal,
            false,
        ),
        AssetResidencyEntry::new(
            "meshes/hero.glb",
            AssetKind::Gltf,
            350,
            1,
            ResidencyPriority::Critical,
            true,
        ),
    ];

    for entry in entries {
        governor.register(entry).expect("register scenario entry");
    }
    governor
}

#[test]
fn deterministic_eviction_order_respects_kind_limit_priority_lru_and_lexicographical_tie_break() {
    let mut governor = build_standard_scenario();
    assert!(!governor.is_within_budget());

    let plan = governor
        .plan_eviction()
        .expect("eviction plan must succeed");
    assert_eq!(
        plan.evicted_keys(),
        vec![
            "textures/a_bg.png",
            "audio/ui_click.wav",
            "textures/z_bg.png"
        ]
    );
    assert_eq!(
        plan.candidates[0].reason,
        EvictionReason::KindBudgetExceeded(AssetKind::Texture)
    );
    assert_eq!(
        plan.candidates[1].reason,
        EvictionReason::GlobalBudgetExceeded
    );
    assert_eq!(
        plan.candidates[2].reason,
        EvictionReason::GlobalBudgetExceeded
    );
    assert_eq!(plan.reclaimed_bytes, 800);
    assert_eq!(plan.remaining_total_bytes, 800);

    let applied = governor.enforce_budget().expect("enforce budget");
    assert_eq!(applied, plan);
    assert!(governor.is_within_budget());
    assert!(!governor.contains("textures/a_bg.png"));
    assert!(!governor.contains("audio/ui_click.wav"));
    assert!(!governor.contains("textures/z_bg.png"));
    assert!(governor.contains("textures/m_mid.png"));
    assert!(governor.contains("audio/boss_theme.ogg"));
    assert!(governor.contains("meshes/hero.glb"));
}

#[test]
fn pinned_assets_are_never_evicted_even_when_lowest_priority_and_oldest() {
    let config = ResidencyBudgetConfig::new(500);
    let mut governor = ResidencyBudgetGovernor::new(config);

    governor
        .register(AssetResidencyEntry::new(
            "textures/pinned_low.png",
            AssetKind::Texture,
            400,
            1,
            ResidencyPriority::Low,
            true,
        ))
        .expect("register pinned");
    governor
        .register(AssetResidencyEntry::new(
            "textures/unpinned_high.png",
            AssetKind::Texture,
            300,
            99,
            ResidencyPriority::Critical,
            false,
        ))
        .expect("register unpinned");

    let plan = governor.enforce_budget().expect("evict unpinned only");
    assert_eq!(plan.evicted_keys(), vec!["textures/unpinned_high.png"]);
    assert!(governor.contains("textures/pinned_low.png"));
    assert!(governor.is_pinned("textures/pinned_low.png"));
    assert_eq!(governor.usage_summary().total_bytes, 400);

    governor
        .unpin("textures/pinned_low.png")
        .expect("unpin asset");
    assert!(!governor.is_pinned("textures/pinned_low.png"));
    governor.set_config(ResidencyBudgetConfig::new(200));
    let plan_after_unpin = governor.enforce_budget().expect("evict after unpin");
    assert_eq!(
        plan_after_unpin.evicted_keys(),
        vec!["textures/pinned_low.png"]
    );
    assert!(governor.is_empty());
}

#[test]
fn all_pinned_over_budget_returns_budget_exhausted_without_panic_or_mutation() {
    let config = ResidencyBudgetConfig::new(500).with_kind_limit(AssetKind::Texture, 300);
    let mut governor = ResidencyBudgetGovernor::new(config);

    governor
        .register(AssetResidencyEntry::new(
            "textures/locked_a.png",
            AssetKind::Texture,
            200,
            1,
            ResidencyPriority::Low,
            true,
        ))
        .expect("register locked_a");
    governor
        .register(AssetResidencyEntry::new(
            "textures/locked_b.png",
            AssetKind::Texture,
            250,
            2,
            ResidencyPriority::Low,
            true,
        ))
        .expect("register locked_b");

    let hash_before = governor.state_hash();
    let kind_err = governor
        .enforce_budget()
        .expect_err("all pinned kind over limit must return BudgetExhausted");
    assert_eq!(
        kind_err,
        ResidencyError::BudgetExhausted {
            scope: BudgetScope::Kind(AssetKind::Texture),
            current_bytes: 450,
            limit_bytes: 300,
            pinned_bytes: 450,
            deficit_bytes: 150,
        }
    );
    assert_eq!(governor.state_hash(), hash_before);
    assert_eq!(governor.len(), 2);

    governor.set_config(ResidencyBudgetConfig::new(400));
    let hash_before_global = governor.state_hash();
    let global_err = governor
        .enforce_budget()
        .expect_err("all pinned global over limit must return BudgetExhausted");
    assert_eq!(
        global_err,
        ResidencyError::BudgetExhausted {
            scope: BudgetScope::Global,
            current_bytes: 450,
            limit_bytes: 400,
            pinned_bytes: 450,
            deficit_bytes: 50,
        }
    );
    assert_eq!(governor.state_hash(), hash_before_global);
    assert_eq!(governor.len(), 2);
}

#[test]
fn zero_byte_entries_and_duplicate_registration_boundaries() {
    let mut governor = ResidencyBudgetGovernor::new(ResidencyBudgetConfig::new(100));

    assert_eq!(
        governor.register(AssetResidencyEntry::new(
            "",
            AssetKind::Binary,
            0,
            1,
            ResidencyPriority::Low,
            false,
        )),
        Err(ResidencyError::EmptyAssetKey)
    );

    let zero_entry = AssetResidencyEntry::new(
        "data/marker.ron",
        AssetKind::RonData,
        0,
        1,
        ResidencyPriority::Low,
        false,
    );
    governor
        .register(zero_entry.clone())
        .expect("register zero-byte asset");
    assert_eq!(
        governor.register(zero_entry),
        Err(ResidencyError::DuplicateAsset {
            asset_key: String::from("data/marker.ron"),
        })
    );

    governor
        .register(AssetResidencyEntry::new(
            "textures/heavy.png",
            AssetKind::Texture,
            150,
            5,
            ResidencyPriority::High,
            false,
        ))
        .expect("register heavy");

    let plan = governor.enforce_budget().expect("evict heavy only");
    assert_eq!(plan.evicted_keys(), vec!["textures/heavy.png"]);
    assert!(governor.contains("data/marker.ron"));
    assert_eq!(governor.usage_summary().total_bytes, 0);

    let previous = governor
        .upsert(AssetResidencyEntry::new(
            "data/marker.ron",
            AssetKind::RonData,
            64,
            12,
            ResidencyPriority::Normal,
            true,
        ))
        .expect("upsert existing key");
    assert_eq!(previous.map(|e| e.size_bytes), Some(0));
    assert!(governor.is_pinned("data/marker.ron"));
    assert_eq!(governor.usage_summary().pinned_bytes, 64);

    governor
        .update("data/marker.ron", 80, ResidencyPriority::High, 20)
        .expect("update existing key");
    assert_eq!(
        governor
            .get("data/marker.ron")
            .map(|e| (e.size_bytes, e.last_access_tick)),
        Some((80, 20))
    );

    let released = governor.release("data/marker.ron").expect("release key");
    assert_eq!(released.size_bytes, 80);
    assert_eq!(
        governor.release("data/marker.ron"),
        Err(ResidencyError::AssetNotFound {
            asset_key: String::from("data/marker.ron"),
        })
    );
}

#[test]
fn dual_run_state_hash_and_eviction_plan_are_bit_identical_across_insertion_orders() {
    fn run_simulation(reverse_insert: bool) -> ([u8; 32], EvictionPlan, [u8; 32]) {
        let config = ResidencyBudgetConfig::new(700)
            .with_kind_limit(AssetKind::Texture, 400)
            .with_kind_limit(AssetKind::Audio, 300);
        let mut governor = ResidencyBudgetGovernor::new(config);
        governor.advance_tick(50);

        let mut items = vec![
            AssetResidencyEntry::new(
                "textures/c.png",
                AssetKind::Texture,
                200,
                10,
                ResidencyPriority::Low,
                false,
            ),
            AssetResidencyEntry::new(
                "textures/a.png",
                AssetKind::Texture,
                200,
                10,
                ResidencyPriority::Low,
                false,
            ),
            AssetResidencyEntry::new(
                "textures/b.png",
                AssetKind::Texture,
                150,
                10,
                ResidencyPriority::Low,
                false,
            ),
            AssetResidencyEntry::new(
                "audio/sfx_2.wav",
                AssetKind::Audio,
                180,
                12,
                ResidencyPriority::Normal,
                false,
            ),
            AssetResidencyEntry::new(
                "audio/sfx_1.wav",
                AssetKind::Audio,
                180,
                12,
                ResidencyPriority::Normal,
                false,
            ),
            AssetResidencyEntry::new(
                "meshes/core.glb",
                AssetKind::Gltf,
                250,
                1,
                ResidencyPriority::Critical,
                true,
            ),
        ];
        if reverse_insert {
            items.reverse();
        }
        for item in items {
            governor.register(item).expect("register item");
        }
        governor.touch("textures/b.png", 40).expect("touch b");

        let pre_hash = governor.state_hash();
        let plan = governor.enforce_budget().expect("enforce budget");
        let post_hash = governor.state_hash();
        (pre_hash, plan, post_hash)
    }

    let (pre_a, plan_a, post_a) = run_simulation(false);
    let (pre_b, plan_b, post_b) = run_simulation(true);

    assert_eq!(pre_a, pre_b);
    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a.plan_hash, plan_b.plan_hash);
    assert_eq!(post_a, post_b);
}

#[test]
fn pie_snapshot_and_reset_restore_exact_state_hash() {
    let mut governor = build_standard_scenario();
    let initial_hash = governor.state_hash();
    let exported = governor.snapshot();
    assert_eq!(exported.state_hash, initial_hash);

    governor.capture_pie_snapshot();
    let _plan = governor.enforce_budget().expect("enforce during pie");
    governor.advance_tick(25);
    assert_ne!(governor.state_hash(), initial_hash);

    governor.reset_pie_state();
    assert!(governor.is_empty());
    assert_eq!(governor.logical_tick(), 0);

    governor.restore_pie_snapshot();
    assert_eq!(governor.state_hash(), initial_hash);
    assert_eq!(governor.logical_tick(), 100);
    assert!(governor.is_pinned("meshes/hero.glb"));
}
