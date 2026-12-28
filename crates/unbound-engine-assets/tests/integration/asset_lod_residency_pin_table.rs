use unbound_engine_assets::{
    ASSET_LOD_RESIDENCY_PIN_TABLE_STATE_HASH_DOMAIN, AssetLodResidencyBudgetConfig,
    AssetLodResidencyPinTable, LodLevelByteCost, LodResidencyAssetSpec, LodResidencyDirective,
    LodResidencyPinError, LodResidencyReason,
};
use unbound_engine_core::pie::PieParticipant;

fn make_standard_levels(lod0: u64, lod1: u64, lod2: u64) -> Vec<LodLevelByteCost> {
    vec![
        LodLevelByteCost {
            lod: 0,
            resident_bytes: lod0,
        },
        LodLevelByteCost {
            lod: 1,
            resident_bytes: lod1,
        },
        LodLevelByteCost {
            lod: 2,
            resident_bytes: lod2,
        },
    ]
}

#[test]
fn lru_and_unpinned_priority_demotes_to_low_watermark_and_respects_floor() {
    let mut table = AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
        high_watermark_bytes: 2_500,
        low_watermark_bytes: 1_800,
    })
    .expect("valid config");

    // 资产 1（最早访问 tick=10，未钉选，允许降级到 floor=2）
    table
        .register_asset(LodResidencyAssetSpec {
            asset_id: 1,
            levels: make_standard_levels(1_000, 400, 100),
            initial_lod: 0,
            floor_lod: 2,
            allow_eviction: false,
            initial_tick: 10,
        })
        .expect("register 1");

    // 资产 2（较早访问 tick=5，但被持有者钉选在 LOD 0）
    table
        .register_asset(LodResidencyAssetSpec {
            asset_id: 2,
            levels: make_standard_levels(1_000, 400, 100),
            initial_lod: 0,
            floor_lod: 2,
            allow_eviction: false,
            initial_tick: 5,
        })
        .expect("register 2");
    table.pin_lod(2, 501, 0, 5).expect("pin asset 2 at lod 0");

    // 资产 3（较晚访问 tick=20，未钉选）
    table
        .register_asset(LodResidencyAssetSpec {
            asset_id: 3,
            levels: make_standard_levels(1_000, 400, 100),
            initial_lod: 0,
            floor_lod: 2,
            allow_eviction: false,
            initial_tick: 20,
        })
        .expect("register 3");

    // 当前总占用 3000 > high(2500)，目标降到 <= low(1800)
    // 资产 2 虽然 tick=5 最老，但被钉选在 LOD 0 不可降级；
    // 因此先降级未钉选且最老的资产 1: LOD 0->1 (-600, total=2400)，继续降资产 1: LOD 1->2 (-300, total=2100)，
    // 资产 1 已达 floor_lod=2 且 allow_eviction=false，转而降资产 3: LOD 0->1 (-600, total=1500 <= 1800)。
    let report = table.enforce_budget(30);
    assert!(report.triggered);
    assert_eq!(report.bytes_before, 3_000);
    assert_eq!(report.bytes_after, 1_500);
    assert_eq!(report.freed_bytes, 1_500);
    assert_eq!(report.remaining_over_low_watermark, 0);
    assert_eq!(report.remaining_over_high_watermark, 0);
    assert!(!report.budget_constrained_by_pins_or_floor);
    assert_eq!(
        report.directives,
        vec![
            LodResidencyDirective::Demote {
                asset_id: 1,
                from_lod: 0,
                to_lod: 1,
                freed_bytes: 600,
                reason: LodResidencyReason::BudgetHighWatermark,
            },
            LodResidencyDirective::Demote {
                asset_id: 1,
                from_lod: 1,
                to_lod: 2,
                freed_bytes: 300,
                reason: LodResidencyReason::BudgetHighWatermark,
            },
            LodResidencyDirective::Demote {
                asset_id: 3,
                from_lod: 0,
                to_lod: 1,
                freed_bytes: 600,
                reason: LodResidencyReason::BudgetHighWatermark,
            },
        ]
    );

    assert_eq!(table.asset_summary(1).expect("s1").current_lod, Some(2));
    assert_eq!(table.asset_summary(2).expect("s2").current_lod, Some(0));
    assert_eq!(table.asset_summary(3).expect("s3").current_lod, Some(1));

    let stats = table.stats();
    assert_eq!(stats.total_resident_bytes, 1_500);
    assert_eq!(stats.demotion_count, 3);
    assert_eq!(stats.eviction_count, 0);
    assert_eq!(stats.total_freed_bytes, 1_500);
    assert_eq!(stats.pinned_asset_count, 1);
    assert_eq!(stats.total_active_pin_refs, 1);
}

#[test]
fn multi_holder_pin_allows_partial_demotion_down_to_finest_pin_and_evicts_unpinned_when_allowed() {
    let mut table = AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
        high_watermark_bytes: 1_200,
        low_watermark_bytes: 500,
    })
    .expect("valid config");

    // 资产 10：初始 LOD 0，持有者 A 钉选在 LOD 1，持有者 B 钉选在 LOD 2 -> 有效钉选为 LOD 1
    table
        .register_asset(LodResidencyAssetSpec {
            asset_id: 10,
            levels: make_standard_levels(1_000, 500, 200),
            initial_lod: 0,
            floor_lod: 2,
            allow_eviction: true,
            initial_tick: 1,
        })
        .expect("register 10");
    table.pin_lod(10, 1, 1, 2).expect("holder 1 pins lod 1");
    table.pin_lod(10, 2, 2, 3).expect("holder 2 pins lod 2");

    // 资产 20：初始 LOD 1，未钉选，允许驱逐
    table
        .register_asset(LodResidencyAssetSpec {
            asset_id: 20,
            levels: make_standard_levels(800, 400, 150),
            initial_lod: 1,
            floor_lod: 2,
            allow_eviction: true,
            initial_tick: 4,
        })
        .expect("register 20");

    // 总占用 1400 > high(1200)，目标 <= low(500)
    // 1) 未钉选资产 20 优先：LOD 1 -> 2 (-250, total=1150)，随后在 floor_lod=2 且 allow_eviction=true 下驱逐 (-150, total=1000)
    // 2) 资产 10 虽然有钉选（effective=1），但当前在 LOD 0，允许安全降级到 LOD 1 (-500, total=500 <= low)
    let report = table.enforce_budget(10);
    assert!(report.triggered);
    assert_eq!(report.bytes_before, 1_400);
    assert_eq!(report.bytes_after, 500);
    assert!(!report.budget_constrained_by_pins_or_floor);
    assert_eq!(
        report.directives,
        vec![
            LodResidencyDirective::Demote {
                asset_id: 20,
                from_lod: 1,
                to_lod: 2,
                freed_bytes: 250,
                reason: LodResidencyReason::BudgetHighWatermark,
            },
            LodResidencyDirective::Evict {
                asset_id: 20,
                from_lod: 2,
                freed_bytes: 150,
                reason: LodResidencyReason::BudgetHighWatermark,
            },
            LodResidencyDirective::Demote {
                asset_id: 10,
                from_lod: 0,
                to_lod: 1,
                freed_bytes: 500,
                reason: LodResidencyReason::BudgetHighWatermark,
            },
        ]
    );

    assert_eq!(table.asset_summary(10).expect("s10").current_lod, Some(1));
    assert_eq!(table.asset_summary(20).expect("s20").current_lod, None);

    // 访问已驱逐资产产生 miss，访问驻留资产产生 hit
    assert_eq!(table.touch_asset(20, 11), Ok(None));
    assert_eq!(table.touch_asset(10, 12), Ok(Some(1)));
    assert_eq!(
        table.request_lod(10, 2, 13),
        Err(LodResidencyPinError::DemotionBlockedByPin {
            asset_id: 10,
            requested_lod: 2,
            effective_pinned_lod: 1,
        })
    );

    let stats = table.stats();
    assert_eq!(stats.resident_asset_count, 1);
    assert_eq!(stats.evicted_asset_count, 1);
    assert_eq!(stats.cache_hit_count, 1);
    assert_eq!(stats.cache_miss_count, 1);
    assert_eq!(stats.eviction_count, 1);
    assert_eq!(stats.demotion_count, 2);
}

#[test]
fn budget_constrained_by_floor_and_pins_reports_residual_overage() {
    let mut table = AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
        high_watermark_bytes: 300,
        low_watermark_bytes: 200,
    })
    .expect("valid config");

    table
        .register_asset(LodResidencyAssetSpec {
            asset_id: 100,
            levels: make_standard_levels(600, 350, 250),
            initial_lod: 0,
            floor_lod: 2,
            allow_eviction: false,
            initial_tick: 1,
        })
        .expect("register 100");

    let report = table.enforce_budget(5);
    assert!(report.triggered);
    assert_eq!(report.bytes_before, 600);
    assert_eq!(report.bytes_after, 250);
    assert_eq!(report.remaining_over_low_watermark, 50);
    assert_eq!(report.remaining_over_high_watermark, 0);
    assert!(report.budget_constrained_by_pins_or_floor);
    assert_eq!(table.asset_summary(100).expect("s100").current_lod, Some(2));
}

#[test]
fn deterministic_state_digest_and_full_pie_snapshot_reset_rollback() {
    assert_eq!(
        ASSET_LOD_RESIDENCY_PIN_TABLE_STATE_HASH_DOMAIN,
        b"unbound.assets.asset_lod_residency_pin_table.v1"
    );

    let build_baseline = || {
        let mut table = AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
            high_watermark_bytes: 2_000,
            low_watermark_bytes: 1_200,
        })
        .expect("valid config");
        table
            .register_asset(LodResidencyAssetSpec {
                asset_id: 7,
                levels: make_standard_levels(1_200, 600, 200),
                initial_lod: 0,
                floor_lod: 2,
                allow_eviction: false,
                initial_tick: 1,
            })
            .expect("register 7");
        table
            .register_asset(LodResidencyAssetSpec {
                asset_id: 9,
                levels: make_standard_levels(1_000, 500, 150),
                initial_lod: 1,
                floor_lod: 2,
                allow_eviction: true,
                initial_tick: 2,
            })
            .expect("register 9");
        table.pin_lod(7, 42, 1, 3).expect("pin 7");
        table.touch_asset(9, 4).expect("touch 9");
        table
    };

    let mut table_a = build_baseline();
    let table_b = build_baseline();
    assert_eq!(table_a.state_digest(), table_b.state_digest());
    assert_eq!(table_a.state_digest_hex(), table_b.state_digest_hex());
    assert_eq!(
        table_a.participant_name(),
        "assets.asset_lod_residency_pin_table"
    );

    let editor_digest = PieParticipant::state_hash(&table_a);
    assert_eq!(editor_digest, table_a.state_digest());

    // PIE 生命周期：快照 -> 变更 -> 重置 -> 回滚
    table_a.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&table_a), editor_digest);

    table_a
        .register_asset(LodResidencyAssetSpec {
            asset_id: 99,
            levels: make_standard_levels(1_500, 700, 200),
            initial_lod: 0,
            floor_lod: 2,
            allow_eviction: true,
            initial_tick: 5,
        })
        .expect("pie register 99");
    let report = table_a.enforce_budget(6);
    assert!(report.triggered);
    assert_ne!(PieParticipant::state_hash(&table_a), editor_digest);

    table_a.reset_pie_state();
    assert_eq!(table_a.total_resident_bytes(), 0);
    assert_eq!(table_a.stats().tracked_asset_count, 0);
    assert_eq!(table_a.stats().demotion_count, 0);
    assert_ne!(PieParticipant::state_hash(&table_a), editor_digest);

    table_a.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&table_a), editor_digest);
    assert_eq!(table_a.state_digest(), table_b.state_digest());
    assert_eq!(table_a.stats(), table_b.stats());
    assert_eq!(table_a.asset_summary(99), None);
    assert_eq!(table_a.pin_ref_count(7, 42, 1), 1);
}
