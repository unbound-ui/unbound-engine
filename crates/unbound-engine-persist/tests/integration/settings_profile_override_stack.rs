use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;
use unbound_engine_persist::{
    ResolvedSetting, SETTINGS_PROFILE_OVERRIDE_STACK_STATE_DOMAIN, SettingConstraint, SettingLayer,
    SettingValue, SettingValueKind, SettingsDiffEntry, SettingsError, SettingsProfileOverrideStack,
};

fn build_sample_stack() -> SettingsProfileOverrideStack {
    let mut stack = SettingsProfileOverrideStack::new();
    assert_eq!(
        stack.register_schema(
            "graphics.vsync",
            SettingValue::Bool(true),
            SettingConstraint::bool_constraint(false),
        ),
        Ok(())
    );
    assert_eq!(
        stack.register_schema(
            "graphics.shadow_cascades",
            SettingValue::Int(4),
            SettingConstraint::int_constraint(Some((1, 8)), false),
        ),
        Ok(())
    );
    assert_eq!(
        stack.register_schema(
            "graphics.render_scale_bps",
            SettingValue::RatioBps(10_000),
            SettingConstraint::ratio_bps_constraint(Some((5_000, 20_000)), false),
        ),
        Ok(())
    );
    assert_eq!(
        stack.register_schema(
            "audio.language",
            SettingValue::Text(String::from("en-US")),
            SettingConstraint::text_constraint(false),
        ),
        Ok(())
    );
    assert_eq!(
        stack.register_schema(
            "engine.protocol_version",
            SettingValue::Int(2),
            SettingConstraint::int_constraint(Some((1, 10)), true),
        ),
        Ok(())
    );
    stack
}

#[test]
fn settings_profile_override_stack_layer_precedence_and_unset() {
    let mut stack = build_sample_stack();

    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(4),
            source_layer: SettingLayer::EngineDefault,
            is_dirty_from_baseline: false,
        })
    );

    assert_eq!(
        stack.set(
            SettingLayer::HardwareTier,
            "graphics.shadow_cascades",
            SettingValue::Int(2),
        ),
        Ok(())
    );
    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(2),
            source_layer: SettingLayer::HardwareTier,
            is_dirty_from_baseline: false,
        })
    );

    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "graphics.shadow_cascades",
            SettingValue::Int(6),
        ),
        Ok(())
    );
    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(6),
            source_layer: SettingLayer::UserProfile,
            is_dirty_from_baseline: true,
        })
    );

    assert_eq!(
        stack.set(
            SettingLayer::SessionOverride,
            "graphics.shadow_cascades",
            SettingValue::Int(8),
        ),
        Ok(())
    );
    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(8),
            source_layer: SettingLayer::SessionOverride,
            is_dirty_from_baseline: true,
        })
    );

    assert!(stack.unset(SettingLayer::SessionOverride, "graphics.shadow_cascades"));
    assert!(!stack.unset(SettingLayer::SessionOverride, "graphics.shadow_cascades"));
    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(6),
            source_layer: SettingLayer::UserProfile,
            is_dirty_from_baseline: true,
        })
    );

    assert!(stack.unset(SettingLayer::UserProfile, "graphics.shadow_cascades"));
    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(2),
            source_layer: SettingLayer::HardwareTier,
            is_dirty_from_baseline: false,
        })
    );

    assert!(stack.unset(SettingLayer::HardwareTier, "graphics.shadow_cascades"));
    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(4),
            source_layer: SettingLayer::EngineDefault,
            is_dirty_from_baseline: false,
        })
    );

    assert!(!stack.unset(SettingLayer::EngineDefault, "graphics.shadow_cascades"));
    assert!(stack.resolve("graphics.shadow_cascades").is_some());
}

#[test]
fn settings_profile_override_stack_validation_and_locked_boundaries() {
    let mut stack = build_sample_stack();

    assert_eq!(
        stack.register_schema(
            "",
            SettingValue::Bool(false),
            SettingConstraint::bool_constraint(false),
        ),
        Err(SettingsError::EmptyKey)
    );
    assert_eq!(
        stack.register_schema(
            "graphics.vsync",
            SettingValue::Bool(false),
            SettingConstraint::bool_constraint(false),
        ),
        Err(SettingsError::DuplicateKey {
            key: String::from("graphics.vsync"),
        })
    );
    assert_eq!(
        stack.register_schema(
            "bad.range",
            SettingValue::Int(5),
            SettingConstraint::int_constraint(Some((10, 2)), false),
        ),
        Err(SettingsError::InvalidRange {
            key: String::from("bad.range"),
            min: 10,
            max: 2,
        })
    );
    assert_eq!(
        stack.register_schema(
            "bad.default_type",
            SettingValue::Text(String::from("oops")),
            SettingConstraint::int_constraint(None, false),
        ),
        Err(SettingsError::TypeMismatch {
            key: String::from("bad.default_type"),
            expected: SettingValueKind::Int,
            actual: SettingValueKind::Text,
        })
    );
    assert_eq!(
        stack.register_schema(
            "bad.default_range",
            SettingValue::Int(99),
            SettingConstraint::int_constraint(Some((1, 10)), false),
        ),
        Err(SettingsError::OutOfRange {
            key: String::from("bad.default_range"),
            value: 99,
            min: 1,
            max: 10,
        })
    );

    assert_eq!(stack.resolve("missing.key"), None);
    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "missing.key",
            SettingValue::Bool(true),
        ),
        Err(SettingsError::UnknownKey {
            key: String::from("missing.key"),
        })
    );
    assert_eq!(
        stack.stage_user_change("missing.key", SettingValue::Int(1)),
        Err(SettingsError::UnknownKey {
            key: String::from("missing.key"),
        })
    );

    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "graphics.vsync",
            SettingValue::Int(1),
        ),
        Err(SettingsError::TypeMismatch {
            key: String::from("graphics.vsync"),
            expected: SettingValueKind::Bool,
            actual: SettingValueKind::Int,
        })
    );
    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "graphics.shadow_cascades",
            SettingValue::Int(0),
        ),
        Err(SettingsError::OutOfRange {
            key: String::from("graphics.shadow_cascades"),
            value: 0,
            min: 1,
            max: 8,
        })
    );
    assert_eq!(
        stack.set(
            SettingLayer::SessionOverride,
            "graphics.render_scale_bps",
            SettingValue::RatioBps(25_000),
        ),
        Err(SettingsError::OutOfRange {
            key: String::from("graphics.render_scale_bps"),
            value: 25_000,
            min: 5_000,
            max: 20_000,
        })
    );

    for layer in [
        SettingLayer::EngineDefault,
        SettingLayer::HardwareTier,
        SettingLayer::UserProfile,
        SettingLayer::SessionOverride,
    ] {
        assert_eq!(
            stack.set(layer, "engine.protocol_version", SettingValue::Int(3)),
            Err(SettingsError::LockedSetting {
                key: String::from("engine.protocol_version"),
                layer,
            })
        );
    }
    assert_eq!(
        stack.stage_user_change("engine.protocol_version", SettingValue::Int(3)),
        Err(SettingsError::LockedSetting {
            key: String::from("engine.protocol_version"),
            layer: SettingLayer::UserProfile,
        })
    );
    assert!(!stack.unset(SettingLayer::UserProfile, "engine.protocol_version"));
    assert_eq!(
        stack.resolve("engine.protocol_version"),
        Some(ResolvedSetting {
            value: SettingValue::Int(2),
            source_layer: SettingLayer::EngineDefault,
            is_dirty_from_baseline: false,
        })
    );
}

#[test]
fn settings_profile_override_stack_stage_commit_and_rollback_bit_exact() {
    let mut stack = build_sample_stack();
    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "graphics.vsync",
            SettingValue::Bool(false),
        ),
        Ok(())
    );
    assert_eq!(
        stack.set(
            SettingLayer::SessionOverride,
            "audio.language",
            SettingValue::Text(String::from("ja-JP")),
        ),
        Ok(())
    );

    let hash_before_stage = stack.state_hash();
    let user_before = stack.layer_entries(SettingLayer::UserProfile).clone();
    let session_before = stack.layer_entries(SettingLayer::SessionOverride).clone();

    assert_eq!(
        stack.stage_user_change("graphics.shadow_cascades", SettingValue::Int(6)),
        Ok(())
    );
    assert_eq!(
        stack.stage_user_change("graphics.vsync", SettingValue::Bool(true)),
        Ok(())
    );
    assert_eq!(stack.staged_len(), 2);
    assert_ne!(stack.state_hash(), hash_before_stage);

    assert_eq!(
        stack.resolve("graphics.shadow_cascades").map(|r| r.value),
        Some(SettingValue::Int(4))
    );

    let rolled_back = stack.rollback_staged();
    assert_eq!(rolled_back, 2);
    assert_eq!(stack.staged_len(), 0);
    assert_eq!(stack.layer_entries(SettingLayer::UserProfile), &user_before);
    assert_eq!(
        stack.layer_entries(SettingLayer::SessionOverride),
        &session_before
    );
    assert_eq!(stack.state_hash(), hash_before_stage);

    assert_eq!(
        stack.stage_user_change("graphics.shadow_cascades", SettingValue::Int(7)),
        Ok(())
    );
    assert_eq!(
        stack.stage_user_change("audio.language", SettingValue::Text(String::from("zh-CN"))),
        Ok(())
    );
    assert_eq!(
        stack.stage_user_change("graphics.vsync", SettingValue::Bool(false)),
        Ok(())
    );

    let diffs = stack.commit_staged();
    assert_eq!(stack.staged_len(), 0);
    assert_eq!(
        diffs,
        vec![
            SettingsDiffEntry {
                key: String::from("audio.language"),
                previous: None,
                next: Some(SettingValue::Text(String::from("zh-CN"))),
            },
            SettingsDiffEntry {
                key: String::from("graphics.shadow_cascades"),
                previous: None,
                next: Some(SettingValue::Int(7)),
            },
        ]
    );
    assert_eq!(
        stack.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(7),
            source_layer: SettingLayer::UserProfile,
            is_dirty_from_baseline: true,
        })
    );
}

#[test]
fn settings_profile_override_stack_hardware_tier_switch_and_dirty_export() {
    let mut stack = build_sample_stack();

    let mut tier_low = BTreeMap::new();
    tier_low.insert(
        String::from("graphics.shadow_cascades"),
        SettingValue::Int(2),
    );
    tier_low.insert(
        String::from("graphics.render_scale_bps"),
        SettingValue::RatioBps(7_500),
    );
    tier_low.insert(
        String::from("engine.protocol_version"),
        SettingValue::Int(5),
    );
    tier_low.insert(String::from("unknown.knob"), SettingValue::Bool(true));

    let errors = stack.apply_hardware_tier(tier_low);
    assert_eq!(
        errors,
        vec![
            SettingsError::LockedSetting {
                key: String::from("engine.protocol_version"),
                layer: SettingLayer::HardwareTier,
            },
            SettingsError::UnknownKey {
                key: String::from("unknown.knob"),
            },
        ]
    );

    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "graphics.shadow_cascades",
            SettingValue::Int(2),
        ),
        Ok(())
    );
    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "graphics.render_scale_bps",
            SettingValue::RatioBps(9_000),
        ),
        Ok(())
    );
    assert_eq!(
        stack.set(
            SettingLayer::UserProfile,
            "graphics.vsync",
            SettingValue::Bool(true),
        ),
        Ok(())
    );

    let dirty_on_low = stack.export_dirty_user_profile();
    let mut expected_low = BTreeMap::new();
    expected_low.insert(
        String::from("graphics.render_scale_bps"),
        SettingValue::RatioBps(9_000),
    );
    assert_eq!(dirty_on_low, expected_low);
    assert_eq!(
        stack
            .resolve("graphics.shadow_cascades")
            .map(|r| r.is_dirty_from_baseline),
        Some(false)
    );

    let mut tier_high = BTreeMap::new();
    tier_high.insert(
        String::from("graphics.render_scale_bps"),
        SettingValue::RatioBps(12_500),
    );
    assert!(stack.apply_hardware_tier(tier_high).is_empty());

    assert_eq!(
        stack
            .layer_entries(SettingLayer::HardwareTier)
            .get("graphics.shadow_cascades"),
        None
    );

    let dirty_on_high = stack.export_dirty_user_profile();
    let mut expected_high = BTreeMap::new();
    expected_high.insert(
        String::from("graphics.render_scale_bps"),
        SettingValue::RatioBps(9_000),
    );
    expected_high.insert(
        String::from("graphics.shadow_cascades"),
        SettingValue::Int(2),
    );
    assert_eq!(dirty_on_high, expected_high);
}

#[test]
fn settings_profile_override_stack_determinism_hash_and_pie_zero_residue() {
    assert_eq!(
        SETTINGS_PROFILE_OVERRIDE_STACK_STATE_DOMAIN,
        b"unbound.persist.settings_profile_override_stack.v1"
    );

    let mut stack_a = build_sample_stack();
    let mut stack_b = build_sample_stack();
    assert_eq!(stack_a.state_hash(), stack_b.state_hash());

    assert_eq!(
        stack_a.set(
            SettingLayer::UserProfile,
            "graphics.shadow_cascades",
            SettingValue::Int(6),
        ),
        Ok(())
    );
    assert_eq!(
        stack_b.set(
            SettingLayer::UserProfile,
            "graphics.shadow_cascades",
            SettingValue::Int(6),
        ),
        Ok(())
    );
    let baseline_hash = stack_a.state_hash();
    assert_eq!(baseline_hash, stack_b.state_hash());

    assert_eq!(
        stack_a.set(
            SettingLayer::SessionOverride,
            "graphics.shadow_cascades",
            SettingValue::Int(8),
        ),
        Ok(())
    );
    assert_eq!(
        stack_a.stage_user_change("graphics.vsync", SettingValue::Bool(false)),
        Ok(())
    );
    assert_ne!(stack_a.state_hash(), baseline_hash);

    stack_a.reset_for_pie();
    assert_eq!(
        stack_a.layer_entries(SettingLayer::SessionOverride).len(),
        0
    );
    assert_eq!(stack_a.staged_len(), 0);
    assert_eq!(
        stack_a.resolve("graphics.shadow_cascades"),
        Some(ResolvedSetting {
            value: SettingValue::Int(6),
            source_layer: SettingLayer::UserProfile,
            is_dirty_from_baseline: true,
        })
    );
    assert_eq!(stack_a.state_hash(), baseline_hash);

    stack_b.capture_pie_snapshot();
    assert_eq!(stack_b.participant_name(), "SettingsProfileOverrideStack");
    let pie_hash_before = PieParticipant::state_hash(&stack_b);

    assert_eq!(
        stack_b.set(
            SettingLayer::SessionOverride,
            "audio.language",
            SettingValue::Text(String::from("de-DE")),
        ),
        Ok(())
    );
    assert_eq!(
        stack_b.stage_user_change("graphics.shadow_cascades", SettingValue::Int(1)),
        Ok(())
    );
    assert_eq!(
        stack_b.set(
            SettingLayer::UserProfile,
            "graphics.vsync",
            SettingValue::Bool(false),
        ),
        Ok(())
    );
    assert_ne!(PieParticipant::state_hash(&stack_b), pie_hash_before);

    stack_b.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&stack_b), pie_hash_before);
    assert_eq!(stack_b.state_hash(), baseline_hash);
}
