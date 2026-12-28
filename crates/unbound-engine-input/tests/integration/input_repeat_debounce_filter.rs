use unbound_engine_input::{
    DebounceRepeatConfig, DigitalKeyId, INPUT_REPEAT_DEBOUNCE_FILTER_HASH_DOMAIN,
    InputRepeatDebounceFilter, KeyStepEvent, SocdAxisId, SocdPairDef, SocdPolicy,
};

fn standard_config() -> DebounceRepeatConfig {
    DebounceRepeatConfig::new(5_000, 300_000, 50_000, 3)
}

#[test]
fn debounce_filters_sub_window_flicker_and_commits_on_threshold() {
    let key = DigitalKeyId(10);
    let mut filter = InputRepeatDebounceFilter::new(standard_config());

    filter.set_raw_state(key, true, 1_000);
    let step1 = filter.advance(3_000);
    assert!(step1.is_empty());
    assert!(!filter.is_stable_pressed(key));

    filter.set_raw_state(key, false, 4_000);
    let step2 = filter.advance(2_000);
    assert!(step2.is_empty());
    assert!(!filter.is_stable_pressed(key));

    filter.set_raw_state(key, true, 6_000);
    let step3 = filter.advance(4_999);
    assert!(step3.is_empty());
    assert!(!filter.is_stable_pressed(key));

    filter.set_raw_state(key, true, 10_999);
    let step4 = filter.advance(1);
    assert_eq!(
        step4.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: true,
            released_edge: false,
            is_held: true,
            repeat_pulses: 0,
        })
    );
    assert!(filter.is_stable_pressed(key));

    filter.set_raw_state(key, false, 20_000);
    let bounce_step = filter.advance(4_000);
    assert_eq!(
        bounce_step.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: false,
            released_edge: false,
            is_held: true,
            repeat_pulses: 0,
        })
    );
    assert!(filter.is_stable_pressed(key));

    filter.set_raw_state(key, true, 24_000);
    let still_held = filter.advance(5_000);
    assert_eq!(
        still_held.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: false,
            released_edge: false,
            is_held: true,
            repeat_pulses: 0,
        })
    );

    filter.set_raw_state(key, false, 30_000);
    let release_pending = filter.advance(4_999);
    assert!(
        release_pending
            .get(&key)
            .is_some_and(|e| e.is_held && !e.released_edge)
    );
    let release_commit = filter.advance(1);
    assert_eq!(
        release_commit.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: false,
            released_edge: true,
            is_held: false,
            repeat_pulses: 0,
        })
    );
    assert!(!filter.is_stable_pressed(key));

    let after_release = filter.advance(10_000);
    assert!(after_release.is_empty());
}

#[test]
fn auto_repeat_respects_initial_delay_interval_cap_and_phase_remainder() {
    let key = DigitalKeyId(20);
    let mut filter =
        InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(5_000, 300_000, 50_000, 3));

    filter.set_raw_state(key, true, 100);
    let press = filter.advance(15_000);
    assert_eq!(
        press.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: true,
            released_edge: false,
            is_held: true,
            repeat_pulses: 0,
        })
    );

    let before_initial = filter.advance(289_999);
    assert_eq!(
        before_initial.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: false,
            released_edge: false,
            is_held: true,
            repeat_pulses: 0,
        })
    );

    let first_repeat = filter.advance(1);
    assert_eq!(
        first_repeat.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: false,
            released_edge: false,
            is_held: true,
            repeat_pulses: 1,
        })
    );

    let partial = filter.advance(70_000);
    assert_eq!(partial.get(&key).map(|e| e.repeat_pulses), Some(1));

    let phase_hit = filter.advance(30_000);
    assert_eq!(phase_hit.get(&key).map(|e| e.repeat_pulses), Some(1));

    let huge_stall = filter.advance(1_020_000);
    assert_eq!(
        huge_stall.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: false,
            released_edge: false,
            is_held: true,
            repeat_pulses: 3,
        })
    );

    let after_stall_before_phase = filter.advance(29_999);
    assert_eq!(
        after_stall_before_phase.get(&key).map(|e| e.repeat_pulses),
        Some(0)
    );

    let after_stall_phase_hit = filter.advance(1);
    assert_eq!(
        after_stall_phase_hit.get(&key).map(|e| e.repeat_pulses),
        Some(1)
    );
}

#[test]
fn auto_repeat_zero_initial_delay_and_disabled_modes() {
    let key = DigitalKeyId(21);
    let mut zero_delay = InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(0, 0, 25_000, 4));
    zero_delay.set_raw_state(key, true, 0);
    let press_zero_dt = zero_delay.advance(0);
    assert_eq!(
        press_zero_dt.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: true,
            released_edge: false,
            is_held: true,
            repeat_pulses: 0,
        })
    );
    let step_25k = zero_delay.advance(25_000);
    assert_eq!(step_25k.get(&key).map(|e| e.repeat_pulses), Some(1));

    let mut disabled_interval =
        InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(0, 10_000, 0, 4));
    disabled_interval.set_raw_state(key, true, 0);
    let _ = disabled_interval.advance(0);
    let no_pulses = disabled_interval.advance(500_000);
    assert_eq!(no_pulses.get(&key).map(|e| e.repeat_pulses), Some(0));

    let mut disabled_cap =
        InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(0, 10_000, 10_000, 0));
    disabled_cap.set_raw_state(key, true, 0);
    let _ = disabled_cap.advance(0);
    let zero_cap_pulses = disabled_cap.advance(500_000);
    assert_eq!(zero_cap_pulses.get(&key).map(|e| e.repeat_pulses), Some(0));
}

#[test]
fn socd_all_policies_release_recovery_and_tie_break() {
    let left = DigitalKeyId(1);
    let right = DigitalKeyId(2);
    let down = DigitalKeyId(3);
    let up = DigitalKeyId(4);
    let axis_neutral = SocdAxisId(1);
    let axis_last = SocdAxisId(2);
    let axis_first = SocdAxisId(3);
    let axis_pos = SocdAxisId(4);

    let mut filter = InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(2_000, 0, 0, 0));
    filter.register_socd_pair(SocdPairDef::new(
        axis_neutral,
        left,
        right,
        SocdPolicy::Neutral,
    ));
    filter.register_socd_pair(SocdPairDef::new(
        axis_last,
        left,
        right,
        SocdPolicy::LastInputPriority,
    ));
    filter.register_socd_pair(SocdPairDef::new(
        axis_first,
        left,
        right,
        SocdPolicy::FirstInputPriority,
    ));
    filter.register_socd_pair(SocdPairDef::new(
        axis_pos,
        down,
        up,
        SocdPolicy::PositivePriority,
    ));

    assert_eq!(filter.socd_pair_count(), 4);
    assert_eq!(filter.resolve_socd_axis(axis_neutral), 0);
    assert_eq!(filter.resolve_socd_axis(SocdAxisId(999)), 0);

    filter.set_raw_state(left, true, 1_000);
    let _ = filter.advance(1_000);
    assert_eq!(filter.resolve_socd_axis(axis_neutral), 0);

    let _ = filter.advance(1_000);
    assert_eq!(filter.resolve_socd_axis(axis_neutral), -1);
    assert_eq!(filter.resolve_socd_axis(axis_last), -1);
    assert_eq!(filter.resolve_socd_axis(axis_first), -1);

    filter.set_raw_state(right, true, 5_000);
    let _ = filter.advance(2_000);
    assert_eq!(filter.resolve_socd_axis(axis_neutral), 0);
    assert_eq!(filter.resolve_socd_axis(axis_last), 1);
    assert_eq!(filter.resolve_socd_axis(axis_first), -1);

    filter.set_raw_state(right, false, 9_000);
    let _ = filter.advance(2_000);
    assert_eq!(filter.resolve_socd_axis(axis_neutral), -1);
    assert_eq!(filter.resolve_socd_axis(axis_last), -1);
    assert_eq!(filter.resolve_socd_axis(axis_first), -1);

    filter.set_raw_state(left, false, 12_000);
    let _ = filter.advance(2_000);
    assert_eq!(filter.resolve_socd_axis(axis_neutral), 0);

    filter.set_raw_state(right, true, 20_000);
    filter.set_raw_state(left, true, 20_000);
    let _ = filter.advance(2_000);
    assert_eq!(filter.resolve_socd_axis(axis_neutral), 0);
    assert_eq!(filter.resolve_socd_axis(axis_last), 1);
    assert_eq!(filter.resolve_socd_axis(axis_first), -1);

    filter.set_raw_state(down, true, 30_000);
    filter.set_raw_state(up, true, 25_000);
    let _ = filter.advance(2_000);
    assert_eq!(filter.resolve_socd_axis(axis_pos), 1);

    filter.set_raw_state(up, false, 35_000);
    let _ = filter.advance(2_000);
    assert_eq!(filter.resolve_socd_axis(axis_pos), -1);

    let removed = filter.unregister_socd_pair(axis_pos);
    assert!(removed.is_some());
    assert_eq!(filter.socd_pair_count(), 3);
    assert_eq!(filter.resolve_socd_axis(axis_pos), 0);
}

#[test]
fn boundary_extreme_inputs_never_panic() {
    let key = DigitalKeyId(u32::MAX);
    let self_axis = SocdAxisId(u16::MAX);
    let mut filter = InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(0, 0, 0, u16::MAX));
    filter.register_socd_pair(SocdPairDef::new(
        self_axis,
        key,
        key,
        SocdPolicy::LastInputPriority,
    ));

    assert!(!filter.is_stable_pressed(key));
    assert_eq!(filter.resolve_socd_axis(self_axis), 0);

    filter.set_raw_state(key, true, u64::MAX);
    let ev0 = filter.advance(0);
    assert!(ev0.get(&key).is_some_and(|e| e.pressed_edge && e.is_held));
    assert_eq!(filter.resolve_socd_axis(self_axis), 0);

    let ev_max = filter.advance(u32::MAX);
    assert_eq!(ev_max.get(&key).map(|e| e.repeat_pulses), Some(0));

    let mut huge_repeat = InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(10, 1, 1, 5));
    huge_repeat.set_raw_state(key, true, u64::MAX);
    let ev_stall = huge_repeat.advance(u32::MAX);
    assert_eq!(
        ev_stall.get(&key),
        Some(&KeyStepEvent {
            pressed_edge: true,
            released_edge: false,
            is_held: true,
            repeat_pulses: 5,
        })
    );
}

#[test]
fn state_hash_is_domain_isolated_deterministic_and_pie_reset_clean() {
    assert_eq!(
        INPUT_REPEAT_DEBOUNCE_FILTER_HASH_DOMAIN,
        "unbound.input.input_repeat_debounce_filter.v1"
    );

    let cfg = standard_config();
    let pair = SocdPairDef::new(
        SocdAxisId(1),
        DigitalKeyId(100),
        DigitalKeyId(101),
        SocdPolicy::LastInputPriority,
    );

    let mut fresh = InputRepeatDebounceFilter::new(cfg);
    fresh.register_socd_pair(pair);
    let pristine_hash = fresh.state_hash();

    let mut other_cfg =
        InputRepeatDebounceFilter::new(DebounceRepeatConfig::new(6_000, 300_000, 50_000, 3));
    other_cfg.register_socd_pair(pair);
    assert_ne!(other_cfg.state_hash(), pristine_hash);

    let mut a = InputRepeatDebounceFilter::new(cfg);
    let mut b = InputRepeatDebounceFilter::new(cfg);
    a.register_socd_pair(pair);
    b.register_socd_pair(pair);
    assert_eq!(a.state_hash(), pristine_hash);
    assert_eq!(a.state_hash(), b.state_hash());

    let steps: &[(DigitalKeyId, bool, u64, u32)] = &[
        (DigitalKeyId(100), true, 1_000, 3_000),
        (DigitalKeyId(100), true, 4_000, 2_500),
        (DigitalKeyId(101), true, 8_000, 5_000),
        (DigitalKeyId(100), false, 15_000, 310_000),
        (DigitalKeyId(101), false, 330_000, 6_000),
    ];

    for &(key, pressed, now_us, dt_us) in steps {
        a.set_raw_state(key, pressed, now_us);
        b.set_raw_state(key, pressed, now_us);
        let ev_a = a.advance(dt_us);
        let ev_b = b.advance(dt_us);
        assert_eq!(ev_a, ev_b);
        assert_eq!(
            a.resolve_socd_axis(SocdAxisId(1)),
            b.resolve_socd_axis(SocdAxisId(1))
        );
        assert_eq!(a.state_hash(), b.state_hash());
    }

    assert_ne!(a.state_hash(), pristine_hash);

    a.reset_for_pie();
    assert_eq!(a.config(), cfg);
    assert_eq!(a.socd_pair(SocdAxisId(1)), Some(pair));
    assert!(!a.is_stable_pressed(DigitalKeyId(100)));
    assert!(!a.is_stable_pressed(DigitalKeyId(101)));
    assert_eq!(a.resolve_socd_axis(SocdAxisId(1)), 0);
    assert_eq!(a.state_hash(), pristine_hash);
}
