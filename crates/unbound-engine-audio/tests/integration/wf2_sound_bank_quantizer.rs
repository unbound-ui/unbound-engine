use std::collections::BTreeMap;

use unbound_engine_audio::{
    BeatQuantizedScheduler, BlendContainer, BlendCurve, BlendLayer, DEFAULT_QUANTIZER_BPM,
    DEFAULT_QUANTIZER_TICK_RATE_HZ, DEFAULT_SOUND_BANK_SEED, MAX_QUANTIZER_BPM, MIN_QUANTIZER_BPM,
    QuantizeMode, QuantizedTriggerRequest, QuantizerClockConfig, QueueOverflowPolicy,
    RandomContainer, ScheduleOutcome, SequenceContainer, SequenceMode, SoundBank, SoundContainer,
    SoundEntry, SoundEvalContext, SwitchContainer, TimeSignature,
};

fn build_demo_bank(seed: u64) -> SoundBank {
    let mut bank = SoundBank::new();

    bank.insert(
        "footstep_random",
        SoundContainer::Random(RandomContainer::new(
            vec![
                SoundEntry::new("step_0").with_weight(1.0).with_gain(0.9),
                SoundEntry::new("step_1").with_weight(2.0).with_gain(0.95),
                SoundEntry::new("step_2").with_weight(3.0).with_gain(1.0),
                SoundEntry::new("step_zero").with_weight(0.0),
                SoundEntry::new("step_nan").with_weight(f32::NAN),
            ],
            seed,
            2,
        )),
    );

    bank.insert(
        "combo_ping_pong",
        SoundContainer::Sequence(SequenceContainer::new(
            vec![
                SoundEntry::new("combo_1").with_pitch_ratio(1.0),
                SoundEntry::new("combo_2").with_pitch_ratio(1.1),
                SoundEntry::new("combo_3").with_pitch_ratio(1.2),
                SoundEntry::new("combo_4").with_pitch_ratio(1.3),
            ],
            SequenceMode::PingPong,
        )),
    );

    let mut surface_branches = BTreeMap::new();
    surface_branches.insert("wood".to_owned(), SoundEntry::new("impact_wood"));
    surface_branches.insert("stone".to_owned(), SoundEntry::new("impact_stone"));
    surface_branches.insert("water".to_owned(), SoundEntry::new("impact_water"));
    bank.insert(
        "impact_switch",
        SoundContainer::Switch(SwitchContainer::new(
            "surface",
            surface_branches,
            Some(SoundEntry::new("impact_generic")),
        )),
    );

    bank.insert(
        "engine_blend",
        SoundContainer::Blend(
            BlendContainer::new(
                "rpm",
                vec![
                    BlendLayer::new("eng_low", 0.0, 0.0, 0.5).with_gain(0.8),
                    BlendLayer::new("eng_mid", 0.2, 0.5, 0.8).with_gain(1.0),
                    BlendLayer::new("eng_high", 0.5, 1.0, 1.0).with_gain(1.1),
                ],
            )
            .with_default_param(0.25)
            .with_curve(BlendCurve::SmoothStep),
        ),
    );

    bank
}

#[test]
fn wf2_sound_bank_random_weight_boundaries_and_anti_repeat_shuffle() {
    // 1. Strongly skewed weights + zero/negative/NaN/Inf entries must never pick invalid weights.
    let mut random = RandomContainer::new(
        vec![
            SoundEntry::new("zero").with_weight(0.0),
            SoundEntry::new("neg").with_weight(-10.0),
            SoundEntry::new("nan").with_weight(f32::NAN),
            SoundEntry::new("inf").with_weight(f32::INFINITY),
            SoundEntry::new("heavy").with_weight(100.0),
            SoundEntry::new("light").with_weight(1.0),
        ],
        DEFAULT_SOUND_BANK_SEED,
        1,
    );

    let mut last_clip = String::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..40 {
        let picked = random.select_next().expect("must pick valid entry");
        assert!(picked.clip_id == "heavy" || picked.clip_id == "light");
        assert_ne!(
            picked.clip_id, last_clip,
            "window=1 must prevent back-to-back repeats"
        );
        *counts.entry(picked.clip_id.clone()).or_insert(0) += 1;
        last_clip = picked.clip_id;
    }
    // With 2 valid entries and anti-repeat window=1, they must strictly alternate.
    assert_eq!(counts.get("heavy"), Some(&20));
    assert_eq!(counts.get("light"), Some(&20));

    // 2. Window larger than entry count clamps safely to len - 1 without stalling.
    let mut oversized_window = RandomContainer::new(
        vec![
            SoundEntry::new("a"),
            SoundEntry::new("b"),
            SoundEntry::new("c"),
        ],
        12345,
        10,
    );
    let mut ring: Vec<String> = Vec::new();
    for _ in 0..24 {
        let picked = oversized_window
            .select_next()
            .expect("clamped anti-repeat window must still produce draws");
        let check_len = ring.len().min(2);
        for prev in &ring[ring.len() - check_len..] {
            assert_ne!(prev, &picked.clip_id);
        }
        ring.push(picked.clip_id);
    }

    // 3. Single-entry random container with no_repeat_history > 0 still resolves safely.
    let mut single = RandomContainer::new(vec![SoundEntry::new("solo")], 7, 3);
    for _ in 0..5 {
        assert_eq!(single.select_next().expect("solo").clip_id, "solo");
    }
}

#[test]
fn wf2_sound_bank_sequence_switch_and_blend_edge_cases() {
    // Sequence: empty, 2-element ping-pong, and reset.
    let mut empty_seq = SequenceContainer::new(Vec::new(), SequenceMode::Loop);
    assert!(empty_seq.select_next().is_none());

    let mut two_pp = SequenceContainer::new(
        vec![SoundEntry::new("p0"), SoundEntry::new("p1")],
        SequenceMode::PingPong,
    );
    let seq: Vec<String> = (0..5)
        .map(|_| two_pp.select_next().expect("two ping-pong").clip_id)
        .collect();
    assert_eq!(seq, vec!["p0", "p1", "p0", "p1", "p0"]);
    two_pp.reset();
    assert_eq!(two_pp.select_next().expect("reset").clip_id, "p0");

    // Switch: internal active_state vs context override vs default fallback.
    let mut branches = BTreeMap::new();
    branches.insert("snow".to_owned(), SoundEntry::new("step_snow"));
    branches.insert("sand".to_owned(), SoundEntry::new("step_sand"));
    let mut sw = SwitchContainer::new("terrain", branches, Some(SoundEntry::new("step_fallback")));
    sw.set_active_state(Some("snow".to_owned()));
    assert_eq!(
        sw.resolve(&SoundEvalContext::new())
            .expect("active state")
            .clip_id,
        "step_snow"
    );
    assert_eq!(
        sw.resolve(&SoundEvalContext::new().with_switch("terrain", "sand"))
            .expect("ctx override")
            .clip_id,
        "step_sand"
    );
    assert_eq!(
        sw.resolve(&SoundEvalContext::new().with_switch("terrain", "unknown"))
            .expect("default fallback")
            .clip_id,
        "step_fallback"
    );

    // Blend: inverted bounds, non-finite inputs, unnormalized mode, and empty blend.
    let empty_blend = BlendContainer::new("speed", Vec::new());
    assert!(
        empty_blend
            .resolve(&SoundEvalContext::new().with_param("speed", 0.5))
            .is_empty()
    );

    let blend = BlendContainer::new(
        "speed",
        vec![
            // Intentionally reversed min/max bounds -> sanitized to [0.0, 1.0].
            BlendLayer::new("reversed", 1.0, 0.5, 0.0),
            BlendLayer::new("nan_layer", 0.0, f32::NAN, 1.0),
            BlendLayer::new("inf_layer", f32::NEG_INFINITY, 0.5, 1.0),
        ],
    )
    .with_default_param(0.5)
    .with_curve(BlendCurve::SmoothStep)
    .with_normalize_weights(false);

    let at_peak = blend.resolve(&SoundEvalContext::new().with_param("speed", 0.5));
    assert_eq!(at_peak.len(), 1);
    assert_eq!(at_peak[0].clip_id, "reversed");
    assert!((at_peak[0].weight - 1.0).abs() < 1e-6);

    let at_nan = blend.resolve(&SoundEvalContext::new().with_param("speed", f32::NAN));
    let at_neg_inf = blend.resolve(&SoundEvalContext::new().with_param("speed", f32::NEG_INFINITY));
    assert_eq!(at_nan, at_peak);
    assert_eq!(at_neg_inf, at_peak);
}

#[test]
fn wf2_quantizer_beat_subdivision_bar_alignment_and_non_divisible_bpm() {
    // 1. Sample clock: 48_000 Hz, 120 BPM, 3/4 meter, 4 subdivisions/beat:
    //    beat = 24_000, subdiv = 6_000, bar (3 beats) = 72_000.
    let cfg_34 = QuantizerClockConfig {
        tick_rate_hz: 48_000,
        bpm: 120.0,
        time_signature: TimeSignature::THREE_FOUR,
        subdivisions_per_beat: 4,
        max_queue_capacity: 32,
        overflow_policy: QueueOverflowPolicy::DropNewest,
    };
    assert_eq!(
        cfg_34.compute_trigger_tick(0, QuantizeMode::NextSubdivision),
        6_000
    );
    assert_eq!(
        cfg_34.compute_trigger_tick(0, QuantizeMode::NextBeat),
        24_000
    );
    assert_eq!(
        cfg_34.compute_trigger_tick(0, QuantizeMode::NextBar),
        72_000
    );
    assert_eq!(
        cfg_34.compute_trigger_tick(71_999, QuantizeMode::NextBar),
        72_000
    );
    assert_eq!(
        cfg_34.compute_trigger_tick(72_000, QuantizeMode::NextBar),
        144_000
    );

    // 2. Non-divisible frame clock: 60 Hz, 130 BPM, 4/4, 4 subdivisions/beat.
    //    Ensure strictly increasing boundaries without cumulative drift.
    let cfg_130 = QuantizerClockConfig {
        tick_rate_hz: 60,
        bpm: 130.0,
        time_signature: TimeSignature::FOUR_FOUR,
        subdivisions_per_beat: 4,
        max_queue_capacity: 32,
        overflow_policy: QueueOverflowPolicy::DropNewest,
    };
    let mut tick = 0u64;
    let mut beat_ticks = Vec::new();
    for _ in 0..13 {
        let next = cfg_130.compute_trigger_tick(tick, QuantizeMode::NextBeat);
        assert!(next > tick);
        beat_ticks.push(next);
        tick = next;
    }
    // 13 beats at 130 BPM = 6 seconds = 360 ticks exactly at 60 Hz!
    assert_eq!(*beat_ticks.last().expect("13th beat"), 360);

    // 3. Invalid config degradation (NaN, Inf, 0, negative, over-max BPM).
    let clamped_high = QuantizerClockConfig {
        tick_rate_hz: 0,
        bpm: 999.0,
        time_signature: TimeSignature::new(0, 3),
        subdivisions_per_beat: 0,
        max_queue_capacity: 0,
        overflow_policy: QueueOverflowPolicy::DropNewest,
    }
    .sanitized();
    assert_eq!(clamped_high.tick_rate_hz, DEFAULT_QUANTIZER_TICK_RATE_HZ);
    assert!((clamped_high.bpm - MAX_QUANTIZER_BPM).abs() < 1e-6);
    assert_eq!(clamped_high.time_signature, TimeSignature::new(1, 4));
    assert_eq!(clamped_high.subdivisions_per_beat, 1);

    let clamped_low = QuantizerClockConfig {
        bpm: 1.0,
        ..QuantizerClockConfig::default()
    }
    .sanitized();
    assert!((clamped_low.bpm - MIN_QUANTIZER_BPM).abs() < 1e-6);

    let neg_bpm = QuantizerClockConfig {
        bpm: -120.0,
        ..QuantizerClockConfig::default()
    }
    .sanitized();
    assert!((neg_bpm.bpm - DEFAULT_QUANTIZER_BPM).abs() < 1e-6);
}

#[test]
fn wf2_quantizer_queue_overflow_policies_cancellation_and_total_ordering() {
    let mut bank = build_demo_bank(DEFAULT_SOUND_BANK_SEED);

    // 1. Zero-capacity queue rejects immediately without panicking.
    let mut zero_cap = BeatQuantizedScheduler::new(QuantizerClockConfig {
        max_queue_capacity: 0,
        ..QuantizerClockConfig::default()
    });
    assert!(matches!(
        zero_cap.schedule(QuantizedTriggerRequest::new(
            "footstep_random",
            QuantizeMode::Immediate
        )),
        ScheduleOutcome::DroppedOverflow { .. }
    ));
    assert_eq!(zero_cap.pending_count(), 0);
    assert_eq!(zero_cap.dropped_overflow_count(), 1);

    // 2. DropFurthest trims the latest trigger_tick when an earlier trigger arrives.
    let mut furthest = BeatQuantizedScheduler::new(QuantizerClockConfig {
        tick_rate_hz: 60,
        bpm: 120.0, // subdiv=15 (subdiv=2), beat=30, bar=120
        time_signature: TimeSignature::FOUR_FOUR,
        subdivisions_per_beat: 2,
        max_queue_capacity: 2,
        overflow_policy: QueueOverflowPolicy::DropFurthest,
    });
    let r_bar = furthest.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextBar,
    ));
    let r_beat = furthest.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextBeat,
    ));
    assert!(matches!(
        r_bar,
        ScheduleOutcome::Scheduled {
            sequence_id: 1,
            trigger_tick: 120,
            ..
        }
    ));
    assert!(matches!(
        r_beat,
        ScheduleOutcome::Scheduled {
            sequence_id: 2,
            trigger_tick: 30,
            ..
        }
    ));

    // Scheduling an earlier trigger (NextSubdivision @ 15) evicts the furthest (seq 1 @ 120).
    let r_sub = furthest.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextSubdivision,
    ));
    assert!(matches!(
        r_sub,
        ScheduleOutcome::Scheduled {
            sequence_id: 3,
            trigger_tick: 15,
            evicted_sequence_id: Some(1)
        }
    ));

    // Scheduling a later trigger (NextBar @ 120) is rejected because it is furthest.
    let r_rejected = furthest.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextBar,
    ));
    assert!(matches!(
        r_rejected,
        ScheduleOutcome::DroppedOverflow {
            rejected_sequence_id: 4,
            ..
        }
    ));

    // Cancel by container removes matching items cleanly.
    assert_eq!(furthest.cancel_container("combo_ping_pong"), 2);
    assert_eq!(furthest.pending_count(), 0);

    // 3. Strict (trigger_tick, sequence_id) ordering across Immediate, Subdivision, Beat, Bar.
    let mut sched = BeatQuantizedScheduler::new(QuantizerClockConfig {
        tick_rate_hz: 60,
        bpm: 120.0,
        time_signature: TimeSignature::FOUR_FOUR,
        subdivisions_per_beat: 2,
        max_queue_capacity: 16,
        overflow_policy: QueueOverflowPolicy::DropNewest,
    });

    sched.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextBar,
    )); // (120, 1)
    sched.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextBeat,
    )); // (30, 2)
    sched.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::Immediate,
    )); // (0, 3)
    sched.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextBeat,
    )); // (30, 4)
    sched.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::Immediate,
    )); // (0, 5)
    sched.schedule(QuantizedTriggerRequest::new(
        "combo_ping_pong",
        QuantizeMode::NextSubdivision,
    )); // (15, 6)

    // Backwards advance_to must not move clock backwards, still drains Immediate at tick 0.
    let at_zero = sched.advance_to(0, &mut bank);
    let zero_order: Vec<(u64, u64)> = at_zero
        .iter()
        .map(|d| (d.trigger_tick, d.sequence_id))
        .collect();
    assert_eq!(zero_order, vec![(0, 3), (0, 5)]);

    let rest = sched.advance_to(120, &mut bank);
    let rest_order: Vec<(u64, u64)> = rest
        .iter()
        .map(|d| (d.trigger_tick, d.sequence_id))
        .collect();
    assert_eq!(rest_order, vec![(15, 6), (30, 2), (30, 4), (120, 1)]);
}

#[test]
fn wf2_sound_bank_and_quantizer_bit_identical_determinism_across_runs() {
    fn run_simulation() -> (u64, u64, Vec<u64>) {
        let mut bank = build_demo_bank(0xDEAD_BEEF_CAFE_BABEu64);
        let mut scheduler = BeatQuantizedScheduler::new(QuantizerClockConfig {
            tick_rate_hz: 48_000,
            bpm: 128.0,
            time_signature: TimeSignature::FOUR_FOUR,
            subdivisions_per_beat: 4,
            max_queue_capacity: 64,
            overflow_policy: QueueOverflowPolicy::DropOldest,
        });

        let mut dispatch_hashes = Vec::new();
        for step in 0..20u64 {
            let ctx = SoundEvalContext::new()
                .with_switch(
                    "surface",
                    if step % 3 == 0 {
                        "wood"
                    } else if step % 3 == 1 {
                        "stone"
                    } else {
                        "mud"
                    },
                )
                .with_param(
                    "rpm",
                    if step % 7 == 0 {
                        f32::NAN
                    } else {
                        (step as f32) / 20.0
                    },
                );

            let mode = match step % 4 {
                0 => QuantizeMode::Immediate,
                1 => QuantizeMode::NextSubdivision,
                2 => QuantizeMode::NextBeat,
                _ => QuantizeMode::NextBar,
            };

            let container = match step % 4 {
                0 => "footstep_random",
                1 => "combo_ping_pong",
                2 => "impact_switch",
                _ => "engine_blend",
            };

            let _ =
                scheduler.schedule(QuantizedTriggerRequest::new(container, mode).with_context(ctx));
            let fired = scheduler.advance_by(4_800, &mut bank);
            for item in fired {
                dispatch_hashes.push(item.state_hash());
            }
        }

        let tail = scheduler.advance_by(200_000, &mut bank);
        for item in tail {
            dispatch_hashes.push(item.state_hash());
        }

        (bank.state_hash(), scheduler.state_hash(), dispatch_hashes)
    }

    let baseline = run_simulation();
    assert!(!baseline.2.is_empty());
    for _ in 0..5 {
        assert_eq!(run_simulation(), baseline);
    }
}
