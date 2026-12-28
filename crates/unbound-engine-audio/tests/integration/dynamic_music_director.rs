use unbound_engine_audio::{
    DynamicMusicDirector, INTENSITY_BPS_MAX, IntensityState, IntensityTier, MICRO_BEATS_PER_BEAT,
    MusicDirectorCommand, MusicDirectorError, MusicQuantizeGrid, MusicSegmentDef, MusicSegmentId,
    MusicStemId, SegmentQuantizeBoundary, StemTrackDef, StingerId, StingerTrigger, WEIGHT_BPS_MAX,
    hash_director_commands,
};
use unbound_engine_core::PieParticipant;

const SEG_EXPLORE: MusicSegmentId = MusicSegmentId::new(10);
const SEG_BRIDGE: MusicSegmentId = MusicSegmentId::new(20);
const SEG_COMBAT: MusicSegmentId = MusicSegmentId::new(30);
const SEG_BOSS: MusicSegmentId = MusicSegmentId::new(40);

const STEM_BASE: MusicStemId = MusicStemId::new(1);
const STEM_PERC: MusicStemId = MusicStemId::new(2);
const STEM_LEAD: MusicStemId = MusicStemId::new(3);

fn build_adaptive_director(reverse_registration: bool) -> DynamicMusicDirector {
    let grid = MusicQuantizeGrid::new(120_000, 4, 4, 60).expect("valid 120 BPM 4/4 @ 60Hz");

    let mut explore =
        MusicSegmentDef::new(SEG_EXPLORE, "explore", grid, 4, true).expect("explore segment");
    explore.add_exit_cue(4).expect("cue 4");
    explore.add_exit_cue(8).expect("cue 8");
    explore.add_exit_cue(12).expect("cue 12");

    let mut bridge =
        MusicSegmentDef::new(SEG_BRIDGE, "combat_intro_bridge", grid, 1, false).expect("bridge");
    bridge.add_exit_cue(4).expect("bridge cue 4");

    let mut combat =
        MusicSegmentDef::new(SEG_COMBAT, "combat", grid, 4, true).expect("combat segment");
    combat.add_exit_cue(8).expect("combat cue 8");
    combat.add_exit_cue(16).expect("combat cue 16");

    let mut boss = MusicSegmentDef::new(SEG_BOSS, "boss", grid, 2, true).expect("boss segment");
    boss.add_exit_cue(4).expect("boss cue 4");

    let explore_stems = [
        StemTrackDef::new(STEM_BASE, "bgm/explore_pad.ogg", 0, 10_000, 10_000)
            .with_fade_ticks(10, 10),
        StemTrackDef::new(STEM_PERC, "bgm/explore_perc.ogg", 3_500, 10_000, 8_000)
            .with_fade_ticks(20, 15),
        StemTrackDef::new(STEM_LEAD, "bgm/explore_lead.ogg", 7_000, 10_000, 9_000)
            .with_fade_ticks(12, 12),
    ];
    let combat_stems = [
        StemTrackDef::new(STEM_BASE, "bgm/combat_bass.ogg", 0, 10_000, 10_000)
            .with_fade_ticks(8, 8),
        StemTrackDef::new(STEM_PERC, "bgm/combat_drums.ogg", 2_000, 10_000, 10_000)
            .with_fade_ticks(10, 10),
        StemTrackDef::new(STEM_LEAD, "bgm/combat_brass.ogg", 6_500, 10_000, 9_500)
            .with_fade_ticks(15, 15),
    ];
    let bridge_stems = [
        StemTrackDef::new(STEM_BASE, "bgm/bridge_riser.ogg", 0, 10_000, 10_000)
            .with_fade_ticks(0, 0),
    ];
    let boss_stems = [
        StemTrackDef::new(STEM_BASE, "bgm/boss_choir.ogg", 0, 10_000, 10_000).with_fade_ticks(6, 6),
    ];

    if reverse_registration {
        for stem in explore_stems.into_iter().rev() {
            explore.add_stem(stem).expect("stem");
        }
        for stem in combat_stems.into_iter().rev() {
            combat.add_stem(stem).expect("stem");
        }
    } else {
        for stem in explore_stems {
            explore.add_stem(stem).expect("stem");
        }
        for stem in combat_stems {
            combat.add_stem(stem).expect("stem");
        }
    }
    for stem in bridge_stems {
        bridge.add_stem(stem).expect("bridge stem");
    }
    for stem in boss_stems {
        boss.add_stem(stem).expect("boss stem");
    }

    let mut director = DynamicMusicDirector::new();
    let segments = [explore, bridge, combat, boss];
    if reverse_registration {
        for seg in segments.into_iter().rev() {
            director.register_segment(seg).expect("register");
        }
    } else {
        for seg in segments {
            director.register_segment(seg).expect("register");
        }
    }
    director
}

#[test]
fn vertical_remixing_fades_stems_smoothly_and_deterministically() {
    let mut director = build_adaptive_director(false);
    director.set_intensity(IntensityState::from_bps(1_000));
    director.start_segment(SEG_EXPLORE).expect("start");

    assert_eq!(director.stem_weight_bps(STEM_BASE), Some(10_000));
    assert_eq!(director.stem_weight_bps(STEM_PERC), Some(0));
    assert_eq!(director.stem_weight_bps(STEM_LEAD), Some(0));

    // Raise intensity into Tension -> STEM_PERC fades from 0 to 8_000 over 20 ticks.
    director.set_intensity(IntensityState::from_bps(5_000));
    assert_eq!(director.intensity().tier(), IntensityTier::Tension);

    let mut prev_perc = 0_u16;
    for t in 1..=20 {
        let out = director.tick();
        let perc = director.stem_weight_bps(STEM_PERC).expect("perc stem");
        assert!(
            perc >= prev_perc,
            "perc weight must increase monotonically on tick {t}"
        );
        prev_perc = perc;
        assert_eq!(out.command_hash, hash_director_commands(&out.commands));
    }
    assert_eq!(director.stem_weight_bps(STEM_PERC), Some(8_000));
    assert_eq!(director.stem_weight_bps(STEM_LEAD), Some(0));

    // Drop intensity back to Calm -> STEM_PERC fades out over 15 ticks to 0.
    director.set_intensity(IntensityState::from_bps(500));
    let mut prev_perc = 8_000_u16;
    for t in 1..=15 {
        let _ = director.tick();
        let perc = director.stem_weight_bps(STEM_PERC).expect("perc stem");
        assert!(
            perc <= prev_perc,
            "perc weight must decrease monotonically on tick {t}"
        );
        prev_perc = perc;
    }
    assert_eq!(director.stem_weight_bps(STEM_PERC), Some(0));
}

#[test]
fn horizontal_quantized_transitions_bridge_and_pending_override() {
    let mut director = build_adaptive_director(false);
    director.start_segment(SEG_EXPLORE).expect("start explore");

    // Advance 10 ticks (1/3 of a beat at 120 BPM @ 60 Hz, where 1 beat = 30 ticks).
    for _ in 0..10 {
        let _ = director.tick();
    }

    // Request a NextBar transition to BOSS, then overwrite it mid-flight with an ExitCue
    // transition to COMBAT via SEG_BRIDGE.
    director
        .request_transition(SEG_BOSS, SegmentQuantizeBoundary::NextBar, None)
        .expect("queue boss");
    director
        .request_transition(
            SEG_COMBAT,
            SegmentQuantizeBoundary::ExitCue,
            Some(SEG_BRIDGE),
        )
        .expect("override with combat via bridge");

    assert_eq!(
        director.pending_transition().map(|p| p.target_segment),
        Some(SEG_COMBAT)
    );

    // At 120 BPM @ 60 Hz, 4 beats (exit cue 4) = 120 ticks total.
    // We already ran 10 ticks; ticks 11..119 must stay on SEG_EXPLORE.
    for _ in 11..120 {
        let out = director.tick();
        assert_eq!(out.active_segment, Some(SEG_EXPLORE));
    }

    // Tick 120 crosses beat 4 (exit cue 4) -> enters SEG_BRIDGE.
    let bridge_tick = director.tick();
    assert_eq!(bridge_tick.active_segment, Some(SEG_BRIDGE));
    assert_eq!(director.post_transition_target(), Some(SEG_COMBAT));
    assert!(bridge_tick.commands.iter().any(|cmd| matches!(
        cmd,
        MusicDirectorCommand::SwitchSegment {
            from_segment: Some(SEG_EXPLORE),
            to_segment: SEG_BRIDGE,
            is_transition_bridge: true,
            boundary: SegmentQuantizeBoundary::ExitCue,
            ..
        }
    )));

    // Bridge is 1 bar (4 beats = 120 ticks). Ticks 1..119 stay in bridge, tick 120 enters COMBAT.
    for _ in 1..120 {
        let out = director.tick();
        assert_eq!(out.active_segment, Some(SEG_BRIDGE));
    }
    let combat_tick = director.tick();
    assert_eq!(combat_tick.active_segment, Some(SEG_COMBAT));
    assert_eq!(director.post_transition_target(), None);
    assert!(combat_tick.commands.iter().any(|cmd| matches!(
        cmd,
        MusicDirectorCommand::SwitchSegment {
            from_segment: Some(SEG_BRIDGE),
            to_segment: SEG_COMBAT,
            is_transition_bridge: false,
            ..
        }
    )));
}

#[test]
fn stinger_triggers_align_to_beat_and_bar_boundaries() {
    let mut director = build_adaptive_director(false);
    director.start_segment(SEG_EXPLORE).expect("start explore");

    director.trigger_stinger(StingerTrigger::new(
        StingerId::new(101),
        "sfx/stinger_beat.ogg",
        SegmentQuantizeBoundary::NextBeat,
        9_500,
        3_000,
    ));
    director.trigger_stinger(StingerTrigger::new(
        StingerId::new(202),
        "sfx/stinger_bar.ogg",
        SegmentQuantizeBoundary::NextBar,
        WEIGHT_BPS_MAX,
        5_000,
    ));

    let mut beat_stinger_tick = None;
    let mut bar_stinger_tick = None;

    for tick_idx in 1..=130 {
        let out = director.tick();
        for cmd in &out.commands {
            if let MusicDirectorCommand::TriggerStinger { stinger_id, .. } = cmd {
                if *stinger_id == StingerId::new(101) {
                    beat_stinger_tick = Some(tick_idx);
                } else if *stinger_id == StingerId::new(202) {
                    bar_stinger_tick = Some(tick_idx);
                }
            }
        }
    }

    // 120 BPM @ 60 Hz -> 1 beat = 30 ticks, 1 bar (4 beats) = 120 ticks.
    assert_eq!(beat_stinger_tick, Some(30));
    assert_eq!(bar_stinger_tick, Some(120));
    assert_eq!(director.pending_stinger_count(), 0);
}

#[test]
fn boundary_defenses_reject_invalid_inputs_without_panicking() {
    assert_eq!(
        MusicQuantizeGrid::new(0, 4, 4, 60),
        Err(MusicDirectorError::InvalidBpm { bpm_milli: 0 })
    );
    assert_eq!(
        MusicQuantizeGrid::new(120_000, 0, 4, 60),
        Err(MusicDirectorError::InvalidTimeSignature {
            beats_per_bar: 0,
            beat_unit: 4,
        })
    );
    assert_eq!(
        MusicQuantizeGrid::new(120_000, 4, 6, 60),
        Err(MusicDirectorError::InvalidTimeSignature {
            beats_per_bar: 4,
            beat_unit: 6,
        })
    );

    let grid = MusicQuantizeGrid::new(120_000, 4, 4, 60).expect("valid grid");
    assert_eq!(
        MusicSegmentDef::new(SEG_EXPLORE, "bad", grid, 0, true),
        Err(MusicDirectorError::InvalidBarCount { bar_count: 0 })
    );
    let mut seg = MusicSegmentDef::new(SEG_EXPLORE, "ok", grid, 2, true).expect("valid seg");
    assert_eq!(
        seg.add_exit_cue(99),
        Err(MusicDirectorError::InvalidExitCue {
            cue_beat: 99,
            total_beats: 8,
        })
    );

    let mut director = build_adaptive_director(false);
    let dangling = MusicSegmentId::new(9_999);
    assert_eq!(
        director.start_segment(dangling),
        Err(MusicDirectorError::UnknownSegment {
            segment_id: dangling,
        })
    );
    assert_eq!(
        director.request_transition(dangling, SegmentQuantizeBoundary::NextBeat, None),
        Err(MusicDirectorError::UnknownSegment {
            segment_id: dangling,
        })
    );
    assert_eq!(
        director.request_transition(
            SEG_COMBAT,
            SegmentQuantizeBoundary::NextBeat,
            Some(dangling)
        ),
        Err(MusicDirectorError::UnknownTransitionSegment {
            segment_id: dangling,
        })
    );

    // Non-finite intensity rejected strictly without mutating state.
    director.set_intensity(IntensityState::from_bps(4_200));
    assert_eq!(
        director.set_intensity_f32(f32::NAN),
        Err(MusicDirectorError::NonFiniteIntensity)
    );
    assert_eq!(
        director.set_intensity_f32(f32::INFINITY),
        Err(MusicDirectorError::NonFiniteIntensity)
    );
    assert_eq!(
        director.set_intensity_f32(f32::NEG_INFINITY),
        Err(MusicDirectorError::NonFiniteIntensity)
    );
    assert_eq!(director.intensity().level_bps(), 4_200);

    // Sanitized helper clamps NaN/Inf to 0 and finite > 1.0 to INTENSITY_BPS_MAX.
    assert_eq!(
        director.set_intensity_f32_sanitized(f32::NAN).level_bps(),
        0
    );
    assert_eq!(
        director.set_intensity_f32_sanitized(2.5).level_bps(),
        INTENSITY_BPS_MAX
    );
}

#[test]
fn blake3_determinism_order_independent_and_500_tick_dual_run_bit_identical() {
    let mut run_a = build_adaptive_director(false);
    let mut run_b = build_adaptive_director(true);

    // Registration order must not affect initial state hash.
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    run_a.start_segment(SEG_EXPLORE).expect("start a");
    run_b.start_segment(SEG_EXPLORE).expect("start b");
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.command_hash(), run_b.command_hash());

    for tick_idx in 1..=500 {
        match tick_idx {
            40 => {
                run_a.set_intensity(IntensityState::from_bps(5_500));
                run_b.set_intensity(IntensityState::from_bps(5_500));
            }
            85 => {
                run_a.trigger_stinger(StingerTrigger::new(
                    StingerId::new(1),
                    "sfx/alert.ogg",
                    SegmentQuantizeBoundary::NextBeat,
                    8_500,
                    2_500,
                ));
                run_b.trigger_stinger(StingerTrigger::new(
                    StingerId::new(1),
                    "sfx/alert.ogg",
                    SegmentQuantizeBoundary::NextBeat,
                    8_500,
                    2_500,
                ));
            }
            100 => {
                run_a
                    .request_transition(
                        SEG_COMBAT,
                        SegmentQuantizeBoundary::ExitCue,
                        Some(SEG_BRIDGE),
                    )
                    .expect("req a");
                run_b
                    .request_transition(
                        SEG_COMBAT,
                        SegmentQuantizeBoundary::ExitCue,
                        Some(SEG_BRIDGE),
                    )
                    .expect("req b");
            }
            260 => {
                run_a.set_intensity(IntensityState::from_bps(9_200));
                run_b.set_intensity(IntensityState::from_bps(9_200));
            }
            380 => {
                run_a
                    .request_transition(SEG_BOSS, SegmentQuantizeBoundary::NextBar, None)
                    .expect("boss a");
                run_b
                    .request_transition(SEG_BOSS, SegmentQuantizeBoundary::NextBar, None)
                    .expect("boss b");
            }
            _ => {}
        }

        let out_a = run_a.tick();
        let out_b = run_b.tick();
        assert_eq!(
            out_a.command_hash, out_b.command_hash,
            "command_hash diverged at tick {tick_idx}"
        );
        assert_eq!(
            out_a.state_hash, out_b.state_hash,
            "state_hash diverged at tick {tick_idx}"
        );
        assert_eq!(out_a.commands, out_b.commands);
    }

    assert_eq!(run_a.active_segment(), Some(SEG_BOSS));
    assert_eq!(run_a.state_hash(), run_b.state_hash());
}

#[test]
fn pie_participant_exit_leaves_zero_residue() {
    let mut director = build_adaptive_director(false);
    director.set_intensity(IntensityState::from_bps(2_500));
    director.start_segment(SEG_EXPLORE).expect("start");
    for _ in 0..45 {
        let _ = director.tick();
    }

    let pre_pie_hash = <DynamicMusicDirector as PieParticipant>::state_hash(&director);
    let pre_pie_pos = director.current_position();
    let pre_pie_weights = director.stem_weights_bps();
    assert_eq!(director.participant_name(), "dynamic_music_director");

    // Enter PIE: capture snapshot, mutate heavily (pending transition, stingers, stem ramps).
    director.capture_pie_snapshot();
    director.set_intensity(IntensityState::from_bps(9_500));
    director
        .request_transition(
            SEG_COMBAT,
            SegmentQuantizeBoundary::NextBar,
            Some(SEG_BRIDGE),
        )
        .expect("queue transition in PIE");
    director.trigger_stinger(StingerTrigger::new(
        StingerId::new(77),
        "sfx/pie_hit.ogg",
        SegmentQuantizeBoundary::NextBar,
        9_000,
        4_000,
    ));
    for _ in 0..25 {
        let _ = director.tick();
    }
    assert_ne!(director.state_hash(), pre_pie_hash);
    assert!(director.pending_transition().is_some());
    assert_eq!(director.pending_stinger_count(), 1);

    // Exit PIE: reset + restore must leave zero residue.
    director.reset_pie_state();
    assert_eq!(director.active_segment(), None);
    assert_eq!(director.pending_transition(), None);
    assert_eq!(director.pending_stinger_count(), 0);
    assert!(director.stem_weights_bps().is_empty());

    director.restore_pie_snapshot();
    assert_eq!(director.state_hash(), pre_pie_hash);
    assert_eq!(director.current_position(), pre_pie_pos);
    assert_eq!(director.stem_weights_bps(), pre_pie_weights);
    assert_eq!(director.pending_transition(), None);
    assert_eq!(director.pending_stinger_count(), 0);
    assert_eq!(
        director.current_position().map(|p| p.segment_micro_beat),
        Some(1_500_000)
    );
    assert_eq!(MICRO_BEATS_PER_BEAT, 1_000_000);
}
