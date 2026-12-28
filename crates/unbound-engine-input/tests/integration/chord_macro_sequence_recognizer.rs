use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    CHORD_MACRO_SEQUENCE_RECOGNIZER_HASH_DOMAIN, ChordMacroDefinition, ChordMacroError,
    ChordMacroId, ChordMacroSequenceRecognizer, ChordMacroStep, MacroConsumePolicy,
    MacroInputFrame,
};

const BIT_UP: u64 = 1 << 0;
const BIT_DOWN: u64 = 1 << 1;
const BIT_LEFT: u64 = 1 << 2;
const BIT_RIGHT: u64 = 1 << 3;
const BIT_LIGHT: u64 = 1 << 4;
const BIT_HEAVY: u64 = 1 << 5;
const BIT_GUARD: u64 = 1 << 6;

#[test]
fn integration_multi_step_chord_arbitration_consume_policies_and_cooldown() {
    let mut rec = ChordMacroSequenceRecognizer::with_buffer_capacity(32)
        .unwrap_or_else(|err| panic!("recognizer init failed: {err}"));

    let super_combo = ChordMacroId::new(1001);
    let ex_chord = ChordMacroId::new(1002);
    let preserve_observer = ChordMacroId::new(1003);
    let flush_all = ChordMacroId::new(1004);

    // Highest priority: Down -> Right -> (Light + Heavy chord within 2 frames), cooldown 10 frames.
    assert_eq!(
        rec.register_macro(
            ChordMacroDefinition::new(
                super_combo,
                vec![
                    ChordMacroStep::single(BIT_DOWN, 0),
                    ChordMacroStep::single(BIT_RIGHT, 8),
                    ChordMacroStep::chord(BIT_LIGHT | BIT_HEAVY, 2, 8),
                ],
            )
            .with_priority(20)
            .with_consume_policy(MacroConsumePolicy::ConsumeMatchedEvents)
            .with_cooldown_frames(10),
        ),
        Ok(())
    );

    // Lower priority: standalone Light + Heavy chord.
    assert_eq!(
        rec.register_macro(
            ChordMacroDefinition::new(
                ex_chord,
                vec![ChordMacroStep::chord(BIT_LIGHT | BIT_HEAVY, 2, 0)],
            )
            .with_priority(5)
            .with_consume_policy(MacroConsumePolicy::ConsumeMatchedEvents),
        ),
        Ok(())
    );

    // Observer with PreserveBuffer at priority 25 watching Right -> Light.
    assert_eq!(
        rec.register_macro(
            ChordMacroDefinition::new(
                preserve_observer,
                vec![
                    ChordMacroStep::single(BIT_RIGHT, 0),
                    ChordMacroStep::single(BIT_LIGHT, 8),
                ],
            )
            .with_priority(25)
            .with_consume_policy(MacroConsumePolicy::PreserveBuffer),
        ),
        Ok(())
    );

    // Flush-all policy macro: Up + Guard.
    assert_eq!(
        rec.register_macro(
            ChordMacroDefinition::new(
                flush_all,
                vec![ChordMacroStep::chord(BIT_UP | BIT_GUARD, 1, 0)],
            )
            .with_priority(30)
            .with_consume_policy(MacroConsumePolicy::ConsumeUpToMatchFrame),
        ),
        Ok(())
    );

    assert_eq!(
        rec.push_frame(MacroInputFrame::press(10, BIT_DOWN)),
        Ok(Vec::new())
    );
    assert_eq!(
        rec.push_frame(MacroInputFrame::press(14, BIT_RIGHT)),
        Ok(Vec::new())
    );

    // Frame 18: Light arrives -> triggers preserve_observer without consuming buffer!
    let m_preserve = rec
        .push_frame(MacroInputFrame::press(18, BIT_LIGHT))
        .unwrap_or_else(|err| panic!("push failed: {err}"));
    assert_eq!(m_preserve.len(), 1);
    assert_eq!(m_preserve[0].macro_id, preserve_observer);
    assert_eq!(
        m_preserve[0].consume_policy,
        MacroConsumePolicy::PreserveBuffer
    );

    // Frame 19: Heavy arrives -> super_combo wins over ex_chord and consumes the matched events.
    let m_super = rec
        .push_frame(MacroInputFrame::press(19, BIT_HEAVY))
        .unwrap_or_else(|err| panic!("push failed: {err}"));
    assert_eq!(m_super.len(), 1);
    assert_eq!(m_super[0].macro_id, super_combo);
    assert_eq!(m_super[0].start_frame, 10);
    assert_eq!(m_super[0].triggered_frame, 19);
    assert_eq!(rec.trigger_count(super_combo), 1);
    assert_eq!(rec.trigger_count(ex_chord), 0);

    // Frame 24 (within super_combo cooldown [19, 29)): repeat sequence -> ex_chord wins instead.
    let progress_cd = rec
        .query_progress(super_combo, 24)
        .unwrap_or_else(|| panic!("expected progress"));
    assert!(progress_cd.in_cooldown);

    assert_eq!(
        rec.push_frame(MacroInputFrame::press(21, BIT_DOWN)),
        Ok(Vec::new())
    );
    assert_eq!(
        rec.push_frame(MacroInputFrame::press(22, BIT_RIGHT)),
        Ok(Vec::new())
    );
    let _ = rec
        .push_frame(MacroInputFrame::press(23, BIT_LIGHT))
        .unwrap_or_else(|err| panic!("push failed: {err}"));
    let m_fallback = rec
        .push_frame(MacroInputFrame::press(24, BIT_HEAVY))
        .unwrap_or_else(|err| panic!("push failed: {err}"));
    assert_eq!(m_fallback.len(), 1);
    assert_eq!(m_fallback[0].macro_id, ex_chord);

    // ConsumeUpToMatchFrame wipes earlier unconsumed inputs up through the trigger frame.
    assert_eq!(
        rec.push_frame(MacroInputFrame::press(30, BIT_DOWN)),
        Ok(Vec::new())
    );
    let m_flush = rec
        .push_frame(MacroInputFrame::press(32, BIT_UP | BIT_GUARD))
        .unwrap_or_else(|err| panic!("push failed: {err}"));
    assert_eq!(m_flush.len(), 1);
    assert_eq!(m_flush[0].macro_id, flush_all);
    assert!(rec.buffered_frames().all(|entry| entry.consumed));
}

#[test]
fn integration_forbidden_masks_strict_extra_keys_and_all_progress_snapshot() {
    let mut rec = ChordMacroSequenceRecognizer::new();
    let strict_id = ChordMacroId::new(2001);
    let guard_forbidden_id = ChordMacroId::new(2002);

    assert_eq!(
        rec.register_macro(
            ChordMacroDefinition::new(
                strict_id,
                vec![
                    ChordMacroStep::single(BIT_LEFT, 0),
                    ChordMacroStep::single(BIT_LIGHT, 5),
                ],
            )
            .with_allow_extra_keys(false),
        ),
        Ok(())
    );
    assert_eq!(
        rec.register_macro(ChordMacroDefinition::new(
            guard_forbidden_id,
            vec![ChordMacroStep::single(BIT_HEAVY, 0).with_forbidden_mask(BIT_GUARD)],
        )),
        Ok(())
    );

    // Extra key held disqualifies strict_id; forbidden guard held disqualifies guard_forbidden_id.
    assert_eq!(
        rec.push_frame(MacroInputFrame::new(10, BIT_LEFT, BIT_LEFT | BIT_UP)),
        Ok(Vec::new())
    );
    assert_eq!(
        rec.push_frame(MacroInputFrame::new(12, BIT_HEAVY, BIT_HEAVY | BIT_GUARD)),
        Ok(Vec::new())
    );
    assert_eq!(rec.total_matches_emitted(), 0);

    // Clean inputs satisfy both.
    assert_eq!(
        rec.push_frame(MacroInputFrame::press(20, BIT_LEFT)),
        Ok(Vec::new())
    );
    let all_prog = rec.all_progress(22);
    assert_eq!(all_prog.len(), 2);
    assert_eq!(all_prog[&strict_id].completed_steps, 1);
    assert_eq!(all_prog[&strict_id].expires_at_frame, Some(25));

    let m_strict = rec
        .push_frame(MacroInputFrame::press(23, BIT_LIGHT))
        .unwrap_or_else(|err| panic!("push failed: {err}"));
    assert_eq!(m_strict.len(), 1);
    assert_eq!(m_strict[0].macro_id, strict_id);

    let m_guard = rec
        .push_frame(MacroInputFrame::press(24, BIT_HEAVY))
        .unwrap_or_else(|err| panic!("push failed: {err}"));
    assert_eq!(m_guard.len(), 1);
    assert_eq!(m_guard[0].macro_id, guard_forbidden_id);
}

#[test]
fn integration_pie_snapshot_zero_leak_normal_and_panic_rollback() {
    let mut rec = ChordMacroSequenceRecognizer::with_buffer_capacity(16)
        .unwrap_or_else(|err| panic!("init failed: {err}"));
    let base_id = ChordMacroId::new(3001);
    let transient_id = ChordMacroId::new(3002);

    assert_eq!(
        rec.register_macro(
            ChordMacroDefinition::new(
                base_id,
                vec![
                    ChordMacroStep::single(BIT_DOWN, 0),
                    ChordMacroStep::chord(BIT_LIGHT | BIT_HEAVY, 2, 6),
                ],
            )
            .with_priority(10),
        ),
        Ok(())
    );
    assert_eq!(rec.participant_name(), "chord_macro_sequence_recognizer");

    let pre_enter_hash = rec.state_hash();
    let mutate_in_pie = |r: &mut ChordMacroSequenceRecognizer| {
        let _ = r.register_macro(ChordMacroDefinition::new(
            transient_id,
            vec![ChordMacroStep::single(BIT_UP, 0)],
        ));
        let _ = r.push_frame(MacroInputFrame::press(5, BIT_DOWN));
        let _ = r.push_frame(MacroInputFrame::press(7, BIT_LIGHT));
        let _ = r.push_frame(MacroInputFrame::press(8, BIT_HEAVY));
        let _ = r.push_frame(MacroInputFrame::press(9, BIT_UP));
    };

    {
        let participant: &mut dyn PieParticipant = &mut rec;
        participant.capture_pie_snapshot();
    }
    mutate_in_pie(&mut rec);
    assert_ne!(rec.state_hash(), pre_enter_hash);
    assert_eq!(rec.definition_count(), 2);
    assert_eq!(rec.total_matches_emitted(), 2);

    {
        let participant: &mut dyn PieParticipant = &mut rec;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }
    assert_eq!(rec.state_hash(), pre_enter_hash);
    assert_eq!(rec.definition_count(), 1);
    assert!(rec.definition(transient_id).is_none());
    assert_eq!(rec.buffered_len(), 0);
    assert_eq!(rec.total_matches_emitted(), 0);

    // Panic rollback path.
    rec.capture_pie_snapshot();
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        mutate_in_pie(&mut rec);
        panic!("simulated gameplay panic inside PIE");
    }));
    assert!(panic_res.is_err());

    <ChordMacroSequenceRecognizer as PieParticipant>::reset_pie_state(&mut rec);
    rec.restore_pie_snapshot();
    assert_eq!(rec.state_hash(), pre_enter_hash);
    assert_eq!(rec.definition_count(), 1);
    assert_eq!(rec.buffered_len(), 0);
}

#[test]
fn integration_out_of_order_registration_and_batch_determinism_hash() {
    assert_eq!(
        CHORD_MACRO_SEQUENCE_RECOGNIZER_HASH_DOMAIN,
        "unbound.input.chord_macro_sequence_recognizer.v1"
    );

    let defs = [
        ChordMacroDefinition::new(
            ChordMacroId::new(11),
            vec![
                ChordMacroStep::single(BIT_DOWN, 0),
                ChordMacroStep::single(BIT_RIGHT, 5),
                ChordMacroStep::single(BIT_LIGHT, 5),
            ],
        )
        .with_priority(10),
        ChordMacroDefinition::new(
            ChordMacroId::new(22),
            vec![ChordMacroStep::chord(BIT_LIGHT | BIT_HEAVY, 2, 0)],
        )
        .with_priority(10),
        ChordMacroDefinition::new(
            ChordMacroId::new(33),
            vec![ChordMacroStep::single(BIT_UP, 0)],
        )
        .with_priority(5),
    ];

    let mut rec_forward = ChordMacroSequenceRecognizer::new();
    for def in &defs {
        assert_eq!(rec_forward.register_macro(def.clone()), Ok(()));
    }

    let mut rec_reverse = ChordMacroSequenceRecognizer::new();
    for def in defs.iter().rev() {
        assert_eq!(rec_reverse.register_macro(def.clone()), Ok(()));
    }
    assert_eq!(rec_forward.state_hash(), rec_reverse.state_hash());

    let ordered_frames = [
        MacroInputFrame::press(10, BIT_DOWN),
        MacroInputFrame::press(12, BIT_RIGHT),
        MacroInputFrame::press(14, BIT_LIGHT),
        MacroInputFrame::press(20, BIT_UP),
        MacroInputFrame::press(30, BIT_LIGHT),
        MacroInputFrame::press(31, BIT_HEAVY),
    ];
    let scrambled_frames = [
        MacroInputFrame::press(31, BIT_HEAVY),
        MacroInputFrame::press(12, BIT_RIGHT),
        MacroInputFrame::press(20, BIT_UP),
        MacroInputFrame::press(10, BIT_DOWN),
        MacroInputFrame::press(30, BIT_LIGHT),
        MacroInputFrame::press(14, BIT_LIGHT),
    ];

    let matches_a = rec_forward
        .push_frames_sorted(&ordered_frames)
        .unwrap_or_else(|err| panic!("ordered batch failed: {err}"));
    let matches_b = rec_reverse
        .push_frames_sorted(&scrambled_frames)
        .unwrap_or_else(|err| panic!("scrambled batch failed: {err}"));

    assert_eq!(matches_a, matches_b);
    assert_eq!(matches_a.len(), 3);
    assert_eq!(rec_forward.state_hash(), rec_reverse.state_hash());

    // Direct out-of-order single push after frame 31 must fail without mutating state hash.
    let frozen_hash = rec_forward.state_hash();
    assert_eq!(
        rec_forward.push_frame(MacroInputFrame::press(15, BIT_UP)),
        Err(ChordMacroError::NonMonotonicFrame {
            current_frame: 31,
            provided_frame: 15,
        })
    );
    assert_eq!(rec_forward.state_hash(), frozen_hash);
}
