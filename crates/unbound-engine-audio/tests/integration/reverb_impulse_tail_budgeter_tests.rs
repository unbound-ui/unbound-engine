use unbound_engine_audio::{
    ActiveReverbTail, REVERB_IMPULSE_TAIL_BUDGETER_HASH_DOMAIN, ReverbBudgetError,
    ReverbImpulseTailBudgeter, ReverbTailBudgetConfig, ReverbTailId, ReverbTailRequest,
};
use unbound_engine_core::PieParticipant;

#[test]
fn reverb_impulse_tail_budgeter_rejects_invalid_config_and_zero_rt60() {
    assert!(matches!(
        ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
            max_active_tails: 0,
            silence_floor_mdb: -60_000,
        }),
        Err(ReverbBudgetError::InvalidConfig(_))
    ));

    let mut budgeter = ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
        max_active_tails: 4,
        silence_floor_mdb: -60_000,
    })
    .expect("valid config");

    assert!(matches!(
        budgeter.spawn_tail(ReverbTailRequest {
            id: ReverbTailId(1),
            priority: 1,
            initial_level_mdb: 0,
            rt60_ms: 0,
        }),
        Err(ReverbBudgetError::InvalidRequest(_))
    ));
    assert!(budgeter.active_tails().is_empty());
}

#[test]
fn reverb_impulse_tail_budgeter_eviction_tiebreak_and_silence_reclamation() {
    let mut budgeter = ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
        max_active_tails: 3,
        silence_floor_mdb: -60_000,
    })
    .expect("valid config");

    // Fill all 3 slots.
    assert_eq!(
        budgeter.spawn_tail(ReverbTailRequest {
            id: ReverbTailId(100),
            priority: 2,
            initial_level_mdb: -12_000,
            rt60_ms: 2_000,
        }),
        Ok(None)
    );
    assert_eq!(
        budgeter.spawn_tail(ReverbTailRequest {
            id: ReverbTailId(50),
            priority: 2,
            initial_level_mdb: -12_000,
            rt60_ms: 2_000,
        }),
        Ok(None)
    );
    assert_eq!(
        budgeter.spawn_tail(ReverbTailRequest {
            id: ReverbTailId(200),
            priority: 5,
            initial_level_mdb: -40_000,
            rt60_ms: 1_000,
        }),
        Ok(None)
    );

    // Lower priority than all active tails -> rejected, active set unchanged.
    assert_eq!(
        budgeter.spawn_tail(ReverbTailRequest {
            id: ReverbTailId(999),
            priority: 1,
            initial_level_mdb: 0,
            rt60_ms: 3_000,
        }),
        Ok(None)
    );
    assert_eq!(budgeter.active_count(), 3);

    // Same priority as weakest (2), lower level -> rejected.
    assert_eq!(
        budgeter.spawn_tail(ReverbTailRequest {
            id: ReverbTailId(998),
            priority: 2,
            initial_level_mdb: -20_000,
            rt60_ms: 3_000,
        }),
        Ok(None)
    );
    assert_eq!(budgeter.active_count(), 3);

    // Stronger request evicts (priority=2, level=-12_000, id=50) before id=100.
    assert_eq!(
        budgeter.spawn_tail(ReverbTailRequest {
            id: ReverbTailId(300),
            priority: 2,
            initial_level_mdb: -6_000,
            rt60_ms: 1_500,
        }),
        Ok(Some(ReverbTailId(50)))
    );
    assert_eq!(budgeter.active_count(), 3);

    // Step 400ms:
    // - id 100: -12_000 - (60_000 * 400 / 2_000 = 12_000) = -24_000
    // - id 200: -40_000 - (60_000 * 400 / 1_000 = 24_000) = -64_000 (<= -60_000 => reclaimed)
    // - id 300: -6_000 - (60_000 * 400 / 1_500 = 16_000) = -22_000
    let reclaimed = budgeter.step(400);
    assert_eq!(reclaimed, vec![ReverbTailId(200)]);
    assert_eq!(
        budgeter.active_tails(),
        vec![
            ActiveReverbTail {
                id: ReverbTailId(100),
                priority: 2,
                current_level_mdb: -24_000,
                elapsed_ms: 400,
                rt60_ms: 2_000,
            },
            ActiveReverbTail {
                id: ReverbTailId(300),
                priority: 2,
                current_level_mdb: -22_000,
                elapsed_ms: 400,
                rt60_ms: 1_500,
            },
        ]
    );

    // Step another 1_500ms: both remaining tails drop below silence floor and are returned in ID order.
    let reclaimed_all = budgeter.step(1_500);
    assert_eq!(reclaimed_all, vec![ReverbTailId(100), ReverbTailId(300)]);
    assert!(budgeter.active_tails().is_empty());
}

#[test]
fn reverb_impulse_tail_budgeter_bit_exact_determinism_and_pie_rollback() {
    assert_eq!(
        REVERB_IMPULSE_TAIL_BUDGETER_HASH_DOMAIN,
        b"unbound.audio.reverb_impulse_tail_budgeter.v1"
    );

    let cfg = ReverbTailBudgetConfig {
        max_active_tails: 4,
        silence_floor_mdb: -60_000,
    };
    let mut a = ReverbImpulseTailBudgeter::new(cfg).expect("valid config");
    let mut b = ReverbImpulseTailBudgeter::new(cfg).expect("valid config");

    let empty_hash = a.state_hash();
    assert_eq!(empty_hash, b.state_hash());

    // Capture baseline snapshot before entering PIE.
    a.capture_pie_snapshot();

    let requests = [
        ReverbTailRequest {
            id: ReverbTailId(1),
            priority: 1,
            initial_level_mdb: -3_000,
            rt60_ms: 1_200,
        },
        ReverbTailRequest {
            id: ReverbTailId(2),
            priority: 3,
            initial_level_mdb: -6_000,
            rt60_ms: 2_400,
        },
        ReverbTailRequest {
            id: ReverbTailId(3),
            priority: 2,
            initial_level_mdb: -1_000,
            rt60_ms: 1_000,
        },
        ReverbTailRequest {
            id: ReverbTailId(4),
            priority: 2,
            initial_level_mdb: -9_000,
            rt60_ms: 1_800,
        },
        ReverbTailRequest {
            id: ReverbTailId(5),
            priority: 4,
            initial_level_mdb: 0,
            rt60_ms: 3_000,
        },
    ];

    for (idx, req) in requests.into_iter().enumerate() {
        let ev_a = a.spawn_tail(req).expect("spawn a");
        let ev_b = b.spawn_tail(req).expect("spawn b");
        assert_eq!(ev_a, ev_b);

        let dt = ((idx as u32) + 1) * 125;
        assert_eq!(a.step(dt), b.step(dt));
        assert_eq!(a.active_tails(), b.active_tails());
        assert_eq!(a.state_hash(), b.state_hash());
    }
    assert_ne!(a.state_hash(), empty_hash);

    // Direct reset_for_pie clears all active tails back to baseline hash.
    a.reset_for_pie();
    assert!(a.active_tails().is_empty());
    assert_eq!(a.state_hash(), empty_hash);

    // Mutate again, then verify PieParticipant::restore_pie_snapshot restores exact baseline.
    let _ = a
        .spawn_tail(ReverbTailRequest {
            id: ReverbTailId(42),
            priority: 9,
            initial_level_mdb: 0,
            rt60_ms: 2_000,
        })
        .expect("spawn ok");
    let _ = a.step(250);
    assert_ne!(a.state_hash(), empty_hash);

    a.restore_pie_snapshot();
    assert_eq!(a.state_hash(), empty_hash);
    assert!(a.active_tails().is_empty());
    assert_eq!(a.participant_name(), "reverb_impulse_tail_budgeter");

    // Also exercise PieParticipant::reset_pie_state directly.
    let _ = a
        .spawn_tail(ReverbTailRequest {
            id: ReverbTailId(77),
            priority: 4,
            initial_level_mdb: -5_000,
            rt60_ms: 1_000,
        })
        .expect("spawn ok");
    assert_ne!(a.state_hash(), empty_hash);
    a.reset_pie_state();
    assert_eq!(a.state_hash(), empty_hash);
}
