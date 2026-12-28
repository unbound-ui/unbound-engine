use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    LobbyConfig, LobbyError, LobbyPeerId, LobbyPhase, MatchmakingLobbyReadinessFsm,
};

#[test]
fn deterministic_lobby_replay_produces_identical_state_hashes() {
    let config = LobbyConfig {
        min_players: 2,
        max_players: 4,
        countdown_ms: 4_000,
        lock_threshold_ms: 1_000,
    };

    let run_scenario = || -> (LobbyPhase, Option<LobbyPeerId>, [u8; 32]) {
        let mut fsm = MatchmakingLobbyReadinessFsm::new(config).expect("valid config");
        let p1 = LobbyPeerId::new(101);
        let p2 = LobbyPeerId::new(202);
        let p3 = LobbyPeerId::new(303);

        assert_eq!(fsm.join(p1), Ok(0));
        assert_eq!(fsm.join(p2), Ok(1));
        assert_eq!(fsm.join(p3), Ok(2));

        assert_eq!(fsm.set_ready(p1, true), Ok(()));
        assert_eq!(fsm.set_ready(p2, true), Ok(()));
        assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);

        assert_eq!(fsm.set_ready(p3, true), Ok(()));
        assert_eq!(
            fsm.phase(),
            LobbyPhase::Countdown {
                remaining_ms: 4_000
            }
        );

        assert_eq!(
            fsm.step(1_500),
            LobbyPhase::Countdown {
                remaining_ms: 2_500
            }
        );

        assert_eq!(fsm.leave(p1), Ok(Some(p2)));
        assert_eq!(
            fsm.phase(),
            LobbyPhase::Countdown {
                remaining_ms: 2_500
            }
        );

        assert_eq!(
            fsm.step(1_500),
            LobbyPhase::Countdown {
                remaining_ms: 1_000
            }
        );
        assert_eq!(fsm.set_ready(p2, false), Err(LobbyError::CountdownLocked));

        let final_phase = fsm.step(1_000);
        (final_phase, fsm.host(), fsm.state_hash())
    };

    let (phase_a, host_a, hash_a) = run_scenario();
    let (phase_b, host_b, hash_b) = run_scenario();
    assert_eq!(phase_a, LobbyPhase::Launching);
    assert_eq!(phase_a, phase_b);
    assert_eq!(host_a, Some(LobbyPeerId::new(202)));
    assert_eq!(host_a, host_b);
    assert_eq!(hash_a, hash_b);
}

#[test]
fn leaving_below_min_players_aborts_countdown_and_reuses_lowest_seat() {
    let config = LobbyConfig {
        min_players: 2,
        max_players: 3,
        countdown_ms: 3_000,
        lock_threshold_ms: 500,
    };
    let mut fsm = MatchmakingLobbyReadinessFsm::new(config).expect("valid config");
    let p1 = LobbyPeerId::new(10);
    let p2 = LobbyPeerId::new(20);
    let p3 = LobbyPeerId::new(30);

    assert_eq!(fsm.join(p1), Ok(0));
    assert_eq!(fsm.join(p2), Ok(1));
    assert_eq!(fsm.set_ready(p1, true), Ok(()));
    assert_eq!(fsm.set_ready(p2, true), Ok(()));
    assert_eq!(
        fsm.phase(),
        LobbyPhase::Countdown {
            remaining_ms: 3_000
        }
    );

    assert_eq!(
        fsm.step(1_000),
        LobbyPhase::Countdown {
            remaining_ms: 2_000
        }
    );
    assert_eq!(fsm.leave(p1), Ok(Some(p2)));
    assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);
    assert_eq!(fsm.host(), Some(p2));

    assert_eq!(fsm.join(p3), Ok(0));
    assert_eq!(fsm.host(), Some(p2));

    assert_eq!(fsm.leave(p2), Ok(Some(p3)));
    assert_eq!(fsm.host(), Some(p3));
    assert_eq!(fsm.member(p3).expect("p3 present").seat_index, 0);
}

#[test]
fn unready_player_joining_aborts_unlocked_countdown_and_lock_rejects_late_join() {
    let config = LobbyConfig {
        min_players: 2,
        max_players: 4,
        countdown_ms: 3_000,
        lock_threshold_ms: 1_000,
    };
    let mut fsm = MatchmakingLobbyReadinessFsm::new(config).expect("valid config");
    let p1 = LobbyPeerId::new(1);
    let p2 = LobbyPeerId::new(2);
    let p3 = LobbyPeerId::new(3);
    let p4 = LobbyPeerId::new(4);

    assert_eq!(fsm.join(p1), Ok(0));
    assert_eq!(fsm.join(p2), Ok(1));
    assert_eq!(fsm.set_ready(p1, true), Ok(()));
    assert_eq!(fsm.set_ready(p2, true), Ok(()));
    assert_eq!(
        fsm.step(1_000),
        LobbyPhase::Countdown {
            remaining_ms: 2_000
        }
    );

    assert_eq!(fsm.join(p3), Ok(2));
    assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);

    assert_eq!(fsm.leave(p3), Ok(None));
    assert_eq!(
        fsm.phase(),
        LobbyPhase::Countdown {
            remaining_ms: 3_000
        }
    );

    assert_eq!(
        fsm.step(2_000),
        LobbyPhase::Countdown {
            remaining_ms: 1_000
        }
    );
    assert_eq!(fsm.join(p4), Err(LobbyError::CountdownLocked));
    assert_eq!(fsm.set_ready(p1, false), Err(LobbyError::CountdownLocked));
}

#[test]
fn pie_participant_snapshot_reset_restore_zero_residue() {
    let config = LobbyConfig {
        min_players: 2,
        max_players: 4,
        countdown_ms: 5_000,
        lock_threshold_ms: 1_000,
    };
    let mut fsm = MatchmakingLobbyReadinessFsm::new(config).expect("valid config");
    assert_eq!(
        fsm.participant_name(),
        "net_matchmaking_lobby_readiness_fsm"
    );
    let clean_hash = PieParticipant::state_hash(&fsm);

    let editor_p1 = LobbyPeerId::new(11);
    let editor_p2 = LobbyPeerId::new(22);
    assert_eq!(fsm.join(editor_p1), Ok(0));
    assert_eq!(fsm.join(editor_p2), Ok(1));
    assert_eq!(fsm.set_ready(editor_p1, true), Ok(()));
    let pre_pie_hash = PieParticipant::state_hash(&fsm);
    assert_ne!(pre_pie_hash, clean_hash);

    fsm.capture_pie_snapshot();
    fsm.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&fsm), clean_hash);
    assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);
    assert_eq!(fsm.host(), None);
    assert_eq!(fsm.member_count(), 0);

    let pie_p1 = LobbyPeerId::new(901);
    let pie_p2 = LobbyPeerId::new(902);
    assert_eq!(fsm.join(pie_p1), Ok(0));
    assert_eq!(fsm.join(pie_p2), Ok(1));
    assert_eq!(fsm.set_ready(pie_p1, true), Ok(()));
    assert_eq!(fsm.set_ready(pie_p2, true), Ok(()));
    assert_eq!(fsm.step(5_000), LobbyPhase::Launching);
    assert_ne!(PieParticipant::state_hash(&fsm), pre_pie_hash);
    assert_ne!(PieParticipant::state_hash(&fsm), clean_hash);

    fsm.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&fsm), pre_pie_hash);
    assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);
    assert_eq!(fsm.host(), Some(editor_p1));
    assert_eq!(fsm.member_count(), 2);
    assert_eq!(fsm.ready_count(), 1);
    assert!(fsm.member(editor_p1).expect("editor_p1 restored").ready);
    assert!(!fsm.member(editor_p2).expect("editor_p2 restored").ready);
    assert_eq!(fsm.member(pie_p1), None);
}
