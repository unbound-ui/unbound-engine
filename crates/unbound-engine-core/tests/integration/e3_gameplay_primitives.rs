use std::collections::BTreeSet;

use unbound_engine_core::{
    Blake3Hasher, CooldownPool, DeterministicTimer, FsmError, FsmEvent, FsmState, GameplayTag,
    GameplayTagSet, HitstopDecay, HitstopError, HitstopRequest, LayeredTimeScale,
    MAX_TIMER_TRIGGERS_PER_TICK, ModifierError, ModifierId, ModifierOp, PieParticipant, StatId,
    StatModifier, StatSet, StateMachine, TimeGroup, TimeScale, TimerError, TimerId, TimerPool,
    TransitionOutcome,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CombatState {
    Ready,
    Windup,
    Active,
    Recover,
}

impl FsmState for CombatState {
    fn state_code(self) -> u64 {
        match self {
            Self::Ready => 1,
            Self::Windup => 2,
            Self::Active => 3,
            Self::Recover => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CombatEvent {
    Cast,
    Commit,
    Finish,
    Reset,
}

impl FsmEvent for CombatEvent {
    fn event_code(self) -> u64 {
        match self {
            Self::Cast => 1,
            Self::Commit => 2,
            Self::Finish => 3,
            Self::Reset => 4,
        }
    }
}

struct SimBundle {
    timers: TimerPool,
    cooldowns: CooldownPool,
    time_scale: LayeredTimeScale,
    fsm: StateMachine<CombatState, CombatEvent, GameplayTagSet>,
    tags: GameplayTagSet,
    stats: StatSet,
    impact_count: u64,
}

fn can_cast(_state: CombatState, _event: CombatEvent, tags: &GameplayTagSet) -> bool {
    let stun_root = GameplayTag::new("status.cc").expect("valid tag");
    !tags.has_tag_or_child(&stun_root)
}

fn on_enter_active(_state: CombatState, tags: &mut GameplayTagSet) {
    let tag = GameplayTag::new("combat.swinging").expect("valid tag");
    tags.insert(tag);
}

fn on_exit_active(_state: CombatState, tags: &mut GameplayTagSet) {
    let tag = GameplayTag::new("combat.swinging").expect("valid tag");
    tags.remove(&tag);
}

fn build_sim_bundle() -> SimBundle {
    let mut timers = TimerPool::new();
    let _ = timers.schedule_repeating(0.25, "heartbeat").expect("timer");
    let _ = timers.schedule_once(1.25, "phase_shift").expect("timer");

    let mut cooldowns = CooldownPool::new();
    cooldowns.register("slash", 0.5).expect("register");
    cooldowns.register("heavy", 1.2).expect("register");

    let mut time_scale = LayeredTimeScale::new();
    time_scale.set_exempt_from_global(TimeGroup::Ui, true);
    time_scale.set_group_scale(TimeGroup::Camera, TimeScale::new(0.8));

    let mut fsm = StateMachine::<CombatState, CombatEvent, GameplayTagSet>::new(CombatState::Ready)
        .with_trace_capacity(32);
    fsm.add_guarded_transition(
        CombatState::Ready,
        CombatEvent::Cast,
        CombatState::Windup,
        can_cast,
    )
    .expect("tx");
    fsm.add_transition(
        CombatState::Windup,
        CombatEvent::Commit,
        CombatState::Active,
    )
    .expect("tx");
    fsm.add_transition(
        CombatState::Active,
        CombatEvent::Finish,
        CombatState::Recover,
    )
    .expect("tx");
    fsm.add_transition(CombatState::Recover, CombatEvent::Reset, CombatState::Ready)
        .expect("tx");
    fsm.on_enter(CombatState::Active, on_enter_active)
        .on_exit(CombatState::Active, on_exit_active);

    let mut tags = GameplayTagSet::new();
    tags.insert(GameplayTag::new("actor.player").expect("tag"));

    let mut stats = StatSet::new();
    let dmg = StatId::new("damage").expect("stat");
    stats.set_base(dmg.clone(), 50.0).expect("base");
    let id = stats.allocate_modifier_id();
    stats
        .add_modifier(
            StatModifier::permanent(id, dmg, ModifierOp::Multiplicative, 1.25).expect("mod"),
        )
        .expect("add");

    SimBundle {
        timers,
        cooldowns,
        time_scale,
        fsm,
        tags,
        stats,
        impact_count: 0,
    }
}

fn run_bundle_simulation(steps: u32) -> [u8; 32] {
    let mut bundle = build_sim_bundle();
    let dt = 1.0 / 60.0;
    let dmg_stat = StatId::new("damage").expect("stat");
    let buff_tag = GameplayTag::new("buff.enrage").expect("tag");

    for step in 0..steps {
        let report = bundle.time_scale.tick(dt).expect("time scale tick");
        let world_dt = report.group_scaled_dt[&TimeGroup::World];
        let player_dt = report.group_scaled_dt[&TimeGroup::Player];

        let timer_events = bundle.timers.tick(world_dt).expect("timer tick");
        for ev in timer_events {
            if ev.tag == "phase_shift" {
                let id = bundle.stats.allocate_modifier_id();
                bundle
                    .stats
                    .add_modifier(
                        StatModifier::timed(id, dmg_stat.clone(), ModifierOp::Additive, 25.0, 1.0)
                            .expect("mod")
                            .with_source_tag(buff_tag.clone()),
                    )
                    .expect("add");
            }
        }

        let _ = bundle.cooldowns.tick(player_dt).expect("cd tick");
        let _ = bundle.stats.tick(world_dt).expect("stats tick");
        bundle.fsm.tick(player_dt).expect("fsm tick");

        if step % 35 == 0 && bundle.cooldowns.try_use("slash").expect("use slash") {
            let _ = bundle.fsm.trigger(CombatEvent::Cast, &mut bundle.tags);
        }
        if bundle.fsm.current_state() == CombatState::Windup && bundle.fsm.time_in_state() >= 0.08 {
            let _ = bundle.fsm.trigger(CombatEvent::Commit, &mut bundle.tags);
            bundle.impact_count = bundle.impact_count.saturating_add(1);
            bundle.time_scale.trigger_global_hitstop(
                HitstopRequest::new(0.06, 0.05, HitstopDecay::EaseOutQuad).expect("hitstop"),
            );
        } else if bundle.fsm.current_state() == CombatState::Active
            && bundle.fsm.time_in_state() >= 0.1
        {
            let _ = bundle.fsm.trigger(CombatEvent::Finish, &mut bundle.tags);
        } else if bundle.fsm.current_state() == CombatState::Recover
            && bundle.fsm.time_in_state() >= 0.05
        {
            let _ = bundle.fsm.trigger(CombatEvent::Reset, &mut bundle.tags);
        }
    }

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&bundle.timers.state_hash());
    hasher.write_bytes(&bundle.cooldowns.state_hash());
    hasher.write_bytes(&bundle.time_scale.state_hash());
    hasher.write_bytes(&bundle.fsm.state_hash());
    hasher.write_bytes(&bundle.tags.state_hash());
    hasher.write_bytes(&bundle.stats.state_hash());
    hasher.write_u64(bundle.impact_count);
    hasher.write_f64(bundle.stats.get_value(&dmg_stat).unwrap_or(0.0));
    hasher.finalize()
}

#[test]
fn gameplay_primitives_are_bit_for_bit_deterministic_over_300_ticks() {
    let hash_a = run_bundle_simulation(300);
    let hash_b = run_bundle_simulation(300);
    assert_eq!(hash_a, hash_b);

    let hash_short = run_bundle_simulation(299);
    assert_ne!(hash_a, hash_short);
}

#[test]
fn all_gameplay_primitives_support_dynamic_pie_participant_roundtrip() {
    let mut bundle = build_sim_bundle();

    let baseline_hashes = [
        bundle.timers.state_hash(),
        bundle.cooldowns.state_hash(),
        bundle.time_scale.state_hash(),
        bundle.fsm.state_hash(),
        bundle.tags.state_hash(),
        bundle.stats.state_hash(),
    ];

    {
        let participants: &mut [&mut dyn PieParticipant] = &mut [
            &mut bundle.timers,
            &mut bundle.cooldowns,
            &mut bundle.time_scale,
            &mut bundle.fsm,
            &mut bundle.tags,
            &mut bundle.stats,
        ];
        assert_eq!(participants[0].participant_name(), "timer_pool");
        assert_eq!(participants[1].participant_name(), "cooldown_pool");
        assert_eq!(participants[2].participant_name(), "layered_time_scale");
        assert_eq!(participants[3].participant_name(), "state_machine");
        assert_eq!(participants[4].participant_name(), "gameplay_tag_set");
        assert_eq!(participants[5].participant_name(), "stat_set");
        for p in participants.iter_mut() {
            p.capture_pie_snapshot();
        }
    }

    let _ = bundle.timers.tick(0.6).expect("tick");
    let _ = bundle.cooldowns.try_use("slash").expect("use");
    bundle
        .time_scale
        .trigger_global_hitstop(HitstopRequest::freeze(0.2).expect("freeze"));
    let _ = bundle.fsm.trigger(CombatEvent::Cast, &mut bundle.tags);
    bundle
        .tags
        .insert(GameplayTag::new("status.cc.stun").expect("tag"));
    let dmg = StatId::new("damage").expect("stat");
    let id = bundle.stats.allocate_modifier_id();
    bundle
        .stats
        .add_modifier(StatModifier::permanent(id, dmg, ModifierOp::Override, 999.0).expect("mod"))
        .expect("add");

    assert_ne!(bundle.timers.state_hash(), baseline_hashes[0]);
    assert_ne!(bundle.cooldowns.state_hash(), baseline_hashes[1]);
    assert_ne!(bundle.time_scale.state_hash(), baseline_hashes[2]);
    assert_ne!(bundle.fsm.state_hash(), baseline_hashes[3]);
    assert_ne!(bundle.tags.state_hash(), baseline_hashes[4]);
    assert_ne!(bundle.stats.state_hash(), baseline_hashes[5]);

    {
        let participants: &mut [&mut dyn PieParticipant] = &mut [
            &mut bundle.timers,
            &mut bundle.cooldowns,
            &mut bundle.time_scale,
            &mut bundle.fsm,
            &mut bundle.tags,
            &mut bundle.stats,
        ];
        for p in participants.iter_mut() {
            p.reset_pie_state();
            p.restore_pie_snapshot();
        }
    }

    assert_eq!(bundle.timers.state_hash(), baseline_hashes[0]);
    assert_eq!(bundle.cooldowns.state_hash(), baseline_hashes[1]);
    assert_eq!(bundle.time_scale.state_hash(), baseline_hashes[2]);
    assert_eq!(bundle.fsm.state_hash(), baseline_hashes[3]);
    assert_eq!(bundle.tags.state_hash(), baseline_hashes[4]);
    assert_eq!(bundle.stats.state_hash(), baseline_hashes[5]);
}

#[test]
fn boundary_guards_prevent_non_finite_values_overflows_and_order_drift() {
    let mut repeating = DeterministicTimer::repeating(0.001, "fast").expect("valid");
    let capped = repeating.tick(100.0).expect("capped tick");
    assert_eq!(capped, MAX_TIMER_TRIGGERS_PER_TICK);
    assert!(repeating.elapsed() < 0.001);

    let mut timers = TimerPool::new();
    assert_eq!(
        timers.pause(TimerId::new(999)),
        Err(TimerError::NotFound(TimerId::new(999)))
    );

    let mut hitstop = LayeredTimeScale::new();
    assert_eq!(hitstop.tick(-0.01), Err(HitstopError::InvalidDelta));
    assert_eq!(hitstop.tick(f64::NAN), Err(HitstopError::InvalidDelta));
    hitstop.trigger_global_hitstop(
        HitstopRequest::new(0.4, 0.2, HitstopDecay::EaseOutQuad).expect("valid"),
    );
    hitstop
        .trigger_global_hitstop(HitstopRequest::new(0.1, 0.0, HitstopDecay::Step).expect("valid"));
    assert!((hitstop.global_hitstop_remaining() - 0.4).abs() < 1e-12);
    assert_eq!(hitstop.global_effective_scale(), 0.0);

    let mut prev_scale = hitstop.global_effective_scale();
    for _ in 0..4 {
        let _ = hitstop.tick(0.1).expect("tick");
        let cur = hitstop.global_effective_scale();
        assert!(cur >= prev_scale);
        prev_scale = cur;
    }
    assert!((hitstop.global_effective_scale() - 1.0).abs() < 1e-6);

    let mut fsm = StateMachine::<CombatState, CombatEvent, GameplayTagSet>::new(CombatState::Ready)
        .with_trace_capacity(2);
    fsm.add_transition(CombatState::Ready, CombatEvent::Cast, CombatState::Windup)
        .expect("tx");
    fsm.add_transition(
        CombatState::Windup,
        CombatEvent::Commit,
        CombatState::Active,
    )
    .expect("tx");
    fsm.add_transition(
        CombatState::Active,
        CombatEvent::Finish,
        CombatState::Recover,
    )
    .expect("tx");
    assert_eq!(fsm.tick(f64::NAN), Err(FsmError::InvalidDelta));

    let mut tags = GameplayTagSet::new();
    let _ = fsm.trigger(CombatEvent::Cast, &mut tags);
    let _ = fsm.trigger(CombatEvent::Commit, &mut tags);
    let _ = fsm.trigger(CombatEvent::Finish, &mut tags);
    assert_eq!(fsm.transition_count(), 3);
    assert_eq!(fsm.trace().len(), 2);
    assert_eq!(fsm.trace()[0].sequence, 2);
    assert_eq!(fsm.trace()[1].sequence, 3);
    assert!(matches!(
        fsm.trigger(CombatEvent::Cast, &mut tags),
        TransitionOutcome::NoTransition {
            from: CombatState::Recover,
            event: CombatEvent::Cast
        }
    ));

    let stat = StatId::new("armor").expect("stat");
    let mut stats = StatSet::new();
    assert_eq!(
        stats.set_base(stat.clone(), f64::INFINITY),
        Err(ModifierError::InvalidValue)
    );
    stats.set_base(stat.clone(), 10.0).expect("base");
    let dup = ModifierId::new(7);
    stats
        .add_modifier(
            StatModifier::permanent(dup, stat.clone(), ModifierOp::Additive, 5.0).expect("mod"),
        )
        .expect("add");
    assert_eq!(
        stats.add_modifier(
            StatModifier::permanent(dup, stat.clone(), ModifierOp::Additive, 1.0).expect("mod")
        ),
        Err(ModifierError::DuplicateModifierId(dup))
    );

    let mut req = BTreeSet::new();
    req.insert(GameplayTag::new("a.b").expect("tag"));
    tags.insert(GameplayTag::new("a.b.c").expect("tag"));
    assert!(tags.has_all(&req));
    assert!(tags.has_any(&req));
}
