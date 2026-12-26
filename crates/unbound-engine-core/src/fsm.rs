use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

pub const DEFAULT_FSM_TRACE_CAPACITY: usize = 256;

pub trait FsmState: Copy + Eq + Ord + fmt::Debug + 'static {
    fn state_code(self) -> u64;
}

pub trait FsmEvent: Copy + Eq + Ord + fmt::Debug + 'static {
    fn event_code(self) -> u64;
}

pub type GuardFn<S, E, C> = fn(S, E, &C) -> bool;
pub type StateHookFn<S, C> = fn(S, &mut C);
pub type TransitionHookFn<S, E, C> = fn(S, E, S, &mut C);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsmError<S, E> {
    DuplicateTransition { from: S, event: E },
    NoTransition { from: S, event: E },
    GuardRejected { from: S, event: E, target: S },
    InvalidDelta,
}

impl<S: fmt::Debug, E: fmt::Debug> fmt::Display for FsmError<S, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateTransition { from, event } => {
                write!(f, "duplicate transition for ({from:?}, {event:?})")
            }
            Self::NoTransition { from, event } => {
                write!(f, "no transition defined for ({from:?}, {event:?})")
            }
            Self::GuardRejected {
                from,
                event,
                target,
            } => {
                write!(
                    f,
                    "transition guard rejected {from:?} --({event:?})--> {target:?}"
                )
            }
            Self::InvalidDelta => write!(f, "delta time must be finite and non-negative"),
        }
    }
}

impl<S: fmt::Debug, E: fmt::Debug> Error for FsmError<S, E> {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TransitionRecord<S, E> {
    pub sequence: u64,
    pub from: S,
    pub event: E,
    pub to: S,
    pub time_in_previous_state: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TransitionOutcome<S, E> {
    Transitioned(TransitionRecord<S, E>),
    BlockedByGuard { from: S, event: E, target: S },
    NoTransition { from: S, event: E },
}

#[derive(Debug)]
struct TransitionRule<S, E, C> {
    target: S,
    guard: Option<GuardFn<S, E, C>>,
    on_transition: Option<TransitionHookFn<S, E, C>>,
}

impl<S: Copy, E, C> Clone for TransitionRule<S, E, C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Copy, E, C> Copy for TransitionRule<S, E, C> {}

#[derive(Debug, Clone)]
struct FsmPieSnapshot<S, E> {
    current_state: S,
    time_in_state: f64,
    transition_count: u64,
    trace: Vec<TransitionRecord<S, E>>,
}

#[derive(Debug)]
pub struct StateMachine<S: FsmState, E: FsmEvent, C = ()> {
    initial_state: S,
    current_state: S,
    time_in_state: f64,
    transition_count: u64,
    transitions: BTreeMap<(S, E), TransitionRule<S, E, C>>,
    on_enter: BTreeMap<S, StateHookFn<S, C>>,
    on_exit: BTreeMap<S, StateHookFn<S, C>>,
    trace: Vec<TransitionRecord<S, E>>,
    max_trace_len: usize,
    pie_snapshot: Option<FsmPieSnapshot<S, E>>,
}

impl<S: FsmState, E: FsmEvent, C> Clone for StateMachine<S, E, C> {
    fn clone(&self) -> Self {
        Self {
            initial_state: self.initial_state,
            current_state: self.current_state,
            time_in_state: self.time_in_state,
            transition_count: self.transition_count,
            transitions: self.transitions.clone(),
            on_enter: self.on_enter.clone(),
            on_exit: self.on_exit.clone(),
            trace: self.trace.clone(),
            max_trace_len: self.max_trace_len,
            pie_snapshot: self.pie_snapshot.clone(),
        }
    }
}

impl<S: FsmState, E: FsmEvent, C> StateMachine<S, E, C> {
    #[must_use]
    pub const fn new(initial_state: S) -> Self {
        Self {
            initial_state,
            current_state: initial_state,
            time_in_state: 0.0,
            transition_count: 0,
            transitions: BTreeMap::new(),
            on_enter: BTreeMap::new(),
            on_exit: BTreeMap::new(),
            trace: Vec::new(),
            max_trace_len: DEFAULT_FSM_TRACE_CAPACITY,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn with_trace_capacity(mut self, max_trace_len: usize) -> Self {
        self.max_trace_len = max_trace_len;
        self
    }

    pub fn add_transition(
        &mut self,
        from: S,
        event: E,
        to: S,
    ) -> Result<&mut Self, FsmError<S, E>> {
        self.add_transition_with_hooks(from, event, to, None, None)
    }

    pub fn add_guarded_transition(
        &mut self,
        from: S,
        event: E,
        to: S,
        guard: GuardFn<S, E, C>,
    ) -> Result<&mut Self, FsmError<S, E>> {
        self.add_transition_with_hooks(from, event, to, Some(guard), None)
    }

    pub fn add_transition_with_hooks(
        &mut self,
        from: S,
        event: E,
        to: S,
        guard: Option<GuardFn<S, E, C>>,
        on_transition: Option<TransitionHookFn<S, E, C>>,
    ) -> Result<&mut Self, FsmError<S, E>> {
        if self.transitions.contains_key(&(from, event)) {
            return Err(FsmError::DuplicateTransition { from, event });
        }
        self.transitions.insert(
            (from, event),
            TransitionRule {
                target: to,
                guard,
                on_transition,
            },
        );
        Ok(self)
    }

    pub fn on_enter(&mut self, state: S, hook: StateHookFn<S, C>) -> &mut Self {
        self.on_enter.insert(state, hook);
        self
    }

    pub fn on_exit(&mut self, state: S, hook: StateHookFn<S, C>) -> &mut Self {
        self.on_exit.insert(state, hook);
        self
    }

    #[must_use]
    pub const fn current_state(&self) -> S {
        self.current_state
    }

    #[must_use]
    pub const fn initial_state(&self) -> S {
        self.initial_state
    }

    #[must_use]
    pub const fn time_in_state(&self) -> f64 {
        self.time_in_state
    }

    #[must_use]
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    #[must_use]
    pub fn trace(&self) -> &[TransitionRecord<S, E>] {
        &self.trace
    }

    pub fn clear_trace(&mut self) {
        self.trace.clear();
    }

    pub fn reserve_trace(&mut self) {
        let needed = self.max_trace_len.saturating_sub(self.trace.len());
        if needed > 0 {
            self.trace.reserve_exact(needed);
        }
    }

    pub fn tick(&mut self, dt: f64) -> Result<(), FsmError<S, E>> {
        if !dt.is_finite() || dt < 0.0 {
            return Err(FsmError::InvalidDelta);
        }
        let next = self.time_in_state + dt;
        if !next.is_finite() {
            return Err(FsmError::InvalidDelta);
        }
        self.time_in_state = if next == 0.0 { 0.0 } else { next };
        Ok(())
    }

    #[must_use]
    pub fn can_trigger(&self, event: E, context: &C) -> bool {
        let Some(rule) = self.transitions.get(&(self.current_state, event)) else {
            return false;
        };
        rule.guard
            .is_none_or(|guard| guard(self.current_state, event, context))
    }

    pub fn trigger(&mut self, event: E, context: &mut C) -> TransitionOutcome<S, E> {
        let from = self.current_state;
        let Some(&rule) = self.transitions.get(&(from, event)) else {
            return TransitionOutcome::NoTransition { from, event };
        };

        if let Some(guard) = rule.guard
            && !guard(from, event, context)
        {
            return TransitionOutcome::BlockedByGuard {
                from,
                event,
                target: rule.target,
            };
        }

        if let Some(&exit_hook) = self.on_exit.get(&from) {
            exit_hook(from, context);
        }
        if let Some(transition_hook) = rule.on_transition {
            transition_hook(from, event, rule.target, context);
        }

        let prev_time = self.time_in_state;
        self.current_state = rule.target;
        self.time_in_state = 0.0;
        self.transition_count = self.transition_count.saturating_add(1);

        let record = TransitionRecord {
            sequence: self.transition_count,
            from,
            event,
            to: rule.target,
            time_in_previous_state: prev_time,
        };

        if self.max_trace_len > 0 {
            if self.trace.len() == self.max_trace_len {
                self.trace.rotate_left(1);
                if let Some(last) = self.trace.last_mut() {
                    *last = record;
                }
            } else {
                if self.trace.len() > self.max_trace_len {
                    let overflow = self.trace.len() + 1 - self.max_trace_len;
                    self.trace.drain(0..overflow);
                }
                self.trace.push(record);
            }
        }

        if let Some(&enter_hook) = self.on_enter.get(&rule.target) {
            enter_hook(rule.target, context);
        }

        TransitionOutcome::Transitioned(record)
    }

    pub fn try_trigger(
        &mut self,
        event: E,
        context: &mut C,
    ) -> Result<TransitionRecord<S, E>, FsmError<S, E>> {
        match self.trigger(event, context) {
            TransitionOutcome::Transitioned(record) => Ok(record),
            TransitionOutcome::BlockedByGuard {
                from,
                event,
                target,
            } => Err(FsmError::GuardRejected {
                from,
                event,
                target,
            }),
            TransitionOutcome::NoTransition { from, event } => {
                Err(FsmError::NoTransition { from, event })
            }
        }
    }

    pub fn reset(&mut self) {
        self.current_state = self.initial_state;
        self.time_in_state = 0.0;
        self.transition_count = 0;
        self.trace.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.initial_state.state_code());
        hasher.write_u64(self.current_state.state_code());
        hasher.write_f64(self.time_in_state);
        hasher.write_u64(self.transition_count);
        hasher.write_u64(self.trace.len() as u64);
        for record in &self.trace {
            hasher.write_u64(record.sequence);
            hasher.write_u64(record.from.state_code());
            hasher.write_u64(record.event.event_code());
            hasher.write_u64(record.to.state_code());
            hasher.write_f64(record.time_in_previous_state);
        }
        hasher.finalize()
    }
}

impl<S: FsmState, E: FsmEvent, C> PieParticipant for StateMachine<S, E, C> {
    fn participant_name(&self) -> &'static str {
        "state_machine"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FsmPieSnapshot {
            current_state: self.current_state,
            time_in_state: self.time_in_state,
            transition_count: self.transition_count,
            trace: self.trace.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_state = saved.current_state;
            self.time_in_state = saved.time_in_state;
            self.transition_count = saved.transition_count;
            self.trace = saved.trace;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{FsmError, FsmEvent, FsmState, StateMachine, TransitionOutcome};
    use crate::pie::PieParticipant;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Locomotion {
        Idle,
        Move,
        Dash,
    }

    impl FsmState for Locomotion {
        fn state_code(self) -> u64 {
            match self {
                Self::Idle => 1,
                Self::Move => 2,
                Self::Dash => 3,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum MoveInput {
        StartMove,
        StopMove,
        PressDash,
        DashEnd,
    }

    impl FsmEvent for MoveInput {
        fn event_code(self) -> u64 {
            match self {
                Self::StartMove => 10,
                Self::StopMove => 11,
                Self::PressDash => 12,
                Self::DashEnd => 13,
            }
        }
    }

    #[derive(Default)]
    struct ActorCtx {
        stamina: u32,
        log: Vec<String>,
    }

    fn has_stamina(_state: Locomotion, _event: MoveInput, ctx: &ActorCtx) -> bool {
        ctx.stamina >= 20
    }

    fn on_exit_state(state: Locomotion, ctx: &mut ActorCtx) {
        ctx.log.push(format!("exit:{state:?}"));
    }

    fn on_enter_dash(state: Locomotion, ctx: &mut ActorCtx) {
        ctx.stamina = ctx.stamina.saturating_sub(20);
        ctx.log.push(format!("enter:{state:?}"));
    }

    fn on_dash_transition(from: Locomotion, event: MoveInput, to: Locomotion, ctx: &mut ActorCtx) {
        ctx.log.push(format!("tx:{from:?}->{event:?}->{to:?}"));
    }

    #[test]
    fn fsm_enforces_guards_hooks_trace_and_pie_roundtrip() {
        let mut fsm = StateMachine::<Locomotion, MoveInput, ActorCtx>::new(Locomotion::Idle)
            .with_trace_capacity(8);
        fsm.add_transition(Locomotion::Idle, MoveInput::StartMove, Locomotion::Move)
            .expect("add");
        fsm.add_transition(Locomotion::Move, MoveInput::StopMove, Locomotion::Idle)
            .expect("add");
        fsm.add_transition_with_hooks(
            Locomotion::Move,
            MoveInput::PressDash,
            Locomotion::Dash,
            Some(has_stamina),
            Some(on_dash_transition),
        )
        .expect("add");
        fsm.add_transition(Locomotion::Dash, MoveInput::DashEnd, Locomotion::Idle)
            .expect("add");
        fsm.on_exit(Locomotion::Move, on_exit_state)
            .on_enter(Locomotion::Dash, on_enter_dash);

        assert_eq!(
            fsm.add_transition(Locomotion::Idle, MoveInput::StartMove, Locomotion::Dash)
                .err(),
            Some(FsmError::DuplicateTransition {
                from: Locomotion::Idle,
                event: MoveInput::StartMove,
            })
        );

        let mut ctx = ActorCtx {
            stamina: 10,
            log: Vec::new(),
        };

        let base_hash = fsm.state_hash();
        fsm.capture_pie_snapshot();

        fsm.tick(0.25).expect("tick");
        let rec = fsm
            .try_trigger(MoveInput::StartMove, &mut ctx)
            .expect("start move");
        assert_eq!(rec.to, Locomotion::Move);
        assert!((rec.time_in_previous_state - 0.25).abs() < 1e-12);

        assert!(!fsm.can_trigger(MoveInput::PressDash, &ctx));
        assert!(matches!(
            fsm.trigger(MoveInput::PressDash, &mut ctx),
            TransitionOutcome::BlockedByGuard {
                from: Locomotion::Move,
                event: MoveInput::PressDash,
                target: Locomotion::Dash
            }
        ));

        ctx.stamina = 30;
        assert!(fsm.can_trigger(MoveInput::PressDash, &ctx));
        let _ = fsm
            .try_trigger(MoveInput::PressDash, &mut ctx)
            .expect("dash");
        assert_eq!(fsm.current_state(), Locomotion::Dash);
        assert_eq!(ctx.stamina, 10);
        assert_eq!(
            ctx.log,
            vec![
                "exit:Move".to_string(),
                "tx:Move->PressDash->Dash".to_string(),
                "enter:Dash".to_string(),
            ]
        );
        assert_eq!(fsm.trace().len(), 2);

        fsm.reset_pie_state();
        fsm.restore_pie_snapshot();
        assert_eq!(fsm.state_hash(), base_hash);
        assert_eq!(fsm.current_state(), Locomotion::Idle);
        assert!(fsm.trace().is_empty());
    }
}
