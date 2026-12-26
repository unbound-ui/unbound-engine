use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{ComponentRegistry, SceneAsset};
use unbound_engine_core::{EngineApp, FixedTimestepClock};

pub use unbound_engine_core::PieParticipant;

use crate::error::InspectorError;
use crate::protocol::compute_app_world_hash;
use crate::registry::InspectorComponentRegistry;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PieState {
    Editing,
    Playing,
    Aborted { reason: String },
}

impl PieState {
    const fn label(&self) -> &'static str {
        match self {
            Self::Editing => "Editing",
            Self::Playing => "Playing",
            Self::Aborted { .. } => "Aborted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PieStepOutcome {
    Completed,
    Panicked { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PieExitReport {
    pub recovered_from_panic: bool,
    pub panic_reason: Option<String>,
    pub pre_enter_world_hash: String,
    pub post_exit_world_hash: String,
    pub world_hash_matched: bool,
    pub reloaded_from_auto_snapshot: bool,
    pub undo_stack_unpolluted: bool,
    pub participants_clean: bool,
    #[serde(default)]
    pub participant_count: usize,
    #[serde(default)]
    pub leaked_participants: Vec<String>,
}

impl PieExitReport {
    #[must_use]
    pub const fn is_zero_leak(&self) -> bool {
        self.world_hash_matched && self.undo_stack_unpolluted && self.participants_clean
    }
}

#[derive(Debug, Clone)]
struct PieSnapshot {
    scene_ron: String,
    pre_enter_world_hash: String,
    pre_enter_clock: FixedTimestepClock,
    pre_enter_undo_len: usize,
    participant_hashes: Vec<(&'static str, [u8; 32])>,
}

#[derive(Debug, Clone)]
pub struct PieSession {
    state: PieState,
    snapshot: Option<PieSnapshot>,
    play_steps_executed: u64,
}

impl Default for PieSession {
    fn default() -> Self {
        Self::new()
    }
}

impl PieSession {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: PieState::Editing,
            snapshot: None,
            play_steps_executed: 0,
        }
    }

    #[must_use]
    pub const fn state(&self) -> &PieState {
        &self.state
    }

    #[must_use]
    pub const fn is_playing(&self) -> bool {
        matches!(self.state, PieState::Playing)
    }

    #[must_use]
    pub const fn play_steps_executed(&self) -> u64 {
        self.play_steps_executed
    }

    #[must_use]
    pub fn auto_snapshot_ron(&self) -> Option<&str> {
        self.snapshot.as_ref().map(|s| s.scene_ron.as_str())
    }

    pub fn enter(
        &mut self,
        editing_app: &EngineApp,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
        participants: &mut [&mut dyn PieParticipant],
        current_undo_len: usize,
    ) -> Result<EngineApp, InspectorError> {
        if !matches!(self.state, PieState::Editing) {
            return Err(InspectorError::InvalidPieState {
                expected: "Editing",
                actual: self.state.label(),
            });
        }

        let scene = inspector.capture_world_scene(editing_app.world(), "pie_auto_snapshot")?;
        let scene_ron = scene.to_ron_pretty()?;
        let pre_enter_world_hash = compute_app_world_hash(editing_app, inspector);

        let mut participant_hashes = Vec::with_capacity(participants.len());
        for participant in participants.iter_mut() {
            participant.capture_pie_snapshot();
            participant_hashes.push((participant.participant_name(), participant.state_hash()));
        }

        let mut play_app = EngineApp::with_clock(FixedTimestepClock::new(
            editing_app.clock().fixed_dt(),
            editing_app.clock().max_frame_dt(),
        ));
        let _ = inspector.restore_world_scene(play_app.world_mut(), &scene, spawner)?;

        self.snapshot = Some(PieSnapshot {
            scene_ron,
            pre_enter_world_hash,
            pre_enter_clock: *editing_app.clock(),
            pre_enter_undo_len: current_undo_len,
            participant_hashes,
        });
        self.play_steps_executed = 0;
        self.state = PieState::Playing;
        Ok(play_app)
    }

    pub fn step_play_guarded<F>(
        &mut self,
        play_app: &mut EngineApp,
        step_fn: F,
    ) -> Result<PieStepOutcome, InspectorError>
    where
        F: FnOnce(&mut EngineApp),
    {
        if !matches!(self.state, PieState::Playing) {
            return Err(InspectorError::InvalidPieState {
                expected: "Playing",
                actual: self.state.label(),
            });
        }

        let result = catch_unwind(AssertUnwindSafe(|| {
            step_fn(play_app);
        }));

        match result {
            Ok(()) => {
                self.play_steps_executed = self.play_steps_executed.saturating_add(1);
                Ok(PieStepOutcome::Completed)
            }
            Err(payload) => {
                let reason = extract_panic_message(&payload);
                self.state = PieState::Aborted {
                    reason: reason.clone(),
                };
                Ok(PieStepOutcome::Panicked { reason })
            }
        }
    }

    pub fn exit(
        &mut self,
        editing_app: &mut EngineApp,
        play_app: EngineApp,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
        participants: &mut [&mut dyn PieParticipant],
        current_undo_len: usize,
    ) -> Result<PieExitReport, InspectorError> {
        let (recovered_from_panic, panic_reason) = match &self.state {
            PieState::Playing => (false, None),
            PieState::Aborted { reason } => (true, Some(reason.clone())),
            PieState::Editing => {
                return Err(InspectorError::InvalidPieState {
                    expected: "Playing or Aborted",
                    actual: "Editing",
                });
            }
        };

        drop(play_app);

        let snapshot = self
            .snapshot
            .take()
            .ok_or(InspectorError::InvalidPieState {
                expected: "captured PieSnapshot",
                actual: "missing snapshot",
            })?;

        *editing_app.clock_mut() = snapshot.pre_enter_clock;
        for participant in participants.iter_mut() {
            participant.reset_pie_state();
            participant.restore_pie_snapshot();
        }

        let mut post_exit_world_hash = compute_app_world_hash(editing_app, inspector);
        let mut reloaded_from_auto_snapshot = false;

        if post_exit_world_hash != snapshot.pre_enter_world_hash {
            let parsed =
                SceneAsset::from_ron_str("pie_auto_snapshot.scene.ron", &snapshot.scene_ron)?;
            let _ = inspector.restore_world_scene(editing_app.world_mut(), &parsed, spawner)?;
            reloaded_from_auto_snapshot = true;
            post_exit_world_hash = compute_app_world_hash(editing_app, inspector);
        }

        let mut leaked_participants = Vec::new();
        if participants.len() != snapshot.participant_hashes.len() {
            for &(expected_name, _) in &snapshot.participant_hashes {
                if !participants
                    .iter()
                    .any(|p| p.participant_name() == expected_name)
                {
                    leaked_participants.push(format!("{expected_name}:missing_on_exit"));
                }
            }
            for participant in participants.iter() {
                let actual_name = participant.participant_name();
                if !snapshot
                    .participant_hashes
                    .iter()
                    .any(|(expected_name, _)| *expected_name == actual_name)
                {
                    leaked_participants.push(format!("{actual_name}:unexpected_on_exit"));
                }
            }
        }

        for (participant, &(expected_name, before_hash)) in
            participants.iter().zip(snapshot.participant_hashes.iter())
        {
            let actual_name = participant.participant_name();
            if actual_name != expected_name {
                leaked_participants.push(format!("{expected_name}:order_mismatch({actual_name})"));
            } else if participant.state_hash() != before_hash {
                leaked_participants.push(actual_name.to_owned());
            }
        }

        let participants_clean = participants.len() == snapshot.participant_hashes.len()
            && leaked_participants.is_empty();

        let report = PieExitReport {
            recovered_from_panic,
            panic_reason,
            world_hash_matched: post_exit_world_hash == snapshot.pre_enter_world_hash,
            pre_enter_world_hash: snapshot.pre_enter_world_hash,
            post_exit_world_hash,
            reloaded_from_auto_snapshot,
            undo_stack_unpolluted: current_undo_len == snapshot.pre_enter_undo_len,
            participants_clean,
            participant_count: participants.len(),
            leaked_participants,
        };

        self.reset();
        Ok(report)
    }

    pub fn reset(&mut self) {
        self.state = PieState::Editing;
        self.snapshot = None;
        self.play_steps_executed = 0;
    }
}

fn extract_panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "unknown panic payload".to_owned()
    }
}
