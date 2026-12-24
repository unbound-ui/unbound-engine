//! 同进程双 `World` 快照 PIE（Play-In-Editor）基础生命周期钩子与 `catch_unwind` 崩溃兜底。
//!
//! 遵循 PIE 零泄漏原则：统一复用 L0 [`unbound_engine_core::PieParticipant`] 契约；
//! 进入试玩时捕获编辑态 `.scene.ron` 自动快照与全部 [`PieParticipant`] 状态，
//! 在隔离的试玩 [`EngineApp`] 中步进并通过 [`std::panic::catch_unwind`] 捕获试玩异常；
//! 退出（无论正常退出还是异常中止）均无条件回滚全部已注册参与者并校验编辑态世界哈希零污染。

use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{ComponentRegistry, SceneAsset};
use unbound_engine_core::{EngineApp, FixedTimestepClock};

pub use unbound_engine_core::PieParticipant;

use crate::error::InspectorError;
use crate::protocol::compute_app_world_hash;
use crate::registry::InspectorComponentRegistry;

/// PIE 试玩生命周期状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PieState {
    /// 编辑态：玩法仿真停机。
    Editing,
    /// 试玩态：正在隔离的试玩 `World` 中推进。
    Playing,
    /// 异常中止态：试玩步进捕获到 panic，等待无条件回滚并恢复编辑态。
    Aborted {
        /// 捕获到的 panic 摘要信息。
        reason: String,
    },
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

/// 单步试玩受保护执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PieStepOutcome {
    /// 本步正常完成。
    Completed,
    /// 本步触发了 panic，已被 `catch_unwind` 拦截并转入 [`PieState::Aborted`]。
    Panicked {
        /// 捕获到的 panic 消息。
        reason: String,
    },
}

/// PIE 退出与回滚校验报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PieExitReport {
    /// 是否因试玩期间发生 panic 而触发异常回滚。
    pub recovered_from_panic: bool,
    /// 若发生异常，记录 panic 摘要。
    pub panic_reason: Option<String>,
    /// 进入 PIE 前记录的编辑态世界哈希。
    pub pre_enter_world_hash: String,
    /// 退出回滚后的编辑态世界哈希。
    pub post_exit_world_hash: String,
    /// 编辑态世界哈希是否在回滚后严格一致。
    pub world_hash_matched: bool,
    /// 是否因检测到编辑态污染而触发了 `.scene.ron` 自动快照硬重载。
    pub reloaded_from_auto_snapshot: bool,
    /// 编辑态 Undo 栈深度是否在 PIE 期间保持零污染。
    pub undo_stack_unpolluted: bool,
    /// 所有 [`PieParticipant`] 状态哈希是否全部严格还原。
    pub participants_clean: bool,
    /// 本次 PIE 退出时完成回滚校验的 [`PieParticipant`] 总数。
    #[serde(default)]
    pub participant_count: usize,
    /// 若存在未归零、哈希失配或退出列表不一致的参与者，记录其诊断名称列表。
    #[serde(default)]
    pub leaked_participants: Vec<String>,
}

impl PieExitReport {
    /// 判断本次 PIE 退出是否同时满足世界哈希、Undo 栈与全部参与者零泄漏。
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

/// 同进程双 `World` 快照 PIE 生命周期控制器。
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
    /// 创建处于编辑态的 PIE 控制器。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: PieState::Editing,
            snapshot: None,
            play_steps_executed: 0,
        }
    }

    /// 返回当前 PIE 状态。
    #[must_use]
    pub const fn state(&self) -> &PieState {
        &self.state
    }

    /// 返回当前是否处于试玩态。
    #[must_use]
    pub const fn is_playing(&self) -> bool {
        matches!(self.state, PieState::Playing)
    }

    /// 返回本次试玩已执行的受保护步数。
    #[must_use]
    pub const fn play_steps_executed(&self) -> u64 {
        self.play_steps_executed
    }

    /// 返回进入 PIE 时自动捕获的 `.scene.ron` 快照文本（若处于试玩/中止态）。
    #[must_use]
    pub fn auto_snapshot_ron(&self) -> Option<&str> {
        self.snapshot.as_ref().map(|s| s.scene_ron.as_str())
    }

    /// 进入同进程双 `World` PIE：捕获编辑态 `.scene.ron` 自动快照并构造完全隔离的试玩 [`EngineApp`]。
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

    /// 在 `catch_unwind` 异常兜底保护下推进单步试玩逻辑。
    ///
    /// 一旦试玩逻辑发生 panic，自动转入 [`PieState::Aborted`] 而不导致宿主编辑器进程崩溃。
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

    /// 退出 PIE（无论正常退出还是 panic 异常中止）并执行全量回滚与零泄漏校验。
    ///
    /// 若检测到编辑态世界在试玩期间被意外篡改，则自动使用进入前捕获的 `.scene.ron` 快照硬重载。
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

        // 显式销毁试玩沙盒世界，确保试玩态实体与瞬态资源立即释放。
        drop(play_app);

        let snapshot = self
            .snapshot
            .take()
            .ok_or(InspectorError::InvalidPieState {
                expected: "captured PieSnapshot",
                actual: "missing snapshot",
            })?;

        // 逐字节还原编辑态时钟与全部已注册参与子系统。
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

    /// 彻底重置 PIE 控制器内部状态回编辑态（PIE 零泄漏）。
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
