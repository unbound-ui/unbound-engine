# Cookbook：自定义 `PieParticipant` 零泄漏接入实战

> 本手册演示如何为游戏业务自定义的隐式状态（如技能冷却表、波次刷怪队列、连击计分缓存）实现 `unbound_engine_core::PieParticipant`，并与 `EnginePieParticipants` 及 `PieSession` 联动，完成 **进入 PIE 快照 -> 运行态修改 / panic 隔离 -> 退出 PIE 零泄漏校验** 的完整闭环。
> 底层契约请参阅 [PIE 生命周期与四阶段确定性调度规范](../architecture/pie-lifecycle-and-tick-order.md)。

---

## 适用场景

当你的子系统或玩法管理器持有**未存入 ECS `World` 组件**的状态（例如全局资源、队列缓存、计时器池、外部状态机）时，仅仅克隆 `World` 无法在退出 PIE 时将其还原。只要实现 `PieParticipant` 并传入 `PieSession::enter` / `exit`，即可纳入引擎的自动快照、清理与哈希审计。

---

## 第 1 步：定义自定义子系统并实现 `PieParticipant`

以下示例实现一个 `WaveDirector`（波次刷怪导演），包含持久配置字段与运行期瞬态队列 `pending_spawns`：

- `capture_pie_snapshot`：在进入 PIE 前克隆编辑态基线；
- `reset_pie_state`：退出 PIE 时先清空所有运行期瞬态队列；
- `restore_pie_snapshot`：恢复进入 PIE 前的编辑态快照；
- `state_hash`：使用 `Blake3Hasher` 按固定顺序对所有影响状态一致性的字段计算 32 字节摘要（**严禁使用 `HashMap` 无序迭代**，统一使用 `BTreeMap` 或排序切片）。

```rust
use std::collections::BTreeMap;
use unbound_engine::core::{Blake3Hasher, PieParticipant};

#[derive(Debug, Clone, PartialEq)]
struct WaveDirectorSnapshot {
    current_wave: u32,
    spawn_cooldown_secs: f32,
    wave_weights: BTreeMap<String, u32>,
}

#[derive(Debug, Default)]
pub struct WaveDirector {
    pub current_wave: u32,
    pub spawn_cooldown_secs: f32,
    pub wave_weights: BTreeMap<String, u32>,
    /// 仅在运行态产生的待刷怪瞬态队列，退出 PIE 必须清零。
    pub pending_spawns: Vec<u64>,
    pie_snapshot: Option<WaveDirectorSnapshot>,
}

impl WaveDirector {
    pub fn new() -> Self {
        let mut wave_weights = BTreeMap::new();
        wave_weights.insert("slime".to_owned(), 10);
        wave_weights.insert("goblin".to_owned(), 5);
        Self {
            current_wave: 1,
            spawn_cooldown_secs: 2.5,
            wave_weights,
            pending_spawns: Vec::new(),
            pie_snapshot: None,
        }
    }
}

impl PieParticipant for WaveDirector {
    fn participant_name(&self) -> &'static str {
        "wave_director"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(WaveDirectorSnapshot {
            current_wave: self.current_wave,
            spawn_cooldown_secs: self.spawn_cooldown_secs,
            wave_weights: self.wave_weights.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        // 清理所有运行期瞬态缓冲，防止残留在编辑态
        self.pending_spawns.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_wave = snapshot.current_wave;
            self.spawn_cooldown_secs = snapshot.spawn_cooldown_secs;
            self.wave_weights = snapshot.wave_weights;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.current_wave);
        // Blake3Hasher::write_f32 自动规范化 -0.0 与 NaN
        hasher.write_f32(self.spawn_cooldown_secs);
        hasher.write_u64(self.wave_weights.len() as u64);
        for (enemy_id, weight) in &self.wave_weights {
            hasher.write_str(enemy_id);
            hasher.write_u32(*weight);
        }
        // 将瞬态队列纳入哈希：若退出时忘记清空 pending_spawns，PieExitReport 将立刻报泄漏
        hasher.write_u64(self.pending_spawns.len() as u64);
        for &spawn_id in &self.pending_spawns {
            hasher.write_u64(spawn_id);
        }
        hasher.finalize()
    }
}
```

> **设计要点**：把 `pending_spawns` 纳入 `state_hash()` 是防止“假通过”的关键——进入 PIE 前它为空，若 `reset_pie_state()` 遗漏清理，退出时的哈希审计会立刻把 `"wave_director"` 标记到 `PieExitReport.leaked_participants` 中。

---

## 第 2 步：与 9 类内建参与者合并接入 `PieSession`

在启用 `editor` 或 `debug-overlay` 特性后，可以将 `EnginePieParticipants::new_headless(...)` 提供的 9 个引擎内建参与者与自定义 `WaveDirector` 拼装成统一的 `&mut [&mut dyn PieParticipant]` 切片，顺序在 `enter` 与 `exit` 之间**必须保持严格一致**（否则会触发 `order_mismatch` 告警）：

```rust
use unbound_engine::core::{ComponentRegistry, PieParticipant};
use unbound_engine::inspector::{InspectorComponentRegistry, PieSession, PieState, PieStepOutcome};
use unbound_engine::{
    DEFAULT_ENGINE_RNG_SEED, EnginePieParticipants, assemble_headless_app,
};

pub fn run_pie_roundtrip_with_custom_participant() {
    let mut editing_app = assemble_headless_app(DEFAULT_ENGINE_RNG_SEED);
    let inspector_registry = InspectorComponentRegistry::new();
    let component_registry = ComponentRegistry::new();

    let mut engine_participants = EnginePieParticipants::new_headless(DEFAULT_ENGINE_RNG_SEED);
    let mut wave_director = WaveDirector::new();
    let mut session = PieSession::new();
    let undo_stack_len = 0;

    // 1. 进入 PIE：注意 enter 与 exit 的参与者切片顺序必须一致
    let mut play_app = {
        let mut all: Vec<&mut dyn PieParticipant> =
            engine_participants.participants_mut().into_iter().collect();
        all.push(&mut wave_director);
        session
            .enter(
                &editing_app,
                &inspector_registry,
                &component_registry,
                &mut all,
                undo_stack_len,
            )
            .expect("enter PIE should succeed")
    };
    assert_eq!(session.state(), &PieState::Playing);

    // 2. 运行态推进与修改：受 step_play_guarded panic 隔离保护
    let outcome = session
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(10);
            wave_director.current_wave = 4;
            wave_director.spawn_cooldown_secs = 0.25;
            wave_director.pending_spawns.extend([101, 102, 103]);
        })
        .expect("guarded step should run");
    assert_eq!(outcome, PieStepOutcome::Stepped);

    // 3. 退出 PIE：自动 drop(play_app)、reset -> restore，并校验零泄漏
    let exit_report = {
        let mut all: Vec<&mut dyn PieParticipant> =
            engine_participants.participants_mut().into_iter().collect();
        all.push(&mut wave_director);
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector_registry,
                &component_registry,
                &mut all,
                undo_stack_len,
            )
            .expect("exit PIE should succeed")
    };

    assert_eq!(session.state(), &PieState::Editing);
    assert!(
        exit_report.is_zero_leak(),
        "PIE 退出检测到泄漏: {:?}",
        exit_report.leaked_participants
    );
    assert!(engine_participants.all_transient_states_clean());
    assert_eq!(wave_director.current_wave, 1);
    assert!(wave_director.pending_spawns.is_empty());
}
```

---

## 第 3 步：验证运行态 Panic 自动回滚

在集成测试中建议额外覆盖“运行态触发 `panic!` 后编辑器存活且无损复原”的回归用例：

```rust
let outcome = session
    .step_play_guarded(&mut play_app, |_app| {
        wave_director.current_wave = 99;
        wave_director.pending_spawns.push(999);
        panic!("simulated gameplay panic");
    })
    .expect("step_play_guarded catches panic without returning Err");

assert!(matches!(outcome, PieStepOutcome::Aborted { .. }));
assert!(matches!(session.state(), PieState::Aborted { .. }));

// 即使处于 Aborted 状态，依然可以直接调用 session.exit(...) 完整回滚到 Editing
```

---

## 常见泄漏排查速查

| `PieExitReport.leaked_participants` 条目 | 根因 | 修复方式 |
| --- | --- | --- |
| `"wave_director"` | 退出后 `state_hash()` 与进 PIE 前不一致 | 检查 `reset_pie_state()` 是否遗漏清空瞬态缓冲，或 `restore_pie_snapshot()` 是否遗漏还原字段 |
| `"wave_director:missing_on_exit"` | 退出时未传入该参与者 | 确保构建 `all: Vec<&mut dyn PieParticipant>` 抽成统一函数供 `enter` / `exit` 复用 |
| `"wave_director:order_mismatch(...)"` | `enter` 与 `exit` 参与者排列顺序不同 | 固定参与者注册顺序，禁止用无序集合组装 |
| `undo_stack_unpolluted == false` | 运行态误操作写入了编辑器 Undo 栈 | 确保 PIE 期间禁用或旁路编辑态 Undo 记录 |
