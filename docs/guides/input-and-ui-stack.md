# 输入系统、和弦连招、改键冲突与 UI 焦点栈实战指南

`unbound-engine-input` 与 `unbound-engine-ui` 共同构成引擎的交互主干：前者以确定性固定步长语义动作驱动玩法、和弦/连招与回放录制，后者以声明式屏幕/弹窗/模态栈、命中穿透仲裁与 3D-to-2D 世界挂点投影驱动 HUD 与菜单界面。

本指南涵盖四项核心实战：**`ChordComboRecognizer` 和弦与连招识别**、**窗口失焦防粘滞与上下文吞咽**、**改键冲突检测与差分配置**，以及 **`UiScreenStack` 焦点栈与 3D-to-2D HUD 投影**。

---

## 1. `ChordComboRecognizer` 和弦、连招与输入缓冲

### 1.1 输入系统调度顺序与总装容器

`InputPlugin` 将输入消费系统注册在 `Stage::FixedUpdate` 的最前排（`INPUT_SYSTEM_ORDER = -1000`），确保物理、导航与玩法系统在同一 Tick 读到最新的 `ActionSnapshot`。核心资源 `InputRuntime` 聚合了全部 6 个确定性组件：

- `action_map: ActionMap`：多上下文键位映射表；
- `context_stack: InputContextStack`：活跃上下文优先级栈与 `swallowed_until_released` 防穿透集合；
- `queue: PendingInputQueue`：只追加不覆盖的原始事件缓冲队列（仅在帧内首个固定步 `is_first_fixed_tick_in_frame == true` 时消费边沿）；
- `buffer: ActionBuffer`：轻量单动作 Tick 缓冲器；
- `chord_combo: ChordComboRecognizer`：带优先级、暂扣（holdback）与防重复触发的和弦/连招识别器；
- `current_snapshot: ActionSnapshot`：本 Tick 规范化语义动作快照。

### 1.2 和弦（Chord）与连招（Combo）规则配置

`ChordComboRecognizer` 完全基于整数 `sim_tick` 运行（默认缓冲窗口 `DEFAULT_INPUT_BUFFER_WINDOW_TICKS = 8` Tick，默认历史容量 `DEFAULT_COMBO_HISTORY_CAPACITY = 64`）：

| 规则类型 | 构造与关键选项 | 行为说明 |
| :--- | :--- | :--- |
| `ChordDefinition` | `ChordDefinition::new(id, actions, window_ticks, priority)` + `.with_consume_inputs(true)` | 无序同时按下多个动作（如 `LB + RB` 释放终结技）；`priority` 高者先匹配，默认消耗成员按键防止单键误触 |
| `ComboRule` | `ComboRule::new(id, steps, max_gap_ticks, priority)` + `.with_max_total_ticks(n)` + `.with_consume_inputs(true)` | 有序多段连招（如轻击→轻击→重击），同时支持相邻步最大间隔 `max_gap_ticks` 与总耗时上限 `max_total_ticks` |
| `set_chord_holdback(true)` | `ChordComboRecognizer::set_chord_holdback` | 开启后，当玩家按下某和弦的成员键且窗口尚未过期时暂扣其单键派发；若窗口到期仍未凑齐和弦，再安全释放为 `single_actions` |

### 1.3 和弦与连招识别实战示例

```rust
use unbound_engine::input::{
    ActionId, ActionMap, ChordComboRecognizer, ChordDefinition, ComboId, ComboRule,
    InputContextStack, InputRuntime,
};

fn setup_and_dispatch_combos(runtime: &mut InputRuntime, sim_tick: u64) {
    let light = ActionId::from_name("attack_light");
    let heavy = ActionId::from_name("attack_heavy");
    let dodge = ActionId::from_name("dodge");

    let mut recognizer = ChordComboRecognizer::with_buffer_window(8);
    recognizer.set_chord_holdback(true);

    // 1. 高优先级和弦：4 Tick 窗口内同时按下 light + heavy 触发处决，并消费成员键
    recognizer.register_chord(
        ChordDefinition::new(ComboId::from_name("execute_chord"), vec![light, heavy], 4, 20)
            .with_consume_inputs(true),
    );

    // 2. 有序三段连招：步间最多间隔 12 Tick，总耗时不超过 30 Tick
    recognizer.register_combo(
        ComboRule::new(
            ComboId::from_name("light_light_heavy"),
            vec![light, light, heavy],
            12,
            10,
        )
        .with_max_total_ticks(30),
    );

    runtime.chord_combo = recognizer;

    // 3. 在 FixedUpdate 首个子步消费原始输入并统一产出和弦/连招/单动作派发结果
    let dispatch = runtime.step_fixed_tick_with_dispatch(sim_tick, true);
    let _ = (&dispatch.chords, &dispatch.combos, &dispatch.single_actions);

    // 4. 动作硬直结束时也可直接查询并消费仍在 8 Tick 缓冲窗口内的闪避输入
    if runtime.chord_combo.consume_buffered_action(dodge, sim_tick, 8) {
        // 触发缓冲闪避
    }
}

fn new_runtime() -> InputRuntime {
    InputRuntime::new(ActionMap::new(), InputContextStack::new())
}
```

---

## 2. 窗口失焦防粘滞与上下文吞咽

### 2.1 窗口失焦防粘滞机制

桌面端 Alt-Tab 或系统弹窗夺走焦点时，操作系统往往不会补发已经按下按键的 `KeyUp` 事件，导致角色永久卡死在奔跑或开火状态。`unbound-engine-input` 通过确定性合成释放边沿根治此问题：

1. 宿主窗口收到失焦回调时，调用 `InputRuntime::on_focus_lost()`（底层向 `PendingInputQueue` 推入 `RawInputEvent::WindowFocusChanged { focused: false }`）；重获焦点时调用 `on_focus_gained()`。
2. 下一固定步调用 `PendingInputQueue::consume_for_tick` 时，队列会确定性地为所有仍处于按住状态的键盘键、鼠标键与手柄键**合成 `just_released` 释放边沿**，同步解除这些按键上的 `swallowed_until_released` 锁，并将全部模拟轴与鼠标增量清零。
3. 若业务启用了 `InputAccessibilityLayer` 的长按转切换（`HoldToToggleRule`），可通过 `ToggleFocusPolicy::ReleaseOnFocusLoss`（默认，失焦时自动解除锁存并合成 `just_released`）或 `ToggleFocusPolicy::PreserveOnFocusLoss`（适合显式自动奔跑开关）精细控制。

### 2.2 `InputContextStack` 优先级与防穿透吞咽

- `InputContext` 通过 `priority: i32` 排序，高优先级上下文若设置 `blocks_lower_contexts: true` 将阻断下层玩法上下文。
- 当菜单层使用 `Escape` 或 `Space` 关闭自身并弹出上层上下文时，可调用 `context_stack.swallow_until_released(DigitalBinding::Key(KeyCode::Escape))`：在该物理按键真正松开前，下层玩法上下文不会收到重复触发或按住态，彻底杜绝“按一次 ESC 关完菜单顺手又触发一次翻滚”的穿透 Bug。

---

## 3. 改键冲突检测与差分配置持久化

`ActionMap` 与 `ActionRebindProfile` 为设置页改键提供冲突预检、安全改键、强制覆盖与轻量差分持久化四步闭环：

| 方法 | 行为与返回值 |
| :--- | :--- |
| `detect_rebind_conflicts(ctx_id, action, slot, new_source)` | 预检目标上下文中与 `new_source` 任一 `PhysicalInput` 重叠的既有绑定，返回 `Vec<BindingConflict>` |
| `rebind_action(ctx_id, action, kind, slot, new_source)` | 零冲突时原子改键；存在冲突时拒绝修改并返回 `Err(InputError::BindingConflict { conflicts })` |
| `rebind_action_force(ctx_id, action, kind, slot, new_source)` | 强行写入新绑定并自动解绑冲突槽位，返回被顶掉的 `Vec<BindingConflict>` 供设置页高亮提示 |
| `unbind_action` / `restore_defaults` / `restore_context_defaults` | 解绑单槽位或一键恢复全量/单上下文默认键位 |
| `diff_patch()` / `to_ron_patch()` / `from_ron_patch(defaults, ron)` | 仅序列化与默认键位的差分 `BindingPatch`（含 `BindingOverride`），升级版本新增默认键位时不会丢失玩家自定义改键 |

```rust
use unbound_engine::input::{
    ActionBinding, ActionId, ActionKind, ActionMap, ActionRebindProfile, BindingSource,
    DigitalBinding, InputContext, InputContextId, InputError, KeyCode,
};

fn rebind_with_conflict_check() -> Result<(), InputError> {
    let ctx_id = InputContextId(1);
    let jump = ActionId::from_name("jump");
    let dash = ActionId::from_name("dash");

    let mut defaults = ActionMap::new();
    let mut gameplay = InputContext::new(ctx_id, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::key(jump, KeyCode::Space))
        .add_binding(ActionBinding::key(dash, KeyCode::ShiftLeft));
    defaults.insert_context(gameplay);

    let mut profile = ActionRebindProfile::new(defaults.clone());
    let new_src = BindingSource::Digital(DigitalBinding::Key(KeyCode::Space));

    // 1. 先预检冲突：Space 已被 jump 占用
    let conflicts = profile.detect_conflicts(ctx_id, dash, 0, new_src.clone());
    assert!(!conflicts.is_empty());

    // 2. 安全改键会返回 Err(InputError::BindingConflict)
    assert!(matches!(
        profile.rebind(ctx_id, dash, ActionKind::Digital, 0, new_src.clone()),
        Err(InputError::BindingConflict { .. })
    ));

    // 3. 玩家确认覆盖后执行强制改键，并导出差分 RON 补丁持久化
    let displaced = profile.rebind_force(ctx_id, dash, ActionKind::Digital, 0, new_src)?;
    assert_eq!(displaced.len(), 1);
    let ron_patch = profile.to_ron_patch();
    let _restored = ActionRebindProfile::from_ron_patch(defaults, &ron_patch)?;
    Ok(())
}
```

---

## 4. `UiScreenStack` 焦点栈、输入仲裁与 3D-to-2D HUD 投影

`UiPlugin` 将 `UiRuntime` 接入 `Stage::Update`（`UI_UPDATE_SYSTEM_ORDER = 100`）与 `Stage::RenderExtract`（`UI_RENDER_EXTRACT_SYSTEM_ORDER = 200`），聚合了 `stack`、`nav_bridge`、`arbiter`、`hud`、`scaler` 与 `pass_contract`（强制 `UiPassOrder::PostTonemap` 避免 3D 后处理污染 UI 色彩）。

### 4.1 `UiScreenStack` 声明式层栈与嵌套焦点陷阱

- **三类标准层**：`ScreenLayerKind::Screen`（全屏/主菜单）、`ScreenLayerKind::Popup`（轻量可轻点关闭的弹层，`light_dismiss: true`）、`ScreenLayerKind::Modal`（阻断底层并锁死焦点的模态框），分别通过 `ScreenDescriptor::{screen, popup, modal}` 构造。
- **输入模式与仿真暂停自动派生**：无需手写全局布尔标志，`stack.active_input_mode()` 自动给出 `UiInputMode::{Game, GameAndUi, UiOnly}`，`stack.simulation_paused()` 自动聚合栈中所有层的 `InputConfig::pauses_simulation`。
- **焦点保存、陷阱与恢复**：`push(descriptor)` 自动压入 `FocusTrapSpec` 并将焦点移至 `desired_focus_target`；`pop()` 或 `pop_by_id(id)` 退出顶层时自动恢复下层先前的焦点；`dismiss_light_popups()` 一键收起顶层连续的轻关闭弹窗。
- **键鼠/手柄焦点环自动切换**：调用 `stack.set_input_source(UiInputSourceKind)` 后，`Keyboard` / `Gamepad` 自动显示焦点环，`Mouse` / `Touch` 在自动策略下隐藏焦点环（`stack.focus_ring_visible()`）。
- **输入路由仲裁（`UiInputArbiter`）**：`HudRootContainer` 默认 `HitTest::Ignore`，确保 HUD 空白区鼠标事件穿透到 3D 视口；`arbiter.route_pointer(...)` 与 `arbiter.route_digital(...)` 返回 `InputRouteTarget::{Ui, Game, Swallowed}`，并对关闭菜单的按键施加 `SwallowKey` 吞咽保护。

### 4.2 `CanvasScaler`、安全区与 3D-to-2D HUD 投影

`projection.rs` 以 `REFERENCE_RESOLUTION`（`1920x1080`）为设计基准，提供确定性缩放、相机背面剔除与屏幕外边沿指示器：

| API | 核心职责 |
| :--- | :--- |
| `CanvasScaler::resolve(viewport)` / `resolve_with_hidpi(logical_size, hidpi_scale)` | 按 `ScalePolicy::Expand` 或 `ScalePolicy::Integer` 与 `SafeAreaInsets` 解析 `ScreenLayoutMetrics`（含逻辑画布尺寸与安全区矩形） |
| `UiRuntime::extract_world_anchors(&world, view_proj, alpha)` | 在 `RenderExtract` 阶段按 `alpha` 插值 `PreviousTransform` → `Transform`，批量投影 ECS 内全部 `WorldAnchor3D` |
| `project_world_to_screen(id, world_pos, world_offset, view_proj, logical_canvas_size)` | 输出 `ProjectedAnchor2D`；当齐次 `clip_w <= BEHIND_CAMERA_W_EPSILON`（`1e-6`）时标记 `behind_camera = true, visible = false`，防止背面目标镜像翻转到屏幕中央 |
| `UiRuntime::project_world_anchors_safe` / `map_anchors_to_safe_area` | 批量将投影坐标钳制进安全区并附带物理像素坐标（`SafeAreaProjectedAnchor`） |
| `UiRuntime::project_world_anchor_with_edge_indicator(anchor, view_proj, padding)` | 输出 `EdgeIndicatorProjectedAnchor`：目标在屏幕外或相机背后时自动投影到安全区边缘并给出精确箭头朝向 `edge_angle_rad` |
| `UiRuntime::spawn_world_floating_text` + `HudFastPath` / `FloatingHudPool` | 直接在 3D 挂点处生成池化零分配飘字，支持 `HudAnimClockKind::{Scaled, Unscaled}` 双时钟（暂停时世界飘字冻结、菜单弹簧动画照常运行） |

```rust
use unbound_engine::core::{Mat4, Vec2, Vec3};
use unbound_engine::ui::{
    CanvasScaler, HudAnimClockKind, SafeAreaInsets, ScalePolicy, ScreenDescriptor, ScreenId,
    UiInputMode, UiRuntime, WorldAnchor3D,
};
use unbound_ui::{FocusId, ScopeId};

fn drive_ui_stack_and_hud_projection(view_proj: Mat4) {
    let mut ui = UiRuntime::new();
    ui.scaler = CanvasScaler::new(
        Vec2::new(1920.0, 1080.0),
        ScalePolicy::Expand,
        SafeAreaInsets::uniform(32.0),
    );
    ui.set_viewport(Vec2::new(2560.0, 1440.0));

    // 1. 压入暂停菜单（自动进入 UiOnly 并请求暂停仿真）
    let pause_id = ScreenId::from_name("pause_menu");
    let resume_btn = FocusId::new(101);
    let quit_btn = FocusId::new(102);
    ui.stack.push(ScreenDescriptor::screen(
        pause_id,
        ScopeId::new(10),
        true,
        Some(resume_btn),
        vec![resume_btn, quit_btn],
    ));
    assert_eq!(ui.stack.active_input_mode(), UiInputMode::UiOnly);
    assert!(ui.stack.simulation_paused());

    // 2. 投影 3D Boss 头顶锚点，支持屏幕外边沿指示器与安全区飘字
    let boss_anchor = WorldAnchor3D::at_world_pos(42, Vec3::new(10.0, 0.0, -15.0), Vec3::new(0.0, 2.4, 0.0));
    let indicator = ui.project_world_anchor_with_edge_indicator(boss_anchor, view_proj, Vec2::splat(24.0));
    let _ = (indicator.position, indicator.is_offscreen, indicator.edge_angle_rad);

    let _text_id = ui.spawn_world_floating_text(
        boss_anchor,
        view_proj,
        "-128",
        Vec2::new(0.0, -48.0),
        0.75,
        HudAnimClockKind::Scaled,
        true,
        Vec2::splat(16.0),
    );
}
```

### 4.3 输入与 UI 的 PIE 零残留闭环

- **`InputRuntime`** 直接实现 `PieParticipant`，退出 PIE 时清空 `PendingInputQueue`、`ActionBuffer`、`ChordComboRecognizer` 历史缓冲与临时吞咽锁，并还原进入前的上下文栈与 `ActionMap`，通过 `input_layer_hash()` 验证逐字节一致。
- **`UiRuntime`** 提供 `enter_pie() -> UiRuntimePieSnapshot` 与 `exit_pie(&snapshot)`（内部执行 `reset_pie_state()` + `restore_pie_snapshot(&snapshot)`），并封装为 `UiPieParticipant` 纳入 `EnginePieParticipants`，确保试玩期打开的弹窗、残留飘字、焦点陷阱与 `SwallowKey` 在退出 PIE 后 100% 清零。
