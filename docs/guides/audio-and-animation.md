# 音频总线限幅、3D 衰减与骨骼动画零延迟对齐指南

本文档整合 `unbound-engine-audio` 与 `unbound-engine-animation` 两类强耦合表现子系统的生产级实战契约，覆盖 **4 语义总线声部抢占与 `-1.0 dBFS` 硬限幅**、**3D 空间衰减与数据驱动遮挡**、**骨骼动画分层/Root Motion/2-Bone IK**，以及 **`BoneSocket` 零延迟对齐与 PIE 零残留**。

---

## 1. 音频 4 总线抢占与 `-1.0 dBFS` 主总线限幅

### 1.1 四条语义总线与默认预算策略

`AudioBus` 将所有声音按玩法优先级严格划分为 4 条独立总线，每条总线拥有独立的 `AudioBusPolicy`（并发上限、同类 `cue_id` 冷却、同 Cue 并发、淡出抢占时长与受控 RNG 音高微抖动）：

| `AudioBus` 枚举 | 优先级 (`priority()`) | 默认 `max_polyphony` | 默认 `cooldown_ms` | `max_same_cue` | `fade_out_ms` | `pitch_jitter_ratio` | 默认 `volume` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `AudioBus::Ui` | `3`（最高） | `4` | `0 ms` | `4` | `10 ms` | `0.00` | `1.00` |
| `AudioBus::PlayerCritical` | `2` | `8` | `30 ms` | `4` | `15 ms` | `0.02` (`±2%`) | `1.00` |
| `AudioBus::WorldSfx` | `1` | `16` | `45 ms` | `4` | `15 ms` | `0.06` (`±6%`) | `1.00` |
| `AudioBus::BgmAmbience` | `0`（最低） | `4` | `0 ms` | `2` | `20 ms` | `0.00` | `0.85` |

### 1.2 两级确定性抢占与幂等防爆音

当 `AudioService::play` 收到新播放请求时，按以下固定顺序执行拦截与抢占：

1. **输入清洗与拦截**：校验静音、非法增益、`30–60ms` 同 Cue 确定性冷却（按 `sim_tick * fixed_dt_secs` 换算逻辑毫秒，严禁读墙钟）、3D 距离早剔除，以及 `AudioCommandEvent` 的 `(sim_tick, event_seq)` 幂等去重；被拦截时返回 `AudioPlayOutcome::Skipped(AudioRejectionReason)`。
2. **无缝循环格式校验**：启用 `LoopConfig::full()` / `LoopConfig::region(...)` 时，仅允许 `AudioFormat::Wav`、`AudioFormat::Ogg` 与 `AudioFormat::Procedural`（`AudioFormat::supports_seamless_loop()`），MP3 等含帧填充格式会返回 `AudioError::UnsupportedLoopFormat`。
3. **两级淡出抢占**：
   - 先检查本总线同 `cue_id` 活跃声部是否达到 `max_same_cue`，超限时按 `(started_at_ms, voice_id)` 确定性选出最旧同 Cue 声部并以 `policy.fade_out_ms` 淡出抢占。
   - 再检查本总线总并发是否达到 `max_polyphony`，超限时淡出抢占**同总线**最旧声部——**绝不跨总线抢占高优总线**（例如海量的 `WorldSfx` 战斗音永远不会挤掉 `Ui` 或 `PlayerCritical` 声部）。
4. **静态与流式自动路由**：`AudioSource::resolve_routing(bus)` 按 `STATIC_SFX_MAX_SECS` (`5.0s`) 与 `STREAMING_BGM_MIN_SECS` (`10.0s`) 自动区分 `AudioRouting::StaticSound` 与 `AudioRouting::StreamingSound`。

所有抢占与丢弃计数均可从 `AudioService::telemetry()`（`AudioTelemetry` 的 `stolen_voices`、`stolen_by_bus`、`dropped_by_cooldown`、`dropped_by_sim_tick_dedup`、`culled_by_distance`）实时观测。

### 1.3 主总线压缩与 `-1.0 dBFS` 硬限幅

无论多少战斗声部叠加，主总线末级均串联 `MasterDynamicsProcessor`（压缩器 + 硬限幅器）：

- `HARD_LIMITER_CEILING_DBFS = -1.0`（对应线性峰值上限 `HARD_LIMITER_CEILING_LINEAR = 0.891`）。
- `MasterDynamicsConfig::default()` 默认启用 `-6.0 dBFS` 压缩阈值、`4:1` 压缩比、`5.0 ms` 起音、`80.0 ms` 释放与 `-1.0 dBFS` 硬限幅天花板。
- 纯 CPU 混音器 `AudioMixEngine`（默认 `MAX_CONCURRENT_VOICES = 16`）在 `fill_interleaved` 中全程应用该处理器，并通过 `peak_abs_sample()` 验证输出采样永不越过 `ceiling_linear()`。
- 无头 CI 与离线测试通过 `AudioServiceConfig::headless()` 或命令行 `--audio-driver=null`（`AudioDriver::Null` / `AudioDriver::KiraMock`）零硬件运行。

---

## 2. 3D 空间衰减曲线与数据驱动遮挡

### 2.1 三种 `AttenuationCurve` 衰减曲线

`SpatialAudioParams::new(position, min_distance, max_distance, curve)` 与 `AttenuationCurve::compute_gain(distance, min_distance, max_distance)` 在纯 CPU 侧完成确定性增益求值：

| 曲线枚举 | 核心公式（令 $u = \mathrm{clamp}(\frac{d - d_{\min}}{d_{\max} - d_{\min}}, 0, 1)$） | 适用场景 |
| :--- | :--- | :--- |
| `AttenuationCurve::Linear` | $1 - u$ | UI/技能提示等需要线性可预测衰减的声源 |
| `AttenuationCurve::InverseDistance` | $\frac{d_{\text{ref}}}{d_{\text{ref}} + (d - d_{\min})}$，其中 $d_{\text{ref}} = \max(d_{\min}, 0.25)$ | 真实物理感环境音与武器回响 |
| `AttenuationCurve::LogarithmicCutoff` | $1 - \frac{\ln(1 + 9u)}{\ln(10)}$ | 大地图 Boss 技能、远程爆炸等近处衰减平缓、远处快速收敛的声源 |

**防爆音与早剔除契约**：
- 距离 $d \le d_{\min}$ 时增益恒为 `1.0`；
- 归一化距离 $u > 0.9$（最后 `10%` 区间）统一乘以平滑尾因子 $(1 - u) / 0.1$ 归零，消除边界跳变爆音；
- $d \ge d_{\max}$ 时立即返回 `0.0`，并在 `AudioService::play` 阶段直接早剔除（`AudioRejectionReason::CulledByDistance`），不消耗后端声部槽位。

### 2.2 数据驱动 3D 遮挡与低通建议频率

通过 `AudioPlayRequest::with_occlusion(AudioOcclusionParams)` 或运行中调用 `AudioService::set_voice_occlusion(voice_id, occlusion)` 注入由物理射线算出的遮挡系数（`0.0..=1.0`）：

- `AudioOcclusionParams` 提供 `min_gain_scale`（默认 `0.2`）、`unoccluded_lpf_hz`（默认 `DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ = 20_000.0`）、`occluded_lpf_hz`（默认 `DEFAULT_OCCLUDED_LPF_CUTOFF_HZ = 800.0`）与 `curve_exponent`（默认 `1.5`）。
- `evaluate_spatial_gain(&spatial, listener.position, Some(occlusion))` 返回 `SpatialGainEvaluation`，同时产出 `distance_gain`、`occlusion_gain`、`combined_gain` 与 `suggested_lpf_cutoff_hz`。

```rust
use unbound_engine::audio::{
    AttenuationCurve, AudioBus, AudioListenerState, AudioOcclusionParams, AudioPlayRequest,
    AudioService, AudioSource, Envelope, SfxPatch, SfxVoiceSpec, SpatialAudioParams, Waveform,
};
use unbound_engine::core::Vec3;

fn play_3d_occluded_sfx(audio: &mut AudioService, sim_tick: u64) {
    audio.set_listener(AudioListenerState {
        position: Vec3::ZERO,
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });

    let patch = SfxPatch {
        name: "fireball_impact",
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Noise,
            start_freq_hz: 240.0,
            end_freq_hz: 60.0,
            delay_secs: 0.0,
            duration_secs: 0.18,
            gain: 0.8,
            envelope: Envelope::percussive(0.005, 0.12),
        }],
    };

    let req = AudioPlayRequest::new(
        "sfx.fireball.impact",
        AudioBus::WorldSfx,
        AudioSource::Procedural(patch),
    )
    .with_spatial(SpatialAudioParams::new(
        Vec3::new(12.0, 0.0, -4.0),
        2.0,
        30.0,
        AttenuationCurve::InverseDistance,
    ))
    .with_occlusion(AudioOcclusionParams::with_factor(0.65));

    let _outcome = audio.play(req, sim_tick);
}
```

> **推荐集成方式**：在 `Stage::FixedUpdate` 中仅向 `EventBus<AudioCommandEvent>` 写入 `AudioCommandEvent::play(sim_tick, event_seq, request)`，由 `AudioPlugin` 注册在 `Stage::Update` 的 `AudioConsumeSystem` 统一幂等消费，避免高刷补帧或回滚期间重复发声。

---

## 3. 骨骼动画、Root Motion 与 2-Bone IK

### 3.1 glTF 加载、分层混合与 `BoneMask`

- 使用 `load_gltf_bytes(&bytes)` 解析 `GltfAnimationAsset`（含 `Skeleton` 与 `Vec<AnimationClip>`），支持 `Interpolation::{Step, Linear, CubicSpline}`，旋转统一走最短弧 `slerp_shortest_arc`。
- `AnimationPlayer` 支持多层叠加：0 号基础全身层 + 通过 `add_layer` / `add_additive_layer` 增加的上半身覆盖层或叠加呼吸/受击层（`LayerBlendMode::{Override, Additive}`）。
- 局部遮罩由 `BoneMask::from_subtree(&skeleton, "spine")` 或 `BoneMask::from_joint_names(&skeleton, &["arm_r", "hand_r"])` 生成；单次动作可配置 `PlaybackMode::OnceAutoFadeOut { fade_out_duration }` 配合 `set_layer_fallback` 自动平滑回落至待机循环。
- 动画关键帧标记（`AnimationEventMarker`）在 `animation_fixed_step_system` 推进时自动采集为 `EntityAnimationEvent` 并写入事件总线，可直接桥接脚步声或打击判定。

### 3.2 Root Motion 提取与 KCC 交接

启用 Root Motion 后，引擎会在 `FixedUpdate` 内提取根骨骼单帧位移/偏航增量，并通过 `strip_root_motion_from_pose` 自动归零模型局部根位移，防止动画本身与角色 KCC 发生双倍位移：

```rust
use unbound_engine::animation::{AnimatedSkeleton, RootMotionConfig};
use unbound_engine::core::Quat;

fn consume_root_motion_for_kcc(anim: &mut AnimatedSkeleton, entity_rotation: Quat) {
    // 1. 装配时开启水平位移 + 偏航提取（默认保留垂直重心起伏）
    let _cfg = RootMotionConfig::new(0)
        .with_extract_translation_xz(true)
        .with_extract_translation_y(false)
        .with_extract_yaw(true);

    // 2. 在 FixedUpdate 动画步进后消费当帧局部增量并转为世界系 KCC 交接包
    let delta = anim.take_root_motion();
    let handoff = delta.to_kcc_handoff(entity_rotation);

    // handoff.world_horizontal_translation 可直接喂给 KccInput::desired_translation
    // handoff.next_rotation 为施加偏航增量后的规范化世界朝向
    let _ = (handoff.world_horizontal_translation, handoff.next_rotation);
}
```

### 3.3 解析 2-Bone IK（脚部贴地 / 手部瞄准）

`crates/unbound-engine-animation/src/ik.rs` 提供纯确定性解析双骨 IK 求解器，内置伸直奇点安全余量（`max_extension_margin`）与非有限输入防护：

```rust
use unbound_engine::animation::{TwoBoneIkInput, solve_two_bone_ik};
use unbound_engine::core::Vec3;

fn solve_foot_ik(hip: Vec3, knee: Vec3, ankle: Vec3, ground_target: Vec3, knee_pole: Vec3) {
    let input = TwoBoneIkInput::new(hip, knee, ankle, ground_target, knee_pole, 0.01);
    let sol = solve_two_bone_ik(input);
    debug_assert!(sol.is_finite());

    // sol.upper_rotation / sol.lower_rotation 为输入空间增量四元数
    // sol.lower_local_delta() 为下段骨骼相对上段的局部旋转增量
    // sol.clamped 指示目标是否超出肢体最大可达距离而被安全钳制
    let _ = (sol.upper_rotation, sol.lower_local_delta(), sol.clamped);
}
```

---

## 4. `BoneSocket` 零延迟对齐、GPU 蒙皮桥接与 PIE 复位

### 4.1 为什么 `BoneSocket` 能做到零帧延迟？

传统做法常在渲染提取阶段直接读取上一帧缓存的骨骼世界矩阵，导致高速挥剑或冲刺时武器挂点比手部慢 1 帧。`AnimationPlugin` 在双阶段强制执行同源同步更新：

1. **`Stage::FixedUpdate`（`animation_fixed_step_system`）**：先按 `Entity` 升序推进 `TweenPlayer`，再推进 `AnimatedSkeleton`（`step_fixed_with_root_motion` 计算 `SkeletonPose`），**紧接着在同一 Tick 内调用 `sockets.update_all(skeleton, pose)`**。
2. **`Stage::Update`（`animation_update_interpolate_system`）**：按 `ctx.time.alpha` 对 `prev_local` 与 `cur_local` 执行高刷插值（`update_interpolated`），**紧接着在同一帧内再次调用 `sockets.update_all(skeleton, pose)`**。

```rust
use unbound_engine::animation::{AnimatedSkeleton, BoneSocket, JointTransform};
use unbound_engine::core::{Quat, Vec3};

fn attach_weapon_socket(anim: &mut AnimatedSkeleton) {
    let offset = JointTransform::from_trs(Vec3::new(0.0, 0.05, 0.12), Quat::IDENTITY, Vec3::ONE);
    anim.sockets
        .attach(BoneSocket::new("right_hand_weapon", "hand_r", offset));

    // 在 animation_fixed_step_system / animation_update_interpolate_system 之后读取，零延迟对齐
    if let Some(weapon_world_mat) = anim.sockets.world_matrix("right_hand_weapon") {
        let _ = weapon_world_mat;
    }
}
```

### 4.2 48B `Mat3x4` GPU 蒙皮桥接

`SkinningBatch` 负责将 `World` 内全部 `AnimatedSkeleton` 打包为全局连续 48 字节对齐（`MAT3X4_BYTE_SIZE == 48`）的 `Mat3x4` SSBO 缓冲：
- 调用 `batch.extract_from_world(&world, &SkinBoundsConfig::new().with_joint_padding(0.15))` 按实体升序打包；
- 根据实体的 `BoundsMode`（`ConservativeStatic` / `PerJointUnion` / `Disabled`）自动解析 `Unbound3dBoundsMode`；
- 通过 `batch.submit_to(&mut sink)`（实现 `SkinningPaletteSink`）或 `batch.as_ssbo_bytes()` 提交至渲染层。

### 4.3 PIE 退出零残留检查清单

- **音频**：退出 PIE 时由 `AudioPieParticipant` 自动调用 `AudioService::stop_all()`（淡出清场活跃声部、清空 `cooldown_last_played_ms` 与 `processed_event_keys`）并 `restore_pie_snapshot(&snapshot)`，退出后断言 `audio.is_pie_clean()` 为真。
- **动画**：调用 `reset_animation_pie_state(&mut world)`（或交由 `AnimationPieParticipant`）重置全部 `AnimatedSkeleton` 槽位/姿态/挂点与 `TweenPlayer`，并通过 `animation_runtime_state_hash(&world)` 校验前后一致性。
