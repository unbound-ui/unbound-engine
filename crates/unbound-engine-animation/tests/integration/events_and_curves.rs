//! Wave-5 确定性动画事件轨与标量/向量曲线采样纯 CPU 无头集成测试：
//! 覆盖多圈循环回绕与边界时间戳不漏不重、反向播放顺序、随机 `seek` 与换向去重、
//! 乱序注册双跑逐比特一致、`CubicHermite`/`Step`/`Linear` 连续性与 `Pre`/`Post` 外推、
//! 畸形 `NaN`/`±Inf`/空曲线零 panic 清洗，以及正常与 panic PIE 退出零残留校验。

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use glam::{Vec2, Vec3, Vec4};
use unbound_engine_animation::{
    AnimationCurve, AnimationEvent, AnimationEventTrack, CurveExtrapolation, CurveInterpolation,
    EventTriggerCursor, Keyframe, ScalarCurve, Vec3Curve,
};
use unbound_engine_core::PieParticipant;

/// 辅助统计触发事件名称出现次数（基于确定性 `BTreeMap`）。
fn count_events(events: &[AnimationEvent]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for ev in events {
        *counts.entry(ev.name.clone()).or_insert(0) += 1;
    }
    counts
}

/// 模拟编辑器 PIE 生命周期 RAII 守卫，在正常退出或 panic 展开时统一执行清零与快照还原。
struct PieScopeGuard<'a, P: PieParticipant> {
    participant: &'a mut P,
}

impl<'a, P: PieParticipant> PieScopeGuard<'a, P> {
    fn enter(participant: &'a mut P) -> Self {
        participant.capture_pie_snapshot();
        Self { participant }
    }

    fn get(&self) -> &P {
        self.participant
    }

    fn get_mut(&mut self) -> &mut P {
        self.participant
    }
}

impl<P: PieParticipant> Drop for PieScopeGuard<'_, P> {
    fn drop(&mut self) {
        self.participant.reset_pie_state();
        self.participant.restore_pie_snapshot();
    }
}

#[test]
fn event_track_multi_cycle_loop_wrap_and_exact_boundaries_zero_miss_zero_dup() {
    let mut track = AnimationEventTrack::new(1.0);
    track
        .push(0.0, "ev_start")
        .push(0.5, "ev_mid_a")
        .push(0.5, "ev_mid_b")
        .push(1.0, "ev_end");

    // 1. 精确二进制可表示步长 dt = 0.25 连续推进 4 圈（16 步），每个事件必须恰好触发 4 次。
    let mut cursor = EventTriggerCursor::new(true);
    let mut fired_all = Vec::new();
    for _ in 0..16 {
        fired_all.extend(cursor.advance(&track, 0.25));
    }
    let counts = count_events(&fired_all);
    assert_eq!(counts.get("ev_start"), Some(&4));
    assert_eq!(counts.get("ev_mid_a"), Some(&4));
    assert_eq!(counts.get("ev_mid_b"), Some(&4));
    assert_eq!(counts.get("ev_end"), Some(&4));
    assert_eq!(cursor.wrap_count(), 4);
    assert_eq!(cursor.current_time(), 0.0);

    // 校验同时间戳事件始终按 registration_order 触发（ev_mid_a 在 ev_mid_b 之前）。
    let mid_seq: Vec<&str> = fired_all
        .iter()
        .filter(|e| e.name.starts_with("ev_mid_"))
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(
        mid_seq,
        vec![
            "ev_mid_a", "ev_mid_b", "ev_mid_a", "ev_mid_b", "ev_mid_a", "ev_mid_b", "ev_mid_a",
            "ev_mid_b",
        ]
    );

    // 2. 单帧跨多圈（单步 dt = 3.5，跨越 3.5 圈）：不漏触发、不重复触发。
    let mut multi_cursor = EventTriggerCursor::new(true);
    let burst = multi_cursor.advance(&track, 3.5);
    let burst_counts = count_events(&burst);
    // 0.0 -> 3.5：ev_start 在 0.0, 1.0, 2.0, 3.0 触发 4 次；
    // ev_mid_a/b 在 0.5, 1.5, 2.5, 3.5 触发 4 次；ev_end 在 1.0, 2.0, 3.0 触发 3 次。
    assert_eq!(burst_counts.get("ev_start"), Some(&4));
    assert_eq!(burst_counts.get("ev_mid_a"), Some(&4));
    assert_eq!(burst_counts.get("ev_mid_b"), Some(&4));
    assert_eq!(burst_counts.get("ev_end"), Some(&3));
    assert_eq!(multi_cursor.wrap_count(), 3);
    assert!((multi_cursor.current_time() - 0.5).abs() < 1e-6);

    // 再推进 0.5 完成第 4 圈（总计 4.0s）：不得重复触发 t = 0.5 的 ev_mid_a/b，应补齐第 4 次 ev_end。
    let tail = multi_cursor.advance(&track, 0.5);
    let tail_names: Vec<&str> = tail.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(tail_names, vec!["ev_end"]);
    assert_eq!(multi_cursor.wrap_count(), 4);
    assert_eq!(multi_cursor.current_time(), 0.0);

    // 3. 单步精确 3.0 圈：每个事件精确 3 次。
    let mut exact_cursor = EventTriggerCursor::new(true);
    let exact_3 = exact_cursor.advance(&track, 3.0);
    let exact_counts = count_events(&exact_3);
    assert_eq!(exact_counts.get("ev_start"), Some(&3));
    assert_eq!(exact_counts.get("ev_mid_a"), Some(&3));
    assert_eq!(exact_counts.get("ev_mid_b"), Some(&3));
    assert_eq!(exact_counts.get("ev_end"), Some(&3));
}

#[test]
fn event_track_reverse_playback_order_seek_and_direction_reversal() {
    let mut track = AnimationEventTrack::new(1.0);
    track
        .push(0.0, "start")
        .push(0.25, "quarter")
        .push(0.5, "mid_first")
        .push(0.5, "mid_second")
        .push(0.75, "three_quarter")
        .push(1.0, "end");

    // 1. 非循环反向播放：从 duration 播至 0.0，按时间戳降序、同时间戳按 registration_order 升序。
    let mut cursor = EventTriggerCursor::new(false);
    cursor.seek(&track, 1.0);
    let mut rev_names = Vec::new();
    for _ in 0..4 {
        let fired = cursor.advance(&track, -0.25);
        rev_names.extend(fired.into_iter().map(|e| e.name));
    }
    assert_eq!(
        rev_names,
        vec![
            "end",
            "three_quarter",
            "mid_first",
            "mid_second",
            "quarter",
            "start",
        ]
    );
    // 抵达 0.0 后继续反向步进，不得重复触发 start。
    assert!(cursor.advance(&track, -0.5).is_empty());

    // 2. 循环反向跨多圈：从 0.25 反向推进 -2.5，再推进 -0.5，总计 3 圈完整覆盖且不漏不重。
    let mut loop_rev = EventTriggerCursor::new(true);
    loop_rev.seek(&track, 0.25);
    let mut back_events = loop_rev.advance(&track, -2.5);
    back_events.extend(loop_rev.advance(&track, -0.5));
    let back_counts = count_events(&back_events);
    assert_eq!(back_counts.get("start"), Some(&3));
    assert_eq!(back_counts.get("quarter"), Some(&2));
    assert_eq!(back_counts.get("mid_first"), Some(&3));
    assert_eq!(back_counts.get("mid_second"), Some(&3));
    assert_eq!(back_counts.get("three_quarter"), Some(&3));
    assert_eq!(back_counts.get("end"), Some(&3));

    // 3. 随机 seek 与往返换向：落点已触发的事件在立刻换向时不得重复触发。
    let mut bounce = EventTriggerCursor::new(false);
    bounce.seek(&track, 0.1);
    let f1 = bounce.advance(&track, 0.4); // (0.1, 0.5] -> quarter, mid_first, mid_second
    assert_eq!(
        f1.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["quarter", "mid_first", "mid_second"]
    );
    let b1 = bounce.advance(&track, -0.25); // [0.25, 0.5) -> quarter（不重复触发 mid_*）
    assert_eq!(
        b1.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["quarter"]
    );
    // (0.25, 0.75] -> mid_first, mid_second, three_quarter（不重复触发 quarter）。
    let f2 = bounce.advance(&track, 0.5);
    assert_eq!(
        f2.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["mid_first", "mid_second", "three_quarter"]
    );
}

#[test]
fn out_of_order_registration_dual_run_bit_for_bit_determinism() {
    let mut track_a = AnimationEventTrack::new(2.0);
    track_a
        .add_event(AnimationEvent::new(0.0, "ev_0").with_payload("p0"))
        .add_event(AnimationEvent::new(0.35, "ev_1").with_payload("p1"))
        .add_event(AnimationEvent::new(1.1, "ev_2").with_payload("p2"))
        .add_event(AnimationEvent::new(1.75, "ev_3").with_payload("p3"))
        .add_event(AnimationEvent::new(2.0, "ev_4").with_payload("p4"));

    // 相反顺序注册全部不同时间戳事件。
    let mut track_b = AnimationEventTrack::new(2.0);
    track_b
        .add_event(AnimationEvent::new(2.0, "ev_4").with_payload("p4"))
        .add_event(AnimationEvent::new(1.1, "ev_2").with_payload("p2"))
        .add_event(AnimationEvent::new(0.0, "ev_0").with_payload("p0"))
        .add_event(AnimationEvent::new(1.75, "ev_3").with_payload("p3"))
        .add_event(AnimationEvent::new(0.35, "ev_1").with_payload("p1"));

    assert_eq!(track_a.events(), track_b.events());
    assert_eq!(track_a.blake3_hash(), track_b.blake3_hash());

    let mut cursor_a = EventTriggerCursor::new(true);
    let mut cursor_b = EventTriggerCursor::new(true);

    let script = [
        0.2_f32,
        0.5,
        1.8,
        -0.9,
        f32::NAN,
        3.25,
        -2.75,
        f32::INFINITY,
        0.0,
        -0.0,
        0.4,
    ];
    for (step_idx, &dt) in script.iter().enumerate() {
        let fired_a = cursor_a.advance(&track_a, dt);
        let fired_b = cursor_b.advance(&track_b, dt);
        assert_eq!(fired_a, fired_b, "step {step_idx}: fired events diverged");
        assert_eq!(
            cursor_a.blake3_hash(),
            cursor_b.blake3_hash(),
            "step {step_idx}: cursor BLAKE3 hash diverged"
        );
    }

    // 曲线乱序插入同样保证双跑逐比特一致。
    let curve_a = ScalarCurve::from_keyframes([
        Keyframe::cubic_hermite(0.0, 0.0, 0.0, 2.0),
        Keyframe::cubic_hermite(1.0, 1.5, 1.0, 1.0),
        Keyframe::cubic_hermite(2.5, 0.5, -1.0, 0.0),
    ])
    .with_extrapolation(CurveExtrapolation::PingPong, CurveExtrapolation::Loop);

    let curve_b = ScalarCurve::from_keyframes([
        Keyframe::cubic_hermite(2.5, 0.5, -1.0, 0.0),
        Keyframe::cubic_hermite(0.0, 0.0, 0.0, 2.0),
        Keyframe::cubic_hermite(1.0, 1.5, 1.0, 1.0),
    ])
    .with_extrapolation(CurveExtrapolation::PingPong, CurveExtrapolation::Loop);

    assert_eq!(curve_a.state_hash(), curve_b.state_hash());
    for i in -20..=40 {
        let t = i as f32 * 0.125;
        assert_eq!(
            curve_a.sample(t).to_bits(),
            curve_b.sample(t).to_bits(),
            "curve sample bit mismatch at t={t}"
        );
    }
}

#[test]
fn curve_interpolation_continuity_and_pre_post_extrapolation_boundaries() {
    // 1. Step 插值：左闭右开保持左值，抵达右关键帧时刻切换。
    let step_curve = ScalarCurve::from_keyframes([
        Keyframe::step(0.0, 10.0),
        Keyframe::step(1.0, 20.0),
        Keyframe::step(2.0, 30.0),
    ]);
    assert_eq!(step_curve.keyframes()[0].interpolation, CurveInterpolation::Step);
    assert_eq!(step_curve.sample(0.0), 10.0);
    assert_eq!(step_curve.sample(0.999), 10.0);
    assert_eq!(step_curve.sample(1.0), 20.0);
    assert_eq!(step_curve.sample(1.5), 20.0);
    assert_eq!(step_curve.sample(2.0), 30.0);

    // 2. Linear 插值与重时间戳稳定去重（后者覆盖前者）。
    let linear_curve = ScalarCurve::from_keyframes([
        Keyframe::linear(1.0, 999.0),
        Keyframe::linear(0.0, 0.0),
        Keyframe::linear(1.0, 4.0),
        Keyframe::linear(2.0, 8.0),
    ]);
    assert_eq!(linear_curve.len(), 3);
    assert!((linear_curve.sample(0.5) - 2.0).abs() < 1e-6);
    assert!((linear_curve.sample(1.5) - 6.0).abs() < 1e-6);

    // 3. CubicHermite 非单位 dt = 2.0 与 C0/C1 连续性校验。
    // 区段 [0, 2]：v0=0, m0=2, v1=4, m1=2 -> 严格匹配直线 y = 2t，中点应为 2.0；
    // 区段 [2, 4]：v1=4, m1=2, v2=4, m2=0 -> 衔接点 t=2 左右极限严格连续。
    let hermite = ScalarCurve::from_keyframes([
        Keyframe::cubic_hermite(0.0, 0.0, 2.0, 2.0),
        Keyframe::cubic_hermite(2.0, 4.0, 2.0, 2.0),
        Keyframe::cubic_hermite(4.0, 4.0, 0.0, 0.0),
    ]);
    assert!((hermite.sample(1.0) - 2.0).abs() < 1e-5);
    let eps = 1e-4_f32;
    let left_val = hermite.sample(2.0 - eps);
    let mid_val = hermite.sample(2.0);
    let right_val = hermite.sample(2.0 + eps);
    assert!((mid_val - 4.0).abs() < 1e-6);
    assert!((left_val - mid_val).abs() < 1e-3);
    assert!((right_val - mid_val).abs() < 1e-3);
    // 验证一阶导数连续性（左导数与右导数均逼近切线 2.0）。
    let left_slope = (mid_val - left_val) / eps;
    let right_slope = (right_val - mid_val) / eps;
    assert!((left_slope - 2.0).abs() < 1e-2, "left_slope={left_slope}");
    assert!(
        (right_slope - 2.0).abs() < 1e-2,
        "right_slope={right_slope}"
    );

    // 4. Pre / Post 外推模式：Clamp / Loop / PingPong（基于非零起点 [1.0, 3.0]）。
    let base_keys = [
        Keyframe::linear(1.0, 0.0_f32),
        Keyframe::linear(3.0, 10.0_f32),
    ];

    let clamped = AnimationCurve::from_keyframes(base_keys)
        .with_extrapolation(CurveExtrapolation::Clamp, CurveExtrapolation::Clamp);
    assert_eq!(clamped.sample(-5.0), 0.0);
    assert_eq!(clamped.sample(9.0), 10.0);

    let looped = AnimationCurve::from_keyframes(base_keys)
        .with_extrapolation(CurveExtrapolation::Loop, CurveExtrapolation::Loop);
    // t = 0.5 -> 前移 0.5 等价于 2.5 -> 7.5；t = 3.5 -> 等价于 1.5 -> 2.5。
    assert!((looped.sample(0.5) - 7.5).abs() < 1e-5);
    assert!((looped.sample(3.5) - 2.5).abs() < 1e-5);
    assert!((looped.sample(5.5) - 2.5).abs() < 1e-5);

    let ping_pong = AnimationCurve::from_keyframes(base_keys)
        .with_extrapolation(CurveExtrapolation::PingPong, CurveExtrapolation::PingPong);
    // t = 0.5（低于 t_first 0.5）镜像至 1.5 -> 2.5；
    // t = 3.5（高于 t_last 0.5）镜像至 2.5 -> 7.5；
    // t = 5.0（高于 t_last 2.0）折返至 1.0 -> 0.0。
    assert!((ping_pong.sample(0.5) - 2.5).abs() < 1e-5);
    assert!((ping_pong.sample(3.5) - 7.5).abs() < 1e-5);
    assert!((ping_pong.sample(5.0) - 0.0).abs() < 1e-5);

    // 5. 向量曲线（Vec2 / Vec3 / Vec4）三次样条与外推采样。
    let v3_curve = Vec3Curve::from_keyframes([
        Keyframe::cubic_hermite(
            0.0,
            Vec3::ZERO,
            Vec3::ZERO,
            Vec3::new(0.0, 4.0, 0.0),
        ),
        Keyframe::cubic_hermite(
            2.0,
            Vec3::new(10.0, 0.0, 0.0),
            Vec3::new(0.0, -4.0, 0.0),
            Vec3::ZERO,
        ),
    ])
    .with_post_extrapolation(CurveExtrapolation::PingPong);
    let v3_mid = v3_curve.sample(1.0);
    // dt = 2.0, s = 0.5 -> h01 = 0.5, h10 = 0.125, h11 = -0.125 -> x = 5.0, y = 0.125*8 - (-0.125)*8 = 2.0
    assert!((v3_mid - Vec3::new(5.0, 2.0, 0.0)).length() < 1e-4);
    assert!((v3_curve.sample(3.0) - v3_mid).length() < 1e-4);

    let v2_curve = AnimationCurve::<Vec2>::from_keyframes([
        Keyframe::linear(0.0, Vec2::new(1.0, 2.0)),
        Keyframe::linear(1.0, Vec2::new(3.0, 6.0)),
    ]);
    assert!((v2_curve.sample(0.5) - Vec2::new(2.0, 4.0)).length() < 1e-6);

    let v4_curve = AnimationCurve::<Vec4>::from_keyframes([
        Keyframe::linear(0.0, Vec4::new(0.0, 1.0, 2.0, 3.0)),
        Keyframe::linear(1.0, Vec4::new(4.0, 5.0, 6.0, 7.0)),
    ]);
    assert!((v4_curve.sample(0.5) - Vec4::new(2.0, 3.0, 4.0, 5.0)).length() < 1e-6);
}

#[test]
fn malformed_nan_inf_negative_zero_and_empty_curves_zero_panic() {
    // 1. 空曲线与单关键帧曲线在任意畸形输入下均零 panic 且返回有限值。
    let empty_f32 = ScalarCurve::new();
    let empty_v3 = Vec3Curve::new();
    for &t in &[
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.0,
        0.0,
        -100.0,
        100.0,
    ] {
        assert_eq!(empty_f32.sample(t).to_bits(), 0.0_f32.to_bits());
        assert_eq!(empty_v3.sample(t), Vec3::ZERO);
    }

    // 2. 畸形切线、非有限时间戳与 -0.0 全部自动清洗。
    let dirty_curve = Vec3Curve::from_keyframes([
        Keyframe::cubic_hermite(
            f32::NAN,
            Vec3::new(f32::NAN, f32::INFINITY, -0.0),
            Vec3::new(f32::INFINITY, f32::NEG_INFINITY, f32::NAN),
            Vec3::new(f32::NEG_INFINITY, f32::NAN, f32::INFINITY),
        ),
        Keyframe::cubic_hermite(
            -0.0,
            Vec3::new(1.0, -0.0, 2.0),
            Vec3::new(f32::NAN, 3.0, f32::INFINITY),
            Vec3::new(4.0, f32::NEG_INFINITY, -0.0),
        ),
        Keyframe::cubic_hermite(
            1.0,
            Vec3::new(3.0, 4.0, 5.0),
            Vec3::new(f32::INFINITY, f32::NAN, 1.0),
            Vec3::new(1.0, f32::NEG_INFINITY, f32::NAN),
        ),
    ])
    .with_extrapolation(CurveExtrapolation::Loop, CurveExtrapolation::PingPong);

    // NaN 与 -0.0 均被清洗为 +0.0，因此重时间戳去重后仅保留 2 个关键帧（0.0 与 1.0）。
    assert_eq!(dirty_curve.len(), 2);
    assert_eq!(dirty_curve.keyframes()[0].time.to_bits(), 0.0_f32.to_bits());
    for &t in &[
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.0,
        -3.5,
        0.5,
        4.25,
    ] {
        let v = dirty_curve.sample(t);
        assert!(v.is_finite(), "non-finite Vec3 sampled at t={t}: {v:?}");
    }

    // 3. 事件轨与游标同样对 NaN / ±Inf / -0.0 / 极大步长零 panic。
    let mut dirty_track = AnimationEventTrack::new(f32::INFINITY);
    assert_eq!(dirty_track.duration(), 0.0);
    dirty_track
        .push(f32::NAN, "nan_ev")
        .push(f32::NEG_INFINITY, "neg_inf_ev")
        .push(-0.0, "neg_zero_ev");
    let mut cursor = EventTriggerCursor::new(true);
    cursor.seek(&dirty_track, f32::NAN);
    assert!(cursor.advance(&dirty_track, f32::NAN).is_empty());
    assert!(cursor.advance(&dirty_track, f32::INFINITY).is_empty());
    assert!(cursor.advance(&dirty_track, f32::NEG_INFINITY).is_empty());
    assert!(cursor.advance(&dirty_track, -0.0).is_empty());

    let finite_track = AnimationEventTrack::new(1.0);
    let mut huge_cursor = EventTriggerCursor::new(true);
    // 极大有限步长受 MAX_CYCLES_PER_STEP 保护，不挂起不 panic。
    let _ = huge_cursor.advance(&finite_track, f32::MAX);
    assert!(huge_cursor.current_time().is_finite());
}

#[test]
fn pie_normal_and_panic_exit_zero_residual_hash_verification() {
    let mut track = AnimationEventTrack::new(1.0);
    track
        .add_event(AnimationEvent::new(0.0, "start").with_payload("init"))
        .add_event(AnimationEvent::new(0.5, "hit").with_payload("dmg"))
        .add_event(AnimationEvent::new(1.0, "finish"));

    let mut cursor = EventTriggerCursor::new(true);
    cursor.seek(&track, 0.25);

    let pre_track_hash = track.state_hash();
    let pre_cursor_hash = cursor.state_hash();

    // 1. 正常 PIE 进入 -> 试玩修改与推进 -> 正常退出，验证零残留与精确哈希还原。
    for cycle in 0..2 {
        {
            let mut track_guard = PieScopeGuard::enter(&mut track);
            let mut cursor_guard = PieScopeGuard::enter(&mut cursor);

            track_guard
                .get_mut()
                .push(0.75, format!("runtime_only_{cycle}"));
            let fired = cursor_guard.get_mut().advance(track_guard.get(), 2.4);
            assert!(!fired.is_empty());
            assert_ne!(track_guard.get().state_hash(), pre_track_hash);
            assert_ne!(cursor_guard.get().state_hash(), pre_cursor_hash);
        }

        assert_eq!(track.state_hash(), pre_track_hash);
        assert_eq!(cursor.state_hash(), pre_cursor_hash);
        assert_eq!(cursor.total_triggered_count(), 0);
        assert_eq!(cursor.wrap_count(), 0);
        assert!(cursor.last_fired().is_empty());
        assert_eq!(track.len(), 3);
    }

    // 2. 模拟 PIE 试玩期间发生 panic 异常展开，验证 Drop 路径清零复位与零残留。
    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let mut track_guard = PieScopeGuard::enter(&mut track);
        let mut cursor_guard = PieScopeGuard::enter(&mut cursor);

        track_guard.get_mut().push(0.9, "leaked_before_panic");
        let _ = cursor_guard.get_mut().advance(track_guard.get(), 4.75);
        assert!(cursor_guard.get().total_triggered_count() > 0);
        panic!("simulated PIE runtime panic");
    }));
    assert!(panic_result.is_err(), "expected simulated panic to unwind");

    assert_eq!(track.participant_name(), "animation_event_track");
    assert_eq!(cursor.participant_name(), "animation_event_trigger_cursor");
    assert_eq!(track.state_hash(), pre_track_hash);
    assert_eq!(cursor.state_hash(), pre_cursor_hash);
    assert_eq!(track.len(), 3);
    assert_eq!(cursor.total_triggered_count(), 0);
    assert_eq!(cursor.wrap_count(), 0);
    assert!(cursor.last_fired().is_empty());
    assert!((cursor.current_time() - 0.25).abs() < 1e-6);
}
