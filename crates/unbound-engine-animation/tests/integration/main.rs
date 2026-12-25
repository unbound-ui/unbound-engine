//! `unbound-engine-animation` 端到端纯 CPU 无头集成测试与确定性护栏校验。

mod events_and_curves;
mod state_machine_blend_tree;
mod w5_state_machine_and_blend_tree;

use std::collections::BTreeMap;
use std::f32::consts::FRAC_PI_2;
use std::fs;
use std::path::Path;

use glam::{Mat4, Quat, Vec3, Vec4};
use unbound_engine_animation::{
    AnimatedSkeleton, AnimationClip, AnimationEventMarker, AnimationPlayer, AnimationPlugin,
    BoneMask, BoneSocket, BoundsMode, CubicVec3Keyframe, Ease, EntityAnimationEvent, Interpolation,
    Joint, JointChannel, JointTransform, MaterialTweenParams, PlaybackMode, QuatTrack,
    RootMotionConfig, RootMotionDelta, Skeleton, SkeletonPose, Tween, TweenLoopMode, TweenPlayer,
    TweenTarget, TweenValue, TwoBoneIkInput, Vec3Track, animation_runtime_state_hash,
    blend_poses_masked, load_gltf_bytes, normal_matrix_from_mat4, reset_animation_pie_state,
    solve_two_bone_ik,
};
use unbound_engine_core::{EngineApp, FixedTimestepClock, Transform};

/// 构造包含上下半身与右手挂点的测试骨架。
fn make_character_skeleton() -> Skeleton {
    let hips_local = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let leg_local = JointTransform::from_trs(Vec3::new(0.0, -0.5, 0.0), Quat::IDENTITY, Vec3::ONE);
    let spine_local = JointTransform::from_trs(Vec3::new(0.0, 0.6, 0.0), Quat::IDENTITY, Vec3::ONE);
    let hand_local = JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);

    let hips_bind = hips_local.to_matrix();
    let leg_bind = hips_bind * leg_local.to_matrix();
    let spine_bind = hips_bind * spine_local.to_matrix();
    let hand_bind = spine_bind * hand_local.to_matrix();

    Skeleton::new(vec![
        Joint::new("hips", None, hips_local, hips_bind.inverse()),
        Joint::new("left_leg", Some(0), leg_local, leg_bind.inverse()),
        Joint::new("spine_upper", Some(0), spine_local, spine_bind.inverse()),
        Joint::new("right_hand", Some(2), hand_local, hand_bind.inverse()),
    ])
    .expect("character skeleton should be valid")
}

/// 计算两个 4x4 矩阵的逐元素最大绝对误差。
fn mat4_max_abs_diff(a: Mat4, b: Mat4) -> f32 {
    (a - b)
        .to_cols_array()
        .into_iter()
        .map(f32::abs)
        .fold(0.0_f32, f32::max)
}

/// 打包内存 GLB 用于验证完整 `gltf 1.4.1` 加载链路。
fn build_minimal_glb() -> Vec<u8> {
    let root_bind = Mat4::from_translation(Vec3::new(0.0, 1.0, 0.0));
    let ibm0 = root_bind.inverse();
    let mut bin = Vec::new();
    for v in ibm0.to_cols_array() {
        bin.extend_from_slice(&v.to_le_bytes());
    }
    let times_offset = bin.len();
    for t in [0.0_f32, 1.0_f32] {
        bin.extend_from_slice(&t.to_le_bytes());
    }
    let trans_offset = bin.len();
    for v in [[0.0_f32, 1.0, 0.0], [2.0, 1.0, 0.0]] {
        for c in v {
            bin.extend_from_slice(&c.to_le_bytes());
        }
    }

    let json = format!(
        r#"{{
          "asset": {{ "version": "2.0" }},
          "buffers": [{{ "byteLength": {} }}],
          "bufferViews": [
            {{ "buffer": 0, "byteOffset": 0, "byteLength": 64 }},
            {{ "buffer": 0, "byteOffset": {}, "byteLength": 8 }},
            {{ "buffer": 0, "byteOffset": {}, "byteLength": 24 }}
          ],
          "accessors": [
            {{ "bufferView": 0, "componentType": 5126, "count": 1, "type": "MAT4" }},
            {{ "bufferView": 1, "componentType": 5126, "count": 2, "type": "SCALAR", "min": [0.0], "max": [1.0] }},
            {{ "bufferView": 2, "componentType": 5126, "count": 2, "type": "VEC3" }}
          ],
          "nodes": [
            {{ "name": "root_bone", "translation": [0.0, 1.0, 0.0] }}
          ],
          "skins": [
            {{ "inverseBindMatrices": 0, "joints": [0] }}
          ],
          "animations": [
            {{
              "name": "slide",
              "samplers": [
                {{ "input": 1, "interpolation": "LINEAR", "output": 2 }}
              ],
              "channels": [
                {{ "sampler": 0, "target": {{ "node": 0, "path": "translation" }} }}
              ]
            }}
          ]
        }}"#,
        bin.len(),
        times_offset,
        trans_offset
    );

    let mut json_bytes = json.into_bytes();
    while !json_bytes.len().is_multiple_of(4) {
        json_bytes.push(b' ');
    }
    while !bin.len().is_multiple_of(4) {
        bin.push(0);
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(&0x4654_6C67_u32.to_le_bytes());
    glb.extend_from_slice(&2_u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F_534A_u32.to_le_bytes());
    glb.extend_from_slice(&json_bytes);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004E_4942_u32.to_le_bytes());
    glb.extend_from_slice(&bin);
    glb
}

#[test]
fn end_to_end_ecs_animation_plugin_sockets_events_and_tweens() {
    let skeleton = make_character_skeleton();

    // 构造基础跑动剪辑（带事件）与上半身挥剑剪辑。
    let mut run_channels = BTreeMap::new();
    let mut leg_ch = JointChannel::new(1);
    leg_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, -0.5, 0.0), Vec3::new(0.0, -0.5, 1.0)],
            Interpolation::Linear,
        )
        .expect("leg track"),
    );
    run_channels.insert(1, leg_ch);
    let mut run_clip = AnimationClip::new("run", 1.0, run_channels).expect("run clip");
    run_clip.add_event(AnimationEventMarker::new(0.25, "footstep_left"));

    let mut slash_channels = BTreeMap::new();
    let mut hand_ch = JointChannel::new(3);
    hand_ch.translation = Some(
        Vec3Track::new_cubic_spline(
            vec![0.0, 0.5],
            vec![
                CubicVec3Keyframe {
                    in_tangent: Vec3::ZERO,
                    value: Vec3::new(0.5, 0.0, 0.0),
                    out_tangent: Vec3::new(2.0, 0.0, 0.0),
                },
                CubicVec3Keyframe {
                    in_tangent: Vec3::new(2.0, 0.0, 0.0),
                    value: Vec3::new(1.5, 0.0, 0.0),
                    out_tangent: Vec3::ZERO,
                },
            ],
        )
        .expect("hand track"),
    );
    slash_channels.insert(3, hand_ch);
    let slash_clip = AnimationClip::new("slash", 0.5, slash_channels).expect("slash clip");

    let upper_mask = BoneMask::from_subtree(&skeleton, "spine_upper").expect("upper mask");
    let mut player = AnimationPlayer::new(vec![run_clip, slash_clip]);
    let upper_layer = player.add_layer("upper", 1.0, Some(upper_mask));
    player
        .play(0, 0, PlaybackMode::Loop, 1.0)
        .expect("play base");
    player
        .play(upper_layer, 1, PlaybackMode::OnceClamp, 1.0)
        .expect("play upper");

    let mut animated = AnimatedSkeleton::new(skeleton, player);
    animated.bounds_mode = BoundsMode::PerJointUnion;
    animated.sockets.attach(BoneSocket::new(
        "weapon_grip",
        "right_hand",
        JointTransform::from_trs(Vec3::new(0.0, 0.25, 0.0), Quat::IDENTITY, Vec3::ONE),
    ));

    let mut tween_player = TweenPlayer::new();
    tween_player.add(
        Tween::new(
            TweenTarget::Translation,
            TweenValue::Vec3(Vec3::new(0.0, 0.0, 0.0)),
            TweenValue::Vec3(Vec3::new(10.0, 0.0, 0.0)),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        )
        .expect("translation tween"),
    );
    tween_player.add(
        Tween::new(
            TweenTarget::MaterialBaseColor,
            TweenValue::Vec4(Vec4::new(0.0, 0.0, 0.0, 1.0)),
            TweenValue::Vec4(Vec4::new(1.0, 1.0, 1.0, 1.0)),
            1.0,
            Ease::QuadOut,
            TweenLoopMode::Once,
        )
        .expect("color tween"),
    );

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((
        Transform::IDENTITY,
        MaterialTweenParams::default(),
        tween_player,
        animated,
    ));
    app.initialize();

    // 推进 0.5s（5 个固定步长）再加 0.05s 半帧余量（alpha = 0.5），验证 FixedUpdate 与 Update 同源插值。
    let mut footstep_count = 0usize;
    for _ in 0..5 {
        app.step_frame(0.1);
        for ev in app.events().read::<EntityAnimationEvent>() {
            if ev.entity == entity && ev.event_id == "footstep_left" {
                footstep_count += 1;
            }
        }
    }
    assert_eq!(footstep_count, 1);
    app.step_frame(0.05);

    let transform = app.world().get::<Transform>(entity).expect("transform");
    assert!((transform.translation - Vec3::new(5.0, 0.0, 0.0)).length() < 1e-4);

    let material = app
        .world()
        .get::<MaterialTweenParams>(entity)
        .expect("material");
    assert!((material.base_color.x - 0.75).abs() < 1e-4);

    let anim_comp = app
        .world()
        .get::<AnimatedSkeleton>(entity)
        .expect("animated skeleton");
    // 校验 BoneSocket 与 GPU 蒙皮矩阵包（48B Mat3x4）及 PerJointUnion AABB。
    let grip_mat = anim_comp
        .sockets
        .world_matrix("weapon_grip")
        .expect("weapon_grip socket");
    let grip_pos = grip_mat.col(3).truncate();
    // 第 5 步 prev=1.3、cur=1.5，半帧 alpha=0.5 插值后 right_hand x=1.4；
    // root x=5.0 + 1.4 = 6.4，y=1.0(hips)+0.6(spine)+0.25(offset)=1.85。
    assert!((grip_pos - Vec3::new(6.4, 1.85, 0.0)).length() < 1e-4);

    let packed = anim_comp.pose.pack_skin_matrices_mat3x4();
    assert_eq!(packed.len(), 4);
    assert_eq!(std::mem::size_of_val(&packed[0]), 48);

    let aabb = anim_comp.pose.joint_world_aabb().expect("joint aabb");
    assert!(aabb.0.x <= aabb.1.x && aabb.0.y <= aabb.1.y && aabb.0.z <= aabb.1.z);
}

#[test]
fn glb_loaded_animation_is_bit_deterministic_across_runs() {
    let glb = build_minimal_glb();

    let run_once = || -> u64 {
        let asset = load_gltf_bytes(&glb).expect("load glb");
        let skeleton = asset.primary_skeleton().expect("skeleton").clone();
        let clips = asset.primary_clips().to_vec();
        let mut player = AnimationPlayer::new(clips);
        player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play");
        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        for _ in 0..30 {
            player
                .step_fixed(1.0 / 60.0, &skeleton, &mut pose, Mat4::IDENTITY)
                .expect("step");
        }
        pose.state_hash()
    };

    let hash_a = run_once();
    let hash_b = run_once();
    assert_eq!(hash_a, hash_b);
}

#[test]
fn normal_matrix_handles_degenerate_matrix_without_nan_or_panic() {
    let singular = Mat4::from_scale(Vec3::new(0.0, 1.0, 1.0));
    let nmat = normal_matrix_from_mat4(singular);
    assert!(nmat.is_finite());
    assert_eq!(nmat, glam::Mat3::IDENTITY);
}

#[test]
fn ac_anim_01_gltf_five_pitfalls_fixture_guardrails() {
    // 1. CUBICSPLINE 非单位 dt = 2.5 中点误差 <= 1e-3。
    let dt = 2.5_f32;
    let cubic_track = Vec3Track::new_cubic_spline(
        vec![0.0, dt],
        vec![
            CubicVec3Keyframe {
                in_tangent: Vec3::ZERO,
                value: Vec3::ZERO,
                out_tangent: Vec3::new(0.0, 4.0, 0.0),
            },
            CubicVec3Keyframe {
                in_tangent: Vec3::new(0.0, -4.0, 0.0),
                value: Vec3::new(10.0, 0.0, 0.0),
                out_tangent: Vec3::ZERO,
            },
        ],
    )
    .expect("cubic track");
    let mid = cubic_track.sample(dt * 0.5);
    assert!((mid - Vec3::new(5.0, 2.5, 0.0)).length() <= 1e-3);

    // 2. 负点积四元数插值严格走最短弧。
    let q0 = Quat::from_rotation_y(0.2);
    let q1_neg = -Quat::from_rotation_y(0.6);
    assert!(q0.dot(q1_neg) < 0.0);
    let q_track =
        QuatTrack::new_linear_or_step(vec![0.0, 1.0], vec![q0, q1_neg], Interpolation::Linear)
            .expect("quat track");
    let q_mid = q_track.sample(0.5);
    let q_expected = Quat::from_rotation_y(0.4);
    assert!((q_mid.dot(q_expected).abs() - 1.0).abs() <= 1e-5);

    // 3. 静止 bind pose 蒙皮矩阵最大元素偏差 <= 1e-5，且缺失通道回退节点默认 TRS。
    let skeleton = make_character_skeleton();
    let bind_pose = SkeletonPose::from_skeleton(&skeleton);
    for (idx, skin_mat) in bind_pose.skin_matrices().iter().enumerate() {
        let diff = mat4_max_abs_diff(*skin_mat, Mat4::IDENTITY);
        assert!(
            diff <= 1e-5,
            "joint {idx} bind pose skin matrix deviated by {diff}"
        );
    }

    let mut partial_channels = BTreeMap::new();
    let mut hand_ch = JointChannel::new(3);
    hand_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(1.0, 0.0, 0.0)],
            Interpolation::Linear,
        )
        .expect("hand track"),
    );
    partial_channels.insert(3, hand_ch);
    let partial_clip = AnimationClip::new("partial", 1.0, partial_channels).expect("partial clip");
    let sampled = partial_clip.sample(&skeleton, 0.5, false);
    assert!((sampled[0].translation - Vec3::new(0.0, 1.0, 0.0)).length() <= 1e-5);
    assert!((sampled[1].translation - Vec3::new(0.0, -0.5, 0.0)).length() <= 1e-5);
}

#[test]
fn ac_anim_02_multi_slot_crossfade_interrupts_and_auto_fade_out_fallback() {
    let skeleton = make_character_skeleton();
    let make_pose_clip = |name: &str, hand_pos: Vec3, hand_yaw: f32, duration: f32| {
        let mut channels = BTreeMap::new();
        let mut ch = JointChannel::new(3);
        ch.translation = Some(
            Vec3Track::new_linear_or_step(
                vec![0.0, duration],
                vec![hand_pos, hand_pos],
                Interpolation::Linear,
            )
            .expect("pos track"),
        );
        ch.rotation = Some(
            QuatTrack::new_linear_or_step(
                vec![0.0, duration],
                vec![
                    Quat::from_rotation_y(hand_yaw),
                    Quat::from_rotation_y(hand_yaw),
                ],
                Interpolation::Linear,
            )
            .expect("rot track"),
        );
        channels.insert(3, ch);
        AnimationClip::new(name, duration, channels).expect("pose clip")
    };

    let clip_0 = make_pose_clip("idle", Vec3::new(0.50, 0.00, 0.00), 0.0, 1.0);
    let clip_1 = make_pose_clip("pose_1", Vec3::new(0.65, 0.05, 0.00), 0.35, 1.0);
    let clip_2 = make_pose_clip("pose_2", Vec3::new(0.55, -0.05, 0.10), -0.25, 1.0);
    let clip_3 = make_pose_clip("pose_3", Vec3::new(0.70, 0.00, -0.05), 0.55, 1.0);
    let clip_once = {
        let mut channels = BTreeMap::new();
        let mut ch = JointChannel::new(3);
        ch.translation = Some(
            Vec3Track::new_linear_or_step(
                vec![0.0, 0.2],
                vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(1.5, 0.0, 0.0)],
                Interpolation::Linear,
            )
            .expect("once track"),
        );
        channels.insert(3, ch);
        AnimationClip::new("once_clamp", 0.2, channels).expect("once clip")
    };

    let mut player = AnimationPlayer::new(vec![clip_0, clip_1, clip_2, clip_3, clip_once]);
    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    let dt = 1.0_f32 / 60.0_f32;
    let fade_dur = 0.25_f32;
    let max_rot_jump = 5.0_f32.to_radians();

    player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play 0");
    for _ in 0..6 {
        player
            .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
            .expect("step idle");
    }

    // 间隔 0.1s / 0.15s / 0.2s 连续打断切换 4 次动作，验证首 Tick 位置跳变 <= 0.02m、旋转跳变 <= 5°。
    let interrupt_plan = [(1usize, 6usize), (2, 9), (3, 12), (0, 6)];
    for (next_clip, ticks_after) in interrupt_plan {
        let prev_locals = pose.local_poses().to_vec();
        player
            .crossfade(0, next_clip, fade_dur, PlaybackMode::Loop, 1.0)
            .expect("crossfade interrupt");
        player
            .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
            .expect("first tick after interrupt");
        for (j, (prev, cur)) in prev_locals
            .iter()
            .zip(pose.local_poses().iter())
            .enumerate()
        {
            let pos_jump = (cur.translation - prev.translation).length();
            let rot_jump = prev.rotation.angle_between(cur.rotation);
            assert!(
                pos_jump <= 0.02,
                "joint {j} jumped {pos_jump}m > 0.02m on interrupt to clip {next_clip}"
            );
            assert!(
                rot_jump <= max_rot_jump,
                "joint {j} rotated {}deg > 5deg on interrupt to clip {next_clip}",
                rot_jump.to_degrees()
            );
        }
        for _ in 1..ticks_after {
            player
                .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
                .expect("step between interrupts");
        }
    }

    // 非循环 OnceClamp 剪辑完播后停留 30 Tick 零回绕。
    player
        .play(0, 4, PlaybackMode::OnceClamp, 1.0)
        .expect("play once_clamp");
    for _ in 0..12 {
        player
            .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
            .expect("step once_clamp");
    }
    let clamped_x = pose.local_poses()[3].translation.x;
    assert!((clamped_x - 1.5).abs() < 1e-4);
    for _ in 0..30 {
        player
            .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
            .expect("hold once_clamp");
        assert!((pose.local_poses()[3].translation.x - 1.5).abs() < 1e-4);
    }

    // 非循环 OnceAutoFadeOut：基础层播完自动淡出回落基础槽；叠加层播完平滑归零不突跳。
    player
        .play(0, 0, PlaybackMode::Loop, 1.0)
        .expect("play base idle");
    player
        .step_fixed(0.05, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("step base");
    player
        .crossfade(
            0,
            4,
            0.0,
            PlaybackMode::OnceAutoFadeOut {
                fade_out_duration: 0.2,
            },
            1.0,
        )
        .expect("start base auto fade out");
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("mid attack");
    assert!((pose.local_poses()[3].translation.x - 1.0).abs() < 1e-4);
    // 到达 0.2s 触发 0.2s 自动淡出，本 tick 推进半程 0.1s，应从 1.5 平滑回落至 1.0（(1.5 + 0.5) / 2）。
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("start fade out back to base");
    assert!((pose.local_poses()[3].translation.x - 1.0).abs() < 1e-3);
    // 再推进 0.1s 完成淡出，仅剩基础槽 clip 0。
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("complete fade out");
    assert!((pose.local_poses()[3].translation.x - 0.5).abs() < 1e-4);
    assert_eq!(player.layers()[0].slots().len(), 1);
    assert_eq!(player.layers()[0].slots()[0].clip_index, 0);

    // 叠加层（带上半身 BoneMask）使用 OnceAutoFadeOut 淡出时，层覆盖度随权重平滑衰减至 0。
    let upper_mask = BoneMask::from_subtree(&skeleton, "spine_upper").expect("upper mask");
    let upper_layer = player.add_layer("upper_overlay", 1.0, Some(upper_mask));
    player
        .play(
            upper_layer,
            4,
            PlaybackMode::OnceAutoFadeOut {
                fade_out_duration: 0.2,
            },
            1.0,
        )
        .expect("play overlay auto fade out");
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("overlay mid clip");
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("overlay hits end and starts fading");
    // 叠加层半程淡出（coverage = 0.5），hand.x 应处于 base(0.5) 与 overlay(1.5) 之间约 1.0，而非突跳。
    let overlay_mid_x = pose.local_poses()[3].translation.x;
    assert!(
        (overlay_mid_x - 1.0).abs() < 1e-3,
        "overlay auto_fade_out should blend smoothly via coverage, got {overlay_mid_x}"
    );
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("overlay completes fade");
    assert!(player.layers()[upper_layer].slots().is_empty());
    assert!((pose.local_poses()[3].translation.x - 0.5).abs() < 1e-4);
}

#[test]
fn ac_anim_03_half_open_animation_events_10_cycles_at_60hz_and_10hz() {
    let skeleton = make_character_skeleton();
    let mut clip = AnimationClip::new("loop_events_ac03", 1.0, BTreeMap::new()).expect("clip");
    clip.add_event(AnimationEventMarker::new(0.0, "ev_start"));
    clip.add_event(AnimationEventMarker::new(0.5, "ev_mid"));
    clip.add_event(AnimationEventMarker::new(0.99, "ev_end"));

    for (dt, total_ticks) in [(1.0_f32 / 60.0_f32, 600usize), (0.1_f32, 100usize)] {
        let mut player = AnimationPlayer::new(vec![clip.clone()]);
        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play");

        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for _ in 0..total_ticks {
            let fired = player
                .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
                .expect("step");
            for ev in fired {
                *counts.entry(ev.event_id).or_insert(0) += 1;
            }
        }
        assert_eq!(counts.get("ev_start"), Some(&10), "dt={dt} ev_start");
        assert_eq!(counts.get("ev_mid"), Some(&10), "dt={dt} ev_mid");
        assert_eq!(counts.get("ev_end"), Some(&10), "dt={dt} ev_end");
    }
}

#[test]
fn ac_anim_04_bone_socket_same_tick_zero_lag_and_gpu_ssbo_equivalence() {
    let skeleton = make_character_skeleton();
    let mut channels = BTreeMap::new();
    let mut hand_ch = JointChannel::new(3);
    hand_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 0.5],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(2.5, 0.0, 0.0)],
            Interpolation::Linear,
        )
        .expect("hand track"),
    );
    hand_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, 0.5],
            vec![Quat::IDENTITY, Quat::from_rotation_y(FRAC_PI_2)],
            Interpolation::Linear,
        )
        .expect("hand rot track"),
    );
    channels.insert(3, hand_ch);
    let swing_clip = AnimationClip::new("swing", 0.5, channels).expect("swing clip");

    let mut player = AnimationPlayer::new(vec![swing_clip]);
    player
        .play(0, 0, PlaybackMode::OnceClamp, 1.0)
        .expect("play swing");

    let socket_offset = JointTransform::from_trs(
        Vec3::new(0.0, 0.25, 0.1),
        Quat::from_rotation_z(0.2),
        Vec3::ONE,
    );
    let mut animated = AnimatedSkeleton::new(skeleton.clone(), player);
    animated
        .sockets
        .attach(BoneSocket::new("weapon_grip", "right_hand", socket_offset));

    let entity_transform = Transform::from_translation(Vec3::new(3.0, 0.5, -2.0))
        .with_rotation(Quat::from_rotation_y(0.4));
    let root_world = entity_transform.to_matrix();

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((entity_transform, animated));
    app.initialize();

    // 1. FixedUpdate 同一 tick 姿势求值后，BoneSocket 世界变换必须立即同步（零 1-frame lag）。
    for _ in 0..5 {
        app.step_frame(0.1);
        let anim = app
            .world()
            .get::<AnimatedSkeleton>(entity)
            .expect("animated");
        let hand_world = anim.pose.joint_world_matrix(3).expect("hand world");
        let expected_socket = hand_world * socket_offset.to_matrix();
        let actual_socket = anim
            .sockets
            .world_matrix("weapon_grip")
            .expect("weapon_grip");
        assert!(
            mat4_max_abs_diff(actual_socket, expected_socket) <= 1e-5,
            "BoneSocket lagged behind pose in FixedUpdate"
        );
    }

    // 2. RenderExtract 任意 alpha ∈ [0, 1] 下，BoneSocket 世界矩阵与 GPU SSBO Mat3x4 蒙皮骨骼世界变换误差 <= 1e-5。
    let anim = app
        .world()
        .get::<AnimatedSkeleton>(entity)
        .expect("animated");
    let mut pose = anim.pose.clone();
    let mut sockets = anim.sockets.clone();
    let hand_bind_model = skeleton
        .joint(3)
        .expect("hand joint")
        .inverse_bind_matrix
        .inverse();

    for alpha in [0.0_f32, 0.25, 0.5, 0.75, 1.0] {
        anim.player
            .update_interpolated(&skeleton, &mut pose, alpha, root_world);
        sockets
            .update_all(&skeleton, &pose)
            .expect("sync sockets at alpha");

        let packed_rows = pose.pack_skin_matrices_mat3x4();
        let r = packed_rows[3];
        let ssbo_skin_mat = Mat4::from_cols(
            Vec4::new(r[0][0], r[1][0], r[2][0], 0.0),
            Vec4::new(r[0][1], r[1][1], r[2][1], 0.0),
            Vec4::new(r[0][2], r[1][2], r[2][2], 0.0),
            Vec4::new(r[0][3], r[1][3], r[2][3], 1.0),
        );
        let gpu_bone_world = root_world * ssbo_skin_mat * hand_bind_model;
        let expected_from_ssbo = gpu_bone_world * socket_offset.to_matrix();
        let actual_socket = sockets.world_matrix("weapon_grip").expect("socket");
        let max_err = mat4_max_abs_diff(actual_socket, expected_from_ssbo);
        assert!(
            max_err <= 1e-5,
            "alpha={alpha}: BoneSocket vs GPU SSBO Mat3x4 max element error {max_err} > 1e-5"
        );
    }
}

#[test]
fn root_motion_deterministic_wrap_around_and_kcc_world_translation() {
    let run_simulation = || -> (Vec3, f32, u64) {
        let skeleton = make_character_skeleton();
        let mut channels = BTreeMap::new();
        let mut root_ch = JointChannel::new(0);
        // 1.0s 周期：hips 从 (0, 1.0, 0) 匀速前进至 (0, 1.2, 2.0)，同时绕 Y 轴匀速偏航 1.0 rad。
        root_ch.translation = Some(
            Vec3Track::new_linear_or_step(
                vec![0.0, 1.0],
                vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.2, 2.0)],
                Interpolation::Linear,
            )
            .expect("root translation"),
        );
        root_ch.rotation = Some(
            QuatTrack::new_linear_or_step(
                vec![0.0, 0.5, 1.0],
                vec![
                    Quat::from_rotation_y(0.0),
                    Quat::from_rotation_y(0.5),
                    Quat::from_rotation_y(1.0),
                ],
                Interpolation::Linear,
            )
            .expect("root rotation"),
        );
        channels.insert(0, root_ch);
        let walk_clip = AnimationClip::new("walk_rm", 1.0, channels).expect("walk clip");

        let mut player = AnimationPlayer::new(vec![walk_clip]);
        player
            .play(0, 0, PlaybackMode::Loop, 1.0)
            .expect("play walk");

        let animated =
            AnimatedSkeleton::new(skeleton, player).with_root_motion(RootMotionConfig::new(0));
        let entity_rot = Quat::from_rotation_y(FRAC_PI_2);

        let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
        app.add_plugin(AnimationPlugin);
        let entity = app
            .world_mut()
            .spawn((Transform::IDENTITY.with_rotation(entity_rot), animated));
        app.initialize();

        let mut total_world_disp = Vec3::ZERO;
        let mut total_yaw = 0.0_f32;
        // 推进 25 tick（2.5 个周期，跨越 2 次循环回绕接缝），每帧增量必须严格恒定且无首尾跳变。
        for tick in 0..25 {
            app.step_frame(0.1);
            let mut anim = app
                .world_mut()
                .get_mut::<AnimatedSkeleton>(entity)
                .expect("animated");
            let rm = anim.take_root_motion();
            assert!(
                (rm.delta_translation - Vec3::new(0.0, 0.0, 0.2)).length() < 1e-4,
                "tick {tick} local root motion jumped: {:?}",
                rm.delta_translation
            );
            assert!(
                (rm.delta_yaw - 0.1).abs() < 1e-4,
                "tick {tick} root yaw jumped: {}",
                rm.delta_yaw
            );
            // 根骨骼水平 XZ 位移已归零，避免与 KCC 世界位移双重叠加。
            assert!(anim.pose.local_poses()[0].translation.x.abs() < 1e-5);
            assert!(anim.pose.local_poses()[0].translation.z.abs() < 1e-5);

            let world_step = rm.to_world_horizontal_translation(entity_rot);
            assert!((world_step - Vec3::new(0.2, 0.0, 0.0)).length() < 1e-4);
            total_world_disp += world_step;
            total_yaw += rm.delta_yaw;
        }

        let final_hash = animation_runtime_state_hash(app.world());
        (total_world_disp, total_yaw, final_hash)
    };

    let (disp_a, yaw_a, hash_a) = run_simulation();
    let (disp_b, yaw_b, hash_b) = run_simulation();
    assert!((disp_a - Vec3::new(5.0, 0.0, 0.0)).length() < 1e-3);
    assert!((yaw_a - 2.5).abs() < 1e-3);
    assert_eq!(disp_a, disp_b);
    assert_eq!(yaw_a, yaw_b);
    assert_eq!(hash_a, hash_b);
}

#[test]
fn animation_pie_reset_clears_runtime_state_and_restores_initial_hash() {
    let skeleton = make_character_skeleton();
    let mut channels = BTreeMap::new();
    let mut root_ch = JointChannel::new(0);
    root_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.0, 4.0)],
            Interpolation::Linear,
        )
        .expect("root track"),
    );
    channels.insert(0, root_ch);
    let move_clip = AnimationClip::new("move", 1.0, channels).expect("move clip");

    let player = AnimationPlayer::new(vec![move_clip]);
    let mut animated =
        AnimatedSkeleton::new(skeleton.clone(), player).with_root_motion(RootMotionConfig::new(0));
    animated.sockets.attach(BoneSocket::new(
        "weapon_grip",
        "right_hand",
        JointTransform::IDENTITY,
    ));
    animated
        .sockets
        .update_all(&skeleton, &animated.pose)
        .expect("initial socket sync");

    let mut tween_player = TweenPlayer::new();
    tween_player.add(
        Tween::new(
            TweenTarget::MaterialOpacity,
            TweenValue::Scalar(1.0),
            TweenValue::Scalar(0.2),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        )
        .expect("opacity tween"),
    );

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app
        .world_mut()
        .spawn((Transform::IDENTITY, tween_player, animated));
    app.initialize();

    let pre_pie_hash = animation_runtime_state_hash(app.world());

    // 模拟进入 PIE 试玩态：播放动画并推进 5 个固定步长。
    {
        let mut anim = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(entity)
            .expect("animated");
        anim.player
            .play(0, 0, PlaybackMode::Loop, 1.0)
            .expect("play in PIE");
    }
    for _ in 0..5 {
        app.step_frame(0.1);
    }

    let mid_pie_hash = animation_runtime_state_hash(app.world());
    assert_ne!(mid_pie_hash, pre_pie_hash);
    {
        let anim = app
            .world()
            .get::<AnimatedSkeleton>(entity)
            .expect("animated");
        assert!(anim.player.active_slot_count() > 0);
        assert!(!anim.last_root_motion.is_zero());
    }

    // 退出 PIE：执行动画子系统运行态清零，断言全部状态与初始编辑态哈希逐比特一致。
    reset_animation_pie_state(app.world_mut());

    let anim = app
        .world()
        .get::<AnimatedSkeleton>(entity)
        .expect("animated");
    assert_eq!(anim.player.active_slot_count(), 0);
    assert_eq!(anim.last_root_motion, RootMotionDelta::ZERO);

    let tween = app.world().get::<TweenPlayer>(entity).expect("tween");
    assert!((tween.tweens()[0].progress() - 0.0).abs() < 1e-6);
    assert!(!tween.tweens()[0].is_finished());

    let post_pie_hash = animation_runtime_state_hash(app.world());
    assert_eq!(post_pie_hash, pre_pie_hash);
}

#[cfg(feature = "gpu-skinning")]
#[test]
fn gpu_skinning_bridge_ecs_pipeline_matches_mat4_and_syncs_per_joint_bounds() {
    use unbound_engine_animation::{
        MAT3X4_BYTE_SIZE, RecordingSkinningSink, SkinAabb, SkinBoundsConfig, SkinVertex,
        SkinningBatch, Unbound3dBoundsMode, resolve_world_culling_bounds, skin_vertex_mat3x4,
    };

    let run_pipeline = || -> (Vec<u8>, SkinAabb, SkinAabb) {
        let skeleton = make_character_skeleton();
        let mut channels = BTreeMap::new();
        let mut hand_ch = JointChannel::new(3);
        hand_ch.translation = Some(
            Vec3Track::new_linear_or_step(
                vec![0.0, 0.5],
                vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(3.5, 0.0, 0.0)],
                Interpolation::Linear,
            )
            .expect("hand stretch track"),
        );
        channels.insert(3, hand_ch);
        let stretch_clip = AnimationClip::new("stretch", 0.5, channels).expect("stretch clip");

        let mut hero_player = AnimationPlayer::new(vec![stretch_clip]);
        hero_player
            .play(0, 0, PlaybackMode::OnceClamp, 1.0)
            .expect("play stretch");
        let mut hero = AnimatedSkeleton::new(skeleton.clone(), hero_player);
        hero.bounds_mode = BoundsMode::PerJointUnion;

        let mut mob = AnimatedSkeleton::new(skeleton.clone(), AnimationPlayer::new(Vec::new()));
        mob.bounds_mode = BoundsMode::ConservativeStatic;

        let mut fx_rig = AnimatedSkeleton::new(skeleton, AnimationPlayer::new(Vec::new()));
        fx_rig.bounds_mode = BoundsMode::Disabled;

        let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
        app.add_plugin(AnimationPlugin);
        let hero_entity = app.world_mut().spawn((
            Transform::from_translation(Vec3::new(2.0, 0.0, 0.0)),
            SkinBoundsConfig::new().with_joint_padding(0.1),
            hero,
        ));
        let mob_entity = app.world_mut().spawn((Transform::IDENTITY, mob));
        let fx_entity = app.world_mut().spawn((Transform::IDENTITY, fx_rig));
        app.initialize();

        let default_cfg = SkinBoundsConfig::new().with_conservative_padding(0.4);
        let local_aabb = SkinAabb::new([-0.2, -0.2, -0.2], [0.2, 0.2, 0.2]);
        let mut batch = SkinningBatch::with_capacity(16, 3);
        let mut sink = RecordingSkinningSink::new();

        // 初始姿态提取：记录伸展前的 PerJointUnion 包围盒。
        app.step_frame(0.0);
        let count_0 = batch
            .extract_from_world(app.world(), &default_cfg)
            .expect("extract initial");
        assert_eq!(count_0, 3);
        let hero_sub_0 = batch
            .submission_for(hero_entity)
            .expect("hero initial submission");
        let aabb_before = resolve_world_culling_bounds(
            hero_sub_0.bounds_mode,
            local_aabb,
            Mat4::from_translation(Vec3::new(2.0, 0.0, 0.0)),
        )
        .expect("hero initial aabb");

        // 推进 0.5s 完成大幅伸展，再追加半帧插值（alpha = 0.5）。
        for _ in 0..5 {
            app.step_frame(0.1);
        }
        app.step_frame(0.05);

        let count_1 = batch
            .extract_from_world(app.world(), &default_cfg)
            .expect("extract stretched");
        assert_eq!(count_1, 3);
        assert_eq!(batch.joint_count(), 12);
        assert_eq!(batch.byte_len(), 12 * MAT3X4_BYTE_SIZE);
        batch.submit_to(&mut sink);
        assert_eq!(sink.submit_count(), 1);
        assert_eq!(sink.last_bytes().len(), 12 * 48);

        let hero_sub_1 = batch
            .submission_for(hero_entity)
            .expect("hero stretched submission");
        let mob_sub_1 = batch.submission_for(mob_entity).expect("mob submission");
        let fx_sub_1 = batch.submission_for(fx_entity).expect("fx submission");

        assert_eq!(
            mob_sub_1.bounds_mode,
            Unbound3dBoundsMode::ConservativeStatic { padding: 0.4 }
        );
        assert_eq!(fx_sub_1.bounds_mode, Unbound3dBoundsMode::Disabled);
        assert!(
            resolve_world_culling_bounds(fx_sub_1.bounds_mode, local_aabb, Mat4::IDENTITY)
                .is_none()
        );

        let aabb_after = resolve_world_culling_bounds(
            hero_sub_1.bounds_mode,
            local_aabb,
            Mat4::from_translation(Vec3::new(2.0, 0.0, 0.0)),
        )
        .expect("hero stretched aabb");
        assert!(
            aabb_after.max[0] > aabb_before.max[0] + 2.5,
            "PerJointUnion AABB should expand synchronously after bone stretch: before={aabb_before:?}, after={aabb_after:?}"
        );

        // 校验打包后的 48B Mat3x4 SSBO 缓冲与 Mat4 CPU 蒙皮结果逐顶点数值等价（误差 < 1e-5）。
        let hero_comp = app
            .world()
            .get::<AnimatedSkeleton>(hero_entity)
            .expect("hero animated component");
        let test_pos = Vec3::new(0.45, 1.55, 0.15);
        let test_norm = Vec3::new(0.2, 0.9, -0.35).normalize();
        let (mat4_pos, mat4_norm) =
            hero_comp
                .pose
                .skin_vertex(test_pos, test_norm, [2, 3, 0, 0], [0.4, 0.6, 0.0, 0.0]);
        let (m34_pos, m34_norm) = skin_vertex_mat3x4(
            sink.last_matrices(),
            hero_sub_1.palette.offset,
            test_pos,
            test_norm,
            SkinVertex::new([2, 3, 0, 0], [0.4, 0.6, 0.0, 0.0]).normalized(),
        );
        assert!((mat4_pos - m34_pos).length() < 1e-5);
        assert!((mat4_norm - m34_norm).length() < 1e-5);

        (sink.last_bytes().to_vec(), aabb_before, aabb_after)
    };

    let (bytes_a, before_a, after_a) = run_pipeline();
    let (bytes_b, before_b, after_b) = run_pipeline();
    assert_eq!(bytes_a, bytes_b);
    assert_eq!(before_a, before_b);
    assert_eq!(after_a, after_b);
}

#[test]
fn animation_sources_enforce_determinism_and_zero_panic_guardrails() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden_tokens = [
        "std::collections::HashMap",
        "std::collections::HashSet",
        "RandomState",
        "std::time::Instant",
        "std::time::SystemTime",
        "unbound_3d_render",
        "unbound_3d_host",
        "unbound_gpu",
        "ash::",
        "wgpu",
        "winit",
        "gilrs",
    ];
    let forbidden_lib_panics = [".unwrap(", ".expect(", "panic!("];

    let entries = fs::read_dir(&src_dir).expect("read src dir");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let content = fs::read_to_string(&path).expect("read source file");
        // 仅扫描非 #[cfg(test)] 之前的库代码区域。
        let lib_part = content.split("#[cfg(test)]").next().unwrap_or(&content);

        for token in forbidden_tokens {
            assert!(
                !content.contains(token),
                "forbidden non-deterministic or hardware token `{token}` found in {}",
                path.display()
            );
        }
        // 纯 CPU 核心模块严禁直接引用 unbound_3d，仅允许独立桥接模块 gpu_bridge.rs 访问纯 CPU 数据契约。
        if file_name != "gpu_bridge.rs" {
            assert!(
                !content.contains("unbound_3d"),
                "core CPU animation module must remain decoupled from unbound_3d: {}",
                path.display()
            );
        }
        for token in forbidden_lib_panics {
            assert!(
                !lib_part.contains(token),
                "forbidden panic/unwrap token `{token}` found in library code of {}",
                path.display()
            );
        }
    }
}

#[test]
fn bone_mask_blending_preserves_lower_body_and_sanitizes_invalid_weights() {
    let run_once = || -> Vec<JointTransform> {
        let base = vec![
            // 0: hips (lower body)
            JointTransform::from_trs(
                Vec3::new(0.0, 1.0, 0.25),
                Quat::from_rotation_y(0.15),
                Vec3::ONE,
            ),
            // 1: left_leg (lower body)
            JointTransform::from_trs(
                Vec3::new(0.0, -0.5, 0.4),
                Quat::from_rotation_x(0.6),
                Vec3::ONE,
            ),
            // 2: spine_upper (upper body)
            JointTransform::from_trs(
                Vec3::new(0.0, 0.6, 0.0),
                Quat::from_rotation_y(0.2),
                Vec3::ONE,
            ),
            // 3: right_hand (upper body)
            JointTransform::from_trs(
                Vec3::new(0.5, 0.0, 0.0),
                Quat::from_rotation_z(0.1),
                Vec3::new(1.0, 1.0, 1.0),
            ),
        ];

        // Opposite-hemisphere quaternion on spine_upper verifies shortest-arc SLERP.
        let opposite_spine_rot = -Quat::from_rotation_y(0.6);
        assert!(base[2].rotation.dot(opposite_spine_rot) < 0.0);

        let overlay = vec![
            JointTransform::from_trs(
                Vec3::new(9.0, 9.0, 9.0),
                Quat::from_rotation_y(1.5),
                Vec3::splat(2.0),
            ),
            JointTransform::from_trs(
                Vec3::new(-3.0, -3.0, -3.0),
                Quat::from_rotation_x(-1.2),
                Vec3::splat(2.0),
            ),
            JointTransform::from_trs(
                Vec3::new(0.0, 0.8, 0.2),
                opposite_spine_rot,
                Vec3::new(1.2, 1.2, 1.2),
            ),
            JointTransform::from_trs(
                Vec3::new(1.5, 0.4, 0.6),
                Quat::from_rotation_z(0.9),
                Vec3::new(1.0, 1.5, 1.0),
            ),
        ];

        // Upper-body mask leaves lower-body indices (0, 1) at 0.0.
        let mask = BoneMask::none(4).with_weight(2, 0.5).with_weight(3, 1.0);
        let blended = blend_poses_masked(&base, &overlay, &mask, 1.0);
        assert_eq!(blended.len(), 4);

        // Lower-body bones remain strictly unaffected.
        assert_eq!(blended[0], base[0]);
        assert_eq!(blended[1], base[1]);

        // Upper-body spine blends halfway along shortest arc and linearly on T/S.
        let expected_spine_rot = Quat::from_rotation_y(0.4);
        assert!((blended[2].translation - Vec3::new(0.0, 0.7, 0.1)).length() <= 1e-5);
        assert!((blended[2].scale - Vec3::splat(1.1)).length() <= 1e-5);
        assert!((blended[2].rotation.dot(expected_spine_rot).abs() - 1.0).abs() <= 1e-5);

        // Full-weight upper-body hand takes overlay pose.
        assert!((blended[3].translation - overlay[3].translation).length() <= 1e-5);
        assert!((blended[3].scale - overlay[3].scale).length() <= 1e-5);
        assert!((blended[3].rotation.dot(overlay[3].rotation).abs() - 1.0).abs() <= 1e-5);

        // Invalid / NaN weights are safely clamped and never produce NaN or unnormalized quats.
        let dirty_mask = BoneMask::from_weights(vec![f32::NAN, -2.5, 3.5, f32::INFINITY]);
        assert_eq!(dirty_mask.weights(), &[0.0, 0.0, 1.0, 1.0]);

        let nan_layer = blend_poses_masked(&base, &overlay, &dirty_mask, f32::NAN);
        let inf_layer = blend_poses_masked(&base, &overlay, &dirty_mask, f32::INFINITY);
        for pose in nan_layer.iter().chain(inf_layer.iter()).chain(&blended) {
            assert!(pose.translation.is_finite());
            assert!(pose.scale.is_finite());
            assert!(pose.rotation.is_finite());
            assert!((pose.rotation.length() - 1.0).abs() <= 1e-5);
        }
        assert_eq!(nan_layer[0], base[0]);
        assert_eq!(nan_layer[2], base[2]);
        assert_eq!(inf_layer[0], base[0]);
        assert_eq!(inf_layer[1], base[1]);

        blended
    };

    let run_a = run_once();
    let run_b = run_once();
    for (a, b) in run_a.iter().zip(run_b.iter()) {
        assert_eq!(a.translation.x.to_bits(), b.translation.x.to_bits());
        assert_eq!(a.translation.y.to_bits(), b.translation.y.to_bits());
        assert_eq!(a.translation.z.to_bits(), b.translation.z.to_bits());
        assert_eq!(a.rotation.x.to_bits(), b.rotation.x.to_bits());
        assert_eq!(a.rotation.y.to_bits(), b.rotation.y.to_bits());
        assert_eq!(a.rotation.z.to_bits(), b.rotation.z.to_bits());
        assert_eq!(a.rotation.w.to_bits(), b.rotation.w.to_bits());
        assert_eq!(a.scale.x.to_bits(), b.scale.x.to_bits());
        assert_eq!(a.scale.y.to_bits(), b.scale.y.to_bits());
        assert_eq!(a.scale.z.to_bits(), b.scale.z.to_bits());
    }
}

#[test]
fn two_bone_ik_reachable_clamped_degenerate_and_pole_constraints() {
    let root = Vec3::new(0.0, 2.0, 0.0);
    let mid = Vec3::new(0.0, 1.0, 0.0);
    let tip = Vec3::new(0.0, 0.0, 0.0);
    let upper_len = (mid - root).length();
    let lower_len = (tip - mid).length();

    let run_suite = || {
        // 1. Reachable target with forward (+Z) pole constraint.
        let reachable = TwoBoneIkInput::new(
            root,
            mid,
            tip,
            Vec3::new(0.25, 0.55, 0.35),
            Vec3::new(0.0, 1.2, 2.5),
            0.01,
        );
        let sol_reach = solve_two_bone_ik(reachable);
        assert!(sol_reach.is_finite());
        assert!(!sol_reach.clamped);
        assert!((sol_reach.solved_tip_pos - reachable.target_pos).length() <= 1e-4);

        let rot_mid = root + sol_reach.upper_rotation * (mid - root);
        let rot_tip = rot_mid + sol_reach.lower_rotation * (tip - mid);
        assert!((rot_mid - sol_reach.solved_mid_pos).length() <= 1e-4);
        assert!((rot_tip - sol_reach.solved_tip_pos).length() <= 1e-4);
        assert!(((sol_reach.solved_mid_pos - root).length() - upper_len).abs() <= 1e-4);
        assert!(
            ((sol_reach.solved_tip_pos - sol_reach.solved_mid_pos).length() - lower_len).abs()
                <= 1e-4
        );
        assert!(sol_reach.solved_mid_pos.z > reachable.target_pos.z);

        // Flipping pole target to -Z must flip the knee bend direction to -Z.
        let flipped_pole = TwoBoneIkInput::new(
            root,
            mid,
            tip,
            reachable.target_pos,
            Vec3::new(0.0, 1.2, -2.5),
            0.01,
        );
        let sol_flip = solve_two_bone_ik(flipped_pole);
        assert!(sol_flip.is_finite());
        assert!((sol_flip.solved_tip_pos - reachable.target_pos).length() <= 1e-4);
        assert!(sol_flip.solved_mid_pos.z < reachable.target_pos.z);

        // 2. Over-extended target clamps cleanly to (upper_len + lower_len - margin).
        let margin = 0.02_f32;
        let over = TwoBoneIkInput::new(
            root,
            mid,
            tip,
            Vec3::new(4.0, 2.0, 0.0),
            Vec3::new(0.0, 3.0, 1.0),
            margin,
        );
        let sol_over = solve_two_bone_ik(over);
        assert!(sol_over.is_finite());
        assert!(sol_over.clamped);
        let expected_max = upper_len + lower_len - margin;
        assert!(((sol_over.solved_tip_pos - root).length() - expected_max).abs() <= 1e-4);
        assert!((sol_over.upper_rotation.length() - 1.0).abs() <= 1e-5);
        assert!((sol_over.lower_rotation.length() - 1.0).abs() <= 1e-5);

        // 3. Coincident target (zero distance) and collinear pole vector remain finite.
        let zero_target = TwoBoneIkInput::new(root, mid, tip, root, root, 0.01);
        let sol_zero = solve_two_bone_ik(zero_target);
        assert!(sol_zero.is_finite());
        assert!(sol_zero.clamped);
        assert!((sol_zero.upper_rotation.length() - 1.0).abs() <= 1e-5);
        assert!((sol_zero.lower_rotation.length() - 1.0).abs() <= 1e-5);

        let collinear_pole = TwoBoneIkInput::new(
            root,
            mid,
            tip,
            Vec3::new(0.0, 0.5, 0.0),
            Vec3::new(0.0, -3.0, 0.0),
            0.01,
        );
        let sol_collinear = solve_two_bone_ik(collinear_pole);
        assert!(sol_collinear.is_finite());
        assert!((sol_collinear.solved_tip_pos - collinear_pole.target_pos).length() <= 1e-4);
        assert!((sol_collinear.upper_rotation.length() - 1.0).abs() <= 1e-5);
        assert!((sol_collinear.lower_rotation.length() - 1.0).abs() <= 1e-5);

        [sol_reach, sol_flip, sol_over, sol_zero, sol_collinear]
    };

    let run_a = run_suite();
    let run_b = run_suite();
    for (a, b) in run_a.iter().zip(run_b.iter()) {
        assert_eq!(a.clamped, b.clamped);
        assert_eq!(a.solved_mid_pos.x.to_bits(), b.solved_mid_pos.x.to_bits());
        assert_eq!(a.solved_mid_pos.y.to_bits(), b.solved_mid_pos.y.to_bits());
        assert_eq!(a.solved_mid_pos.z.to_bits(), b.solved_mid_pos.z.to_bits());
        assert_eq!(a.solved_tip_pos.x.to_bits(), b.solved_tip_pos.x.to_bits());
        assert_eq!(a.solved_tip_pos.y.to_bits(), b.solved_tip_pos.y.to_bits());
        assert_eq!(a.solved_tip_pos.z.to_bits(), b.solved_tip_pos.z.to_bits());
        assert_eq!(a.upper_rotation.x.to_bits(), b.upper_rotation.x.to_bits());
        assert_eq!(a.upper_rotation.y.to_bits(), b.upper_rotation.y.to_bits());
        assert_eq!(a.upper_rotation.z.to_bits(), b.upper_rotation.z.to_bits());
        assert_eq!(a.upper_rotation.w.to_bits(), b.upper_rotation.w.to_bits());
        assert_eq!(a.lower_rotation.x.to_bits(), b.lower_rotation.x.to_bits());
        assert_eq!(a.lower_rotation.y.to_bits(), b.lower_rotation.y.to_bits());
        assert_eq!(a.lower_rotation.z.to_bits(), b.lower_rotation.z.to_bits());
        assert_eq!(a.lower_rotation.w.to_bits(), b.lower_rotation.w.to_bits());
    }
}

#[test]
fn ac_anim_02_high_frequency_interrupts_determinism_and_degenerate_guards() {
    use unbound_engine_animation::slerp_shortest_arc;

    let skeleton = make_character_skeleton();
    let make_pose_clip = |name: &str, hand_pos: Vec3, hand_rot: Quat, duration: f32| {
        let mut channels = BTreeMap::new();
        let mut ch = JointChannel::new(3);
        ch.translation = Some(
            Vec3Track::new_linear_or_step(
                vec![0.0, duration],
                vec![hand_pos, hand_pos],
                Interpolation::Linear,
            )
            .expect("pos track"),
        );
        ch.rotation = Some(
            QuatTrack::new_linear_or_step(
                vec![0.0, duration],
                vec![hand_rot, hand_rot],
                Interpolation::Linear,
            )
            .expect("rot track"),
        );
        channels.insert(3, ch);
        AnimationClip::new(name, duration, channels).expect("pose clip")
    };

    // Alternate quaternion hemisphere signs to stress shortest-arc SLERP during blending.
    let q0 = Quat::from_rotation_y(0.0);
    let q1 = -Quat::from_rotation_y(0.30);
    let q2 = Quat::from_rotation_y(-0.20);
    let q3 = -Quat::from_rotation_y(0.45);
    let q4 = Quat::from_rotation_y(-0.10);
    assert!(q0.dot(q1) < 0.0);
    assert!(q2.dot(q3) < 0.0);

    let run_interrupt_sequence = || -> (u64, Vec<JointTransform>) {
        let clips = vec![
            make_pose_clip("c0", Vec3::new(0.50, 0.00, 0.00), q0, 1.0),
            make_pose_clip("c1", Vec3::new(0.62, 0.04, 0.02), q1, 1.0),
            make_pose_clip("c2", Vec3::new(0.54, -0.04, 0.08), q2, 1.0),
            make_pose_clip("c3", Vec3::new(0.68, 0.02, -0.04), q3, 1.0),
            make_pose_clip("c4", Vec3::new(0.58, 0.01, 0.03), q4, 1.0),
        ];

        let mut player = AnimationPlayer::new(clips);
        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        let dt = 1.0_f32 / 60.0_f32;
        let fade_dur = 0.25_f32;
        let max_rot_jump = 5.0_f32.to_radians();

        player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play 0");
        for _ in 0..4 {
            player
                .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
                .expect("warmup step");
        }

        // Five interleaved interrupts (0.05s, 0.10s, 0.15s, 0.20s, 0.08s) overlap slots.
        let plan = [(1usize, 3usize), (2, 6), (3, 9), (4, 12), (0, 5)];
        let mut saw_multi_slot = false;
        for (next_clip, ticks_after) in plan {
            let prev_locals = pose.local_poses().to_vec();
            player
                .crossfade(0, next_clip, fade_dur, PlaybackMode::Loop, 1.0)
                .expect("crossfade interrupt");
            if player.layers()[0].slots().len() >= 3 {
                saw_multi_slot = true;
            }
            player
                .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
                .expect("first tick after interrupt");

            for (j, (prev, cur)) in prev_locals
                .iter()
                .zip(pose.local_poses().iter())
                .enumerate()
            {
                assert!(cur.translation.is_finite());
                assert!(cur.scale.is_finite());
                assert!(cur.rotation.is_finite());
                assert!((cur.rotation.length() - 1.0).abs() <= 1e-5);

                let pos_jump = (cur.translation - prev.translation).length();
                let rot_jump = prev.rotation.angle_between(cur.rotation);
                assert!(
                    pos_jump <= 0.02,
                    "joint {j} jumped {pos_jump}m > 0.02m on interrupt to clip {next_clip}"
                );
                assert!(
                    rot_jump <= max_rot_jump,
                    "joint {j} rotated {}deg > 5deg on interrupt to clip {next_clip}",
                    rot_jump.to_degrees()
                );
            }

            for _ in 1..ticks_after {
                player
                    .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
                    .expect("intermediate step");
            }
        }
        assert!(saw_multi_slot, "expected >= 3 concurrent fading slots");

        // Let all fading slots converge cleanly down to a single active slot.
        for _ in 0..30 {
            player
                .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
                .expect("settle step");
        }
        assert_eq!(player.layers()[0].slots().len(), 1);
        (pose.state_hash(), pose.local_poses().to_vec())
    };

    let (hash_a, locals_a) = run_interrupt_sequence();
    let (hash_b, locals_b) = run_interrupt_sequence();
    assert_eq!(hash_a, hash_b);
    for (a, b) in locals_a.iter().zip(locals_b.iter()) {
        assert_eq!(a.translation.x.to_bits(), b.translation.x.to_bits());
        assert_eq!(a.translation.y.to_bits(), b.translation.y.to_bits());
        assert_eq!(a.translation.z.to_bits(), b.translation.z.to_bits());
        assert_eq!(a.rotation.x.to_bits(), b.rotation.x.to_bits());
        assert_eq!(a.rotation.y.to_bits(), b.rotation.y.to_bits());
        assert_eq!(a.rotation.z.to_bits(), b.rotation.z.to_bits());
        assert_eq!(a.rotation.w.to_bits(), b.rotation.w.to_bits());
    }

    // Degenerate parameter guards: NaN/negative weights, zero/negative/NaN crossfade duration,
    // NaN speed, NaN slerp factor, and zero-duration OnceAutoFadeOut clip convergence.
    let nan_slerp = slerp_shortest_arc(q0, q1, f32::NAN);
    assert!(nan_slerp.is_finite());
    assert!((nan_slerp.dot(q0).abs() - 1.0).abs() <= 1e-5);

    let base_clip = make_pose_clip("base", Vec3::new(0.5, 0.0, 0.0), q0, 1.0);
    let zero_dur_clip = make_pose_clip("zero_dur", Vec3::new(1.5, 0.0, 0.0), q1, 0.0);
    let mut player = AnimationPlayer::new(vec![base_clip, zero_dur_clip]);
    let mut pose = SkeletonPose::from_skeleton(&skeleton);

    player
        .set_layer_weight(0, f32::NAN)
        .expect("nan layer weight");
    assert_eq!(player.layers()[0].weight, 0.0);
    player
        .set_layer_weight(0, -3.0)
        .expect("negative layer weight");
    assert_eq!(player.layers()[0].weight, 0.0);
    player.set_layer_weight(0, 1.0).expect("restore weight");

    player
        .play(0, 0, PlaybackMode::Loop, f32::NAN)
        .expect("play nan speed");
    player
        .crossfade(0, 0, f32::NAN, PlaybackMode::Loop, 1.0)
        .expect("nan duration crossfade");
    player
        .crossfade(0, 0, -0.5, PlaybackMode::Loop, 1.0)
        .expect("negative duration crossfade");
    player
        .step_fixed(1.0 / 60.0, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("step after degenerate crossfades");

    // Zero-duration OnceAutoFadeOut clip must trigger auto fade-out and converge back to clip 0.
    player
        .crossfade(
            0,
            1,
            0.0,
            PlaybackMode::OnceAutoFadeOut {
                fade_out_duration: 0.1,
            },
            1.0,
        )
        .expect("zero-duration auto fade out");
    for _ in 0..10 {
        player
            .step_fixed(0.05, &skeleton, &mut pose, Mat4::IDENTITY)
            .expect("converge zero-duration auto fade out");
    }
    assert_eq!(player.layers()[0].slots().len(), 1);
    assert_eq!(player.layers()[0].slots()[0].clip_index, 0);
    for jt in pose.local_poses() {
        assert!(jt.translation.is_finite());
        assert!(jt.rotation.is_finite());
        assert!(jt.scale.is_finite());
        assert!((jt.rotation.length() - 1.0).abs() <= 1e-5);
    }
}

#[test]
fn bone_mask_bounds_empty_all_zero_and_safe_normalization() {
    use unbound_engine_animation::AnimationError;

    let skeleton = make_character_skeleton();
    assert_eq!(skeleton.joint_count(), 4);

    // Exact-size mask validates cleanly; empty and oversized masks fail deterministically.
    let valid_mask = BoneMask::from_weights(vec![0.0, 0.25, 0.5, 0.25]);
    assert!(valid_mask.validate_for_skeleton(&skeleton).is_ok());
    assert!(!valid_mask.is_all_zero());
    assert!((valid_mask.max_weight() - 0.5).abs() <= 1e-6);
    assert!((valid_mask.total_weight() - 1.0).abs() <= 1e-6);

    let normalized = valid_mask.normalized();
    assert_eq!(normalized.weights(), &[0.0, 0.5, 1.0, 0.5]);

    let empty_mask = BoneMask::from_weights(Vec::new());
    assert!(empty_mask.is_empty());
    assert!(empty_mask.is_all_zero());
    assert_eq!(empty_mask.max_weight(), 0.0);
    assert_eq!(empty_mask.total_weight(), 0.0);
    assert!(empty_mask.normalized().is_empty());
    assert_eq!(
        empty_mask.validate_for_skeleton(&skeleton),
        Err(AnimationError::InvalidBoneMaskLength {
            mask_len: 0,
            joint_count: 4,
        })
    );

    let zero_mask = BoneMask::none(4);
    assert!(zero_mask.is_all_zero());
    assert_eq!(zero_mask.normalized().weights(), &[0.0, 0.0, 0.0, 0.0]);

    let oversized = BoneMask::from_weights(vec![f32::NAN, -1.0, 0.4, 2.5, 1.0, 0.8]);
    assert_eq!(
        oversized.validate_for_skeleton(&skeleton),
        Err(AnimationError::InvalidBoneMaskLength {
            mask_len: 6,
            joint_count: 4,
        })
    );
    let fitted_over = oversized.fit_to_skeleton(&skeleton);
    assert!(fitted_over.validate_for_skeleton(&skeleton).is_ok());
    assert_eq!(fitted_over.weights(), &[0.0, 0.0, 0.4, 1.0]);

    let fitted_empty = empty_mask.fit_to_skeleton(&skeleton);
    assert!(fitted_empty.validate_for_skeleton(&skeleton).is_ok());
    assert!(fitted_empty.is_all_zero());

    let mut checked_mask = BoneMask::none(4);
    assert!(checked_mask.try_set_weight(2, 0.75).is_ok());
    assert_eq!(checked_mask.weight(2), 0.75);
    assert_eq!(
        checked_mask.try_set_weight(4, 1.0),
        Err(AnimationError::InvalidJointIndex {
            index: 4,
            joint_count: 4,
        })
    );

    // Empty and all-zero overlay masks must leave the base layer pose completely untouched.
    let mut base_ch = BTreeMap::new();
    let mut hand_base = JointChannel::new(3);
    hand_base.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(0.5, 0.0, 0.0)],
            Interpolation::Linear,
        )
        .expect("base hand"),
    );
    base_ch.insert(3, hand_base);
    let base_clip = AnimationClip::new("base", 1.0, base_ch).expect("base clip");

    let mut over_ch = BTreeMap::new();
    let mut hand_over = JointChannel::new(3);
    hand_over.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(9.0, 9.0, 9.0), Vec3::new(9.0, 9.0, 9.0)],
            Interpolation::Linear,
        )
        .expect("over hand"),
    );
    over_ch.insert(3, hand_over);
    let over_clip = AnimationClip::new("over", 1.0, over_ch).expect("over clip");

    let mut player = AnimationPlayer::new(vec![base_clip, over_clip]);
    let empty_layer = player.add_layer("empty_mask_layer", 1.0, Some(empty_mask));
    let zero_layer = player.add_layer("zero_mask_layer", 1.0, Some(zero_mask));
    player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play 0");
    player
        .play(empty_layer, 1, PlaybackMode::Loop, 1.0)
        .expect("play empty layer");
    player
        .play(zero_layer, 1, PlaybackMode::Loop, 1.0)
        .expect("play zero layer");

    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("step masked");
    assert!((pose.local_poses()[3].translation - Vec3::new(0.5, 0.0, 0.0)).length() <= 1e-5);
}

#[test]
fn ac_anim_03_loop_events_multi_step_and_full_cycle_zero_drop_zero_dup() {
    let skeleton = make_character_skeleton();
    let mut clip = AnimationClip::new("loop_events_multi_dt", 1.0, BTreeMap::new()).expect("clip");
    clip.add_event(AnimationEventMarker::new(0.0, "ev_start"));
    clip.add_event(AnimationEventMarker::new(0.5, "ev_mid"));
    clip.add_event(AnimationEventMarker::new(0.99, "ev_end"));

    // Verify 10 exact cycles across 60Hz, 120Hz, 30Hz, 10Hz, 50Hz, 4Hz, and full-cycle 1Hz steps.
    let step_configs = [
        (1.0_f32 / 60.0_f32, 600usize),
        (1.0_f32 / 120.0_f32, 1200usize),
        (1.0_f32 / 30.0_f32, 300usize),
        (0.1_f32, 100usize),
        (0.02_f32, 500usize),
        (0.25_f32, 40usize),
        (1.0_f32, 10usize),
    ];

    for (dt, total_ticks) in step_configs {
        let mut player = AnimationPlayer::new(vec![clip.clone()]);
        let mut pose = SkeletonPose::from_skeleton(&skeleton);
        player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play");

        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for _ in 0..total_ticks {
            let fired = player
                .step_fixed(dt, &skeleton, &mut pose, Mat4::IDENTITY)
                .expect("step");
            for ev in fired {
                *counts.entry(ev.event_id).or_insert(0) += 1;
            }
        }
        assert_eq!(counts.get("ev_start"), Some(&10), "dt={dt} ev_start");
        assert_eq!(counts.get("ev_mid"), Some(&10), "dt={dt} ev_mid");
        assert_eq!(counts.get("ev_end"), Some(&10), "dt={dt} ev_end");
    }

    // Non-looping OnceClamp fires each event exactly once and zero times during 30 post-end ticks.
    let mut player = AnimationPlayer::new(vec![clip]);
    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    player
        .play(0, 0, PlaybackMode::OnceClamp, 1.0)
        .expect("play once");
    let mut once_counts: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..90 {
        let fired = player
            .step_fixed(1.0 / 60.0, &skeleton, &mut pose, Mat4::IDENTITY)
            .expect("step once");
        for ev in fired {
            *once_counts.entry(ev.event_id).or_insert(0) += 1;
        }
    }
    assert_eq!(once_counts.get("ev_start"), Some(&1));
    assert_eq!(once_counts.get("ev_mid"), Some(&1));
    assert_eq!(once_counts.get("ev_end"), Some(&1));
}

#[test]
fn ac_anim_04_bone_socket_alpha_sweep_zero_lag_and_pie_reset() {
    let skeleton = make_character_skeleton();
    let mut channels = BTreeMap::new();
    let mut hand_ch = JointChannel::new(3);
    hand_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 0.4],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(2.1, 0.4, -0.3)],
            Interpolation::Linear,
        )
        .expect("hand pos"),
    );
    hand_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, 0.4],
            vec![Quat::IDENTITY, -Quat::from_rotation_y(FRAC_PI_2)],
            Interpolation::Linear,
        )
        .expect("hand rot"),
    );
    channels.insert(3, hand_ch);
    let swing_clip = AnimationClip::new("swing_sweep", 0.4, channels).expect("swing clip");

    let socket_offset = JointTransform::from_trs(
        Vec3::new(0.15, 0.3, -0.05),
        Quat::from_rotation_x(0.35),
        Vec3::ONE,
    );
    let entity_transform = Transform::from_translation(Vec3::new(-2.0, 1.25, 4.0))
        .with_rotation(Quat::from_rotation_y(0.75));
    let root_world = entity_transform.to_matrix();
    let hand_bind_model = skeleton
        .joint(3)
        .expect("hand joint")
        .inverse_bind_matrix
        .inverse();

    let mut animated =
        AnimatedSkeleton::new(skeleton.clone(), AnimationPlayer::new(vec![swing_clip]));
    animated
        .sockets
        .attach(BoneSocket::new("weapon_grip", "right_hand", socket_offset));
    animated
        .sockets
        .update_all(&skeleton, &animated.pose)
        .expect("initial socket sync");

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((entity_transform, animated));
    app.initialize();

    let pre_pie_hash = animation_runtime_state_hash(app.world());

    {
        let mut anim = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(entity)
            .expect("animated");
        anim.player
            .play(0, 0, PlaybackMode::OnceClamp, 1.0)
            .expect("play swing");
    }

    // Advance 3 ticks so prev_local and cur_local differ significantly.
    for _ in 0..3 {
        app.step_frame(0.1);
    }

    let anim = app
        .world()
        .get::<AnimatedSkeleton>(entity)
        .expect("animated");
    let mut pose = anim.pose.clone();
    let mut sockets = anim.sockets.clone();

    // Sweep alpha across [0.0, 1.0] plus out-of-range / NaN guards.
    for step in 0..=10 {
        let alpha = step as f32 * 0.1;
        anim.player
            .update_interpolated(&skeleton, &mut pose, alpha, root_world);
        sockets
            .update_all(&skeleton, &pose)
            .expect("update sockets");

        let packed_rows = pose.pack_skin_matrices_mat3x4();
        let r = packed_rows[3];
        let ssbo_skin_mat = Mat4::from_cols(
            Vec4::new(r[0][0], r[1][0], r[2][0], 0.0),
            Vec4::new(r[0][1], r[1][1], r[2][1], 0.0),
            Vec4::new(r[0][2], r[1][2], r[2][2], 0.0),
            Vec4::new(r[0][3], r[1][3], r[2][3], 1.0),
        );
        let gpu_bone_world = root_world * ssbo_skin_mat * hand_bind_model;
        let expected_socket = gpu_bone_world * socket_offset.to_matrix();
        let actual_socket = sockets.world_matrix("weapon_grip").expect("socket");
        let max_err = mat4_max_abs_diff(actual_socket, expected_socket);
        assert!(
            max_err <= 1e-5,
            "alpha={alpha}: BoneSocket vs GPU SSBO max error {max_err} > 1e-5"
        );
    }

    // NaN alpha must clamp safely to 0.0 without producing non-finite matrices.
    anim.player
        .update_interpolated(&skeleton, &mut pose, f32::NAN, root_world);
    sockets
        .update_all(&skeleton, &pose)
        .expect("update sockets nan alpha");
    let nan_socket = sockets.world_matrix("weapon_grip").expect("socket");
    assert!(nan_socket.is_finite());
    drop(anim);

    // PIE reset must clear active slots and restore exact pre-PIE hash.
    reset_animation_pie_state(app.world_mut());
    assert_eq!(animation_runtime_state_hash(app.world()), pre_pie_hash);
    let anim_after = app
        .world()
        .get::<AnimatedSkeleton>(entity)
        .expect("animated after reset");
    assert_eq!(anim_after.player.active_slot_count(), 0);
}

#[test]
fn w4_root_motion_multi_step_conservation_and_kcc_handoff() {
    use std::f32::consts::PI;
    use unbound_engine_animation::{
        RootMotionKccHandoff, extract_clip_root_motion, extract_yaw_radians,
    };

    let skeleton = make_character_skeleton();
    // 1.0s 周期：沿 +Z 匀速前进 2.4m，绕 Y 轴从 2.8 rad 匀速旋转至 -2.8 rad（跨 ±PI 最短弧共 +0.683185 rad?
    // 构造精确匀速偏航：0.0 -> 0.4 -> 0.8 rad（每周期 +0.8 rad），便于多步长与反向守恒校验。
    let mut channels = BTreeMap::new();
    let mut root_ch = JointChannel::new(0);
    root_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.3, 2.4)],
            Interpolation::Linear,
        )
        .expect("rm trans track"),
    );
    root_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, 0.5, 1.0],
            vec![
                Quat::from_rotation_y(0.0),
                Quat::from_rotation_y(0.4),
                Quat::from_rotation_y(0.8),
            ],
            Interpolation::Linear,
        )
        .expect("rm rot track"),
    );
    channels.insert(0, root_ch);
    let walk_clip = AnimationClip::new("walk_conserve", 1.0, channels).expect("walk clip");
    let cfg = RootMotionConfig::new(0);

    // 1. 正向多步长（120Hz / 60Hz / 30Hz / 10Hz / 4Hz / 整周期 1Hz）5 周期守恒校验。
    let forward_configs = [
        (1.0_f32 / 120.0_f32, 600usize),
        (1.0_f32 / 60.0_f32, 300usize),
        (1.0_f32 / 30.0_f32, 150usize),
        (0.1_f32, 50usize),
        (0.25_f32, 20usize),
        (1.0_f32, 5usize),
    ];
    let expected_z = 12.0_f32;
    let expected_yaw = 4.0_f32;

    for (dt, ticks) in forward_configs {
        let mut player = AnimationPlayer::new(vec![walk_clip.clone()]);
        // 添加一个无活跃槽位的空覆盖层，验证不会清零基础层 Root Motion。
        let _empty_overlay = player.add_layer("idle_overlay", 1.0, None);
        player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play");
        let mut pose = SkeletonPose::from_skeleton(&skeleton);

        let mut total_t = Vec3::ZERO;
        let mut total_yaw = 0.0_f32;
        for _ in 0..ticks {
            let (_, rm) = player
                .step_fixed_with_root_motion(dt, &skeleton, &mut pose, Mat4::IDENTITY, Some(cfg))
                .expect("step rm");
            assert!(rm.is_finite());
            total_t += rm.delta_translation;
            total_yaw += rm.delta_yaw;
        }
        assert!(
            (total_t.z - expected_z).abs() <= 2e-3,
            "dt={dt}: expected z={expected_z}, got {}",
            total_t.z
        );
        assert!(total_t.y.abs() <= 1e-6);
        assert!(
            (total_yaw - expected_yaw).abs() <= 2e-3,
            "dt={dt}: expected yaw={expected_yaw}, got {total_yaw}"
        );
    }

    // 2. 单步跨多周期与临界回绕（含正向 2.35 周期、正向接近 2.0 周期吸附、反向整周期 -1.0 与 -2.35 周期）。
    let multi_fwd = extract_clip_root_motion(&walk_clip, &skeleton, cfg, 0.15, 2.35, 1.0, true);
    assert!((multi_fwd.delta_translation.z - 2.35 * 2.4).abs() <= 1e-4);
    assert!((multi_fwd.delta_yaw - 2.35 * 0.8).abs() <= 1e-4);

    let near_two_loops =
        extract_clip_root_motion(&walk_clip, &skeleton, cfg, 0.0, 1.999_999, 1.0, true);
    assert!(
        (near_two_loops.delta_translation.z - 2.0 * 2.4).abs() <= 1e-3,
        "near-2-loop snap must not drop a cycle, got {}",
        near_two_loops.delta_translation.z
    );

    let exact_back_one = extract_clip_root_motion(&walk_clip, &skeleton, cfg, 0.0, 1.0, -1.0, true);
    assert!(
        (exact_back_one.delta_translation.z + 2.4).abs() <= 1e-4,
        "exact backward single loop must be -2.4, got {}",
        exact_back_one.delta_translation.z
    );
    assert!((exact_back_one.delta_yaw + 0.8).abs() <= 1e-4);

    let multi_back = extract_clip_root_motion(&walk_clip, &skeleton, cfg, 0.2, 2.5, -1.0, true);
    assert!((multi_back.delta_translation.z + 2.5 * 2.4).abs() <= 1e-4);
    assert!((multi_back.delta_yaw + 2.5 * 0.8).abs() <= 1e-4);

    // 3. 跨 ±PI 偏航最短弧校验（从 +3.0 rad 到 -3.0 rad 的最短弧为 +(TAU - 6.0) ≈ +0.283185 rad）。
    let mut pi_channels = BTreeMap::new();
    let mut pi_ch = JointChannel::new(0);
    pi_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Quat::from_rotation_y(3.0), Quat::from_rotation_y(-3.0)],
            Interpolation::Linear,
        )
        .expect("pi rot track"),
    );
    pi_channels.insert(0, pi_ch);
    let pi_clip = AnimationClip::new("pi_seam", 1.0, pi_channels).expect("pi clip");
    let pi_delta = extract_clip_root_motion(&pi_clip, &skeleton, cfg, 0.0, 1.0, 1.0, false);
    let expected_pi_arc = 2.0 * PI - 6.0;
    assert!((pi_delta.delta_yaw - expected_pi_arc).abs() <= 1e-4);

    // 4. NaN / ±Inf 守卫与面向 KCC 的无状态交接契约。
    assert_eq!(
        extract_clip_root_motion(&walk_clip, &skeleton, cfg, f32::NAN, 0.1, 1.0, true),
        RootMotionDelta::ZERO
    );
    assert_eq!(
        extract_clip_root_motion(&walk_clip, &skeleton, cfg, 0.1, f32::INFINITY, 1.0, true),
        RootMotionDelta::ZERO
    );
    assert_eq!(
        extract_clip_root_motion(&walk_clip, &skeleton, cfg, 0.1, 1e30, 1e30, true),
        RootMotionDelta::ZERO
    );

    let step_rm = RootMotionDelta::new(Vec3::new(0.0, 0.25, 0.5), 0.3);
    let entity_rot = Quat::from_rotation_y(FRAC_PI_2);
    let handoff = step_rm.to_kcc_handoff(entity_rot);
    assert!(handoff.is_finite());
    assert!(!handoff.is_zero());
    assert!((handoff.world_translation - Vec3::new(0.5, 0.25, 0.0)).length() <= 1e-5);
    assert!((handoff.world_horizontal_translation - Vec3::new(0.5, 0.0, 0.0)).length() <= 1e-5);
    assert!((handoff.delta_yaw - 0.3).abs() <= 1e-6);
    assert!((extract_yaw_radians(handoff.next_rotation) - (FRAC_PI_2 + 0.3)).abs() <= 1e-5);
    assert!(RootMotionKccHandoff::ZERO.is_zero());

    // 畸形手动构造的 RootMotionDelta 经交接契约清洗后零 NaN。
    let dirty_rm = RootMotionDelta {
        delta_translation: Vec3::new(f32::NAN, f32::INFINITY, 1.0),
        delta_yaw: f32::NEG_INFINITY,
        delta_rotation: Quat::from_xyzw(f32::NAN, 0.0, 0.0, 0.0),
    };
    let clean_handoff = dirty_rm.to_kcc_handoff(Quat::from_xyzw(f32::NAN, 0.0, 0.0, 0.0));
    assert!(clean_handoff.is_finite());
    assert!((clean_handoff.world_translation - Vec3::new(0.0, 0.0, 1.0)).length() <= 1e-5);
    assert_eq!(clean_handoff.delta_yaw, 0.0);
}

#[test]
fn w4_additive_pose_layering_mask_normalization_and_two_bone_ik() {
    use unbound_engine_animation::{LayerBlendMode, blend_poses_additive};

    let skeleton = make_character_skeleton();
    let reference = skeleton.default_local_poses();

    // 1. 纯函数 blend_poses_additive：恒等叠加零扰动、非零叠加按遮罩与权重叠加、反半球最短弧。
    let base = vec![
        JointTransform::from_trs(
            Vec3::new(0.0, 1.0, 0.2),
            Quat::from_rotation_y(0.1),
            Vec3::ONE,
        ),
        JointTransform::from_trs(
            Vec3::new(0.0, -0.5, 0.3),
            Quat::from_rotation_x(0.4),
            Vec3::ONE,
        ),
        JointTransform::from_trs(
            Vec3::new(0.0, 0.6, 0.0),
            Quat::from_rotation_y(0.2),
            Vec3::ONE,
        ),
        JointTransform::from_trs(
            Vec3::new(0.5, 0.0, 0.0),
            Quat::from_rotation_z(0.1),
            Vec3::ONE,
        ),
    ];

    let all_mask = BoneMask::all(4);
    let identity_added = blend_poses_additive(&base, &reference, &reference, &all_mask, 1.0);
    for (a, b) in identity_added.iter().zip(base.iter()) {
        assert!((a.translation - b.translation).length() <= 1e-5);
        assert!((a.scale - b.scale).length() <= 1e-5);
        assert!((a.rotation.dot(b.rotation).abs() - 1.0).abs() <= 1e-5);
    }

    let mut additive_pose = reference.clone();
    additive_pose[2].translation += Vec3::new(0.0, 0.2, 0.0);
    // 反半球四元数验证叠加最短弧无翻滚。
    additive_pose[2].rotation = -Quat::from_rotation_y(0.4);
    additive_pose[3].translation += Vec3::new(0.4, 0.0, 0.0);

    let upper_mask = BoneMask::from_subtree(&skeleton, "spine_upper").expect("upper mask");
    let layered = blend_poses_additive(&base, &additive_pose, &reference, &upper_mask, 0.5);
    // 下半身零扰动。
    assert_eq!(layered[0], base[0]);
    assert_eq!(layered[1], base[1]);
    // 上半身 spine_upper 按 0.5 叠加平移 (+0.1 y) 与旋转 (+0.2 rad -> 总 0.4 rad)。
    assert!((layered[2].translation - Vec3::new(0.0, 0.7, 0.0)).length() <= 1e-5);
    let expected_spine_q = Quat::from_rotation_y(0.4);
    assert!((layered[2].rotation.dot(expected_spine_q).abs() - 1.0).abs() <= 1e-5);
    assert!((layered[3].translation - Vec3::new(0.7, 0.0, 0.0)).length() <= 1e-5);

    // 2. AnimationPlayer 叠加层集成（LayerBlendMode::Additive）与 BoneMask 归一化。
    let mut base_ch = BTreeMap::new();
    let mut leg_ch = JointChannel::new(1);
    leg_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, -0.5, 0.8), Vec3::new(0.0, -0.5, 0.8)],
            Interpolation::Linear,
        )
        .expect("leg track"),
    );
    base_ch.insert(1, leg_ch);
    let base_clip = AnimationClip::new("run_base", 1.0, base_ch).expect("base clip");

    let mut recoil_ch = BTreeMap::new();
    let mut hand_ch = JointChannel::new(3);
    hand_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.9, 0.0, 0.0), Vec3::new(0.9, 0.0, 0.0)],
            Interpolation::Linear,
        )
        .expect("hand recoil track"),
    );
    recoil_ch.insert(3, hand_ch);
    let recoil_clip = AnimationClip::new("recoil_add", 1.0, recoil_ch).expect("recoil clip");

    let mut player = AnimationPlayer::new(vec![base_clip, recoil_clip]);
    let add_layer = player.add_additive_layer("upper_recoil", 0.5, Some(upper_mask));
    assert_eq!(
        player.layers()[add_layer].blend_mode,
        LayerBlendMode::Additive
    );
    player
        .play(0, 0, PlaybackMode::Loop, 1.0)
        .expect("play base");
    player
        .play(add_layer, 1, PlaybackMode::Loop, 1.0)
        .expect("play additive");
    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    player
        .step_fixed(0.1, &skeleton, &mut pose, Mat4::IDENTITY)
        .expect("step additive");
    // 下半身保持 run_base，右手在默认 0.5 基础上叠加 0.5 * (0.9 - 0.5) = +0.2 -> 0.7。
    assert!((pose.local_poses()[1].translation.z - 0.8).abs() <= 1e-5);
    assert!((pose.local_poses()[3].translation.x - 0.7).abs() <= 1e-5);

    // 骨骼遮罩 L1 和归一化与多层逐骨骼归一化（任意关节总权重 <= 1.0 且保持相对比例）。
    let raw_mask = BoneMask::from_weights(vec![0.0, 0.25, 0.5, 0.25]);
    let sum_norm = raw_mask.normalized_sum();
    assert!((sum_norm.total_weight() - 1.0).abs() <= 1e-6);
    assert!((sum_norm.weight(2) - 0.5).abs() <= 1e-6);

    let m0 = BoneMask::from_weights(vec![0.8, 0.6, 0.2, 0.0]);
    let m1 = BoneMask::from_weights(vec![0.8, 0.6, 0.3, 0.0]);
    let m2 = BoneMask::from_weights(vec![0.4, 0.0, 0.2, 0.0]);
    let norm_stack = BoneMask::normalize_layer_weights(&[m0, m1, m2], 4);
    assert_eq!(norm_stack.len(), 3);
    for j in 0..4 {
        let sum: f32 = norm_stack.iter().map(|m| m.weight(j)).sum();
        assert!(
            sum <= 1.0 + 1e-6,
            "joint {j} combined weight exceeded 1.0: {sum}"
        );
    }
    // 关节 0 原权重 0.8 + 0.8 + 0.4 = 2.0 -> 归一化为 0.4, 0.4, 0.2。
    assert!((norm_stack[0].weight(0) - 0.4).abs() <= 1e-5);
    assert!((norm_stack[1].weight(0) - 0.4).abs() <= 1e-5);
    assert!((norm_stack[2].weight(0) - 0.2).abs() <= 1e-5);
    // 关节 2 原权重和 0.7 <= 1.0，保持不变。
    assert!((norm_stack[0].weight(2) - 0.2).abs() <= 1e-5);
    assert!((norm_stack[1].weight(2) - 0.3).abs() <= 1e-5);

    // 3. 解析 2-bone IK：180° 反平行目标、超大有限坐标超伸钳制、极向量溢出与全 NaN 守卫。
    let root = Vec3::new(0.0, 2.0, 0.0);
    let mid = Vec3::new(0.0, 1.0, 0.0);
    let tip = Vec3::new(0.0, 0.0, 0.0);

    // 180° 向上反转目标（相对原始 -Y 骨骼方向反平行）。
    let antiparallel = TwoBoneIkInput::new(
        root,
        mid,
        tip,
        Vec3::new(0.0, 3.2, 0.0),
        Vec3::new(0.0, 2.5, 1.0),
        0.01,
    );
    let sol_anti = solve_two_bone_ik(antiparallel);
    assert!(sol_anti.is_finite());
    assert!(!sol_anti.clamped);
    assert!((sol_anti.solved_tip_pos - antiparallel.target_pos).length() <= 1e-4);
    let rot_mid = root + sol_anti.upper_rotation * (mid - root);
    let rot_tip = rot_mid + sol_anti.lower_rotation * (tip - mid);
    assert!((rot_mid - sol_anti.solved_mid_pos).length() <= 1e-4);
    assert!((rot_tip - sol_anti.solved_tip_pos).length() <= 1e-4);

    // 超大有限目标 (1e25, 2.0, 0.0) 必须沿 +X 方向钳制至最大伸展 (2.0 - 0.05 = 1.95)，绝不塌缩至最小伸展或 NaN。
    let huge_target = TwoBoneIkInput::new(
        root,
        mid,
        tip,
        Vec3::new(1e25, 2.0, 0.0),
        Vec3::new(0.0, 1e25, 1e25),
        0.05,
    );
    let sol_huge = solve_two_bone_ik(huge_target);
    assert!(sol_huge.is_finite());
    assert!(sol_huge.clamped);
    assert!(((sol_huge.solved_tip_pos - root).length() - 1.95).abs() <= 1e-3);
    assert!(sol_huge.solved_tip_pos.x > root.x + 1.9);
}

#[test]
fn w4_batch_200_skeletons_dual_run_bit_exact_determinism() {
    let run_200 = || -> (u64, Vec<u64>, Vec<u32>, Vec<u8>) {
        let skeleton = make_character_skeleton();
        let upper_mask = BoneMask::from_subtree(&skeleton, "spine_upper").expect("upper mask");

        let mut walk_ch = BTreeMap::new();
        let mut root_ch = JointChannel::new(0);
        root_ch.translation = Some(
            Vec3Track::new_linear_or_step(
                vec![0.0, 1.0],
                vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.15, 2.0)],
                Interpolation::Linear,
            )
            .expect("root trans"),
        );
        root_ch.rotation = Some(
            QuatTrack::new_linear_or_step(
                vec![0.0, 0.5, 1.0],
                vec![
                    Quat::from_rotation_y(0.0),
                    Quat::from_rotation_y(0.35),
                    Quat::from_rotation_y(0.7),
                ],
                Interpolation::Linear,
            )
            .expect("root rot"),
        );
        walk_ch.insert(0, root_ch);
        let walk_clip = AnimationClip::new("walk_200", 1.0, walk_ch).expect("walk clip");

        let mut add_ch = BTreeMap::new();
        let mut hand_ch = JointChannel::new(3);
        hand_ch.translation = Some(
            Vec3Track::new_linear_or_step(
                vec![0.0, 0.5, 1.0],
                vec![
                    Vec3::new(0.5, 0.0, 0.0),
                    Vec3::new(0.9, 0.2, 0.1),
                    Vec3::new(0.5, 0.0, 0.0),
                ],
                Interpolation::Linear,
            )
            .expect("hand add"),
        );
        add_ch.insert(3, hand_ch);
        let add_clip = AnimationClip::new("add_200", 1.0, add_ch).expect("add clip");

        let mut app = EngineApp::with_clock(FixedTimestepClock::new(1.0 / 60.0, 0.25));
        app.add_plugin(AnimationPlugin);

        let mut entities = Vec::with_capacity(200);
        for i in 0..200usize {
            let mut player = AnimationPlayer::new(vec![walk_clip.clone(), add_clip.clone()]);
            let add_layer = player.add_additive_layer(
                "upper_add",
                0.25 + ((i % 4) as f32) * 0.2,
                Some(upper_mask.clone()),
            );
            let speed = 0.75 + ((i % 5) as f32) * 0.15;
            player
                .play(0, 0, PlaybackMode::Loop, speed)
                .expect("play 0");
            player
                .play(add_layer, 1, PlaybackMode::Loop, 1.0)
                .expect("play add");

            let mut anim = AnimatedSkeleton::new(skeleton.clone(), player)
                .with_root_motion(RootMotionConfig::new(0));
            anim.sockets.attach(BoneSocket::new(
                "hand_socket",
                "right_hand",
                JointTransform::from_trs(Vec3::new(0.0, 0.2, 0.0), Quat::IDENTITY, Vec3::ONE),
            ));

            let transform = Transform::from_translation(Vec3::new(
                (i % 20) as f32 * 1.5,
                0.0,
                (i / 20) as f32 * 1.5,
            ))
            .with_rotation(Quat::from_rotation_y((i as f32) * 0.03));

            entities.push(app.world_mut().spawn((transform, anim)));
        }
        app.initialize();

        let mut rm_bits = Vec::with_capacity(200 * 4);
        for _ in 0..30 {
            app.step_frame(1.0 / 60.0);
        }
        // 半帧插值验证 Update 阶段确定性。
        app.step_frame(0.5 / 60.0);

        let mut pose_hashes = Vec::with_capacity(200);
        for &entity in &entities {
            let transform = app.world().get::<Transform>(entity).expect("transform");
            let anim = app
                .world()
                .get::<AnimatedSkeleton>(entity)
                .expect("animated");
            pose_hashes.push(anim.pose.state_hash());

            let handoff = anim.last_root_motion.to_kcc_handoff(transform.rotation);
            assert!(handoff.is_finite());
            rm_bits.push(handoff.world_horizontal_translation.x.to_bits());
            rm_bits.push(handoff.world_horizontal_translation.z.to_bits());
            rm_bits.push(handoff.delta_yaw.to_bits());
            rm_bits.push(handoff.next_rotation.w.to_bits());

            // 同步执行 2-bone IK 验证批量确定性。
            let ik = solve_two_bone_ik(TwoBoneIkInput::new(
                Vec3::new(0.0, 2.0, 0.0),
                Vec3::new(0.0, 1.0, 0.0),
                Vec3::new(0.0, 0.0, 0.0),
                Vec3::new(0.2, 0.6, 0.3),
                Vec3::new(0.0, 1.2, 2.0),
                0.01,
            ));
            assert!(ik.is_finite());
        }

        let world_hash = animation_runtime_state_hash(app.world());

        #[cfg(feature = "gpu-skinning")]
        let ssbo_bytes = {
            use unbound_engine_animation::{SkinBoundsConfig, SkinningBatch};
            let mut batch = SkinningBatch::with_capacity(200 * 4, 200);
            let extracted = batch
                .extract_from_world(app.world(), &SkinBoundsConfig::new())
                .expect("extract 200 skeletons");
            assert_eq!(extracted, 200);
            assert_eq!(batch.joint_count(), 800);
            batch.as_ssbo_bytes().to_vec()
        };
        #[cfg(not(feature = "gpu-skinning"))]
        let ssbo_bytes = Vec::new();

        (world_hash, pose_hashes, rm_bits, ssbo_bytes)
    };

    let (hash_a, poses_a, rm_a, ssbo_a) = run_200();
    let (hash_b, poses_b, rm_b, ssbo_b) = run_200();
    assert_eq!(hash_a, hash_b);
    assert_eq!(poses_a, poses_b);
    assert_eq!(rm_a, rm_b);
    assert_eq!(ssbo_a, ssbo_b);
}

#[test]
fn w4_malformed_matrices_weights_zero_panic_sanitization() {
    use unbound_engine_animation::{blend_poses_additive, strip_root_motion_from_pose};

    let nan_mat = Mat4::from_cols_array(&[f32::NAN; 16]);
    let inf_mat = Mat4::from_cols_array(&[f32::INFINITY; 16]);
    let near_singular = Mat4::from_scale(Vec3::new(1e-20, 1e-20, 1e-20));
    for m in [nan_mat, inf_mat, near_singular, Mat4::ZERO] {
        let nm = normal_matrix_from_mat4(m);
        assert!(nm.is_finite());
    }

    // 畸形 JointTransform 与非有限 IBM 构造骨骼，求值与蒙皮绝不 panic 且零 NaN。
    let dirty_trs = JointTransform {
        translation: Vec3::new(f32::NAN, f32::INFINITY, -f32::INFINITY),
        rotation: Quat::from_xyzw(f32::NAN, 0.0, f32::INFINITY, 0.0),
        scale: Vec3::new(f32::NAN, f32::INFINITY, 1.0),
    };
    assert!(dirty_trs.sanitized().is_finite());
    assert!(dirty_trs.to_matrix().is_finite());

    let skeleton = Skeleton::new(vec![
        Joint::new("root", None, dirty_trs, nan_mat),
        Joint::new("child", Some(0), dirty_trs, inf_mat),
    ])
    .expect("sanitized skeleton");
    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    pose.commit_fixed_local_poses(&skeleton, &[dirty_trs, dirty_trs])
        .expect("commit dirty");
    pose.evaluate(&skeleton, nan_mat);
    pose.evaluate_interpolated(&skeleton, f32::NAN, inf_mat);
    for mat in pose
        .model_matrices()
        .iter()
        .chain(pose.world_matrices().iter())
        .chain(pose.skin_matrices().iter())
    {
        assert!(mat.is_finite());
    }
    for nmat in pose.normal_matrices() {
        assert!(nmat.is_finite());
    }
    assert!(pose.joint_world_aabb().is_some());

    // 畸形蒙皮权重（NaN / +Inf / -Inf / 负数）与非有限顶点/法线零 panic 清洗。
    let (sp, sn) = pose.skin_vertex(
        Vec3::new(f32::NAN, 1.0, 0.0),
        Vec3::new(0.0, f32::INFINITY, 0.0),
        [0, 1, 99, 0],
        [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -2.0],
    );
    assert!(sp.is_finite());
    assert!(sn.is_finite());

    // RootMotionDelta::lerp 遇到 NaN 权重时必须安全保留左值而非清零或 NaN。
    let rm_a = RootMotionDelta::new(Vec3::new(1.0, 0.0, 2.0), 0.5);
    let rm_b = RootMotionDelta::new(Vec3::new(5.0, 0.0, 6.0), 1.5);
    let rm_nan = rm_a.lerp(rm_b, f32::NAN);
    assert!(rm_nan.is_finite());
    assert!((rm_nan.delta_translation - rm_a.delta_translation).length() <= 1e-6);
    assert!((rm_nan.delta_yaw - rm_a.delta_yaw).abs() <= 1e-6);

    // strip_root_motion_from_pose 清洗畸形根姿态。
    let mut dirty_locals = vec![dirty_trs, dirty_trs];
    strip_root_motion_from_pose(&mut dirty_locals, &skeleton, RootMotionConfig::new(0));
    assert!(dirty_locals[0].is_finite());

    // 畸形遮罩权重与叠加姿态清洗。
    let dirty_mask = BoneMask::from_weights(vec![f32::NAN, f32::INFINITY, -5.0, f32::NEG_INFINITY]);
    let norm_stack =
        BoneMask::normalize_layer_weights(&[dirty_mask.clone(), dirty_mask.clone()], 2);
    for m in &norm_stack {
        for &w in m.weights() {
            assert!(w.is_finite() && (0.0..=1.0).contains(&w));
        }
    }
    let add_out = blend_poses_additive(
        &[dirty_trs, dirty_trs],
        &[dirty_trs, dirty_trs],
        &[dirty_trs, dirty_trs],
        &dirty_mask,
        f32::NAN,
    );
    for jt in &add_out {
        assert!(jt.is_finite());
        assert!((jt.rotation.length() - 1.0).abs() <= 1e-5);
    }

    // 全 NaN / ±Inf 的 2-bone IK 输入零 panic 且结果有限单位化。
    let dirty_ik = solve_two_bone_ik(TwoBoneIkInput::new(
        Vec3::NAN,
        Vec3::INFINITY,
        Vec3::NEG_INFINITY,
        Vec3::NAN,
        Vec3::INFINITY,
        f32::NEG_INFINITY,
    ));
    assert!(dirty_ik.is_finite());
    assert!(dirty_ik.clamped);
    assert!((dirty_ik.upper_rotation.length() - 1.0).abs() <= 1e-5);
    assert!((dirty_ik.lower_rotation.length() - 1.0).abs() <= 1e-5);
}

#[test]
fn w4_pie_reset_zero_residue_and_exact_hash_restoration() {
    let skeleton = make_character_skeleton();
    let upper_mask = BoneMask::from_subtree(&skeleton, "spine_upper").expect("upper mask");

    let mut move_ch = BTreeMap::new();
    let mut root_ch = JointChannel::new(0);
    root_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.0, 3.0)],
            Interpolation::Linear,
        )
        .expect("root track"),
    );
    move_ch.insert(0, root_ch);
    let move_clip = AnimationClip::new("move_pie", 1.0, move_ch).expect("move clip");

    let mut wave_ch = BTreeMap::new();
    let mut hand_ch = JointChannel::new(3);
    hand_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 0.4],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(1.3, 0.3, 0.0)],
            Interpolation::Linear,
        )
        .expect("hand track"),
    );
    wave_ch.insert(3, hand_ch);
    let wave_clip = AnimationClip::new("wave_pie", 0.4, wave_ch).expect("wave clip");

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);

    let mut entities = Vec::new();
    for idx in 0..4usize {
        let mut player = AnimationPlayer::new(vec![move_clip.clone(), wave_clip.clone()]);
        let _add_layer = player.add_additive_layer("upper_add", 0.75, Some(upper_mask.clone()));
        let mut animated = AnimatedSkeleton::new(skeleton.clone(), player)
            .with_root_motion(RootMotionConfig::new(0));
        animated.sockets.attach(BoneSocket::new(
            "grip",
            "right_hand",
            JointTransform::from_trs(Vec3::new(0.0, 0.2, 0.0), Quat::IDENTITY, Vec3::ONE),
        ));
        animated
            .sockets
            .update_all(&skeleton, &animated.pose)
            .expect("initial socket sync");

        let mut tween_player = TweenPlayer::new();
        tween_player.add(
            Tween::new(
                TweenTarget::LayerWeight(1),
                TweenValue::Scalar(0.75),
                TweenValue::Scalar(0.75),
                0.5,
                Ease::Linear,
                TweenLoopMode::Once,
            )
            .expect("layer weight tween"),
        );

        let entity = app.world_mut().spawn((
            Transform::from_translation(Vec3::new(idx as f32 * 2.0, 0.0, 0.0)),
            tween_player,
            animated,
        ));
        entities.push(entity);
    }
    app.initialize();

    let pre_pie_hash = animation_runtime_state_hash(app.world());

    // 执行两轮完整 PIE 试玩 -> 复位循环，验证零残留与逐比特哈希精确还原（幂等）。
    for cycle in 0..2 {
        for &entity in &entities {
            let mut anim = app
                .world_mut()
                .get_mut::<AnimatedSkeleton>(entity)
                .expect("animated");
            anim.player
                .play(0, 0, PlaybackMode::Loop, 1.0)
                .expect("play base");
            anim.player
                .crossfade(
                    0,
                    1,
                    0.25,
                    PlaybackMode::OnceAutoFadeOut {
                        fade_out_duration: 0.2,
                    },
                    1.0,
                )
                .expect("crossfade");
            anim.player
                .play(1, 1, PlaybackMode::Loop, 1.0)
                .expect("play additive");
        }

        for _ in 0..6 {
            app.step_frame(0.1);
        }
        assert_ne!(
            animation_runtime_state_hash(app.world()),
            pre_pie_hash,
            "cycle {cycle}: PIE state must diverge from initial hash"
        );

        reset_animation_pie_state(app.world_mut());

        for &entity in &entities {
            let anim = app
                .world()
                .get::<AnimatedSkeleton>(entity)
                .expect("animated after reset");
            assert_eq!(anim.player.active_slot_count(), 0);
            assert_eq!(anim.last_root_motion, RootMotionDelta::ZERO);
            let tween = app
                .world()
                .get::<TweenPlayer>(entity)
                .expect("tween after reset");
            assert!((tween.tweens()[0].progress() - 0.0).abs() <= 1e-6);
            assert!(!tween.tweens()[0].is_finished());
        }

        assert_eq!(
            animation_runtime_state_hash(app.world()),
            pre_pie_hash,
            "cycle {cycle}: post-PIE hash must match pre-PIE hash bit-for-bit"
        );
    }
}
