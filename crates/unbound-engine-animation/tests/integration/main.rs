//! `unbound-engine-animation` 端到端纯 CPU 无头集成测试与确定性护栏校验。

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use glam::{Mat4, Quat, Vec3, Vec4};
use unbound_engine_animation::{
    AnimatedSkeleton, AnimationClip, AnimationEventMarker, AnimationPlayer, AnimationPlugin,
    BoneMask, BoneSocket, BoundsMode, CubicVec3Keyframe, Ease, EntityAnimationEvent, Interpolation,
    Joint, JointChannel, JointTransform, MaterialTweenParams, PlaybackMode, Skeleton, SkeletonPose,
    Tween, TweenLoopMode, TweenPlayer, TweenTarget, TweenValue, Vec3Track, load_gltf_bytes,
    normal_matrix_from_mat4,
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
