use glam::{Mat4, Quat, Vec3};
use unbound_engine_animation::{
    AdditiveBlendMaskError, BoneHierarchyTable, BoneMaskBuilder, HierarchicalBoneMask, Joint,
    JointTransform, LAYERED_BLEND_SNAPSHOT_VERSION, LayeredBlendOrderKey, LayeredPoseBlendSolver,
    MAX_WEIGHT_BPS, PoseBlendLayer, Skeleton, align_quat_hemisphere, blake3_layered_pose_hash,
    canonicalize_hemisphere_quat, sanitize_weight_f32, stable_bone_id_from_name, weight_bps_to_f32,
    weight_f32_to_bps,
};

fn build_humanoid_skeleton() -> Skeleton {
    let hips = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let left_leg = JointTransform::from_trs(Vec3::new(-0.2, -0.5, 0.0), Quat::IDENTITY, Vec3::ONE);
    let spine = JointTransform::from_trs(Vec3::new(0.0, 0.4, 0.0), Quat::IDENTITY, Vec3::ONE);
    let shoulder = JointTransform::from_trs(Vec3::new(0.3, 0.3, 0.0), Quat::IDENTITY, Vec3::ONE);
    let hand = JointTransform::from_trs(Vec3::new(0.4, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let head = JointTransform::from_trs(Vec3::new(0.0, 0.35, 0.0), Quat::IDENTITY, Vec3::ONE);

    Skeleton::new(vec![
        Joint::new("hips", None, hips, Mat4::IDENTITY),
        Joint::new("left_leg", Some(0), left_leg, Mat4::IDENTITY),
        Joint::new("spine", Some(0), spine, Mat4::IDENTITY),
        Joint::new("right_shoulder", Some(2), shoulder, Mat4::IDENTITY),
        Joint::new("right_hand", Some(3), hand, Mat4::IDENTITY),
        Joint::new("head", Some(2), head, Mat4::IDENTITY),
    ])
    .expect("humanoid skeleton should be valid")
}

#[test]
fn wf2_anim_05_subtree_mask_inheritance_and_bone_id_resolution() {
    let skeleton = build_humanoid_skeleton();
    let hierarchy =
        BoneHierarchyTable::from_skeleton_named_ids(&skeleton).expect("hierarchy from skeleton");

    let spine_id = stable_bone_id_from_name("spine");
    let shoulder_id = stable_bone_id_from_name("right_shoulder");
    let head_id = stable_bone_id_from_name("head");

    let mut builder = BoneMaskBuilder::new(hierarchy).with_default_weight_bps(0);
    builder
        .set_subtree_bone_id_weight_bps(spine_id, 10_000)
        .expect("spine subtree");
    builder
        .set_subtree_bone_id_weight_bps(shoulder_id, 5_000)
        .expect("shoulder subtree override");
    builder
        .set_bone_id_weight_f32(head_id, 0.25)
        .expect("head explicit override");

    let mask = builder.build();
    assert_eq!(mask.bone_count(), 6);
    assert_eq!(mask.weight_bps(0), 0);
    assert_eq!(mask.weight_bps(1), 0);
    assert_eq!(mask.weight_bps(2), 10_000);
    assert_eq!(mask.weight_bps(3), 5_000);
    assert_eq!(mask.weight_bps(4), 5_000);
    assert_eq!(mask.weight_bps(5), 2_500);

    assert_eq!(mask.weight_bps_by_id(spine_id), Some(10_000));
    assert_eq!(mask.weight_bps_by_id(shoulder_id), Some(5_000));
    assert_eq!(mask.weight_bps_by_id(head_id), Some(2_500));
    assert!((mask.weight_f32(4) - 0.5).abs() <= 1e-6);

    let legacy = mask.to_bone_mask();
    assert_eq!(legacy.len(), 6);
    assert!((legacy.weight(2) - 1.0).abs() <= 1e-6);
    assert!((legacy.weight(4) - 0.5).abs() <= 1e-6);
    assert!((legacy.weight(5) - 0.25).abs() <= 1e-6);

    let out_of_order_parents = vec![Some(2), Some(0), None, Some(1)];
    let out_of_order_hierarchy =
        BoneHierarchyTable::from_parents(out_of_order_parents).expect("out-of-order hierarchy");
    let mut ooo_builder = BoneMaskBuilder::new(out_of_order_hierarchy);
    ooo_builder
        .set_subtree_weight_bps(2, 7_500)
        .expect("root subtree");
    let ooo_mask = ooo_builder.build();
    assert_eq!(ooo_mask.weights_bps(), &[7_500, 7_500, 7_500, 7_500]);
}

#[test]
fn wf2_anim_05_multilayer_override_and_additive_insertion_order_independence() {
    let skeleton = build_humanoid_skeleton();
    let base_pose = skeleton.default_local_poses();
    let hierarchy = BoneHierarchyTable::from_skeleton(&skeleton).expect("hierarchy");

    let mut upper_builder = BoneMaskBuilder::new(hierarchy.clone());
    upper_builder
        .set_subtree_weight_bps(2, MAX_WEIGHT_BPS)
        .expect("upper subtree");
    let upper_mask = upper_builder.build();

    let mut arm_builder = BoneMaskBuilder::new(hierarchy);
    arm_builder
        .set_subtree_weight_bps(3, 5_000)
        .expect("arm subtree");
    let arm_mask = arm_builder.build();

    let mut upper_override_pose = base_pose.clone();
    upper_override_pose[2].translation = Vec3::new(0.0, 0.55, 0.1);
    upper_override_pose[2].rotation = -Quat::from_rotation_y(0.4);
    upper_override_pose[4].translation = Vec3::new(0.8, 0.1, 0.0);

    let mut recoil_additive_pose = base_pose.clone();
    recoil_additive_pose[3].translation += Vec3::new(0.0, 0.2, -0.1);
    recoil_additive_pose[3].rotation = -Quat::from_rotation_x(0.3);
    recoil_additive_pose[4].translation += Vec3::new(0.2, 0.0, -0.2);

    let mut breathe_additive_pose = base_pose.clone();
    breathe_additive_pose[2].translation += Vec3::new(0.0, 0.06, 0.0);
    breathe_additive_pose[5].rotation = Quat::from_rotation_z(0.16);

    let layer_override = PoseBlendLayer::new_override(10, 1, 8_000, upper_override_pose)
        .with_mask(upper_mask.clone());
    let layer_add_a =
        PoseBlendLayer::new_additive(30, 2, 10_000, recoil_additive_pose, None).with_mask(arm_mask);
    let layer_add_b = PoseBlendLayer::new_additive(20, 2, 5_000, breathe_additive_pose, None)
        .with_mask(upper_mask);

    let permutations = [
        vec![
            layer_override.clone(),
            layer_add_b.clone(),
            layer_add_a.clone(),
        ],
        vec![
            layer_add_a.clone(),
            layer_override.clone(),
            layer_add_b.clone(),
        ],
        vec![
            layer_add_b.clone(),
            layer_add_a.clone(),
            layer_override.clone(),
        ],
    ];

    let mut reference_output = None;
    for layers in permutations {
        let mut solver =
            LayeredPoseBlendSolver::from_skeleton(&skeleton).expect("solver from skeleton");
        for layer in layers {
            solver.upsert_layer(layer).expect("upsert layer");
        }
        assert_eq!(
            solver.ordered_layer_keys(),
            vec![
                LayeredBlendOrderKey::new(1, 10),
                LayeredBlendOrderKey::new(2, 20),
                LayeredBlendOrderKey::new(2, 30),
            ]
        );
        let out = solver.solve();
        assert_eq!(out.active_layer_count, 3);
        assert_eq!(out.pose[0], base_pose[0]);
        assert_eq!(out.pose[1], base_pose[1]);
        for jt in &out.pose {
            assert!(jt.is_finite());
            assert!((jt.rotation.length() - 1.0).abs() <= 1e-5);
            assert!(jt.rotation.w >= 0.0);
        }

        if let Some(ref expected) = reference_output {
            assert_eq!(&out, expected);
        } else {
            reference_output = Some(out);
        }
    }
}

#[test]
fn wf2_anim_05_non_finite_weight_sanitization_and_cyclic_hierarchy_guardrails() {
    assert_eq!(
        BoneHierarchyTable::from_parents(vec![Some(1), Some(2), Some(0)]),
        Err(AdditiveBlendMaskError::CycleInBoneHierarchy { bone_index: 0 })
    );
    assert_eq!(
        BoneHierarchyTable::from_parents(vec![None, Some(1)]),
        Err(AdditiveBlendMaskError::SelfParentReference { bone_index: 1 })
    );
    assert_eq!(
        BoneHierarchyTable::from_parents(vec![None, Some(9)]),
        Err(AdditiveBlendMaskError::InvalidParentIndex {
            bone_index: 1,
            parent_index: 9,
            bone_count: 2,
        })
    );
    assert_eq!(
        BoneHierarchyTable::from_parents_and_ids(vec![None, Some(0)], vec![42, 42]),
        Err(AdditiveBlendMaskError::DuplicateBoneId {
            bone_id: 42,
            first_index: 0,
            duplicate_index: 1,
        })
    );

    for dirty in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -5.0] {
        assert_eq!(sanitize_weight_f32(dirty), 0.0);
        assert_eq!(weight_f32_to_bps(dirty), 0);
    }
    assert_eq!(weight_f32_to_bps(12.0), MAX_WEIGHT_BPS);
    assert!((weight_bps_to_f32(u16::MAX) - 1.0).abs() <= 1e-6);

    let dirty_mask =
        HierarchicalBoneMask::from_weights_f32(&[f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -1.0]);
    assert_eq!(dirty_mask.weights_bps(), &[0, 0, 0, 0]);

    let dirty_jt = JointTransform {
        translation: Vec3::new(f32::NAN, f32::INFINITY, -f32::INFINITY),
        rotation: Quat::from_xyzw(f32::NAN, 0.0, f32::INFINITY, 0.0),
        scale: Vec3::new(f32::NAN, 1.0, f32::NEG_INFINITY),
    };
    let clean_base = vec![JointTransform::IDENTITY; 4];
    let mut solver = LayeredPoseBlendSolver::new(clean_base.clone()).expect("solver");
    let dirty_layer = PoseBlendLayer::new_additive(1, 0, u16::MAX, vec![dirty_jt; 4], None)
        .with_weight_f32(f32::NAN)
        .with_mask(dirty_mask);
    solver
        .upsert_layer(dirty_layer)
        .expect("upsert dirty layer");
    let out = solver.solve();
    assert_eq!(out.active_layer_count, 0);
    assert_eq!(out.pose, clean_base);
    assert_eq!(out.pose_hash, blake3_layered_pose_hash(&clean_base));

    let q_pos = Quat::from_rotation_y(0.8);
    let q_neg = -q_pos;
    assert_eq!(
        canonicalize_hemisphere_quat(q_pos),
        canonicalize_hemisphere_quat(q_neg)
    );
    assert!(q_pos.dot(align_quat_hemisphere(q_pos, q_neg)) > 0.9999);
}

#[test]
fn wf2_anim_05_dual_run_blake3_determinism_and_pie_reset_snapshot_recovery() {
    let run_pipeline = || {
        let skeleton = build_humanoid_skeleton();
        let base_pose = skeleton.default_local_poses();
        let hierarchy = BoneHierarchyTable::from_skeleton(&skeleton).expect("hierarchy");

        let mut upper_builder = BoneMaskBuilder::new(hierarchy);
        upper_builder
            .set_subtree_weight_bps(2, 10_000)
            .expect("upper mask");
        let upper_mask = upper_builder.build();

        let mut solver = LayeredPoseBlendSolver::new(base_pose.clone()).expect("solver");
        let initial_state_hash = solver.blake3_state_hash();
        let initial_pose_hash = solver.last_pose_hash();

        let mut aim_pose = base_pose.clone();
        aim_pose[2].rotation = -Quat::from_rotation_y(0.5);
        aim_pose[4].translation += Vec3::new(0.3, 0.15, -0.05);

        let mut recoil_pose = base_pose.clone();
        recoil_pose[4].translation += Vec3::new(-0.1, 0.08, 0.0);
        recoil_pose[4].rotation = Quat::from_rotation_z(-0.25);

        solver
            .upsert_layer(
                PoseBlendLayer::new_override(1, 0, 7_500, aim_pose).with_mask(upper_mask.clone()),
            )
            .expect("upsert aim");
        solver
            .upsert_layer(
                PoseBlendLayer::new_additive(2, 5, 5_000, recoil_pose, None).with_mask(upper_mask),
            )
            .expect("upsert recoil");

        let solved = solver.solve();
        assert_ne!(solved.state_hash, initial_state_hash);
        assert_ne!(solved.pose_hash, initial_pose_hash);

        let snapshot = solver.capture_snapshot();
        let snap_bytes = snapshot.to_canonical_bytes();
        let snap_hash = snapshot.blake3_hash();
        assert_eq!(snapshot.version, LAYERED_BLEND_SNAPSHOT_VERSION);
        assert_eq!(snapshot.state_hash, solved.state_hash);

        solver.reset();
        assert_eq!(solver.layer_count(), 0);
        assert_eq!(solver.solve_count(), 0);
        assert_eq!(solver.last_pose_hash(), initial_pose_hash);
        assert_eq!(solver.blake3_state_hash(), initial_state_hash);

        let mut bad_version = snapshot.clone();
        bad_version.version = LAYERED_BLEND_SNAPSHOT_VERSION + 99;
        assert_eq!(
            solver.restore_snapshot(&bad_version),
            Err(AdditiveBlendMaskError::SnapshotVersionMismatch {
                expected: LAYERED_BLEND_SNAPSHOT_VERSION,
                actual: LAYERED_BLEND_SNAPSHOT_VERSION + 99,
            })
        );

        solver
            .restore_snapshot(&snapshot)
            .expect("restore snapshot");
        assert_eq!(solver.blake3_state_hash(), solved.state_hash);
        assert_eq!(solver.last_pose_hash(), solved.pose_hash);
        assert_eq!(solver.last_solved_pose(), solved.pose.as_slice());

        (solved.pose_hash, solved.state_hash, snap_hash, snap_bytes)
    };

    let (pose_a, state_a, snap_hash_a, snap_bytes_a) = run_pipeline();
    let (pose_b, state_b, snap_hash_b, snap_bytes_b) = run_pipeline();

    assert_eq!(pose_a, pose_b);
    assert_eq!(state_a, state_b);
    assert_eq!(snap_hash_a, snap_hash_b);
    assert_eq!(snap_bytes_a, snap_bytes_b);
}
