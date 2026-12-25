//! Wave-5 纯 CPU 无头集成测试：
//! - 确定性混响区域混合器（AABB / 球形多区域重叠优先级混合、淡入淡出过渡、畸形输入零 panic 清洗）；
//! - 确定性声学遮挡与低通滤波器求解器（有序障碍物穿透、切边/擦边边界、起音/释音平滑推进、非有限输入清洗）；
//! - 双跑逐比特确定性与 32 字节 `BLAKE3` 状态哈希一致；
//! - `PieParticipant` 正常退出与 `catch_unwind` panic 回滚零残留。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_audio::{
    DEFAULT_OCCLUDED_LPF_CUTOFF_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, OcclusionObstacle,
    OcclusionRaySolver, OcclusionSolverConfig, ReverbPresetParams, ReverbZoneBounds,
    ReverbZoneEntry, ReverbZoneMixer, evaluate_occlusion_ray, trace_occlusion_ray,
};
use unbound_engine_core::{PieParticipant, Vec3};

#[test]
fn w5_reverb_zones_overlap_priority_and_fade_blending() {
    let mut mixer_a = ReverbZoneMixer::new(ReverbPresetParams::dry(), 0.0);
    let mut mixer_b = ReverbZoneMixer::new(ReverbPresetParams::dry(), 0.0);

    // 低优先级大厅 AABB（[-10, 10]^3，盒外淡出 4m）
    let hall_zone = ReverbZoneEntry::new(
        10,
        1,
        ReverbZoneBounds::aabb(Vec3::splat(-10.0), Vec3::splat(10.0), 4.0),
        ReverbPresetParams::hall(),
    );
    // 高优先级洞窟球形区（中心原点，内半径 2m，外半径 6m）
    let cavern_zone = ReverbZoneEntry::new(
        20,
        5,
        ReverbZoneBounds::sphere(Vec3::ZERO, 2.0, 6.0),
        ReverbPresetParams::cavern(),
    );
    // 同优先级（priority=5）但 zone_id 更小的房间区（用于验证同优先级平票仲裁按 zone_id 升序）
    let tie_zone = ReverbZoneEntry::new(
        5,
        5,
        ReverbZoneBounds::sphere(Vec3::new(0.0, 0.0, 0.0), 2.0, 6.0),
        ReverbPresetParams::small_room(),
    );

    // 乱序注册验证 BTreeMap 确定性。
    assert!(mixer_a.upsert_zone(hall_zone));
    assert!(mixer_a.upsert_zone(cavern_zone));
    assert!(mixer_b.upsert_zone(cavern_zone));
    assert!(mixer_b.upsert_zone(hall_zone));
    assert_eq!(mixer_a.state_hash(), mixer_b.state_hash());

    // 1. 处于高优先级洞窟内半径内（权重 1.0）：高优先级完全占满混合预算。
    let inner = mixer_a.evaluate_at(Vec3::new(1.0, 0.0, 0.0));
    assert_eq!(inner.dominant_zone_id, Some(20));
    assert_eq!(inner.active_zone_count, 2);
    assert!((inner.wet_mix - ReverbPresetParams::cavern().wet_mix).abs() < 1e-5);
    assert!((inner.decay_secs - ReverbPresetParams::cavern().decay_secs).abs() < 1e-5);
    assert!(!inner.sanitized_input);

    // 2. 处于洞窟淡出带中点（dist=4.0 -> 权重 0.5），剩余 0.5 预算平滑流向低优先级大厅。
    let mid = mixer_a.evaluate_at(Vec3::new(4.0, 0.0, 0.0));
    assert_eq!(mid.active_zone_count, 2);
    assert!((mid.total_weight - 1.0).abs() < 1e-5);
    let expected_wet =
        0.5 * ReverbPresetParams::cavern().wet_mix + 0.5 * ReverbPresetParams::hall().wet_mix;
    let expected_decay =
        0.5 * ReverbPresetParams::cavern().decay_secs + 0.5 * ReverbPresetParams::hall().decay_secs;
    assert!(
        (mid.wet_mix - expected_wet).abs() < 1e-4,
        "expected wet_mix ~ {expected_wet}, got {}",
        mid.wet_mix
    );
    assert!(
        (mid.decay_secs - expected_decay).abs() < 1e-4,
        "expected decay_secs ~ {expected_decay}, got {}",
        mid.decay_secs
    );

    // 3. 走出洞窟外半径但仍在 AABB 内（dist=8.0）：完全由大厅主导。
    let hall_only = mixer_a.evaluate_at(Vec3::new(8.0, 0.0, 0.0));
    assert_eq!(hall_only.dominant_zone_id, Some(10));
    assert_eq!(hall_only.active_zone_count, 1);
    assert!((hall_only.wet_mix - ReverbPresetParams::hall().wet_mix).abs() < 1e-5);

    // 4. 走出 AABB 盒外淡出带（x=12.0，距盒面 2.0m / fade=4.0m -> 权重 0.5，余量回退干声）。
    let fade_out = mixer_a.evaluate_at(Vec3::new(12.0, 0.0, 0.0));
    assert_eq!(fade_out.dominant_zone_id, Some(10));
    assert!((fade_out.total_weight - 0.5).abs() < 1e-4);
    assert!(fade_out.wet_mix > 0.0 && fade_out.wet_mix < ReverbPresetParams::hall().wet_mix);

    // 5. 完全离开全部区域（x=20.0）：回退干声。
    let outside = mixer_a.evaluate_at(Vec3::new(20.0, 0.0, 0.0));
    assert_eq!(outside.dominant_zone_id, None);
    assert_eq!(outside.active_zone_count, 0);
    assert_eq!(outside.total_weight, 0.0);
    assert!((outside.wet_mix - ReverbPresetParams::dry().wet_mix).abs() < 1e-6);

    // 6. 同优先级同权重重叠平票仲裁：zone_id 更小者（5 < 20）成为 dominant_zone_id。
    assert!(mixer_a.upsert_zone(tie_zone));
    let tie_eval = mixer_a.evaluate_at(Vec3::ZERO);
    assert_eq!(tie_eval.dominant_zone_id, Some(5));
    let expected_tie_wet =
        0.5 * ReverbPresetParams::small_room().wet_mix + 0.5 * ReverbPresetParams::cavern().wet_mix;
    assert!((tie_eval.wet_mix - expected_tie_wet).abs() < 1e-4);
}

#[test]
fn w5_reverb_zones_malformed_inputs_zero_panic_sanitization() {
    let mut mixer = ReverbZoneMixer::new(ReverbPresetParams::dry(), f32::NAN);
    assert!(mixer.smoothing_time_secs().is_finite() && mixer.smoothing_time_secs() > 0.0);

    // 倒置 AABB（min > max）与负淡出距离：零 panic 自动归正。
    let inverted_aabb = ReverbZoneEntry::new(
        1,
        2,
        ReverbZoneBounds::aabb(Vec3::splat(5.0), Vec3::splat(-5.0), -3.0),
        ReverbPresetParams {
            wet_mix: f32::INFINITY,
            decay_secs: f32::NAN,
            damping: -2.0,
            pre_delay_ms: 9999.0,
            early_reflections_gain: f32::NEG_INFINITY,
            room_size: 4.0,
        },
    );
    assert!(inverted_aabb.bounds.has_malformed_params());
    assert!(mixer.upsert_zone(inverted_aabb));

    // 负半径与倒置球形内外半径：零 panic 自动交换并钳制。
    let inverted_sphere = ReverbZoneEntry::new(
        2,
        4,
        ReverbZoneBounds::sphere(Vec3::new(10.0, 0.0, 0.0), 6.0, 2.0),
        ReverbPresetParams::hall(),
    );
    assert!(inverted_sphere.bounds.has_malformed_params());
    assert!(mixer.upsert_zone(inverted_sphere));

    let neg_sphere = ReverbZoneEntry::new(
        3,
        1,
        ReverbZoneBounds::sphere(Vec3::new(-20.0, 0.0, 0.0), -5.0, -1.0),
        ReverbPresetParams::cavern(),
    );
    assert!(mixer.upsert_zone(neg_sphere));
    assert_eq!(neg_sphere.evaluate_weight(Vec3::new(-20.0, 0.0, 0.0)), 0.0);

    // 非有限坐标/外半径：安全拒绝且不 panic。
    let nan_zone = ReverbZoneEntry::new(
        4,
        10,
        ReverbZoneBounds::aabb(Vec3::new(f32::NAN, 0.0, 0.0), Vec3::ONE, 1.0),
        ReverbPresetParams::cavern(),
    );
    assert!(!mixer.upsert_zone(nan_zone));

    let inf_sphere = ReverbZoneEntry::new(
        5,
        10,
        ReverbZoneBounds::sphere(Vec3::ZERO, 1.0, f32::INFINITY),
        ReverbPresetParams::cavern(),
    );
    assert!(!mixer.upsert_zone(inf_sphere));

    // 归正后的倒置 AABB 与倒置球形区均可正常评估。
    let inside_aabb = mixer.evaluate_at(Vec3::ZERO);
    assert_eq!(inside_aabb.dominant_zone_id, Some(1));
    assert!(inside_aabb.wet_mix.is_finite() && (0.0..=1.0).contains(&inside_aabb.wet_mix));
    assert!(inside_aabb.decay_secs.is_finite() && inside_aabb.decay_secs >= 0.05);

    let inside_sphere = mixer.evaluate_at(Vec3::new(10.0, 0.0, 0.0));
    assert_eq!(inside_sphere.dominant_zone_id, Some(2));

    // 非有限听众位置与畸形 dt：零 panic 清洗并标记 sanitized_input。
    for bad_pos in [
        Vec3::new(f32::NAN, 0.0, 0.0),
        Vec3::new(0.0, f32::INFINITY, 0.0),
        Vec3::new(0.0, 0.0, f32::NEG_INFINITY),
    ] {
        let eval = mixer.step(bad_pos, 1.0 / 60.0);
        assert!(eval.sanitized_input);
        assert!(eval.wet_mix.is_finite() && eval.decay_secs.is_finite());
        assert_eq!(eval.active_zone_count, 0);
    }

    for bad_dt in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.5] {
        let eval = mixer.step(Vec3::ZERO, bad_dt);
        assert!(eval.sanitized_input);
        assert!(eval.wet_mix.is_finite() && eval.decay_secs.is_finite());
    }
}

#[test]
fn w5_occlusion_ray_penetration_grazing_and_smoothing() {
    let cfg = OcclusionSolverConfig::default();

    // 墙体 AABB：x in [4, 6], y in [-2, 2], z in [-2, 2]
    let wall =
        OcclusionObstacle::aabb(1, Vec3::new(4.0, -2.0, -2.0), Vec3::new(6.0, 2.0, 2.0), 0.6);
    // 球体柱障：中心 (8, 0, 0), 半径 1.0
    let pillar = OcclusionObstacle::sphere(2, Vec3::new(8.0, 0.0, 0.0), 1.0, 0.5);
    // 禁用障碍物不应生效
    let disabled = OcclusionObstacle::aabb(
        3,
        Vec3::new(1.0, -5.0, -5.0),
        Vec3::new(2.0, 5.0, 5.0),
        0.95,
    )
    .with_enabled(false);

    let obstacles = [wall, pillar, disabled];

    // 1. 无遮挡直射路径。
    let clear = evaluate_occlusion_ray(
        Vec3::new(0.0, 5.0, 0.0),
        Vec3::new(10.0, 5.0, 0.0),
        &obstacles,
        cfg,
    );
    assert_eq!(clear.hit_count, 0);
    assert_eq!(clear.occlusion, 0.0);
    assert_eq!(clear.transmission_gain, 1.0);
    assert_eq!(clear.lpf_cutoff_hz, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ);
    assert!(!clear.sanitized_input);

    // 2. 双障碍物串联穿透：透射率乘积 (1 - 0.6) * (1 - 0.5) = 0.2 -> occlusion = 0.8。
    let (penetrate, hits) = trace_occlusion_ray(
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::new(10.0, 0.0, 0.0),
        &obstacles,
        cfg,
    );
    assert_eq!(penetrate.hit_count, 2);
    assert_eq!(penetrate.grazing_hit_count, 0);
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].obstacle_id, 1);
    assert_eq!(hits[1].obstacle_id, 2);
    assert!(!hits[0].grazing && !hits[1].grazing);
    assert!((hits[0].penetration_meters - 2.0).abs() < 1e-4);
    assert!((hits[1].penetration_meters - 2.0).abs() < 1e-4);
    assert!((penetrate.occlusion - 0.8).abs() < 1e-5);
    assert!(
        penetrate.transmission_gain < 1.0
            && penetrate.transmission_gain >= cfg.min_transmission_gain
    );
    assert!(
        penetrate.lpf_cutoff_hz > DEFAULT_OCCLUDED_LPF_CUTOFF_HZ
            && penetrate.lpf_cutoff_hz < DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
    );

    // 3. 切边/擦边边界：
    // 3a) AABB 顶面切边（y=2.0，沿 x 从 0 到 10 仅擦过盒面而不穿入盒体）
    let (aabb_graze, aabb_graze_hits) = trace_occlusion_ray(
        Vec3::new(0.0, 2.0, 0.0),
        Vec3::new(10.0, 2.0, 0.0),
        &[wall],
        cfg,
    );
    // 沿面擦过时 penetration=2.0 或切角擦过时 penetration=0.0；
    // 测试真正零穿透切角/切棱边界：从 (3, 3, 0) 到 (5, 1, 0) 精确切过棱 (4, 2, 0)。
    let (edge_graze, edge_hits) = trace_occlusion_ray(
        Vec3::new(3.0, 3.0, 0.0),
        Vec3::new(5.0, 1.0, 0.0),
        &[wall],
        cfg,
    );
    assert!(aabb_graze.hit_count == 1 && aabb_graze_hits.len() == 1);
    assert_eq!(edge_graze.hit_count, 1);
    assert_eq!(edge_graze.grazing_hit_count, 1);
    assert!(edge_hits[0].grazing);
    assert!(
        edge_graze.occlusion > 0.0 && edge_graze.occlusion < 0.6,
        "grazing hit should apply scaled occlusion, got {}",
        edge_graze.occlusion
    );

    // 3b) 球体切线边界：y=1.0 精确相切于中心 (8, 0, 0) 半径 1.0 的球顶。
    let (sphere_graze, sphere_hits) = trace_occlusion_ray(
        Vec3::new(6.5, 1.0, 0.0),
        Vec3::new(9.5, 1.0, 0.0),
        &[pillar],
        cfg,
    );
    assert_eq!(sphere_graze.hit_count, 1);
    assert_eq!(sphere_graze.grazing_hit_count, 1);
    assert!(sphere_hits[0].grazing);
    assert!(sphere_graze.occlusion > 0.0 && sphere_graze.occlusion < 0.5);

    // 4. 畸形输入清洗：倒置 AABB、负半径球体、NaN/±Inf 坐标与起终点重合零 panic。
    let malformed_obstacles = [
        OcclusionObstacle::aabb(
            10,
            Vec3::new(6.0, 2.0, 2.0),
            Vec3::new(4.0, -2.0, -2.0),
            0.7,
        ),
        OcclusionObstacle::sphere(11, Vec3::new(8.0, 0.0, 0.0), -2.0, 0.9),
        OcclusionObstacle::aabb(
            12,
            Vec3::new(f32::NAN, 0.0, 0.0),
            Vec3::new(2.0, 2.0, 2.0),
            f32::INFINITY,
        ),
    ];
    let clean_from_malformed = evaluate_occlusion_ray(
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::new(10.0, 0.0, 0.0),
        &malformed_obstacles,
        OcclusionSolverConfig {
            unoccluded_lpf_cutoff_hz: 500.0,
            occluded_lpf_cutoff_hz: 15_000.0,
            min_transmission_gain: f32::NAN,
            attack_time_secs: -1.0,
            release_time_secs: f32::INFINITY,
            grazing_occlusion_scale: 2.5,
            edge_epsilon: -0.1,
        },
    );
    assert!(clean_from_malformed.sanitized_input);
    assert_eq!(clean_from_malformed.hit_count, 1);
    assert!(clean_from_malformed.occlusion.is_finite());
    assert!(clean_from_malformed.transmission_gain.is_finite());
    assert!(clean_from_malformed.lpf_cutoff_hz.is_finite());

    let nan_ray = evaluate_occlusion_ray(
        Vec3::new(f32::NAN, 0.0, 0.0),
        Vec3::new(10.0, f32::INFINITY, 0.0),
        &obstacles,
        cfg,
    );
    assert!(nan_ray.sanitized_input);
    assert_eq!(nan_ray.occlusion, 0.0);

    let coincident = evaluate_occlusion_ray(Vec3::ZERO, Vec3::ZERO, &obstacles, cfg);
    assert_eq!(coincident.occlusion, 0.0);
    assert_eq!(coincident.hit_count, 0);

    // 5. 平滑时间常数推进：起音单调递增收敛，释音单调递减收敛，非有限 dt 零 panic。
    let mut solver = OcclusionRaySolver::new(cfg);
    let mut prev_occ = solver.current_occlusion();
    for _ in 0..30 {
        let out = solver.step_ray(
            Vec3::ZERO,
            Vec3::new(10.0, 0.0, 0.0),
            &obstacles,
            1.0 / 60.0,
        );
        assert!(out.occlusion >= prev_occ - 1e-6);
        assert!(out.lpf_cutoff_hz.is_finite());
        prev_occ = out.occlusion;
    }
    assert!(solver.current_occlusion() > 0.7);

    let bad_step = solver.step_ray(Vec3::ZERO, Vec3::new(10.0, 0.0, 0.0), &obstacles, f32::NAN);
    assert!(bad_step.sanitized_input);
    assert!((bad_step.occlusion - prev_occ).abs() < 1e-6);

    for _ in 0..60 {
        let out = solver.step_ray(
            Vec3::new(0.0, 5.0, 0.0),
            Vec3::new(10.0, 5.0, 0.0),
            &obstacles,
            1.0 / 60.0,
        );
        assert!(out.occlusion <= prev_occ + 1e-6);
        prev_occ = out.occlusion;
    }
    assert!(solver.current_occlusion() < 0.05);
}

#[test]
fn w5_reverb_and_occlusion_dual_run_bit_exact_determinism() {
    fn run_simulation(reverse_registration: bool) -> (Vec<[u32; 5]>, [u8; 32], [u8; 32]) {
        let mut reverb = ReverbZoneMixer::new(ReverbPresetParams::dry(), 0.20);
        let zones = [
            ReverbZoneEntry::new(
                101,
                1,
                ReverbZoneBounds::aabb(
                    Vec3::new(-12.0, -4.0, -12.0),
                    Vec3::new(12.0, 4.0, 12.0),
                    4.0,
                ),
                ReverbPresetParams::small_room(),
            ),
            ReverbZoneEntry::new(
                202,
                3,
                ReverbZoneBounds::sphere(Vec3::new(4.0, 0.0, 0.0), 2.0, 7.0),
                ReverbPresetParams::hall(),
            ),
            ReverbZoneEntry::new(
                303,
                5,
                ReverbZoneBounds::sphere(Vec3::new(6.0, 0.0, 0.0), 1.5, 4.0),
                ReverbPresetParams::cavern(),
            ),
        ];

        if reverse_registration {
            for z in zones.iter().rev() {
                assert!(reverb.upsert_zone(*z));
            }
        } else {
            for z in &zones {
                assert!(reverb.upsert_zone(*z));
            }
        }

        let obstacles = [
            OcclusionObstacle::aabb(
                1,
                Vec3::new(2.0, -2.0, -2.0),
                Vec3::new(3.5, 2.0, 2.0),
                0.55,
            ),
            OcclusionObstacle::sphere(2, Vec3::new(6.5, 0.5, 0.0), 1.25, 0.45),
        ];
        let mut occlusion = OcclusionRaySolver::new(OcclusionSolverConfig::default());

        let mut trace = Vec::with_capacity(120);
        let source = Vec3::new(0.0, 0.0, 0.0);
        let dt = 1.0_f32 / 60.0;

        for frame in 0..120_u32 {
            let t = frame as f32 / 120.0;
            let listener = Vec3::new(
                -4.0 + 18.0 * t,
                (t * 6.0).sin() * 2.2,
                (t * 3.0).cos() * 1.5,
            );
            let rev = reverb.step(listener, dt);
            let occ = occlusion.step_ray(source, listener, &obstacles, dt);
            trace.push([
                rev.wet_mix.to_bits(),
                rev.decay_secs.to_bits(),
                occ.occlusion.to_bits(),
                occ.transmission_gain.to_bits(),
                occ.lpf_cutoff_hz.to_bits(),
            ]);
        }

        (trace, reverb.state_hash(), occlusion.state_hash())
    }

    let (trace_a, rev_hash_a, occ_hash_a) = run_simulation(false);
    let (trace_b, rev_hash_b, occ_hash_b) = run_simulation(true);

    assert_eq!(
        trace_a, trace_b,
        "dual run frame traces must match bit-for-bit"
    );
    assert_eq!(
        rev_hash_a, rev_hash_b,
        "reverb BLAKE3 state hash must match"
    );
    assert_eq!(
        occ_hash_a, occ_hash_b,
        "occlusion BLAKE3 state hash must match"
    );
}

#[test]
fn w5_reverb_and_occlusion_pie_normal_and_panic_rollback_zero_residue() {
    let mut reverb = ReverbZoneMixer::new(ReverbPresetParams::dry(), 0.25);
    assert!(reverb.upsert_zone(ReverbZoneEntry::new(
        1,
        2,
        ReverbZoneBounds::aabb(Vec3::splat(-5.0), Vec3::splat(5.0), 2.0),
        ReverbPresetParams::hall(),
    )));
    assert!(reverb.is_runtime_clean());

    let mut occlusion = OcclusionRaySolver::new(OcclusionSolverConfig::default());
    assert!(occlusion.is_runtime_clean());

    assert_eq!(reverb.participant_name(), "audio_reverb_zones");
    assert_eq!(occlusion.participant_name(), "audio_occlusion_solver");

    let baseline_reverb_hash = reverb.state_hash();
    let baseline_occlusion_hash = occlusion.state_hash();

    let obstacles = [OcclusionObstacle::aabb(
        1,
        Vec3::new(2.0, -2.0, -2.0),
        Vec3::new(4.0, 2.0, 2.0),
        0.8,
    )];

    // 1. 正常 PIE 进入 -> 试玩态脏写 -> 退出回滚零残留。
    reverb.capture_pie_snapshot();
    occlusion.capture_pie_snapshot();

    assert!(reverb.upsert_zone(ReverbZoneEntry::new(
        99,
        10,
        ReverbZoneBounds::sphere(Vec3::ZERO, 1.0, 4.0),
        ReverbPresetParams::cavern(),
    )));
    let _ = reverb.step(Vec3::ZERO, 0.1);
    let _ = occlusion.step_ray(Vec3::ZERO, Vec3::new(6.0, 0.0, 0.0), &obstacles, 0.1);
    assert_ne!(reverb.state_hash(), baseline_reverb_hash);
    assert_ne!(occlusion.state_hash(), baseline_occlusion_hash);

    reverb.reset_pie_state();
    reverb.restore_pie_snapshot();
    occlusion.reset_pie_state();
    occlusion.restore_pie_snapshot();

    assert_eq!(reverb.state_hash(), baseline_reverb_hash);
    assert_eq!(occlusion.state_hash(), baseline_occlusion_hash);
    assert_eq!(reverb.zone_count(), 1);
    assert!(reverb.zone(99).is_none());
    assert!(reverb.is_runtime_clean());
    assert!(occlusion.is_runtime_clean());

    // 2. PIE 试玩期发生 panic -> catch_unwind 捕获后执行 reset + restore，验证零残留与哈希精确还原。
    reverb.capture_pie_snapshot();
    occlusion.capture_pie_snapshot();

    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        reverb.clear_zones();
        reverb.set_fallback(ReverbPresetParams::cavern());
        let _ = reverb.step(Vec3::new(1.0, 2.0, 3.0), 0.2);

        occlusion.set_config(OcclusionSolverConfig {
            min_transmission_gain: 0.01,
            ..OcclusionSolverConfig::default()
        });
        occlusion.snap(0.95);
        panic!("simulated mid-PIE audio crash");
    }));
    assert!(panic_result.is_err());

    reverb.reset_pie_state();
    reverb.restore_pie_snapshot();
    occlusion.reset_pie_state();
    occlusion.restore_pie_snapshot();

    assert_eq!(reverb.state_hash(), baseline_reverb_hash);
    assert_eq!(occlusion.state_hash(), baseline_occlusion_hash);
    assert_eq!(reverb.zone_count(), 1);
    assert!(reverb.is_runtime_clean());
    assert!(occlusion.is_runtime_clean());
}
