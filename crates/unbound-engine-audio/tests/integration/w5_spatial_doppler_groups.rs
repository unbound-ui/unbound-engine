//! Wave-5 纯 CPU 无头集成测试：
//! - 3D 空间衰减曲线（线性 / 反距离 / 反比钳制 / 指数 / 对数）边界、单调性与畸形参数零 panic 清洗；
//! - 多普勒频移（Doppler Pitch Shift）常规逼近/远离、超音速/反向奇异点钳制、畸形参数清洗与双跑逐比特一致；
//! - 优先级语音组并发上限、按优先级与确定性 ID 抢占、固定刻冷却防抖、乱序注册双跑逐比特确定性；
//! - `PieParticipant` 进入与退出后零残留清理与 32 字节状态哈希精确还原。

use unbound_engine_audio::{
    AttenuationCurve, AudioBus, AudioCommand, AudioCommandEvent, AudioListenerState,
    AudioPlayRequest, AudioRejectionReason, AudioService, AudioServiceConfig,
    DEFAULT_MAX_DOPPLER_PITCH, DEFAULT_MIN_DOPPLER_PITCH, DEFAULT_SPEED_OF_SOUND_MPS,
    DopplerConfig, Envelope, PriorityGroupAllocation, PriorityGroupPolicy, SfxPatch, SfxVoiceSpec,
    SpatialAudioParams, VoicePriorityGroupController, Waveform, compute_doppler_pitch,
    sanitize_attenuation_rolloff,
};
use unbound_engine_core::{PieParticipant, Vec3};

fn test_patch(name: &'static str, duration_secs: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 440.0,
            end_freq_hz: 520.0,
            delay_secs: 0.0,
            duration_secs,
            gain: 0.65,
            envelope: Envelope::percussive(0.005, 0.03),
        }],
    }
}

#[test]
fn w5_spatial_attenuation_curves_monotonicity_and_malformed_sanitization() {
    let curves = [
        AttenuationCurve::Linear,
        AttenuationCurve::InverseDistance,
        AttenuationCurve::InverseClamped,
        AttenuationCurve::Exponential,
        AttenuationCurve::LogarithmicCutoff,
    ];

    for curve in curves {
        // 近场 <= min_distance 恒为 1.0，远场 >= max_distance 恒为 0.0。
        for near_d in [-5.0_f32, 0.0, 1.0, 2.0] {
            let g = curve.compute_gain(near_d, 2.0, 30.0);
            assert!(
                (g - 1.0).abs() < 1e-6,
                "curve {curve:?} near distance {near_d} should clamp to 1.0, got {g}"
            );
        }
        for far_d in [30.0_f32, 30.01, 120.0] {
            assert_eq!(
                curve.compute_gain(far_d, 2.0, 30.0),
                0.0,
                "curve {curve:?} far distance {far_d} must be 0.0"
            );
        }

        // 全程单调非增且末尾 10% 平滑归零。
        let mut prev = 1.0_f32;
        for step in 4..=60 {
            let d = step as f32 * 0.5;
            let g = curve.compute_gain(d, 2.0, 30.0);
            assert!(g.is_finite() && (0.0..=1.0).contains(&g));
            assert!(
                g <= prev + 1e-6,
                "curve {curve:?} must be monotonically non-increasing at d={d}: prev={prev}, g={g}"
            );
            prev = g;
        }
        let tail = curve.compute_gain(29.8, 2.0, 30.0);
        assert!(tail.is_finite() && tail > 0.0 && tail < 0.2);

        // 畸形 NaN / ±Inf / 负参考或最大距离 / 倒置区间 / 畸形滚降系数：零 panic 清洗。
        let malformed_cases = [
            (f32::NAN, 2.0, 30.0, 1.0),
            (f32::INFINITY, 2.0, 30.0, 1.0),
            (f32::NEG_INFINITY, 2.0, 30.0, 1.0),
            (5.0, f32::NAN, 30.0, 1.0),
            (5.0, f32::INFINITY, 30.0, 1.0),
            (5.0, 2.0, f32::NAN, 1.0),
            (5.0, 2.0, f32::INFINITY, 1.0),
            (5.0, 2.0, f32::NEG_INFINITY, 1.0),
            (5.0, 2.0, 0.0, 1.0),
            (5.0, 2.0, -10.0, 1.0),
            (5.0, -3.0, 30.0, f32::NAN),
            (5.0, 20.0, 10.0, -2.5),
            (10.0, 20.0, 10.0, f32::INFINITY),
        ];
        for (d, min_d, max_d, rolloff) in malformed_cases {
            let g = curve.compute_gain_with_rolloff(d, min_d, max_d, rolloff);
            assert!(
                g.is_finite() && (0.0..=1.0).contains(&g),
                "curve {curve:?} malformed case ({d}, {min_d}, {max_d}, {rolloff}) produced {g}"
            );
        }
    }

    // 反比钳制与指数曲线在更高 rolloff 下衰减更陡峭。
    let inv_gentle =
        AttenuationCurve::InverseClamped.compute_gain_with_rolloff(10.0, 2.0, 30.0, 0.5);
    let inv_steep =
        AttenuationCurve::InverseClamped.compute_gain_with_rolloff(10.0, 2.0, 30.0, 3.0);
    assert!(inv_gentle > inv_steep);

    let exp_gentle = AttenuationCurve::Exponential.compute_gain_with_rolloff(10.0, 2.0, 30.0, 0.5);
    let exp_steep = AttenuationCurve::Exponential.compute_gain_with_rolloff(10.0, 2.0, 30.0, 2.5);
    assert!(exp_gentle > exp_steep);

    assert!((sanitize_attenuation_rolloff(f32::NAN) - 1.0).abs() < 1e-6);
    assert!((sanitize_attenuation_rolloff(-3.0) - 1.0).abs() < 1e-6);
    assert!((sanitize_attenuation_rolloff(100.0) - 16.0).abs() < 1e-6);

    // 畸形 SpatialAudioParams（NaN 坐标 / 负最大距离）零 panic 剔除。
    let bad_pos = SpatialAudioParams::new(
        Vec3::new(f32::NAN, 0.0, 0.0),
        1.0,
        20.0,
        AttenuationCurve::Exponential,
    );
    assert!(bad_pos.has_malformed_params());
    assert!(bad_pos.evaluate_gain(Vec3::ZERO).is_none());

    let neg_max = SpatialAudioParams::new(
        Vec3::new(5.0, 0.0, 0.0),
        1.0,
        -20.0,
        AttenuationCurve::InverseClamped,
    );
    assert!(neg_max.has_malformed_params());
    assert!(neg_max.evaluate_gain(Vec3::ZERO).is_none());
}

#[test]
fn w5_doppler_pitch_shift_singularities_sanitization_and_bit_exact_determinism() {
    let cfg = DopplerConfig::default();
    let listener_pos = Vec3::ZERO;
    let source_pos = Vec3::new(20.0, 0.0, 0.0);

    // 1. 常规逼近（音调升高 > 1.0）与远离（音调降低 < 1.0）。
    let approaching = compute_doppler_pitch(
        source_pos,
        Vec3::new(-34.3, 0.0, 0.0),
        listener_pos,
        Vec3::ZERO,
        cfg,
    );
    assert!(approaching.pitch_scale > 1.05 && approaching.pitch_scale < 1.2);
    assert!(!approaching.singularity_clamped);
    assert!(!approaching.sanitized);

    let receding = compute_doppler_pitch(
        source_pos,
        Vec3::new(34.3, 0.0, 0.0),
        listener_pos,
        Vec3::ZERO,
        cfg,
    );
    assert!(receding.pitch_scale > 0.85 && receding.pitch_scale < 0.95);
    assert!(!receding.singularity_clamped);
    assert!(!receding.sanitized);

    let listener_approaching = compute_doppler_pitch(
        source_pos,
        Vec3::ZERO,
        listener_pos,
        Vec3::new(34.3, 0.0, 0.0),
        cfg,
    );
    assert!((listener_approaching.pitch_scale - 1.1).abs() < 1e-4);

    // 2. 声源超音速逼近（分母 <= 0 奇异点）-> 严格钳制至 max_pitch。
    let supersonic_approach = compute_doppler_pitch(
        source_pos,
        Vec3::new(-500.0, 0.0, 0.0),
        listener_pos,
        Vec3::ZERO,
        cfg,
    );
    assert_eq!(supersonic_approach.pitch_scale, DEFAULT_MAX_DOPPLER_PITCH);
    assert!(supersonic_approach.singularity_clamped);

    // 恰好等于声速（精确除零奇异点）-> 同样零 panic 钳制至 max_pitch。
    let exact_mach1 = compute_doppler_pitch(
        source_pos,
        Vec3::new(-DEFAULT_SPEED_OF_SOUND_MPS, 0.0, 0.0),
        listener_pos,
        Vec3::ZERO,
        cfg,
    );
    assert_eq!(exact_mach1.pitch_scale, DEFAULT_MAX_DOPPLER_PITCH);
    assert!(exact_mach1.singularity_clamped);

    // 3. 听者超音速远离（分子 <= 0 反向奇异点）-> 严格钳制至 min_pitch。
    let supersonic_recede = compute_doppler_pitch(
        source_pos,
        Vec3::ZERO,
        listener_pos,
        Vec3::new(-500.0, 0.0, 0.0),
        cfg,
    );
    assert_eq!(supersonic_recede.pitch_scale, DEFAULT_MIN_DOPPLER_PITCH);
    assert!(supersonic_recede.singularity_clamped);

    // 4. 双方同时超音速奇异点与畸形 NaN/±Inf/负声速配置：零 panic 清洗。
    let both_supersonic = compute_doppler_pitch(
        source_pos,
        Vec3::new(-600.0, 0.0, 0.0),
        listener_pos,
        Vec3::new(-500.0, 0.0, 0.0),
        cfg,
    );
    assert!(both_supersonic.pitch_scale.is_finite());
    assert!((cfg.min_pitch..=cfg.max_pitch).contains(&both_supersonic.pitch_scale));
    assert!(both_supersonic.singularity_clamped);

    let malformed_cfg = DopplerConfig {
        enabled: true,
        speed_of_sound_mps: -10.0,
        doppler_factor: f32::NAN,
        min_pitch: 5.0,
        max_pitch: -1.0,
    };
    let bad_inputs = compute_doppler_pitch(
        Vec3::new(10.0, 0.0, 0.0),
        Vec3::new(f32::NAN, f32::INFINITY, 0.0),
        Vec3::ZERO,
        Vec3::new(0.0, f32::NEG_INFINITY, 0.0),
        malformed_cfg,
    );
    assert!(bad_inputs.pitch_scale.is_finite());
    assert!((0.125..=8.0).contains(&bad_inputs.pitch_scale));
    assert!(bad_inputs.sanitized);

    let nan_pos = compute_doppler_pitch(
        Vec3::new(f32::INFINITY, 0.0, 0.0),
        Vec3::new(-50.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        cfg,
    );
    assert_eq!(nan_pos.pitch_scale, 1.0);
    assert!(nan_pos.sanitized);

    // 5. AudioService 集成双跑逐比特一致验证（关闭音高抖动以直接断言多普勒频移逐比特一致）。
    fn run_doppler_service_pass() -> Vec<u32> {
        let mut service = AudioService::new(AudioServiceConfig::headless().with_rng_seed(99));
        service.set_listener(AudioListenerState {
            position: Vec3::ZERO,
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        });
        let velocities = [
            Vec3::new(-40.0, 0.0, 0.0),
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(40.0, 0.0, 0.0),
            Vec3::new(-600.0, 0.0, 0.0),
            Vec3::new(f32::NAN, 0.0, 0.0),
        ];
        let mut pitch_bits = Vec::new();
        for (idx, vel) in velocities.into_iter().enumerate() {
            let tick = (idx as u64 + 1) * 10;
            let req = AudioPlayRequest::procedural(
                format!("jet_{idx}"),
                AudioBus::WorldSfx,
                test_patch("jet", 0.2),
            )
            .with_pitch_jitter(false)
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(15.0, 0.0, 0.0),
                2.0,
                100.0,
                AttenuationCurve::InverseClamped,
            ))
            .with_source_velocity(vel);
            let handle = service
                .play(req, tick)
                .expect("doppler playback should succeed")
                .handle()
                .expect("in-range doppler source should play");
            pitch_bits.push(handle.effective_pitch.to_bits());
        }
        pitch_bits
    }

    let run_a = run_doppler_service_pass();
    let run_b = run_doppler_service_pass();
    assert_eq!(run_a, run_b, "doppler service dual-run must be bit-exact");
    assert!(f32::from_bits(run_a[0]) > 1.0);
    assert!((f32::from_bits(run_a[1]) - 1.0).abs() < 1e-6);
    assert!(f32::from_bits(run_a[2]) < 1.0);
    assert_eq!(f32::from_bits(run_a[3]), DEFAULT_MAX_DOPPLER_PITCH);
    assert!((f32::from_bits(run_a[4]) - 1.0).abs() < 1e-6);
}

#[test]
fn w5_priority_group_preemption_cooldown_and_out_of_order_registration_determinism() {
    // 1. 独立控制器：并发上限、按 (priority, started_tick, voice_id) 确定性淘汰与冷却防抖。
    let mut ctrl = VoicePriorityGroupController::new();
    assert!(!ctrl.register_group(PriorityGroupPolicy::new("   ", 2, 0, 0)));
    assert!(ctrl.register_group(PriorityGroupPolicy::new("weapons", 2, 3, 10)));

    // tick 10: 分配 voice 1 (prio 10) 成功；tick 12 (< 10+3) 命中冷却拒绝。
    assert_eq!(
        ctrl.try_allocate(1, "weapons", Some(10), 10, Some(50)),
        Some(PriorityGroupAllocation::Granted {
            evicted_voice_id: None,
            fade_out_ms: 15,
        })
    );
    assert_eq!(
        ctrl.try_allocate(2, "weapons", Some(20), 12, Some(50)),
        Some(PriorityGroupAllocation::RejectedCooldown { remaining_ticks: 1 })
    );

    // tick 13 (== 10+3): 冷却解除，分配 voice 2 (prio 20) 占满组容量 (2/2)。
    assert_eq!(
        ctrl.try_allocate(2, "weapons", Some(20), 13, Some(50)),
        Some(PriorityGroupAllocation::Granted {
            evicted_voice_id: None,
            fade_out_ms: 15,
        })
    );
    assert_eq!(ctrl.active_voices_in_group("weapons"), 2);

    // tick 16: 组已满，更低优先级 (prio 5 < 最低活跃 10) 必须被拒绝且不淘汰任何活跃声部。
    assert_eq!(
        ctrl.try_allocate(3, "weapons", Some(5), 16, Some(50)),
        Some(PriorityGroupAllocation::RejectedPriority {
            lowest_active_priority: 10,
        })
    );
    assert_eq!(ctrl.active_voices_in_group("weapons"), 2);

    // tick 16: 更高优先级 (prio 15 >= 10) 应确定性淘汰最低优先级 voice 1。
    assert_eq!(
        ctrl.try_allocate(4, "weapons", Some(15), 16, Some(50)),
        Some(PriorityGroupAllocation::Granted {
            evicted_voice_id: Some(1),
            fade_out_ms: 15,
        })
    );
    assert_eq!(ctrl.active_voices_in_group("weapons"), 2);
    let ordered_ids: Vec<u64> = ctrl
        .ordered_voices_in_group("weapons")
        .into_iter()
        .map(|v| v.voice_id)
        .collect();
    assert_eq!(ordered_ids, vec![4, 2]);

    // 2. 乱序注册多个优先级组 + AudioService 集成双跑逐比特确定性验证。
    fn run_group_service_pass(reverse_registration: bool) -> (u64, u64, [u8; 32], Vec<(u64, u32)>) {
        let mut service = AudioService::new(AudioServiceConfig::headless().with_rng_seed(777));
        let policies = [
            PriorityGroupPolicy::new("alpha_combat", 2, 2, 10),
            PriorityGroupPolicy::new("beta_voiceover", 1, 4, 30),
            PriorityGroupPolicy::new("gamma_ambient", 3, 0, 5),
        ];
        if reverse_registration {
            for policy in policies.into_iter().rev() {
                assert!(service.register_priority_group(policy));
            }
        } else {
            for policy in policies {
                assert!(service.register_priority_group(policy));
            }
        }

        // tick 10: alpha_combat 播放 1 路，tick 11 命中冷却，tick 12 播放第 2 路。
        let p1 = service
            .play(
                AudioPlayRequest::procedural("sword_1", AudioBus::WorldSfx, test_patch("s", 1.5))
                    .with_priority_group("alpha_combat")
                    .with_voice_priority(10),
                10,
            )
            .expect("play 1");
        assert!(p1.handle().is_some());

        let cooled = service
            .play(
                AudioPlayRequest::procedural("sword_2", AudioBus::WorldSfx, test_patch("s", 1.5))
                    .with_priority_group("alpha_combat")
                    .with_voice_priority(20),
                11,
            )
            .expect("cooldown check");
        assert_eq!(
            cooled.rejection(),
            Some(AudioRejectionReason::PriorityGroupCooldown)
        );

        let p2 = service
            .play(
                AudioPlayRequest::procedural("sword_3", AudioBus::WorldSfx, test_patch("s", 1.5))
                    .with_priority_group("alpha_combat")
                    .with_voice_priority(20),
                12,
            )
            .expect("play 2");
        assert!(p2.handle().is_some());

        // tick 14: alpha_combat 满载 (2/2)，低优先级 5 被拒绝，高优先级 25 抢占 voice 1。
        let rejected = service
            .play(
                AudioPlayRequest::procedural("sword_low", AudioBus::WorldSfx, test_patch("s", 1.5))
                    .with_priority_group("alpha_combat")
                    .with_voice_priority(5),
                14,
            )
            .expect("low prio rejection");
        assert_eq!(
            rejected.rejection(),
            Some(AudioRejectionReason::PriorityGroupFull)
        );

        let preempted = service
            .play(
                AudioPlayRequest::procedural(
                    "sword_crit",
                    AudioBus::WorldSfx,
                    test_patch("s", 1.5),
                )
                .with_priority_group("alpha_combat")
                .with_voice_priority(25),
                14,
            )
            .expect("high prio preemption");
        assert!(preempted.handle().is_some());
        assert_eq!(service.active_voices_in_group("alpha_combat"), 2);
        assert_eq!(service.telemetry().dropped_by_group_cooldown, 1);
        assert_eq!(service.telemetry().dropped_by_group_priority, 1);
        assert_eq!(service.telemetry().group_stolen_voices, 1);

        let records: Vec<(u64, u32)> = service
            .played_records()
            .iter()
            .map(|r| (r.voice_id, r.effective_pitch.to_bits()))
            .collect();
        let pie_hash = <AudioService as PieParticipant>::state_hash(&service);
        (
            service.state_hash(),
            service.priority_group_state_hash(),
            pie_hash,
            records,
        )
    }

    let forward = run_group_service_pass(false);
    let reversed = run_group_service_pass(true);
    assert_eq!(
        forward, reversed,
        "out-of-order priority group registration must produce bit-identical state and hashes"
    );
}

#[test]
fn w5_pie_participant_enter_exit_zero_residue_and_exact_hash_restoration() {
    // 1. 独立 VoicePriorityGroupController 通过 dyn PieParticipant 校验零残留与哈希精确还原。
    let mut ctrl = VoicePriorityGroupController::new();
    assert!(ctrl.register_group(PriorityGroupPolicy::new("editor_fx", 3, 2, 10)));
    assert!(ctrl.is_pie_clean());

    let ctrl_before_hash = <VoicePriorityGroupController as PieParticipant>::state_hash(&ctrl);
    {
        let participant: &mut dyn PieParticipant = &mut ctrl;
        assert_eq!(participant.participant_name(), "audio_priority_groups");
        participant.capture_pie_snapshot();
    }

    // PIE 运行期注入临时组、活跃声部与冷却记录。
    assert!(ctrl.register_group(PriorityGroupPolicy::new("pie_temp_group", 1, 5, 50)));
    let _ = ctrl.try_allocate(101, "editor_fx", Some(10), 5, Some(30));
    let _ = ctrl.try_allocate(102, "pie_temp_group", Some(50), 5, Some(30));
    assert!(!ctrl.is_pie_clean());
    assert_ne!(
        <VoicePriorityGroupController as PieParticipant>::state_hash(&ctrl),
        ctrl_before_hash
    );

    {
        let participant: &mut dyn PieParticipant = &mut ctrl;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }
    assert!(ctrl.is_pie_clean());
    assert_eq!(ctrl.active_voice_count(), 0);
    assert_eq!(ctrl.cooldown_entry_count(), 0);
    assert!(ctrl.policy("editor_fx").is_some());
    assert!(ctrl.policy("pie_temp_group").is_none());
    assert_eq!(
        <VoicePriorityGroupController as PieParticipant>::state_hash(&ctrl),
        ctrl_before_hash
    );

    // 2. 完整 AudioService 通过 dyn PieParticipant 校验多普勒配置 + 优先级组 + 活跃声部零残留还原。
    let mut service = AudioService::headless();
    assert!(service.register_priority_group(PriorityGroupPolicy::new("ui_chimes", 2, 1, 20)));
    assert!(service.is_pie_clean());

    let svc_before_u64 = service.state_hash();
    let svc_before_pie = <AudioService as PieParticipant>::state_hash(&service);
    {
        let participant: &mut dyn PieParticipant = &mut service;
        assert_eq!(participant.participant_name(), "audio_service");
        participant.capture_pie_snapshot();
    }

    // PIE 运行期：篡改多普勒配置、通过命令事件注册临时组、播放带速度与优先级组的 3D 音效。
    service.set_doppler_config(DopplerConfig {
        enabled: true,
        speed_of_sound_mps: 200.0,
        doppler_factor: 2.0,
        min_pitch: 0.5,
        max_pitch: 3.0,
    });
    let _ = service
        .consume_command_event(AudioCommandEvent {
            sim_tick: 1,
            event_seq: 1,
            command: AudioCommand::RegisterPriorityGroup(PriorityGroupPolicy::new(
                "pie_boss_roar",
                1,
                10,
                100,
            )),
        })
        .expect("register priority group command should succeed");
    let _ = service
        .play(
            AudioPlayRequest::procedural(
                "boss_roar",
                AudioBus::PlayerCritical,
                test_patch("roar", 2.0),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(8.0, 0.0, 0.0),
                1.0,
                50.0,
                AttenuationCurve::Exponential,
            ))
            .with_source_velocity(Vec3::new(-40.0, 0.0, 0.0))
            .with_priority_group("pie_boss_roar")
            .with_voice_priority(100),
            2,
        )
        .expect("pie playback should succeed");
    service.advance_sim_tick(3);

    assert!(!service.is_pie_clean());
    assert_eq!(service.active_voices_in_group("pie_boss_roar"), 1);
    assert_ne!(service.state_hash(), svc_before_u64);
    assert_ne!(
        <AudioService as PieParticipant>::state_hash(&service),
        svc_before_pie
    );

    {
        let participant: &mut dyn PieParticipant = &mut service;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    assert!(service.is_pie_clean());
    assert_eq!(service.active_voices(), 0);
    assert_eq!(service.active_voices_in_group("pie_boss_roar"), 0);
    assert!(service.priority_group_policy("pie_boss_roar").is_none());
    assert!(service.priority_group_policy("ui_chimes").is_some());
    assert_eq!(service.doppler_config(), DopplerConfig::default());
    assert_eq!(service.state_hash(), svc_before_u64);
    assert_eq!(
        <AudioService as PieParticipant>::state_hash(&service),
        svc_before_pie
    );
}
