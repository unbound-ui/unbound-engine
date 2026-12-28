//! 工单 #738 集成测试：确定性多轨字幕 Cue 排队调度器、说话人色标、
//! 阅读速率自适应停留引擎、边界防御、BLAKE3 确定性哈希与 PIE 零残留。

use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    DEFAULT_SUBTITLE_MAX_HOLD_TICKS, DEFAULT_SUBTITLE_MIN_HOLD_TICKS,
    SUBTITLE_CUE_PIE_PARTICIPANT_NAME, SubtitleCueError, SubtitleCueRequest, SubtitleCueScheduler,
    SubtitleDirectionHint, SubtitleSchedulerConfig, SubtitleSpeakerColor, SubtitleTextMetrics,
    SubtitleTrack, compute_subtitle_hold_bounds, deterministic_speaker_color,
};

#[test]
fn three_track_priority_preemption_and_expiration_flow() {
    let config = SubtitleSchedulerConfig {
        max_visible_slots: 2,
        min_hold_ticks: 30,
        max_hold_ticks: 300,
        ..SubtitleSchedulerConfig::default()
    };
    let mut sched = SubtitleCueScheduler::try_new(config).expect("valid config");

    let mut ambient = SubtitleCueRequest::from_text(
        "amb-01",
        SubtitleTrack::Ambient,
        "npc_guard",
        "amb.guard.patrol",
        "All quiet on the eastern wall.",
    );
    ambient.explicit_duration_ticks = Some(60);
    ambient.direction_hint = SubtitleDirectionHint::Left;

    let mut cc = SubtitleCueRequest::from_text(
        "cc-01",
        SubtitleTrack::ClosedCaption,
        "sfx_door",
        "cc.door.creak",
        "[Heavy iron door creaks open]",
    );
    cc.explicit_duration_ticks = Some(50);
    cc.direction_hint = SubtitleDirectionHint::Behind;

    sched.submit(ambient).expect("submit ambient");
    sched.submit(cc).expect("submit cc");
    let step10 = sched.advance_to_tick(10);
    assert_eq!(step10.active_count, 2);
    assert_eq!(sched.active_slots()[0].cue_id, "cc-01");
    assert_eq!(sched.active_slots()[0].slot_index, 0);
    assert_eq!(
        sched.active_slots()[0].direction_hint,
        SubtitleDirectionHint::Behind
    );
    assert_eq!(sched.active_slots()[1].cue_id, "amb-01");
    assert_eq!(sched.active_slots()[1].slot_index, 1);

    // 高优先级主对话抢占最低优先级环境语音（amb-01）
    let mut dialogue = SubtitleCueRequest::from_text(
        "dlg-01",
        SubtitleTrack::Dialogue,
        "commander",
        "dlg.cmd.alert",
        "敌军主力已抵达北门，全体立刻进入战斗位置！",
    );
    dialogue.explicit_duration_ticks = Some(90);
    dialogue.direction_hint = SubtitleDirectionHint::Front;

    sched.submit(dialogue).expect("submit dialogue");
    let step20 = sched.advance_to_tick(20);
    assert_eq!(step20.preempted_cue_ids, vec!["amb-01".to_string()]);
    assert_eq!(step20.activated_cue_ids, vec!["dlg-01".to_string()]);
    assert_eq!(sched.active_slots().len(), 2);
    assert_eq!(sched.active_slots()[0].cue_id, "dlg-01");
    assert_eq!(sched.active_slots()[1].cue_id, "cc-01");

    // Tick 60 时 cc-01（10+50）到期退场，dlg-01（20+90=110）仍保留
    let step60 = sched.advance_to_tick(60);
    assert_eq!(step60.expired_cue_ids, vec!["cc-01".to_string()]);
    assert_eq!(sched.active_slots().len(), 1);
    assert_eq!(sched.active_slots()[0].cue_id, "dlg-01");
    assert_eq!(sched.active_slots()[0].remaining_ticks, 50);

    // Tick 110 时 dlg-01 到期退场
    let step110 = sched.advance_to_tick(110);
    assert_eq!(step110.expired_cue_ids, vec!["dlg-01".to_string()]);
    assert!(sched.active_slots().is_empty());
}

#[test]
fn replace_same_speaker_and_speaker_color_resolution() {
    let mut sched = SubtitleCueScheduler::new(SubtitleSchedulerConfig {
        max_visible_slots: 2,
        min_hold_ticks: 30,
        ..SubtitleSchedulerConfig::default()
    });
    let custom_color = SubtitleSpeakerColor::rgba(255, 128, 64, 255);
    sched.register_speaker_color("hero", custom_color);

    let mut first = SubtitleCueRequest::from_text(
        "hero-1",
        SubtitleTrack::Dialogue,
        "hero",
        "dlg.hero.line1",
        "Hold the line!",
    );
    first.explicit_duration_ticks = Some(120);
    sched.submit(first).expect("submit first");

    let mut npc = SubtitleCueRequest::from_text(
        "npc-1",
        SubtitleTrack::Ambient,
        "scout",
        "amb.scout.line1",
        "Scouts spotted ahead.",
    );
    npc.explicit_duration_ticks = Some(120);
    sched.submit(npc).expect("submit npc");

    let _ = sched.advance_to_tick(5);
    assert_eq!(sched.active_slots().len(), 2);
    assert_eq!(sched.active_slots()[0].speaker_color, custom_color);
    assert_eq!(
        sched.active_slots()[1].speaker_color,
        deterministic_speaker_color("scout")
    );

    // 同说话人替换：槽位已满时直接顶替 hero-1 而不挤掉 npc-1
    let mut second = SubtitleCueRequest::from_text(
        "hero-2",
        SubtitleTrack::Dialogue,
        "hero",
        "dlg.hero.line2",
        "Fall back to the inner gate!",
    );
    second.explicit_duration_ticks = Some(100);
    second.replace_same_speaker = true;
    second.speaker_color_override = Some(SubtitleSpeakerColor::rgba(10, 20, 30, 255));
    sched.submit(second).expect("submit second");

    let step15 = sched.advance_to_tick(15);
    assert_eq!(step15.replaced_cue_ids, vec!["hero-1".to_string()]);
    assert_eq!(step15.activated_cue_ids, vec!["hero-2".to_string()]);
    assert!(step15.preempted_cue_ids.is_empty());
    assert_eq!(sched.active_slots().len(), 2);
    assert_eq!(sched.active_slots()[0].cue_id, "hero-2");
    assert_eq!(
        sched.active_slots()[0].speaker_color,
        SubtitleSpeakerColor::rgba(10, 20, 30, 255)
    );
    assert_eq!(sched.active_slots()[1].cue_id, "npc-1");
}

#[test]
fn cjk_and_latin_reading_speed_adaptive_duration_is_integer_deterministic() {
    let base_cfg = SubtitleSchedulerConfig::default();

    let short_latin = SubtitleTextMetrics::from_text("Go!");
    let short_bounds = compute_subtitle_hold_bounds(short_latin, None, &base_cfg);
    assert_eq!(short_bounds.clamped_ticks, DEFAULT_SUBTITLE_MIN_HOLD_TICKS);

    let long_mixed = SubtitleTextMetrics::from_text(
        "紧急通报：所有作战小队请注意，主反应堆冷却液压力持续下降，请在倒计时结束前完成撤离！\
         Emergency notice: All tactical squads evacuate the reactor core immediately before containment fails! \
         追加指示：北侧避难通道与东侧货运电梯已解锁，请优先护送科研人员撤离至安全区。",
    );
    let long_bounds = compute_subtitle_hold_bounds(long_mixed, None, &base_cfg);
    assert_eq!(long_bounds.clamped_ticks, DEFAULT_SUBTITLE_MAX_HOLD_TICKS);

    // 对比中等混合文本在 0.5x / 1.0x / 2.0x 阅读速率下的严格单调关系
    let medium_cjk_latin =
        SubtitleTextMetrics::from_text("Sector 7 防线已被突破，requesting immediate backup!");
    let slow_cfg = SubtitleSchedulerConfig {
        reading_speed_permille: 500,
        ..base_cfg
    };
    let fast_cfg = SubtitleSchedulerConfig {
        reading_speed_permille: 2000,
        ..base_cfg
    };
    let slow = compute_subtitle_hold_bounds(medium_cjk_latin, None, &slow_cfg);
    let normal = compute_subtitle_hold_bounds(medium_cjk_latin, None, &base_cfg);
    let fast = compute_subtitle_hold_bounds(medium_cjk_latin, None, &fast_cfg);

    assert!(slow.clamped_ticks > normal.clamped_ticks);
    assert!(normal.clamped_ticks > fast.clamped_ticks);
}

#[test]
fn boundary_defenses_reject_invalid_inputs_and_retrograde_ticks_without_panic() {
    // 1. 零阅读速率
    let mut sched = SubtitleCueScheduler::default();
    assert_eq!(
        sched.set_reading_speed_permille(0).unwrap_err(),
        SubtitleCueError::ZeroReadingSpeed
    );

    // 2. 空文本 / 空 cue_id / 空 loc_key
    let empty_text =
        SubtitleCueRequest::from_text("c1", SubtitleTrack::Dialogue, "s1", "dlg.empty", "   \n\t ");
    assert_eq!(
        sched.submit(empty_text).unwrap_err(),
        SubtitleCueError::EmptyTextMetrics
    );

    let empty_id = SubtitleCueRequest::from_text(
        "  ",
        SubtitleTrack::Dialogue,
        "s1",
        "dlg.valid",
        "Hello world",
    );
    assert_eq!(
        sched.submit(empty_id).unwrap_err(),
        SubtitleCueError::EmptyCueId
    );

    let empty_loc =
        SubtitleCueRequest::from_text("c2", SubtitleTrack::Dialogue, "s1", "", "Hello world");
    assert_eq!(
        sched.submit(empty_loc).unwrap_err(),
        SubtitleCueError::EmptyLocKey
    );

    // 3. 逆序 Tick 防御
    let valid = SubtitleCueRequest::from_text(
        "c-ok",
        SubtitleTrack::Dialogue,
        "s1",
        "dlg.ok",
        "Valid subtitle line.",
    );
    sched.submit(valid).expect("submit valid");
    let step100 = sched.advance_to_tick(100);
    assert!(!step100.retrograde_ignored);
    let hash_at_100 = sched.frame_hash();

    let retrograde = sched.advance_to_tick(50);
    assert!(retrograde.retrograde_ignored);
    assert_eq!(retrograde.tick, 100);
    assert_eq!(retrograde.frame_hash, hash_at_100);
    assert_eq!(sched.current_tick(), 100);
    assert_eq!(sched.telemetry().retrograde_tick_count, 1);

    // 4. 运行时动态调整 max_visible_slots = 0 零 Panic
    sched.set_max_visible_slots(0);
    assert!(sched.active_slots().is_empty());
    let step105 = sched.advance_to_tick(105);
    assert_eq!(step105.active_count, 0);
}

#[test]
fn unordered_same_tick_submission_and_500_tick_dual_run_are_bit_exact() {
    fn build_batch_for_tick(tick: u64) -> Vec<SubtitleCueRequest> {
        let mut batch = Vec::new();
        if tick % 10 == 0 {
            let mut d = SubtitleCueRequest::from_text(
                format!("dlg-{tick:04}"),
                SubtitleTrack::Dialogue,
                format!("speaker-{}", tick % 4),
                format!("dlg.line.{tick}"),
                "指挥官，请确认前方坐标 sector alpha 7 的侦察结果。",
            );
            d.priority = 300 + u16::try_from((tick / 10) % 5).unwrap_or(0);
            d.replace_same_speaker = tick % 20 == 0;
            d.direction_hint = SubtitleDirectionHint::Front;
            batch.push(d);
        }
        if tick % 7 == 0 {
            let mut c = SubtitleCueRequest::from_text(
                format!("cc-{tick:04}"),
                SubtitleTrack::ClosedCaption,
                "sfx_env",
                format!("cc.sfx.{tick}"),
                "[Distant thunder rumbles]",
            );
            c.priority = 200 + u16::try_from(tick % 3).unwrap_or(0);
            c.direction_hint = SubtitleDirectionHint::Left;
            batch.push(c);
        }
        if tick % 5 == 0 {
            let mut a = SubtitleCueRequest::from_text(
                format!("amb-{tick:04}"),
                SubtitleTrack::Ambient,
                format!("villager-{}", tick % 6),
                format!("amb.npc.{tick}"),
                "今天天气真不错，Hope the harvest is good this year!",
            );
            a.priority = 100 + u16::try_from(tick % 4).unwrap_or(0);
            a.direction_hint = SubtitleDirectionHint::Right;
            batch.push(a);
        }
        batch
    }

    let config = SubtitleSchedulerConfig {
        max_visible_slots: 3,
        max_pending_queue: 16,
        reading_speed_permille: 1150,
        ..SubtitleSchedulerConfig::default()
    };

    let mut sched_forward = SubtitleCueScheduler::try_new(config).expect("forward");
    let mut sched_reversed = SubtitleCueScheduler::try_new(config).expect("reversed");

    for tick in 0..500_u64 {
        let mut batch = build_batch_for_tick(tick);
        for req in &batch {
            sched_forward.submit(req.clone()).expect("submit forward");
        }
        batch.reverse();
        for req in batch {
            sched_reversed.submit(req).expect("submit reversed");
        }

        let r_fwd = sched_forward.advance_to_tick(tick);
        let r_rev = sched_reversed.advance_to_tick(tick);

        assert_eq!(
            r_fwd.frame_hash, r_rev.frame_hash,
            "frame_hash mismatch at tick {tick}"
        );
        assert_eq!(
            sched_forward.state_hash(),
            sched_reversed.state_hash(),
            "state_hash mismatch at tick {tick}"
        );
        assert_eq!(sched_forward.active_slots(), sched_reversed.active_slots());
    }
}

#[test]
fn pie_participant_roundtrip_leaves_zero_residue() {
    let mut sched = SubtitleCueScheduler::default();
    sched.register_speaker_color("narrator", SubtitleSpeakerColor::rgba(220, 220, 255, 255));
    assert_eq!(sched.participant_name(), SUBTITLE_CUE_PIE_PARTICIPANT_NAME);

    let initial_hash = PieParticipant::state_hash(&sched);
    sched.capture_pie_snapshot();

    // 模拟 PIE 运行期间产生大量活跃槽、排队缓冲与说话人冷却记录
    for idx in 0..8_u32 {
        let req = SubtitleCueRequest::from_text(
            format!("pie-cue-{idx}"),
            if idx % 2 == 0 {
                SubtitleTrack::Dialogue
            } else {
                SubtitleTrack::Ambient
            },
            format!("pie_speaker_{idx}"),
            format!("pie.loc.{idx}"),
            "PIE transient subtitle line 测试字幕",
        );
        sched.submit(req).expect("submit in pie");
    }
    let _ = sched.advance_to_tick(42);
    assert!(!sched.active_slots().is_empty());
    assert!(sched.pending_len() > 0);
    assert!(!sched.speaker_cooldowns().is_empty());
    assert_ne!(PieParticipant::state_hash(&sched), initial_hash);

    // PIE 退出：复位 + 恢复快照 -> 必须与进入 PIE 前逐比特一致且零残留
    sched.reset_pie_state();
    assert!(sched.active_slots().is_empty());
    assert_eq!(sched.pending_len(), 0);
    assert_eq!(sched.staged_len(), 0);
    assert!(sched.speaker_cooldowns().is_empty());

    sched.restore_pie_snapshot();
    assert!(sched.active_slots().is_empty());
    assert_eq!(sched.pending_len(), 0);
    assert_eq!(sched.staged_len(), 0);
    assert!(sched.speaker_cooldowns().is_empty());
    assert_eq!(PieParticipant::state_hash(&sched), initial_hash);
}
