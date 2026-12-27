use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetError, I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION, I18nSubtitleTimingApplyOptions,
    I18nSubtitleTimingApplyStatus, I18nSubtitleTimingConflictKind, I18nSubtitleTimingDeltaPatch,
    I18nSubtitleTimingDeltaPatchError, I18nSubtitleTimingIssueCode,
    I18nSubtitleTimingPreflightStatus, I18nSubtitleTimingRollbackPlan, I18nSubtitleTimingSnapshot,
    I18nSubtitleTimingSnapshotBuilder, LipSyncCue, LipSyncViseme, MAX_LIP_SYNC_WEIGHT_PERMILLE,
    MOUNT_PRIORITY_BASE, MountLayerOrigin, MountLayerTier, NarrativeLineSpec,
    NarrativeMediaBindingEntry, NarrativeMediaBundleManifest, SubtitleCue, SubtitleCueEntry,
    SubtitleTimingLineEntry, SubtitleTrackTimingSpec, apply_i18n_subtitle_timing_delta,
    apply_i18n_subtitle_timing_delta_cloned, apply_i18n_subtitle_timing_delta_rollback,
    apply_i18n_subtitle_timing_delta_rollback_cloned,
    apply_i18n_subtitle_timing_delta_with_options, build_i18n_subtitle_timing_rollback_plan,
    detect_i18n_subtitle_timing_patch_conflicts, diagnose_i18n_subtitle_timing_delta,
    diagnose_i18n_subtitle_timing_delta_with_options, plan_i18n_subtitle_timing_delta,
    plan_i18n_subtitle_timing_delta_with_rollback, preflight_i18n_subtitle_timing_delta,
    preflight_i18n_subtitle_timing_delta_with_options, verify_i18n_subtitle_timing_delta,
};

fn make_track(
    locale: &str,
    duration_ms: u32,
    key_prefix: &str,
    char_count: u32,
) -> SubtitleTrackTimingSpec {
    SubtitleTrackTimingSpec {
        locale_tag: locale.to_string(),
        track_duration_ms: duration_ms,
        max_lines: 2,
        max_cps_bps: 2000,
        min_gap_ms: 40,
        subtitle_cues: vec![
            SubtitleCueEntry::new(0, 1400, format!("{key_prefix}.a"), 1, char_count),
            SubtitleCueEntry::new(1460, 2800, format!("{key_prefix}.b"), 2, char_count),
        ],
        lip_sync_cues: vec![
            LipSyncCue {
                at_ms: 0,
                duration_ms: 250,
                viseme: LipSyncViseme::AA,
                weight_permille: 800,
            },
            LipSyncCue {
                at_ms: 250,
                duration_ms: 350,
                viseme: LipSyncViseme::MBP,
                weight_permille: MAX_LIP_SYNC_WEIGHT_PERMILLE,
            },
        ],
    }
}

fn build_base_snapshot() -> I18nSubtitleTimingSnapshot {
    let mut intro_tracks = BTreeMap::new();
    intro_tracks.insert(
        String::from("en-US"),
        make_track("en-US", 3200, "sub.intro.001", 20),
    );
    intro_tracks.insert(
        String::from("ja-JP"),
        make_track("ja-JP", 3200, "sub.intro.001", 16),
    );

    let mut ending_tracks = BTreeMap::new();
    ending_tracks.insert(
        String::from("en-US"),
        make_track("en-US", 3500, "sub.ending.001", 22),
    );

    I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(1)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(SubtitleTimingLineEntry {
            line_key: String::from("line.intro.001"),
            scene_id: String::from("scene_intro"),
            speaker_id: Some(String::from("npc_mentor")),
            tracks: intro_tracks,
        })
        .insert_line(SubtitleTimingLineEntry {
            line_key: String::from("line.ending.001"),
            scene_id: String::from("scene_ending"),
            speaker_id: Some(String::from("npc_boss")),
            tracks: ending_tracks,
        })
        .build()
        .expect("build base snapshot")
}

#[test]
fn bridge_from_narrative_media_bundle_manifest_builds_valid_deterministic_snapshot() {
    let manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets(["audio/vo/en/intro_001.ogg"])
        .register_lines([NarrativeLineSpec {
            line_key: String::from("line.bridge.001"),
            scene_id: String::from("scene_prologue"),
            speaker_id: Some(String::from("hero_01")),
            default_subtitle_key: String::from("sub.bridge.001"),
            require_voiceover: true,
            require_subtitle: true,
        }])
        .add_bindings([NarrativeMediaBindingEntry {
            line_key: String::from("line.bridge.001"),
            locale_tag: String::from("en-US"),
            origin: MountLayerOrigin {
                mount_id: String::from("base"),
                tier: MountLayerTier::Base,
                priority: MOUNT_PRIORITY_BASE,
            },
            voiceover_audio_path: Some(String::from("audio/vo/en/intro_001.ogg")),
            voiceover_blake3_hex: Some(String::from(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )),
            voiceover_byte_size: 4096,
            voiceover_duration_ms: 2600,
            subtitle_key: Some(String::from("sub.bridge.001")),
            subtitle_cues: vec![
                SubtitleCue {
                    start_ms: 0,
                    end_ms: 1200,
                    subtitle_key: String::from("sub.bridge.001.a"),
                },
                SubtitleCue {
                    start_ms: 1200,
                    end_ms: 2500,
                    subtitle_key: String::from("sub.bridge.001.b"),
                },
            ],
            lip_sync_cues: vec![LipSyncCue {
                at_ms: 100,
                duration_ms: 300,
                viseme: LipSyncViseme::OH,
                weight_permille: 900,
            }],
        }])
        .build()
        .expect("build narrative manifest");

    let mut protected = BTreeSet::new();
    protected.insert(String::from("scene_prologue"));
    let mut locked = BTreeSet::new();
    locked.insert(String::from("en-US"));

    let snap_a = I18nSubtitleTimingSnapshot::from_narrative_media_bundle(
        "bridge_ws",
        1,
        &manifest,
        protected.clone(),
        locked.clone(),
    )
    .expect("bridge snapshot a");
    let snap_b = I18nSubtitleTimingSnapshot::from_narrative_media_bundle(
        "bridge_ws",
        1,
        &manifest,
        protected,
        locked,
    )
    .expect("bridge snapshot b");

    assert_eq!(snap_a, snap_b);
    assert_eq!(
        snap_a.schema_version,
        I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION
    );
    let line = &snap_a.lines["line.bridge.001"];
    assert_eq!(line.scene_id, "scene_prologue");
    assert_eq!(line.tracks["en-US"].track_duration_ms, 2600);
    assert_eq!(line.tracks["en-US"].subtitle_cues.len(), 2);
    assert_eq!(line.tracks["en-US"].lip_sync_cues.len(), 1);
}

#[test]
fn plan_diagnose_verify_apply_idempotent_replay_and_rollback_e2e() {
    let base = build_base_snapshot();

    let mut updated_intro = base.lines["line.intro.001"].clone();
    updated_intro.tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", 3200, "sub.intro.001", 14),
    );
    let mut new_line_tracks = BTreeMap::new();
    new_line_tracks.insert(
        String::from("en-US"),
        make_track("en-US", 3000, "sub.intro.002", 18),
    );
    let target = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(updated_intro)
        .insert_line(base.lines["line.ending.001"].clone())
        .insert_line(SubtitleTimingLineEntry {
            line_key: String::from("line.intro.002"),
            scene_id: String::from("scene_intro"),
            speaker_id: Some(String::from("npc_scout")),
            tracks: new_line_tracks,
        })
        .build()
        .expect("build target");

    let (patch, rollback) =
        plan_i18n_subtitle_timing_delta_with_rollback("patch_ch1_zh", &base, &target)
            .expect("plan with rollback");
    assert_eq!(patch.stats.added_lines, 1);
    assert_eq!(patch.stats.modified_lines, 1);
    assert_eq!(patch.stats.upserted_tracks, 2);

    let explicit_rollback = build_i18n_subtitle_timing_rollback_plan(&base, &target, &patch)
        .expect("explicit rollback");
    assert_eq!(rollback, explicit_rollback);

    let diag = diagnose_i18n_subtitle_timing_delta(&base, &patch);
    assert!(diag.applicable);
    assert!(!diag.idempotent_replay);
    assert!(diag.issues.is_empty());

    let verify = verify_i18n_subtitle_timing_delta(&base, &patch).expect("verify");
    assert!(verify.verified);
    assert_eq!(
        verify.computed_target_digest_blake3,
        target.snapshot_digest_blake3
    );

    let (cloned_after, cloned_outcome) =
        apply_i18n_subtitle_timing_delta_cloned(&base, &patch).expect("apply cloned");
    assert_eq!(
        cloned_outcome.status,
        I18nSubtitleTimingApplyStatus::Applied
    );
    assert_eq!(cloned_after, target);

    let mut live = base.clone();
    let outcome = apply_i18n_subtitle_timing_delta(&mut live, &patch).expect("apply in-place");
    assert_eq!(outcome.applied_revision, 2);
    assert_eq!(live, target);

    // 幂等重放检测（默认允许；禁用时拒绝且零副作用）
    let preflight_replay = preflight_i18n_subtitle_timing_delta(&live, &patch);
    assert_eq!(
        preflight_replay.status,
        I18nSubtitleTimingPreflightStatus::IdempotentReplay
    );
    let replay_outcome = apply_i18n_subtitle_timing_delta(&mut live, &patch).expect("replay ok");
    assert_eq!(
        replay_outcome.status,
        I18nSubtitleTimingApplyStatus::IdempotentReplay
    );
    let disallow_opts = I18nSubtitleTimingApplyOptions {
        allow_idempotent_replay: false,
        ..I18nSubtitleTimingApplyOptions::default()
    };
    let replay_err =
        apply_i18n_subtitle_timing_delta_with_options(&mut live, &patch, &disallow_opts)
            .expect_err("replay disabled must reject");
    assert!(matches!(
        replay_err,
        I18nSubtitleTimingDeltaPatchError::IdempotentReplayRejected { .. }
    ));
    assert_eq!(live, target);

    // 单步可逆回滚
    let (rolled_cloned, _) = apply_i18n_subtitle_timing_delta_rollback_cloned(
        &live,
        &rollback,
        &I18nSubtitleTimingApplyOptions::default(),
    )
    .expect("rollback cloned");
    assert_eq!(rolled_cloned, base);

    let rb_outcome =
        apply_i18n_subtitle_timing_delta_rollback(&mut live, &rollback).expect("rollback in-place");
    assert_eq!(rb_outcome.applied_revision, 1);
    assert_eq!(live, base);
}

#[test]
fn safety_gates_block_protected_scene_and_locked_locale_with_zero_side_effects() {
    let base = build_base_snapshot();

    // 构造同时修改受保护场景与锁定语言轨的补丁
    let mut mod_intro = base.lines["line.intro.001"].clone();
    mod_intro.tracks.insert(
        String::from("ja-JP"),
        make_track("ja-JP", 3400, "sub.intro.001", 12),
    );
    let mut mod_ending = base.lines["line.ending.001"].clone();
    mod_ending.tracks.insert(
        String::from("en-US"),
        make_track("en-US", 3600, "sub.ending.001", 15),
    );

    let target = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(mod_intro)
        .insert_line(mod_ending)
        .build()
        .expect("target");

    let patch = plan_i18n_subtitle_timing_delta("patch_sensitive", &base, &target).expect("plan");

    // 1. 默认选项拦截并报告两类安全门禁问题
    let preflight = preflight_i18n_subtitle_timing_delta(&base, &patch);
    assert_eq!(preflight.status, I18nSubtitleTimingPreflightStatus::Blocked);
    assert!(preflight.touches_protected_scenes.contains("scene_ending"));
    assert!(preflight.touches_locked_locales.contains("ja-JP"));
    assert!(
        preflight
            .issues
            .iter()
            .any(|i| i.code == I18nSubtitleTimingIssueCode::ProtectedSceneMutationBlocked)
    );
    assert!(
        preflight
            .issues
            .iter()
            .any(|i| i.code == I18nSubtitleTimingIssueCode::LockedLocaleMutationBlocked)
    );

    // 2. 拒绝路径零副作用
    let mut live = base.clone();
    let err = apply_i18n_subtitle_timing_delta(&mut live, &patch)
        .expect_err("must block protected scene / locked locale");
    assert!(matches!(
        err,
        I18nSubtitleTimingDeltaPatchError::SafetyGateBlocked { .. }
    ));
    assert_eq!(live, base);

    // 3. 仅开布尔开关但缺少审批令牌仍然拦截
    let no_token_opts = I18nSubtitleTimingApplyOptions {
        approval_token: None,
        allow_protected_scene_mutation: true,
        allow_locked_locale_mutation: true,
        allow_idempotent_replay: true,
    };
    assert!(
        apply_i18n_subtitle_timing_delta_with_options(&mut live, &patch, &no_token_opts).is_err()
    );
    assert_eq!(live, base);

    // 4. 提供合法审批令牌与双授权后放行
    let approved_opts =
        I18nSubtitleTimingApplyOptions::with_approval("APR-2026-LOC-901", true, true);
    let diag_ok = diagnose_i18n_subtitle_timing_delta_with_options(&base, &patch, &approved_opts);
    assert!(diag_ok.applicable);
    let preflight_ok =
        preflight_i18n_subtitle_timing_delta_with_options(&base, &patch, &approved_opts);
    assert_eq!(
        preflight_ok.status,
        I18nSubtitleTimingPreflightStatus::Ready
    );

    let outcome = apply_i18n_subtitle_timing_delta_with_options(&mut live, &patch, &approved_opts)
        .expect("approved apply");
    assert_eq!(outcome.status, I18nSubtitleTimingApplyStatus::Applied);
    assert_eq!(live, target);
}

#[test]
fn detects_baseline_drift_revision_conflict_and_dual_layer_digest_tampering() {
    let base = build_base_snapshot();
    let mut target_intro = base.lines["line.intro.001"].clone();
    target_intro.speaker_id = Some(String::from("npc_mentor_v2"));

    let target = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(target_intro)
        .insert_line(base.lines["line.ending.001"].clone())
        .build()
        .expect("target");

    let patch = plan_i18n_subtitle_timing_delta("patch_speaker", &base, &target).expect("plan");

    // 修订号冲突
    let mut rev_conflict_snap =
        I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
            .with_revision(5)
            .protect_scene("scene_ending")
            .lock_locale("ja-JP")
            .insert_line(base.lines["line.intro.001"].clone())
            .insert_line(base.lines["line.ending.001"].clone())
            .build()
            .expect("rev 5 snap");
    let before_rev = rev_conflict_snap.clone();
    let err = apply_i18n_subtitle_timing_delta(&mut rev_conflict_snap, &patch)
        .expect_err("revision conflict");
    assert!(matches!(
        err,
        I18nSubtitleTimingDeltaPatchError::RevisionConflict { .. }
    ));
    assert_eq!(rev_conflict_snap, before_rev);

    // 同修订号但基线漂移
    let mut drifted_intro = base.lines["line.intro.001"].clone();
    drifted_intro.speaker_id = Some(String::from("npc_other"));
    let mut drifted_snap = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(1)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(drifted_intro)
        .insert_line(base.lines["line.ending.001"].clone())
        .build()
        .expect("drifted");
    let before_drift = drifted_snap.clone();
    let err =
        apply_i18n_subtitle_timing_delta(&mut drifted_snap, &patch).expect_err("baseline drift");
    assert!(matches!(
        err,
        I18nSubtitleTimingDeltaPatchError::BaselineDrift { .. }
    ));
    assert_eq!(drifted_snap, before_drift);

    // 内层载荷篡改（payload_digest_blake3 不匹配）
    let mut tampered_inner = patch.clone();
    tampered_inner.payload.default_locale_change = Some(String::from("zh-CN"));
    let err = tampered_inner
        .validate_integrity()
        .expect_err("inner tamper must fail");
    assert!(matches!(
        err,
        I18nSubtitleTimingDeltaPatchError::PatchConsistencyViolation { .. }
            | I18nSubtitleTimingDeltaPatchError::DigestMismatch { .. }
    ));

    // 外层摘要篡改（patch_digest_blake3 不匹配）
    let mut tampered_outer = patch.clone();
    tampered_outer.patch_digest_blake3[0] ^= 0xff;
    let err = tampered_outer
        .validate_integrity()
        .expect_err("outer tamper must fail");
    assert!(matches!(
        err,
        I18nSubtitleTimingDeltaPatchError::DigestMismatch {
            kind: "delta_patch",
            ..
        }
    ));

    // 验证 From<Error> for AssetError
    let asset_err: AssetError = err.into();
    assert!(matches!(asset_err, AssetError::Serialize { .. }));
}

#[test]
fn detects_concurrent_patch_conflicts_and_allows_disjoint_tracks() {
    let base = build_base_snapshot();

    // 两个无冲突补丁：分别新增 zh-CN 与 fr-FR 字幕轨
    let mut intro_zh = base.lines["line.intro.001"].clone();
    intro_zh.tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", 3200, "sub.intro.001", 15),
    );
    let target_zh = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(intro_zh)
        .insert_line(base.lines["line.ending.001"].clone())
        .build()
        .expect("target zh");

    let mut intro_fr = base.lines["line.intro.001"].clone();
    intro_fr.tracks.insert(
        String::from("fr-FR"),
        make_track("fr-FR", 3300, "sub.intro.001", 18),
    );
    let target_fr = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(intro_fr)
        .insert_line(base.lines["line.ending.001"].clone())
        .build()
        .expect("target fr");

    let patch_zh = plan_i18n_subtitle_timing_delta("patch_zh", &base, &target_zh).expect("zh");
    let patch_fr = plan_i18n_subtitle_timing_delta("patch_fr", &base, &target_fr).expect("fr");
    let disjoint_report =
        detect_i18n_subtitle_timing_patch_conflicts(&patch_zh, &patch_fr).expect("conflict check");
    assert!(!disjoint_report.has_conflicts);
    assert!(disjoint_report.conflicts.is_empty());

    // 两个冲突补丁：同时修改同一台词的 en-US 轨
    let mut intro_en_a = base.lines["line.intro.001"].clone();
    intro_en_a.tracks.insert(
        String::from("en-US"),
        make_track("en-US", 3100, "sub.intro.001", 17),
    );
    let target_en_a = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(intro_en_a)
        .insert_line(base.lines["line.ending.001"].clone())
        .build()
        .expect("target en a");

    let mut intro_en_b = base.lines["line.intro.001"].clone();
    intro_en_b.tracks.insert(
        String::from("en-US"),
        make_track("en-US", 3500, "sub.intro.001", 19),
    );
    let target_en_b = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(intro_en_b)
        .insert_line(base.lines["line.ending.001"].clone())
        .build()
        .expect("target en b");

    let patch_a = plan_i18n_subtitle_timing_delta("patch_en_a", &base, &target_en_a).expect("a");
    let patch_b = plan_i18n_subtitle_timing_delta("patch_en_b", &base, &target_en_b).expect("b");
    let conflict_report =
        detect_i18n_subtitle_timing_patch_conflicts(&patch_a, &patch_b).expect("conflict check");
    assert!(conflict_report.has_conflicts);
    assert!(
        conflict_report
            .conflicts
            .iter()
            .any(|c| c.kind == I18nSubtitleTimingConflictKind::TrackTimingConflict)
    );
}

#[test]
fn canonical_ron_and_strict_json_roundtrip_with_buffer_reuse_and_tamper_rejection() {
    let base = build_base_snapshot();
    let mut intro_zh = base.lines["line.intro.001"].clone();
    intro_zh.tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", 3200, "sub.intro.001", 15),
    );
    let target = I18nSubtitleTimingSnapshotBuilder::new("campaign_chapter1", "en-US")
        .with_revision(2)
        .protect_scene("scene_ending")
        .lock_locale("ja-JP")
        .insert_line(intro_zh)
        .insert_line(base.lines["line.ending.001"].clone())
        .build()
        .expect("target");

    let (patch, rollback) =
        plan_i18n_subtitle_timing_delta_with_rollback("patch_codec", &base, &target).expect("plan");

    let mut buf = String::from("stale-buffer-content");
    base.to_ron_canonical_into(&mut buf).expect("snap ron into");
    assert!(!buf.contains('\r'));
    assert!(buf.ends_with('\n'));
    assert_eq!(
        I18nSubtitleTimingSnapshot::from_ron_str(&buf).expect("snap ron decode"),
        base
    );

    patch
        .to_ron_canonical_into(&mut buf)
        .expect("patch ron into");
    assert_eq!(
        I18nSubtitleTimingDeltaPatch::from_ron_str(&buf).expect("patch ron decode"),
        patch
    );

    rollback
        .to_ron_canonical_into(&mut buf)
        .expect("rollback ron into");
    assert_eq!(
        I18nSubtitleTimingRollbackPlan::from_ron_str(&buf).expect("rollback ron decode"),
        rollback
    );

    base.to_json_canonical_into(&mut buf)
        .expect("snap json into");
    assert_eq!(
        I18nSubtitleTimingSnapshot::from_json_str(&buf).expect("snap json decode"),
        base
    );

    patch
        .to_json_canonical_into(&mut buf)
        .expect("patch json into");
    let patch_json = buf.clone();
    assert_eq!(
        I18nSubtitleTimingDeltaPatch::from_json_str(&patch_json).expect("patch json decode"),
        patch
    );

    rollback
        .to_json_canonical_into(&mut buf)
        .expect("rollback json into");
    assert_eq!(
        I18nSubtitleTimingRollbackPlan::from_json_str(&buf).expect("rollback json decode"),
        rollback
    );

    // 篡改 JSON 中的修订号触发摘要校验失败
    let tampered_json = patch_json.replace("\"target_revision\":2", "\"target_revision\":3");
    assert!(I18nSubtitleTimingDeltaPatch::from_json_str(&tampered_json).is_err());

    // 严格拒绝浮点数、未知字段、重复键
    let float_json = patch_json.replace("\"target_revision\":2", "\"target_revision\":2.0");
    assert!(I18nSubtitleTimingDeltaPatch::from_json_str(&float_json).is_err());
    let unknown_json =
        patch_json.replace("\"target_revision\":2", "\"target_revision\":2,\"rogue\":1");
    assert!(I18nSubtitleTimingDeltaPatch::from_json_str(&unknown_json).is_err());
    let dup_json = patch_json.replace(
        "\"target_revision\":2",
        "\"target_revision\":2,\"target_revision\":2",
    );
    assert!(I18nSubtitleTimingDeltaPatch::from_json_str(&dup_json).is_err());
}
