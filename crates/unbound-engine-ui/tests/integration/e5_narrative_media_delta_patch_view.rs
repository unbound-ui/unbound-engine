use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_ui::{
    NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION, NarrativeMediaDeltaAnnotationInput,
    NarrativeMediaDeltaBatchInput, NarrativeMediaDeltaDecisionTarget,
    NarrativeMediaDeltaEntryInput, NarrativeMediaDeltaFilter, NarrativeMediaDeltaLayerTier,
    NarrativeMediaDeltaOpKind, NarrativeMediaDeltaPatchAction, NarrativeMediaDeltaPatchCodecError,
    NarrativeMediaDeltaPatchError, NarrativeMediaDeltaPatchIntent,
    NarrativeMediaDeltaPatchViewModel, NarrativeMediaDeltaReviewPhase,
    NarrativeMediaDeltaReviewStatus, NarrativeMediaDeltaReviewVerdict,
    NarrativeMediaDeltaRiskInput, NarrativeMediaDeltaRiskKind, NarrativeMediaDeltaRiskSeverity,
    NarrativeMediaDeltaSortOrder, NarrativeMediaDeltaTrackKind,
    compute_narrative_media_delta_batch_token, compute_narrative_media_delta_decision_token,
    format_narrative_media_delta_patch_summary, format_narrative_media_delta_patch_summary_into,
    format_narrative_media_delta_patch_view_json,
    format_narrative_media_delta_patch_view_json_into, format_narrative_media_delta_patch_view_ron,
    format_narrative_media_delta_patch_view_ron_into,
    parse_narrative_media_delta_patch_view_json_strict,
    parse_narrative_media_delta_patch_view_ron_strict,
};

fn digest_hex(seed: &[u8]) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(seed);
    hash_to_hex(&h.finalize())
}

fn make_batches() -> Vec<NarrativeMediaDeltaBatchInput> {
    vec![
        NarrativeMediaDeltaBatchInput {
            batch_id: "nmdp-ch01-r2".to_owned(),
            logical_patch_version: 12,
            snapshot_seq: 2,
            base_default_locale: "en_us".to_owned(),
            target_default_locale: "zh_hans_cn".to_owned(),
            base_manifest_digest_blake3: digest_hex(b"base-manifest-2"),
            target_manifest_digest_blake3: digest_hex(b"target-manifest-2"),
            patch_digest_blake3: digest_hex(b"patch-2"),
            rollback_plan_available: false,
            rollback_digest_blake3: None,
            applied_to_active: false,
            tags: BTreeSet::from(["chapter-1".to_owned(), "hotfix".to_owned()]),
            notes: "第二批补丁尚未生成回滚计划".to_owned(),
        },
        NarrativeMediaDeltaBatchInput {
            batch_id: "nmdp-ch01-r1".to_owned(),
            logical_patch_version: 11,
            snapshot_seq: 1,
            base_default_locale: "en-US".to_owned(),
            target_default_locale: "zh-Hans-CN".to_owned(),
            base_manifest_digest_blake3: digest_hex(b"base-manifest-1"),
            target_manifest_digest_blake3: digest_hex(b"target-manifest-1"),
            patch_digest_blake3: digest_hex(b"patch-1"),
            rollback_plan_available: true,
            rollback_digest_blake3: Some(digest_hex(b"rollback-1")),
            applied_to_active: true,
            tags: BTreeSet::from(["chapter-1".to_owned()]),
            notes: "首日语音与字幕同步补丁".to_owned(),
        },
    ]
}

fn make_entries() -> Vec<NarrativeMediaDeltaEntryInput> {
    vec![
        NarrativeMediaDeltaEntryInput {
            entry_id: "delta.vo.zh.001".to_owned(),
            batch_id: "nmdp-ch01-r1".to_owned(),
            line_or_variant_id: "ch01.intro.001".to_owned(),
            locale_tag: "zh_hans_cn".to_owned(),
            track_kind: NarrativeMediaDeltaTrackKind::Voiceover,
            op_kind: NarrativeMediaDeltaOpKind::Modify,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_path: Some("audio/vo/zh-Hans-CN/ch01_001_v1.ogg".to_owned()),
            next_path: Some("audio/vo/zh-Hans-CN/ch01_001_v2.ogg".to_owned()),
            previous_digest_blake3: Some(digest_hex(b"vo-001-prev")),
            next_digest_blake3: Some(digest_hex(b"vo-001-next")),
            previous_byte_len: 120_000,
            next_byte_len: 145_000,
            previous_duration_ms: 3_000,
            next_duration_ms: 3_400,
            previous_cue_count: 16,
            next_cue_count: 18,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: true,
            initial_review_status: NarrativeMediaDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: vec![NarrativeMediaDeltaAnnotationInput {
                annotation_id: "ann-init-1".to_owned(),
                author: "audio-lead".to_owned(),
                logical_tick: 10,
                body: "已核对人声响度与淡入淡出".to_owned(),
                linked_risk_code: None,
            }],
        },
        NarrativeMediaDeltaEntryInput {
            entry_id: "delta.sub.zh.001".to_owned(),
            batch_id: "nmdp-ch01-r1".to_owned(),
            line_or_variant_id: "ch01.intro.001".to_owned(),
            locale_tag: "zh-Hans-CN".to_owned(),
            track_kind: NarrativeMediaDeltaTrackKind::Subtitle,
            op_kind: NarrativeMediaDeltaOpKind::Modify,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_path: Some("subtitles/zh-Hans-CN/ch01_001_v1.ron".to_owned()),
            next_path: Some("subtitles/zh-Hans-CN/ch01_001_v2.ron".to_owned()),
            previous_digest_blake3: Some(digest_hex(b"sub-001-prev")),
            next_digest_blake3: Some(digest_hex(b"sub-001-next")),
            previous_byte_len: 1_200,
            next_byte_len: 1_450,
            previous_duration_ms: 3_000,
            next_duration_ms: 3_400,
            previous_cue_count: 2,
            next_cue_count: 3,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: NarrativeMediaDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        NarrativeMediaDeltaEntryInput {
            entry_id: "delta.vo.ja.002".to_owned(),
            batch_id: "nmdp-ch01-r1".to_owned(),
            line_or_variant_id: "ch01.intro.002".to_owned(),
            locale_tag: "ja_jp".to_owned(),
            track_kind: NarrativeMediaDeltaTrackKind::Voiceover,
            op_kind: NarrativeMediaDeltaOpKind::Modify,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_path: Some("audio/vo/ja-JP/ch01_002_v1.ogg".to_owned()),
            next_path: Some("audio/vo/ja-JP/ch01_002_v2.ogg".to_owned()),
            previous_digest_blake3: Some(digest_hex(b"vo-002-prev")),
            next_digest_blake3: Some(digest_hex(b"vo-002-next")),
            previous_byte_len: 200_000,
            next_byte_len: 3_500_000,
            previous_duration_ms: 2_000,
            next_duration_ms: 5_200,
            previous_cue_count: 10,
            next_cue_count: 24,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: NarrativeMediaDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        NarrativeMediaDeltaEntryInput {
            entry_id: "delta.var.en.003".to_owned(),
            batch_id: "nmdp-ch01-r2".to_owned(),
            line_or_variant_id: "portrait.hero.determined".to_owned(),
            locale_tag: "en-US".to_owned(),
            track_kind: NarrativeMediaDeltaTrackKind::AssetVariant,
            op_kind: NarrativeMediaDeltaOpKind::Remove,
            layer_tier: NarrativeMediaDeltaLayerTier::Base,
            previous_path: Some("engine/internal/portrait_old.png".to_owned()),
            next_path: None,
            previous_digest_blake3: Some(digest_hex(b"var-003-prev")),
            next_digest_blake3: None,
            previous_byte_len: 420_000,
            next_byte_len: 0,
            previous_duration_ms: 0,
            next_duration_ms: 0,
            previous_cue_count: 0,
            next_cue_count: 0,
            precondition_matched: false,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: NarrativeMediaDeltaReviewStatus::Pending,
            extra_risks: vec![NarrativeMediaDeltaRiskInput {
                risk_id: "ext:locale_fallback".to_owned(),
                kind: NarrativeMediaDeltaRiskKind::LocaleFallbackRisk,
                severity: NarrativeMediaDeltaRiskSeverity::Info,
                code: "I_DELTA_FALLBACK_HINT".to_owned(),
                detail: "移除基础立绘后将回退至通用占位立绘".to_owned(),
                resolved: false,
            }],
            initial_annotations: Vec::new(),
        },
        NarrativeMediaDeltaEntryInput {
            entry_id: "delta.lip.ko.004".to_owned(),
            batch_id: "nmdp-ch01-r2".to_owned(),
            line_or_variant_id: "ch01.intro.004".to_owned(),
            locale_tag: "ko-KR".to_owned(),
            track_kind: NarrativeMediaDeltaTrackKind::LipSync,
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Mod,
            previous_path: None,
            next_path: Some("lipsync/ko-KR/ch01_004.ron".to_owned()),
            previous_digest_blake3: None,
            next_digest_blake3: Some(digest_hex(b"lip-004-next")),
            previous_byte_len: 0,
            next_byte_len: 8_400,
            previous_duration_ms: 0,
            next_duration_ms: 2_600,
            previous_cue_count: 0,
            next_cue_count: 32,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: NarrativeMediaDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
    ]
}

#[test]
fn detects_risks_and_computes_deterministic_batch_and_diff_summaries() {
    let vm = NarrativeMediaDeltaPatchViewModel::new(make_batches(), make_entries());
    let snap = vm.snapshot();

    assert_eq!(
        snap.schema_version,
        NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION
    );
    assert_eq!(snap.summary.total_batches, 2);
    assert_eq!(snap.summary.total_entries, 5);
    assert_eq!(snap.summary.matching_entries, 5);
    assert_eq!(
        snap.summary.overall_verdict,
        NarrativeMediaDeltaReviewVerdict::Blocked
    );
    assert_eq!(snap.summary.verdict_ready_count, 2);
    assert_eq!(snap.summary.verdict_warning_count, 2);
    assert_eq!(snap.summary.verdict_blocked_count, 1);

    // 批次按 snapshot_seq 升序排列
    assert_eq!(snap.batches[0].batch_id, "nmdp-ch01-r1");
    assert_eq!(snap.batches[0].total_entries, 3);
    assert_eq!(
        snap.batches[0].affected_locales,
        vec!["ja-JP", "zh-Hans-CN"]
    );
    assert_eq!(
        snap.batches[0].verdict,
        NarrativeMediaDeltaReviewVerdict::ReadyWithWarnings
    );

    assert_eq!(snap.batches[1].batch_id, "nmdp-ch01-r2");
    assert_eq!(snap.batches[1].total_entries, 2);
    assert_eq!(
        snap.batches[1].verdict,
        NarrativeMediaDeltaReviewVerdict::Blocked
    );

    let by_id: BTreeMap<&str, _> = snap
        .items
        .iter()
        .map(|i| (i.entry_id.as_str(), i))
        .collect();

    // delta.vo.ja.002 触发时长漂移 + 载荷突增 + 音字轨失配（3 Warning）
    let ja_vo = by_id["delta.vo.ja.002"];
    assert_eq!(
        ja_vo.verdict,
        NarrativeMediaDeltaReviewVerdict::ReadyWithWarnings
    );
    assert!(ja_vo.approve_allowed);
    assert_eq!(ja_vo.unresolved_warning_count, 3);
    assert!(
        ja_vo
            .risk_flags
            .iter()
            .any(|r| r.kind == NarrativeMediaDeltaRiskKind::DurationDrift)
    );
    assert!(
        ja_vo
            .risk_flags
            .iter()
            .any(|r| r.kind == NarrativeMediaDeltaRiskKind::PayloadSpike)
    );
    assert!(
        ja_vo
            .risk_flags
            .iter()
            .any(|r| r.kind == NarrativeMediaDeltaRiskKind::TrackPairMismatch)
    );

    // delta.var.en.003 触发前置条件漂移 + 保留前缀路径（2 Blocking）+ 无回滚计划 + 基础层移除（2 Warning）+ 1 Info
    let en_var = by_id["delta.var.en.003"];
    assert_eq!(en_var.verdict, NarrativeMediaDeltaReviewVerdict::Blocked);
    assert!(!en_var.approve_allowed);
    assert_eq!(en_var.unresolved_blocking_count, 2);
    assert_eq!(en_var.unresolved_warning_count, 2);
    assert_eq!(en_var.unresolved_info_count, 1);

    // 差异聚合摘要核对
    assert_eq!(snap.diff_summary.added_count, 1);
    assert_eq!(snap.diff_summary.modified_count, 3);
    assert_eq!(snap.diff_summary.removed_count, 1);
    assert_eq!(snap.diff_summary.voiceover_count, 2);
    assert_eq!(snap.diff_summary.subtitle_count, 1);
    assert_eq!(snap.diff_summary.lip_sync_count, 1);
    assert_eq!(snap.diff_summary.asset_variant_count, 1);
    assert_eq!(snap.diff_summary.rollback_ready_count, 1);
    assert_eq!(snap.diff_summary.diff_digest_blake3.len(), 64);
}

#[test]
fn order_invariance_filtering_sorting_and_pagination() {
    let mut batches_rev = make_batches();
    batches_rev.reverse();
    let mut entries_rev = make_entries();
    entries_rev.reverse();

    let vm_a = NarrativeMediaDeltaPatchViewModel::new(make_batches(), make_entries());
    let vm_b = NarrativeMediaDeltaPatchViewModel::new(batches_rev, entries_rev);
    let snap_a = vm_a.snapshot();
    let snap_b = vm_b.snapshot();

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(snap_a.view_digest_blake3, snap_b.view_digest_blake3);
    assert_eq!(
        format_narrative_media_delta_patch_view_json(&snap_a),
        format_narrative_media_delta_patch_view_json(&snap_b)
    );
    assert_eq!(
        format_narrative_media_delta_patch_view_ron(&snap_a),
        format_narrative_media_delta_patch_view_ron(&snap_b)
    );

    // 多维筛选：批次 + 语种规范化 + 轨道 + 冲突 + 关键字
    let mut vm = vm_a;
    vm.dispatch(NarrativeMediaDeltaPatchAction::SetFilter {
        filter: NarrativeMediaDeltaFilter {
            batch_id: Some("nmdp-ch01-r1".to_owned()),
            locale_tag: Some("ja_jp".to_owned()),
            track_kind: Some(NarrativeMediaDeltaTrackKind::Voiceover),
            op_kind: Some(NarrativeMediaDeltaOpKind::Modify),
            review_status: Some(NarrativeMediaDeltaReviewStatus::Pending),
            min_risk_severity: Some(NarrativeMediaDeltaRiskSeverity::Warning),
            conflicts_only: true,
            rollback_capable_only: false,
            keyword: "CH01_002".to_owned(),
        },
    })
    .expect("set filter");
    let filtered = vm.snapshot();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].entry_id, "delta.vo.ja.002");

    // 重置筛选 + 多种稳定排序与分页验证
    vm.dispatch(NarrativeMediaDeltaPatchAction::ResetFilter)
        .expect("reset filter");
    vm.dispatch(NarrativeMediaDeltaPatchAction::SetSortOrder {
        sort_order: NarrativeMediaDeltaSortOrder::ByteDeltaAbsDescThenIdAsc,
    })
    .expect("sort by byte delta abs");
    assert_eq!(vm.snapshot().items[0].entry_id, "delta.vo.ja.002");

    vm.dispatch(NarrativeMediaDeltaPatchAction::SetSortOrder {
        sort_order: NarrativeMediaDeltaSortOrder::IdAsc,
    })
    .expect("sort id asc");
    vm.dispatch(NarrativeMediaDeltaPatchAction::SetPagination {
        page_index: 1,
        page_size: 2,
    })
    .expect("page 1 size 2");
    let p1 = vm.snapshot();
    assert_eq!(p1.pagination.total_matching_items, 5);
    assert_eq!(p1.pagination.total_pages, 3);
    assert_eq!(p1.pagination.page_index, 1);
    assert!(p1.pagination.has_prev_page && p1.pagination.has_next_page);
    let page_ids: Vec<String> = p1.items.into_iter().map(|i| i.entry_id).collect();
    assert_eq!(page_ids, vec!["delta.var.en.003", "delta.vo.ja.002"]);

    // 非法 page_size 被拒绝
    assert!(matches!(
        vm.dispatch(NarrativeMediaDeltaPatchAction::SetPagination {
            page_index: 0,
            page_size: 0,
        }),
        Err(NarrativeMediaDeltaPatchError::InvalidPagination { page_size: 0 })
    ));
}

#[test]
fn single_and_batch_decision_state_machine_enforces_gates_and_rollback() {
    let mut vm = NarrativeMediaDeltaPatchViewModel::new(make_batches(), make_entries());

    // 1. 存在 Blocking 风险时禁止 Approve
    assert!(matches!(
        vm.dispatch(NarrativeMediaDeltaPatchAction::PreviewDecision {
            entry_id: "delta.var.en.003".to_owned(),
            target: NarrativeMediaDeltaDecisionTarget::Approve,
            reason: Some("尝试强制放行".to_owned()),
        }),
        Err(NarrativeMediaDeltaPatchError::ApproveBlocked {
            unresolved_blocking_count: 2,
            ..
        })
    ));

    // 2. 允许在存在 Blocking 风险时执行 Reject 并走完两阶段确认
    let p_rej = vm
        .dispatch(NarrativeMediaDeltaPatchAction::PreviewDecision {
            entry_id: "delta.var.en.003".to_owned(),
            target: NarrativeMediaDeltaDecisionTarget::Reject,
            reason: Some("路径包含保留前缀且基线漂移".to_owned()),
        })
        .expect("preview reject");
    assert_eq!(p_rej.phase, NarrativeMediaDeltaReviewPhase::Previewed);

    let req_rej = vm
        .dispatch(NarrativeMediaDeltaPatchAction::RequestConfirmation)
        .expect("request reject token");
    assert_eq!(
        req_rej.phase,
        NarrativeMediaDeltaReviewPhase::AwaitingConfirmation
    );
    let tok_rej = req_rej.confirmation_token.clone().expect("reject token");

    let snap_await = vm.snapshot();
    let expected_tok = compute_narrative_media_delta_decision_token(
        "delta.var.en.003",
        &snap_await
            .selected_detail
            .as_ref()
            .expect("selected detail")
            .item_digest_blake3,
        NarrativeMediaDeltaDecisionTarget::Reject,
        &snap_await.state_digest_blake3,
    );
    assert_eq!(tok_rej, expected_tok);

    // 伪造令牌被拒绝
    assert!(matches!(
        vm.dispatch(NarrativeMediaDeltaPatchAction::ConfirmDecision {
            confirmation_token: "0".repeat(64),
        }),
        Err(NarrativeMediaDeltaPatchError::InvalidConfirmationToken { .. })
    ));

    let conf_rej = vm
        .dispatch(NarrativeMediaDeltaPatchAction::ConfirmDecision {
            confirmation_token: tok_rej,
        })
        .expect("confirm reject");
    assert_eq!(conf_rej.phase, NarrativeMediaDeltaReviewPhase::Rejected);
    assert!(matches!(
        conf_rej.emitted_intent,
        Some(NarrativeMediaDeltaPatchIntent::CommitDecision {
            decision: NarrativeMediaDeltaDecisionTarget::Reject,
            ..
        })
    ));

    // 3. 未应用条目禁止 Rollback；已应用且具备回滚计划的 delta.vo.zh.001 允许 Rollback
    assert!(matches!(
        vm.dispatch(NarrativeMediaDeltaPatchAction::PreviewDecision {
            entry_id: "delta.sub.zh.001".to_owned(),
            target: NarrativeMediaDeltaDecisionTarget::Rollback,
            reason: None,
        }),
        Err(NarrativeMediaDeltaPatchError::RollbackNotAvailable { .. })
    ));

    vm.dispatch(NarrativeMediaDeltaPatchAction::PreviewDecision {
        entry_id: "delta.vo.zh.001".to_owned(),
        target: NarrativeMediaDeltaDecisionTarget::Rollback,
        reason: Some("回退至旧版语音".to_owned()),
    })
    .expect("preview rollback");
    let tok_rb = vm
        .dispatch(NarrativeMediaDeltaPatchAction::RequestConfirmation)
        .expect("request rollback token")
        .confirmation_token
        .expect("rollback token");
    let conf_rb = vm
        .dispatch(NarrativeMediaDeltaPatchAction::ConfirmDecision {
            confirmation_token: tok_rb,
        })
        .expect("confirm rollback");
    assert_eq!(conf_rb.phase, NarrativeMediaDeltaReviewPhase::RolledBack);

    // 4. 解决 Blocking 风险后，delta.var.en.003 解锁 Approve（但仍无回滚计划）
    vm.dispatch(NarrativeMediaDeltaPatchAction::SetRiskResolved {
        entry_id: "delta.var.en.003".to_owned(),
        risk_id: "auto:precondition_drift".to_owned(),
        resolved: true,
    })
    .expect("resolve precondition");
    vm.dispatch(NarrativeMediaDeltaPatchAction::SetRiskResolved {
        entry_id: "delta.var.en.003".to_owned(),
        risk_id: "auto:invalid_path".to_owned(),
        resolved: true,
    })
    .expect("resolve invalid path");

    // 5. 批量确认：对 delta.sub.zh.001 与 delta.vo.ja.002 执行批量 Approve
    let batch_targets = vec!["delta.vo.ja.002".to_owned(), "delta.sub.zh.001".to_owned()];
    vm.dispatch(NarrativeMediaDeltaPatchAction::PreviewBatchDecision {
        entry_ids: batch_targets.clone(),
        target: NarrativeMediaDeltaDecisionTarget::Approve,
        reason: Some("第一批语音字幕打包放行".to_owned()),
    })
    .expect("preview batch approve");
    let req_batch = vm
        .dispatch(NarrativeMediaDeltaPatchAction::RequestBatchConfirmation)
        .expect("request batch token");
    let batch_tok = req_batch
        .batch_confirmation_token
        .clone()
        .expect("batch token");

    let expected_batch_tok = compute_narrative_media_delta_batch_token(
        &batch_targets,
        NarrativeMediaDeltaDecisionTarget::Approve,
        &vm.state_digest_blake3(),
    );
    assert_eq!(batch_tok, expected_batch_tok);

    let conf_batch = vm
        .dispatch(NarrativeMediaDeltaPatchAction::ConfirmBatchDecision {
            confirmation_token: batch_tok,
        })
        .expect("confirm batch approve");
    assert_eq!(
        conf_batch.batch_phase,
        NarrativeMediaDeltaReviewPhase::Approved
    );
    assert!(matches!(
        conf_batch.emitted_intent,
        Some(NarrativeMediaDeltaPatchIntent::CommitBatchDecision {
            decision: NarrativeMediaDeltaDecisionTarget::Approve,
            ..
        })
    ));

    let intents = vm.drain_pending_intents();
    assert_eq!(intents.len(), 3);
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn buffer_reuse_export_strict_roundtrip_and_tamper_rejection() {
    let mut vm = NarrativeMediaDeltaPatchViewModel::new(make_batches(), make_entries());
    vm.dispatch(NarrativeMediaDeltaPatchAction::UpsertAnnotation {
        entry_id: "delta.sub.zh.001".to_owned(),
        annotation: NarrativeMediaDeltaAnnotationInput {
            annotation_id: "ann-qa-1".to_owned(),
            author: "loc-qa".to_owned(),
            logical_tick: 88,
            body: "字幕换行符与标点核验通过".to_owned(),
            linked_risk_code: Some("W_DELTA_DURATION_DRIFT".to_owned()),
        },
    })
    .expect("add annotation");
    let snap = vm.snapshot();

    let json_fresh = format_narrative_media_delta_patch_view_json(&snap);
    let mut json_buf = String::from("stale-prefix");
    format_narrative_media_delta_patch_view_json_into(&snap, &mut json_buf);
    assert_eq!(json_fresh, json_buf);
    assert!(json_buf.ends_with('\n') && !json_buf.contains('\r'));

    let ron_fresh = format_narrative_media_delta_patch_view_ron(&snap);
    let mut ron_buf = String::from("stale-prefix");
    format_narrative_media_delta_patch_view_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron_fresh, ron_buf);
    assert!(ron_buf.ends_with('\n') && !ron_buf.contains('\r'));

    let summary_fresh = format_narrative_media_delta_patch_summary(&snap);
    let mut summary_buf = String::from("stale");
    format_narrative_media_delta_patch_summary_into(&snap, &mut summary_buf);
    assert_eq!(summary_fresh, summary_buf);
    assert!(summary_fresh.contains("NarrativeMediaDeltaPatchView v1"));

    assert_eq!(
        parse_narrative_media_delta_patch_view_json_strict(&json_fresh).expect("json roundtrip"),
        snap
    );
    assert_eq!(
        parse_narrative_media_delta_patch_view_ron_strict(&ron_fresh).expect("ron roundtrip"),
        snap
    );

    // 拒绝未知字段
    let bad_unknown = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue_field\":true",
        1,
    );
    assert!(matches!(
        parse_narrative_media_delta_patch_view_json_strict(&bad_unknown),
        Err(NarrativeMediaDeltaPatchCodecError::UnknownField { .. })
    ));

    // 拒绝重复字段
    let bad_dup = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_narrative_media_delta_patch_view_json_strict(&bad_dup),
        Err(NarrativeMediaDeltaPatchCodecError::DuplicateField { .. })
    ));

    // 拒绝缺失字段
    let bad_missing = json_fresh.replacen("\"view_revision\":1,", "", 1);
    assert!(matches!(
        parse_narrative_media_delta_patch_view_json_strict(&bad_missing),
        Err(NarrativeMediaDeltaPatchCodecError::MissingField { .. })
    ));

    // 拒绝不支持的版本号
    let bad_ver = json_fresh.replacen("\"schema_version\":1", "\"schema_version\":42", 1);
    assert!(matches!(
        parse_narrative_media_delta_patch_view_json_strict(&bad_ver),
        Err(
            NarrativeMediaDeltaPatchCodecError::UnsupportedSchemaVersion {
                found: 42,
                expected: 1
            }
        )
    ));

    // 拒绝摘要篡改（JSON 与 RON）
    let mut tampered = snap.view_digest_blake3.clone();
    let flip = if tampered.starts_with('a') { "b" } else { "a" };
    tampered.replace_range(0..1, flip);
    let bad_digest_json = json_fresh.replace(&snap.view_digest_blake3, &tampered);
    assert!(matches!(
        parse_narrative_media_delta_patch_view_json_strict(&bad_digest_json),
        Err(NarrativeMediaDeltaPatchCodecError::DigestMismatch { .. })
    ));
    let bad_digest_ron = ron_fresh.replace(&snap.view_digest_blake3, &tampered);
    assert!(matches!(
        parse_narrative_media_delta_patch_view_ron_strict(&bad_digest_ron),
        Err(NarrativeMediaDeltaPatchCodecError::DigestMismatch { .. })
    ));
}
