//! 无头集成测试：确定性时间线增量压缩编解码器、关键帧二分随机定位、
//! AI-First 预算受控诊断导出（JSON / RON / Markdown）与畸形输入零 panic 校验。

use unbound_engine_core::{EngineApp, Inspectable, Stage, Vec2, Vec3, set_parent};
use unbound_engine_inspector::{
    CompressedTimeline, DiagnosticExportBudget, DiagnosticExportBundle, DiagnosticExportFormat,
    EntityName, EntityQuery, HeadlessCommand, HeadlessInspector, InspectorComponentRegistry,
    InspectorError, TIMELINE_CODEC_SCHEMA_VERSION, TimelineCodecConfig, TimelineEncoder,
    WorldSummary, export_timeline_diagnostic,
};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct KinematicState {
    position: Vec3,
    velocity: Vec2,
    #[inspect(min = 0.0, max = 100.0, step = 0.5)]
    energy: f32,
    active: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct TelemetryTag {
    group: String,
    #[inspect(read_only)]
    serial: u64,
    priority: i32,
}

fn build_inspector() -> HeadlessInspector {
    let mut reg = InspectorComponentRegistry::new();
    reg.register::<KinematicState>();
    reg.register::<TelemetryTag>();
    HeadlessInspector::with_registry(reg)
}

/// 运行确定性无头仿真并采集多帧完整 [`WorldSummary`] 序列。
/// 包含静态实体、每帧移动实体、中途生成实体、组件增删与中途销毁实体。
fn record_headless_timeline(frame_count: usize) -> Vec<WorldSummary> {
    let inspector = build_inspector();
    let mut app = EngineApp::new();
    app.add_system(Stage::FixedUpdate, "step_kinematics", |ctx| {
        ctx.world
            .for_each_deterministic_mut::<KinematicState>(|_entity, k| {
                if k.active {
                    k.position.x += k.velocity.x;
                    k.position.y += k.velocity.y;
                    k.energy = (k.energy - 0.25).max(0.0);
                }
            });
    });

    // 多个静态背景实体 + 少量动态实体，便于验证增量压缩比。
    let root = app.world_mut().spawn((
        EntityName::new("RootAnchor"),
        KinematicState {
            position: Vec3::new(0.0, 0.0, 0.0),
            velocity: Vec2::new(0.0, 0.0),
            energy: 100.0,
            active: false,
        },
        TelemetryTag {
            group: "static_env".to_owned(),
            serial: 1,
            priority: 1,
        },
    ));

    for idx in 0..8_u64 {
        let static_ent = app.world_mut().spawn((
            EntityName::new(format!("StaticProp_{idx:02}")),
            KinematicState {
                position: Vec3::new(idx as f32 * 2.0, 0.0, -1.0),
                velocity: Vec2::new(0.0, 0.0),
                energy: 50.0,
                active: false,
            },
            TelemetryTag {
                group: "static_env".to_owned(),
                serial: 100 + idx,
                priority: 2,
            },
        ));
        let _ = set_parent(app.world_mut(), static_ent, root, None);
    }

    let runner = app.world_mut().spawn((
        EntityName::new("ActiveRunner"),
        KinematicState {
            position: Vec3::new(1.0, 2.0, 0.0),
            velocity: Vec2::new(0.5, 0.25),
            energy: 80.0,
            active: true,
        },
        TelemetryTag {
            group: "agents".to_owned(),
            serial: 200,
            priority: 10,
        },
    ));

    let mut transient = None;
    let mut frames = Vec::with_capacity(frame_count);

    for step_idx in 0..frame_count {
        if step_idx == 6 {
            let spawned = app.world_mut().spawn((
                EntityName::new("TransientProbe"),
                KinematicState {
                    position: Vec3::new(10.0, 5.0, 0.0),
                    velocity: Vec2::new(-0.25, 0.5),
                    energy: 20.0,
                    active: true,
                },
            ));
            transient = Some(spawned);
        }
        if step_idx == 9
            && let Some(probe) = transient
        {
            let _ = app.world_mut().insert_one(
                probe,
                TelemetryTag {
                    group: "probes".to_owned(),
                    serial: 300,
                    priority: 5,
                },
            );
        }
        if step_idx == 13
            && let Some(probe) = transient
        {
            let _ = app.world_mut().remove_one::<TelemetryTag>(probe);
        }
        if step_idx == 17
            && let Some(probe) = transient.take()
        {
            let _ = app.world_mut().despawn(probe);
        }
        if step_idx == 11
            && let Ok(mut name) = app.world_mut().get_mut::<EntityName>(runner)
        {
            name.0 = "ActiveRunner_Phase2".to_owned();
        }

        let _ = inspector
            .execute(&mut app, HeadlessCommand::StepFixedTicks { ticks: 1 })
            .expect("step fixed tick must succeed");
        let summary = inspector
            .inspect_world(&app, &EntityQuery::default())
            .expect("inspect world must succeed");
        frames.push(summary);
    }

    frames
}

#[test]
fn keyframe_and_delta_lossless_roundtrip_and_zero_interval_normalization() {
    let raw_frames = record_headless_timeline(25);

    // 1. 非法 0 间隔必须自动归一化为 1（全关键帧模式）。
    let normalized_cfg = TimelineCodecConfig::new(0);
    assert_eq!(normalized_cfg.normalized_keyframe_interval(), 1);
    let all_kf = CompressedTimeline::encode(&raw_frames, normalized_cfg)
        .expect("encode with interval=0 must succeed");
    assert_eq!(all_kf.keyframe_interval, 1);
    assert_eq!(all_kf.keyframe_count(), raw_frames.len());
    assert_eq!(all_kf.delta_frame_count(), 0);
    assert_eq!(
        all_kf.decode_all().expect("decode all keyframes"),
        raw_frames
    );

    // 2. 周期关键帧（interval = 6）+ 增量补丁无损往返校验。
    let compressed = CompressedTimeline::encode(&raw_frames, TimelineCodecConfig::new(6))
        .expect("encode with interval=6 must succeed");
    assert_eq!(compressed.schema_version, TIMELINE_CODEC_SCHEMA_VERSION);
    assert_eq!(compressed.keyframe_interval, 6);
    assert_eq!(compressed.len(), 25);
    assert_eq!(compressed.keyframe_count(), 5); // 帧下标 0, 6, 12, 18, 24
    assert_eq!(compressed.delta_frame_count(), 20);
    assert_eq!(compressed.tick_range(), Some((1, 25)));

    let decoded = compressed.decode_all().expect("decode_all must succeed");
    assert_eq!(decoded, raw_frames);

    // 3. 确定性统计摘要校验：存在大量静态实体时应体现显著压缩收益。
    let stats = compressed.stats().expect("stats must succeed");
    assert_eq!(stats.total_frames, 25);
    assert_eq!(stats.keyframe_count, 5);
    assert_eq!(stats.delta_frame_count, 20);
    assert_eq!(stats.keyframe_interval, 6);
    assert!(stats.raw_estimated_bytes > 0);
    assert!(stats.compressed_bytes > 0);
    assert!(
        stats.compressed_bytes < stats.raw_estimated_bytes,
        "expected delta compression savings: compressed={} >= raw={}",
        stats.compressed_bytes,
        stats.raw_estimated_bytes
    );
    assert!(stats.compression_ratio > 0.0 && stats.compression_ratio < 1.0);
    assert!(stats.space_savings_ratio() > 0.0);

    // 4. 二进制 / JSON / RON 全链路往返无损一致。
    let wire_bytes = compressed.to_bytes().expect("to_bytes");
    let from_wire = CompressedTimeline::from_bytes(&wire_bytes).expect("from_bytes");
    assert_eq!(from_wire, compressed);
    assert_eq!(from_wire.decode_all().expect("decode wire"), raw_frames);

    let json_text = compressed.to_json().expect("to_json");
    let from_json = CompressedTimeline::from_json(&json_text).expect("from_json");
    assert_eq!(from_json, compressed);

    let ron_text = compressed.to_ron().expect("to_ron");
    let from_ron = CompressedTimeline::from_ron(&ron_text).expect("from_ron");
    assert_eq!(from_ron, compressed);
}

#[test]
fn random_access_tick_reconstruction_matches_full_snapshots() {
    let raw_frames = record_headless_timeline(22);

    // 构造稀疏非连续 tick 时间线（取奇数步：tick 1, 3, 5, ..., 21），验证任意 tick 二分定位。
    let sparse_frames: Vec<WorldSummary> = raw_frames
        .iter()
        .enumerate()
        .filter(|(idx, _)| idx.is_multiple_of(2))
        .map(|(_, frame)| frame.clone())
        .collect();

    let mut encoder = TimelineEncoder::new(TimelineCodecConfig::new(4));
    for frame in &sparse_frames {
        encoder
            .push_frame(frame.clone())
            .expect("push_frame must succeed");
    }
    let compressed = encoder.finish().expect("finish must succeed");

    // 乱序随机访问每一个已录制的 tick，校验与全量快照逐字段完全一致。
    let probe_order = [21_u64, 1, 13, 7, 19, 3, 9, 15, 5, 11, 17];
    for tick in probe_order {
        let reconstructed = compressed
            .reconstruct_tick(tick)
            .expect("reconstruct existing tick");
        let expected = sparse_frames
            .iter()
            .find(|f| f.tick == tick)
            .expect("expected snapshot");
        assert_eq!(&reconstructed, expected, "mismatch at tick {tick}");
    }

    // 越界与缺失 tick 返回结构化 tick_out_of_range 错误且不 panic。
    for missing_tick in [0_u64, 2, 10, 22, 999] {
        let err = compressed
            .reconstruct_tick(missing_tick)
            .expect_err("missing tick must fail");
        assert!(
            matches!(
                err,
                InspectorError::TimelineCodec {
                    kind: "tick_out_of_range",
                    ..
                }
            ),
            "unexpected error for tick {missing_tick}: {err:?}"
        );
    }

    // 空时间线随机定位返回 tick_out_of_range。
    let empty = CompressedTimeline::encode(&[], TimelineCodecConfig::default())
        .expect("encode empty timeline");
    assert!(empty.is_empty());
    assert_eq!(empty.tick_range(), None);
    let err = empty.reconstruct_tick(0).expect_err("empty timeline seek");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "tick_out_of_range",
            ..
        }
    ));
}

#[test]
fn diagnostic_export_budget_truncation_all_formats_and_empty_timeline() {
    let raw_frames = record_headless_timeline(15);
    let compressed = CompressedTimeline::encode(&raw_frames, TimelineCodecConfig::new(5))
        .expect("encode timeline");

    // 1. 无上限导出：三种格式均不截断，且 JSON/RON 可解析回结构化导出包。
    for format in [
        DiagnosticExportFormat::Json,
        DiagnosticExportFormat::Ron,
        DiagnosticExportFormat::Markdown,
    ] {
        let out = compressed
            .export_diagnostic(format, DiagnosticExportBudget::unlimited())
            .expect("unlimited export");
        assert_eq!(out.format, format);
        assert!(!out.metadata.truncated);
        assert!(!out.metadata.byte_budget_exceeded);
        assert_eq!(out.metadata.total_frames, 15);
        assert_eq!(out.metadata.exported_frames, 15);
        assert_eq!(out.metadata.omitted_frames, 0);
        assert_eq!(out.metadata.omitted_entities, 0);
        assert_eq!(out.metadata.tick_range, Some((1, 15)));
        assert_eq!(out.byte_len, out.payload.len());

        match format {
            DiagnosticExportFormat::Json => {
                let parsed: DiagnosticExportBundle =
                    serde_json::from_str(&out.payload).expect("valid JSON bundle");
                assert_eq!(parsed.metadata, out.metadata);
                assert_eq!(parsed.frames.len(), 15);
            }
            DiagnosticExportFormat::Ron => {
                let parsed: DiagnosticExportBundle =
                    ron::from_str(&out.payload).expect("valid RON bundle");
                assert_eq!(parsed.metadata, out.metadata);
                assert_eq!(parsed.frames.len(), 15);
            }
            DiagnosticExportFormat::Markdown => {
                assert!(
                    out.payload
                        .contains("# Unbound Engine Timeline Diagnostic Export")
                );
                assert!(out.payload.contains("## Frame tick=1 (keyframe)"));
                assert!(out.payload.contains("## Frame tick=2 (delta)"));
            }
        }
    }

    // 2. max_frames + max_entities_per_frame 预算截断：精确标注 omitted_frames 与 omitted_entities。
    let capped_budget = DiagnosticExportBudget::unlimited()
        .with_max_frames(Some(4))
        .with_max_entities_per_frame(Some(3));
    let capped_json =
        export_timeline_diagnostic(&compressed, DiagnosticExportFormat::Json, capped_budget)
            .expect("capped json export");
    assert!(capped_json.metadata.truncated);
    assert!(!capped_json.metadata.byte_budget_exceeded);
    assert_eq!(capped_json.metadata.exported_frames, 4);
    assert_eq!(capped_json.metadata.omitted_frames, 11);
    let expected_omitted_entities: usize = raw_frames[..4]
        .iter()
        .map(|f| f.entities.len().saturating_sub(3))
        .sum();
    assert_eq!(
        capped_json.metadata.omitted_entities,
        expected_omitted_entities
    );
    let parsed_capped: DiagnosticExportBundle =
        serde_json::from_str(&capped_json.payload).expect("parse capped json");
    assert_eq!(parsed_capped.frames.len(), 4);
    for frame in &parsed_capped.frames {
        assert_eq!(frame.entities.len(), 3);
    }

    // 3. 中等 max_bytes 与极限小 max_bytes（0 / 1 / 16 / 64 / 512 字节）：零 panic 且严格满足字节上限。
    for format in [
        DiagnosticExportFormat::Json,
        DiagnosticExportFormat::Ron,
        DiagnosticExportFormat::Markdown,
    ] {
        for byte_limit in [0_usize, 1, 16, 64, 512, 2048] {
            let budget = DiagnosticExportBudget::unlimited().with_max_bytes(Some(byte_limit));
            let out_a = compressed
                .export_diagnostic(format, budget)
                .expect("byte-capped export a");
            let out_b = compressed
                .export_diagnostic(format, budget)
                .expect("byte-capped export b");
            assert_eq!(out_a, out_b, "repeated export must be byte-identical");
            assert!(
                out_a.byte_len <= byte_limit,
                "format={format:?}, limit={byte_limit}, actual={}",
                out_a.byte_len
            );
            assert_eq!(out_a.byte_len, out_a.payload.len());
            assert!(out_a.metadata.truncated);
            assert!(out_a.metadata.byte_budget_exceeded);
        }
    }

    // 4. 空时间线导出（含无上限与极限小预算）。
    let empty = CompressedTimeline::encode(&[], TimelineCodecConfig::default())
        .expect("encode empty timeline");
    for format in [
        DiagnosticExportFormat::Json,
        DiagnosticExportFormat::Ron,
        DiagnosticExportFormat::Markdown,
    ] {
        let ok_empty = empty
            .export_diagnostic(format, DiagnosticExportBudget::unlimited())
            .expect("empty unlimited export");
        assert!(!ok_empty.metadata.truncated);
        assert_eq!(ok_empty.metadata.total_frames, 0);
        assert_eq!(ok_empty.metadata.exported_frames, 0);
        assert_eq!(ok_empty.metadata.omitted_frames, 0);
        assert_eq!(ok_empty.metadata.tick_range, None);

        let tiny_empty = empty
            .export_diagnostic(
                format,
                DiagnosticExportBudget::unlimited().with_max_bytes(Some(8)),
            )
            .expect("empty tiny budget export");
        assert!(tiny_empty.byte_len <= 8);
        assert!(tiny_empty.metadata.truncated);
        assert!(tiny_empty.metadata.byte_budget_exceeded);
    }
}

#[test]
fn malformed_corrupt_truncated_and_incompatible_inputs_never_panic() {
    let raw_frames = record_headless_timeline(8);
    let compressed = CompressedTimeline::encode(&raw_frames, TimelineCodecConfig::new(4))
        .expect("encode timeline");
    let valid_bytes = compressed.to_bytes().expect("to_bytes");

    // 1. 截断二进制头与截断负载。
    for cut in [0_usize, 4, 16, 47, 48, valid_bytes.len() - 1] {
        let err = CompressedTimeline::from_bytes(&valid_bytes[..cut])
            .expect_err("truncated bytes must error");
        assert!(
            matches!(
                err,
                InspectorError::TimelineCodec {
                    kind: "truncated_input",
                    ..
                }
            ),
            "expected truncated_input for cut={cut}, got {err:?}"
        );
    }

    // 2. 尾部追加垃圾字节。
    let mut with_trailing = valid_bytes.clone();
    with_trailing.push(0xFF);
    let err = CompressedTimeline::from_bytes(&with_trailing).expect_err("trailing bytes");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "corrupt_payload",
            ..
        }
    ));

    // 3. 魔数损坏。
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] ^= 0xAA;
    let err = CompressedTimeline::from_bytes(&bad_magic).expect_err("bad magic");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "corrupt_payload",
            ..
        }
    ));

    // 4. 不兼容版本号（二进制与 JSON）。
    let mut bad_ver = valid_bytes.clone();
    bad_ver[8..12].copy_from_slice(&999_u32.to_le_bytes());
    let err = CompressedTimeline::from_bytes(&bad_ver).expect_err("bad binary version");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "unsupported_version",
            ..
        }
    ));

    let mut bad_ver_obj = compressed.clone();
    bad_ver_obj.schema_version = 42;
    let bad_ver_json = serde_json::to_string(&bad_ver_obj).expect("serialize bad version");
    let err = CompressedTimeline::from_json(&bad_ver_json).expect_err("bad json version");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "unsupported_version",
            ..
        }
    ));

    // 5. 二进制负载单比特翻转（BLAKE3 校验失败）。
    let mut flipped = valid_bytes.clone();
    let last_idx = flipped.len() - 1;
    flipped[last_idx] ^= 0x01;
    let err = CompressedTimeline::from_bytes(&flipped).expect_err("bit-flipped payload");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "corrupt_payload",
            ..
        }
    ));

    // 6. 畸形 / 截断 JSON 与 RON 字符串零 panic。
    for bad_text in ["", "{", "{\"schema_version\":1", "not-json-at-all", "((("] {
        assert!(CompressedTimeline::from_json(bad_text).is_err());
        assert!(CompressedTimeline::from_ron(bad_text).is_err());
    }

    // 7. 篡改 payload_blake3 校验失败。
    let mut tampered = compressed.clone();
    tampered.payload_blake3 = "0".repeat(64);
    let err = tampered.validate().expect_err("tampered blake3");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "corrupt_payload",
            ..
        }
    ));

    // 8. 非严格递增 tick 编码返回 invalid_timeline。
    let dup_frames = vec![raw_frames[0].clone(), raw_frames[0].clone()];
    let err = CompressedTimeline::encode(&dup_frames, TimelineCodecConfig::new(4))
        .expect_err("duplicate tick must error");
    assert!(matches!(
        err,
        InspectorError::TimelineCodec {
            kind: "invalid_timeline",
            ..
        }
    ));
}

#[test]
fn dual_run_byte_for_byte_determinism_blake3() {
    let run_a_frames = record_headless_timeline(20);
    let run_b_frames = record_headless_timeline(20);

    let timeline_a = CompressedTimeline::encode(&run_a_frames, TimelineCodecConfig::new(5))
        .expect("encode run A");
    let timeline_b = CompressedTimeline::encode(&run_b_frames, TimelineCodecConfig::new(5))
        .expect("encode run B");

    // 二进制、JSON、RON 均逐字节一致且 BLAKE3 摘要完全相等。
    let bytes_a = timeline_a.to_bytes().expect("bytes A");
    let bytes_b = timeline_b.to_bytes().expect("bytes B");
    assert_eq!(bytes_a, bytes_b);
    assert_eq!(blake3::hash(&bytes_a), blake3::hash(&bytes_b));

    let json_a = timeline_a.to_json().expect("json A");
    let json_b = timeline_b.to_json().expect("json B");
    assert_eq!(json_a, json_b);

    let ron_a = timeline_a.to_ron().expect("ron A");
    let ron_b = timeline_b.to_ron().expect("ron B");
    assert_eq!(ron_a, ron_b);

    // 三种诊断导出格式（无上限 + 预算截断）双跑逐字节一致。
    let budgets = [
        DiagnosticExportBudget::unlimited(),
        DiagnosticExportBudget::unlimited()
            .with_max_frames(Some(7))
            .with_max_entities_per_frame(Some(4))
            .with_max_bytes(Some(1536)),
    ];
    for budget in budgets {
        for format in [
            DiagnosticExportFormat::Json,
            DiagnosticExportFormat::Ron,
            DiagnosticExportFormat::Markdown,
        ] {
            let exp_a = timeline_a
                .export_diagnostic(format, budget)
                .expect("export A");
            let exp_b = timeline_b
                .export_diagnostic(format, budget)
                .expect("export B");
            assert_eq!(exp_a.payload.as_bytes(), exp_b.payload.as_bytes());
            assert_eq!(exp_a.payload_blake3, exp_b.payload_blake3);
            assert_eq!(exp_a.metadata, exp_b.metadata);
        }
    }
}
