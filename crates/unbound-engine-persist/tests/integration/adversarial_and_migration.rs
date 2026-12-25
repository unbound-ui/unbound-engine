//! `unbound-engine-persist` Schema 迁移链、规范化 RON 字节稳定性与畸形数据对抗测试。
//!
//! 100% 纯 CPU 无头确定性测试，不依赖墙钟或无序集合。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, ENVELOPE_FIXED_HEADER_LEN, ENVELOPE_VERSION, MigrationRegistry, PayloadEncoding,
    PersistError, PersistentId, PersistentIdGenerator, SaveCodec, SaveData, SaveSlotStore,
    SchemaMigrator, SlotPreview, canonicalize_ron_typed, compute_content_digest,
    compute_content_digest_hex, decode_envelope, decode_payload, encode_envelope, encode_payload,
    parse_ron_strict, parse_ron_strict_bytes, to_canonical_ron, verify_envelope_integrity,
    verify_ron_roundtrip_stability,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordV1 {
    pid: PersistentId,
    name: String,
    hp: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordV2 {
    pid: PersistentId,
    name: String,
    hp: u64,
    active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordV3 {
    pid: PersistentId,
    name: String,
    hp: u64,
    active: bool,
    tags: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordV4 {
    pid: PersistentId,
    name: String,
    hp: u64,
    active: bool,
    tags: BTreeSet<String>,
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransformSpec {
    translation: (f32, f32, f32),
    scale: (f32, f32, f32),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ComponentSpec {
    Transform(TransformSpec),
    Label { text: String, priority: u32 },
    Marker,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrefabNode {
    id: u64,
    name: String,
    enabled: bool,
    tags: BTreeSet<String>,
    components: Vec<ComponentSpec>,
    attributes: BTreeMap<String, f32>,
    parent: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SceneDocument {
    schema_version: u32,
    scene_name: String,
    prefabs: BTreeMap<String, PrefabNode>,
    flags: BTreeSet<String>,
}

fn build_v1_to_v4_registry() -> MigrationRegistry {
    let mut reg = MigrationRegistry::new();
    reg.register_typed_named::<SaveData<RecordV1>, SaveData<RecordV2>, _>(
        1,
        "v1_to_v2_widen_hp_and_add_active",
        |old| {
            Ok(SaveData {
                schema_version: 2,
                next_persistent_id: old.next_persistent_id,
                payload: RecordV2 {
                    pid: old.payload.pid,
                    name: old.payload.name,
                    hp: u64::from(old.payload.hp),
                    active: true,
                },
            })
        },
    )
    .register_typed_named::<SaveData<RecordV2>, SaveData<RecordV3>, _>(
        2,
        "v2_to_v3_seed_default_tags",
        |old| {
            let mut tags = BTreeSet::new();
            tags.insert(String::from("migrated"));
            tags.insert(String::from("legacy_v1"));
            Ok(SaveData {
                schema_version: 3,
                next_persistent_id: old.next_persistent_id,
                payload: RecordV3 {
                    pid: old.payload.pid,
                    name: old.payload.name,
                    hp: old.payload.hp,
                    active: old.payload.active,
                    tags,
                },
            })
        },
    )
    .register_typed_named::<SaveData<RecordV3>, SaveData<RecordV4>, _>(
        3,
        "v3_to_v4_attach_metadata",
        |old| {
            let mut metadata = BTreeMap::new();
            metadata.insert(String::from("origin"), String::from("v1"));
            metadata.insert(String::from("tier"), String::from("upgraded"));
            Ok(SaveData {
                schema_version: 4,
                next_persistent_id: old.next_persistent_id,
                payload: RecordV4 {
                    pid: old.payload.pid,
                    name: old.payload.name,
                    hp: old.payload.hp,
                    active: old.payload.active,
                    tags: old.payload.tags,
                    metadata,
                },
            })
        },
    );
    reg
}

fn sample_v1_dto() -> SaveData<RecordV1> {
    let mut id_gen = PersistentIdGenerator::new();
    let Some(pid) = id_gen.next_id() else {
        panic!("failed to allocate persistent id");
    };
    SaveData::new(
        1,
        &id_gen,
        RecordV1 {
            pid,
            name: String::from("core_unit"),
            hp: 250,
        },
    )
}

fn sample_preview() -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("chapter"), String::from("02"));
    tags.insert(String::from("mode"), String::from("headless"));
    SlotPreview {
        label: String::from("migration_chain_slot"),
        playtime_ticks: 4800,
        saved_epoch_secs: 0,
        tags,
    }
}

fn sample_scene_document() -> SceneDocument {
    let mut root_tags = BTreeSet::new();
    root_tags.insert(String::from("static"));
    root_tags.insert(String::from("world_root"));

    let mut root_attrs = BTreeMap::new();
    root_attrs.insert(String::from("friction"), 0.75);
    root_attrs.insert(String::from("gravity_scale"), 1.0);

    let mut child_tags = BTreeSet::new();
    child_tags.insert(String::from("dynamic"));
    child_tags.insert(String::from("interactable"));

    let mut child_attrs = BTreeMap::new();
    child_attrs.insert(String::from("mass"), 12.5);
    child_attrs.insert(String::from("restitution"), 0.25);

    let mut prefabs = BTreeMap::new();
    prefabs.insert(
        String::from("hero_rig"),
        PrefabNode {
            id: 2,
            name: String::from("Hero"),
            enabled: true,
            tags: child_tags,
            components: vec![
                ComponentSpec::Transform(TransformSpec {
                    translation: (1.5, 2.0, -4.25),
                    scale: (1.0, 1.0, 1.0),
                }),
                ComponentSpec::Label {
                    text: String::from("Unit-A"),
                    priority: 10,
                },
                ComponentSpec::Marker,
            ],
            attributes: child_attrs,
            parent: Some(1),
        },
    );
    prefabs.insert(
        String::from("arena_floor"),
        PrefabNode {
            id: 1,
            name: String::from("Floor"),
            enabled: true,
            tags: root_tags,
            components: vec![ComponentSpec::Transform(TransformSpec {
                translation: (0.0, 0.0, 0.0),
                scale: (50.0, 1.0, 50.0),
            })],
            attributes: root_attrs,
            parent: None,
        },
    );

    let mut flags = BTreeSet::new();
    flags.insert(String::from("deterministic"));
    flags.insert(String::from("headless_ready"));

    SceneDocument {
        schema_version: 1,
        scene_name: String::from("sandbox_arena"),
        prefabs,
        flags,
    }
}

#[test]
fn schema_migrator_multi_hop_dry_run_and_structured_report() {
    let registry = build_v1_to_v4_registry();
    let migrator = SchemaMigrator::new(&registry, 4);
    assert_eq!(migrator.target_version(), 4);
    assert!(migrator.validate_range(1).is_ok());

    let Ok(plan) = migrator.plan(1) else {
        panic!("expected valid v1->v4 migration plan");
    };
    assert!(!plan.is_noop());
    assert_eq!(plan.hop_count(), 3);
    assert_eq!(plan.version_path, vec![1, 2, 3, 4]);
    assert_eq!(
        plan.step_labels,
        vec![
            Some(String::from("v1_to_v2_widen_hp_and_add_active")),
            Some(String::from("v2_to_v3_seed_default_tags")),
            Some(String::from("v3_to_v4_attach_metadata")),
        ]
    );

    let v1_dto = sample_v1_dto();
    let preview = sample_preview();

    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        let v1_codec = SaveCodec::<SaveData<RecordV1>>::new(1, encoding, ChecksumKind::Blake3);
        let Ok(v1_envelope) = v1_codec.encode(&v1_dto, &preview) else {
            panic!("encode v1 envelope failed");
        };
        let v1_envelope_snapshot = v1_envelope.clone();

        // Dry-run on envelope without mutating bytes or touching disk.
        let Ok(dry_report) = migrator.dry_run_envelope_as::<SaveData<RecordV4>>(&v1_envelope)
        else {
            panic!("dry_run_envelope_as failed");
        };
        assert_eq!(v1_envelope, v1_envelope_snapshot);
        assert!(dry_report.dry_run);
        assert!(!dry_report.is_noop());
        assert_eq!(dry_report.from_version, 1);
        assert_eq!(dry_report.target_version, 4);
        assert_eq!(dry_report.encoding, encoding);
        assert_eq!(dry_report.version_path, vec![1, 2, 3, 4]);
        assert_eq!(dry_report.step_count(), 3);
        assert_eq!(dry_report.steps[0].from_version, 1);
        assert_eq!(dry_report.steps[0].to_version, 2);
        assert_eq!(dry_report.steps[1].from_version, 2);
        assert_eq!(dry_report.steps[1].to_version, 3);
        assert_eq!(dry_report.steps[2].from_version, 3);
        assert_eq!(dry_report.steps[2].to_version, 4);
        assert_eq!(dry_report.initial_digest, dry_report.steps[0].input_digest);
        assert_eq!(
            dry_report.steps[0].output_digest,
            dry_report.steps[1].input_digest
        );
        assert_eq!(
            dry_report.steps[1].output_digest,
            dry_report.steps[2].input_digest
        );
        assert_eq!(dry_report.steps[2].output_digest, dry_report.final_digest);
        assert_eq!(dry_report.initial_digest_hex().len(), 64);
        assert_eq!(dry_report.final_digest_hex().len(), 64);

        // Actual envelope upgrade must produce identical final digest and clean v4 load.
        let Ok((v4_envelope, exec_report)) =
            migrator.migrate_envelope(&v1_envelope, ChecksumKind::Blake3)
        else {
            panic!("migrate_envelope failed");
        };
        assert!(!exec_report.dry_run);
        assert_eq!(exec_report.version_path, dry_report.version_path);
        assert_eq!(exec_report.steps, dry_report.steps);
        assert_eq!(exec_report.initial_digest, dry_report.initial_digest);
        assert_eq!(exec_report.final_digest, dry_report.final_digest);

        let v4_codec = SaveCodec::<SaveData<RecordV4>>::new(4, encoding, ChecksumKind::Blake3);
        let Ok((loaded, noop_report)) = v4_codec.decode_with_report(&v4_envelope) else {
            panic!("decode upgraded v4 envelope failed");
        };
        assert_eq!(loaded.migrated_from, None);
        assert!(noop_report.is_noop());
        assert_eq!(noop_report.version_path, vec![4]);
        assert_eq!(loaded.data.schema_version, 4);
        assert_eq!(loaded.data.payload.hp, 250);
        assert!(loaded.data.payload.active);
        assert!(loaded.data.payload.tags.contains("migrated"));
        assert_eq!(
            loaded
                .data
                .payload
                .metadata
                .get("origin")
                .map(String::as_str),
            Some("v1")
        );
    }

    // Dry-run against an on-disk slot leaves the file untouched byte-for-byte.
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let store = SaveSlotStore::new(temp_dir.path());
    let v1_codec =
        SaveCodec::<SaveData<RecordV1>>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    assert!(
        store
            .write_save("dry_run_slot", &v1_codec, &v1_dto, &preview)
            .is_ok()
    );
    let Ok(slot_path) = store.primary_path("dry_run_slot") else {
        panic!("primary_path failed");
    };
    let Ok(before_bytes) = fs::read(&slot_path) else {
        panic!("read slot before dry_run failed");
    };
    assert!(migrator.dry_run_envelope(&before_bytes).is_ok());
    let Ok(after_bytes) = fs::read(&slot_path) else {
        panic!("read slot after dry_run failed");
    };
    assert_eq!(before_bytes, after_bytes);
}

#[test]
fn schema_migrator_rejects_downgrades_gaps_cycles_and_future_versions() {
    // 1. Direct downgrade edge registration via try_register_*_named.
    let mut reg = MigrationRegistry::new();
    assert!(matches!(
        reg.try_register_raw_named(3, 2, "downgrade", |_, b| Ok(b.to_vec())),
        Err(PersistError::MigrationDowngrade { from: 3, to: 2 })
    ));
    assert!(matches!(
        reg.try_register_raw_named(2, 2, "self_loop", |_, b| Ok(b.to_vec())),
        Err(PersistError::MigrationCycle { version: 2 })
    ));

    // 2. Non-cyclic downgrade edge via register_jump_raw is caught during plan and dry-run.
    let mut downgrade_reg = MigrationRegistry::new();
    downgrade_reg.register_jump_raw(2, 1, |_, b| Ok(b.to_vec()));
    let downgrade_migrator = SchemaMigrator::new(&downgrade_reg, 3);
    assert!(matches!(
        downgrade_migrator.plan(2),
        Err(PersistError::MigrationDowngrade { from: 2, to: 1 })
    ));
    assert!(matches!(
        downgrade_migrator.dry_run_payload(2, PayloadEncoding::Ron, b"()"),
        Err(PersistError::MigrationDowngrade { from: 2, to: 1 })
    ));

    // 3. Version gap (missing v2 -> v3).
    let mut gap_reg = MigrationRegistry::new();
    gap_reg.register_raw_named(1, "v1_to_v2", |_, b| Ok(b.to_vec()));
    let gap_migrator = SchemaMigrator::new(&gap_reg, 3);
    assert!(matches!(
        gap_migrator.plan(1),
        Err(PersistError::MissingMigration { from: 2, to: 3 })
    ));
    assert!(matches!(
        gap_migrator.dry_run_payload(1, PayloadEncoding::Ron, b"()"),
        Err(PersistError::MissingMigration { from: 2, to: 3 })
    ));

    // 4. Future source version (> target) rejected as VersionTooNew.
    assert!(matches!(
        gap_migrator.plan(5),
        Err(PersistError::VersionTooNew {
            found: 5,
            current: 3
        })
    ));

    // 5. Dry-run type mismatch fails cleanly with structured RonDecode error.
    let valid_reg = build_v1_to_v4_registry();
    let v4_migrator = SchemaMigrator::new(&valid_reg, 4);
    let v1_codec =
        SaveCodec::<SaveData<RecordV1>>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let Ok(v1_env) = v1_codec.encode(&sample_v1_dto(), &sample_preview()) else {
        panic!("encode v1 failed");
    };
    let wrong_target = v4_migrator.dry_run_envelope_as::<SaveData<RecordV1>>(&v1_env);
    assert!(matches!(wrong_target, Err(PersistError::RonDecode { .. })));
}

#[test]
fn canonical_ron_roundtrip_is_byte_and_blake3_identical() {
    let scene = sample_scene_document();

    // Direct encode -> decode -> encode -> decode stability verification.
    let Ok(doc_first) = verify_ron_roundtrip_stability(&scene, "sandbox_arena.scene.ron") else {
        panic!("verify_ron_roundtrip_stability failed");
    };
    assert!(!doc_first.text.contains("\r\n"));
    assert_eq!(
        doc_first.digest,
        compute_content_digest(doc_first.as_bytes())
    );
    assert_eq!(
        doc_first.digest_hex,
        compute_content_digest_hex(doc_first.as_bytes())
    );

    // Reload -> save -> reload again and verify 100% byte-for-byte identity.
    let Ok(reloaded): Result<SceneDocument, _> =
        parse_ron_strict_bytes(doc_first.as_bytes(), "reload.scene.ron")
    else {
        panic!("reload parse failed");
    };
    let Ok(doc_second) = to_canonical_ron(&reloaded) else {
        panic!("second canonical encode failed");
    };
    assert_eq!(doc_first.text, doc_second.text);
    assert_eq!(doc_first.digest, doc_second.digest);
    assert_eq!(doc_first.digest_hex, doc_second.digest_hex);

    // Equivalent .scene.ron with CRLF, comments, arbitrary whitespace, and reversed map/set order
    // must canonicalize to the exact same bytes and BLAKE3 digest.
    let messy_scene_ron = r#"// Header comment
/* Multi-line
   block comment */
(
    schema_version: 1,
    scene_name: "sandbox_arena",
    prefabs: {
        "arena_floor": (
            id: 1,
            name: "Floor",
            enabled: true,
            tags: ["world_root", "static"],
            components: [
                Transform((
                    translation: (0.0, 0.0, 0.0),
                    scale: (50.0, 1.0, 50.0),
                )),
            ],
            attributes: {
                "gravity_scale": 1.0,
                "friction": 0.75,
            },
            parent: None,
        ),
        "hero_rig": (
            id: 2,
            name: "Hero",
            enabled: true,
            tags: ["interactable", "dynamic"],
            components: [
                Transform((
                    translation: (1.5, 2.0, -4.25),
                    scale: (1.0, 1.0, 1.0),
                )),
                Label(text: "Unit-A", priority: 10),
                Marker,
            ],
            attributes: {
                "restitution": 0.25,
                "mass": 12.5,
            },
            parent: Some(1),
        ),
    },
    flags: ["headless_ready", "deterministic"],
)"#
    .replace('\n', "\r\n");

    let Ok(canonicalized) =
        canonicalize_ron_typed::<SceneDocument>(&messy_scene_ron, "messy.scene.ron")
    else {
        panic!("canonicalize_ron_typed failed");
    };
    assert_eq!(canonicalized.text, doc_first.text);
    assert_eq!(canonicalized.digest, doc_first.digest);

    // Dev RON save envelope roundtrip is also byte-identical and LF-only.
    let codec = SaveCodec::<SceneDocument>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let preview = sample_preview();
    let Ok(env_a) = codec.encode(&scene, &preview) else {
        panic!("encode scene envelope A failed");
    };
    let Ok(loaded) = codec.decode(&env_a) else {
        panic!("decode scene envelope failed");
    };
    let Ok(env_b) = codec.encode(&loaded.data, &preview) else {
        panic!("encode scene envelope B failed");
    };
    assert_eq!(env_a, env_b);
    assert_eq!(
        compute_content_digest(&env_a),
        compute_content_digest(&env_b)
    );
}

#[test]
fn adversarial_truncated_files_and_invalid_utf8_zero_panic() {
    let scene = sample_scene_document();
    let Ok(doc) = to_canonical_ron(&scene) else {
        panic!("encode scene failed");
    };

    // 1. Truncated RON slices at multiple character/structure boundaries.
    let raw = doc.as_bytes();
    for cut in [
        0_usize,
        1,
        5,
        16,
        raw.len() / 3,
        raw.len() / 2,
        raw.len() - 1,
    ] {
        let res: Result<SceneDocument, _> =
            parse_ron_strict_bytes(&raw[..cut], "truncated.scene.ron");
        assert!(res.is_err(), "truncated RON at {cut} must fail");
    }

    // Truncated string literal and unterminated block comment must fail without panic.
    assert!(
        parse_ron_strict::<SceneDocument>(
            "(schema_version: 1, scene_name: \"unterminated",
            "cut.ron"
        )
        .is_err()
    );
    assert!(
        parse_ron_strict::<SceneDocument>(
            "/* unterminated comment (schema_version: 1)",
            "cut_comment.ron"
        )
        .is_err()
    );

    // 2. Invalid UTF-8 sequences must return structured InvalidUtf8 with exact valid_up_to offset.
    let invalid_utf8_cases: &[(&[u8], usize)] = &[
        (b"\x80invalid", 0),
        (b"(a: \xff)", 4),
        (b"(scene_name: \"\xe4\xb8\")", 14),
        (b"\xc0\xaf", 0),
    ];
    for (bytes, expected_offset) in invalid_utf8_cases {
        let err = parse_ron_strict_bytes::<SceneDocument>(bytes, "bad_utf8.scene.ron");
        assert!(
            matches!(
                err,
                Err(PersistError::InvalidUtf8 { valid_up_to, .. }) if valid_up_to == *expected_offset
            ),
            "expected InvalidUtf8 at {expected_offset}, got {err:?}"
        );
        let payload_err = decode_payload::<SceneDocument>(bytes, PayloadEncoding::Ron);
        assert!(matches!(
            payload_err,
            Err(PersistError::InvalidUtf8 { valid_up_to, .. }) if valid_up_to == *expected_offset
        ));
    }

    // 3. Truncated binary save envelope at every byte boundary.
    let codec =
        SaveCodec::<SceneDocument>::new(1, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);
    let Ok(env) = codec.encode(&scene, &sample_preview()) else {
        panic!("encode envelope failed");
    };
    for cut in [
        0_usize,
        1,
        4,
        ENVELOPE_FIXED_HEADER_LEN - 1,
        ENVELOPE_FIXED_HEADER_LEN + 2,
        env.len() - 1,
    ] {
        assert!(matches!(
            decode_envelope(&env[..cut]),
            Err(PersistError::TruncatedEnvelope { .. })
        ));
    }
}

#[test]
fn adversarial_unknown_fields_and_deep_nesting_return_locatable_errors() {
    // 1. Unknown top-level field.
    let unknown_top = r#"(
        schema_version: 1,
        scene_name: "demo",
        prefabs: {},
        flags: [],
        rogue_top_field: 123,
    )"#;
    let err = parse_ron_strict::<SceneDocument>(unknown_top, "unknown_top.scene.ron");
    match err {
        Err(PersistError::RonDecode { context, source }) => {
            assert_eq!(context, "unknown_top.scene.ron");
            let msg = source.to_string();
            assert!(
                msg.contains("rogue_top_field"),
                "error message should identify unknown field, got: {msg}"
            );
            assert!(
                msg.contains("6:") || msg.contains("line 6"),
                "error message should include line info, got: {msg}"
            );
        }
        other => panic!("expected RonDecode for unknown top field, got {other:?}"),
    }

    // 2. Unknown nested field inside prefab.
    let unknown_nested = r#"(
        schema_version: 1,
        scene_name: "demo",
        prefabs: {
            "p1": (
                id: 1,
                name: "P1",
                enabled: true,
                tags: [],
                components: [],
                attributes: {},
                parent: None,
                shadow_bias_unknown: 0.5,
            ),
        },
        flags: [],
    )"#;
    let err = parse_ron_strict::<SceneDocument>(unknown_nested, "unknown_nested.prefab.ron");
    match err {
        Err(PersistError::RonDecode { context, source }) => {
            assert_eq!(context, "unknown_nested.prefab.ron");
            let msg = source.to_string();
            assert!(
                msg.contains("shadow_bias_unknown"),
                "error message should identify nested unknown field, got: {msg}"
            );
        }
        other => panic!("expected RonDecode for unknown nested field, got {other:?}"),
    }

    // 3. Deep nesting in RON (parentheses, brackets, braces) and MessagePack without stack overflow.
    for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
        let deep = format!(
            "{}{}",
            std::iter::repeat_n(open, 256).collect::<String>(),
            std::iter::repeat_n(close, 256).collect::<String>()
        );
        assert!(matches!(
            parse_ron_strict::<SceneDocument>(&deep, "deep.scene.ron"),
            Err(PersistError::NestingDepthExceeded { .. })
        ));
        assert!(matches!(
            parse_ron_strict_bytes::<SceneDocument>(deep.as_bytes(), "deep_bytes.scene.ron"),
            Err(PersistError::NestingDepthExceeded { .. })
        ));
    }

    let mut deep_mp = vec![0x91_u8; 200];
    deep_mp.push(0x01);
    assert!(matches!(
        decode_payload::<SceneDocument>(&deep_mp, PayloadEncoding::MsgPackNamed),
        Err(PersistError::NestingDepthExceeded { .. })
    ));
}

#[test]
fn adversarial_oversized_numbers_nan_inf_and_version_incompatibility() {
    // 1. Oversized integer literals and negative value for unsigned integer.
    let huge_u64 = r#"(
        schema_version: 1,
        scene_name: "overflow",
        prefabs: {
            "big": (
                id: 999999999999999999999999999999999999999,
                name: "Big",
                enabled: true,
                tags: [],
                components: [],
                attributes: {},
                parent: None,
            ),
        },
        flags: [],
    )"#;
    assert!(matches!(
        parse_ron_strict::<SceneDocument>(huge_u64, "huge_u64.scene.ron"),
        Err(PersistError::RonDecode { .. })
    ));

    let neg_unsigned = r#"(
        schema_version: -42,
        scene_name: "neg",
        prefabs: {},
        flags: [],
    )"#;
    assert!(matches!(
        parse_ron_strict::<SceneDocument>(neg_unsigned, "neg_u32.scene.ron"),
        Err(PersistError::RonDecode { .. })
    ));

    // 2. NaN / +inf / -inf / infinity literals in RON must be rejected with field and line/col.
    let non_finite_cases = [
        ("NaN", "NaN"),
        ("nan", "nan"),
        ("inf", "inf"),
        ("-inf", "-inf"),
        ("+inf", "+inf"),
        ("infinity", "infinity"),
        ("-infinity", "-infinity"),
    ];
    for (lit, expected_lit) in non_finite_cases {
        let ron_text =
            format!("(\n    translation: (1.0, {lit}, 0.0),\n    scale: (1.0, 1.0, 1.0),\n)");
        let err = parse_ron_strict::<TransformSpec>(&ron_text, "bad_float.prefab.ron");
        assert!(
            matches!(
                err,
                Err(PersistError::NonFiniteFloat {
                    ref context,
                    ref field,
                    ref literal,
                    line: 2,
                    ..
                }) if context == "bad_float.prefab.ron"
                    && field.as_deref() == Some("translation")
                    && literal == expected_lit
            ),
            "expected NonFiniteFloat for {lit}, got {err:?}"
        );
    }

    // 3. Encoding structs containing NaN / ±Inf to canonical RON or Dev payload must also fail.
    for bad_val in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let bad_transform = TransformSpec {
            translation: (0.0, bad_val, 0.0),
            scale: (1.0, 1.0, 1.0),
        };
        assert!(matches!(
            to_canonical_ron(&bad_transform),
            Err(PersistError::NonFiniteFloat { .. })
        ));
        assert!(matches!(
            encode_payload(&bad_transform, PayloadEncoding::Ron),
            Err(PersistError::NonFiniteFloat { .. })
        ));
    }

    // 4. Version incompatibility: unsupported envelope version, future schema version, missing migration.
    let scene = sample_scene_document();
    let Ok(payload_bytes) = encode_payload(&scene, PayloadEncoding::Ron) else {
        panic!("encode scene payload failed");
    };
    let Ok(mut bad_env_ver) = encode_envelope(
        1,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
        &sample_preview(),
        &payload_bytes,
    ) else {
        panic!("encode envelope failed");
    };
    bad_env_ver[4..6].copy_from_slice(&(ENVELOPE_VERSION + 7).to_le_bytes());
    assert!(matches!(
        verify_envelope_integrity(&bad_env_ver),
        Err(PersistError::UnsupportedEnvelopeVersion { .. })
    ));

    let future_codec =
        SaveCodec::<SceneDocument>::new(99, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let Ok(future_env) = future_codec.encode(&scene, &sample_preview()) else {
        panic!("encode future envelope failed");
    };
    let current_codec =
        SaveCodec::<SceneDocument>::new(2, PayloadEncoding::Ron, ChecksumKind::Blake3);
    assert!(matches!(
        current_codec.decode(&future_env),
        Err(PersistError::VersionTooNew {
            found: 99,
            current: 2
        })
    ));

    let old_codec = SaveCodec::<SceneDocument>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let Ok(old_env) = old_codec.encode(&scene, &sample_preview()) else {
        panic!("encode old envelope failed");
    };
    assert!(matches!(
        current_codec.decode(&old_env),
        Err(PersistError::MissingMigration { from: 1, to: 2 })
    ));
}
