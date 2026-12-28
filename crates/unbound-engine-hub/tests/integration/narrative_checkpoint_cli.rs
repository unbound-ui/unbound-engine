use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_NARRATIVE_CHECKPOINT_CORRUPTED, EXIT_NARRATIVE_CHECKPOINT_FAILED,
    EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND, NARRATIVE_CHECKPOINT_BACKUP_SUFFIX,
    NARRATIVE_CHECKPOINT_DIR_NAME, NARRATIVE_CHECKPOINT_INDEX_FILE_NAME,
    NARRATIVE_CHECKPOINT_TEMP_SUFFIX, NarrativeCheckpointAnchorState,
    NarrativeCheckpointDiffOptions, NarrativeCheckpointInspectOptions,
    NarrativeCheckpointIntegrityStatus, NarrativeCheckpointOutputFormat, NarrativeCheckpointRecord,
    NarrativeCheckpointRecoverOptions, NarrativeCheckpointRollbackOptions,
    NarrativeOrphanAnchorPolicy, NarrativeOrphanAuditEntry, checkpoint_file_name_for_gen,
    diff_narrative_checkpoint_cli, inspect_narrative_checkpoint_cli,
    parse_narrative_checkpoint_index_str, parse_narrative_checkpoint_record_str,
    recover_narrative_checkpoint_cli, rollback_narrative_checkpoint_cli, run_hub_args,
    save_narrative_checkpoint_record,
};

use super::{TempDir, parse_json};
use unbound_engine_hub::ParsedJson;

fn json_get<'a>(val: &'a ParsedJson, key: &str) -> &'a ParsedJson {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing JSON key `{key}`"))
}

fn json_u64(val: &ParsedJson, key: &str) -> u64 {
    json_get(val, key).as_u64().expect("json u64")
}

fn json_str<'a>(val: &'a ParsedJson, key: &str) -> &'a str {
    json_get(val, key).as_str().expect("json str")
}

fn json_bool(val: &ParsedJson, key: &str) -> bool {
    json_get(val, key).as_bool().expect("json bool")
}

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[allow(clippy::too_many_arguments)]
fn sample_record(
    generation: u64,
    sim_tick: u64,
    locale: &str,
    bundle_ch: char,
    policy: NarrativeOrphanAnchorPolicy,
    anchors: &[(&str, &str, &str, u64)],
    audits: Vec<NarrativeOrphanAuditEntry>,
    tags: &[&str],
    metadata: &[(&str, &str)],
) -> NarrativeCheckpointRecord {
    let mut active_anchors = BTreeMap::new();
    for &(key, graph_id, node_id, visit_count) in anchors {
        active_anchors.insert(
            key.to_string(),
            NarrativeCheckpointAnchorState::new(graph_id, node_id, visit_count)
                .expect("valid anchor"),
        );
    }
    let tag_set: BTreeSet<String> = tags.iter().map(|s| (*s).to_string()).collect();
    let meta_map: BTreeMap<String, String> = metadata
        .iter()
        .map(|&(k, v)| (k.to_string(), v.to_string()))
        .collect();
    NarrativeCheckpointRecord::new(
        generation,
        sim_tick,
        active_anchors,
        locale,
        hex64(bundle_ch),
        policy,
        audits,
        tag_set,
        meta_map,
    )
    .expect("valid narrative checkpoint record")
}

fn seed_two_generation_store(
    store_dir: &Path,
) -> (NarrativeCheckpointRecord, NarrativeCheckpointRecord) {
    let gen1 = sample_record(
        1,
        120,
        "en-US",
        'a',
        NarrativeOrphanAnchorPolicy::FallbackToLastSafe,
        &[
            ("quest:intro", "g_intro", "n_start", 1),
            ("npc:blacksmith", "g_town", "n_greet", 2),
        ],
        vec![],
        &["chapter-1", "hot-reload"],
        &[("build", "0.1.0"), ("region", "west")],
    );
    let gen2 = sample_record(
        2,
        480,
        "zh-CN",
        'b',
        NarrativeOrphanAnchorPolicy::FallbackToEntry,
        &[
            ("quest:intro", "g_intro", "n_bridge", 3),
            ("quest:side", "g_side", "n_camp", 1),
        ],
        vec![
            NarrativeOrphanAuditEntry::new(
                "npc:blacksmith",
                "g_town",
                "n_greet",
                Some("n_entry".to_string()),
                NarrativeOrphanAnchorPolicy::FallbackToEntry,
                "node removed in hot reload",
            )
            .expect("valid audit"),
        ],
        &["chapter-1", "locale-switch"],
        &[("build", "0.2.0"), ("reviewer", "qa")],
    );
    save_narrative_checkpoint_record(store_dir, &gen1, 16).expect("save gen 1");
    save_narrative_checkpoint_record(store_dir, &gen2, 16).expect("save gen 2");
    (gen1, gen2)
}

#[test]
fn narrative_checkpoint_inspect_diff_rollback_green_paths_and_out_atomic_write() {
    let temp = TempDir::new("narrative_ckpt_green");
    let store_dir = temp.path().join("store");
    let (gen1, gen2) = seed_two_generation_store(&store_dir);

    let inspect_out = temp.path().join("out/inspect.json");
    let inspect_raw = run_hub_args([
        "narrative-checkpoint",
        "inspect",
        "--store",
        &store_dir.to_string_lossy(),
        "--format",
        "json",
        "--out",
        &inspect_out.to_string_lossy(),
    ])
    .expect("inspect should succeed");
    assert_eq!(
        fs::read_to_string(&inspect_out).expect("read inspect out"),
        inspect_raw
    );
    let inspect_json = parse_json(&inspect_raw);
    assert_eq!(json_u64(&inspect_json, "schema_version"), 1);
    assert_eq!(json_str(&inspect_json, "integrity_status"), "healthy");
    assert_eq!(json_u64(&inspect_json, "latest_generation"), 2);

    let diff_out = temp.path().join("out/diff.ron");
    let diff_raw = run_hub_args([
        "narrative-checkpoint",
        "diff",
        &store_dir.to_string_lossy(),
        "--from",
        "1",
        "--to",
        "2",
        "--ron",
        "--out",
        &diff_out.to_string_lossy(),
    ])
    .expect("diff should succeed");
    assert_eq!(
        fs::read_to_string(&diff_out).expect("read diff out"),
        diff_raw
    );
    assert!(diff_raw.contains("from_generation: 1"));
    assert!(diff_raw.contains("to_generation: 2"));
    assert!(diff_raw.contains("locale_changed: true"));

    let diff_json_raw = run_hub_args([
        "narrative-checkpoint",
        "diff",
        "--store",
        &store_dir.to_string_lossy(),
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff json should succeed");
    let diff_json = parse_json(&diff_json_raw);
    assert_eq!(json_u64(&diff_json, "from_generation"), 1);
    assert_eq!(json_u64(&diff_json, "to_generation"), 2);
    assert!(json_bool(&diff_json, "locale_changed"));
    assert!(json_bool(&diff_json, "orphan_policy_changed"));

    let rollback_out = temp.path().join("out/rollback.json");
    let rollback_raw = run_hub_args([
        "narrative-checkpoint",
        "rollback",
        "--store",
        &store_dir.to_string_lossy(),
        "--to",
        "1",
        "--max-checkpoints",
        "16",
        "--json",
        "--out",
        &rollback_out.to_string_lossy(),
    ])
    .expect("rollback should succeed");
    assert_eq!(
        fs::read_to_string(&rollback_out).expect("read rollback out"),
        rollback_raw
    );
    let rollback_json = parse_json(&rollback_raw);
    assert_eq!(json_u64(&rollback_json, "previous_generation"), 2);
    assert_eq!(json_u64(&rollback_json, "restored_from_generation"), 1);
    assert_eq!(json_u64(&rollback_json, "new_generation"), 3);

    let post_inspect = inspect_narrative_checkpoint_cli(&NarrativeCheckpointInspectOptions {
        store_dir: store_dir.clone(),
        format: NarrativeCheckpointOutputFormat::Text,
        out_path: None,
    })
    .expect("post-rollback inspect should succeed");
    assert_eq!(
        post_inspect.integrity_status,
        NarrativeCheckpointIntegrityStatus::Healthy
    );
    assert_eq!(post_inspect.latest_generation, Some(3));
    assert_eq!(
        post_inspect
            .latest_summary
            .as_ref()
            .expect("latest summary")
            .active_locale,
        gen1.active_locale
    );
    assert_eq!(post_inspect.checkpoints.len(), 3);
    assert_ne!(gen1.content_blake3_hex, gen2.content_blake3_hex);
}

#[test]
fn narrative_checkpoint_recover_dry_run_restores_backups_and_is_idempotent() {
    let temp = TempDir::new("narrative_ckpt_recover");
    let store_dir = temp.path().join("store");
    let (_gen1, gen2) = seed_two_generation_store(&store_dir);

    let index_path = store_dir.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME);
    let index_bak = store_dir.join(format!(
        "{NARRATIVE_CHECKPOINT_INDEX_FILE_NAME}{NARRATIVE_CHECKPOINT_BACKUP_SUFFIX}"
    ));
    let original_index = fs::read_to_string(&index_path).expect("read index");
    fs::write(&index_bak, &original_index).expect("write index bak");
    fs::write(&index_path, "corrupted index payload").expect("corrupt index");

    let ckpt_dir = store_dir.join(NARRATIVE_CHECKPOINT_DIR_NAME);
    let gen2_name = checkpoint_file_name_for_gen(2);
    let gen2_path = ckpt_dir.join(&gen2_name);
    let gen2_bak = ckpt_dir.join(format!("{gen2_name}{NARRATIVE_CHECKPOINT_BACKUP_SUFFIX}"));
    let original_gen2 = fs::read_to_string(&gen2_path).expect("read gen2");
    fs::write(&gen2_bak, &original_gen2).expect("write gen2 bak");
    fs::write(&gen2_path, "corrupted gen2 payload").expect("corrupt gen2");

    let stale_tmp = ckpt_dir.join(format!("partial{NARRATIVE_CHECKPOINT_TEMP_SUFFIX}"));
    fs::write(&stale_tmp, "half-written").expect("write stale tmp");
    let orphan_file = ckpt_dir.join(checkpoint_file_name_for_gen(99));
    fs::write(&orphan_file, &original_gen2).expect("write orphan file");

    let dry_err = run_hub_args([
        "narrative-checkpoint",
        "recover",
        &store_dir.to_string_lossy(),
        "--dry-run",
        "--json",
    ])
    .expect_err("dry-run recover on dirty store should return exit 81");
    assert_eq!(dry_err.exit_code(), EXIT_NARRATIVE_CHECKPOINT_CORRUPTED);
    let dry_json = parse_json(&dry_err.to_string());
    assert!(json_bool(&dry_json, "dry_run"));
    assert!(!json_bool(&dry_json, "is_clean"));
    assert!(stale_tmp.exists(), "dry-run must not remove files");

    let apply_err = run_hub_args([
        "narrative-checkpoint",
        "recover",
        &store_dir.to_string_lossy(),
        "--json",
    ])
    .expect_err("recover that performs cleanup should return exit 81");
    assert_eq!(apply_err.exit_code(), EXIT_NARRATIVE_CHECKPOINT_CORRUPTED);
    let apply_json = parse_json(&apply_err.to_string());
    assert!(!json_bool(&apply_json, "dry_run"));
    assert!(json_bool(&apply_json, "index_restored"));
    assert!(!stale_tmp.exists(), "stale tmp must be removed");
    assert!(!orphan_file.exists(), "orphan file must be removed");

    let second_raw = run_hub_args([
        "narrative-checkpoint",
        "recover",
        &store_dir.to_string_lossy(),
        "--json",
    ])
    .expect("idempotent second recover must succeed with exit 0");
    let second_json = parse_json(&second_raw);
    assert!(json_bool(&second_json, "is_clean"));
    assert_eq!(json_u64(&second_json, "latest_generation"), 2);

    let restored_gen2 = parse_narrative_checkpoint_record_str(
        &fs::read_to_string(&gen2_path).expect("read restored gen2"),
    )
    .expect("parse restored gen2");
    assert_eq!(restored_gen2, gen2);
}

#[test]
fn narrative_checkpoint_exit_codes_81_82_83_in_library_and_binary() {
    let temp = TempDir::new("narrative_ckpt_exits");
    let empty_store = temp.path().join("empty_store");
    fs::create_dir_all(&empty_store).expect("create empty store");

    // 82: not found / empty store
    let err_82 = run_hub_args([
        "narrative-checkpoint",
        "rollback",
        "--store",
        &empty_store.to_string_lossy(),
        "--to",
        "1",
        "--json",
    ])
    .expect_err("rollback on empty store should fail with 82");
    assert_eq!(err_82.exit_code(), EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND);

    // 81: corrupted store
    let corrupt_store = temp.path().join("corrupt_store");
    seed_two_generation_store(&corrupt_store);
    fs::write(
        corrupt_store.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME),
        "tampered-index",
    )
    .expect("tamper index");
    let err_81 = run_hub_args([
        "narrative-checkpoint",
        "inspect",
        "--store",
        &corrupt_store.to_string_lossy(),
        "--json",
    ])
    .expect_err("inspect on corrupted store should fail with 81");
    assert_eq!(err_81.exit_code(), EXIT_NARRATIVE_CHECKPOINT_CORRUPTED);

    // 83: invalid args / usage error
    let err_83 = run_hub_args(["narrative-checkpoint", "diff", "--from", "0", "--to", "1"])
        .expect_err("invalid args should fail with 83");
    assert_eq!(err_83.exit_code(), EXIT_NARRATIVE_CHECKPOINT_FAILED);

    // Binary exit code checks
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let out_81 = Command::new(bin)
        .args([
            "narrative-checkpoint",
            "inspect",
            "--store",
            &corrupt_store.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run hub binary for 81");
    assert_eq!(
        out_81.status.code(),
        Some(i32::from(EXIT_NARRATIVE_CHECKPOINT_CORRUPTED))
    );
    let stdout_81 = String::from_utf8(out_81.stdout).expect("utf8 stdout 81");
    assert!(stdout_81.trim_start().starts_with('{'));

    let out_82 = Command::new(bin)
        .args([
            "narrative-checkpoint",
            "rollback",
            "--store",
            &empty_store.to_string_lossy(),
            "--to",
            "9",
            "--json",
        ])
        .output()
        .expect("run hub binary for 82");
    assert_eq!(
        out_82.status.code(),
        Some(i32::from(EXIT_NARRATIVE_CHECKPOINT_NOT_FOUND))
    );

    let out_83 = Command::new(bin)
        .args(["narrative-checkpoint", "unknown-action"])
        .output()
        .expect("run hub binary for 83");
    assert_eq!(
        out_83.status.code(),
        Some(i32::from(EXIT_NARRATIVE_CHECKPOINT_FAILED))
    );
}

#[test]
fn narrative_checkpoint_determinism_crlf_input_order_roundtrip_and_into_reuse() {
    let temp = TempDir::new("narrative_ckpt_det");
    let store_a = temp.path().join("store_a");
    let store_b = temp.path().join("store_b");

    // Different insertion orders for anchors, audits, tags, metadata, and locale casing
    let audit_a = NarrativeOrphanAuditEntry::new(
        "anchor:a",
        "g_1",
        "n_1",
        None,
        NarrativeOrphanAnchorPolicy::DeferUntilReload,
        "deferred",
    )
    .expect("audit a");
    let audit_b = NarrativeOrphanAuditEntry::new(
        "anchor:z",
        "g_2",
        "n_2",
        Some("n_safe".to_string()),
        NarrativeOrphanAnchorPolicy::FallbackToLastSafe,
        "reanchored",
    )
    .expect("audit b");

    let rec_a1 = sample_record(
        1,
        10,
        "en_us",
        'c',
        NarrativeOrphanAnchorPolicy::FallbackToLastSafe,
        &[("a", "g1", "n1", 1), ("b", "g2", "n2", 2)],
        vec![audit_a.clone(), audit_b.clone()],
        &["alpha", "beta"],
        &[("k1", "v1"), ("k2", "v2")],
    );
    let rec_b1 = sample_record(
        1,
        10,
        "EN-US",
        'c',
        NarrativeOrphanAnchorPolicy::FallbackToLastSafe,
        &[("b", "g2", "n2", 2), ("a", "g1", "n1", 1)],
        vec![audit_b, audit_a],
        &["beta", "alpha"],
        &[("k2", "v2"), ("k1", "v1")],
    );
    assert_eq!(rec_a1.content_blake3_hex, rec_b1.content_blake3_hex);
    assert_eq!(rec_a1.to_canonical_ron(), rec_b1.to_canonical_ron());
    assert_eq!(
        rec_a1.to_deterministic_json(),
        rec_b1.to_deterministic_json()
    );

    // RON & JSON round-trip + CRLF invariance
    let ron_lf = rec_a1.to_canonical_ron();
    let ron_crlf = ron_lf.replace('\n', "\r\n");
    assert_eq!(
        parse_narrative_checkpoint_record_str(&ron_lf).expect("parse LF ron"),
        rec_a1
    );
    assert_eq!(
        parse_narrative_checkpoint_record_str(&ron_crlf).expect("parse CRLF ron"),
        rec_a1
    );
    let json_lf = rec_a1.to_deterministic_json();
    let json_crlf = json_lf.replace('\n', "\r\n");
    assert_eq!(
        parse_narrative_checkpoint_record_str(&json_lf).expect("parse LF json"),
        rec_a1
    );
    assert_eq!(
        parse_narrative_checkpoint_record_str(&json_crlf).expect("parse CRLF json"),
        rec_a1
    );

    let rec_2 = sample_record(
        2,
        20,
        "ja-JP",
        'd',
        NarrativeOrphanAnchorPolicy::FailHard,
        &[("a", "g1", "n9", 5)],
        vec![],
        &["release"],
        &[("k1", "v9")],
    );
    save_narrative_checkpoint_record(&store_a, &rec_a1, 16).expect("save a1");
    save_narrative_checkpoint_record(&store_a, &rec_2, 16).expect("save a2");
    save_narrative_checkpoint_record(&store_b, &rec_b1, 16).expect("save b1");
    save_narrative_checkpoint_record(&store_b, &rec_2, 16).expect("save b2");

    // Rewrite store_b index and gen1 with CRLF line endings; inspect & diff outputs must match digests
    let index_b_path = store_b.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME);
    let index_b_lf = fs::read_to_string(&index_b_path).expect("read index b");
    let index_b_crlf = index_b_lf.replace('\n', "\r\n");
    assert_eq!(
        parse_narrative_checkpoint_index_str(&index_b_lf).expect("parse index lf"),
        parse_narrative_checkpoint_index_str(&index_b_crlf).expect("parse index crlf")
    );
    fs::write(&index_b_path, &index_b_crlf).expect("write index b crlf");

    let gen1_b_path = store_b
        .join(NARRATIVE_CHECKPOINT_DIR_NAME)
        .join(checkpoint_file_name_for_gen(1));
    let gen1_b_crlf = fs::read_to_string(&gen1_b_path)
        .expect("read gen1 b")
        .replace('\n', "\r\n");
    fs::write(&gen1_b_path, &gen1_b_crlf).expect("write gen1 b crlf");

    let diff_a = diff_narrative_checkpoint_cli(&NarrativeCheckpointDiffOptions {
        store_dir: store_a.clone(),
        from_generation: 1,
        to_generation: 2,
        format: NarrativeCheckpointOutputFormat::Json,
        out_path: None,
    })
    .expect("diff a");
    let diff_b = diff_narrative_checkpoint_cli(&NarrativeCheckpointDiffOptions {
        store_dir: store_b.clone(),
        from_generation: 1,
        to_generation: 2,
        format: NarrativeCheckpointOutputFormat::Json,
        out_path: None,
    })
    .expect("diff b");
    assert_eq!(diff_a.diff.diff_blake3_hex, diff_b.diff.diff_blake3_hex);

    // Zero-reallocation *_into(&mut String) consistency across all report types & formats
    let inspect_report = inspect_narrative_checkpoint_cli(&NarrativeCheckpointInspectOptions {
        store_dir: store_a.clone(),
        format: NarrativeCheckpointOutputFormat::Text,
        out_path: None,
    })
    .expect("inspect report");
    let recover_report = recover_narrative_checkpoint_cli(&NarrativeCheckpointRecoverOptions {
        store_dir: store_a.clone(),
        dry_run: true,
        format: NarrativeCheckpointOutputFormat::Text,
        out_path: None,
    })
    .expect("recover report");
    let rollback_report = rollback_narrative_checkpoint_cli(&NarrativeCheckpointRollbackOptions {
        store_dir: store_a,
        target_generation: 1,
        max_checkpoints: 16,
        format: NarrativeCheckpointOutputFormat::Text,
        out_path: None,
    })
    .expect("rollback report");

    let mut buf = String::with_capacity(16 * 1024);
    let initial_cap = buf.capacity();
    for fmt in [
        NarrativeCheckpointOutputFormat::Text,
        NarrativeCheckpointOutputFormat::Json,
        NarrativeCheckpointOutputFormat::Ron,
    ] {
        let s1 = inspect_report.render(fmt);
        assert!(s1.ends_with('\n') && !s1.contains('\r'));
        buf.push_str("stale-prefix");
        inspect_report.render_into(fmt, &mut buf);
        assert_eq!(buf, s1);

        let s2 = diff_a.render(fmt);
        assert!(s2.ends_with('\n') && !s2.contains('\r'));
        diff_a.render_into(fmt, &mut buf);
        assert_eq!(buf, s2);

        let s3 = recover_report.render(fmt);
        assert!(s3.ends_with('\n') && !s3.contains('\r'));
        recover_report.render_into(fmt, &mut buf);
        assert_eq!(buf, s3);

        let s4 = rollback_report.render(fmt);
        assert!(s4.ends_with('\n') && !s4.contains('\r'));
        rollback_report.render_into(fmt, &mut buf);
        assert_eq!(buf, s4);
    }
    assert_eq!(
        buf.capacity(),
        initial_cap,
        "*_into rendering should reuse pre-allocated buffer without reallocation"
    );
}
