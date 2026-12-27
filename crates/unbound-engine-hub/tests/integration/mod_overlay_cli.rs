use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModDependency, ModId,
    ModLoadOrder, ModManifest, ModSemVer, build_mod_integrity_manifest,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_OVERLAY_CONFLICT, EXIT_MOD_OVERLAY_OWNER_FLIP, EXIT_OK, HubError,
    parse_mod_overlay_snapshot_json, run_hub_args,
};

use crate::TempDir;

fn write_overlay_mod(
    dir: &Path,
    mod_id: &str,
    version: ModSemVer,
    deps: &[(&str, ModLoadOrder)],
    files: &[(&str, &[u8])],
) {
    fs::create_dir_all(dir).expect("create mod dir");
    for (rel_path, content) in files {
        let full = dir.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&full, content).expect("write mod asset");
    }

    let integrity = build_mod_integrity_manifest(dir).expect("build integrity manifest");
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);

    let mut dependencies = BTreeMap::new();
    for (dep_id, order) in deps {
        dependencies.insert(
            ModId::parse(*dep_id).expect("valid dep id"),
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }

    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(mod_id).expect("valid mod id"),
        name: format!("Overlay Mod {mod_id}"),
        version,
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        game_compat: None,
        dependencies,
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity,
    };
    let ron_text = manifest.to_ron_pretty().expect("serialize mod.ron");
    fs::write(dir.join(MOD_MANIFEST_FILE_NAME), ron_text).expect("write mod.ron");
}

#[test]
fn mod_overlay_audit_multi_mod_conflicts_gate_and_cross_order_byte_determinism() {
    let temp = TempDir::new("mod_overlay_audit");
    let base_dir = temp.path().join("base");
    fs::create_dir_all(base_dir.join("textures")).expect("mkdir base textures");
    fs::create_dir_all(base_dir.join("audio")).expect("mkdir base audio");
    fs::write(base_dir.join("textures/hero.png"), b"base-hero-pixels").expect("write base hero");
    fs::write(base_dir.join("textures/sky.png"), b"base-sky-pixels").expect("write base sky");
    fs::write(base_dir.join("audio/theme.wav"), b"base-theme-audio").expect("write base audio");

    let mod_alpha = temp.path().join("mod_alpha");
    write_overlay_mod(
        &mod_alpha,
        "community.alpha",
        ModSemVer::new(1, 0, 0),
        &[],
        &[
            ("textures/hero.png", b"alpha-hero-pixels"),
            ("textures/sky.png", b"alpha-sky-pixels"),
            ("textures/alpha_only.png", b"alpha-only"),
        ],
    );

    let mod_beta = temp.path().join("mod_beta");
    write_overlay_mod(
        &mod_beta,
        "community.beta",
        ModSemVer::new(1, 2, 0),
        &[("community.alpha", ModLoadOrder::LoadAfter)],
        &[
            ("textures/hero.png", b"beta-hero-pixels"),
            ("textures/beta_only.png", b"beta-only"),
        ],
    );

    let base_str = base_dir.to_string_lossy().into_owned();
    let alpha_str = mod_alpha.to_string_lossy().into_owned();
    let beta_str = mod_beta.to_string_lossy().into_owned();
    let snap_ab_path = temp.path().join("snap_ab.json");
    let snap_ba_path = temp.path().join("snap_ba.json");
    let snap_ab_str = snap_ab_path.to_string_lossy().into_owned();
    let snap_ba_str = snap_ba_path.to_string_lossy().into_owned();

    let out_ab = run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        alpha_str.as_str(),
        "--mod",
        beta_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("mod-overlay-audit A,B should pass without --fail-on-conflict");

    let out_ba = run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        beta_str.as_str(),
        "--mod",
        alpha_str.as_str(),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("mod-overlay-audit B,A should pass without --fail-on-conflict");

    assert_eq!(
        out_ab, out_ba,
        "CLI JSON output must be byte-for-byte identical regardless of --mod argument order"
    );
    assert!(
        !out_ab.contains('\r'),
        "CLI JSON output must use LF line endings only"
    );

    let parsed = ParsedJson::parse(&out_ab).expect("parse audit JSON");
    let root = parsed.as_object().expect("root object");
    assert_eq!(root["command"].as_str().ok(), Some("mod-overlay-audit"));
    assert_eq!(root["status"].as_str().ok(), Some("ok"));
    assert_eq!(root["exit_code"].as_u64().ok(), Some(u64::from(EXIT_OK)));
    assert_eq!(root["has_conflicts"].as_bool().ok(), Some(true));
    assert_eq!(root["conflict_count"].as_u64().ok(), Some(1));
    assert_eq!(root["mod_vs_mod_conflict_count"].as_u64().ok(), Some(1));
    assert_eq!(root["mod_overrides_base_count"].as_u64().ok(), Some(1));

    let snapshot_parsed = parse_mod_overlay_snapshot_json(&out_ab)
        .expect("CLI output must parse as overlay snapshot");
    let hero_owner = snapshot_parsed
        .ownership_for("textures/hero.png")
        .expect("hero ownership");
    assert_eq!(hero_owner.winner.mount_id, "mod:community.beta");
    let hero_conflict = snapshot_parsed
        .conflict_for("textures/hero.png")
        .expect("hero conflict");
    assert_eq!(hero_conflict.contending_mods.len(), 2);

    // Export deterministic snapshot files in both argument orders and assert byte-for-byte equality.
    run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        alpha_str.as_str(),
        "--mod",
        beta_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--out",
        snap_ab_str.as_str(),
        "--json",
    ])
    .expect("export snap AB");
    run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        beta_str.as_str(),
        "--mod",
        alpha_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--out",
        snap_ba_str.as_str(),
        "--json",
    ])
    .expect("export snap BA");

    let bytes_ab = fs::read(&snap_ab_path).expect("read snap_ab.json");
    let bytes_ba = fs::read(&snap_ba_path).expect("read snap_ba.json");
    assert_eq!(
        bytes_ab, bytes_ba,
        "exported snapshot JSON files must be byte-for-byte identical across mod argument orders"
    );
    assert!(bytes_ab.ends_with(b"\n"), "snapshot JSON must end with LF");
    assert!(
        !bytes_ab.contains(&b'\r'),
        "snapshot JSON must not contain CR"
    );

    // --fail-on-conflict gate must fail with EXIT_MOD_OVERLAY_CONFLICT.
    let gated_err = run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        alpha_str.as_str(),
        "--mod",
        beta_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--fail-on-conflict",
        "--json",
    ])
    .expect_err("conflict gate must fail when mod-vs-mod conflict exists");
    assert_eq!(gated_err.exit_code(), EXIT_MOD_OVERLAY_CONFLICT);
    let HubError::ModOverlayConflict { report, .. } = gated_err else {
        panic!("expected HubError::ModOverlayConflict, got {gated_err:?}");
    };
    let fail_json = ParsedJson::parse(&report).expect("parse gated failure JSON");
    let fail_obj = fail_json.as_object().expect("fail object");
    assert_eq!(fail_obj["status"].as_str().ok(), Some("failed"));
    assert_eq!(
        fail_obj["exit_code"].as_u64().ok(),
        Some(u64::from(EXIT_MOD_OVERLAY_CONFLICT))
    );

    // Verify real binary exit code and stdout JSON delivery on conflict gate failure.
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "mod-overlay-audit",
            "--base",
            base_str.as_str(),
            "--mod",
            alpha_str.as_str(),
            "--mod",
            beta_str.as_str(),
            "--engine-version",
            "0.1.5",
            "--fail-on-conflict",
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_MOD_OVERLAY_CONFLICT)),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let bin_parsed = ParsedJson::parse(stdout.trim()).expect("parse binary JSON stdout");
    assert_eq!(
        bin_parsed.as_object().expect("obj")["conflict_count"]
            .as_u64()
            .ok(),
        Some(1)
    );

    // Without conflicting second mod, --fail-on-conflict passes cleanly.
    let clean_out = run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        alpha_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--fail-on-conflict",
        "--json",
    ])
    .expect("single mod overriding base is not a mod-vs-mod conflict");
    let clean_parsed = ParsedJson::parse(&clean_out).expect("parse clean JSON");
    assert_eq!(
        clean_parsed.as_object().expect("clean obj")["conflict_count"]
            .as_u64()
            .ok(),
        Some(0)
    );
}

#[test]
fn mod_overlay_diff_detects_owner_flip_added_removed_content_change_and_enforces_gate() {
    let temp = TempDir::new("mod_overlay_diff");
    let base_before = temp.path().join("base_before");
    let base_after = temp.path().join("base_after");
    fs::create_dir_all(base_before.join("textures")).expect("mkdir base_before");
    fs::create_dir_all(base_after.join("textures")).expect("mkdir base_after");

    fs::write(base_before.join("textures/hero.png"), b"base-hero").expect("write hero before");
    fs::write(base_before.join("textures/obsolete.png"), b"old-only").expect("write obsolete");
    fs::write(base_before.join("textures/ui.png"), b"ui-v1").expect("write ui v1");

    fs::write(base_after.join("textures/hero.png"), b"base-hero").expect("write hero after");
    fs::write(base_after.join("textures/ui.png"), b"ui-v2").expect("write ui v2");
    fs::write(base_after.join("textures/fresh.png"), b"new-only").expect("write fresh");

    let mod_alpha = temp.path().join("mod_alpha");
    write_overlay_mod(
        &mod_alpha,
        "community.alpha",
        ModSemVer::new(1, 0, 0),
        &[],
        &[("textures/hero.png", b"alpha-hero")],
    );

    let mod_beta = temp.path().join("mod_beta");
    write_overlay_mod(
        &mod_beta,
        "community.beta",
        ModSemVer::new(1, 0, 0),
        &[("community.alpha", ModLoadOrder::LoadAfter)],
        &[("textures/hero.png", b"beta-hero")],
    );

    let snap_before_path = temp.path().join("before.json");
    let snap_after_path = temp.path().join("after.json");
    let diff_out_path = temp.path().join("diff.json");

    let base_before_s = base_before.to_string_lossy().into_owned();
    let base_after_s = base_after.to_string_lossy().into_owned();
    let alpha_s = mod_alpha.to_string_lossy().into_owned();
    let beta_s = mod_beta.to_string_lossy().into_owned();
    let snap_before_s = snap_before_path.to_string_lossy().into_owned();
    let snap_after_s = snap_after_path.to_string_lossy().into_owned();
    let diff_out_s = diff_out_path.to_string_lossy().into_owned();

    run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_before_s.as_str(),
        "--mod",
        alpha_s.as_str(),
        "--engine-version",
        "0.1.5",
        "--out",
        snap_before_s.as_str(),
        "--json",
    ])
    .expect("audit before snapshot");

    run_hub_args([
        "mod-overlay-audit",
        "--base",
        base_after_s.as_str(),
        "--mod",
        alpha_s.as_str(),
        "--mod",
        beta_s.as_str(),
        "--engine-version",
        "0.1.5",
        "--out",
        snap_after_s.as_str(),
        "--json",
    ])
    .expect("audit after snapshot");

    // 1. Diff via snapshot JSON files (ungated).
    let diff_from_snaps = run_hub_args([
        "mod-overlay-diff",
        snap_before_s.as_str(),
        snap_after_s.as_str(),
        "--out",
        diff_out_s.as_str(),
        "--json",
    ])
    .expect("diff snapshots should pass without gate");

    let parsed = ParsedJson::parse(&diff_from_snaps).expect("parse diff JSON");
    let root = parsed.as_object().expect("diff root");
    assert_eq!(root["command"].as_str().ok(), Some("mod-overlay-diff"));
    assert_eq!(root["status"].as_str().ok(), Some("ok"));
    assert_eq!(root["has_owner_flips"].as_bool().ok(), Some(true));
    assert_eq!(root["owner_flip_count"].as_u64().ok(), Some(1));
    assert_eq!(root["added_count"].as_u64().ok(), Some(1));
    assert_eq!(root["removed_count"].as_u64().ok(), Some(1));
    assert_eq!(root["content_change_count"].as_u64().ok(), Some(1));
    assert_eq!(
        root["newly_introduced_conflict_count"].as_u64().ok(),
        Some(1)
    );

    let diff_file_bytes = fs::read(&diff_out_path).expect("read diff.json");
    assert!(
        diff_file_bytes.ends_with(b"\n") && !diff_file_bytes.contains(&b'\r'),
        "diff.json must be LF-only"
    );

    // 2. Diff via directory stacks directly (with reversed --after-mod order) must produce identical diff_digest_blake3.
    let diff_from_dirs = run_hub_args([
        "mod-overlay-diff",
        "--before-base",
        base_before_s.as_str(),
        "--before-mod",
        alpha_s.as_str(),
        "--after-base",
        base_after_s.as_str(),
        "--after-mod",
        beta_s.as_str(),
        "--after-mod",
        alpha_s.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("diff directory stacks should pass");
    let dirs_parsed = ParsedJson::parse(&diff_from_dirs).expect("parse dir diff JSON");
    assert_eq!(
        root["diff_digest_blake3"],
        dirs_parsed.as_object().expect("dirs root")["diff_digest_blake3"],
        "snapshot-file diff and directory-stack diff must produce identical diff_digest_blake3"
    );

    // 3. --fail-on-owner-flip gate must fail with EXIT_MOD_OVERLAY_OWNER_FLIP.
    let flip_err = run_hub_args([
        "mod-overlay-diff",
        "--before",
        snap_before_s.as_str(),
        "--after",
        snap_after_s.as_str(),
        "--fail-on-owner-flip",
        "--json",
    ])
    .expect_err("owner-flip gate must fail when owner flips exist");
    assert_eq!(flip_err.exit_code(), EXIT_MOD_OVERLAY_OWNER_FLIP);
    let HubError::ModOverlayOwnerFlip { report, .. } = flip_err else {
        panic!("expected HubError::ModOverlayOwnerFlip, got {flip_err:?}");
    };
    let fail_parsed = ParsedJson::parse(&report).expect("parse owner flip failure JSON");
    assert_eq!(
        fail_parsed.as_object().expect("fail obj")["status"]
            .as_str()
            .ok(),
        Some("failed")
    );

    // 4. Diffing identical snapshots passes --fail-on-owner-flip with zero changes.
    let same_out = run_hub_args([
        "mod-overlay-diff",
        snap_before_s.as_str(),
        snap_before_s.as_str(),
        "--fail-on-owner-flip",
        "--json",
    ])
    .expect("identical snapshots should pass --fail-on-owner-flip");
    let same_parsed = ParsedJson::parse(&same_out).expect("parse same diff JSON");
    let same_obj = same_parsed.as_object().expect("same obj");
    assert_eq!(same_obj["owner_flip_count"].as_u64().ok(), Some(0));
    assert_eq!(same_obj["added_count"].as_u64().ok(), Some(0));
    assert_eq!(same_obj["removed_count"].as_u64().ok(), Some(0));
    assert_eq!(same_obj["content_change_count"].as_u64().ok(), Some(0));
}
