use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::{
    MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH,
    MemoryMount, ModCapability, ModDependency, ModFileDigest, ModId, ModIntegrityAlgorithm,
    ModIntegrityManifest, ModLoadOrder, ModManifest, ModMountInput, ModSemVer, ModStackController,
    ModStackSnapshot, ModValidationOptions, VirtualMountStack, sha256_hex,
};
use unbound_engine::core::{DeterministicRng, LayeredWorldHash, Transform, Vec3};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputError, InputRuntime, InputSource, KeyCode, REPLAY_FORMAT_VERSION_V2,
    REPLAY_FORMAT_VERSION_V3, RawInputEvent, ReplayFile, ReplayHeader, ReplayModMismatchKind,
    ReplayModMismatchPolicy, ReplayPlayer, ReplayRecorder,
};
use unbound_engine::persist::{
    ChecksumKind, ModMismatchKind, ModMismatchPolicy, PayloadEncoding, PersistError, SaveCodec,
    SaveSlotManager, SlotPreview,
};
use unbound_engine::{
    EngineCoreModMismatch, EngineModDescriptor, EngineModFingerprintPair, EngineModMismatchPolicy,
    EngineModStackDescriptor, ModBridgeError, assemble_headless_app,
    check_cross_subsystem_mod_compatibility, check_save_preview_and_replay_mod_compatibility,
    compute_layered_world_hash, derive_mod_fingerprints_from_snapshot,
};

type TestResult<T = ()> = Result<T, String>;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> TestResult<Self> {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("unbound_engine_{prefix}_{pid}_{seq}"));
        if path.exists() {
            fs::remove_dir_all(&path).map_err(|err| err.to_string())?;
        }
        fs::create_dir_all(&path).map_err(|err| err.to_string())?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_base_vfs_stack() -> TestResult<VirtualMountStack> {
    let mut stack = VirtualMountStack::new();

    let mut base = MemoryMount::new();
    base.insert("data/balance.ron", b"(hp: 100, speed: 5)\n".to_vec())
        .map_err(|err| err.to_string())?;
    base.insert("data/hotfix.ron", b"(hotfix: 1)\n".to_vec())
        .map_err(|err| err.to_string())?;
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .map_err(|err| err.to_string())?;

    let mut patch = MemoryMount::new();
    patch
        .insert("data/hotfix.ron", b"(hotfix: 2)\n".to_vec())
        .map_err(|err| err.to_string())?;
    stack
        .mount_memory("patch", MOUNT_PRIORITY_PATCH, patch)
        .map_err(|err| err.to_string())?;

    Ok(stack)
}

fn build_memory_mod(
    id: &str,
    version: ModSemVer,
    files: &[(&str, &[u8])],
    deps: &[(&str, ModLoadOrder)],
) -> TestResult<ModMountInput> {
    let mut mount = MemoryMount::new();
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
        mount
            .insert(*path, bytes.to_vec())
            .map_err(|err| err.to_string())?;
        integrity_files.insert(
            (*path).to_owned(),
            ModFileDigest {
                bytes: bytes.len() as u64,
                sha256: sha256_hex(bytes),
                blake3: None,
            },
        );
    }

    let mut dependencies = BTreeMap::new();
    for (dep_id, order) in deps {
        let parsed_id = ModId::parse(*dep_id).map_err(|err| err.to_string())?;
        dependencies.insert(
            parsed_id,
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }

    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);

    let parsed_id = ModId::parse(id).map_err(|err| err.to_string())?;
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: parsed_id,
        name: format!("Test Mod {id}"),
        version,
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        game_compat: None,
        dependencies,
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: integrity_files,
            bundle_sha256: None,
        },
    };

    let manifest_ron = manifest.to_ron_pretty().map_err(|err| err.to_string())?;
    let manifest_sha256 = sha256_hex(manifest_ron.as_bytes());

    Ok(ModMountInput {
        manifest,
        manifest_sha256,
        backend: Box::new(mount),
    })
}

fn mount_snapshot(inputs: Vec<ModMountInput>) -> TestResult<ModStackSnapshot> {
    let mut stack = build_base_vfs_stack()?;
    let mut controller = ModStackController::new();
    controller
        .mount_mods(&mut stack, inputs, &ModValidationOptions::default())
        .map_err(|err| err.to_string())
}

fn build_input_runtime() -> (InputRuntime, ActionId) {
    let move_forward = ActionId::from_name("move_forward");
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
    ctx.add_binding(ActionBinding::key(move_forward, KeyCode::KeyW));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);

    (InputRuntime::new(map, stack), move_forward)
}

fn run_headless_session(
    seed: u64,
    total_ticks: u64,
    mod_pair: Option<&EngineModFingerprintPair>,
    mut player: Option<&mut ReplayPlayer>,
) -> TestResult<(LayeredWorldHash, Option<ReplayFile>)> {
    let mut app = assemble_headless_app(seed);
    let (input_runtime, move_forward) = build_input_runtime();
    app.insert_resource(input_runtime);

    let hero = app
        .world_mut()
        .spawn((Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),));

    let initial_layered = compute_layered_world_hash(&app);
    let mut recorder = if player.is_none() {
        let base_header =
            ReplayHeader::new_layered(seed, "0.1.0", "mod_bridge_arena", 60, initial_layered, 5);
        let header = match mod_pair {
            Some(pair) => pair.attach_to_replay_header(base_header),
            None => base_header,
        };
        Some(ReplayRecorder::new(header))
    } else {
        None
    };

    for tick in 1..=total_ticks {
        if let Some(active_player) = player.as_deref_mut() {
            let snap = active_player.sample_tick(tick);
            if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
                input.current_snapshot = snap;
            }
        } else if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            match tick {
                2 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                }),
                10 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                }),
                _ => {}
            }
        }

        let moving = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| input.current_snapshot.is_pressed(move_forward))
            .unwrap_or(false);
        if moving && let Ok(mut tf) = app.world_mut().get_mut::<Transform>(hero) {
            tf.translation.z += 0.25;
        }

        if let Some(rng) = app.resources_mut().get_mut::<DeterministicRng>() {
            let _ = rng.next_u64();
        }
        app.step_fixed_ticks(1);

        let layered = compute_layered_world_hash(&app);
        if let Some(rec) = recorder.as_mut() {
            let snap = app
                .resources()
                .get::<InputRuntime>()
                .map(|input| input.current_snapshot.clone())
                .unwrap_or_default();
            rec.record_tick(&snap).map_err(|err| err.to_string())?;
            if tick % 5 == 0 {
                rec.record_layered_checkpoint(tick, layered)
                    .map_err(|err| err.to_string())?;
            }
        }
    }

    let final_layered = compute_layered_world_hash(&app);
    let replay_file = match recorder {
        Some(rec) => Some(
            rec.finish_layered(total_ticks, final_layered)
                .map_err(|err| err.to_string())?,
        ),
        None => None,
    };

    Ok((final_layered, replay_file))
}

fn baseline_mod_inputs() -> TestResult<Vec<ModMountInput>> {
    let core_pack = build_memory_mod(
        "community.core_pack",
        ModSemVer::new(1, 0, 0),
        &[("data/balance.ron", b"(hp: 120, speed: 6)\n")],
        &[],
    )?;
    let overhaul = build_memory_mod(
        "community.gameplay_overhaul",
        ModSemVer::new(1, 2, 0),
        &[("data/balance.ron", b"(hp: 150, speed: 7)\n")],
        &[("community.core_pack", ModLoadOrder::LoadAfter)],
    )?;
    Ok(vec![overhaul, core_pack])
}

fn make_save_codec() -> SaveCodec<BTreeMap<String, String>> {
    SaveCodec::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3)
}

fn make_preview(label: &str) -> SlotPreview {
    SlotPreview {
        label: String::from(label),
        playtime_ticks: 15,
        saved_epoch_secs: 1_766_800_000,
        tags: BTreeMap::new(),
    }
}

#[test]
fn mod_stack_same_stack_save_write_replay_record_and_restore_all_pass() -> TestResult {
    const SEED: u64 = 0x2026_0293_0001;
    const TICKS: u64 = 15;

    let snapshot = mount_snapshot(baseline_mod_inputs()?)?;
    assert_eq!(snapshot.active_mods.len(), 2);
    assert_eq!(snapshot.active_mods[0].id.as_str(), "community.core_pack");
    assert_eq!(
        snapshot.active_mods[1].id.as_str(),
        "community.gameplay_overhaul"
    );

    let pair = derive_mod_fingerprints_from_snapshot(&snapshot).map_err(|err| err.to_string())?;
    let descriptor_pair = EngineModStackDescriptor::from_assets_snapshot(&snapshot)
        .and_then(|desc| desc.derive_fingerprints())
        .map_err(|err| err.to_string())?;
    assert_eq!(pair, descriptor_pair);
    assert!(pair.verify_equivalence().map_err(|err| err.to_string())?);

    let (recorded_hash, maybe_replay) = run_headless_session(SEED, TICKS, Some(&pair), None)?;
    let replay_file = maybe_replay.ok_or_else(|| String::from("expected recorded replay file"))?;
    let replay_bytes = replay_file.to_bytes();
    let decoded_replay = ReplayFile::from_bytes(&replay_bytes).map_err(|err| err.to_string())?;
    assert_eq!(
        decoded_replay.header.format_version,
        REPLAY_FORMAT_VERSION_V3
    );
    assert_eq!(
        decoded_replay.header.mod_fingerprint.as_ref(),
        Some(&pair.replay)
    );

    let temp_dir = TempDirGuard::new("mod_stack_happy")?;
    let mut manager = SaveSlotManager::with_device_id(temp_dir.path(), "headless-ci")
        .map_err(|e| e.to_string())?;
    let codec = make_save_codec();
    let mut save_state = BTreeMap::new();
    save_state.insert(String::from("map"), String::from("mod_bridge_arena"));
    save_state.insert(String::from("ticks"), TICKS.to_string());

    let preview = make_preview("Modded Baseline");
    manager
        .save_slot_with_mod_fingerprint("slot_main", &codec, &save_state, &preview, &pair.persist)
        .map_err(|err| err.to_string())?;

    let loaded = manager
        .load_slot_with_mod_check(
            "slot_main",
            &codec,
            Some(&pair.persist),
            ModMismatchPolicy::Strict,
        )
        .map_err(|err| err.to_string())?;
    assert!(loaded.mod_report.is_compatible());
    assert_eq!(loaded.outcome.loaded.data, save_state);

    let (mut player, replay_report) = ReplayPlayer::new_checked(
        decoded_replay,
        Some(&pair.replay),
        ReplayModMismatchPolicy::Strict,
    )
    .map_err(|err| err.to_string())?;
    assert!(replay_report.is_compatible());

    let cross_report = check_save_preview_and_replay_mod_compatibility(
        &loaded.outcome.loaded.header.preview,
        player.header(),
        Some(&pair),
        EngineModMismatchPolicy::Strict,
    )
    .map_err(|err| err.to_string())?;
    assert!(cross_report.is_compatible());
    assert!(cross_report.verdict_consistent);
    assert!(cross_report.five_kind_diagnostics_aligned);
    assert!(!cross_report.legacy_baseline);

    let (replayed_hash, _) = run_headless_session(SEED, TICKS, None, Some(&mut player))?;
    assert_eq!(replayed_hash.ecs_hash, recorded_hash.ecs_hash);
    assert_eq!(replayed_hash.physics_hash, recorded_hash.physics_hash);
    assert_eq!(replayed_hash.nav_hash, recorded_hash.nav_hash);
    assert_eq!(replayed_hash.rng_clock_hash, recorded_hash.rng_clock_hash);
    assert_eq!(replayed_hash.animation_hash, recorded_hash.animation_hash);

    let (dual_run_hash, _) = run_headless_session(SEED, TICKS, None, None)?;
    player
        .verify_final_layered(&dual_run_hash)
        .map_err(|err| err.to_string())?;
    Ok(())
}

#[test]
fn mod_stack_mismatches_sync_intercept_save_and_replay_with_aligned_diagnostics() -> TestResult {
    const SEED: u64 = 0x2026_0293_0002;
    const TICKS: u64 = 10;

    let baseline_snapshot = mount_snapshot(baseline_mod_inputs()?)?;
    let baseline_pair =
        derive_mod_fingerprints_from_snapshot(&baseline_snapshot).map_err(|err| err.to_string())?;

    let (_, maybe_replay) = run_headless_session(SEED, TICKS, Some(&baseline_pair), None)?;
    let replay_file = maybe_replay.ok_or_else(|| String::from("expected recorded replay file"))?;
    let replay_bytes = replay_file.to_bytes();

    let temp_dir = TempDirGuard::new("mod_stack_mismatches")?;
    let mut manager = SaveSlotManager::with_device_id(temp_dir.path(), "headless-ci")
        .map_err(|e| e.to_string())?;
    let codec = make_save_codec();
    let mut save_state = BTreeMap::new();
    save_state.insert(String::from("stage"), String::from("mismatch_matrix"));
    let preview = make_preview("Baseline");
    manager
        .save_slot_with_mod_fingerprint(
            "slot_base",
            &codec,
            &save_state,
            &preview,
            &baseline_pair.persist,
        )
        .map_err(|err| err.to_string())?;

    // 1. 缺失 Mod（移除 community.gameplay_overhaul）
    let missing_snapshot = mount_snapshot(vec![build_memory_mod(
        "community.core_pack",
        ModSemVer::new(1, 0, 0),
        &[("data/balance.ron", b"(hp: 120, speed: 6)\n")],
        &[],
    )?])?;
    let missing_pair =
        derive_mod_fingerprints_from_snapshot(&missing_snapshot).map_err(|err| err.to_string())?;
    assert_sync_mismatch(
        &manager,
        &codec,
        "slot_base",
        &replay_bytes,
        &missing_pair,
        |core| {
            core.iter().any(|item| {
                matches!(
                    item,
                    EngineCoreModMismatch::MissingMod { mod_id, .. }
                        if mod_id == "community.gameplay_overhaul"
                )
            })
        },
        false,
    )?;

    // 2. 多余 Mod（新增 community.extra_loot）
    let mut extra_inputs = baseline_mod_inputs()?;
    extra_inputs.push(build_memory_mod(
        "community.extra_loot",
        ModSemVer::new(1, 0, 0),
        &[("data/loot.ron", b"(drop_rate: 2)\n")],
        &[],
    )?);
    let extra_snapshot = mount_snapshot(extra_inputs)?;
    let extra_pair =
        derive_mod_fingerprints_from_snapshot(&extra_snapshot).map_err(|err| err.to_string())?;
    assert_sync_mismatch(
        &manager,
        &codec,
        "slot_base",
        &replay_bytes,
        &extra_pair,
        |core| {
            core.iter().any(|item| {
                matches!(
                    item,
                    EngineCoreModMismatch::ExtraMod { mod_id, .. }
                        if mod_id == "community.extra_loot"
                )
            })
        },
        false,
    )?;

    // 3. 版本变更（community.gameplay_overhaul 1.2.0 -> 1.3.0）
    let version_snapshot = mount_snapshot(vec![
        build_memory_mod(
            "community.core_pack",
            ModSemVer::new(1, 0, 0),
            &[("data/balance.ron", b"(hp: 120, speed: 6)\n")],
            &[],
        )?,
        build_memory_mod(
            "community.gameplay_overhaul",
            ModSemVer::new(1, 3, 0),
            &[("data/balance.ron", b"(hp: 150, speed: 7)\n")],
            &[("community.core_pack", ModLoadOrder::LoadAfter)],
        )?,
    ])?;
    let version_pair =
        derive_mod_fingerprints_from_snapshot(&version_snapshot).map_err(|err| err.to_string())?;
    assert_sync_mismatch(
        &manager,
        &codec,
        "slot_base",
        &replay_bytes,
        &version_pair,
        |core| {
            core.iter().any(|item| {
                matches!(
                    item,
                    EngineCoreModMismatch::VersionMismatch {
                        mod_id,
                        expected_version,
                        actual_version,
                    } if mod_id == "community.gameplay_overhaul"
                        && expected_version == "1.2.0"
                        && actual_version == "1.3.0"
                )
            })
        },
        false,
    )?;

    // 4. 哈希篡改（同 ID 同版本，但清单内容被篡改）
    let tamper_snapshot = mount_snapshot(vec![
        build_memory_mod(
            "community.core_pack",
            ModSemVer::new(1, 0, 0),
            &[("data/balance.ron", b"(hp: 120, speed: 6)\n")],
            &[],
        )?,
        build_memory_mod(
            "community.gameplay_overhaul",
            ModSemVer::new(1, 2, 0),
            &[("data/balance.ron", b"(hp: 9999, speed: 99)\n")],
            &[("community.core_pack", ModLoadOrder::LoadAfter)],
        )?,
    ])?;
    let tamper_pair =
        derive_mod_fingerprints_from_snapshot(&tamper_snapshot).map_err(|err| err.to_string())?;
    assert_sync_mismatch(
        &manager,
        &codec,
        "slot_base",
        &replay_bytes,
        &tamper_pair,
        |core| {
            core.iter().any(|item| {
                matches!(
                    item,
                    EngineCoreModMismatch::ManifestDigestMismatch { mod_id, .. }
                        if mod_id == "community.gameplay_overhaul"
                )
            })
        },
        false,
    )?;

    Ok(())
}

#[test]
fn mod_stack_load_order_swap_sync_intercepts_save_and_replay() -> TestResult {
    const SEED: u64 = 0x2026_0293_0003;
    const TICKS: u64 = 10;

    let build_ordered_vfs_hash = |first_a: bool| -> TestResult<[u8; 32]> {
        let mut stack = build_base_vfs_stack()?;
        let mut mount_a = MemoryMount::new();
        mount_a
            .insert("data/balance.ron", b"(hp: 200)\n".to_vec())
            .map_err(|err| err.to_string())?;
        let mut mount_b = MemoryMount::new();
        mount_b
            .insert("data/balance.ron", b"(hp: 300)\n".to_vec())
            .map_err(|err| err.to_string())?;

        if first_a {
            stack
                .mount_memory("mod:community.mod_a", MOUNT_PRIORITY_MOD, mount_a)
                .map_err(|err| err.to_string())?;
            stack
                .mount_memory("mod:community.mod_b", MOUNT_PRIORITY_MOD + 1, mount_b)
                .map_err(|err| err.to_string())?;
        } else {
            stack
                .mount_memory("mod:community.mod_b", MOUNT_PRIORITY_MOD, mount_b)
                .map_err(|err| err.to_string())?;
            stack
                .mount_memory("mod:community.mod_a", MOUNT_PRIORITY_MOD + 1, mount_a)
                .map_err(|err| err.to_string())?;
        }
        stack.snapshot_blake3().map_err(|err| err.to_string())
    };

    let vfs_ab = build_ordered_vfs_hash(true)?;
    let vfs_ba = build_ordered_vfs_hash(false)?;
    assert_ne!(vfs_ab, vfs_ba);

    let mod_a = EngineModDescriptor::new("community.mod_a", "1.0.0", [0x11; 32])
        .map_err(|err| err.to_string())?;
    let mod_b = EngineModDescriptor::new("community.mod_b", "1.0.0", [0x22; 32])
        .map_err(|err| err.to_string())?;

    let pair_ab = EngineModStackDescriptor::new(vec![mod_a.clone(), mod_b.clone()], vfs_ab)
        .and_then(|desc| desc.derive_fingerprints())
        .map_err(|err| err.to_string())?;
    let pair_ba = EngineModStackDescriptor::new(vec![mod_b, mod_a], vfs_ba)
        .and_then(|desc| desc.derive_fingerprints())
        .map_err(|err| err.to_string())?;

    let (_, maybe_replay) = run_headless_session(SEED, TICKS, Some(&pair_ab), None)?;
    let replay_file = maybe_replay.ok_or_else(|| String::from("expected recorded replay file"))?;
    let replay_bytes = replay_file.to_bytes();

    let temp_dir = TempDirGuard::new("mod_stack_order")?;
    let mut manager = SaveSlotManager::with_device_id(temp_dir.path(), "headless-ci")
        .map_err(|e| e.to_string())?;
    let codec = make_save_codec();
    let mut save_state = BTreeMap::new();
    save_state.insert(String::from("order"), String::from("a_then_b"));
    let preview = make_preview("Order AB");
    manager
        .save_slot_with_mod_fingerprint(
            "slot_order",
            &codec,
            &save_state,
            &preview,
            &pair_ab.persist,
        )
        .map_err(|err| err.to_string())?;

    assert_sync_mismatch(
        &manager,
        &codec,
        "slot_order",
        &replay_bytes,
        &pair_ba,
        |core| {
            core.len() == 1
                && matches!(
                    core.first(),
                    Some(EngineCoreModMismatch::VfsSnapshotHashMismatch { .. })
                )
        },
        true,
    )?;

    Ok(())
}

#[test]
fn legacy_vanilla_save_and_v2_replay_remain_backward_compatible() -> TestResult {
    const SEED: u64 = 0x2026_0293_0004;
    const TICKS: u64 = 10;

    let (_, maybe_replay) = run_headless_session(SEED, TICKS, None, None)?;
    let legacy_replay = maybe_replay.ok_or_else(|| String::from("expected legacy replay file"))?;
    assert_eq!(
        legacy_replay.header.format_version,
        REPLAY_FORMAT_VERSION_V2
    );
    assert!(legacy_replay.header.mod_fingerprint.is_none());
    let legacy_replay_bytes = legacy_replay.to_bytes();

    let temp_dir = TempDirGuard::new("mod_stack_legacy")?;
    let mut manager = SaveSlotManager::with_device_id(temp_dir.path(), "headless-ci")
        .map_err(|e| e.to_string())?;
    let codec = make_save_codec();
    let mut save_state = BTreeMap::new();
    save_state.insert(String::from("legacy"), String::from("vanilla"));
    let plain_preview = make_preview("Legacy Vanilla");
    manager
        .save_slot("slot_legacy", &codec, &save_state, &plain_preview)
        .map_err(|err| err.to_string())?;

    // 场景 A：当前无指纹（None）下加载旧存档与旧 V2 重放 -> Strict 均放行
    let loaded_none = manager
        .load_slot_with_mod_check("slot_legacy", &codec, None, ModMismatchPolicy::Strict)
        .map_err(|err| err.to_string())?;
    assert!(loaded_none.mod_report.is_compatible());
    assert!(loaded_none.mod_report.legacy_baseline);

    let decoded_none =
        ReplayFile::from_bytes(&legacy_replay_bytes).map_err(|err| err.to_string())?;
    let (player_none, replay_report_none) =
        ReplayPlayer::new_checked(decoded_none, None, ReplayModMismatchPolicy::Strict)
            .map_err(|err| err.to_string())?;
    assert!(replay_report_none.is_compatible());
    assert!(replay_report_none.legacy_baseline);

    let cross_none = check_save_preview_and_replay_mod_compatibility(
        &loaded_none.outcome.loaded.header.preview,
        player_none.header(),
        None,
        EngineModMismatchPolicy::Strict,
    )
    .map_err(|err| err.to_string())?;
    assert!(cross_none.is_compatible());
    assert!(cross_none.legacy_baseline);
    assert!(cross_none.verdict_consistent);
    assert!(cross_none.five_kind_diagnostics_aligned);

    // 场景 B：当前为空 Mod（Vanilla 指纹）下加载旧存档与旧 V2 重放 -> Strict 均放行
    let base_vfs_hash = build_base_vfs_stack()?
        .snapshot_blake3()
        .map_err(|err| err.to_string())?;
    let vanilla_pair = EngineModFingerprintPair::vanilla(base_vfs_hash);
    assert!(vanilla_pair.is_vanilla());

    let loaded_vanilla = manager
        .load_slot_with_mod_check(
            "slot_legacy",
            &codec,
            Some(&vanilla_pair.persist),
            ModMismatchPolicy::Strict,
        )
        .map_err(|err| err.to_string())?;
    assert!(loaded_vanilla.mod_report.is_compatible());
    assert!(loaded_vanilla.mod_report.legacy_baseline);

    let decoded_vanilla =
        ReplayFile::from_bytes(&legacy_replay_bytes).map_err(|err| err.to_string())?;
    let (player_vanilla, replay_report_vanilla) = ReplayPlayer::new_checked(
        decoded_vanilla,
        Some(&vanilla_pair.replay),
        ReplayModMismatchPolicy::Strict,
    )
    .map_err(|err| err.to_string())?;
    assert!(replay_report_vanilla.is_compatible());
    assert!(replay_report_vanilla.legacy_baseline);

    let cross_vanilla = check_save_preview_and_replay_mod_compatibility(
        &loaded_vanilla.outcome.loaded.header.preview,
        player_vanilla.header(),
        Some(&vanilla_pair),
        EngineModMismatchPolicy::Strict,
    )
    .map_err(|err| err.to_string())?;
    assert!(cross_vanilla.is_compatible());
    assert!(cross_vanilla.legacy_baseline);
    assert!(cross_vanilla.verdict_consistent);
    assert!(cross_vanilla.five_kind_diagnostics_aligned);

    // 场景 C：当前已挂载 Mod 时加载旧 Vanilla 存档与旧重放 -> Strict 同步拦截并报告 ExtraMod，Warn 放行
    let modded_snapshot = mount_snapshot(baseline_mod_inputs()?)?;
    let modded_pair =
        derive_mod_fingerprints_from_snapshot(&modded_snapshot).map_err(|err| err.to_string())?;

    let persist_strict = manager.load_slot_with_mod_check(
        "slot_legacy",
        &codec,
        Some(&modded_pair.persist),
        ModMismatchPolicy::Strict,
    );
    assert!(matches!(
        persist_strict,
        Err(PersistError::ModStackIncompatible { .. })
    ));

    let decoded_modded =
        ReplayFile::from_bytes(&legacy_replay_bytes).map_err(|err| err.to_string())?;
    let replay_strict = ReplayPlayer::new_checked(
        decoded_modded,
        Some(&modded_pair.replay),
        ReplayModMismatchPolicy::Strict,
    );
    assert!(matches!(
        replay_strict,
        Err(InputError::ModStackMismatch { .. })
    ));

    let cross_warn = check_cross_subsystem_mod_compatibility(
        None,
        None,
        Some(&modded_pair),
        EngineModMismatchPolicy::Warn,
    )
    .map_err(|err| err.to_string())?;
    assert!(!cross_warn.is_compatible());
    assert!(cross_warn.legacy_baseline);
    assert!(cross_warn.verdict_consistent);
    assert!(cross_warn.five_kind_diagnostics_aligned);
    assert_eq!(cross_warn.core_mismatches().len(), 2);
    assert!(
        cross_warn
            .core_mismatches()
            .iter()
            .all(|item| matches!(item, EngineCoreModMismatch::ExtraMod { .. }))
    );

    Ok(())
}

fn assert_sync_mismatch<F>(
    manager: &SaveSlotManager,
    codec: &SaveCodec<BTreeMap<String, String>>,
    slot_name: &str,
    replay_bytes: &[u8],
    current_pair: &EngineModFingerprintPair,
    predicate: F,
    expect_load_order_mismatch: bool,
) -> TestResult
where
    F: Fn(&[EngineCoreModMismatch]) -> bool,
{
    let persist_strict = manager.load_slot_with_mod_check(
        slot_name,
        codec,
        Some(&current_pair.persist),
        ModMismatchPolicy::Strict,
    );
    assert!(matches!(
        persist_strict,
        Err(PersistError::ModStackIncompatible { .. })
    ));

    let replay_for_strict = ReplayFile::from_bytes(replay_bytes).map_err(|err| err.to_string())?;
    let replay_strict = ReplayPlayer::new_checked(
        replay_for_strict,
        Some(&current_pair.replay),
        ReplayModMismatchPolicy::Strict,
    );
    assert!(matches!(
        replay_strict,
        Err(InputError::ModStackMismatch { .. })
    ));

    let loaded_warn = manager
        .load_slot_with_mod_check(
            slot_name,
            codec,
            Some(&current_pair.persist),
            ModMismatchPolicy::Warn,
        )
        .map_err(|err| err.to_string())?;
    assert!(!loaded_warn.mod_report.is_compatible());

    let replay_for_warn = ReplayFile::from_bytes(replay_bytes).map_err(|err| err.to_string())?;
    let (player_warn, replay_warn_report) = ReplayPlayer::new_checked(
        replay_for_warn,
        Some(&current_pair.replay),
        ReplayModMismatchPolicy::Warn,
    )
    .map_err(|err| err.to_string())?;
    assert!(!replay_warn_report.is_compatible());

    let strict_cross = check_save_preview_and_replay_mod_compatibility(
        &loaded_warn.outcome.loaded.header.preview,
        player_warn.header(),
        Some(current_pair),
        EngineModMismatchPolicy::Strict,
    );
    assert!(matches!(
        strict_cross,
        Err(ModBridgeError::CrossSubsystemIncompatible(_))
    ));

    let warn_cross = check_save_preview_and_replay_mod_compatibility(
        &loaded_warn.outcome.loaded.header.preview,
        player_warn.header(),
        Some(current_pair),
        EngineModMismatchPolicy::Warn,
    )
    .map_err(|err| err.to_string())?;
    assert!(!warn_cross.is_compatible());
    assert!(warn_cross.verdict_consistent);
    assert!(warn_cross.five_kind_diagnostics_aligned);
    assert_eq!(
        warn_cross.has_load_order_mismatch(),
        expect_load_order_mismatch
    );

    if expect_load_order_mismatch {
        assert!(
            warn_cross
                .replay_report
                .mismatches
                .iter()
                .any(|kind| { matches!(kind, ReplayModMismatchKind::LoadOrderMismatch { .. }) })
        );
        assert!(
            warn_cross
                .persist_report
                .mismatches
                .iter()
                .any(|kind| { matches!(kind, ModMismatchKind::VfsSnapshotHashMismatch { .. }) })
        );
    }

    let core = warn_cross.core_mismatches();
    assert!(
        predicate(&core),
        "expected core mismatch predicate to match, got: {core:?}"
    );
    Ok(())
}
