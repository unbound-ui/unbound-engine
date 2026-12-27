use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::{
    ModId, ModLockfileModInput, ModLockfileObservedMod, ModManifestLockfile, ModSemVer,
    build_mod_lockfile,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::{
    ModFingerprintEntry as PersistModFingerprintEntry, ModProfileDocument, ModProfileEntry,
    ModProfileStore, ModQuarantineEntryStatus, ModQuarantineFilter, ModQuarantineStore,
    ModSavePolicyConfig, ModStackFingerprint as PersistModStackFingerprint, SAVE_FILE_EXTENSION,
};
use unbound_engine::{
    MOD_PROFILE_BRIDGE_PARTICIPANT_NAME, ModProfileActivationRequest, ModProfileActivationStatus,
    ModProfileLockfileFailurePolicy, ModProfileRuntimeBridge, ModProfileRuntimePolicy,
    ModSaveGateVerdict,
};

static PROFILE_BRIDGE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = PROFILE_BRIDGE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound-engine-mod-profile-bridge-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn build_profile_bundle(
    profile_id: &str,
    generation: u64,
    mods: &[(&str, &str, &[u8])],
) -> (
    ModProfileDocument,
    ModManifestLockfile,
    Vec<ModLockfileObservedMod>,
) {
    let mut lock_inputs = Vec::with_capacity(mods.len());
    let mut entries = Vec::with_capacity(mods.len());
    let mut observed = Vec::with_capacity(mods.len());

    for (idx, &(id, ver, bytes)) in mods.iter().enumerate() {
        let mod_id = ModId::parse(id).expect("valid mod id");
        let semver = ModSemVer::parse(ver).expect("valid semver");
        let vpath = format!("mods/{id}/config.ron");

        lock_inputs.push(
            ModLockfileModInput::new(mod_id.clone(), semver.clone(), idx)
                .with_manifest_bytes(bytes)
                .with_asset_bytes(vpath.clone(), bytes),
        );
        entries.push(ModProfileEntry::new(id, true, true, ver).expect("valid profile entry"));
        observed.push(
            ModLockfileObservedMod::new(mod_id, semver)
                .with_load_order(idx)
                .with_manifest_bytes(bytes)
                .with_asset_bytes(vpath, bytes),
        );
    }

    let lockfile = build_mod_lockfile(lock_inputs).expect("build lockfile");
    let doc = ModProfileDocument::new(
        profile_id,
        format!("Profile {profile_id}"),
        entries,
        Some(lockfile.lockfile_digest_hex()),
        generation,
    )
    .expect("build profile document");

    (doc, lockfile, observed)
}

#[test]
fn mod_profile_bridge_normal_activation_and_switching_with_store() {
    let root = unique_temp_dir("normal-switch");
    let store = ModProfileStore::new(root.join("profiles_store"));

    let (doc_a, lf_a, obs_a) = build_profile_bundle(
        "campaign_alpha",
        1,
        &[
            ("core_rules", "1.0.0", b"core_rules_v1"),
            ("biome_pack", "1.2.0", b"biome_pack_v12"),
        ],
    );
    let (doc_b, lf_b, obs_b) = build_profile_bundle(
        "campaign_beta",
        1,
        &[
            ("core_rules", "1.0.0", b"core_rules_v1"),
            ("hardcore_ai", "2.1.0", b"hardcore_ai_v21"),
        ],
    );

    store.save_profile(&doc_a).expect("save alpha");
    store.save_profile(&doc_b).expect("save beta");
    store
        .set_active_profile("campaign_alpha")
        .expect("set alpha active");

    let mut bridge = ModProfileRuntimeBridge::with_default_policy().expect("create bridge");

    // 1. Activate current disk-active profile.
    let act_a = bridge
        .activate_current_from_store(&store, 10, Some(lf_a), Some(obs_a))
        .expect("activate current profile");
    assert!(act_a.is_activated());
    assert!(!act_a.is_rolled_back());
    assert!(act_a.diagnostics.is_empty());
    assert_eq!(bridge.active_profile_id(), Some("campaign_alpha"));
    assert_eq!(bridge.active_profile_generation(), Some(1));
    assert_eq!(bridge.runtime_generation(), 1);
    let digest_a = bridge.state_digest_blake3();

    // 2. Switch to campaign_beta and verify disk active pointer updates atomically.
    let act_b = bridge
        .activate_profile_from_store(
            &store,
            ModProfileActivationRequest::new(25, "campaign_beta")
                .with_lockfile(lf_b)
                .with_observed_mods(obs_b),
        )
        .expect("switch to beta");
    assert!(act_b.is_activated());
    assert_eq!(
        act_b.active_profile_id_before.as_deref(),
        Some("campaign_alpha")
    );
    assert_eq!(
        act_b.active_profile_id_after.as_deref(),
        Some("campaign_beta")
    );
    assert_eq!(bridge.active_profile_id(), Some("campaign_beta"));
    assert_eq!(bridge.runtime_generation(), 2);
    assert_ne!(bridge.state_digest_blake3(), digest_a);

    let disk_active = store
        .get_active_profile()
        .expect("read active profile")
        .expect("active profile must exist");
    assert_eq!(disk_active.profile_id, "campaign_beta");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mod_profile_bridge_lockfile_drift_tamper_strict_reject_and_rollback_lkg() {
    let root = unique_temp_dir("drift-rollback");
    let store = ModProfileStore::new(root.join("profiles_store"));

    let (doc_v1, lf_v1, obs_v1) = build_profile_bundle(
        "mainline",
        1,
        &[
            ("core_lib", "1.0.0", b"core_v1"),
            ("quest_pack", "1.0.0", b"quest_v1"),
        ],
    );
    store.save_profile(&doc_v1).expect("save mainline gen1");
    store
        .set_active_profile("mainline")
        .expect("set mainline active");

    // 1. StrictReject: activate gen1 cleanly, then test missing / drifted / tampered / order-drifted lockfiles.
    let mut strict_bridge = ModProfileRuntimeBridge::new(
        ModProfileRuntimePolicy::default()
            .with_lockfile_failure_policy(ModProfileLockfileFailurePolicy::StrictReject),
    )
    .expect("create strict bridge");

    let init = strict_bridge
        .activate_profile_from_store(
            &store,
            ModProfileActivationRequest::new(1, "mainline")
                .with_lockfile(lf_v1.clone())
                .with_observed_mods(obs_v1.clone()),
        )
        .expect("activate mainline gen1");
    assert!(init.is_activated());
    let stable_digest = strict_bridge.state_digest_blake3();
    let stable_gen = strict_bridge.runtime_generation();

    // 1a. Missing lockfile -> StrictReject
    let missing = strict_bridge
        .activate_profile_from_store(&store, ModProfileActivationRequest::new(2, "mainline"))
        .expect("missing lockfile outcome");
    assert_eq!(missing.status, ModProfileActivationStatus::Rejected);
    assert!(!missing.is_rolled_back());
    assert!(
        missing
            .diagnostics
            .iter()
            .any(|d| d.code == "MOD_PROFILE_LOCKFILE_MISSING")
    );
    assert_eq!(strict_bridge.state_digest_blake3(), stable_digest);
    assert_eq!(strict_bridge.runtime_generation(), stable_gen);

    // 1b. Tampered observed asset bytes -> StrictReject
    let mut tampered_obs = obs_v1.clone();
    tampered_obs[1].assets[0].content_blake3[0] ^= 0x55;
    let tampered = strict_bridge
        .activate_profile_from_store(
            &store,
            ModProfileActivationRequest::new(3, "mainline")
                .with_lockfile(lf_v1.clone())
                .with_observed_mods(tampered_obs),
        )
        .expect("tampered asset outcome");
    assert_eq!(tampered.status, ModProfileActivationStatus::Rejected);
    assert!(
        tampered
            .diagnostics
            .iter()
            .any(|d| d.code == "MOD_PROFILE_LOCKFILE_ASSET_HASH_TAMPERED")
    );
    assert_eq!(strict_bridge.state_digest_blake3(), stable_digest);

    // 2. Warm RollbackLastKnownGood: upgrade mainline on disk to gen2 with mismatched lockfile digest.
    let (doc_v2_other, lf_v2_other, obs_v2_other) = build_profile_bundle(
        "mainline",
        2,
        &[
            ("core_lib", "1.0.0", b"core_v1"),
            ("quest_pack", "2.0.0", b"quest_v2"),
        ],
    );
    store
        .save_profile(&doc_v2_other)
        .expect("save mainline gen2");

    // Pass gen1 lockfile against gen2 profile -> lockfile digest drift!
    let warm_rb = strict_bridge
        .activate_profile_from_store(
            &store,
            ModProfileActivationRequest::new(4, "mainline")
                .with_lockfile(lf_v1.clone())
                .with_observed_mods(obs_v1.clone())
                .with_failure_policy_override(
                    ModProfileLockfileFailurePolicy::RollbackLastKnownGood,
                ),
        )
        .expect("warm rollback outcome");
    assert_eq!(
        warm_rb.status,
        ModProfileActivationStatus::RolledBackToLastKnownGood
    );
    assert!(warm_rb.is_rolled_back());
    assert_eq!(strict_bridge.active_profile_id(), Some("mainline"));
    assert_eq!(strict_bridge.active_profile_generation(), Some(1));
    assert_eq!(strict_bridge.state_digest_blake3(), stable_digest);
    assert!(
        warm_rb
            .diagnostics
            .iter()
            .any(|d| d.code == "MOD_PROFILE_LOCKFILE_DIGEST_MISMATCH")
    );
    assert!(
        warm_rb
            .diagnostics
            .iter()
            .any(|d| d.code == "MOD_PROFILE_ROLLED_BACK_LAST_KNOWN_GOOD")
    );

    // 3. Cold-start RollbackLastKnownGood: fresh bridge loads broken gen2 from store,
    //    automatically rolls back to historical gen1 (persisting new monotonic gen3 on disk).
    let mut cold_bridge = ModProfileRuntimeBridge::new(
        ModProfileRuntimePolicy::default()
            .with_lockfile_failure_policy(ModProfileLockfileFailurePolicy::RollbackLastKnownGood),
    )
    .expect("create cold bridge");

    let mut tampered_lf_v2 = lf_v2_other;
    tampered_lf_v2.lockfile_digest_blake3[0] ^= 0xff;

    let cold_rb = cold_bridge
        .activate_profile_from_store(
            &store,
            ModProfileActivationRequest::new(50, "mainline")
                .with_lockfile(tampered_lf_v2)
                .with_observed_mods(obs_v2_other)
                .with_historical_lockfile(1, lf_v1),
        )
        .expect("cold rollback outcome");
    assert_eq!(
        cold_rb.status,
        ModProfileActivationStatus::RolledBackToLastKnownGood
    );
    assert!(cold_rb.is_rolled_back());
    assert_eq!(cold_bridge.active_profile_id(), Some("mainline"));
    // Rollback on disk creates monotonic gen 3 with gen 1's verified contents.
    assert_eq!(cold_bridge.active_profile_generation(), Some(3));
    let active_mods = &cold_bridge.active_state().expect("active").enabled_mods;
    assert_eq!(active_mods.len(), 2);
    assert_eq!(active_mods[1].declared_version, "1.0.0");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mod_profile_bridge_save_compatibility_and_quarantine_store_integration() {
    let root = unique_temp_dir("save-quarantine");
    let save_root = root.join("saves");
    fs::create_dir_all(&save_root).expect("create save root");
    let quarantine_store = ModQuarantineStore::for_save_root(&save_root);

    let (doc, lf, obs) = build_profile_bundle(
        "ranked_profile",
        1,
        &[
            ("core_lib", "1.0.0", b"core_v1"),
            ("economy_mod", "1.5.0", b"econ_v15"),
        ],
    );

    let mut bridge = ModProfileRuntimeBridge::new(
        ModProfileRuntimePolicy::default()
            .with_save_policy(ModSavePolicyConfig::strict())
            .with_auto_quarantine_incompatible_saves(true)
            .with_remove_source_slot_on_quarantine(false),
    )
    .expect("create bridge");

    bridge
        .activate_profile_document(
            doc,
            ModProfileActivationRequest::new(10, "ranked_profile")
                .with_lockfile(lf)
                .with_observed_mods(obs),
        )
        .expect("activate ranked_profile");

    let active_fp = bridge
        .active_persist_fingerprint()
        .expect("active persist fingerprint")
        .clone();

    // Prepare two save slot files on disk: slot_ok (compatible) and slot_bad (incompatible missing/drifted mod).
    let slot_ok_path = save_root.join(format!("slot_ok.{SAVE_FILE_EXTENSION}"));
    let slot_bad_path = save_root.join(format!("slot_bad.{SAVE_FILE_EXTENSION}"));
    fs::write(&slot_ok_path, b"UBND_SAVE_PAYLOAD_COMPATIBLE_OK").expect("write slot_ok");
    fs::write(&slot_bad_path, b"UBND_SAVE_PAYLOAD_INCOMPATIBLE_BAD").expect("write slot_bad");

    // 1. Compatible save slot -> Allow, not quarantined.
    let ok_gate = bridge
        .evaluate_save_slot("slot_ok", Some(&active_fp), Some(&quarantine_store), 1)
        .expect("evaluate slot_ok");
    assert_eq!(ok_gate.verdict, ModSaveGateVerdict::Allow);
    assert!(ok_gate.is_openable());
    assert!(ok_gate.is_writable());
    assert!(!ok_gate.is_quarantined());
    assert!(ok_gate.quarantined_entry_id.is_none());

    // 2. Incompatible save slot (saved with an extra/missing mod) -> BlockQuarantined + registered in ModQuarantineStore.
    let incompatible_fp = PersistModStackFingerprint::from_unsorted(
        vec![
            PersistModFingerprintEntry::new("core_lib", "1.0.0", [0x11; 32]).expect("fp1"),
            PersistModFingerprintEntry::new("removed_legacy_mod", "0.9.0", [0x22; 32])
                .expect("fp2"),
        ],
        [0x99; 32],
    )
    .expect("incompatible fp");

    let bad_gate = bridge
        .evaluate_save_slot(
            "slot_bad",
            Some(&incompatible_fp),
            Some(&quarantine_store),
            2,
        )
        .expect("evaluate slot_bad");
    assert_eq!(bad_gate.verdict, ModSaveGateVerdict::BlockQuarantined);
    assert!(!bad_gate.is_openable());
    assert!(!bad_gate.is_writable());
    assert!(bad_gate.is_quarantined());
    let entry_id = bad_gate
        .quarantined_entry_id
        .as_ref()
        .expect("must be registered in quarantine store");
    assert_eq!(
        bridge.quarantined_slot_entries().get("slot_bad"),
        Some(entry_id)
    );

    let catalog = quarantine_store
        .list_entries(&ModQuarantineFilter::for_slot("slot_bad"))
        .expect("query quarantine catalog");
    assert_eq!(catalog.active_quarantined_count, 1);
    let stored = catalog
        .entries
        .get(entry_id)
        .expect("stored quarantine entry");
    assert_eq!(stored.slot_name, "slot_bad");
    assert_eq!(stored.status, ModQuarantineEntryStatus::Quarantined);

    // 3. Batch evaluation determinism across reversed slot input orders.
    let batch_a = bridge
        .evaluate_save_slots_batch(
            [
                ("slot_ok", Some(&active_fp)),
                ("slot_bad", Some(&incompatible_fp)),
            ],
            None,
            3,
        )
        .expect("batch A");
    let batch_b = bridge
        .evaluate_save_slots_batch(
            [
                ("slot_bad", Some(&incompatible_fp)),
                ("slot_ok", Some(&active_fp)),
            ],
            None,
            3,
        )
        .expect("batch B");
    assert_eq!(batch_a.gate_digest_blake3, batch_b.gate_digest_blake3);
    assert_eq!(batch_a.slot_verdicts, batch_b.slot_verdicts);
    assert!(batch_a.has_blocked_slots());
    assert!(batch_a.has_quarantined_slots());

    // Verify *_into buffer reuse on save gate outcomes.
    let mut buf = String::from("DIRTY_GATE_BUF");
    bad_gate.to_canonical_json_into(&mut buf, true);
    assert_eq!(buf, bad_gate.to_canonical_json(true));
    bad_gate.to_canonical_ron_into(&mut buf, true);
    assert_eq!(buf, bad_gate.to_canonical_ron(true));
    batch_a.to_canonical_json_into(&mut buf, false);
    assert_eq!(buf, batch_a.to_canonical_json(false));
    batch_a.to_canonical_ron_into(&mut buf, false);
    assert_eq!(buf, batch_a.to_canonical_ron(false));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mod_profile_bridge_pie_isolation_and_trait_roundtrip_zero_residue() {
    let root = unique_temp_dir("pie-isolation");
    let store = ModProfileStore::new(root.join("profiles_store"));

    let (doc_editor, lf_editor, obs_editor) =
        build_profile_bundle("editor_base", 1, &[("core_lib", "1.0.0", b"core_v1")]);
    let (doc_pie, lf_pie, obs_pie) = build_profile_bundle(
        "pie_override",
        1,
        &[
            ("core_lib", "1.0.0", b"core_v1"),
            ("pie_debug_mod", "0.1.0", b"pie_debug"),
        ],
    );

    store.save_profile(&doc_editor).expect("save editor_base");
    store.save_profile(&doc_pie).expect("save pie_override");
    store
        .set_active_profile("editor_base")
        .expect("set editor_base active");

    let mut bridge = ModProfileRuntimeBridge::with_default_policy().expect("create bridge");
    bridge
        .activate_profile_from_store(
            &store,
            ModProfileActivationRequest::new(1, "editor_base")
                .with_lockfile(lf_editor)
                .with_observed_mods(obs_editor),
        )
        .expect("activate editor_base");

    let pre_pie_json = bridge.export_canonical_json(true);
    let pre_pie_ron = bridge.export_canonical_ron(true);
    let pre_pie_digest = bridge.enter_pie_session().expect("enter PIE");
    assert_eq!(
        bridge.participant_name(),
        MOD_PROFILE_BRIDGE_PARTICIPANT_NAME
    );
    assert_eq!(bridge.state_hash(), pre_pie_digest);

    // Mutate runtime state inside PIE (switch profile + attempt rejected switch).
    let pie_act = bridge
        .activate_profile_from_store(
            &store,
            ModProfileActivationRequest::new(10, "pie_override")
                .with_lockfile(lf_pie)
                .with_observed_mods(obs_pie)
                .with_persist_active_pointer(true),
        )
        .expect("activate pie_override inside PIE");
    assert!(pie_act.is_activated());
    assert_eq!(bridge.active_profile_id(), Some("pie_override"));
    assert_ne!(bridge.state_digest_blake3(), pre_pie_digest);

    // Disk active pointer must NOT be mutated during PIE session.
    let disk_active = store
        .get_active_profile()
        .expect("read disk active")
        .expect("disk active exists");
    assert_eq!(disk_active.profile_id, "editor_base");

    // Exit PIE -> exact zero-residue rollback.
    let restored_digest = bridge.exit_pie_session().expect("exit PIE");
    assert_eq!(restored_digest, pre_pie_digest);
    assert_eq!(bridge.active_profile_id(), Some("editor_base"));
    assert_eq!(bridge.export_canonical_json(true), pre_pie_json);
    assert_eq!(bridge.export_canonical_ron(true), pre_pie_ron);

    // Verify PieParticipant trait methods directly as well.
    bridge.capture_pie_snapshot();
    assert!(bridge.is_in_pie_session());
    bridge.reset_pie_state();
    bridge.restore_pie_snapshot();
    assert!(!bridge.is_in_pie_session());
    assert_eq!(bridge.state_hash(), pre_pie_digest);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mod_profile_bridge_cross_input_order_determinism_and_canonical_exports() {
    let mods = [
        ("mod_alpha", "1.0.0", b"alpha_payload".as_slice()),
        ("mod_beta", "1.2.0", b"beta_payload".as_slice()),
        ("mod_gamma", "2.0.1", b"gamma_payload".as_slice()),
    ];
    let (doc_a, lf_a, obs_a) = build_profile_bundle("det_profile", 1, &mods);
    let (doc_b, lf_b, mut obs_b) = build_profile_bundle("det_profile", 1, &mods);
    obs_b.reverse();

    let mut bridge_a = ModProfileRuntimeBridge::with_default_policy().expect("bridge A");
    let mut bridge_b = ModProfileRuntimeBridge::with_default_policy().expect("bridge B");

    let out_a = bridge_a
        .activate_profile_document(
            doc_a,
            ModProfileActivationRequest::new(42, "det_profile")
                .with_lockfile(lf_a)
                .with_observed_mods(obs_a),
        )
        .expect("activate A");
    let out_b = bridge_b
        .activate_profile_document(
            doc_b,
            ModProfileActivationRequest::new(42, "det_profile")
                .with_lockfile(lf_b)
                .with_observed_mods(obs_b),
        )
        .expect("activate B");

    assert_eq!(out_a.outcome_digest_blake3, out_b.outcome_digest_blake3);
    assert_eq!(
        bridge_a.state_digest_blake3(),
        bridge_b.state_digest_blake3()
    );
    assert_eq!(
        bridge_a.export_canonical_json(true),
        bridge_b.export_canonical_json(true)
    );
    assert_eq!(
        bridge_a.export_canonical_ron(true),
        bridge_b.export_canonical_ron(true)
    );

    let mut reused_json = String::from("PREEXISTING_GARBAGE_JSON\r\n");
    bridge_a.export_canonical_json_into(&mut reused_json, false);
    assert_eq!(reused_json, bridge_b.export_canonical_json(false));
    assert!(!reused_json.contains('\r'));
    assert!(reused_json.ends_with('\n'));

    let mut reused_ron = String::from("PREEXISTING_GARBAGE_RON\r\n");
    bridge_a.export_canonical_ron_into(&mut reused_ron, false);
    assert_eq!(reused_ron, bridge_b.export_canonical_ron(false));
    assert!(!reused_ron.contains('\r'));
    assert!(reused_ron.ends_with('\n'));
}
