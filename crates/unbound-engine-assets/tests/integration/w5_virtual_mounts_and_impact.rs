//! Wave-5 pure-CPU headless integration tests for:
//! - Multi-mount virtual filesystem priority override (`Patch > Mod > Base`), tie-breaking,
//!   unmount fallback, and deterministic directory enumeration.
//! - Strict virtual path normalization rejecting 10+ malformed / path-traversal classes with zero
//!   panics.
//! - Hundred-node asset dependency graph minimal reverse impact closure (`impact_closure`),
//!   forward topological load ordering (`topological_load_order`), and unreachable orphan discovery
//!   (`find_orphan_assets`).
//! - Dual-run bit-exact determinism across mount insertion orders and graph edge insertion orders.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetDependencyGraph, AssetError, AssetMeta, AssetUid, CookOptions, DirectoryMount,
    MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount, ShipVfsMount,
    ShipVfsSource, VirtualMountStack, cook_directory_to_bytes, meta_path_for,
    normalize_virtual_dir_path, normalize_virtual_path,
};

fn write_meta_for(root: &Path, rel_path: &str) {
    let meta = AssetMeta::deterministic_for_path(rel_path);
    let text = meta.to_ron_pretty().expect("serialize meta");
    fs::write(meta_path_for(&root.join(rel_path)), text).expect("write meta");
}

fn minimal_png_bytes(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    bytes.extend_from_slice(&13_u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes
}

fn assert_valid_topological_order(graph: &AssetDependencyGraph, ordered: &[AssetUid]) {
    let mut positions = BTreeMap::new();
    for (idx, &uid) in ordered.iter().enumerate() {
        assert!(
            positions.insert(uid, idx).is_none(),
            "duplicate uid in topological sequence: {uid}"
        );
    }
    for &node in ordered {
        let node_pos = positions[&node];
        for dep in graph.dependencies_of(node) {
            if let Some(&dep_pos) = positions.get(&dep) {
                assert!(
                    dep_pos < node_pos,
                    "dependency {dep} ({dep_pos}) must precede dependent {node} ({node_pos})"
                );
            }
        }
    }
}

fn hash_uid_slice(tag: &[u8], uids: &[AssetUid]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag);
    hasher.update(&(uids.len() as u64).to_le_bytes());
    for uid in uids {
        hasher.update(&uid.as_u128().to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

#[test]
fn w5_three_layer_mount_override_tiebreak_and_unmount_fallback() {
    let temp = tempfile::tempdir().expect("tempdir");

    // Layer 1 (Base, priority = 0): real cooked .ubpk archive wrapped in ShipVfsMount.
    let base_src = temp.path().join("base_src");
    fs::create_dir_all(base_src.join("config")).expect("mkdir base config");
    fs::create_dir_all(base_src.join("textures/ui")).expect("mkdir base tex");
    fs::write(base_src.join("config/game.ron"), "(version: \"base\")").expect("base game.ron");
    fs::write(
        base_src.join("textures/ui/icon.png"),
        minimal_png_bytes(16, 16),
    )
    .expect("base icon");
    fs::write(base_src.join("textures/sky.png"), minimal_png_bytes(32, 32)).expect("base sky");
    write_meta_for(&base_src, "config/game.ron");
    write_meta_for(&base_src, "textures/ui/icon.png");
    write_meta_for(&base_src, "textures/sky.png");

    let base_ubpk = cook_directory_to_bytes(&base_src, CookOptions::default()).expect("cook base");
    let base_ship = ShipVfsSource::from_bytes(base_ubpk).expect("open base ship vfs");
    let base_mount = ShipVfsMount::from_ship_vfs(base_ship).expect("ship vfs mount");

    // Layer 2a (Mod Alpha, priority = 100): real host directory wrapped in DirectoryMount.
    let mod_alpha_dir = temp.path().join("mod_alpha");
    fs::create_dir_all(mod_alpha_dir.join("config")).expect("mkdir mod_alpha config");
    fs::create_dir_all(mod_alpha_dir.join("mods/alpha")).expect("mkdir mod_alpha extra");
    fs::write(
        mod_alpha_dir.join("config/game.ron"),
        "(version: \"mod_alpha\")",
    )
    .expect("mod_alpha game.ron");
    fs::write(mod_alpha_dir.join("mods/alpha/readme.txt"), b"alpha-only").expect("mod_alpha extra");
    let mod_alpha_mount = DirectoryMount::open(&mod_alpha_dir).expect("open directory mount");

    // Layer 2b (Mod Beta, same priority = 100): MemoryMount to verify deterministic mount_id tie-break.
    let mut mod_beta_mount = MemoryMount::new();
    mod_beta_mount
        .insert("config\\game.ron", b"(version: \"mod_beta\")".to_vec())
        .expect("mod_beta game.ron");
    mod_beta_mount
        .insert("./textures/ui/icon.png", b"mod-beta-icon".to_vec())
        .expect("mod_beta icon");

    // Layer 3 (Patch, priority = 200): MemoryMount hotfix layer.
    let mut patch_mount = MemoryMount::new();
    patch_mount
        .insert("config/game.ron", b"(version: \"patch_01\")".to_vec())
        .expect("patch game.ron");
    patch_mount
        .insert("patches/hotfix.bin", b"hotfix-payload".to_vec())
        .expect("patch hotfix");

    let mut stack = VirtualMountStack::new();
    // Mount in deliberately scrambled order to prove priority + mount_id ordering is order-independent.
    stack
        .mount("mod_beta", MOUNT_PRIORITY_MOD, Box::new(mod_beta_mount))
        .expect("mount mod_beta");
    stack
        .mount("base_pack", MOUNT_PRIORITY_BASE, Box::new(base_mount))
        .expect("mount base_pack");
    stack
        .mount("patch_hotfix", MOUNT_PRIORITY_PATCH, Box::new(patch_mount))
        .expect("mount patch_hotfix");
    stack
        .mount("mod_alpha", MOUNT_PRIORITY_MOD, Box::new(mod_alpha_mount))
        .expect("mount mod_alpha");

    assert_eq!(stack.mount_count(), 4);
    let mounts = stack.mounts();
    let mount_order: Vec<&str> = mounts.iter().map(|d| d.mount_id.as_str()).collect();
    // Strict descending order by (priority, mount_id).
    assert_eq!(
        mount_order,
        vec!["patch_hotfix", "mod_beta", "mod_alpha", "base_pack"]
    );

    // Cross-platform separator normalization hits Patch layer first.
    let resolved_patch = stack
        .read_resolved("./config\\game.ron")
        .expect("resolve config/game.ron");
    assert_eq!(resolved_patch.path, "config/game.ron");
    assert_eq!(resolved_patch.mount_id, "patch_hotfix");
    assert_eq!(resolved_patch.priority, MOUNT_PRIORITY_PATCH);
    assert_eq!(resolved_patch.bytes, b"(version: \"patch_01\")");

    // Unmount Patch -> falls back to mod_beta (same priority 100 as mod_alpha, "mod_beta" > "mod_alpha").
    let removed_patch = stack.unmount("patch_hotfix").expect("unmount patch");
    assert_eq!(removed_patch.mount_id, "patch_hotfix");
    assert!(
        !stack
            .contains("patches/hotfix.bin")
            .expect("contains check")
    );

    let resolved_mod_beta = stack
        .read_resolved("config/game.ron")
        .expect("fallback to mod_beta");
    assert_eq!(resolved_mod_beta.mount_id, "mod_beta");
    assert_eq!(resolved_mod_beta.bytes, b"(version: \"mod_beta\")");

    // Unmount mod_beta -> falls back to mod_alpha.
    assert!(stack.unmount("mod_beta").is_some());
    let resolved_mod_alpha = stack
        .read_resolved("config/game.ron")
        .expect("fallback to mod_alpha");
    assert_eq!(resolved_mod_alpha.mount_id, "mod_alpha");
    assert_eq!(resolved_mod_alpha.bytes, b"(version: \"mod_alpha\")");

    // Unmount mod_alpha -> falls back to base_pack.
    assert!(stack.unmount("mod_alpha").is_some());
    let resolved_base = stack
        .read_resolved("config/game.ron")
        .expect("fallback to base_pack");
    assert_eq!(resolved_base.mount_id, "base_pack");
    assert_eq!(resolved_base.bytes, b"(version: \"base\")");

    // Unmounting non-existent layer returns None cleanly without panicking.
    assert!(stack.unmount("non_existent_layer").is_none());

    // Verify deterministic deduplicated enumeration on remaining base_pack.
    let all_files = stack.list_all_files();
    let paths: Vec<&str> = all_files.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "config/game.ron",
            "textures/sky.png",
            "textures/ui/icon.png",
        ]
    );

    let root_entries = stack.list_directory("").expect("list root");
    let root_summary: Vec<(&str, bool)> = root_entries
        .iter()
        .map(|e| (e.name.as_str(), e.is_dir))
        .collect();
    assert_eq!(root_summary, vec![("config", true), ("textures", true)]);

    let tex_entries = stack
        .list_directory("./textures\\")
        .expect("list textures dir");
    let tex_summary: Vec<(&str, bool)> = tex_entries
        .iter()
        .map(|e| (e.name.as_str(), e.is_dir))
        .collect();
    assert_eq!(tex_summary, vec![("sky.png", false), ("ui", true)]);

    let under_tex = stack
        .list_files_under("textures")
        .expect("list files under textures");
    assert_eq!(under_tex.len(), 2);
    assert_eq!(under_tex[0].path, "textures/sky.png");
    assert_eq!(under_tex[1].path, "textures/ui/icon.png");
}

#[test]
fn w5_strict_path_normalization_blocks_over_ten_malformed_classes() {
    let oversized = format!("textures/{}.png", "a".repeat(5000));

    // 14 distinct malformed / adversarial path classes.
    let malformed_file_paths: Vec<(&str, &str)> = vec![
        ("parent_traversal_leading", "../secret.ron"),
        ("parent_traversal_nested", "textures/ui/../../etc/passwd"),
        ("parent_traversal_backslash", "textures\\..\\secret.png"),
        ("parent_traversal_trailing", "scenes/stage1/.."),
        ("posix_absolute", "/etc/passwd"),
        ("windows_root_backslash", "\\Windows\\System32\\cmd.exe"),
        ("unc_backslash", "\\\\server\\share\\asset.png"),
        ("unc_forward_slash", "//server/share/asset.png"),
        ("windows_drive_slash", "C:/assets/hero.glb"),
        ("windows_drive_backslash", "c:\\assets\\hero.glb"),
        ("windows_drive_relative", "D:relative.ron"),
        ("nul_byte_embedded", "textures/albedo.png\0.txt"),
        ("nul_byte_only", "\0"),
        ("control_lf", "textures/line\nbreak.png"),
        ("control_cr", "textures/carriage\rreturn.png"),
        ("control_tab", "textures/\tindented.png"),
        ("control_del", "textures/del\x7f.png"),
        ("control_c1_unicode", "textures/nel\u{0085}.png"),
        ("empty_string", ""),
        ("dot_only", "."),
        ("dot_slash_only", "./"),
        ("whitespace_only", "   "),
        ("segment_leading_space", "textures/ leading.png"),
        ("trailing_slash_file", "textures/ui/"),
        ("trailing_backslash_file", "textures\\ui\\"),
        ("ntfs_ads_colon", "textures/albedo.png:Zone.Identifier"),
        ("wildcard_star", "textures/*.png"),
        ("wildcard_question", "textures/tile_?.png"),
        ("pipe_char", "textures/a|b.png"),
        ("angle_brackets", "textures/<bad>.png"),
        ("trailing_dot_segment", "textures/bad."),
        ("oversized_path", oversized.as_str()),
    ];

    let mut stack = VirtualMountStack::new();
    let mut mem = MemoryMount::new();
    mem.insert("textures/valid.png", b"ok".to_vec())
        .expect("valid insert");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, mem)
        .expect("mount base");

    for (class_name, raw) in &malformed_file_paths {
        assert!(
            matches!(
                normalize_virtual_path(raw),
                Err(AssetError::InvalidPath { .. })
            ),
            "normalize_virtual_path must reject class `{class_name}` (`{raw:?}`)"
        );
        assert!(
            matches!(stack.contains(raw), Err(AssetError::InvalidPath { .. })),
            "stack.contains must reject class `{class_name}`"
        );
        assert!(
            matches!(
                stack.resolve_metadata(raw),
                Err(AssetError::InvalidPath { .. })
            ),
            "stack.resolve_metadata must reject class `{class_name}`"
        );
        assert!(
            matches!(stack.read_bytes(raw), Err(AssetError::InvalidPath { .. })),
            "stack.read_bytes must reject class `{class_name}`"
        );
        assert!(
            matches!(
                stack.read_resolved(raw),
                Err(AssetError::InvalidPath { .. })
            ),
            "stack.read_resolved must reject class `{class_name}`"
        );

        let mut scratch = MemoryMount::new();
        assert!(
            matches!(
                scratch.insert(raw, b"x".to_vec()),
                Err(AssetError::InvalidPath { .. })
            ),
            "MemoryMount::insert must reject class `{class_name}`"
        );
    }

    // Malformed directory queries must also be rejected cleanly.
    for bad_dir in [
        "../outside",
        "/abs/dir",
        "C:/abs/dir",
        "dir\0bad",
        "dir\nbad",
        "   ",
        "dir:stream",
    ] {
        assert!(
            matches!(
                normalize_virtual_dir_path(bad_dir),
                Err(AssetError::InvalidPath { .. })
            ),
            "normalize_virtual_dir_path must reject `{bad_dir:?}`"
        );
        assert!(
            matches!(
                stack.list_directory(bad_dir),
                Err(AssetError::InvalidPath { .. })
            ),
            "list_directory must reject `{bad_dir:?}`"
        );
    }

    // Malformed mount IDs must be rejected cleanly.
    let long_id = "m".repeat(300);
    for bad_id in ["", "   ", "bad\0id", "bad\nid", long_id.as_str()] {
        assert!(
            matches!(
                stack.mount_memory(bad_id, 1, MemoryMount::new()),
                Err(AssetError::InvalidPath { .. })
            ),
            "mount_memory must reject bad mount_id `{bad_id:?}`"
        );
    }
}

struct HundredNodeFixture {
    leaves: Vec<AssetUid>,
    materials: Vec<AssetUid>,
    child_prefabs: Vec<AssetUid>,
    parent_prefabs: Vec<AssetUid>,
    scenes: Vec<AssetUid>,
    isolated_orphans: Vec<AssetUid>,
    dangling_subgraphs: Vec<(AssetUid, AssetUid)>,
    edges: Vec<(AssetUid, AssetUid)>,
}

fn build_hundred_node_fixture() -> HundredNodeFixture {
    let leaves: Vec<AssetUid> = (0..40)
        .map(|i| AssetUid::from_path(&format!("textures/leaf_{i:03}.png")))
        .collect();
    let materials: Vec<AssetUid> = (0..30)
        .map(|i| AssetUid::from_path(&format!("materials/mat_{i:03}.ron")))
        .collect();
    let child_prefabs: Vec<AssetUid> = (0..25)
        .map(|i| AssetUid::from_path(&format!("prefabs/child_{i:03}.prefab.ron")))
        .collect();
    let parent_prefabs: Vec<AssetUid> = (0..15)
        .map(|i| AssetUid::from_path(&format!("prefabs/parent_{i:03}.prefab.ron")))
        .collect();
    let scenes: Vec<AssetUid> = (0..8)
        .map(|i| AssetUid::from_path(&format!("scenes/level_{i:02}.scene.ron")))
        .collect();
    let isolated_orphans: Vec<AssetUid> = (0..8)
        .map(|i| AssetUid::from_path(&format!("orphans/unused_{i:02}.bin")))
        .collect();
    let dangling_subgraphs: Vec<(AssetUid, AssetUid)> = (0..2)
        .map(|i| {
            (
                AssetUid::from_path(&format!("orphans/dangling_parent_{i}.prefab.ron")),
                AssetUid::from_path(&format!("orphans/dangling_child_{i}.prefab.ron")),
            )
        })
        .collect();

    let mut edges = Vec::new();

    // Partition into two disjoint domains so we can verify zero false-positives across branches:
    // Domain A: leaves[0..20], materials[0..15], child_prefabs[0..12], parent_prefabs[0..7], scenes[0..4]
    // Domain B: leaves[20..40], materials[15..30], child_prefabs[12..25], parent_prefabs[7..15], scenes[4..8]
    for (local, &mat) in materials[0..15].iter().enumerate() {
        edges.push((mat, leaves[local % 20]));
        edges.push((mat, leaves[(local + 5) % 20]));
    }
    for (local, &mat) in materials[15..30].iter().enumerate() {
        edges.push((mat, leaves[20 + (local % 20)]));
        edges.push((mat, leaves[20 + ((local + 5) % 20)]));
    }

    for (local, &cp) in child_prefabs[0..12].iter().enumerate() {
        edges.push((cp, materials[local % 15]));
        edges.push((cp, materials[(local + 3) % 15]));
        edges.push((cp, leaves[local % 20]));
    }
    for (local, &cp) in child_prefabs[12..25].iter().enumerate() {
        edges.push((cp, materials[15 + (local % 15)]));
        edges.push((cp, materials[15 + ((local + 3) % 15)]));
        edges.push((cp, leaves[20 + (local % 20)]));
    }

    for (local, &pp) in parent_prefabs[0..7].iter().enumerate() {
        edges.push((pp, child_prefabs[local % 12]));
        edges.push((pp, child_prefabs[(local + 5) % 12]));
    }
    for (local, &pp) in parent_prefabs[7..15].iter().enumerate() {
        edges.push((pp, child_prefabs[12 + (local % 13)]));
        edges.push((pp, child_prefabs[12 + ((local + 5) % 13)]));
    }

    for (local, &scene) in scenes[0..4].iter().enumerate() {
        edges.push((scene, parent_prefabs[local % 7]));
        edges.push((scene, parent_prefabs[(local + 3) % 7]));
        edges.push((scene, child_prefabs[(local * 3) % 12]));
    }
    for (local, &scene) in scenes[4..8].iter().enumerate() {
        edges.push((scene, parent_prefabs[7 + (local % 8)]));
        edges.push((scene, parent_prefabs[7 + ((local + 4) % 8)]));
        edges.push((scene, child_prefabs[12 + ((local * 3) % 13)]));
    }

    for &(dp, dc) in &dangling_subgraphs {
        edges.push((dp, dc));
    }

    HundredNodeFixture {
        leaves,
        materials,
        child_prefabs,
        parent_prefabs,
        scenes,
        isolated_orphans,
        dangling_subgraphs,
        edges,
    }
}

fn materialize_graph(fixture: &HundredNodeFixture, reverse_order: bool) -> AssetDependencyGraph {
    let mut graph = AssetDependencyGraph::new();
    let mut all_nodes = Vec::new();
    all_nodes.extend_from_slice(&fixture.leaves);
    all_nodes.extend_from_slice(&fixture.materials);
    all_nodes.extend_from_slice(&fixture.child_prefabs);
    all_nodes.extend_from_slice(&fixture.parent_prefabs);
    all_nodes.extend_from_slice(&fixture.scenes);
    all_nodes.extend_from_slice(&fixture.isolated_orphans);
    for &(dp, dc) in &fixture.dangling_subgraphs {
        all_nodes.push(dp);
        all_nodes.push(dc);
    }

    let mut edges = fixture.edges.clone();
    if reverse_order {
        all_nodes.reverse();
        edges.reverse();
    }

    for uid in all_nodes {
        graph.register_node(uid);
    }
    for (dependent, dependency) in edges {
        graph.add_dependency(dependent, dependency);
    }
    graph
}

#[test]
fn w5_hundred_node_dependency_graph_impact_closure_topo_load_and_orphans() {
    let fixture = build_hundred_node_fixture();
    let graph = materialize_graph(&fixture, false);

    // 40 + 30 + 25 + 15 + 8 + 8 + 4 = 130 nodes.
    assert_eq!(graph.node_count(), 130);
    assert!(graph.validate_acyclic().is_ok());

    // 1. Minimal reverse impact closure for changing two Domain-A leaves + an unknown UID.
    let unknown_uid = AssetUid::from_path("does/not/exist.ron");
    let changed = [fixture.leaves[0], fixture.leaves[5], unknown_uid];
    let closure = graph
        .impact_closure(&changed)
        .expect("impact_closure must succeed on acyclic graph");

    assert_eq!(closure.direct_roots.len(), 2);
    assert!(!closure.contains(unknown_uid));
    assert_eq!(
        closure.len(),
        closure.direct_roots.len() + closure.transitive_dependents.len()
    );
    assert_valid_topological_order(&graph, &closure.ordered_closure);

    // Verify zero leakage into Domain B or orphans.
    for &b_scene in &fixture.scenes[4..8] {
        assert!(
            !closure.contains(b_scene),
            "Domain B scene must not be impacted"
        );
    }
    for &b_leaf in &fixture.leaves[20..40] {
        assert!(
            !closure.contains(b_leaf),
            "Domain B leaf must not be impacted"
        );
    }
    for &orphan in &fixture.isolated_orphans {
        assert!(!closure.contains(orphan), "orphan must not be impacted");
    }

    // Verify direct dependents of changed leaves are all included.
    for &root in &closure.direct_roots {
        for dep in graph.dependents_of(root) {
            assert!(closure.contains(dep));
        }
    }

    // 2. Minimal forward topological load order for Domain-A scenes only.
    let domain_a_scenes = &fixture.scenes[0..4];
    let load_order = graph
        .topological_load_order(domain_a_scenes)
        .expect("topological_load_order must succeed");
    assert_valid_topological_order(&graph, &load_order);

    let load_set: BTreeSet<AssetUid> = load_order.iter().copied().collect();
    for &scene in domain_a_scenes {
        assert!(load_set.contains(&scene));
    }
    for &b_scene in &fixture.scenes[4..8] {
        assert!(!load_set.contains(&b_scene));
    }
    for &orphan in &fixture.isolated_orphans {
        assert!(!load_set.contains(&orphan));
    }

    // 3. Orphan discovery from all 8 scenes must catch isolated orphans + dangling subgraphs + any
    //    unreachable nodes, sorted in strict ascending AssetUid order.
    let orphans = graph.find_orphan_assets(&fixture.scenes);
    assert!(orphans.windows(2).all(|w| w[0] < w[1]));
    let orphan_set: BTreeSet<AssetUid> = orphans.iter().copied().collect();
    for &iso in &fixture.isolated_orphans {
        assert!(orphan_set.contains(&iso));
    }
    for &(dp, dc) in &fixture.dangling_subgraphs {
        assert!(orphan_set.contains(&dp));
        assert!(orphan_set.contains(&dc));
    }
    for &scene in &fixture.scenes {
        assert!(!orphan_set.contains(&scene));
    }

    // 4. Cyclic orphan island: find_orphan_assets must still terminate safely and report both
    //    cyclic orphans, while impact_closure / topological_load_order on the cycle return error.
    let mut cyclic_graph = graph.clone();
    let cyc_a = AssetUid::from_path("orphans/cycle_a.prefab.ron");
    let cyc_b = AssetUid::from_path("orphans/cycle_b.prefab.ron");
    cyclic_graph.add_dependency(cyc_a, cyc_b);
    cyclic_graph.add_dependency(cyc_b, cyc_a);

    let cyclic_orphans = cyclic_graph.find_orphan_assets(&fixture.scenes);
    assert!(cyclic_orphans.contains(&cyc_a));
    assert!(cyclic_orphans.contains(&cyc_b));
    assert!(matches!(
        cyclic_graph.impact_closure(&[cyc_a]),
        Err(AssetError::DependencyCycle { .. })
    ));
    assert!(matches!(
        cyclic_graph.topological_load_order(&[cyc_a]),
        Err(AssetError::DependencyCycle { .. })
    ));
}

#[test]
fn w5_dual_run_bit_exact_determinism_for_mounts_and_hundred_node_graph() {
    // --- Part A: VirtualMountStack dual-run determinism under reversed mount & insert order ---
    let build_stack = |reverse: bool| -> VirtualMountStack {
        let mut base = MemoryMount::new();
        let mut mod_a = MemoryMount::new();
        let mut mod_b = MemoryMount::new();
        let mut patch = MemoryMount::new();

        let mut base_items: Vec<(String, Vec<u8>)> = (0..40)
            .map(|i| {
                (
                    format!("textures/set_{}/tile_{i:03}.png", i % 4),
                    format!("base-payload-{i:03}").into_bytes(),
                )
            })
            .collect();
        if reverse {
            base_items.reverse();
        }
        for (p, b) in base_items {
            base.insert(&p, b).expect("base insert");
        }

        for i in (0..40).step_by(3) {
            mod_a
                .insert(
                    &format!("textures\\set_{}\\tile_{i:03}.png", i % 4),
                    format!("mod-a-{i:03}").into_bytes(),
                )
                .expect("mod_a insert");
        }
        for i in (0..40).step_by(5) {
            mod_b
                .insert(
                    &format!("./textures/set_{}//tile_{i:03}.png", i % 4),
                    format!("mod-b-{i:03}").into_bytes(),
                )
                .expect("mod_b insert");
        }
        for i in (0..40).step_by(7) {
            patch
                .insert(
                    &format!("textures/set_{}/tile_{i:03}.png", i % 4),
                    format!("patch-{i:03}").into_bytes(),
                )
                .expect("patch insert");
        }

        let mut stack = VirtualMountStack::new();
        if reverse {
            stack
                .mount_memory("patch", MOUNT_PRIORITY_PATCH, patch)
                .expect("mount patch");
            stack
                .mount_memory("mod_b", MOUNT_PRIORITY_MOD, mod_b)
                .expect("mount mod_b");
            stack
                .mount_memory("mod_a", MOUNT_PRIORITY_MOD, mod_a)
                .expect("mount mod_a");
            stack
                .mount_memory("base", MOUNT_PRIORITY_BASE, base)
                .expect("mount base");
        } else {
            stack
                .mount_memory("base", MOUNT_PRIORITY_BASE, base)
                .expect("mount base");
            stack
                .mount_memory("mod_a", MOUNT_PRIORITY_MOD, mod_a)
                .expect("mount mod_a");
            stack
                .mount_memory("mod_b", MOUNT_PRIORITY_MOD, mod_b)
                .expect("mount mod_b");
            stack
                .mount_memory("patch", MOUNT_PRIORITY_PATCH, patch)
                .expect("mount patch");
        }
        stack
    };

    let stack_a = build_stack(false);
    let stack_b = build_stack(true);

    assert_eq!(stack_a.mounts(), stack_b.mounts());
    assert_eq!(stack_a.list_all_files(), stack_b.list_all_files());
    assert_eq!(
        stack_a.list_directory("").expect("dir root a"),
        stack_b.list_directory("").expect("dir root b")
    );
    assert_eq!(
        stack_a.list_directory("textures").expect("dir tex a"),
        stack_b.list_directory("textures").expect("dir tex b")
    );
    assert_eq!(
        stack_a.snapshot_blake3().expect("snap a"),
        stack_b.snapshot_blake3().expect("snap b")
    );

    // --- Part B: Hundred-node AssetDependencyGraph dual-run bit-exact determinism ---
    let fixture = build_hundred_node_fixture();
    let graph_a = materialize_graph(&fixture, false);
    let graph_b = materialize_graph(&fixture, true);

    let changed_fwd = [fixture.leaves[1], fixture.leaves[7], fixture.leaves[22]];
    let changed_rev = [fixture.leaves[22], fixture.leaves[7], fixture.leaves[1]];

    let impact_a = graph_a.impact_closure(&changed_fwd).expect("impact a");
    let impact_b = graph_b.impact_closure(&changed_rev).expect("impact b");
    assert_eq!(impact_a, impact_b);
    assert_eq!(
        hash_uid_slice(b"impact", &impact_a.ordered_closure),
        hash_uid_slice(b"impact", &impact_b.ordered_closure)
    );

    let targets_fwd = [fixture.scenes[0], fixture.scenes[3], fixture.scenes[6]];
    let targets_rev = [fixture.scenes[6], fixture.scenes[3], fixture.scenes[0]];
    let load_a = graph_a
        .topological_load_order(&targets_fwd)
        .expect("load a");
    let load_b = graph_b
        .topological_load_order(&targets_rev)
        .expect("load b");
    assert_eq!(load_a, load_b);
    assert_eq!(
        hash_uid_slice(b"load", &load_a),
        hash_uid_slice(b"load", &load_b)
    );

    let mut scenes_rev = fixture.scenes.clone();
    scenes_rev.reverse();
    let orphans_a = graph_a.find_orphan_assets(&fixture.scenes);
    let orphans_b = graph_b.find_orphan_assets(&scenes_rev);
    assert_eq!(orphans_a, orphans_b);
    assert_eq!(
        hash_uid_slice(b"orphans", &orphans_a),
        hash_uid_slice(b"orphans", &orphans_b)
    );

    let topo_a = graph_a.topological_order().expect("topo a");
    let topo_b = graph_b.topological_order().expect("topo b");
    assert_eq!(topo_a, topo_b);
}
