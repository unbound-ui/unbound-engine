use std::collections::BTreeSet;

use unbound_engine_assets::{AssetKind, AssetUid};
use unbound_engine_inspector::{
    AssetBrowserEntry, AssetBrowserIndex, AssetBrowserQuery, AssetBrowserViewModel,
    AssetKindFilter, AssetSortDirection, AssetSortKey, BrokenAssetReference,
};

fn build_fixture_entries() -> Vec<AssetBrowserEntry> {
    let scene_uid = AssetUid::from_path("levels/chapter1/arena.scene.ron");
    let hero_prefab_uid = AssetUid::from_path("prefabs/characters/hero.prefab.ron");
    let enemy_prefab_uid = AssetUid::from_path("prefabs/characters/enemy.prefab.ron");
    let hero_mesh_uid = AssetUid::from_path("meshes/characters/hero.glb");
    let shared_tex_uid = AssetUid::from_path("textures/shared/albedo.png");
    let orphan_sfx_uid = AssetUid::from_path("audio/sfx/unused_click.wav");
    let root_cfg_uid = AssetUid::from_path("manifest.ron");
    let missing_shader_uid = AssetUid::from_path("shaders/missing_custom.bin");

    vec![
        AssetBrowserEntry::new(
            scene_uid,
            AssetKind::Scene,
            "levels/chapter1/arena.scene.ron",
        )
        .with_tags(["level", "combat"])
        .with_sidecar(true)
        .with_size_bytes(4_096)
        .with_dependencies([hero_prefab_uid, enemy_prefab_uid]),
        AssetBrowserEntry::new(
            hero_prefab_uid,
            AssetKind::Prefab,
            "prefabs/characters/hero.prefab.ron",
        )
        .with_tags(["character", "hero"])
        .with_sidecar(true)
        .with_size_bytes(2_048)
        .with_dependencies([hero_mesh_uid, shared_tex_uid]),
        AssetBrowserEntry::new(
            enemy_prefab_uid,
            AssetKind::Prefab,
            "prefabs/characters/enemy.prefab.ron",
        )
        .with_tags(["character", "combat"])
        .with_sidecar(false)
        .with_size_bytes(2_048)
        .with_dependencies([shared_tex_uid, missing_shader_uid]),
        AssetBrowserEntry::new(hero_mesh_uid, AssetKind::Gltf, "meshes/characters/hero.glb")
            .with_tags(["character", "rigged"])
            .with_sidecar(true)
            .with_size_bytes(65_536)
            .with_dependency(shared_tex_uid),
        AssetBrowserEntry::new(
            shared_tex_uid,
            AssetKind::Texture,
            "textures/shared/albedo.png",
        )
        .with_tags(["pbr", "shared"])
        .with_sidecar(true)
        .with_size_bytes(131_072),
        AssetBrowserEntry::new(
            orphan_sfx_uid,
            AssetKind::Audio,
            "audio/sfx/unused_click.wav",
        )
        .with_tags(["sfx", "ui"])
        .with_sidecar(false)
        .with_size_bytes(8_192),
        AssetBrowserEntry::new(root_cfg_uid, AssetKind::RonData, "manifest.ron")
            .with_tags(["config"])
            .with_sidecar(true)
            .with_size_bytes(512),
    ]
}

#[test]
fn asset_browser_builds_multilevel_virtual_directory_tree_with_recursive_aggregates() {
    let index = AssetBrowserIndex::from_entries(build_fixture_entries());
    let tree = index.build_directory_tree();

    assert_eq!(tree.path, "");
    assert_eq!(tree.depth, 0);
    assert_eq!(tree.direct_asset_count, 1);
    assert_eq!(tree.total_asset_count, 7);
    assert_eq!(
        tree.total_size_bytes,
        4_096 + 2_048 + 2_048 + 65_536 + 131_072 + 8_192 + 512
    );

    let top_dirs: Vec<&str> = tree.child_directories.keys().map(String::as_str).collect();
    assert_eq!(
        top_dirs,
        vec!["audio", "levels", "meshes", "prefabs", "textures"]
    );

    let prefabs_node = tree
        .find_directory("prefabs")
        .expect("prefabs directory node");
    assert_eq!(prefabs_node.depth, 1);
    assert_eq!(prefabs_node.direct_asset_count, 0);
    assert_eq!(prefabs_node.total_asset_count, 2);
    assert_eq!(prefabs_node.total_size_bytes, 4_096);

    let chars_node = tree
        .find_directory("/prefabs/characters/")
        .expect("prefabs/characters directory node");
    assert_eq!(chars_node.path, "prefabs/characters");
    assert_eq!(chars_node.name, "characters");
    assert_eq!(chars_node.depth, 2);
    assert_eq!(chars_node.direct_asset_count, 2);
    assert_eq!(chars_node.total_asset_count, 2);
    assert_eq!(chars_node.asset_uids.len(), 2);
    assert_eq!(
        chars_node.asset_uids,
        vec![
            AssetUid::from_path("prefabs/characters/enemy.prefab.ron"),
            AssetUid::from_path("prefabs/characters/hero.prefab.ron"),
        ]
    );
}

#[test]
fn asset_browser_filters_by_kind_case_insensitive_substring_prefix_and_tags() {
    let index = AssetBrowserIndex::from_entries(build_fixture_entries());

    let q_kind_and_sub = AssetBrowserQuery::new()
        .with_kind_filter(AssetKindFilter::any_of([
            AssetKind::Prefab,
            AssetKind::Gltf,
        ]))
        .with_text_substring("HERO");
    let v_kind_and_sub = index.query(&q_kind_and_sub);
    let paths: Vec<&str> = v_kind_and_sub
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            "meshes/characters/hero.glb",
            "prefabs/characters/hero.prefab.ron",
        ]
    );

    let q_prefix = AssetBrowserQuery::new()
        .with_path_prefix("PREFABS/CHARACTERS/")
        .with_tag("COMBAT");
    let v_prefix = index.query(&q_prefix);
    assert_eq!(v_prefix.matched_asset_count, 1);
    assert_eq!(
        v_prefix.entries[0].path,
        "prefabs/characters/enemy.prefab.ron"
    );

    let q_dir_sidecar = AssetBrowserQuery::new()
        .with_directory_prefix("PREFABS")
        .with_sidecar_only(true);
    let v_dir_sidecar = index.query(&q_dir_sidecar);
    assert_eq!(v_dir_sidecar.matched_asset_count, 1);
    assert_eq!(
        v_dir_sidecar.entries[0].path,
        "prefabs/characters/hero.prefab.ron"
    );

    let q_only_tex = AssetBrowserQuery::new()
        .with_kind_filter(AssetKindFilter::only(AssetKind::Texture))
        .with_text_substring("PBR");
    let v_only_tex = index.query(&q_only_tex);
    assert_eq!(v_only_tex.matched_asset_count, 1);
    assert_eq!(v_only_tex.entries[0].path, "textures/shared/albedo.png");
}

#[test]
fn asset_browser_tracks_forward_reverse_dependencies_orphans_and_broken_links() {
    let mut index = AssetBrowserIndex::from_entries(build_fixture_entries());

    let scene_uid = AssetUid::from_path("levels/chapter1/arena.scene.ron");
    let hero_prefab_uid = AssetUid::from_path("prefabs/characters/hero.prefab.ron");
    let enemy_prefab_uid = AssetUid::from_path("prefabs/characters/enemy.prefab.ron");
    let hero_mesh_uid = AssetUid::from_path("meshes/characters/hero.glb");
    let shared_tex_uid = AssetUid::from_path("textures/shared/albedo.png");
    let orphan_sfx_uid = AssetUid::from_path("audio/sfx/unused_click.wav");
    let root_cfg_uid = AssetUid::from_path("manifest.ron");
    let missing_shader_uid = AssetUid::from_path("shaders/missing_custom.bin");

    assert_eq!(
        index.forward_dependencies(scene_uid),
        BTreeSet::from([hero_prefab_uid, enemy_prefab_uid])
    );
    assert_eq!(
        index.transitive_dependencies(scene_uid),
        BTreeSet::from([
            hero_prefab_uid,
            enemy_prefab_uid,
            hero_mesh_uid,
            shared_tex_uid,
            missing_shader_uid,
        ])
    );
    assert_eq!(
        index.reverse_dependents(shared_tex_uid),
        BTreeSet::from([hero_prefab_uid, enemy_prefab_uid, hero_mesh_uid])
    );
    assert_eq!(
        index.transitive_dependents(shared_tex_uid),
        BTreeSet::from([hero_prefab_uid, enemy_prefab_uid, hero_mesh_uid, scene_uid])
    );

    assert_eq!(
        index.orphan_assets(),
        vec![orphan_sfx_uid, scene_uid, root_cfg_uid]
    );
    assert_eq!(
        index.orphan_assets_excluding_kinds(&BTreeSet::from([AssetKind::Scene])),
        vec![orphan_sfx_uid, root_cfg_uid]
    );

    let broken = index.broken_references();
    assert_eq!(
        broken,
        vec![BrokenAssetReference {
            source_uid: enemy_prefab_uid,
            source_path: String::from("prefabs/characters/enemy.prefab.ron"),
            missing_target_uid: missing_shader_uid,
        }]
    );
    assert_eq!(
        index.broken_references_for(enemy_prefab_uid),
        vec![missing_shader_uid]
    );

    let broken_only_view = index.query(&AssetBrowserQuery::new().with_broken_refs_only(true));
    assert_eq!(broken_only_view.matched_asset_count, 1);
    assert_eq!(broken_only_view.entries[0].uid, enemy_prefab_uid);
    assert_eq!(broken_only_view.broken_references.len(), 1);

    let orphan_only_view = index.query(&AssetBrowserQuery::new().with_orphans_only(true));
    assert_eq!(orphan_only_view.matched_asset_count, 3);
    assert_eq!(
        orphan_only_view.orphan_uids,
        vec![scene_uid, root_cfg_uid, orphan_sfx_uid]
    );

    assert!(index.add_dependency(shared_tex_uid, hero_mesh_uid));
    assert!(
        index
            .transitive_dependencies(hero_mesh_uid)
            .contains(&shared_tex_uid)
    );
    assert!(
        index
            .transitive_dependents(shared_tex_uid)
            .contains(&scene_uid)
    );

    assert!(index.remove_dependency(enemy_prefab_uid, missing_shader_uid));
    assert!(index.broken_references().is_empty());

    let _ = index.remove(scene_uid);
    assert!(index.is_orphan(enemy_prefab_uid));
    assert!(index.is_orphan(hero_prefab_uid));
}

#[test]
fn asset_browser_sorting_tie_breakers_and_snapshots_are_bit_deterministic() {
    let entries_a = build_fixture_entries();
    let mut entries_b = build_fixture_entries();
    entries_b.reverse();

    let index_a = AssetBrowserIndex::from_entries(entries_a);
    let index_b = AssetBrowserIndex::from_entries(entries_b);

    let by_size_asc =
        AssetBrowserQuery::new().with_sort(AssetSortKey::SizeBytes, AssetSortDirection::Ascending);
    let view_size_asc = index_a.query(&by_size_asc);
    let size_asc_paths: Vec<&str> = view_size_asc
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        size_asc_paths,
        vec![
            "manifest.ron",
            "prefabs/characters/enemy.prefab.ron",
            "prefabs/characters/hero.prefab.ron",
            "levels/chapter1/arena.scene.ron",
            "audio/sfx/unused_click.wav",
            "meshes/characters/hero.glb",
            "textures/shared/albedo.png",
        ]
    );

    let by_size_desc =
        AssetBrowserQuery::new().with_sort(AssetSortKey::SizeBytes, AssetSortDirection::Descending);
    let view_size_desc = index_a.query(&by_size_desc);
    let size_desc_paths: Vec<&str> = view_size_desc
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        size_desc_paths,
        vec![
            "textures/shared/albedo.png",
            "meshes/characters/hero.glb",
            "audio/sfx/unused_click.wav",
            "levels/chapter1/arena.scene.ron",
            "prefabs/characters/enemy.prefab.ron",
            "prefabs/characters/hero.prefab.ron",
            "manifest.ron",
        ]
    );

    for sort_key in [
        AssetSortKey::Name,
        AssetSortKey::Path,
        AssetSortKey::Kind,
        AssetSortKey::Tag,
        AssetSortKey::SizeBytes,
    ] {
        for direction in [
            AssetSortDirection::Ascending,
            AssetSortDirection::Descending,
        ] {
            let query = AssetBrowserQuery::new().with_sort(sort_key, direction);
            let view_1 = index_a.query(&query);
            let view_2 = index_a.query(&query);
            let view_from_reversed = index_b.query(&query);

            assert_eq!(view_1, view_2);
            assert_eq!(view_1, view_from_reversed);
            assert_eq!(
                view_1.content_digest_hex,
                view_from_reversed.content_digest_hex
            );
            assert_eq!(
                view_1.to_summary_text(),
                view_from_reversed.to_summary_text()
            );

            let json_1 = view_1.to_json().expect("serialize view model to json");
            let json_2 = view_from_reversed
                .to_json()
                .expect("serialize reversed view model to json");
            assert_eq!(json_1, json_2);
            assert_eq!(
                AssetBrowserViewModel::from_json(&json_1).expect("deserialize view model json"),
                view_1
            );

            let ron_1 = view_1.to_ron().expect("serialize view model to ron");
            let ron_2 = view_from_reversed
                .to_ron()
                .expect("serialize reversed view model to ron");
            assert_eq!(ron_1, ron_2);
            assert_eq!(
                AssetBrowserViewModel::from_ron(&ron_1).expect("deserialize view model ron"),
                view_1
            );
        }
    }

    let summary_text = view_size_asc.to_summary_text();
    assert!(summary_text.contains("AssetBrowserViewModel matched=7/7"));
    assert!(summary_text.contains("BrokenReferences:"));
    assert!(summary_text.contains("prefabs/characters/enemy.prefab.ron"));
}
