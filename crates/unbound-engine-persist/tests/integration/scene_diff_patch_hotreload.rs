use std::collections::BTreeMap;
use std::fs;
use std::thread;
use std::time::Duration;

use tempfile::TempDir;
use unbound_engine_persist::{
    ComponentData, ComponentOverride, FieldOverride, HotReloadOutcome, HotReloadPolicy,
    NodeOverride, PersistError, PersistentId, PrefabInstance, PrefabLibrary, PrefabTemplate,
    PropertyValue, ResolvedNodeChange, RonHotReloader, SceneDocument, SceneHotReloadOutcome,
    SceneHotReloader, SceneNode, ScenePatch, SceneTransform, atomic_write_ron_file,
    extract_prefab_instance_overrides, propagate_prefab_library_update,
};

fn build_scene_v0() -> SceneDocument {
    let mut scene = SceneDocument::new("levels/citadel", "Citadel V0");
    scene
        .metadata
        .insert(String::from("biome"), String::from("alpine"));
    scene
        .metadata
        .insert(String::from("author"), String::from("editor"));

    let mut root = SceneNode::new("root", "WorldRoot");
    root.persistent_id = PersistentId::new(100);
    root.tags.insert(String::from("level"));
    root.tags.insert(String::from("static"));
    root.components.insert(
        String::from("Lighting"),
        ComponentData::new()
            .with_field("exposure", PropertyValue::Float(1.1))
            .with_field("ambient", PropertyValue::Vec3([0.1, 0.15, 0.2])),
    );
    scene.insert_node(root);

    let mut crate_node = SceneNode::new("prop_crate", "WoodCrate");
    crate_node.parent = Some(String::from("root"));
    crate_node.persistent_id = PersistentId::new(101);
    crate_node.transform = SceneTransform::from_translation([3.0, 0.5, -1.0]);
    crate_node.tags.insert(String::from("destructible"));
    crate_node.components.insert(
        String::from("Health"),
        ComponentData::new()
            .with_field("max_hp", PropertyValue::Int(50))
            .with_field("flammable", PropertyValue::Bool(true)),
    );
    scene.insert_node(crate_node);

    let mut banner = SceneNode::new("prop_banner", "Banner");
    banner.parent = Some(String::from("root"));
    banner.prefab = Some(PrefabInstance::new("prefabs/banner"));
    scene.insert_node(banner);

    scene
}

#[test]
fn scene_patch_diff_apply_invert_compose_and_deterministic_ordering() {
    let s0 = build_scene_v0();

    // Step 1: 修改元数据、节点属性、标签、组件字段、删除节点、新增节点、修改预制体覆盖。
    let mut s1 = s0.clone();
    s1.name = String::from("Citadel V1");
    s1.metadata
        .insert(String::from("biome"), String::from("tundra"));
    s1.metadata
        .insert(String::from("lighting_pass"), String::from("baked"));
    s1.metadata.remove("author");

    if let Some(crate_node) = s1.nodes.get_mut("prop_crate") {
        crate_node.name = String::from("ReinforcedCrate");
        crate_node.enabled = false;
        crate_node.transform = SceneTransform::from_translation([4.5, 0.5, -1.0]);
        crate_node.tags.remove("destructible");
        crate_node.tags.insert(String::from("armored"));
        if let Some(health) = crate_node.components.get_mut("Health") {
            health
                .fields
                .insert(String::from("max_hp"), PropertyValue::Int(120));
            health
                .fields
                .insert(String::from("armor"), PropertyValue::Float(15.0));
            health.fields.remove("flammable");
        }
        crate_node.components.insert(
            String::from("Loot"),
            ComponentData::new().with_field("table", PropertyValue::String(String::from("tier_2"))),
        );
    }

    if let Some(banner) = s1.nodes.get_mut("prop_banner")
        && let Some(inst) = banner.prefab.as_mut()
    {
        inst.overrides.insert(
            String::from("Cloth"),
            ComponentOverride::Patch(BTreeMap::from([(
                String::from("wind"),
                FieldOverride::Set(PropertyValue::Float(2.5)),
            )])),
        );
    }

    let mut portal = SceneNode::new("portal_north", "NorthPortal");
    portal.parent = Some(String::from("root"));
    portal.persistent_id = PersistentId::new(102);
    portal.components.insert(
        String::from("Trigger"),
        ComponentData::new().with_field("radius", PropertyValue::Float(3.0)),
    );
    s1.insert_node(portal);

    // Step 2: 再做一轮编辑（删掉 prop_banner，修改 portal_north 位置与半径）。
    let mut s2 = s1.clone();
    s2.nodes.remove("prop_banner");
    if let Some(p) = s2.nodes.get_mut("portal_north") {
        p.transform = SceneTransform::from_translation([0.0, 2.0, 10.0]);
        if let Some(trig) = p.components.get_mut("Trigger") {
            trig.fields
                .insert(String::from("radius"), PropertyValue::Float(5.5));
        }
    }

    let p01 = ScenePatch::diff(&s0, &s1);
    let p12 = ScenePatch::diff(&s1, &s2);
    assert!(!p01.is_empty());
    assert!(!p12.is_empty());

    // 正向应用与逆向 Undo 往返等价。
    let Ok(applied_s1) = p01.apply(&s0) else {
        panic!("p01 apply failed");
    };
    assert_eq!(applied_s1, s1);
    let Ok(applied_s2) = p12.apply(&applied_s1) else {
        panic!("p12 apply failed");
    };
    assert_eq!(applied_s2, s2);

    let Ok(undo_to_s1) = p12.invert().apply(&s2) else {
        panic!("p12 invert apply failed");
    };
    assert_eq!(undo_to_s1, s1);
    let Ok(undo_to_s0) = p01.invert().apply(&undo_to_s1) else {
        panic!("p01 invert apply failed");
    };
    assert_eq!(undo_to_s0, s0);

    // 组合补丁与直算补丁逐字节确定性等价。
    let Ok(composed) = ScenePatch::compose(&p01, &p12, &s0) else {
        panic!("compose failed");
    };
    let direct = ScenePatch::diff(&s0, &s2);
    assert_eq!(composed, direct);
    assert_eq!(composed.content_digest().ok(), direct.content_digest().ok());

    // 不同插入顺序构造的两个场景产生的 ScenePatch 规范化 RON 与 BLAKE3 完全一致。
    let mut s2_reordered = SceneDocument::new("levels/citadel", "Citadel V1");
    s2_reordered
        .metadata
        .insert(String::from("lighting_pass"), String::from("baked"));
    s2_reordered
        .metadata
        .insert(String::from("biome"), String::from("tundra"));
    for (_, node) in s2.nodes.iter().rev() {
        s2_reordered.insert_node(node.clone());
    }
    let patch_reordered = ScenePatch::diff(&s0, &s2_reordered);
    let Ok(ron_a) = direct.to_canonical_ron() else {
        panic!("canonical ron A failed");
    };
    let Ok(ron_b) = patch_reordered.to_canonical_ron() else {
        panic!("canonical ron B failed");
    };
    assert_eq!(ron_a.as_str(), ron_b.as_str());
    assert_eq!(ron_a.digest, ron_b.digest);

    // 冲突检测：对已分叉的基准应用补丁必须报错而不静默覆盖。
    let mut diverged = s0;
    diverged.name = String::from("Diverged");
    assert!(matches!(
        p01.apply(&diverged),
        Err(PersistError::SnapshotDiffConflict { .. })
    ));
}

#[test]
fn prefab_propagation_override_precedence_nested_prefabs_and_stale_child_pruning() {
    // 构造嵌套预制体：prefabs/weapon_laser -> prefabs/drone（包含 turret、thruster、obsolete_sensor）。
    let mut weapon_v1 = PrefabTemplate {
        schema_version: 1,
        id: String::from("prefabs/weapon_laser"),
        name: String::from("LaserWeapon"),
        root_node_id: String::from("root"),
        nodes: BTreeMap::new(),
        metadata: BTreeMap::new(),
    };
    let mut weapon_root_v1 = SceneNode::new("root", "LaserRoot");
    weapon_root_v1.components.insert(
        String::from("Weapon"),
        ComponentData::new()
            .with_field("damage", PropertyValue::Int(12))
            .with_field("fire_rate", PropertyValue::Float(2.0)),
    );
    weapon_v1.nodes.insert(String::from("root"), weapon_root_v1);

    let mut drone_v1 = PrefabTemplate {
        schema_version: 1,
        id: String::from("prefabs/drone"),
        name: String::from("ScoutDrone"),
        root_node_id: String::from("root"),
        nodes: BTreeMap::new(),
        metadata: BTreeMap::new(),
    };
    let mut drone_root_v1 = SceneNode::new("root", "DroneRoot");
    drone_root_v1.tags.insert(String::from("aerial"));
    drone_root_v1.components.insert(
        String::from("Stats"),
        ComponentData::new()
            .with_field("hp", PropertyValue::Int(100))
            .with_field("speed", PropertyValue::Float(5.0))
            .with_field("debug_tag", PropertyValue::Bool(true)),
    );
    drone_root_v1.components.insert(
        String::from("Faction"),
        ComponentData::new().with_field("team", PropertyValue::String(String::from("neutral"))),
    );
    drone_v1.nodes.insert(String::from("root"), drone_root_v1);

    let mut turret_v1 = SceneNode::new("turret", "DroneTurret");
    turret_v1.parent = Some(String::from("root"));
    turret_v1.tags.insert(String::from("stock_gun"));
    turret_v1.prefab = Some(PrefabInstance::new("prefabs/weapon_laser"));
    drone_v1.nodes.insert(String::from("turret"), turret_v1);

    let mut obsolete_v1 = SceneNode::new("obsolete_sensor", "OldSensor");
    obsolete_v1.parent = Some(String::from("root"));
    drone_v1
        .nodes
        .insert(String::from("obsolete_sensor"), obsolete_v1);

    let mut lib_v1 = PrefabLibrary::new();
    lib_v1.insert(weapon_v1.clone());
    lib_v1.insert(drone_v1.clone());

    // 场景中实例化一个精英无人机：覆盖 Stats.hp、移除 Stats.debug_tag、覆盖子 turret 的 Weapon.damage，
    // 为 obsolete_sensor 设置 child_override，并挂载本地 Faction 组件（最高优先级）。
    let mut scene = SceneDocument::new("levels/hangar", "Hangar");
    let mut elite = SceneNode::new("drone_elite", "EliteDrone");
    let mut inst = PrefabInstance::new("prefabs/drone");
    inst.overrides.insert(
        String::from("Stats"),
        ComponentOverride::Patch(BTreeMap::from([
            (
                String::from("hp"),
                FieldOverride::Set(PropertyValue::Int(300)),
            ),
            (String::from("debug_tag"), FieldOverride::Remove),
        ])),
    );
    let mut turret_ov = NodeOverride {
        name: Some(String::from("OverclockedTurret")),
        ..NodeOverride::default()
    };
    turret_ov.remove_tags.insert(String::from("stock_gun"));
    turret_ov.add_tags.insert(String::from("elite_gun"));
    turret_ov.components.insert(
        String::from("Weapon"),
        ComponentOverride::Patch(BTreeMap::from([(
            String::from("damage"),
            FieldOverride::Set(PropertyValue::Int(40)),
        )])),
    );
    inst.child_overrides
        .insert(String::from("turret"), turret_ov);
    inst.child_overrides.insert(
        String::from("obsolete_sensor"),
        NodeOverride {
            enabled: Some(false),
            ..NodeOverride::default()
        },
    );
    elite.prefab = Some(inst);
    elite.components.insert(
        String::from("Faction"),
        ComponentData::new().with_field("team", PropertyValue::String(String::from("boss"))),
    );
    scene.insert_node(elite);

    // 升级预制体库到 v2：
    // - weapon_laser: damage 12 -> 18（应被 elite 的 turret 覆盖屏蔽），fire_rate 2.0 -> 3.5（应传播），新增 element="plasma"（应传播）
    // - drone: hp 100 -> 140（应被实例覆盖 300 屏蔽），speed 5.0 -> 8.0（应传播），删除 obsolete_sensor，新增 shield_emitter 子节点
    let mut weapon_v2 = weapon_v1;
    if let Some(wr) = weapon_v2.nodes.get_mut("root")
        && let Some(w) = wr.components.get_mut("Weapon")
    {
        w.fields
            .insert(String::from("damage"), PropertyValue::Int(18));
        w.fields
            .insert(String::from("fire_rate"), PropertyValue::Float(3.5));
        w.fields.insert(
            String::from("element"),
            PropertyValue::String(String::from("plasma")),
        );
    }

    let mut drone_v2 = drone_v1;
    if let Some(dr) = drone_v2.nodes.get_mut("root")
        && let Some(stats) = dr.components.get_mut("Stats")
    {
        stats
            .fields
            .insert(String::from("hp"), PropertyValue::Int(140));
        stats
            .fields
            .insert(String::from("speed"), PropertyValue::Float(8.0));
    }
    drone_v2.nodes.remove("obsolete_sensor");
    let mut shield = SceneNode::new("shield_emitter", "ShieldEmitter");
    shield.parent = Some(String::from("root"));
    shield.components.insert(
        String::from("Shield"),
        ComponentData::new().with_field("capacity", PropertyValue::Int(80)),
    );
    drone_v2
        .nodes
        .insert(String::from("shield_emitter"), shield);

    let mut lib_v2 = PrefabLibrary::new();
    lib_v2.insert(weapon_v2);
    lib_v2.insert(drone_v2.clone());

    let Ok(prop) = propagate_prefab_library_update(&scene, &lib_v1, &lib_v2, "hangar.scene.ron")
    else {
        panic!("prefab propagation must succeed");
    };

    // 1. 失效子节点覆盖已被自动安全清理，且附带 Warning 与可逆 ScenePatch。
    assert_eq!(
        prop.pruned_child_overrides.get("drone_elite"),
        Some(&vec![String::from("obsolete_sensor")])
    );
    assert!(
        prop.diagnostics
            .contains_code("PREFAB_PRUNED_STALE_CHILD_OVERRIDE")
    );
    assert!(prop.diagnostics.is_ok());
    assert!(!prop.scene_patch.is_empty());
    assert_eq!(
        prop.scene_patch.apply(&scene).ok(),
        Some(prop.reconciled_scene.clone())
    );
    assert_eq!(
        prop.scene_patch.invert().apply(&prop.reconciled_scene).ok(),
        Some(scene)
    );

    // 2. 验证根节点覆盖优先级：模板基类 < 实例 overrides < 节点本地 components。
    let Some(resolved_root) = prop.resolved_after.node("drone_elite") else {
        panic!("drone_elite missing");
    };
    let Some(stats) = resolved_root.components.get("Stats") else {
        panic!("Stats missing");
    };
    assert_eq!(stats.get("hp"), Some(&PropertyValue::Int(300)));
    assert_eq!(stats.get("speed"), Some(&PropertyValue::Float(8.0)));
    assert_eq!(stats.get("debug_tag"), None);
    let Some(faction) = resolved_root.components.get("Faction") else {
        panic!("Faction missing");
    };
    assert_eq!(
        faction.get("team"),
        Some(&PropertyValue::String(String::from("boss")))
    );

    // 3. 验证嵌套预制体子节点更新传播 + 子节点覆盖保留。
    let Some(resolved_turret) = prop.resolved_after.node("drone_elite/turret") else {
        panic!("drone_elite/turret missing");
    };
    assert_eq!(resolved_turret.name, "OverclockedTurret");
    assert!(!resolved_turret.tags.contains("stock_gun"));
    assert!(resolved_turret.tags.contains("elite_gun"));
    let Some(weapon) = resolved_turret.components.get("Weapon") else {
        panic!("Weapon component missing on turret");
    };
    assert_eq!(weapon.get("damage"), Some(&PropertyValue::Int(40)));
    assert_eq!(weapon.get("fire_rate"), Some(&PropertyValue::Float(3.5)));
    assert_eq!(
        weapon.get("element"),
        Some(&PropertyValue::String(String::from("plasma")))
    );

    // 4. 验证新增与删除子节点均反映在 affected_nodes 中。
    assert!(matches!(
        prop.affected_nodes.get("drone_elite/shield_emitter"),
        Some(ResolvedNodeChange::Added(_))
    ));
    assert!(matches!(
        prop.affected_nodes.get("drone_elite/obsolete_sensor"),
        Some(ResolvedNodeChange::Removed(_))
    ));

    // 5. 验证反向提取覆盖的正确性。
    let Ok(extracted) = extract_prefab_instance_overrides(
        &drone_v2,
        &resolved_root.components,
        &lib_v2,
        "extract_drone",
    ) else {
        panic!("extract overrides must succeed");
    };
    assert_eq!(
        extracted.get("Stats"),
        Some(&ComponentOverride::Patch(BTreeMap::from([
            (
                String::from("hp"),
                FieldOverride::Set(PropertyValue::Int(300))
            ),
            (String::from("debug_tag"), FieldOverride::Remove),
        ])))
    );
    assert_eq!(
        extracted.get("Faction"),
        Some(&ComponentOverride::Patch(BTreeMap::from([(
            String::from("team"),
            FieldOverride::Set(PropertyValue::String(String::from("boss"))),
        )])))
    );
}

#[test]
fn atomic_ron_hot_reload_protects_memory_against_partial_corrupt_semantic_and_oversized_files() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("TempDir failed");
    };
    let scene_path = temp_dir.path().join("citadel.scene.ron");

    let mut prefabs = PrefabLibrary::new();
    let mut banner_tpl = PrefabTemplate {
        schema_version: 1,
        id: String::from("prefabs/banner"),
        name: String::from("Banner"),
        root_node_id: String::from("root"),
        nodes: BTreeMap::new(),
        metadata: BTreeMap::new(),
    };
    banner_tpl
        .nodes
        .insert(String::from("root"), SceneNode::new("root", "BannerRoot"));
    prefabs.insert(banner_tpl);

    let initial = build_scene_v0();
    assert!(atomic_write_ron_file(&scene_path, &initial).is_ok());

    let Ok(mut reloader) =
        SceneHotReloader::from_file(&scene_path, Some(&prefabs), HotReloadPolicy::immediate())
    else {
        panic!("initial SceneHotReloader::from_file must succeed");
    };

    // (a) 0 字节空文件
    assert!(fs::write(&scene_path, "").is_ok());
    let res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        res,
        SceneHotReloadOutcome::Rejected {
            suspected_partial_write: true,
            ref diagnostics,
            ..
        } if diagnostics.contains_code("RON_PARTIAL_EMPTY_FILE")
    ));
    assert_eq!(reloader.current(), &initial);

    // (b) 未闭合字符串（半写）
    assert!(
        fs::write(
            &scene_path,
            "(schema_version: 1, scene_id: \"levels/citadel"
        )
        .is_ok()
    );
    let res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        res,
        SceneHotReloadOutcome::Rejected {
            suspected_partial_write: true,
            ref diagnostics,
            ..
        } if diagnostics.contains_code("RON_PARTIAL_UNTERMINATED_STRING")
    ));
    assert_eq!(reloader.current(), &initial);

    // (c) 未闭合块注释（半写）
    assert!(fs::write(&scene_path, "/* incomplete header\n(schema_version: 1)").is_ok());
    let res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        res,
        SceneHotReloadOutcome::Rejected {
            suspected_partial_write: true,
            ref diagnostics,
            ..
        } if diagnostics.contains_code("RON_PARTIAL_UNCLOSED_COMMENT")
    ));
    assert_eq!(reloader.current(), &initial);

    // (d) 非法 UTF-8 字节流
    assert!(fs::write(&scene_path, [0xff_u8, 0xfe, 0x00, 0x80]).is_ok());
    let res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        res,
        SceneHotReloadOutcome::Rejected { ref diagnostics, .. }
            if diagnostics.contains_code("RON_INVALID_UTF8")
    ));
    assert_eq!(reloader.current(), &initial);

    // (e) 未知字段语法错
    let Ok(good_ron) = initial.to_canonical_ron() else {
        panic!("to_canonical_ron failed");
    };
    let bad_unknown = good_ron.as_str().replacen("scene_id:", "scene_id_typo:", 1);
    assert!(fs::write(&scene_path, bad_unknown).is_ok());
    let res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        res,
        SceneHotReloadOutcome::Rejected { ref diagnostics, .. }
            if diagnostics.contains_code("RON_UNKNOWN_FIELD")
    ));
    assert_eq!(reloader.current(), &initial);

    // (f) 非有限浮点 NaN
    let bad_nan = good_ron.as_str().replacen("1.1", "NaN", 1);
    assert!(fs::write(&scene_path, bad_nan).is_ok());
    let res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        res,
        SceneHotReloadOutcome::Rejected { ref diagnostics, .. }
            if diagnostics.contains_code("RON_NON_FINITE_FLOAT")
    ));
    assert_eq!(reloader.current(), &initial);

    // (g) 语义校验失败：引用不存在的预制体
    let bad_prefab = good_ron
        .as_str()
        .replacen("prefabs/banner", "prefabs/nonexistent", 1);
    assert!(fs::write(&scene_path, bad_prefab).is_ok());
    let res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        res,
        SceneHotReloadOutcome::Rejected { ref diagnostics, .. }
            if diagnostics.contains_code("PREFAB_MISSING_TEMPLATE")
    ));
    assert_eq!(reloader.current(), &initial);
    assert_eq!(reloader.rejected_count(), 7);

    // (h) 最终原子写入合法更新版本，必须无缝恢复并输出精确可逆 ScenePatch。
    let mut updated = initial.clone();
    updated.name = String::from("Citadel Live Reloaded");
    assert!(atomic_write_ron_file(&scene_path, &updated).is_ok());

    let ok_res = reloader.reload_from_file(&scene_path, Some(&prefabs));
    let SceneHotReloadOutcome::Reloaded { patch, .. } = ok_res else {
        panic!("expected Reloaded after writing valid scene");
    };
    assert_eq!(reloader.current(), &updated);
    assert_eq!(reloader.reload_count(), 1);
    assert!(reloader.last_error().is_none());
    assert_eq!(patch.apply(&initial).ok(), Some(updated.clone()));
    assert_eq!(patch.invert().apply(&updated).ok(), Some(initial));

    // (i) 单文件超过大小上限策略拦截。
    let tiny_policy = HotReloadPolicy {
        max_file_bytes: 32,
        ..HotReloadPolicy::immediate()
    };
    let Ok(mut tiny_reloader) = SceneHotReloader::from_scene(updated.clone(), tiny_policy) else {
        panic!("from_scene failed");
    };
    let mut updated_2 = updated.clone();
    updated_2.name = String::from("Citadel Too Big");
    assert!(atomic_write_ron_file(&scene_path, &updated_2).is_ok());
    let oversized = tiny_reloader.reload_from_file(&scene_path, Some(&prefabs));
    assert!(matches!(
        oversized,
        SceneHotReloadOutcome::Rejected { ref diagnostics, .. }
            if diagnostics.contains_code("RON_FILE_TOO_LARGE")
    ));
    assert_eq!(tiny_reloader.current(), &updated);
}

#[test]
fn hot_reload_recovers_from_transient_partial_write_with_retry_policy() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("TempDir failed");
    };
    let scene_path = temp_dir.path().join("live.scene.ron");

    let s0 = build_scene_v0();
    let mut s1 = s0.clone();
    s1.name = String::from("Citadel After Writer Flush");
    assert!(atomic_write_ron_file(&scene_path, &s0).is_ok());

    let policy = HotReloadPolicy {
        max_attempts: 20,
        retry_delay_ms: 15,
        require_stable_read: true,
        ..HotReloadPolicy::default()
    };
    let Ok(mut reloader) = SceneHotReloader::from_file(&scene_path, None, policy) else {
        panic!("initial load failed");
    };

    // 先写入半写内容模拟外部编辑器刚 truncate / 写一半，再由后台线程 25ms 后原子落盘完整文件。
    assert!(
        fs::write(
            &scene_path,
            "(\n    schema_version: 1,\n    scene_id: \"levels/"
        )
        .is_ok()
    );
    let writer_path = scene_path.clone();
    let target_scene = s1.clone();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(25));
        let _ = atomic_write_ron_file(&writer_path, &target_scene);
    });

    let outcome = reloader.reload_from_file(&scene_path, None);
    let _ = handle.join();

    let SceneHotReloadOutcome::Reloaded {
        patch, attempts, ..
    } = outcome
    else {
        panic!("reloader should recover once writer flushes complete RON");
    };
    assert!(attempts >= 2);
    assert_eq!(reloader.current(), &s1);
    assert_eq!(patch.apply(&s0).ok(), Some(s1));
}

#[test]
fn generic_prefab_hot_reloader_integrates_with_scene_propagation() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("TempDir failed");
    };
    let prefab_path = temp_dir.path().join("crate.prefab.ron");

    let mut tpl_v1 = PrefabTemplate {
        schema_version: 1,
        id: String::from("prefabs/crate"),
        name: String::from("Crate"),
        root_node_id: String::from("root"),
        nodes: BTreeMap::new(),
        metadata: BTreeMap::new(),
    };
    let mut root_v1 = SceneNode::new("root", "CrateRoot");
    root_v1.components.insert(
        String::from("Prop"),
        ComponentData::new()
            .with_field("mass", PropertyValue::Float(10.0))
            .with_field("color", PropertyValue::String(String::from("brown"))),
    );
    tpl_v1.nodes.insert(String::from("root"), root_v1);
    assert!(atomic_write_ron_file(&prefab_path, &tpl_v1).is_ok());

    let Ok(mut prefab_reloader) =
        RonHotReloader::from_file(&prefab_path, HotReloadPolicy::immediate(), |src, ctx| {
            PrefabTemplate::from_ron_str(src, ctx, None)
        })
    else {
        panic!("prefab cold load failed");
    };

    // 写入坏预制体（root_node_id 缺失）-> 被拒绝且内存旧预制体不丢失。
    let mut bad_tpl = tpl_v1.clone();
    bad_tpl.root_node_id = String::from("missing_root");
    assert!(atomic_write_ron_file(&prefab_path, &bad_tpl).is_ok());
    let rejected = prefab_reloader.reload_from_file(&prefab_path, |src, ctx| {
        PrefabTemplate::from_ron_str(src, ctx, None)
    });
    assert!(matches!(
        rejected,
        HotReloadOutcome::Rejected { ref diagnostics, .. }
            if diagnostics.contains_code("PREFAB_MISSING_ROOT_NODE")
    ));
    assert_eq!(prefab_reloader.current(), &tpl_v1);

    // 写入合法 v2 预制体 -> 热重载成功，并联动 propagate_prefab_library_update 传播到场景实例。
    let mut tpl_v2 = tpl_v1.clone();
    if let Some(r) = tpl_v2.nodes.get_mut("root")
        && let Some(prop) = r.components.get_mut("Prop")
    {
        prop.fields
            .insert(String::from("mass"), PropertyValue::Float(25.0));
        prop.fields.insert(
            String::from("color"),
            PropertyValue::String(String::from("red")),
        );
    }
    assert!(atomic_write_ron_file(&prefab_path, &tpl_v2).is_ok());
    let reloaded = prefab_reloader.reload_from_file(&prefab_path, |src, ctx| {
        PrefabTemplate::from_ron_str(src, ctx, None)
    });
    assert!(matches!(reloaded, HotReloadOutcome::Reloaded { .. }));
    assert_eq!(prefab_reloader.current(), &tpl_v2);

    let mut lib_v1 = PrefabLibrary::new();
    lib_v1.insert(tpl_v1);
    let mut lib_v2 = PrefabLibrary::new();
    lib_v2.insert(prefab_reloader.current().clone());

    let mut scene = SceneDocument::new("levels/warehouse", "Warehouse");
    let mut c1 = SceneNode::new("crate_blue", "BlueCrate");
    let mut inst = PrefabInstance::new("prefabs/crate");
    inst.overrides.insert(
        String::from("Prop"),
        ComponentOverride::Patch(BTreeMap::from([(
            String::from("color"),
            FieldOverride::Set(PropertyValue::String(String::from("blue"))),
        )])),
    );
    c1.prefab = Some(inst);
    scene.insert_node(c1);

    let Ok(prop_res) =
        propagate_prefab_library_update(&scene, &lib_v1, &lib_v2, "warehouse.scene.ron")
    else {
        panic!("propagation failed");
    };
    let Some(blue) = prop_res.resolved_after.node("crate_blue") else {
        panic!("crate_blue missing");
    };
    let Some(prop) = blue.components.get("Prop") else {
        panic!("Prop missing");
    };
    // mass 从基类 10.0 -> 25.0 传播生效，color 保留实例覆盖 "blue"。
    assert_eq!(prop.get("mass"), Some(&PropertyValue::Float(25.0)));
    assert_eq!(
        prop.get("color"),
        Some(&PropertyValue::String(String::from("blue")))
    );
}
