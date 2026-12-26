//! `unbound-engine-assets` 纯 CPU 无头集成测试套件。
//!
//! 覆盖 M1 全部既有契约与 M2 `AC-AST-01..03`（坏资产零 panic 降级、热重载防抖合并与
//! `50/100/200ms` 半写退避重试、`BLAKE3` 空保存跳过、坏资产原子保旧提交、`ShipCook`
//! 严苛门禁与 PIE 队列清理回归）。

mod adversarial_assets;
mod r4_env_assets;
mod streaming_and_bundle_verify;
mod w5_virtual_mounts_and_impact;

use std::collections::BTreeMap;
use std::fs;

use unbound_engine_assets::{
    AssetError, AssetMeta, AssetRef, AssetReloadFailed, AssetReloaded, AssetServer, AssetsPlugin,
    AudioFormat, AudioSourceAsset, ComponentData, ComponentRegistry, CookOptions,
    DEFAULT_RELOAD_RETRY_BACKOFF_MS, EntityBlueprint, FieldOverride, GltfSourceAsset, ImageFormat,
    ImageSourceAsset, LoadState, LocalId, PipelineMode, PrefabAsset, PrefabInstance, ScanOptions,
    SceneAsset, SerializedFieldValue, ShipVfsSource, TextAsset, ValidationMode, ValidationSeverity,
    cook_directory, cook_directory_to_bytes, diff_ship_vfs, diff_ubpk_bytes, meta_path_for,
    validate_asset_directory,
};
use unbound_engine_core::{EngineApp, EventRegistry, Inspectable, Vec3, World};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct ActorStats {
    #[inspect(min = 0.0, max = 500.0, step = 0.5)]
    speed: f32,
    #[inspect(min = 1, max = 10000)]
    max_hp: i32,
    tag: String,
    spawn_offset: Vec3,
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

fn minimal_wav_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes
}

fn minimal_glb_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"glTF");
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.extend_from_slice(&12_u32.to_le_bytes());
    bytes
}

fn write_meta_for(root: &std::path::Path, rel_path: &str) {
    let meta = AssetMeta::deterministic_for_path(rel_path);
    let text = meta.to_ron_pretty().expect("serialize meta");
    fs::write(meta_path_for(&root.join(rel_path)), text).expect("write meta");
}

#[test]
fn meta_uid_survives_rename_and_move_with_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("meshes")).expect("mkdir");
    let orig = src_dir.join("meshes/hero.glb");
    fs::write(&orig, minimal_glb_bytes()).expect("write glb");

    // 首次扫描自动生成确定性 .meta 边车。
    let server1 = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("dev server 1");
    let uid = server1
        .index()
        .get_by_path("meshes/hero.glb")
        .expect("indexed")
        .uid;
    assert!(meta_path_for(&orig).exists());

    // 移动并重命名源资产及其 .meta 边车。
    fs::create_dir_all(src_dir.join("characters/playable")).expect("mkdir");
    let moved = src_dir.join("characters/playable/knight.glb");
    fs::rename(&orig, &moved).expect("move glb");
    fs::rename(meta_path_for(&orig), meta_path_for(&moved)).expect("move meta");

    let mut server2 =
        AssetServer::from_dev_dir(&src_dir, ScanOptions::default()).expect("dev server 2");
    let handle = server2
        .load_by_uid::<GltfSourceAsset>(uid)
        .expect("load by stable uid after move");
    let glb = server2.get(handle).expect("asset available");
    assert!(glb.is_binary_glb);
    assert_eq!(server2.asset_version(handle), Some(1));

    // 原路径兜底亦可命中移动后的资产。
    let fallback_handle = server2
        .load_by_path::<GltfSourceAsset>("meshes/hero.glb")
        .expect("fallback source_path should resolve");
    assert_eq!(fallback_handle.uid(), uid);

    // 卸载后旧代际句柄立即失效。
    assert!(server2.unload(handle));
    assert!(server2.get(handle).is_none());
    assert_eq!(server2.load_state(handle), LoadState::Unloaded);
}

#[test]
fn dev_and_ship_pipelines_are_equivalent_and_deterministic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("src_assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir");
    fs::create_dir_all(src_dir.join("audio")).expect("mkdir");
    fs::create_dir_all(src_dir.join("meshes")).expect("mkdir");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir");

    fs::write(
        src_dir.join("textures/albedo.png"),
        minimal_png_bytes(64, 32),
    )
    .expect("png");
    fs::write(src_dir.join("audio/hit.wav"), minimal_wav_bytes()).expect("wav");
    fs::write(src_dir.join("audio/bgm.ogg"), b"OggS-dummy-stream").expect("ogg");
    fs::write(
        src_dir.join("meshes/prop.gltf"),
        b"{\"asset\":{\"version\":\"2.0\"}}",
    )
    .expect("gltf");
    fs::write(src_dir.join("config/notes.ron"), "(title: \"demo\")").expect("ron");

    // 预生成全部 .meta 以满足 ShipCook 严苛门禁。
    let mut dev = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("dev server");
    assert_eq!(dev.mode(), PipelineMode::Dev);

    // 连续两次离线 Cook 产出必须逐字节完全一致（确定性构建）。
    let bytes_a = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook a");
    let bytes_b = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook b");
    assert_eq!(bytes_a, bytes_b);

    let pak_path = dir.path().join("dist/game.ubpk");
    let report = cook_directory(&src_dir, &pak_path, CookOptions::default()).expect("cook file");
    assert_eq!(report.asset_count, 5);

    let mut ship = AssetServer::from_ship_pack_file(&pak_path).expect("ship server");
    assert_eq!(ship.mode(), PipelineMode::Ship);

    // 通过完全相同的 AssetServer / Handle<T> 接口按 UID 读取并验证等价性。
    let png_uid = dev
        .index()
        .get_by_path("textures/albedo.png")
        .expect("png idx")
        .uid;
    let wav_uid = dev
        .index()
        .get_by_path("audio/hit.wav")
        .expect("wav idx")
        .uid;
    let ogg_uid = dev
        .index()
        .get_by_path("audio/bgm.ogg")
        .expect("ogg idx")
        .uid;
    let gltf_uid = dev
        .index()
        .get_by_path("meshes/prop.gltf")
        .expect("gltf idx")
        .uid;
    let text_uid = dev
        .index()
        .get_by_path("config/notes.ron")
        .expect("ron idx")
        .uid;

    let dev_png = dev
        .load_by_uid::<ImageSourceAsset>(png_uid)
        .expect("dev png");
    let ship_png = ship
        .load_by_uid::<ImageSourceAsset>(png_uid)
        .expect("ship png");
    assert_eq!(dev.get(dev_png), ship.get(ship_png));
    assert_eq!(
        ship.get(ship_png)
            .map(|img| (img.format, img.width, img.height)),
        Some((ImageFormat::Png, 64, 32))
    );

    let dev_wav = dev
        .load_by_uid::<AudioSourceAsset>(wav_uid)
        .expect("dev wav");
    let ship_wav = ship
        .load_by_uid::<AudioSourceAsset>(wav_uid)
        .expect("ship wav");
    assert_eq!(dev.get(dev_wav), ship.get(ship_wav));
    assert_eq!(ship.get(ship_wav).map(|a| a.format), Some(AudioFormat::Wav));

    let ship_ogg = ship
        .load_by_uid::<AudioSourceAsset>(ogg_uid)
        .expect("ship ogg");
    assert_eq!(ship.get(ship_ogg).map(|a| a.format), Some(AudioFormat::Ogg));

    let dev_gltf = dev
        .load_by_uid::<GltfSourceAsset>(gltf_uid)
        .expect("dev gltf");
    let ship_gltf = ship
        .load_by_uid::<GltfSourceAsset>(gltf_uid)
        .expect("ship gltf");
    assert_eq!(dev.get(dev_gltf), ship.get(ship_gltf));

    let dev_txt = dev.load_by_uid::<TextAsset>(text_uid).expect("dev text");
    let ship_txt = ship.load_by_uid::<TextAsset>(text_uid).expect("ship text");
    assert_eq!(dev.get(dev_txt), ship.get(ship_txt));
}

#[test]
fn dev_hot_reload_debounces_skips_unchanged_and_preserves_old_on_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir");
    let scene_file = src_dir.join("scenes/arena.scene.ron");

    let initial_scene = SceneAsset::new("arena_v1");
    fs::write(
        &scene_file,
        initial_scene.to_ron_pretty().expect("serialize v1"),
    )
    .expect("write v1");

    let mut server = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("dev server");
    server.set_reload_debounce_ms(100);

    let mut events = EventRegistry::new();
    let mut app = EngineApp::new();
    app.add_plugin(AssetsPlugin);

    let handle = server
        .load_by_path::<SceneAsset>("scenes/arena.scene.ron")
        .expect("load v1");
    assert_eq!(server.asset_version(handle), Some(1));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("arena_v1")
    );

    // 1. 同一字节空保存：poll 跳过且不触发重载。
    fs::write(
        &scene_file,
        initial_scene.to_ron_pretty().expect("rewrite v1"),
    )
    .expect("rewrite");
    let changed = server.poll_dev_changes(10).expect("poll unchanged");
    assert!(changed.is_empty());

    // 2. 50ms 内连续写入多次，经防抖合并仅触发 1 次成功重载。
    let updated_scene = SceneAsset::new("arena_v2");
    fs::write(
        &scene_file,
        updated_scene.to_ron_pretty().expect("serialize v2"),
    )
    .expect("write v2");
    server.notify_path_changed("scenes/arena.scene.ron", 20);
    server.notify_path_changed("scenes/arena.scene.ron", 40);
    server.notify_path_changed("scenes/arena.scene.ron", 60);

    let early = server.process_reloads(159, Some(&mut events));
    assert!(early.reloaded.is_empty());

    let report = server.process_reloads(160, Some(&mut events));
    assert_eq!(report.reloaded.len(), 1);
    assert_eq!(report.reloaded[0].new_version, 2);
    assert_eq!(server.asset_version(handle), Some(2));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("arena_v2")
    );
    assert_eq!(events.read::<AssetReloaded>().len(), 1);

    // 3. 写入损坏 RON（截断/语法错）：经 50/100/200ms 退避重试耗尽后零 panic、保旧数据且版本号保持 2。
    fs::write(&scene_file, "SceneAsset(version: 1, name: \"broken\"").expect("write broken");
    server.poll_dev_changes(300).expect("poll broken");

    let r0 = server.process_reloads(400, Some(&mut events));
    assert_eq!(r0.retries_scheduled, 1);
    assert!(r0.failed.is_empty());
    let r1 = server.process_reloads(450, Some(&mut events));
    assert_eq!(r1.retries_scheduled, 1);
    assert!(r1.failed.is_empty());
    let r2 = server.process_reloads(550, Some(&mut events));
    assert_eq!(r2.retries_scheduled, 1);
    assert!(r2.failed.is_empty());

    let fail_report = server.process_reloads(750, Some(&mut events));
    assert_eq!(fail_report.failed.len(), 1);
    assert_eq!(fail_report.failed[0].kept_version, 2);
    assert_eq!(server.asset_version(handle), Some(2));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("arena_v2")
    );
    assert_eq!(events.read::<AssetReloadFailed>().len(), 1);
}

#[test]
fn scene_and_nested_prefab_sparse_overrides_inherit_base_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir");

    // 1. 构造叶子 Prefab（通过 Inspectable 提取字段）。
    let base_stats = ActorStats {
        speed: 10.0,
        max_hp: 100,
        tag: String::from("grunt"),
        spawn_offset: Vec3::new(1.0, 0.0, 2.0),
    };
    let mut base_components = BTreeMap::new();
    base_components.insert(
        String::from("ActorStats"),
        ComponentData::from_inspectable(&base_stats).expect("extract inspectable"),
    );

    let mut enemy_prefab = PrefabAsset::new("enemy_base");
    enemy_prefab.entities.push(EntityBlueprint {
        local_id: LocalId(101),
        name: String::from("enemy_body"),
        parent: None,
        components: base_components,
    });
    let enemy_path = src_dir.join("prefabs/enemy.prefab.ron");
    fs::write(
        &enemy_path,
        enemy_prefab.to_ron_pretty().expect("serialize enemy"),
    )
    .expect("write enemy");

    // 2. 构造嵌套父 Prefab（引用 enemy_base，仅覆写 tag）。
    let mut squad_prefab = PrefabAsset::new("enemy_squad");
    squad_prefab.entities.push(EntityBlueprint {
        local_id: LocalId(1),
        name: String::from("squad_root"),
        parent: None,
        components: BTreeMap::new(),
    });
    squad_prefab.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("captain"),
        parent: Some(LocalId(1)),
        prefab: AssetRef::by_path("prefabs/enemy.prefab.ron"),
        overrides: vec![FieldOverride {
            target: LocalId(101),
            component: String::from("ActorStats"),
            field: String::from("tag"),
            value: SerializedFieldValue::String(String::from("captain")),
        }],
    });
    let squad_path = src_dir.join("prefabs/squad.prefab.ron");
    fs::write(
        &squad_path,
        squad_prefab.to_ron_pretty().expect("serialize squad"),
    )
    .expect("write squad");

    // 3. 构造 Scene（引用 squad，仅覆写 max_hp）。
    let mut scene = SceneAsset::new("stage_1");
    scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(10),
        name: String::from("north_squad"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/squad.prefab.ron"),
        overrides: vec![FieldOverride {
            target: LocalId(101),
            component: String::from("ActorStats"),
            field: String::from("max_hp"),
            value: SerializedFieldValue::I32(250),
        }],
    });
    let scene_path = src_dir.join("scenes/stage_1.scene.ron");
    fs::write(&scene_path, scene.to_ron_pretty().expect("serialize scene")).expect("write scene");

    let mut server = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("server");

    let mut registry = ComponentRegistry::new();
    registry.register_named::<ActorStats>("ActorStats");

    // 初次展开并实例化到 World。
    let resolved_v1 = server
        .load_and_resolve_scene(&AssetRef::by_path("scenes/stage_1.scene.ron"))
        .expect("resolve v1");
    let mut world_v1 = World::new();
    let entities_v1 = registry
        .spawn_scene(&mut world_v1, &resolved_v1)
        .expect("spawn v1");
    assert_eq!(entities_v1.len(), 2);
    let captain_v1 = world_v1
        .get::<ActorStats>(entities_v1[1])
        .expect("captain stats v1");
    assert_eq!(captain_v1.speed, 10.0);
    assert_eq!(captain_v1.max_hp, 250);
    assert_eq!(captain_v1.tag, "captain");

    // 4. 修改基类 Prefab 未覆写字段（speed: 10.0 -> 24.5）以及已覆写字段（max_hp: 100 -> 150）。
    let updated_base_stats = ActorStats {
        speed: 24.5,
        max_hp: 150,
        tag: String::from("grunt_v2"),
        spawn_offset: Vec3::new(3.0, 1.0, 0.0),
    };
    enemy_prefab.entities[0].components.insert(
        String::from("ActorStats"),
        ComponentData::from_inspectable(&updated_base_stats).expect("extract v2"),
    );
    fs::write(
        &enemy_path,
        enemy_prefab.to_ron_pretty().expect("serialize enemy v2"),
    )
    .expect("write enemy v2");

    // 触发热重载，重新展开 Scene 并验证稀疏覆写继承语义。
    server.set_reload_debounce_ms(0);
    server.poll_dev_changes(10).expect("poll");
    let reload = server.process_reloads(10, None);
    assert_eq!(reload.reloaded.len(), 1);

    let resolved_v2 = server
        .load_and_resolve_scene(&AssetRef::by_path("scenes/stage_1.scene.ron"))
        .expect("resolve v2");
    let mut world_v2 = World::new();
    let entities_v2 = registry
        .spawn_scene(&mut world_v2, &resolved_v2)
        .expect("spawn v2");
    let captain_v2 = world_v2
        .get::<ActorStats>(entities_v2[1])
        .expect("captain stats v2");
    // 未覆写字段自动继承基类新值。
    assert_eq!(captain_v2.speed, 24.5);
    assert_eq!(captain_v2.spawn_offset, Vec3::new(3.0, 1.0, 0.0));
    // 已覆写字段保持局部覆写值。
    assert_eq!(captain_v2.max_hp, 250);
    assert_eq!(captain_v2.tag, "captain");
}

#[test]
fn prefab_cycle_detection_and_strict_unknown_field_validation() {
    // 严格拒绝未知字段与不匹配版本号。
    let unknown_scene = "(version: 1, name: \"s\", entities: [], prefab_instances: [], rogue: 42)";
    assert!(SceneAsset::from_ron_str("bad.scene.ron", unknown_scene).is_err());

    let wrong_version = "(version: 99, name: \"s\", entities: [], prefab_instances: [])";
    assert!(matches!(
        SceneAsset::from_ron_str("v99.scene.ron", wrong_version),
        Err(AssetError::UnsupportedSchemaVersion {
            kind: "scene",
            expected: 1,
            found: 99
        })
    ));

    // 循环嵌套 Prefab (A -> B -> A) 必须被阻断而非栈溢出。
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir");

    let mut prefab_a = PrefabAsset::new("a");
    prefab_a.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("ref_b"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/b.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut prefab_b = PrefabAsset::new("b");
    prefab_b.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("ref_a"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/a.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut scene = SceneAsset::new("cyclic");
    scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(3),
        name: String::from("entry"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/a.prefab.ron"),
        overrides: Vec::new(),
    });

    fs::write(
        src_dir.join("prefabs/a.prefab.ron"),
        prefab_a.to_ron_pretty().expect("a"),
    )
    .expect("write a");
    fs::write(
        src_dir.join("prefabs/b.prefab.ron"),
        prefab_b.to_ron_pretty().expect("b"),
    )
    .expect("write b");
    fs::write(
        src_dir.join("scenes/cyclic.scene.ron"),
        scene.to_ron_pretty().expect("scene"),
    )
    .expect("write scene");

    let mut server = AssetServer::from_dev_dir(&src_dir, ScanOptions::default()).expect("server");
    let err = server
        .load_and_resolve_scene(&AssetRef::by_path("scenes/cyclic.scene.ron"))
        .expect_err("cycle must fail");
    assert!(matches!(err, AssetError::PrefabCycle { .. }));

    // ShipCook 模式下缺 .meta 必须阻断。
    let cook_err = cook_directory_to_bytes(&src_dir, CookOptions::default())
        .expect_err("missing meta must fail ShipCook");
    assert!(matches!(cook_err, AssetError::ValidationFailed { .. }));

    // 重复 AssetUid 在 ShipCook 模式下必须阻断。
    let dup_meta = AssetMeta::deterministic_for_path("prefabs/a.prefab.ron");
    let dup_text = dup_meta.to_ron_pretty().expect("dup meta");
    fs::write(src_dir.join("prefabs/a.prefab.ron.meta"), &dup_text).expect("meta a");
    fs::write(src_dir.join("prefabs/b.prefab.ron.meta"), &dup_text).expect("meta b");
    fs::write(
        src_dir.join("scenes/cyclic.scene.ron.meta"),
        AssetMeta::deterministic_for_path("scenes/cyclic.scene.ron")
            .to_ron_pretty()
            .expect("meta scene"),
    )
    .expect("write scene meta");
    let dup_err = cook_directory_to_bytes(&src_dir, CookOptions::default())
        .expect_err("duplicate uid must fail ShipCook");
    assert!(matches!(dup_err, AssetError::DuplicateUid { .. }));
}

#[test]
fn ac_ast_01_bad_fixtures_dev_mode_zero_panic_with_valid_fallback_handles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");

    // 1. 截断 .scene.ron
    fs::write(
        src_dir.join("scenes/truncated.scene.ron"),
        "SceneAsset(version: 1, name: \"half_written\"",
    )
    .expect("write truncated scene");
    write_meta_for(&src_dir, "scenes/truncated.scene.ron");

    // 2. 非法 UTF-8 配置文件
    fs::write(src_dir.join("config/bad_utf8.ron"), [0xff_u8, 0xfe, 0x00]).expect("write bad utf8");
    write_meta_for(&src_dir, "config/bad_utf8.ron");

    // 3. 缺 .meta 贴图（Dev 模式确定性兜底）
    fs::write(
        src_dir.join("textures/no_meta.png"),
        minimal_png_bytes(16, 16),
    )
    .expect("write no_meta png");

    // 4. 重复 AssetUid
    let dup_meta = AssetMeta::deterministic_for_path("prefabs/dup_a.prefab.ron")
        .to_ron_pretty()
        .expect("serialize dup meta");
    fs::write(
        src_dir.join("prefabs/dup_a.prefab.ron"),
        PrefabAsset::new("dup_a").to_ron_pretty().expect("dup a"),
    )
    .expect("write dup_a");
    fs::write(
        src_dir.join("prefabs/dup_b.prefab.ron"),
        PrefabAsset::new("dup_b").to_ron_pretty().expect("dup b"),
    )
    .expect("write dup_b");
    fs::write(src_dir.join("prefabs/dup_a.prefab.ron.meta"), &dup_meta).expect("meta dup_a");
    fs::write(src_dir.join("prefabs/dup_b.prefab.ron.meta"), &dup_meta).expect("meta dup_b");

    // 5. A -> B -> A 循环 Prefab
    let mut cycle_a = PrefabAsset::new("cycle_a");
    cycle_a.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("to_b"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_b.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut cycle_b = PrefabAsset::new("cycle_b");
    cycle_b.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("to_a"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_a.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut cyclic_scene = SceneAsset::new("cyclic");
    cyclic_scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(3),
        name: String::from("root_cycle"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_a.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        src_dir.join("prefabs/cycle_a.prefab.ron"),
        cycle_a.to_ron_pretty().expect("cycle a"),
    )
    .expect("write cycle_a");
    fs::write(
        src_dir.join("prefabs/cycle_b.prefab.ron"),
        cycle_b.to_ron_pretty().expect("cycle b"),
    )
    .expect("write cycle_b");
    fs::write(
        src_dir.join("scenes/cyclic.scene.ron"),
        cyclic_scene.to_ron_pretty().expect("cyclic scene"),
    )
    .expect("write cyclic scene");
    write_meta_for(&src_dir, "prefabs/cycle_a.prefab.ron");
    write_meta_for(&src_dir, "prefabs/cycle_b.prefab.ron");
    write_meta_for(&src_dir, "scenes/cyclic.scene.ron");

    // Dev 模式全夹具扫描与加载 0 panic，返回结构化 AssetError 且占位 Handle<T> 有效可读。
    let mut server =
        AssetServer::from_dev_dir(&src_dir, ScanOptions::default()).expect("dev server");
    assert!(
        server
            .index()
            .diagnostics()
            .iter()
            .any(|d| d.path == "textures/no_meta.png")
    );
    assert!(
        server
            .index()
            .diagnostics()
            .iter()
            .any(|d| d.path == "prefabs/dup_b.prefab.ron")
    );

    let (trunc_handle, trunc_err) =
        server.load_or_fallback::<SceneAsset>(&AssetRef::by_path("scenes/truncated.scene.ron"));
    assert!(matches!(trunc_err, Some(AssetError::Deserialize { .. })));
    assert!(server.get(trunc_handle).is_some());
    assert!(matches!(
        server.load_state(trunc_handle),
        LoadState::Failed {
            kept_version: 0,
            ..
        }
    ));

    let (utf8_handle, utf8_err) =
        server.load_or_fallback::<TextAsset>(&AssetRef::by_path("config/bad_utf8.ron"));
    assert!(matches!(utf8_err, Some(AssetError::Deserialize { .. })));
    assert!(server.get(utf8_handle).is_some());

    let (missing_tex_handle, missing_tex_err) =
        server.load_or_fallback::<ImageSourceAsset>(&AssetRef::by_path("textures/missing.png"));
    assert!(matches!(missing_tex_err, Some(AssetError::NotFound { .. })));
    let fallback_img = server
        .get(missing_tex_handle)
        .expect("fallback image must be readable");
    assert_eq!(fallback_img.format, ImageFormat::Png);
    assert!(fallback_img.width > 0 && fallback_img.height > 0);

    let no_meta_handle = server
        .load_by_path::<ImageSourceAsset>("textures/no_meta.png")
        .expect("missing meta should fallback in dev mode");
    assert_eq!(server.get(no_meta_handle).map(|i| i.width), Some(16));

    let cycle_err = server
        .load_and_resolve_scene(&AssetRef::by_path("scenes/cyclic.scene.ron"))
        .expect_err("cyclic prefab must return structured error");
    assert!(matches!(cycle_err, AssetError::PrefabCycle { .. }));
}

#[test]
fn ac_ast_02_hot_reload_burst_half_write_retry_and_atomic_keep_old() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir");
    let scene_file = src_dir.join("scenes/arena.scene.ron");

    let v1 = SceneAsset::new("arena_v1");
    fs::write(&scene_file, v1.to_ron_pretty().expect("serialize v1")).expect("write v1");

    let mut server = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("dev server");
    server.set_reload_debounce_ms(100);
    assert_eq!(DEFAULT_RELOAD_RETRY_BACKOFF_MS, [50, 100, 200]);

    let mut events = EventRegistry::new();
    let handle = server
        .load_by_path::<SceneAsset>("scenes/arena.scene.ron")
        .expect("load v1");
    assert_eq!(server.asset_version(handle), Some(1));

    // 1. 50ms 内连续写 5 次（含第 3 次半写截断 + 末次合法）合并后仅触发 1 次成功重载。
    let v2 = SceneAsset::new("arena_v2");
    let v2_ron = v2.to_ron_pretty().expect("serialize v2");
    fs::write(
        &scene_file,
        SceneAsset::new("burst_1").to_ron_pretty().expect("b1"),
    )
    .expect("w1");
    server.notify_path_changed("scenes/arena.scene.ron", 10);
    fs::write(
        &scene_file,
        SceneAsset::new("burst_2").to_ron_pretty().expect("b2"),
    )
    .expect("w2");
    server.notify_path_changed("scenes/arena.scene.ron", 20);
    fs::write(&scene_file, "SceneAsset(version: 1, name: \"half_write\"").expect("w3 truncated");
    server.notify_path_changed("scenes/arena.scene.ron", 30);
    fs::write(
        &scene_file,
        SceneAsset::new("burst_4").to_ron_pretty().expect("b4"),
    )
    .expect("w4");
    server.notify_path_changed("scenes/arena.scene.ron", 40);
    fs::write(&scene_file, &v2_ron).expect("w5 valid");
    server.notify_path_changed("scenes/arena.scene.ron", 60);

    assert!(
        server
            .process_reloads(159, Some(&mut events))
            .reloaded
            .is_empty()
    );
    let burst_report = server.process_reloads(160, Some(&mut events));
    assert_eq!(burst_report.reloaded.len(), 1);
    assert_eq!(burst_report.reloaded[0].new_version, 2);
    assert!(burst_report.failed.is_empty());
    assert_eq!(server.asset_version(handle), Some(2));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("arena_v2")
    );
    assert_eq!(events.read::<AssetReloaded>().len(), 1);

    // 2. BLAKE3 空保存跳过：无论 poll 还是直接 notify，均不触发重载且不递增版本号。
    fs::write(&scene_file, &v2_ron).expect("empty save rewrite");
    assert!(
        server
            .poll_dev_changes(200)
            .expect("poll empty save")
            .is_empty()
    );
    server.notify_path_changed("scenes/arena.scene.ron", 200);
    let unchanged_report = server.process_reloads(300, Some(&mut events));
    assert_eq!(unchanged_report.skipped_unchanged, 1);
    assert!(unchanged_report.reloaded.is_empty());
    assert!(unchanged_report.failed.is_empty());
    assert_eq!(server.asset_version(handle), Some(2));
    assert_eq!(events.read::<AssetReloaded>().len(), 1);

    // 3. 半写截断触发 50ms -> 100ms 退避重试，并在第 2 次重试前落盘合法 v3 成功自愈。
    fs::write(&scene_file, "SceneAsset(version: 1, name: \"partial\"").expect("write half");
    server.notify_path_changed("scenes/arena.scene.ron", 400);

    let attempt0 = server.process_reloads(500, Some(&mut events));
    assert_eq!(attempt0.retries_scheduled, 1);
    assert!(attempt0.failed.is_empty());
    assert_eq!(server.pending_retry_count(), 1);
    assert_eq!(server.asset_version(handle), Some(2));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("arena_v2")
    );

    // +49ms 尚未到第 1 次 50ms 重试窗口。
    assert_eq!(
        server
            .process_reloads(549, Some(&mut events))
            .retries_scheduled,
        0
    );
    // +50ms 第 1 次重试仍半写 -> 排入 +100ms（t=650）。
    let retry1 = server.process_reloads(550, Some(&mut events));
    assert_eq!(retry1.retries_scheduled, 1);
    assert!(retry1.failed.is_empty());

    // 编辑器在 t=650 前完成落盘 v3，第 2 次重试命中后原子提交。
    let v3 = SceneAsset::new("arena_v3");
    fs::write(&scene_file, v3.to_ron_pretty().expect("serialize v3")).expect("write v3");
    let retry2 = server.process_reloads(650, Some(&mut events));
    assert_eq!(retry2.reloaded.len(), 1);
    assert_eq!(retry2.reloaded[0].new_version, 3);
    assert!(retry2.failed.is_empty());
    assert_eq!(server.pending_reload_count(), 0);
    assert_eq!(server.asset_version(handle), Some(3));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("arena_v3")
    );

    // 4. 持续坏文件耗尽 50/100/200ms 全部 3 次重试后，精确上报 AssetReloadFailed 并原子保留 v3。
    fs::write(&scene_file, "SceneAsset(version: 1, name: \"perm_broken\"").expect("write perm bad");
    server.notify_path_changed("scenes/arena.scene.ron", 1000);

    assert_eq!(
        server
            .process_reloads(1100, Some(&mut events))
            .retries_scheduled,
        1
    );
    assert_eq!(
        server
            .process_reloads(1150, Some(&mut events))
            .retries_scheduled,
        1
    );
    assert_eq!(
        server
            .process_reloads(1250, Some(&mut events))
            .retries_scheduled,
        1
    );
    // +199ms 仍未耗尽最后一次 200ms 退避窗口。
    let before_exhaust = server.process_reloads(1449, Some(&mut events));
    assert!(before_exhaust.failed.is_empty());
    assert_eq!(server.pending_retry_count(), 1);

    let exhausted = server.process_reloads(1450, Some(&mut events));
    assert_eq!(exhausted.failed.len(), 1);
    assert_eq!(exhausted.failed[0].kept_version, 3);
    assert_eq!(exhausted.retries_scheduled, 0);
    assert_eq!(server.pending_reload_count(), 0);
    assert_eq!(server.asset_version(handle), Some(3));
    assert_eq!(
        server.get(handle).map(|s| s.name.as_str()),
        Some("arena_v3")
    );
    assert!(matches!(
        server.load_state(handle),
        LoadState::Failed {
            kept_version: 3,
            ..
        }
    ));
    assert_eq!(events.read::<AssetReloadFailed>().len(), 1);
}

#[test]
fn ac_ast_03_ship_cook_strict_gate_and_pie_reload_queue_reset() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("bad_pack");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");

    // 1. 缺 .meta
    fs::write(
        src_dir.join("textures/no_meta.png"),
        minimal_png_bytes(8, 8),
    )
    .expect("no_meta");

    // 2. 损坏 .meta（含未知字段）
    fs::write(
        src_dir.join("textures/bad_meta.png"),
        minimal_png_bytes(8, 8),
    )
    .expect("bad_meta png");
    fs::write(
        src_dir.join("textures/bad_meta.png.meta"),
        "(version: 1, uid: \"00000000000000000000000000000001\", kind: Texture, source_path: \"textures/bad_meta.png\", rogue_field: true)",
    )
    .expect("bad_meta sidecar");

    // 3. 重复 AssetUid
    let dup_meta = AssetMeta::deterministic_for_path("prefabs/dup_a.prefab.ron")
        .to_ron_pretty()
        .expect("dup meta");
    fs::write(
        src_dir.join("prefabs/dup_a.prefab.ron"),
        PrefabAsset::new("dup_a").to_ron_pretty().expect("dup_a"),
    )
    .expect("write dup_a");
    fs::write(
        src_dir.join("prefabs/dup_b.prefab.ron"),
        PrefabAsset::new("dup_b").to_ron_pretty().expect("dup_b"),
    )
    .expect("write dup_b");
    fs::write(src_dir.join("prefabs/dup_a.prefab.ron.meta"), &dup_meta).expect("meta dup_a");
    fs::write(src_dir.join("prefabs/dup_b.prefab.ron.meta"), &dup_meta).expect("meta dup_b");

    // 4. 截断 .scene.ron
    fs::write(
        src_dir.join("scenes/truncated.scene.ron"),
        "SceneAsset(version: 1, name: \"cut\"",
    )
    .expect("truncated scene");
    write_meta_for(&src_dir, "scenes/truncated.scene.ron");

    // 5. 非法 UTF-8 .ron
    fs::write(src_dir.join("config/bad_utf8.ron"), [0xff_u8, 0xfe]).expect("bad utf8");
    write_meta_for(&src_dir, "config/bad_utf8.ron");

    // 6. 损坏 PNG 头部
    fs::write(src_dir.join("textures/corrupt.png"), b"not-a-png").expect("corrupt png");
    write_meta_for(&src_dir, "textures/corrupt.png");

    // 7. A -> B -> A 循环 Prefab
    let mut cycle_a = PrefabAsset::new("cycle_a");
    cycle_a.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("b"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_b.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut cycle_b = PrefabAsset::new("cycle_b");
    cycle_b.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("a"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_a.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut cycle_scene = SceneAsset::new("cycle_scene");
    cycle_scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(3),
        name: String::from("entry"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_a.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        src_dir.join("prefabs/cycle_a.prefab.ron"),
        cycle_a.to_ron_pretty().expect("cycle_a"),
    )
    .expect("write cycle_a");
    fs::write(
        src_dir.join("prefabs/cycle_b.prefab.ron"),
        cycle_b.to_ron_pretty().expect("cycle_b"),
    )
    .expect("write cycle_b");
    fs::write(
        src_dir.join("scenes/cycle.scene.ron"),
        cycle_scene.to_ron_pretty().expect("cycle_scene"),
    )
    .expect("write cycle_scene");
    write_meta_for(&src_dir, "prefabs/cycle_a.prefab.ron");
    write_meta_for(&src_dir, "prefabs/cycle_b.prefab.ron");
    write_meta_for(&src_dir, "scenes/cycle.scene.ron");

    // 8. 孤儿 LocalId 覆写（Dev 仅告警，ShipCook 必须阻断）
    let mut leaf = PrefabAsset::new("leaf");
    leaf.entities.push(EntityBlueprint {
        local_id: LocalId(10),
        name: String::from("body"),
        parent: None,
        components: BTreeMap::new(),
    });
    let mut orphan_scene = SceneAsset::new("orphan");
    orphan_scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(20),
        name: String::from("inst"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/leaf.prefab.ron"),
        overrides: vec![FieldOverride {
            target: LocalId(999),
            component: String::from("ActorStats"),
            field: String::from("speed"),
            value: SerializedFieldValue::F32(5.0),
        }],
    });
    fs::write(
        src_dir.join("prefabs/leaf.prefab.ron"),
        leaf.to_ron_pretty().expect("leaf"),
    )
    .expect("write leaf");
    fs::write(
        src_dir.join("scenes/orphan_override.scene.ron"),
        orphan_scene.to_ron_pretty().expect("orphan scene"),
    )
    .expect("write orphan scene");
    write_meta_for(&src_dir, "prefabs/leaf.prefab.ron");
    write_meta_for(&src_dir, "scenes/orphan_override.scene.ron");

    // ShipCook 全量校验必须 100% 返回失败并一次性列出全部错误路径、UID 与原因。
    let err = validate_asset_directory(&src_dir, ValidationMode::ShipCook)
        .expect_err("ShipCook validation must fail on bad fixture set");
    let AssetError::ValidationFailed { issues } = err else {
        panic!("expected ValidationFailed, got {err:?}");
    };
    assert!(
        issues
            .iter()
            .all(|i| i.severity == ValidationSeverity::Error && !i.message.is_empty())
    );
    for expected_path in [
        "textures/no_meta.png",
        "textures/bad_meta.png.meta",
        "prefabs/dup_b.prefab.ron",
        "scenes/truncated.scene.ron",
        "config/bad_utf8.ron",
        "textures/corrupt.png",
        "scenes/cycle.scene.ron",
        "scenes/orphan_override.scene.ron",
    ] {
        assert!(
            issues.iter().any(|i| i.path == expected_path),
            "missing ShipCook error for {expected_path}: {issues:?}"
        );
    }

    // 单独验证 cook_directory_to_bytes 在 .meta 齐全但载荷/孤儿覆写违规时同样严苛阻断。
    let orphan_dir = dir.path().join("orphan_only");
    fs::create_dir_all(orphan_dir.join("prefabs")).expect("mkdir");
    fs::create_dir_all(orphan_dir.join("scenes")).expect("mkdir");
    fs::write(
        orphan_dir.join("prefabs/leaf.prefab.ron"),
        leaf.to_ron_pretty().expect("leaf"),
    )
    .expect("write leaf");
    fs::write(
        orphan_dir.join("scenes/orphan_override.scene.ron"),
        orphan_scene.to_ron_pretty().expect("orphan scene"),
    )
    .expect("write orphan scene");
    write_meta_for(&orphan_dir, "prefabs/leaf.prefab.ron");
    write_meta_for(&orphan_dir, "scenes/orphan_override.scene.ron");
    let cook_orphan_err = cook_directory_to_bytes(&orphan_dir, CookOptions::default())
        .expect_err("orphan override must fail ShipCook");
    assert!(matches!(
        cook_orphan_err,
        AssetError::ValidationFailed { .. }
    ));

    // PIE 退出队列清理回归：同时存在待防抖路径与待退避重试路径时，clear_pending_reloads 必须彻底清零。
    let pie_dir = dir.path().join("pie_assets");
    fs::create_dir_all(pie_dir.join("scenes")).expect("mkdir pie");
    let scene_a = pie_dir.join("scenes/a.scene.ron");
    let scene_b = pie_dir.join("scenes/b.scene.ron");
    fs::write(
        &scene_a,
        SceneAsset::new("a_v1").to_ron_pretty().expect("a_v1"),
    )
    .expect("write a");
    fs::write(
        &scene_b,
        SceneAsset::new("b_v1").to_ron_pretty().expect("b_v1"),
    )
    .expect("write b");

    let mut server = AssetServer::from_dev_dir(
        &pie_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("pie server");
    server.set_reload_debounce_ms(100);
    let _ha = server
        .load_by_path::<SceneAsset>("scenes/a.scene.ron")
        .expect("load a");
    let _hb = server
        .load_by_path::<SceneAsset>("scenes/b.scene.ron")
        .expect("load b");

    // 令 a 进入退避重试状态，令 b 处于防抖等待状态。
    fs::write(&scene_a, "SceneAsset(version: 1, name: \"half\"").expect("half a");
    server.notify_path_changed("scenes/a.scene.ron", 10);
    let r = server.process_reloads(110, None);
    assert_eq!(r.retries_scheduled, 1);
    server.notify_path_changed("scenes/b.scene.ron", 120);
    assert_eq!(server.pending_reload_count(), 2);
    assert_eq!(server.pending_retry_count(), 1);

    // 模拟 PIE 退出清理：队列清零，后续任意推进逻辑时钟均不得泄漏旧事件。
    server.clear_pending_reloads();
    assert_eq!(server.pending_reload_count(), 0);
    assert_eq!(server.pending_retry_count(), 0);

    let mut events = EventRegistry::new();
    let after_pie = server.process_reloads(10_000, Some(&mut events));
    assert!(after_pie.reloaded.is_empty());
    assert!(after_pie.failed.is_empty());
    assert_eq!(after_pie.retries_scheduled, 0);
    assert_eq!(after_pie.skipped_unchanged, 0);
    assert!(events.read::<AssetReloaded>().is_empty());
    assert!(events.read::<AssetReloadFailed>().is_empty());
}

fn rewrite_ubpk_manifest(valid: &[u8], transform: impl FnOnce(&str) -> String) -> Vec<u8> {
    assert!(valid.len() >= 20, "valid archive must have 20-byte header");
    let manifest_len = usize::try_from(u64::from_le_bytes([
        valid[8], valid[9], valid[10], valid[11], valid[12], valid[13], valid[14], valid[15],
    ]))
    .expect("manifest len fits usize");
    let manifest_end = 20 + manifest_len;
    let old_manifest = std::str::from_utf8(&valid[20..manifest_end]).expect("utf-8 manifest");
    let new_manifest = transform(old_manifest);
    let new_manifest_bytes = new_manifest.as_bytes();
    let new_crc = crc32fast::hash(new_manifest_bytes);

    let mut out = Vec::with_capacity(20 + new_manifest_bytes.len() + (valid.len() - manifest_end));
    out.extend_from_slice(&valid[0..8]);
    out.extend_from_slice(&(new_manifest_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&new_crc.to_le_bytes());
    out.extend_from_slice(new_manifest_bytes);
    out.extend_from_slice(&valid[manifest_end..]);
    out
}

#[test]
fn ubpk_diff_reports_empty_changes_for_identical_cooks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("audio")).expect("mkdir audio");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");

    let png_bytes = minimal_png_bytes(32, 32);
    let wav_bytes = minimal_wav_bytes();
    let ron_bytes = b"(title: \"stable\")";

    fs::write(src_dir.join("textures/albedo.png"), &png_bytes).expect("write png");
    fs::write(src_dir.join("audio/hit.wav"), &wav_bytes).expect("write wav");
    fs::write(src_dir.join("config/notes.ron"), ron_bytes).expect("write ron");
    write_meta_for(&src_dir, "textures/albedo.png");
    write_meta_for(&src_dir, "audio/hit.wav");
    write_meta_for(&src_dir, "config/notes.ron");

    let bytes_a = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook a");
    let bytes_b = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook b");
    assert_eq!(bytes_a, bytes_b);

    let diff = diff_ubpk_bytes(&bytes_a, &bytes_b).expect("diff identical cooks");
    assert!(diff.is_empty());
    assert_eq!(diff.changed_count(), 0);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(diff.modified.is_empty());
    assert_eq!(diff.unchanged.len(), 3);
    assert_eq!(diff.net_byte_delta, 0);
    assert_eq!(diff.patch_payload_bytes, 0);
    assert_eq!(diff.payload_byte_delta(), 0);
    assert_eq!(diff.old_archive_blake3, diff.new_archive_blake3);

    // Entries must be sorted deterministically by normalized path.
    let unchanged_paths: Vec<&str> = diff.unchanged.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        unchanged_paths,
        vec!["audio/hit.wav", "config/notes.ron", "textures/albedo.png"]
    );
    assert_eq!(diff.unchanged[0].byte_len, wav_bytes.len() as u64);
    assert_eq!(
        diff.unchanged[0].blake3,
        *blake3::hash(&wav_bytes).as_bytes()
    );
    assert_eq!(diff.unchanged[1].byte_len, ron_bytes.len() as u64);
    assert_eq!(
        diff.unchanged[1].blake3,
        *blake3::hash(ron_bytes).as_bytes()
    );
    assert_eq!(diff.unchanged[2].byte_len, png_bytes.len() as u64);
    assert_eq!(
        diff.unchanged[2].blake3,
        *blake3::hash(&png_bytes).as_bytes()
    );

    let vfs_a = ShipVfsSource::from_bytes(bytes_a).expect("vfs a");
    let vfs_b = ShipVfsSource::from_bytes(bytes_b).expect("vfs b");
    assert_eq!(diff_ship_vfs(&vfs_a, &vfs_b), diff);
    assert_eq!(vfs_a.diff(&vfs_b), diff);
}

#[test]
fn ubpk_diff_identifies_added_removed_modified_and_unchanged_assets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("audio")).expect("mkdir audio");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");
    fs::create_dir_all(src_dir.join("meshes")).expect("mkdir meshes");

    let png_bytes = minimal_png_bytes(64, 64);
    let wav_bytes = minimal_wav_bytes();
    let old_ron = b"(version: 1)";
    let new_ron = b"(version: 2, notes: \"incremental patch\")";
    let glb_bytes = minimal_glb_bytes();

    fs::write(src_dir.join("textures/albedo.png"), &png_bytes).expect("write png");
    fs::write(src_dir.join("audio/hit.wav"), &wav_bytes).expect("write wav");
    fs::write(src_dir.join("config/notes.ron"), old_ron).expect("write old ron");
    write_meta_for(&src_dir, "textures/albedo.png");
    write_meta_for(&src_dir, "audio/hit.wav");
    write_meta_for(&src_dir, "config/notes.ron");

    let v1_bytes = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook v1");

    // Mutate one asset, remove one asset, add one asset, and keep one untouched.
    fs::write(src_dir.join("config/notes.ron"), new_ron).expect("write new ron");
    fs::remove_file(src_dir.join("audio/hit.wav")).expect("remove wav");
    fs::remove_file(meta_path_for(&src_dir.join("audio/hit.wav"))).expect("remove wav meta");
    fs::write(src_dir.join("meshes/hero.glb"), &glb_bytes).expect("write glb");
    write_meta_for(&src_dir, "meshes/hero.glb");

    let v2_bytes = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook v2");

    let diff = diff_ubpk_bytes(&v1_bytes, &v2_bytes).expect("diff v1 -> v2");
    assert!(!diff.is_empty());
    assert_eq!(diff.changed_count(), 3);
    assert_ne!(diff.old_archive_blake3, diff.new_archive_blake3);
    assert_eq!(diff.old_total_bytes, v1_bytes.len() as u64);
    assert_eq!(diff.new_total_bytes, v2_bytes.len() as u64);
    assert_eq!(
        diff.net_byte_delta,
        v2_bytes.len() as i64 - v1_bytes.len() as i64
    );

    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].path, "meshes/hero.glb");
    assert_eq!(diff.added[0].byte_len, glb_bytes.len() as u64);
    assert_eq!(diff.added[0].blake3, *blake3::hash(&glb_bytes).as_bytes());

    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].path, "audio/hit.wav");
    assert_eq!(diff.removed[0].byte_len, wav_bytes.len() as u64);
    assert_eq!(diff.removed[0].blake3, *blake3::hash(&wav_bytes).as_bytes());

    assert_eq!(diff.modified.len(), 1);
    assert_eq!(diff.modified[0].old_path, "config/notes.ron");
    assert_eq!(diff.modified[0].new_path, "config/notes.ron");
    assert_eq!(diff.modified[0].old_byte_len, old_ron.len() as u64);
    assert_eq!(diff.modified[0].new_byte_len, new_ron.len() as u64);
    assert_eq!(
        diff.modified[0].byte_delta,
        new_ron.len() as i64 - old_ron.len() as i64
    );
    assert_eq!(
        diff.modified[0].old_blake3,
        *blake3::hash(old_ron).as_bytes()
    );
    assert_eq!(
        diff.modified[0].new_blake3,
        *blake3::hash(new_ron).as_bytes()
    );

    assert_eq!(diff.unchanged.len(), 1);
    assert_eq!(diff.unchanged[0].path, "textures/albedo.png");
    assert_eq!(diff.unchanged[0].byte_len, png_bytes.len() as u64);
    assert_eq!(
        diff.unchanged[0].blake3,
        *blake3::hash(&png_bytes).as_bytes()
    );

    assert_eq!(
        diff.patch_payload_bytes,
        (glb_bytes.len() + new_ron.len()) as u64
    );
    let expected_payload_delta = glb_bytes.len() as i64 - wav_bytes.len() as i64
        + (new_ron.len() as i64 - old_ron.len() as i64);
    assert_eq!(diff.payload_byte_delta(), expected_payload_delta);

    let vfs_v1 = ShipVfsSource::from_bytes(v1_bytes).expect("vfs v1");
    let vfs_v2 = ShipVfsSource::from_bytes(v2_bytes).expect("vfs v2");
    assert_eq!(diff_ship_vfs(&vfs_v1, &vfs_v2), diff);
}

#[test]
fn ubpk_corrupt_archives_return_structured_errors_without_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");
    fs::write(src_dir.join("config/notes.ron"), b"(title: \"integrity\")").expect("write ron");
    write_meta_for(&src_dir, "config/notes.ron");

    let valid = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook valid");

    // 1. Truncated header (< 20 bytes).
    let truncated_header = valid[..10].to_vec();
    assert!(matches!(
        ShipVfsSource::from_bytes(truncated_header.clone()),
        Err(AssetError::InvalidCookArchive { .. })
    ));
    assert!(matches!(
        diff_ubpk_bytes(&truncated_header, &valid),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    // 2. Corrupt magic bytes.
    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(matches!(
        ShipVfsSource::from_bytes(bad_magic.clone()),
        Err(AssetError::InvalidCookArchive { .. })
    ));
    assert!(matches!(
        diff_ubpk_bytes(&valid, &bad_magic),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    // 3. Maliciously huge manifest length in header and huge entry length in manifest (no OOM).
    let mut huge_manifest_len = valid.clone();
    huge_manifest_len[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        ShipVfsSource::from_bytes(huge_manifest_len.clone()),
        Err(AssetError::InvalidCookArchive { .. })
    ));
    assert!(matches!(
        diff_ubpk_bytes(&huge_manifest_len, &valid),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    let huge_entry_len = rewrite_ubpk_manifest(&valid, |manifest| {
        assert!(
            manifest.contains("length:20"),
            "unexpected manifest: {manifest}"
        );
        manifest.replacen("length:20", &format!("length:{}", u64::MAX), 1)
    });
    assert!(matches!(
        ShipVfsSource::from_bytes(huge_entry_len.clone()),
        Err(AssetError::InvalidCookArchive { .. })
    ));
    assert!(matches!(
        diff_ubpk_bytes(&valid, &huge_entry_len),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    // 4. Out-of-bounds entry offset.
    let oob_offset = rewrite_ubpk_manifest(&valid, |manifest| {
        assert!(
            manifest.contains("offset:0"),
            "unexpected manifest: {manifest}"
        );
        manifest.replacen("offset:0", "offset:99999999", 1)
    });
    assert!(matches!(
        ShipVfsSource::from_bytes(oob_offset.clone()),
        Err(AssetError::InvalidCookArchive { .. })
    ));
    assert!(matches!(
        diff_ubpk_bytes(&oob_offset, &valid),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    // 5. Tampered payload byte causing entry CRC32 checksum mismatch.
    let mut tampered_payload = valid.clone();
    let last_idx = tampered_payload.len() - 1;
    tampered_payload[last_idx] ^= 0xff;
    assert!(matches!(
        ShipVfsSource::from_bytes(tampered_payload.clone()),
        Err(AssetError::ChecksumMismatch { .. })
    ));
    assert!(matches!(
        diff_ubpk_bytes(&valid, &tampered_payload),
        Err(AssetError::ChecksumMismatch { .. })
    ));
}
