//! `unbound-engine-assets` 纯 CPU 无头集成测试套件。
//!
//! 逐条覆盖 Issue #57 全部可机检验收标准及热重载防抖/保旧/循环检测契约。

use std::collections::BTreeMap;
use std::fs;

use unbound_engine_assets::{
    AssetError, AssetMeta, AssetRef, AssetReloadFailed, AssetReloaded, AssetServer, AssetsPlugin,
    AudioFormat, AudioSourceAsset, ComponentData, ComponentRegistry, CookOptions, EntityBlueprint,
    FieldOverride, GltfSourceAsset, ImageFormat, ImageSourceAsset, LoadState, LocalId,
    PipelineMode, PrefabAsset, PrefabInstance, ScanOptions, SceneAsset, SerializedFieldValue,
    TextAsset, ValidationMode, cook_directory, cook_directory_to_bytes, meta_path_for,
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

    // 3. 写入损坏 RON（截断/语法错）：零 panic、保旧数据且版本号保持 2。
    fs::write(&scene_file, "SceneAsset(version: 1, name: \"broken\"").expect("write broken");
    server.poll_dev_changes(300).expect("poll broken");
    let fail_report = server.process_reloads(400, Some(&mut events));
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
