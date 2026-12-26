//! R4 资产层薄注册前置切片（UE-R4-1）纯 CPU 无头集成测试。
//!
//! 验证 `.hdr`/`.exr` 环境贴图薄源资产（[`EnvironmentImageSourceAsset`]）与烘焙 SH9
//! 光照探针体积薄二进制资产（[`LightProbeVolumeBlobAsset`]）在 Dev / ShipCook 双模管线、
//! 坏资产零 panic 降级、热重载保旧与零 GPU/零像素解码边界守卫下的全部契约。

use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetError, AssetKind, AssetMeta, AssetRef, AssetReloadFailed, AssetReloaded, AssetServer,
    CookOptions, EnvironmentImageFormat, EnvironmentImageSourceAsset,
    LIGHT_PROBE_VOLUME_BLOB_MAGIC, LIGHT_PROBE_VOLUME_BLOB_VERSION,
    LIGHT_PROBE_VOLUME_HEADER_BYTES, LightProbeVolumeBlobAsset, LoadState, OPENEXR_MAGIC,
    SH9_PROBE_STRIDE_BYTES, ScanOptions, ValidationMode, cook_directory_to_bytes, meta_path_for,
    validate_asset_directory,
};
use unbound_engine_core::EventRegistry;

fn minimal_radiance_hdr_bytes(tag: &str) -> Vec<u8> {
    let mut bytes =
        format!("#?RADIANCE\n# {tag}\nFORMAT=32-bit_rle_rgbe\n\n-Y 1 +X 1\n").into_bytes();
    bytes.extend_from_slice(&[128, 128, 128, 128]);
    bytes
}

fn minimal_rgbe_hdr_bytes() -> Vec<u8> {
    let mut bytes = b"#?RGBE\nFORMAT=32-bit_rle_rgbe\n\n-Y 1 +X 1\n".to_vec();
    bytes.extend_from_slice(&[64, 96, 128, 129]);
    bytes
}

fn minimal_openexr_bytes(extra_payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + extra_payload.len());
    bytes.extend_from_slice(&OPENEXR_MAGIC);
    // OpenEXR version 2, single-part scanline flags = 0.
    bytes.extend_from_slice(&[2, 0, 0, 0]);
    bytes.extend_from_slice(extra_payload);
    bytes
}

fn valid_sh9_volume_bytes(grid: [u32; 3], seed: u8) -> Vec<u8> {
    let header = LightProbeVolumeBlobAsset::encode_header(grid).expect("encode valid header");
    let probe_count = (grid[0] as usize) * (grid[1] as usize) * (grid[2] as usize);
    let payload_len = probe_count * SH9_PROBE_STRIDE_BYTES;
    let mut bytes = Vec::with_capacity(LIGHT_PROBE_VOLUME_HEADER_BYTES + payload_len);
    bytes.extend_from_slice(&header);
    for idx in 0..payload_len {
        bytes.push(seed.wrapping_add((idx % 251) as u8));
    }
    bytes
}

fn write_meta_for(root: &Path, rel_path: &str) {
    let meta = AssetMeta::deterministic_for_path(rel_path);
    let text = meta.to_ron_pretty().expect("serialize meta");
    fs::write(meta_path_for(&root.join(rel_path)), text).expect("write meta");
}

#[test]
fn env_maps_and_sh9_blobs_roundtrip_deterministically_across_dev_and_ship() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("env")).expect("mkdir env");
    fs::create_dir_all(src_dir.join("gi")).expect("mkdir gi");

    let hdr_bytes = minimal_radiance_hdr_bytes("studio_v1");
    let rgbe_bytes = minimal_rgbe_hdr_bytes();
    let exr_bytes = minimal_openexr_bytes(b"channels\0");
    let sh9_bytes = valid_sh9_volume_bytes([2, 3, 2], 7);
    let lpv_bytes = valid_sh9_volume_bytes([1, 2, 1], 19);

    fs::write(src_dir.join("env/studio.hdr"), &hdr_bytes).expect("write hdr");
    fs::write(src_dir.join("env/sunset.HDR"), &rgbe_bytes).expect("write rgbe");
    fs::write(src_dir.join("env/overcast.exr"), &exr_bytes).expect("write exr");
    fs::write(src_dir.join("gi/hall.sh9"), &sh9_bytes).expect("write sh9");
    fs::write(src_dir.join("gi/courtyard.lpv"), &lpv_bytes).expect("write lpv");

    let mut dev = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("dev server");

    // 确认 AssetKind 与路径分类保持确定性。
    assert_eq!(
        dev.index()
            .get_by_path("env/studio.hdr")
            .expect("studio indexed")
            .kind,
        AssetKind::Texture
    );
    assert_eq!(
        dev.index()
            .get_by_path("env/overcast.exr")
            .expect("overcast indexed")
            .kind,
        AssetKind::Texture
    );
    assert_eq!(
        dev.index()
            .get_by_path("gi/hall.sh9")
            .expect("hall indexed")
            .kind,
        AssetKind::Binary
    );

    // 连续两次 ShipCook 必须逐字节一致。
    let ubpk_a = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook a");
    let ubpk_b = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook b");
    assert_eq!(ubpk_a, ubpk_b);

    let mut ship = AssetServer::from_ship_pack_bytes(ubpk_a).expect("ship server");

    // 校验 .hdr (#?RADIANCE)、.HDR (#?RGBE)、.exr 在 Dev 与 Ship 下完全等价。
    let dev_hdr = dev
        .load_by_path::<EnvironmentImageSourceAsset>("env/studio.hdr")
        .expect("dev hdr");
    let ship_hdr = ship
        .load_by_uid::<EnvironmentImageSourceAsset>(dev_hdr.uid())
        .expect("ship hdr");
    let hdr_asset = ship.get(ship_hdr).expect("hdr asset");
    assert_eq!(dev.get(dev_hdr), Some(hdr_asset));
    assert_eq!(hdr_asset.format, EnvironmentImageFormat::RadianceHdr);
    assert!(hdr_asset.is_ready());
    assert!(!hdr_asset.is_fallback);
    assert_eq!(hdr_asset.raw_bytes, hdr_bytes);
    assert_eq!(hdr_asset.blake3_hash, *blake3::hash(&hdr_bytes).as_bytes());

    let ship_rgbe = ship
        .load_by_path::<EnvironmentImageSourceAsset>("env/sunset.HDR")
        .expect("ship rgbe");
    assert_eq!(
        ship.get(ship_rgbe).map(|a| a.format),
        Some(EnvironmentImageFormat::RadianceHdr)
    );

    let dev_exr = dev
        .load_by_path::<EnvironmentImageSourceAsset>("env/overcast.exr")
        .expect("dev exr");
    let ship_exr = ship
        .load_by_uid::<EnvironmentImageSourceAsset>(dev_exr.uid())
        .expect("ship exr");
    let exr_asset = ship.get(ship_exr).expect("exr asset");
    assert_eq!(dev.get(dev_exr), Some(exr_asset));
    assert_eq!(exr_asset.format, EnvironmentImageFormat::OpenExr);
    assert!(exr_asset.is_ready());
    assert_eq!(exr_asset.raw_bytes, exr_bytes);

    // 校验 SH9 光照探针体积在 Dev 与 Ship 下逐字节透传一致。
    let dev_sh9 = dev
        .load_by_path::<LightProbeVolumeBlobAsset>("gi/hall.sh9")
        .expect("dev sh9");
    let ship_sh9 = ship
        .load_by_uid::<LightProbeVolumeBlobAsset>(dev_sh9.uid())
        .expect("ship sh9");
    let sh9_asset = ship.get(ship_sh9).expect("sh9 asset");
    assert_eq!(dev.get(dev_sh9), Some(sh9_asset));
    assert_eq!(sh9_asset.schema_version, LIGHT_PROBE_VOLUME_BLOB_VERSION);
    assert_eq!(sh9_asset.grid_resolution, [2, 3, 2]);
    assert_eq!(sh9_asset.probe_count, 12);
    assert!(sh9_asset.is_ready());
    assert!(!sh9_asset.is_fallback);
    assert_eq!(
        sh9_asset.probe_payload_bytes().len(),
        12 * SH9_PROBE_STRIDE_BYTES
    );
    assert_eq!(
        sh9_asset.probe_payload_bytes(),
        &sh9_bytes[LIGHT_PROBE_VOLUME_HEADER_BYTES..]
    );

    let ship_lpv = ship
        .load_by_path::<LightProbeVolumeBlobAsset>("gi/courtyard.lpv")
        .expect("ship lpv");
    assert_eq!(ship.get(ship_lpv).map(|a| a.probe_count), Some(2));
}

#[test]
fn corrupt_env_maps_and_sh9_blobs_degrade_safely_with_fallback_and_block_ship_cook() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("bad_r4_assets");
    fs::create_dir_all(src_dir.join("env")).expect("mkdir env");
    fs::create_dir_all(src_dir.join("gi")).expect("mkdir gi");

    // 1. 截断 Radiance 魔数（无换行）
    fs::write(src_dir.join("env/truncated.hdr"), b"#?RADIANCE").expect("write truncated hdr");
    write_meta_for(&src_dir, "env/truncated.hdr");

    // 2. 伪造 Radiance 魔数前缀
    fs::write(src_dir.join("env/fake_magic.hdr"), b"#?RADIANCE_BAD\nbody").expect("write fake hdr");
    write_meta_for(&src_dir, "env/fake_magic.hdr");

    // 3. 截断 OpenEXR 头（仅 4 字节魔数，缺 version/flags）
    fs::write(src_dir.join("env/truncated.exr"), OPENEXR_MAGIC).expect("write truncated exr");
    write_meta_for(&src_dir, "env/truncated.exr");

    // 4. OpenEXR version 为 0
    let mut zero_ver_exr = Vec::from(OPENEXR_MAGIC);
    zero_ver_exr.extend_from_slice(&[0, 0, 0, 0]);
    fs::write(src_dir.join("env/zero_ver.exr"), &zero_ver_exr).expect("write zero ver exr");
    write_meta_for(&src_dir, "env/zero_ver.exr");

    // 5. SH9 体积魔数错误
    let mut bad_magic_sh9 = valid_sh9_volume_bytes([1, 1, 1], 1);
    bad_magic_sh9[0..4].copy_from_slice(b"NOPE");
    fs::write(src_dir.join("gi/bad_magic.sh9"), &bad_magic_sh9).expect("write bad magic sh9");
    write_meta_for(&src_dir, "gi/bad_magic.sh9");

    // 6. SH9 体积版本号不兼容
    let mut wrong_ver_sh9 = valid_sh9_volume_bytes([1, 1, 1], 2);
    wrong_ver_sh9[4..8].copy_from_slice(&99_u32.to_le_bytes());
    fs::write(src_dir.join("gi/wrong_ver.sh9"), &wrong_ver_sh9).expect("write wrong ver sh9");
    write_meta_for(&src_dir, "gi/wrong_ver.sh9");

    // 7. SH9 体积维度为 0
    let mut zero_dim_sh9 = Vec::with_capacity(LIGHT_PROBE_VOLUME_HEADER_BYTES);
    zero_dim_sh9.extend_from_slice(&LIGHT_PROBE_VOLUME_BLOB_MAGIC);
    zero_dim_sh9.extend_from_slice(&LIGHT_PROBE_VOLUME_BLOB_VERSION.to_le_bytes());
    zero_dim_sh9.extend_from_slice(&0_u32.to_le_bytes());
    zero_dim_sh9.extend_from_slice(&2_u32.to_le_bytes());
    zero_dim_sh9.extend_from_slice(&2_u32.to_le_bytes());
    fs::write(src_dir.join("gi/zero_dim.sh9"), &zero_dim_sh9).expect("write zero dim sh9");
    write_meta_for(&src_dir, "gi/zero_dim.sh9");

    // 8. SH9 体积维度溢出（无 OOM / 无 panic）
    let mut overflow_dim_sh9 = Vec::with_capacity(LIGHT_PROBE_VOLUME_HEADER_BYTES);
    overflow_dim_sh9.extend_from_slice(&LIGHT_PROBE_VOLUME_BLOB_MAGIC);
    overflow_dim_sh9.extend_from_slice(&LIGHT_PROBE_VOLUME_BLOB_VERSION.to_le_bytes());
    overflow_dim_sh9.extend_from_slice(&u32::MAX.to_le_bytes());
    overflow_dim_sh9.extend_from_slice(&u32::MAX.to_le_bytes());
    overflow_dim_sh9.extend_from_slice(&u32::MAX.to_le_bytes());
    fs::write(src_dir.join("gi/overflow.sh9"), &overflow_dim_sh9).expect("write overflow sh9");
    write_meta_for(&src_dir, "gi/overflow.sh9");

    // 9. SH9 体积载荷长度少 1 字节
    let mut short_payload_sh9 = valid_sh9_volume_bytes([2, 1, 1], 3);
    short_payload_sh9.pop();
    fs::write(src_dir.join("gi/short_payload.sh9"), &short_payload_sh9)
        .expect("write short payload sh9");
    write_meta_for(&src_dir, "gi/short_payload.sh9");

    // Dev 模式下 load_or_fallback 必须零 panic 并返回安全占位回退句柄。
    let mut server =
        AssetServer::from_dev_dir(&src_dir, ScanOptions::default()).expect("dev server");

    for bad_env_path in [
        "env/truncated.hdr",
        "env/fake_magic.hdr",
        "env/truncated.exr",
        "env/zero_ver.exr",
        "env/missing.hdr",
    ] {
        let (handle, err) = server
            .load_or_fallback::<EnvironmentImageSourceAsset>(&AssetRef::by_path(bad_env_path));
        assert!(err.is_some(), "expected error for {bad_env_path}");
        let asset = server.get(handle).expect("fallback env asset readable");
        assert!(asset.is_fallback);
        assert!(!asset.is_ready());
        assert!(asset.raw_bytes.is_empty());
        assert_eq!(server.asset_version(handle), None);
        assert!(matches!(
            server.load_state(handle),
            LoadState::Failed {
                kept_version: 0,
                ..
            }
        ));
    }

    let (wrong_ver_handle, wrong_ver_err) = server
        .load_or_fallback::<LightProbeVolumeBlobAsset>(&AssetRef::by_path("gi/wrong_ver.sh9"));
    assert!(matches!(
        wrong_ver_err,
        Some(AssetError::UnsupportedSchemaVersion {
            kind: "light_probe_volume_blob",
            expected: 1,
            found: 99
        })
    ));
    let fallback_blob = server
        .get(wrong_ver_handle)
        .expect("fallback sh9 blob readable");
    assert!(fallback_blob.is_fallback);
    assert!(!fallback_blob.is_ready());
    assert_eq!(fallback_blob.probe_count, 0);
    assert!(fallback_blob.probe_payload_bytes().is_empty());

    for bad_sh9_path in [
        "gi/bad_magic.sh9",
        "gi/zero_dim.sh9",
        "gi/overflow.sh9",
        "gi/short_payload.sh9",
        "gi/missing.sh9",
    ] {
        let (handle, err) =
            server.load_or_fallback::<LightProbeVolumeBlobAsset>(&AssetRef::by_path(bad_sh9_path));
        assert!(err.is_some(), "expected error for {bad_sh9_path}");
        let asset = server.get(handle).expect("fallback sh9 readable");
        assert!(asset.is_fallback);
        assert!(!asset.is_ready());
        assert!(asset.probe_payload_bytes().is_empty());
    }

    // ShipCook 严格门禁必须阻断全部坏环境贴图与坏 SH9 体积载荷。
    let err = validate_asset_directory(&src_dir, ValidationMode::ShipCook)
        .expect_err("ShipCook must reject corrupt R4 assets");
    let AssetError::ValidationFailed { issues } = err else {
        panic!("expected ValidationFailed, got {err:?}");
    };
    for expected in [
        "env/truncated.hdr",
        "env/fake_magic.hdr",
        "env/truncated.exr",
        "env/zero_ver.exr",
        "gi/bad_magic.sh9",
        "gi/wrong_ver.sh9",
        "gi/zero_dim.sh9",
        "gi/overflow.sh9",
        "gi/short_payload.sh9",
    ] {
        assert!(
            issues.iter().any(|issue| issue.path == expected),
            "missing ShipCook validation error for {expected}: {issues:?}"
        );
    }
}

#[test]
fn hot_reload_env_map_and_sh9_blob_preserves_previous_valid_version_on_corruption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("env")).expect("mkdir env");
    fs::create_dir_all(src_dir.join("gi")).expect("mkdir gi");

    let env_file = src_dir.join("env/sky.hdr");
    let sh9_file = src_dir.join("gi/room.sh9");

    let env_v1 = minimal_radiance_hdr_bytes("v1");
    let sh9_v1 = valid_sh9_volume_bytes([2, 2, 1], 11);
    fs::write(&env_file, &env_v1).expect("write env v1");
    fs::write(&sh9_file, &sh9_v1).expect("write sh9 v1");

    let mut server = AssetServer::from_dev_dir(
        &src_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("dev server");
    server.set_reload_debounce_ms(50);
    server.set_reload_retry_backoff_ms(vec![20]);

    let mut events = EventRegistry::new();
    let env_handle = server
        .load_by_path::<EnvironmentImageSourceAsset>("env/sky.hdr")
        .expect("load env v1");
    let sh9_handle = server
        .load_by_path::<LightProbeVolumeBlobAsset>("gi/room.sh9")
        .expect("load sh9 v1");
    assert_eq!(server.asset_version(env_handle), Some(1));
    assert_eq!(server.asset_version(sh9_handle), Some(1));

    // 热重载到合法 v2：版本号递增为 2，字节更新。
    let env_v2 = minimal_openexr_bytes(b"v2-exr-swap");
    let sh9_v2 = valid_sh9_volume_bytes([2, 2, 2], 42);
    fs::write(&env_file, &env_v2).expect("write env v2");
    fs::write(&sh9_file, &sh9_v2).expect("write sh9 v2");
    server.poll_dev_changes(10).expect("poll v2");

    let r_v2 = server.process_reloads(60, Some(&mut events));
    assert_eq!(r_v2.reloaded.len(), 2);
    assert!(r_v2.failed.is_empty());
    assert_eq!(server.asset_version(env_handle), Some(2));
    assert_eq!(server.asset_version(sh9_handle), Some(2));
    assert_eq!(
        server.get(env_handle).map(|a| a.format),
        Some(EnvironmentImageFormat::OpenExr)
    );
    assert_eq!(server.get(sh9_handle).map(|a| a.probe_count), Some(8));
    assert_eq!(events.read::<AssetReloaded>().len(), 2);

    // 写入损坏 v3：重试耗尽后上报失败，严格保留 v2 数据与版本号。
    fs::write(&env_file, b"corrupt-hdr").expect("write corrupt env");
    fs::write(&sh9_file, b"corrupt-sh9").expect("write corrupt sh9");
    server.poll_dev_changes(100).expect("poll corrupt");

    let retry = server.process_reloads(150, Some(&mut events));
    assert_eq!(retry.retries_scheduled, 2);
    let failed = server.process_reloads(170, Some(&mut events));
    assert_eq!(failed.failed.len(), 2);
    assert!(failed.failed.iter().all(|f| f.kept_version == 2));
    assert_eq!(events.read::<AssetReloadFailed>().len(), 2);

    assert_eq!(server.asset_version(env_handle), Some(2));
    assert_eq!(
        server.get(env_handle).map(|a| a.raw_bytes.as_slice()),
        Some(env_v2.as_slice())
    );
    assert_eq!(server.asset_version(sh9_handle), Some(2));
    assert_eq!(
        server.get(sh9_handle).map(|a| a.raw_bytes.as_slice()),
        Some(sh9_v2.as_slice())
    );
    assert!(matches!(
        server.load_state(env_handle),
        LoadState::Failed {
            kept_version: 2,
            ..
        }
    ));
    assert!(matches!(
        server.load_state(sh9_handle),
        LoadState::Failed {
            kept_version: 2,
            ..
        }
    ));
}

#[test]
fn assets_crate_maintains_zero_gpu_and_zero_pixel_decoder_dependencies() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path).expect("read assets Cargo.toml");
    for forbidden in [
        "unbound-3d",
        "unbound-gpu",
        "wgpu",
        "ash",
        "exr",
        "image =",
        "half",
    ] {
        assert!(
            !manifest.contains(forbidden),
            "unbound-engine-assets Cargo.toml must not depend on `{forbidden}`"
        );
    }
}
