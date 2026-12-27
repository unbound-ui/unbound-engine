use std::fs;
use std::process::Command;

use unbound_engine_assets::{
    AssetVariantEntry, AssetVariantKind, I18nAssetVariantAuditReport, I18nAssetVariantCatalog,
    MountLayerOrigin, MountLayerTier,
};
use unbound_engine_hub::{
    EXIT_I18N_VARIANT_AUDIT_CONFLICT, EXIT_I18N_VARIANT_AUDIT_COVERAGE,
    EXIT_I18N_VARIANT_AUDIT_FAILED, EXIT_IO, HubError, run_hub_args,
};

use super::{TempDir, parse_json};

fn digest_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn origin_base(id: &str) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from(id),
        tier: MountLayerTier::Base,
        priority: 0,
    }
}

fn origin_mod(id: &str, tier_prio: i32, prio: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from(id),
        tier: MountLayerTier::Mod(tier_prio),
        priority: prio,
    }
}

fn build_all_green_catalog() -> I18nAssetVariantCatalog {
    I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .register_logical_asset("textures/title_logo.png", AssetVariantKind::Texture)
        .register_logical_asset("audio/intro_vo.ogg", AssetVariantKind::Audio)
        .add_variant(
            AssetVariantEntry::new(
                "textures/title_logo.png",
                AssetVariantKind::Texture,
                "en-US",
                "textures/en-US/title_logo.png",
                origin_base("base"),
                digest_hex(0x01),
                1024,
            )
            .expect("en-US logo"),
        )
        .add_variant(
            AssetVariantEntry::new(
                "textures/title_logo.png",
                AssetVariantKind::Texture,
                "zh-Hans",
                "textures/zh-Hans/title_logo.png",
                origin_base("base"),
                digest_hex(0x02),
                1100,
            )
            .expect("zh-Hans logo"),
        )
        .add_variant(
            AssetVariantEntry::new(
                "textures/title_logo.png",
                AssetVariantKind::Texture,
                "zh-Hant",
                "textures/zh-Hant/title_logo.png",
                origin_mod("mod.zh_hant", 10, 10),
                digest_hex(0x03),
                1120,
            )
            .expect("zh-Hant logo"),
        )
        .add_variant(
            AssetVariantEntry::new(
                "audio/intro_vo.ogg",
                AssetVariantKind::Audio,
                "en-US",
                "audio/en-US/intro_vo.ogg",
                origin_base("base"),
                digest_hex(0x04),
                8192,
            )
            .expect("en-US vo"),
        )
        .add_variant(
            AssetVariantEntry::new(
                "audio/intro_vo.ogg",
                AssetVariantKind::Audio,
                "zh-Hans",
                "audio/zh-Hans/intro_vo.ogg",
                origin_base("base"),
                digest_hex(0x05),
                8256,
            )
            .expect("zh-Hans vo"),
        )
        .add_variant(
            AssetVariantEntry::new(
                "audio/intro_vo.ogg",
                AssetVariantKind::Audio,
                "zh-Hant",
                "audio/zh-Hant/intro_vo.ogg",
                origin_mod("mod.zh_hant", 10, 10),
                digest_hex(0x06),
                8300,
            )
            .expect("zh-Hant vo"),
        )
        .build()
        .expect("build green catalog")
}

#[test]
fn i18n_variant_audit_all_green_with_ron_json_roundtrip_and_custom_fallback_chain() {
    let dir = TempDir::new("variant_green");
    let catalog = build_all_green_catalog();

    let catalog_ron_path = dir.path().join("catalog.ron");
    fs::write(
        &catalog_ron_path,
        catalog.to_canonical_ron().expect("serialize catalog RON"),
    )
    .expect("write catalog.ron");

    let config_ron_path = dir.path().join("audit_config.ron");
    fs::write(
        &config_ron_path,
        r#"
        I18nVariantAuditConfig(
            target_locales: ["en-US", "zh-Hans", "zh-Hant-TW"],
            fallback_chains: {
                "zh-HK": ["zh-HK", "zh-Hant", "zh-Hans", "en-US"],
            },
            policy: Some(AllowFallback),
            required_kinds: [Texture, Audio],
        )
        "#,
    )
    .expect("write audit_config.ron");

    let out_ron = dir.path().join("out/report.ron");
    let out_json = dir.path().join("out/report.json");
    let cat_str = catalog_ron_path.to_string_lossy().into_owned();
    let cfg_str = config_ron_path.to_string_lossy().into_owned();
    let out_ron_str = out_ron.to_string_lossy().into_owned();
    let out_json_str = out_json.to_string_lossy().into_owned();

    let ron_stdout = run_hub_args([
        "i18n-variant-audit",
        "audit",
        "--catalog",
        &cat_str,
        "--config",
        &cfg_str,
        "--ron",
        "--out",
        &out_ron_str,
    ])
    .expect("all-green RON audit should succeed");

    let written_ron = fs::read_to_string(&out_ron).expect("read out report.ron");
    assert_eq!(ron_stdout.trim(), written_ron.trim());
    let roundtrip =
        I18nAssetVariantAuditReport::from_ron_str(&written_ron).expect("parse exported RON report");
    assert!(roundtrip.verify_self_digest());
    assert!(!roundtrip.has_errors());
    assert_eq!(roundtrip.same_priority_conflict_count, 0);
    assert_eq!(
        roundtrip.locale_coverage["zh-Hant-TW"].regional_fallbacks,
        2
    );

    let json_stdout = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &cat_str,
        "--config",
        &cfg_str,
        "--json",
        "--out",
        &out_json_str,
    ])
    .expect("all-green JSON audit should succeed");

    let written_json = fs::read_to_string(&out_json).expect("read out report.json");
    assert_eq!(json_stdout.trim(), written_json.trim());
    let parsed = parse_json(&written_json);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(obj["command"].as_str().expect("str"), "i18n-variant-audit");
    assert_eq!(obj["status"].as_str().expect("str"), "ok");
    assert_eq!(obj["exit_code"].as_u64().expect("u64"), 0);
    assert_eq!(obj["total_missing_count"].as_u64().expect("u64"), 0);
    assert_eq!(obj["total_regional_fallbacks"].as_u64().expect("u64"), 2);
    let custom_chains = obj["custom_fallback_chains"]
        .as_array()
        .expect("custom_fallback_chains array");
    assert_eq!(custom_chains.len(), 1);
    let hk_chain = custom_chains[0].as_object().expect("hk chain obj");
    assert_eq!(hk_chain["primary_locale"].as_str().expect("str"), "zh-HK");
    assert_eq!(hk_chain["regional_fallbacks"].as_u64().expect("u64"), 2);
    assert_eq!(hk_chain["missing_count"].as_u64().expect("u64"), 0);

    // Verify real binary exits with 0.
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "i18n-variant-audit",
            "--catalog",
            &cat_str,
            "--config",
            &cfg_str,
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn i18n_variant_audit_blocks_missing_variants_and_default_fallback_warnings() {
    let dir = TempDir::new("variant_coverage");
    let catalog = I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .register_logical_asset("textures/banner.png", AssetVariantKind::Texture)
        .register_logical_asset("narrative/chapter1.ron", AssetVariantKind::Narrative)
        .add_variant(
            AssetVariantEntry::new(
                "textures/banner.png",
                AssetVariantKind::Texture,
                "en-US",
                "textures/en-US/banner.png",
                origin_base("base"),
                digest_hex(0x10),
                512,
            )
            .expect("banner en-US"),
        )
        .add_variant(
            AssetVariantEntry::new(
                "narrative/chapter1.ron",
                AssetVariantKind::Narrative,
                "en-US",
                "narrative/en-US/chapter1.ron",
                origin_base("base"),
                digest_hex(0x11),
                2048,
            )
            .expect("ch1 en-US"),
        )
        .build()
        .expect("build catalog");

    let catalog_path = dir.path().join("catalog.json");
    fs::write(&catalog_path, catalog.to_deterministic_json(true)).expect("write catalog.json");
    let cat_str = catalog_path.to_string_lossy().into_owned();

    // 1. Default-locale fallback passes without --fail-on-default-fallback,
    //    but blocks with EXIT_I18N_VARIANT_AUDIT_COVERAGE when enabled.
    let ok_out = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &cat_str,
        "--locale",
        "ja-JP",
        "--json",
    ])
    .expect("default fallback without strict flag should warn only");
    let ok_json = parse_json(&ok_out);
    assert_eq!(
        ok_json.as_object().expect("obj")["total_default_fallbacks"]
            .as_u64()
            .expect("u64"),
        2
    );

    let err_fb = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &cat_str,
        "--locale",
        "ja-JP",
        "--fail-on-default-fallback",
        "--json",
    ])
    .expect_err("default fallback with --fail-on-default-fallback must block");
    assert_eq!(err_fb.exit_code(), EXIT_I18N_VARIANT_AUDIT_COVERAGE);
    let HubError::I18nVariantAuditCoverage { report, .. } = err_fb else {
        panic!("expected I18nVariantAuditCoverage");
    };
    let fb_parsed = parse_json(&report);
    assert_eq!(
        fb_parsed.as_object().expect("obj")["error_code"]
            .as_str()
            .expect("str"),
        "VARIANT_AUDIT_DEFAULT_FALLBACK_BLOCKED"
    );

    // 2. RequireExactLocale causes MissingVariant -> EXIT_I18N_VARIANT_AUDIT_COVERAGE (67).
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "i18n-variant-audit",
            "--catalog",
            &cat_str,
            "--locale",
            "ja-JP",
            "--policy",
            "require-exact",
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_I18N_VARIANT_AUDIT_COVERAGE))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let parsed = parse_json(&stdout);
    let obj = parsed.as_object().expect("obj");
    assert_eq!(obj["total_missing_count"].as_u64().expect("u64"), 2);
    assert_eq!(
        obj["error_code"].as_str().expect("str"),
        "VARIANT_AUDIT_MISSING_VARIANT"
    );
}

#[test]
fn i18n_variant_audit_blocks_mod_same_priority_conflict_and_illegal_or_reserved_paths() {
    let dir = TempDir::new("variant_conflict");
    let d1 = digest_hex(0x21);
    let d2 = digest_hex(0x22);
    let d3 = digest_hex(0x23);

    // Two mods at the exact same Mod(10) / priority 10 targeting the same (asset, locale).
    let mod_a_path = dir.path().join("mod_a.json");
    let mod_b_path = dir.path().join("mod_b.json");
    fs::write(
        &mod_a_path,
        format!(
            r#"{{
                "default_locale": "en-US",
                "registered_assets": {{ "textures/ui_button.png": "Texture" }},
                "entries": [
                    {{
                        "logical_path": "textures/ui_button.png",
                        "kind": "Texture",
                        "locale_tag": "en-US",
                        "variant_path": "textures/en-US/ui_button_a.png",
                        "origin": {{"mount_id": "mod.alpha", "tier": {{"kind": "Mod", "priority": 10}}, "priority": 10}},
                        "blake3_hex": "{d1}",
                        "byte_size": 256
                    }}
                ]
            }}"#
        ),
    )
    .expect("write mod_a.json");
    fs::write(
        &mod_b_path,
        format!(
            r#"{{
                "default_locale": "en-US",
                "entries": [
                    {{
                        "logical_path": "textures/ui_button.png",
                        "kind": "Texture",
                        "locale_tag": "en-US",
                        "variant_path": "textures/en-US/ui_button_b.png",
                        "origin": {{"mount_id": "mod.beta", "tier": {{"kind": "Mod", "priority": 10}}, "priority": 10}},
                        "blake3_hex": "{d2}",
                        "byte_size": 300
                    }}
                ]
            }}"#
        ),
    )
    .expect("write mod_b.json");

    let mod_a_str = mod_a_path.to_string_lossy().into_owned();
    let mod_b_str = mod_b_path.to_string_lossy().into_owned();

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let conflict_out = Command::new(bin)
        .args([
            "i18n-variant-audit",
            "--catalog",
            &mod_a_str,
            "--catalog",
            &mod_b_str,
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub");
    assert_eq!(
        conflict_out.status.code(),
        Some(i32::from(EXIT_I18N_VARIANT_AUDIT_CONFLICT))
    );
    let conflict_json = parse_json(&String::from_utf8(conflict_out.stdout).expect("utf-8"));
    let obj = conflict_json.as_object().expect("obj");
    assert_eq!(
        obj["same_priority_conflict_count"].as_u64().expect("u64"),
        1
    );
    assert_eq!(
        obj["error_code"].as_str().expect("str"),
        "VARIANT_AUDIT_SAME_PRIORITY_CONFLICT"
    );

    // Reserved path (engine/internal/secret.ron) -> EXIT_I18N_VARIANT_AUDIT_CONFLICT (66)
    let reserved_path = dir.path().join("reserved.json");
    fs::write(
        &reserved_path,
        format!(
            r#"{{
                "default_locale": "en-US",
                "entries": [
                    {{
                        "logical_path": "engine/internal/secret.ron",
                        "kind": "Narrative",
                        "locale_tag": "en-US",
                        "variant_path": "narrative/en-US/secret.ron",
                        "origin": {{"mount_id": "mod.bad", "tier": {{"kind": "Mod", "priority": 1}}, "priority": 1}},
                        "blake3_hex": "{d3}",
                        "byte_size": 64
                    }}
                ]
            }}"#
        ),
    )
    .expect("write reserved.json");
    let reserved_str = reserved_path.to_string_lossy().into_owned();
    let reserved_err = run_hub_args(["i18n-variant-audit", "--catalog", &reserved_str, "--json"])
        .expect_err("reserved path must be blocked");
    assert_eq!(reserved_err.exit_code(), EXIT_I18N_VARIANT_AUDIT_CONFLICT);

    // Traversal illegal path (../secret.png) -> EXIT_I18N_VARIANT_AUDIT_CONFLICT (66)
    let traversal_path = dir.path().join("traversal.json");
    fs::write(
        &traversal_path,
        format!(
            r#"{{
                "default_locale": "en-US",
                "entries": [
                    {{
                        "logical_path": "textures/banner.png",
                        "kind": "Texture",
                        "locale_tag": "en-US",
                        "variant_path": "../secret.png",
                        "origin": {{"mount_id": "mod.bad", "tier": {{"kind": "Mod", "priority": 1}}, "priority": 1}},
                        "blake3_hex": "{d3}",
                        "byte_size": 64
                    }}
                ]
            }}"#
        ),
    )
    .expect("write traversal.json");
    let traversal_str = traversal_path.to_string_lossy().into_owned();
    let traversal_err = run_hub_args(["i18n-variant-audit", "--catalog", &traversal_str, "--json"])
        .expect_err("path traversal must be blocked");
    assert_eq!(traversal_err.exit_code(), EXIT_I18N_VARIANT_AUDIT_CONFLICT);
}

#[test]
fn i18n_variant_audit_is_byte_deterministic_across_input_order_and_crlf_lf() {
    let dir = TempDir::new("variant_det");
    let d1 = digest_hex(0x31);
    let d2 = digest_hex(0x32);
    let d3 = digest_hex(0x33);

    let base_lf = format!(
        "(\n    default_locale: \"en-US\",\n    registered_assets: {{\n        \"textures/hud.png\": Texture,\n    }},\n    entries: [\n        (\n            logical_path: \"textures/hud.png\",\n            kind: Texture,\n            locale_tag: \"en-US\",\n            variant_path: \"textures/en-US/hud.png\",\n            origin: (mount_id: \"base\", tier: Base, priority: 0),\n            blake3_hex: \"{d1}\",\n            byte_size: 512,\n        ),\n    ],\n)\n"
    );
    let mod_lf = format!(
        "(\n    entries: [\n        (\n            logical_path: \"textures/hud.png\",\n            kind: Texture,\n            locale_tag: \"zh-Hans\",\n            variant_path: \"textures/zh-Hans/hud.png\",\n            origin: (mount_id: \"mod.zh\", tier: Mod(10), priority: 10),\n            blake3_hex: \"{d2}\",\n            byte_size: 600,\n        ),\n        (\n            logical_path: \"textures/hud.png\",\n            kind: Texture,\n            locale_tag: \"en-US\",\n            variant_path: \"textures/en-US/hud_hd.png\",\n            origin: (mount_id: \"mod.hd\", tier: Mod(20), priority: 20),\n            blake3_hex: \"{d3}\",\n            byte_size: 1024,\n        ),\n    ],\n)\n"
    );

    let base_lf_path = dir.path().join("base_lf.ron");
    let mod_lf_path = dir.path().join("mod_lf.ron");
    let base_crlf_path = dir.path().join("base_crlf.ron");
    let mod_crlf_path = dir.path().join("mod_crlf.ron");

    fs::write(&base_lf_path, &base_lf).expect("write base_lf");
    fs::write(&mod_lf_path, &mod_lf).expect("write mod_lf");
    fs::write(&base_crlf_path, base_lf.replace('\n', "\r\n")).expect("write base_crlf");
    fs::write(&mod_crlf_path, mod_lf.replace('\n', "\r\n")).expect("write mod_crlf");

    let b_lf = base_lf_path.to_string_lossy().into_owned();
    let m_lf = mod_lf_path.to_string_lossy().into_owned();
    let b_crlf = base_crlf_path.to_string_lossy().into_owned();
    let m_crlf = mod_crlf_path.to_string_lossy().into_owned();

    // Order A (base, mod) + LF + locales (en-US, zh-Hans)
    let json_a = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &b_lf,
        "--catalog",
        &m_lf,
        "--locale",
        "en-US",
        "--locale",
        "zh-Hans",
        "--json",
    ])
    .expect("audit order A");

    // Order B (mod, base) + CRLF + reversed locales (zh-Hans, en-US)
    let json_b = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &m_crlf,
        "--catalog",
        &b_crlf,
        "--locale",
        "zh-Hans",
        "--locale",
        "en-US",
        "--json",
    ])
    .expect("audit order B");

    assert_eq!(
        json_a, json_b,
        "JSON output must be byte-for-byte identical across catalog/locale order and CRLF/LF"
    );

    let ron_a = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &b_lf,
        "--catalog",
        &m_lf,
        "--locale",
        "en-US",
        "--locale",
        "zh-Hans",
        "--ron",
    ])
    .expect("audit RON order A");
    let ron_b = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &m_crlf,
        "--catalog",
        &b_crlf,
        "--locale",
        "zh-Hans",
        "--locale",
        "en-US",
        "--ron",
    ])
    .expect("audit RON order B");
    assert_eq!(
        ron_a, ron_b,
        "RON output must be byte-for-byte identical across catalog/locale order and CRLF/LF"
    );

    let text_a = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &b_lf,
        "--catalog",
        &m_lf,
        "--locale",
        "en-US",
        "--locale",
        "zh-Hans",
    ])
    .expect("audit text order A");
    let text_b = run_hub_args([
        "i18n-variant-audit",
        "--catalog",
        &m_crlf,
        "--catalog",
        &b_crlf,
        "--locale",
        "zh-Hans",
        "--locale",
        "en-US",
    ])
    .expect("audit text order B");
    assert_eq!(
        text_a, text_b,
        "Text output must be byte-for-byte identical across catalog/locale order and CRLF/LF"
    );
}

#[test]
fn i18n_variant_audit_resolve_and_parse_error_exit_codes() {
    let dir = TempDir::new("variant_resolve_err");
    let catalog = build_all_green_catalog();
    let cat_path = dir.path().join("catalog.json");
    fs::write(&cat_path, catalog.to_deterministic_json(true)).expect("write catalog.json");
    let cat_str = cat_path.to_string_lossy().into_owned();

    // Resolve with multi-level fallback chain.
    let resolved = run_hub_args([
        "i18n-variant-audit",
        "resolve",
        "--catalog",
        &cat_str,
        "--asset",
        "textures/title_logo.png",
        "--fallback-chain",
        "zh-HK,zh-Hant,zh-Hans,en-US",
        "--json",
    ])
    .expect("resolve should succeed");
    let parsed = parse_json(&resolved);
    let obj = parsed.as_object().expect("obj");
    assert_eq!(obj["status"].as_str().expect("str"), "ok");
    let entries = obj["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 1);
    let entry = entries[0].as_object().expect("entry");
    assert_eq!(entry["matched_locale"].as_str().expect("str"), "zh-Hant");
    assert!(entry["used_fallback"].as_bool().expect("bool"));
    assert_eq!(entry["fallback_depth"].as_u64().expect("u64"), 1);

    // Malformed catalog -> EXIT_I18N_VARIANT_AUDIT_FAILED (68)
    let bad_path = dir.path().join("corrupt.json");
    fs::write(&bad_path, "{ not valid json").expect("write corrupt.json");
    let bad_str = bad_path.to_string_lossy().into_owned();
    let err_bad = run_hub_args(["i18n-variant-audit", "--catalog", &bad_str, "--json"])
        .expect_err("corrupt JSON must fail");
    assert_eq!(err_bad.exit_code(), EXIT_I18N_VARIANT_AUDIT_FAILED);

    // Nonexistent catalog -> EXIT_IO (3)
    let missing_path = dir.path().join("does_not_exist.json");
    let missing_str = missing_path.to_string_lossy().into_owned();
    let err_io = run_hub_args(["i18n-variant-audit", "--catalog", &missing_str, "--json"])
        .expect_err("missing file must return IO exit code");
    assert_eq!(err_io.exit_code(), EXIT_IO);
}
