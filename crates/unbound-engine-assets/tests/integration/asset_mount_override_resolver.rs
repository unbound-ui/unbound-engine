// `asset_mount_override_resolver` 端到端集成测试。
//
// 覆盖多源层叠优先级、同优先级平局打破、动态启停、墓碑遮蔽、冲突审计排序、
// 非法路径拦截、容量硬上限防 OOM、BLAKE3 状态哈希确定性与 PIE 生命周期零残留回滚。

use unbound_engine_assets::{
    ASSET_MOUNT_OVERRIDE_RESOLVER_STATE_HASH_DOMAIN, AssetMountOverrideResolver, MountEntryKind,
    MountOverrideError, MountResolverConfig, MountSourceId, MountSourceSpec, ResolvedAssetMount,
};
use unbound_engine_core::pie::PieParticipant;

fn make_asset(byte: u8, size_bytes: u64) -> MountEntryKind {
    MountEntryKind::Asset {
        content_hash: [byte; 32],
        size_bytes,
    }
}

#[test]
fn layered_base_dlc_mod_hotfix_resolution_and_conflict_audit() {
    let mut resolver = AssetMountOverrideResolver::new(MountResolverConfig {
        max_mounts: 16,
        max_entries_per_mount: 64,
    })
    .expect("应成功创建仲裁器");

    // 刻意乱序注册 Base / DLC / 双同级 Mod / Hotfix。
    let mounts = [
        MountSourceSpec {
            mount_id: MountSourceId(40),
            priority: 400, // Hotfix
            enabled: true,
        },
        MountSourceSpec {
            mount_id: MountSourceId(10),
            priority: 100, // Base
            enabled: true,
        },
        MountSourceSpec {
            mount_id: MountSourceId(31),
            priority: 300, // Mod A
            enabled: true,
        },
        MountSourceSpec {
            mount_id: MountSourceId(20),
            priority: 200, // DLC
            enabled: true,
        },
        MountSourceSpec {
            mount_id: MountSourceId(32),
            priority: 300, // Mod B（与 Mod A 同优先级，mount_id 更大故胜出）
            enabled: true,
        },
    ];
    for spec in mounts {
        resolver.upsert_mount(spec).expect("注册挂载源");
    }

    // 无冲突独占资产：仅 Base 存在。
    resolver
        .register_entry(MountSourceId(10), "shaders/base.slang", make_asset(1, 512))
        .expect("注册 Base 独占资产");

    // 四层覆盖冲突：Base -> DLC -> Mod A -> Mod B。
    resolver
        .register_entry(
            MountSourceId(10),
            "textures/player.png",
            make_asset(10, 4096),
        )
        .expect("Base player");
    resolver
        .register_entry(
            MountSourceId(20),
            "textures/player.png",
            make_asset(20, 4096),
        )
        .expect("DLC player");
    resolver
        .register_entry(
            MountSourceId(31),
            "textures/player.png",
            make_asset(31, 4096),
        )
        .expect("Mod A player");
    resolver
        .register_entry(
            MountSourceId(32),
            "Textures/Player.PNG",
            make_asset(32, 8192),
        )
        .expect("Mod B player（大小写规范化应合并为同一路径）");

    // 墓碑遮蔽冲突：Hotfix 显式移除 Base 与 DLC 中的旧音频。
    resolver
        .register_entry(MountSourceId(10), "audio/legacy.ogg", make_asset(11, 1000))
        .expect("Base legacy");
    resolver
        .register_entry(MountSourceId(20), "audio/legacy.ogg", make_asset(21, 1200))
        .expect("DLC legacy");
    resolver
        .register_entry(
            MountSourceId(40),
            "audio/legacy.ogg",
            MountEntryKind::Tombstone,
        )
        .expect("Hotfix 墓碑");

    // 独占资产可解析且不出现在冲突列表中。
    let base_only = resolver
        .resolve("shaders/base.slang")
        .expect("解析成功")
        .expect("命中 Base");
    assert_eq!(base_only.winner_mount, MountSourceId(10));
    assert!(base_only.shadowed_mounts.is_empty());

    // 未注册路径返回 Ok(None)。
    assert_eq!(
        resolver.resolve("missing/asset.bin").expect("合法路径"),
        None
    );

    // 冲突列表按 logical_path 字典序输出：audio/legacy.ogg 在 textures/player.png 之前。
    let conflicts = resolver.list_conflicts();
    assert_eq!(
        conflicts,
        vec![
            ResolvedAssetMount {
                logical_path: "audio/legacy.ogg".to_owned(),
                winner_mount: MountSourceId(40),
                winner_priority: 400,
                kind: MountEntryKind::Tombstone,
                shadowed_mounts: vec![MountSourceId(20), MountSourceId(10)],
            },
            ResolvedAssetMount {
                logical_path: "textures/player.png".to_owned(),
                winner_mount: MountSourceId(32),
                winner_priority: 300,
                kind: make_asset(32, 8192),
                shadowed_mounts: vec![MountSourceId(31), MountSourceId(20), MountSourceId(10)],
            },
        ]
    );

    // 禁用 Hotfix 与 Mod B 后，应确定性回落到次高优先级层。
    resolver
        .set_mount_enabled(MountSourceId(40), false)
        .expect("禁用 Hotfix");
    resolver
        .set_mount_enabled(MountSourceId(32), false)
        .expect("禁用 Mod B");

    let audio_after_disable = resolver
        .resolve("audio/legacy.ogg")
        .expect("解析成功")
        .expect("禁用墓碑层后应回落至 DLC");
    assert_eq!(audio_after_disable.winner_mount, MountSourceId(20));
    assert_eq!(audio_after_disable.kind, make_asset(21, 1200));
    assert_eq!(audio_after_disable.shadowed_mounts, vec![MountSourceId(10)]);

    let player_after_disable = resolver
        .resolve("textures/player.png")
        .expect("解析成功")
        .expect("禁用 Mod B 后应回落至 Mod A");
    assert_eq!(player_after_disable.winner_mount, MountSourceId(31));
    assert_eq!(
        player_after_disable.shadowed_mounts,
        vec![MountSourceId(20), MountSourceId(10)]
    );
}

#[test]
fn state_hash_is_order_independent_and_domain_separated() {
    assert_eq!(
        ASSET_MOUNT_OVERRIDE_RESOLVER_STATE_HASH_DOMAIN,
        b"unbound.assets.asset_mount_override_resolver.v1"
    );

    let config = MountResolverConfig {
        max_mounts: 8,
        max_entries_per_mount: 8,
    };

    let mut a = AssetMountOverrideResolver::new(config.clone()).expect("创建 A");
    a.upsert_mount(MountSourceSpec {
        mount_id: MountSourceId(1),
        priority: 100,
        enabled: true,
    })
    .expect("A mount 1");
    a.upsert_mount(MountSourceSpec {
        mount_id: MountSourceId(2),
        priority: 200,
        enabled: true,
    })
    .expect("A mount 2");
    a.register_entry(MountSourceId(1), "meshes/hero.glb", make_asset(5, 100))
        .expect("A entry 1");
    a.register_entry(
        MountSourceId(2),
        "meshes/hero.glb",
        MountEntryKind::Tombstone,
    )
    .expect("A entry 2");
    a.register_entry(MountSourceId(2), "configs/game.ron", make_asset(6, 200))
        .expect("A entry 3");

    let mut b = AssetMountOverrideResolver::new(config).expect("创建 B");
    b.upsert_mount(MountSourceSpec {
        mount_id: MountSourceId(2),
        priority: 200,
        enabled: true,
    })
    .expect("B mount 2");
    b.upsert_mount(MountSourceSpec {
        mount_id: MountSourceId(1),
        priority: 100,
        enabled: true,
    })
    .expect("B mount 1");
    b.register_entry(MountSourceId(2), "configs/game.ron", make_asset(6, 200))
        .expect("B entry 3");
    b.register_entry(
        MountSourceId(2),
        "MESHES/HERO.GLB",
        MountEntryKind::Tombstone,
    )
    .expect("B entry 2");
    b.register_entry(MountSourceId(1), "meshes/hero.glb", make_asset(5, 100))
        .expect("B entry 1");

    assert_eq!(a.state_hash(), b.state_hash());

    // 修改任意状态（如优先级或启用标志）必须改变 state_hash。
    b.set_mount_enabled(MountSourceId(2), false)
        .expect("禁用 mount 2");
    assert_ne!(a.state_hash(), b.state_hash());

    // 恢复启用状态后 state_hash 必须精确复原。
    b.set_mount_enabled(MountSourceId(2), true)
        .expect("重新启用 mount 2");
    assert_eq!(a.state_hash(), b.state_hash());
}

#[test]
fn capacity_guards_and_upsert_preserves_existing_entries() {
    let mut resolver = AssetMountOverrideResolver::new(MountResolverConfig {
        max_mounts: 2,
        max_entries_per_mount: 2,
    })
    .expect("有效配置");

    resolver
        .upsert_mount(MountSourceSpec {
            mount_id: MountSourceId(1),
            priority: 100,
            enabled: true,
        })
        .expect("mount 1");
    resolver
        .upsert_mount(MountSourceSpec {
            mount_id: MountSourceId(2),
            priority: 150,
            enabled: true,
        })
        .expect("mount 2");

    assert_eq!(
        resolver.upsert_mount(MountSourceSpec {
            mount_id: MountSourceId(3),
            priority: 200,
            enabled: true,
        }),
        Err(MountOverrideError::CapacityExceeded)
    );

    resolver
        .register_entry(MountSourceId(1), "data/a.bin", make_asset(1, 10))
        .expect("entry a");
    resolver
        .register_entry(MountSourceId(1), "data/b.bin", make_asset(2, 20))
        .expect("entry b");
    assert_eq!(
        resolver.register_entry(MountSourceId(1), "data/c.bin", make_asset(3, 30)),
        Err(MountOverrideError::CapacityExceeded)
    );

    // 通过 upsert_mount 提升已有挂载源优先级，不应触发容量错误且应保留原条目。
    resolver
        .upsert_mount(MountSourceSpec {
            mount_id: MountSourceId(1),
            priority: 500,
            enabled: true,
        })
        .expect("更新 mount 1 优先级");
    resolver
        .register_entry(MountSourceId(2), "data/a.bin", make_asset(9, 99))
        .expect("mount 2 注册同名路径");

    let resolved = resolver
        .resolve("data/a.bin")
        .expect("解析成功")
        .expect("命中");
    assert_eq!(resolved.winner_mount, MountSourceId(1));
    assert_eq!(resolved.winner_priority, 500);
    assert_eq!(resolved.kind, make_asset(1, 10));
    assert_eq!(resolved.shadowed_mounts, vec![MountSourceId(2)]);
}

#[test]
fn pie_participant_contract_and_zero_residue_rollback() {
    let mut resolver = AssetMountOverrideResolver::new(MountResolverConfig {
        max_mounts: 4,
        max_entries_per_mount: 8,
    })
    .expect("有效配置");
    assert_eq!(
        resolver.participant_name(),
        "assets.asset_mount_override_resolver"
    );

    let initial_hash = PieParticipant::state_hash(&resolver);

    resolver
        .upsert_mount(MountSourceSpec {
            mount_id: MountSourceId(1),
            priority: 100,
            enabled: true,
        })
        .expect("编辑器基线挂载源");
    resolver
        .register_entry(MountSourceId(1), "levels/arena.ron", make_asset(42, 4096))
        .expect("编辑器基线资产");
    let baseline_hash = PieParticipant::state_hash(&resolver);
    assert_ne!(baseline_hash, initial_hash);

    // 进入 PIE 前捕获快照，随后在 PIE 会话中注入热修覆写。
    resolver.capture_pie_snapshot();
    resolver
        .upsert_mount(MountSourceSpec {
            mount_id: MountSourceId(9),
            priority: 900,
            enabled: true,
        })
        .expect("PIE 临时热修源");
    resolver
        .register_entry(
            MountSourceId(9),
            "levels/arena.ron",
            MountEntryKind::Tombstone,
        )
        .expect("PIE 临时墓碑");
    assert_ne!(PieParticipant::state_hash(&resolver), baseline_hash);

    // 显式 PIE 重置应彻底回到初始空态且保留配置。
    resolver.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&resolver), initial_hash);
    assert_eq!(resolver.mount_count(), 0);
    assert_eq!(resolver.config().max_mounts, 4);
    assert_eq!(resolver.config().max_entries_per_mount, 8);

    // 恢复 PIE 快照应精确回滚至进入 PIE 前的基线状态。
    resolver.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&resolver), baseline_hash);
    let restored = resolver
        .resolve("levels/arena.ron")
        .expect("解析成功")
        .expect("应恢复基线资产");
    assert_eq!(restored.winner_mount, MountSourceId(1));
    assert_eq!(restored.kind, make_asset(42, 4096));
    assert!(restored.shadowed_mounts.is_empty());
}
