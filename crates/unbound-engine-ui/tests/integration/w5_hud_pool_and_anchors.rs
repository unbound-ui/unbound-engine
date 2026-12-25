//! Wave-5 高频 HUD 对象池（500 浮标）、防裁切浮动锚点定位、极端输入清洗、双跑逐比特确定性与多轮 PIE 复位集成压测。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_app::{AppKey, FocusId, ScopeId};
use unbound_engine_core::Vec2;
use unbound_engine_ui::{
    CanvasScaler, FloatingAnchorItem, FloatingAnchorLayoutConfig, FloatingHudPool,
    FloatingHudSpawnDesc, FloatingPlacement, FloatingRect, HudAnimClockKind, HudFastPath,
    HudTimeDelta, REFERENCE_RESOLUTION, SafeAreaInsets, ScalePolicy, ScreenDescriptor, ScreenId,
    ScreenLayoutMetrics, SwallowKey, TooltipAnchorRequest, UiInputMode, UiRuntime,
    floating_anchor_layout_hash, resolve_floating_anchors_batch, resolve_tooltip_anchor,
};

const POOL_CAPACITY: usize = 500;

fn canonical_f32_bits(v: f32) -> u32 {
    assert!(v.is_finite(), "expected finite f32 output");
    if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

fn safe_bounds_rect(metrics: &ScreenLayoutMetrics, margin: Vec2) -> FloatingRect {
    let x = metrics.safe_area_rect[0] + margin.x;
    let y = metrics.safe_area_rect[1] + margin.y;
    let w = (metrics.safe_area_rect[2] - margin.x * 2.0).max(0.0);
    let h = (metrics.safe_area_rect[3] - margin.y * 2.0).max(0.0);
    FloatingRect::new(x, y, w, h)
}

#[test]
fn hud_pool_500_dynamic_items_high_frequency_recycle_zero_residual_and_deterministic_ids() {
    let mut pool = FloatingHudPool::with_capacity(POOL_CAPACITY);
    let mut fast_path = HudFastPath::with_floating_capacity(POOL_CAPACITY);

    assert_eq!(pool.capacity(), POOL_CAPACITY);
    assert!(pool.is_empty());
    assert_eq!(fast_path.floating_capacity(), POOL_CAPACITY);

    // 第一波：填满 500 个动态 HUD 浮标与飘字，校验 ID 严格单调递增且槽位 0..500 一一映射。
    for i in 0..POOL_CAPACITY {
        let clock = if i % 5 == 0 {
            HudAnimClockKind::Unscaled
        } else {
            HudAnimClockKind::Scaled
        };
        let lifetime = 0.25 + (i % 10) as f32 * 0.05;
        let id = pool
            .spawn(FloatingHudSpawnDesc {
                tag: (i % 16) as u32,
                value: -(i as f32 + 1.0),
                label: if i % 2 == 0 { "CRIT_999" } else { "HEAL_42" },
                origin: Vec2::new((i % 25) as f32 * 64.0, (i / 25) as f32 * 40.0),
                velocity: Vec2::new(0.0, -32.0),
                lifetime_secs: lifetime,
                clock,
            })
            .expect("pool slot available");
        assert_eq!(id, (i as u64) + 1);
        assert_eq!(pool.slot_index_of(id), Some(i));

        let text_id = fast_path.spawn_floating_text(
            format!("DMG_{i}"),
            Vec2::new((i % 25) as f32 * 64.0, (i / 25) as f32 * 40.0),
            Vec2::new(0.0, -24.0),
            lifetime,
            clock,
        );
        assert_eq!(text_id, (i as u64) + 1);
    }

    assert!(pool.is_full());
    assert_eq!(pool.active_count(), POOL_CAPACITY);
    assert_eq!(fast_path.active_floating_text_count(), POOL_CAPACITY);

    // 主动回收指定槽位并立刻重新分配，验证槽位索引确定性复用且零旧标签/旧数值残留。
    assert!(pool.despawn(1));
    assert!(pool.despawn(250));
    assert!(!pool.despawn(250));
    assert!(pool.get(1).is_none());
    assert!(pool.slot_index_of(1).is_none());
    assert_eq!(pool.active_count(), POOL_CAPACITY - 2);

    let reused_a = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 99,
            value: 7.5,
            label: "OK",
            origin: Vec2::new(12.0, 34.0),
            velocity: Vec2::ZERO,
            lifetime_secs: 1.0,
            clock: HudAnimClockKind::Unscaled,
        })
        .expect("reused slot 0");
    let reused_b = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 100,
            value: 8.5,
            label: "B",
            origin: Vec2::new(56.0, 78.0),
            velocity: Vec2::ZERO,
            lifetime_secs: 1.0,
            clock: HudAnimClockKind::Unscaled,
        })
        .expect("reused slot 249");

    assert_eq!(reused_a, 501);
    assert_eq!(reused_b, 502);
    assert_eq!(pool.slot_index_of(reused_a), Some(0));
    assert_eq!(pool.slot_index_of(reused_b), Some(249));
    let item_a = pool.get(reused_a).expect("reused item a");
    assert_eq!(item_a.tag, 99);
    assert_eq!(item_a.value, 7.5);
    assert_eq!(item_a.label(), "OK");
    assert_eq!(item_a.elapsed_secs, 0.0);
    assert_eq!(item_a.transform.opacity, 1.0);

    // 12 轮高频回收与溢出复用压测：覆盖暂停态（仅 Unscaled 推进）与运行态交替推进。
    let mut expected_next_id = 503u64;
    let mut sorted_buf = Vec::new();
    for wave in 0..12u32 {
        let delta = if wave % 3 == 0 {
            HudTimeDelta::paused(0.18)
        } else {
            HudTimeDelta::new(0.18, 0.18)
        };
        let remaining_after_tick = pool.tick_delta(delta);
        assert!(remaining_after_tick <= POOL_CAPACITY);
        let _ = fast_path.step(delta);

        // 每轮补充 250 个新浮标（含满池淘汰复用），累计超过 3000 次回收复用。
        for j in 0..250u32 {
            let id = pool
                .spawn(FloatingHudSpawnDesc {
                    tag: wave * 100 + (j % 10),
                    value: (wave as f32) * 10.0 + j as f32,
                    label: if j % 3 == 0 { "W5_HIT" } else { "W5_BUFF" },
                    origin: Vec2::new(
                        100.0 + (j % 20) as f32 * 40.0,
                        120.0 + (j / 20) as f32 * 30.0,
                    ),
                    velocity: Vec2::new(4.0, -28.0),
                    lifetime_secs: 0.2 + (j % 6) as f32 * 0.08,
                    clock: if j % 4 == 0 {
                        HudAnimClockKind::Unscaled
                    } else {
                        HudAnimClockKind::Scaled
                    },
                })
                .expect("high-frequency respawn");
            assert_eq!(id, expected_next_id);
            expected_next_id += 1;

            let _ = fast_path.spawn_floating_text(
                format!("W{wave}_{j}"),
                Vec2::new(100.0, 200.0),
                Vec2::new(0.0, -20.0),
                0.3,
                HudAnimClockKind::Scaled,
            );
        }

        assert_eq!(pool.active_count(), POOL_CAPACITY);
        assert_eq!(fast_path.active_floating_text_count(), POOL_CAPACITY);

        pool.active_items_sorted_by_id(&mut sorted_buf);
        assert_eq!(sorted_buf.len(), POOL_CAPACITY);
        assert!(sorted_buf.windows(2).all(|w| w[0].id < w[1].id));
        for item in &sorted_buf {
            assert!(item.active);
            assert!(item.elapsed_secs <= item.lifetime_secs);
            assert!(item.transform.translation.is_finite());
            assert!(item.transform.opacity >= 0.0 && item.transform.opacity <= 1.0);
        }
    }

    // 推进足够长时间让所有 500 个活跃项自然过期，确认彻底归零且无残留。
    let leftover = pool.tick_delta(HudTimeDelta::new(10.0, 10.0));
    assert_eq!(leftover, 0);
    assert!(pool.is_empty());
    assert_eq!(pool.active_items().count(), 0);

    let _ = fast_path.step(HudTimeDelta::new(10.0, 10.0));
    assert_eq!(fast_path.active_floating_text_count(), 0);

    // 重置后 ID 与槽位严格从 1 和 0 重新确定性分配。
    pool.reset_for_pie();
    let fresh_id = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 1,
            value: 1.0,
            label: "FRESH",
            origin: Vec2::ZERO,
            velocity: Vec2::ZERO,
            lifetime_secs: 1.0,
            clock: HudAnimClockKind::Scaled,
        })
        .expect("fresh slot after reset");
    assert_eq!(fresh_id, 1);
    assert_eq!(pool.slot_index_of(fresh_id), Some(0));
}

#[test]
fn tooltip_and_floating_anchor_four_corners_and_safe_area_auto_flip_and_clamp() {
    let safe = SafeAreaInsets::new(64.0, 40.0, 64.0, 40.0);
    let margin = Vec2::new(12.0, 12.0);
    let panel = Vec2::new(220.0, 96.0);
    let gap = 10.0;

    let viewports = [
        (ScalePolicy::Expand, Vec2::new(1920.0, 1080.0)),
        (ScalePolicy::Expand, Vec2::new(2560.0, 1080.0)),
        (ScalePolicy::Integer, Vec2::new(2560.0, 1440.0)),
    ];

    for (policy, vp) in viewports {
        let scaler = CanvasScaler::new(REFERENCE_RESOLUTION, policy, safe);
        let metrics = scaler.resolve(vp);
        let bounds = safe_bounds_rect(&metrics, margin);
        let center = bounds.center();

        // 1. 屏幕中心充裕空间：四个首选方向均不翻转、不 clamp。
        for preferred in [
            FloatingPlacement::Bottom,
            FloatingPlacement::Top,
            FloatingPlacement::Right,
            FloatingPlacement::Left,
        ] {
            let res = resolve_tooltip_anchor(
                TooltipAnchorRequest::at_point(center, panel, preferred)
                    .with_gap(gap)
                    .with_safe_margin(margin),
                &metrics,
            );
            assert_eq!(res.placement, preferred);
            assert!(!res.flipped);
            assert!(!res.clamped);
            assert!(res.rect.is_contained_in(bounds, 1e-3));
        }

        // 2. 四条安全区边缘：首选外侧方向必须自动翻转至对向，且完全防裁切。
        let bottom_edge = resolve_tooltip_anchor(
            TooltipAnchorRequest::at_point(
                Vec2::new(center.x, bounds.max().y - 8.0),
                panel,
                FloatingPlacement::Bottom,
            )
            .with_gap(gap)
            .with_safe_margin(margin),
            &metrics,
        );
        assert_eq!(bottom_edge.placement, FloatingPlacement::Top);
        assert!(bottom_edge.flipped);
        assert!(bottom_edge.rect.is_contained_in(bounds, 1e-3));

        let top_edge = resolve_tooltip_anchor(
            TooltipAnchorRequest::at_point(
                Vec2::new(center.x, bounds.y + 8.0),
                panel,
                FloatingPlacement::Top,
            )
            .with_gap(gap)
            .with_safe_margin(margin),
            &metrics,
        );
        assert_eq!(top_edge.placement, FloatingPlacement::Bottom);
        assert!(top_edge.flipped);
        assert!(top_edge.rect.is_contained_in(bounds, 1e-3));

        let right_edge = resolve_tooltip_anchor(
            TooltipAnchorRequest::at_point(
                Vec2::new(bounds.max().x - 8.0, center.y),
                panel,
                FloatingPlacement::Right,
            )
            .with_gap(gap)
            .with_safe_margin(margin),
            &metrics,
        );
        assert_eq!(right_edge.placement, FloatingPlacement::Left);
        assert!(right_edge.flipped);
        assert!(right_edge.rect.is_contained_in(bounds, 1e-3));

        let left_edge = resolve_tooltip_anchor(
            TooltipAnchorRequest::at_point(
                Vec2::new(bounds.x + 8.0, center.y),
                panel,
                FloatingPlacement::Left,
            )
            .with_gap(gap)
            .with_safe_margin(margin),
            &metrics,
        );
        assert_eq!(left_edge.placement, FloatingPlacement::Right);
        assert!(left_edge.flipped);
        assert!(left_edge.rect.is_contained_in(bounds, 1e-3));

        // 3. 四个极限角落：自动翻转 + 交叉轴安全区 clamp，绝不越界裁切。
        let corners = [
            (
                Vec2::new(bounds.x + 4.0, bounds.y + 4.0),
                FloatingPlacement::Top,
                FloatingPlacement::Bottom,
            ),
            (
                Vec2::new(bounds.max().x - 4.0, bounds.y + 4.0),
                FloatingPlacement::Right,
                FloatingPlacement::Left,
            ),
            (
                Vec2::new(bounds.x + 4.0, bounds.max().y - 4.0),
                FloatingPlacement::Left,
                FloatingPlacement::Right,
            ),
            (
                Vec2::new(bounds.max().x - 4.0, bounds.max().y - 4.0),
                FloatingPlacement::Bottom,
                FloatingPlacement::Top,
            ),
        ];
        for (corner, preferred, expected_flip) in corners {
            let res = resolve_tooltip_anchor(
                TooltipAnchorRequest::around_rect(
                    FloatingRect::new(corner.x, corner.y, 16.0, 16.0),
                    panel,
                    preferred,
                )
                .with_gap(gap)
                .with_safe_margin(margin),
                &metrics,
            );
            assert_eq!(res.placement, expected_flip);
            assert!(res.flipped);
            assert!(res.clamped);
            assert!(res.rect.is_contained_in(bounds, 1e-3));
        }
    }

    // 4. 多 HUD 浮标重叠避让与稳定 ID 排序验证。
    let mut ui = UiRuntime::new();
    ui.scaler = CanvasScaler::new(REFERENCE_RESOLUTION, ScalePolicy::Expand, safe);
    let metrics = ui.set_viewport(REFERENCE_RESOLUTION);
    let bounds = safe_bounds_rect(&metrics, margin);
    let cluster_origin = bounds.center();

    // 6 个完全重合锚点的浮标（刻意乱序输入，含高优先级主目标）。
    let items = [
        FloatingAnchorItem::new(
            40,
            cluster_origin,
            Vec2::new(120.0, 32.0),
            FloatingPlacement::Top,
        )
        .with_gap(6.0)
        .with_priority(0),
        FloatingAnchorItem::new(
            10,
            cluster_origin,
            Vec2::new(120.0, 32.0),
            FloatingPlacement::Top,
        )
        .with_gap(6.0)
        .with_priority(10),
        FloatingAnchorItem::new(
            30,
            cluster_origin,
            Vec2::new(120.0, 32.0),
            FloatingPlacement::Top,
        )
        .with_gap(6.0)
        .with_priority(0),
        FloatingAnchorItem::new(
            20,
            cluster_origin,
            Vec2::new(120.0, 32.0),
            FloatingPlacement::Top,
        )
        .with_gap(6.0)
        .with_priority(5),
        FloatingAnchorItem::new(
            60,
            cluster_origin,
            Vec2::new(120.0, 32.0),
            FloatingPlacement::Top,
        )
        .with_gap(6.0)
        .with_priority(0),
        FloatingAnchorItem::new(
            50,
            cluster_origin,
            Vec2::new(120.0, 32.0),
            FloatingPlacement::Top,
        )
        .with_gap(6.0)
        .with_priority(0),
    ];

    let config = FloatingAnchorLayoutConfig {
        safe_margin: margin,
        min_spacing: 6.0,
        max_avoidance_steps: 16,
        avoid_overlaps: true,
    };
    let mut resolved = Vec::new();
    ui.resolve_floating_anchors(&items, config, &mut resolved);

    assert_eq!(
        resolved.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![10, 20, 30, 40, 50, 60]
    );
    // 最高优先级（id=10）保持原位，其余均发生避让且两两零重叠、全部落于安全区内。
    assert!(!resolved[0].displaced);
    assert!(resolved[1..].iter().all(|r| r.displaced));
    for i in 0..resolved.len() {
        assert!(resolved[i].rect.is_contained_in(bounds, 1e-3));
        for j in (i + 1)..resolved.len() {
            assert!(
                !resolved[i]
                    .rect
                    .intersects_with_gap(resolved[j].rect, config.min_spacing),
                "floating HUD badges {} and {} must not overlap",
                resolved[i].id,
                resolved[j].id
            );
        }
    }
}

#[test]
fn extreme_aspect_ratios_and_non_finite_inputs_zero_panic_sanitization() {
    let extreme_viewports = [
        Vec2::new(5120.0, 1440.0), // 32:9 超宽带鱼屏
        Vec2::new(1080.0, 2520.0), // 9:21 竖屏
        Vec2::new(4096.0, 16.0),
        Vec2::new(16.0, 4096.0),
        Vec2::new(1.0, 1.0),
        Vec2::ZERO,
        Vec2::new(-1920.0, -1080.0),
        Vec2::new(f32::NAN, f32::INFINITY),
        Vec2::new(f32::NEG_INFINITY, f32::MAX),
    ];

    let bad_requests = [
        TooltipAnchorRequest::at_point(
            Vec2::new(f32::NAN, f32::INFINITY),
            Vec2::new(f32::NEG_INFINITY, -20.0),
            FloatingPlacement::Bottom,
        )
        .with_gap(f32::NAN)
        .with_safe_margin(Vec2::new(f32::INFINITY, -5.0))
        .with_cross_axis_align(f32::NAN),
        TooltipAnchorRequest::around_rect(
            FloatingRect::new(f32::MAX, f32::NEG_INFINITY, f32::NAN, f32::INFINITY),
            Vec2::new(99999.0, 99999.0),
            FloatingPlacement::Right,
        )
        .with_gap(f32::INFINITY)
        .with_safe_margin(Vec2::new(10000.0, 10000.0))
        .with_cross_axis_align(99.0),
    ];

    for policy in [ScalePolicy::Expand, ScalePolicy::Integer] {
        let scaler = CanvasScaler::new(
            REFERENCE_RESOLUTION,
            policy,
            SafeAreaInsets::new(f32::NAN, 32.0, -16.0, f32::INFINITY),
        );
        for &vp in &extreme_viewports {
            let metrics = scaler.resolve(vp);
            for &req in &bad_requests {
                let layout = resolve_tooltip_anchor(req, &metrics);
                assert!(layout.rect.is_finite());
                assert!(layout.rect.width >= 0.0 && layout.rect.height >= 0.0);
            }
        }
    }

    // 手动注入污染后的退化 ScreenLayoutMetrics 与批量非有限浮标项，确保零 panic 与严格有限输出。
    let corrupted = ScreenLayoutMetrics {
        physical_viewport: Vec2::new(f32::NAN, 0.0),
        reference_resolution: Vec2::ZERO,
        scale_factor: f32::NAN,
        logical_canvas_size: Vec2::new(f32::INFINITY, f32::NEG_INFINITY),
        canvas_offset_px: Vec2::new(f32::NAN, f32::NAN),
        safe_area_rect: [f32::NAN, f32::INFINITY, -100.0, f32::MAX],
    };

    let bad_items = [
        FloatingAnchorItem::new(
            3,
            Vec2::new(f32::NAN, f32::INFINITY),
            Vec2::new(120.0, 40.0),
            FloatingPlacement::Top,
        )
        .with_gap(f32::NAN),
        FloatingAnchorItem::new(
            1,
            Vec2::new(f32::NEG_INFINITY, 1.0e35),
            Vec2::new(f32::INFINITY, -10.0),
            FloatingPlacement::Left,
        )
        .with_gap(-5.0),
        FloatingAnchorItem::new(
            2,
            Vec2::new(100.0, 200.0),
            Vec2::new(80.0, 24.0),
            FloatingPlacement::Bottom,
        ),
    ];

    let mut out = Vec::new();
    resolve_floating_anchors_batch(
        &bad_items,
        &corrupted,
        FloatingAnchorLayoutConfig {
            safe_margin: Vec2::new(f32::NAN, f32::INFINITY),
            min_spacing: f32::NAN,
            max_avoidance_steps: 8,
            avoid_overlaps: true,
        },
        &mut out,
    );
    assert_eq!(out.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 2, 3]);
    for entry in &out {
        assert!(entry.rect.is_finite());
    }
    let _ = floating_anchor_layout_hash(&out);

    // FloatingHudPool 接收 NaN/±Inf 坐标、速度、生命周期与 dt 时零 panic 且保持有限状态。
    let mut pool = FloatingHudPool::with_capacity(4);
    let id = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 1,
            value: f32::NAN,
            label: "SANITIZE_TEST",
            origin: Vec2::new(f32::NAN, f32::INFINITY),
            velocity: Vec2::new(f32::NEG_INFINITY, f32::NAN),
            lifetime_secs: f32::NAN,
            clock: HudAnimClockKind::Scaled,
        })
        .expect("spawn sanitized item");
    assert_eq!(pool.tick(f32::NAN), 1);
    assert_eq!(pool.tick(f32::INFINITY), 1);
    assert_eq!(pool.tick(-1.0), 1);
    let item = pool.get(id).expect("sanitized item active");
    assert!(item.value.is_finite());
    assert!(item.transform.translation.is_finite());
    assert!(item.velocity.is_finite());
    assert!(item.lifetime_secs.is_finite() && item.lifetime_secs > 0.0);
}

#[test]
fn hud_pool_and_floating_anchor_layout_dual_run_bit_exact() {
    let scaler = CanvasScaler::new(
        REFERENCE_RESOLUTION,
        ScalePolicy::Expand,
        SafeAreaInsets::new(48.0, 32.0, 48.0, 32.0),
    );
    let metrics = scaler.resolve_with_hidpi(Vec2::new(1920.0, 1080.0), 1.25);

    let run_pipeline = |reverse_anchor_input: bool| -> (u64, u64, Vec<u32>) {
        let mut pool = FloatingHudPool::with_capacity(POOL_CAPACITY);
        for i in 0..POOL_CAPACITY {
            let _ = pool.spawn(FloatingHudSpawnDesc {
                tag: (i % 12) as u32,
                value: (i as f32) * 0.75,
                label: if i % 3 == 0 { "HUD_A" } else { "HUD_B" },
                origin: Vec2::new(
                    80.0 + ((i * 37) % 1760) as f32,
                    60.0 + ((i * 53) % 960) as f32,
                ),
                velocity: Vec2::new(((i % 5) as f32 - 2.0) * 12.0, -20.0),
                lifetime_secs: 0.4 + (i % 7) as f32 * 0.1,
                clock: if i % 2 == 0 {
                    HudAnimClockKind::Scaled
                } else {
                    HudAnimClockKind::Unscaled
                },
            });
        }
        let _ = pool.tick_delta(HudTimeDelta::new(0.25, 0.25));
        for j in 0..120u32 {
            let _ = pool.spawn(FloatingHudSpawnDesc {
                tag: 90 + (j % 4),
                value: -(j as f32),
                label: "RECYCLED",
                origin: Vec2::new(
                    120.0 + ((j * 41) % 1680) as f32,
                    90.0 + ((j * 29) % 900) as f32,
                ),
                velocity: Vec2::new(0.0, -18.0),
                lifetime_secs: 0.9,
                clock: HudAnimClockKind::Scaled,
            });
        }
        let _ = pool.tick_delta(HudTimeDelta::new(0.05, 0.05));

        let mut active = Vec::new();
        pool.active_items_sorted_by_id(&mut active);

        let placements = [
            FloatingPlacement::Bottom,
            FloatingPlacement::Top,
            FloatingPlacement::Right,
            FloatingPlacement::Left,
        ];
        let mut anchor_items: Vec<FloatingAnchorItem> = active
            .iter()
            .enumerate()
            .map(|(idx, item)| {
                FloatingAnchorItem::new(
                    item.id,
                    item.transform.translation,
                    Vec2::new(72.0, 22.0),
                    placements[idx % placements.len()],
                )
                .with_gap(4.0)
                .with_priority((item.tag % 4) as i32)
            })
            .collect();

        if reverse_anchor_input {
            anchor_items.reverse();
        }

        let mut resolved = Vec::new();
        resolve_floating_anchors_batch(
            &anchor_items,
            &metrics,
            FloatingAnchorLayoutConfig {
                safe_margin: Vec2::new(8.0, 8.0),
                min_spacing: 3.0,
                max_avoidance_steps: 6,
                avoid_overlaps: true,
            },
            &mut resolved,
        );

        let mut bits = Vec::with_capacity(resolved.len() * 5);
        for entry in &resolved {
            bits.push(entry.id as u32);
            bits.push(canonical_f32_bits(entry.rect.x));
            bits.push(canonical_f32_bits(entry.rect.y));
            bits.push(canonical_f32_bits(entry.rect.width));
            bits.push(canonical_f32_bits(entry.rect.height));
        }

        (
            pool.state_hash(),
            floating_anchor_layout_hash(&resolved),
            bits,
        )
    };

    let (pool_hash_a, layout_hash_a, bits_a) = run_pipeline(false);
    let (pool_hash_b, layout_hash_b, bits_b) = run_pipeline(false);
    let (pool_hash_rev, layout_hash_rev, bits_rev) = run_pipeline(true);

    assert!(!bits_a.is_empty());
    assert_eq!(pool_hash_a, pool_hash_b);
    assert_eq!(pool_hash_a, pool_hash_rev);
    assert_eq!(layout_hash_a, layout_hash_b);
    assert_eq!(layout_hash_a, layout_hash_rev);
    assert_eq!(bits_a, bits_b);
    assert_eq!(bits_a, bits_rev);
}

#[test]
fn multi_round_pie_reset_hud_pool_and_anchors_zero_residual() {
    let mut ui = UiRuntime::new();
    ui.hud = HudFastPath::with_floating_capacity(POOL_CAPACITY);
    ui.scaler = CanvasScaler::new(
        REFERENCE_RESOLUTION,
        ScalePolicy::Expand,
        SafeAreaInsets::new(48.0, 24.0, 48.0, 24.0),
    );
    let _ = ui.set_viewport(Vec2::new(1920.0, 1080.0));

    let editor_screen = ScreenId::from_name("w5_editor_shell");
    let ed_focus = FocusId::new(5001);
    ui.stack.push(ScreenDescriptor::screen(
        editor_screen,
        ScopeId::from_raw(50),
        false,
        Some(ed_focus),
        vec![ed_focus],
    ));

    let mut pool = FloatingHudPool::with_capacity(POOL_CAPACITY);
    let baseline_item_id = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 7,
            value: 1.0,
            label: "EDITOR_PIN",
            origin: Vec2::new(320.0, 240.0),
            velocity: Vec2::ZERO,
            lifetime_secs: 99.0,
            clock: HudAnimClockKind::Unscaled,
        })
        .expect("baseline editor item");
    assert_eq!(baseline_item_id, 1);

    let baseline_tooltip = ui.resolve_tooltip_anchor(
        TooltipAnchorRequest::at_point(
            Vec2::new(1860.0, 1040.0),
            Vec2::new(200.0, 80.0),
            FloatingPlacement::Bottom,
        )
        .with_gap(8.0)
        .with_safe_margin(Vec2::new(8.0, 8.0)),
    );
    let baseline_ui_hash = ui.state_hash();
    let baseline_pool_hash = pool.state_hash();

    // 连续 5 轮 PIE 进出压测（含第 2、4 轮模拟 panic 异常中止回滚），每轮均打满 500 浮标并求解防裁切锚点。
    for cycle in 0..5u32 {
        let ui_snap = ui.enter_pie();
        let pool_snap = pool.capture_pie_snapshot();
        pool.reset_for_pie();

        assert!(ui.stack.is_empty());
        assert_eq!(ui.stack.active_input_mode(), UiInputMode::Game);
        assert!(pool.is_empty());
        assert_eq!(pool.capacity(), POOL_CAPACITY);

        let pie_outcome = catch_unwind(AssertUnwindSafe(|| {
            let play_modal = FocusId::new(6000 + u64::from(cycle));
            ui.stack.push(ScreenDescriptor::modal(
                ScreenId::from_name("w5_pie_modal"),
                ScopeId::from_raw(60),
                true,
                Some(play_modal),
                vec![play_modal],
            ));
            ui.arbiter
                .swallow_until_released(SwallowKey::from_app_key(AppKey::Escape));
            let _ = ui.set_viewport(Vec2::new(2560.0, 1080.0));

            let mut anchor_items = Vec::with_capacity(POOL_CAPACITY);
            for i in 0..POOL_CAPACITY {
                let id = pool
                    .spawn(FloatingHudSpawnDesc {
                        tag: cycle,
                        value: i as f32,
                        label: "PIE_FLOAT",
                        origin: Vec2::new((i % 25) as f32 * 96.0, (i / 25) as f32 * 48.0),
                        velocity: Vec2::new(0.0, -30.0),
                        lifetime_secs: 0.6,
                        clock: HudAnimClockKind::Scaled,
                    })
                    .expect("pie pool slot");
                assert_eq!(id, (i as u64) + 1);
                anchor_items.push(
                    FloatingAnchorItem::new(
                        id,
                        Vec2::new((i % 25) as f32 * 96.0, (i / 25) as f32 * 48.0),
                        Vec2::new(80.0, 24.0),
                        FloatingPlacement::Bottom,
                    )
                    .with_gap(4.0),
                );
                let _ = ui.hud.spawn_floating_text(
                    format!("P{cycle}_{i}"),
                    Vec2::new(200.0, 200.0),
                    Vec2::new(0.0, -15.0),
                    0.5,
                    HudAnimClockKind::Scaled,
                );
            }

            let _ = pool.tick(0.1);
            let _ = ui.step_animations(0.1, 0.1);

            let mut resolved = Vec::new();
            ui.resolve_floating_anchors(
                &anchor_items,
                FloatingAnchorLayoutConfig {
                    safe_margin: Vec2::new(8.0, 8.0),
                    min_spacing: 4.0,
                    max_avoidance_steps: 4,
                    avoid_overlaps: true,
                },
                &mut resolved,
            );
            assert_eq!(resolved.len(), POOL_CAPACITY);
            assert!(resolved.iter().all(|r| r.rect.is_finite()));

            if cycle == 1 || cycle == 3 {
                panic!("simulated PIE abort in wave-5");
            }
        }));

        if cycle == 1 || cycle == 3 {
            assert!(pie_outcome.is_err());
        } else {
            assert!(pie_outcome.is_ok());
        }

        // 无条件 PIE 回滚：清零瞬态并恢复编辑态快照。
        ui.exit_pie(&ui_snap);
        pool.reset_for_pie();
        pool.restore_pie_snapshot(&pool_snap);

        assert_eq!(ui.state_hash(), baseline_ui_hash);
        assert_eq!(pool.state_hash(), baseline_pool_hash);
        assert_eq!(ui.stack.len(), 1);
        assert_eq!(ui.stack.active_focus(), Some(ed_focus));
        assert_eq!(ui.arbiter.swallowed_count(), 0);
        assert_eq!(ui.hud.active_floating_text_count(), 0);
        assert_eq!(pool.active_count(), 1);
        assert_eq!(pool.capacity(), POOL_CAPACITY);
        assert_eq!(
            pool.get(baseline_item_id).map(|item| item.label()),
            Some("EDITOR_PIN")
        );

        let after_tooltip = ui.resolve_tooltip_anchor(
            TooltipAnchorRequest::at_point(
                Vec2::new(1860.0, 1040.0),
                Vec2::new(200.0, 80.0),
                FloatingPlacement::Bottom,
            )
            .with_gap(8.0)
            .with_safe_margin(Vec2::new(8.0, 8.0)),
        );
        assert_eq!(after_tooltip, baseline_tooltip);
    }

    // 确认多轮 PIE 回滚后 ID 计数器也无漂移，紧接着新分配的 ID 严格为 2。
    let next_editor_id = pool
        .spawn(FloatingHudSpawnDesc {
            tag: 8,
            value: 2.0,
            label: "EDITOR_PIN_2",
            origin: Vec2::new(400.0, 300.0),
            velocity: Vec2::ZERO,
            lifetime_secs: 10.0,
            clock: HudAnimClockKind::Unscaled,
        })
        .expect("next editor item");
    assert_eq!(next_editor_id, 2);
}
