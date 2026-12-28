use std::collections::BTreeSet;

use unbound_engine_ui::{
    BIDI_LRI, BIDI_PDI, DEFAULT_RICH_TEXT_HIGHLIGHT_COLOR, MAX_RICH_TEXT_NESTING_DEPTH,
    RICH_TEXT_ICON_PLACEHOLDER_CHAR, ResolvedTextDirection, RichTextAlignment, RichTextColor,
    RichTextDiagnosticKind, RichTextHitSide, RichTextLayoutConfig, RichTextTagKind, TextDirection,
    layout_rich_text, parse_rich_text, verify_rich_text_layout_determinism,
};

#[test]
fn rich_text_parser_handles_nested_styles_icons_highlights_and_escapes() {
    let markup = "[[HUD]] [b]攻击 [color=#ff4400]暴击[/color][/b] [icon=crit_star width=220] [highlight]连击 x3[/highlight]";
    let parsed = parse_rich_text(markup);
    assert!(
        parsed.is_clean(),
        "expected clean parse, got {:?}",
        parsed.diagnostics
    );
    assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Bold), Some(&1));
    assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Color), Some(&1));
    assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Icon), Some(&1));
    assert_eq!(parsed.tag_counts.get(&RichTextTagKind::Highlight), Some(&1));

    assert!(parsed.plain_text.starts_with("[HUD] "));
    assert!(parsed.plain_text.contains(RICH_TEXT_ICON_PLACEHOLDER_CHAR));
    assert_eq!(parsed.highlights.len(), 1);
    assert_eq!(
        parsed.highlights[0].color,
        DEFAULT_RICH_TEXT_HIGHLIGHT_COLOR
    );

    let icon = parsed.icons.values().next().expect("icon placeholder");
    assert_eq!(icon.icon_id, "crit_star");
    assert_eq!(icon.width_units, Some(220));

    let crit_span = parsed
        .spans
        .iter()
        .find(|s| s.text == "暴击")
        .expect("crit span");
    assert!(crit_span.style.bold);
    assert_eq!(
        crit_span.style.color,
        Some(RichTextColor::rgb(0xFF, 0x44, 0x00))
    );
}

#[test]
fn rich_text_parser_degrades_malformed_unclosed_and_excess_depth_safely() {
    let deep_open = "[b]".repeat(MAX_RICH_TEXT_NESTING_DEPTH + 4);
    let deep_close = "[/b]".repeat(MAX_RICH_TEXT_NESTING_DEPTH + 4);
    let malformed = format!(
        "[/b][b][color=red]交叉[/b][/color][bogus]原样[/bogus][color=#12]坏色[/color][icon=sword width=0][hl=notacolor]高亮[/hl]{deep_open}深层{deep_close}[b]未闭[残缺"
    );

    let parsed = parse_rich_text(&malformed);
    assert!(!parsed.is_clean());
    let kinds: BTreeSet<RichTextDiagnosticKind> =
        parsed.diagnostics.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&RichTextDiagnosticKind::UnmatchedClosingTag));
    assert!(kinds.contains(&RichTextDiagnosticKind::MismatchedClosingTag));
    assert!(kinds.contains(&RichTextDiagnosticKind::UnknownTag));
    assert!(kinds.contains(&RichTextDiagnosticKind::InvalidAttribute));
    assert!(kinds.contains(&RichTextDiagnosticKind::MaxNestingDepthExceeded));
    assert!(kinds.contains(&RichTextDiagnosticKind::UnclosedTag));
    assert!(kinds.contains(&RichTextDiagnosticKind::UnterminatedTagBracket));

    assert!(parsed.plain_text.contains("交叉"));
    assert!(parsed.plain_text.contains("[bogus]原样[/bogus]"));
    assert!(parsed.plain_text.contains("深层"));
    assert!(parsed.plain_text.contains("未闭"));
}

#[test]
fn rich_text_wrapping_enforces_cjk_kinsoku_and_latin_word_and_forced_char_breaks() {
    // 1. CJK 避头点与避尾点
    let cjk_cfg = RichTextLayoutConfig::default()
        .with_locale_tag("zh-CN")
        .with_max_width_units(600)
        .with_cjk_kinsoku(true);
    let layout = layout_rich_text("冒险者，出发！", &cjk_cfg);
    assert!(layout.lines.len() >= 2);
    for line in &layout.lines {
        let first_ch = line.glyphs.first().map(|g| g.ch);
        assert!(
            !matches!(first_ch, Some('，' | '！' | '。' | '、')),
            "line {} illegally starts with {:?}",
            line.line_index,
            first_ch
        );
    }

    // 2. 超宽拉丁单词安全降级为字符级断行，不死循环不 Panic
    let narrow_cfg = RichTextLayoutConfig::default()
        .with_locale_tag("en-US")
        .with_max_width_units(350);
    let forced = layout_rich_text("Supercalifragilistic", &narrow_cfg);
    assert!(forced.lines.len() >= 6);
    for line in &forced.lines {
        assert!(line.width <= 350);
    }

    // 3. 加粗宽度影响断行边界
    let bold_cfg = RichTextLayoutConfig::default()
        .with_locale_tag("en-US")
        .with_max_width_units(400)
        .with_bold_extra_units(20);
    let plain_line = layout_rich_text("abcd", &bold_cfg);
    let bold_line = layout_rich_text("[b]abcd[/b]", &bold_cfg);
    assert_eq!(plain_line.lines.len(), 1);
    assert_eq!(bold_line.lines.len(), 2);
}

#[test]
fn rich_text_mixed_ltr_rtl_bidi_visual_order_and_cursor_hit_mapping() {
    // 场景 A: RTL 段落内嵌 LTR/数字与 BiDi 隔离符
    let rtl_cfg = RichTextLayoutConfig::default()
        .with_locale_tag("ar-SA")
        .with_max_width_units(5000)
        .with_alignment(RichTextAlignment::Start)
        .with_direction_hint(TextDirection::Auto);
    let rtl_markup = format!("مرحبا {BIDI_LRI}Player42{BIDI_PDI} [icon=shield]");
    let rtl_layout = layout_rich_text(&rtl_markup, &rtl_cfg);
    assert_eq!(rtl_layout.base_direction, ResolvedTextDirection::Rtl);
    assert_eq!(rtl_layout.lines.len(), 1);

    let line = &rtl_layout.lines[0];
    // Start 对齐在 RTL 下应靠右对齐
    assert_eq!(line.visual_x + i64::from(line.width), 5000);
    // 视觉上 LTR 隔离片段内应保持 "Player42" 从左到右
    let player_run = line
        .runs
        .iter()
        .find(|r| r.visual_text.contains("Player42"))
        .expect("embedded LTR run should preserve visual order");
    assert_eq!(player_run.direction, ResolvedTextDirection::Ltr);

    // 双向游标与命中一致性：逐字形前导/尾随半侧命中均可精确反查
    for glyph in &line.glyphs {
        if glyph.width == 0 {
            continue;
        }
        let left_probe = glyph.visual_x;
        let right_probe = glyph.visual_x + i64::from(glyph.width) - 1;
        let hit_left = rtl_layout.visual_to_logical_hit(left_probe, glyph.visual_y + 10);
        let hit_right = rtl_layout.visual_to_logical_hit(right_probe, glyph.visual_y + 10);
        assert_eq!(hit_left.logical_index, glyph.logical_index);
        assert_eq!(hit_right.logical_index, glyph.logical_index);
        match glyph.direction {
            ResolvedTextDirection::Ltr => {
                assert_eq!(hit_left.side, RichTextHitSide::Leading);
                assert_eq!(hit_left.caret_index, glyph.logical_index);
                assert_eq!(hit_right.side, RichTextHitSide::Trailing);
                assert_eq!(hit_right.caret_index, glyph.logical_index + 1);
            }
            ResolvedTextDirection::Rtl => {
                assert_eq!(hit_left.side, RichTextHitSide::Trailing);
                assert_eq!(hit_left.caret_index, glyph.logical_index + 1);
                assert_eq!(hit_right.side, RichTextHitSide::Leading);
                assert_eq!(hit_right.caret_index, glyph.logical_index);
            }
        }
    }

    // 越界坐标与越界逻辑索引安全钳制（零 Panic）
    let oob_top_left = rtl_layout.visual_to_logical_hit(-9999, -500);
    assert!(oob_top_left.clamped);
    let oob_bottom_right = rtl_layout.visual_to_logical_hit(99999, 99999);
    assert!(oob_bottom_right.clamped);
    let oob_cursor = rtl_layout.logical_to_visual_cursor(usize::MAX);
    assert_eq!(oob_cursor.logical_index, rtl_layout.parsed.logical_len);

    // 选区矩形覆盖验证
    let sel = rtl_layout.visual_selection_rects(0, rtl_layout.parsed.logical_len);
    assert!(!sel.is_empty());
    let total_sel_w: u32 = sel.iter().map(|r| r.width).sum();
    assert_eq!(total_sel_w, line.width);
}

#[test]
fn rich_text_layout_hash_and_double_run_determinism_are_stable() {
    let cfg = RichTextLayoutConfig::default()
        .with_locale_tag("ja-JP")
        .with_max_width_units(1400)
        .with_alignment(RichTextAlignment::Center);
    let markup =
        "クエスト：[b][color=cyan]星屑の剣[/color][/b] [icon=sword] を手に入れた！\nمرحبا 123";

    let check = verify_rich_text_layout_determinism(markup, &cfg);
    assert!(check.is_deterministic);
    assert_eq!(check.hash_first, check.hash_second);
    assert_eq!(check.diagnostic_count, 0);
    assert!(check.line_count >= 2);

    let layout_a = layout_rich_text(markup, &cfg);
    assert_eq!(layout_a.layout_hash(), check.hash_first);
    assert_eq!(layout_a.layout_hash_hex().len(), 64);

    // 改变配置宽度后域隔离摘要必须发生变化
    let cfg_narrow = cfg.with_max_width_units(800);
    let layout_b = layout_rich_text(markup, &cfg_narrow);
    assert_ne!(layout_a.layout_hash(), layout_b.layout_hash());
}
