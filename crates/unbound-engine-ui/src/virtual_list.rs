use std::ops::Range;

use unbound_engine_core::{DeterministicHasher, TimeMachineError, canonical_f32_bits};

use crate::time_machine::{BinReader, BinWriter};

pub const DEFAULT_VIRTUAL_LIST_ITEM_EXTENT: f32 = 48.0;
pub const DEFAULT_VIRTUAL_LIST_VIEWPORT_EXTENT: f32 = 480.0;
pub const DEFAULT_VIRTUAL_LIST_OVERSCAN: usize = 2;

const VIRTUAL_LIST_SNAPSHOT_MAGIC: [u8; 4] = *b"UVLM";
const VIRTUAL_LIST_SNAPSHOT_VERSION: u16 = 1;
const VIRTUAL_LIST_PARTICIPANT_NAME: &str = "unbound_engine_ui::VirtualListModel";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VirtualListNavDirection {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct VirtualListRange {
    pub start: usize,
    pub end: usize,
    pub visible_start: usize,
    pub visible_end: usize,
}

impl VirtualListRange {
    #[must_use]
    pub const fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    #[must_use]
    pub const fn visible_len(&self) -> usize {
        self.visible_end.saturating_sub(self.visible_start)
    }

    #[must_use]
    pub const fn contains(&self, index: usize) -> bool {
        index >= self.start && index < self.end
    }

    #[must_use]
    pub const fn indices(&self) -> Range<usize> {
        self.start..self.end
    }

    #[must_use]
    pub const fn visible_indices(&self) -> Range<usize> {
        self.visible_start..self.visible_end
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VirtualListConfig {
    pub item_extent: f32,
    pub viewport_extent: f32,
    pub overscan_items: usize,
    pub wrap_around: bool,
}

impl Default for VirtualListConfig {
    fn default() -> Self {
        Self {
            item_extent: DEFAULT_VIRTUAL_LIST_ITEM_EXTENT,
            viewport_extent: DEFAULT_VIRTUAL_LIST_VIEWPORT_EXTENT,
            overscan_items: DEFAULT_VIRTUAL_LIST_OVERSCAN,
            wrap_around: false,
        }
    }
}

impl VirtualListConfig {
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            item_extent: sanitize_positive(self.item_extent, DEFAULT_VIRTUAL_LIST_ITEM_EXTENT),
            viewport_extent: sanitize_non_negative(self.viewport_extent),
            overscan_items: self.overscan_items,
            wrap_around: self.wrap_around,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct VirtualListModel {
    total_items: usize,
    config: VirtualListConfig,
    scroll_offset: f32,
    focused_index: Option<usize>,
    selected_index: Option<usize>,
}

impl Default for VirtualListModel {
    fn default() -> Self {
        Self::with_config(0, VirtualListConfig::default())
    }
}

impl VirtualListModel {
    #[must_use]
    pub fn new(total_items: usize, item_extent: f32, viewport_extent: f32) -> Self {
        Self::with_config(
            total_items,
            VirtualListConfig {
                item_extent,
                viewport_extent,
                overscan_items: DEFAULT_VIRTUAL_LIST_OVERSCAN,
                wrap_around: false,
            },
        )
    }

    #[must_use]
    pub fn with_config(total_items: usize, config: VirtualListConfig) -> Self {
        let clean = config.sanitized();
        let focused_index = if total_items > 0 { Some(0) } else { None };
        Self {
            total_items,
            config: clean,
            scroll_offset: 0.0,
            focused_index,
            selected_index: None,
        }
    }

    #[must_use]
    pub const fn with_overscan(mut self, overscan_items: usize) -> Self {
        self.config.overscan_items = overscan_items;
        self
    }

    #[must_use]
    pub const fn with_wrap_around(mut self, wrap_around: bool) -> Self {
        self.config.wrap_around = wrap_around;
        self
    }

    #[must_use]
    pub const fn total_items(&self) -> usize {
        self.total_items
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_items == 0
    }

    #[must_use]
    pub const fn config(&self) -> VirtualListConfig {
        self.config
    }

    #[must_use]
    pub const fn scroll_offset(&self) -> f32 {
        self.scroll_offset
    }

    #[must_use]
    pub const fn focused_index(&self) -> Option<usize> {
        self.focused_index
    }

    #[must_use]
    pub const fn selected_index(&self) -> Option<usize> {
        self.selected_index
    }

    #[must_use]
    pub fn content_extent(&self) -> f32 {
        let total = (self.total_items as f64) * f64::from(self.config.item_extent);
        if total.is_finite() && total > 0.0 {
            total.min(f64::from(f32::MAX)) as f32
        } else {
            0.0
        }
    }

    #[must_use]
    pub fn max_scroll_offset(&self) -> f32 {
        (self.content_extent() - self.config.viewport_extent).max(0.0)
    }

    #[must_use]
    pub fn items_per_page(&self) -> usize {
        if self.config.viewport_extent <= 0.0 || self.config.item_extent <= 0.0 {
            return 1;
        }
        let raw = (self.config.viewport_extent / self.config.item_extent).floor();
        if raw.is_finite() && raw >= 1.0 {
            raw as usize
        } else {
            1
        }
    }

    pub fn set_total_items(&mut self, total_items: usize) {
        self.total_items = total_items;
        if total_items == 0 {
            self.focused_index = None;
            self.selected_index = None;
            self.scroll_offset = 0.0;
            return;
        }
        let last = total_items - 1;
        self.focused_index = self.focused_index.map(|idx| idx.min(last)).or(Some(0));
        self.selected_index = self.selected_index.map(|idx| idx.min(last));
        self.scroll_offset = self.clamp_scroll(self.scroll_offset);
    }

    pub fn set_viewport_extent(&mut self, viewport_extent: f32) {
        self.config.viewport_extent = sanitize_non_negative(viewport_extent);
        self.scroll_offset = self.clamp_scroll(self.scroll_offset);
    }

    pub fn set_item_extent(&mut self, item_extent: f32) {
        self.config.item_extent = sanitize_positive(item_extent, DEFAULT_VIRTUAL_LIST_ITEM_EXTENT);
        self.scroll_offset = self.clamp_scroll(self.scroll_offset);
    }

    pub fn set_scroll_offset(&mut self, offset: f32) -> f32 {
        self.scroll_offset = self.clamp_scroll(offset);
        self.scroll_offset
    }

    pub fn scroll_by(&mut self, delta: f32) -> f32 {
        if !delta.is_finite() {
            return self.scroll_offset;
        }
        self.set_scroll_offset(self.scroll_offset + delta)
    }

    pub fn set_focus(&mut self, index: usize) -> Option<usize> {
        if self.total_items == 0 {
            self.focused_index = None;
            return None;
        }
        let clamped = index.min(self.total_items - 1);
        self.focused_index = Some(clamped);
        let _ = self.ensure_index_visible(clamped);
        Some(clamped)
    }

    pub fn set_selected(&mut self, index: Option<usize>) -> Option<usize> {
        if self.total_items == 0 {
            self.selected_index = None;
            return None;
        }
        self.selected_index = index.map(|idx| idx.min(self.total_items - 1));
        self.selected_index
    }

    pub fn select_focused(&mut self) -> Option<usize> {
        self.selected_index = self.focused_index;
        self.selected_index
    }

    pub fn move_focus(&mut self, direction: VirtualListNavDirection) -> Option<usize> {
        if self.total_items == 0 {
            self.focused_index = None;
            return None;
        }
        let last = self.total_items - 1;
        let page = self.items_per_page();
        let next = match (self.focused_index, direction) {
            (_, VirtualListNavDirection::Home) => 0,
            (_, VirtualListNavDirection::End) => last,
            (None, VirtualListNavDirection::Up | VirtualListNavDirection::PageUp) => last,
            (None, VirtualListNavDirection::Down | VirtualListNavDirection::PageDown) => 0,
            (Some(cur), VirtualListNavDirection::Up) => {
                if cur == 0 {
                    if self.config.wrap_around { last } else { 0 }
                } else {
                    cur - 1
                }
            }
            (Some(cur), VirtualListNavDirection::Down) => {
                if cur >= last {
                    if self.config.wrap_around { 0 } else { last }
                } else {
                    cur + 1
                }
            }
            (Some(cur), VirtualListNavDirection::PageUp) => cur.saturating_sub(page),
            (Some(cur), VirtualListNavDirection::PageDown) => cur.saturating_add(page).min(last),
        };
        self.focused_index = Some(next);
        let _ = self.ensure_index_visible(next);
        Some(next)
    }

    pub fn ensure_index_visible(&mut self, index: usize) -> f32 {
        if self.total_items == 0 {
            self.scroll_offset = 0.0;
            return 0.0;
        }
        let clamped = index.min(self.total_items - 1);
        let item_top = (clamped as f32) * self.config.item_extent;
        let item_bottom = item_top + self.config.item_extent;
        let view_top = self.scroll_offset;
        let view_bottom = self.scroll_offset + self.config.viewport_extent;

        let target = if item_top < view_top {
            item_top
        } else if item_bottom > view_bottom {
            (item_bottom - self.config.viewport_extent).max(0.0)
        } else {
            self.scroll_offset
        };
        self.scroll_offset = self.clamp_scroll(target);
        self.scroll_offset
    }

    #[must_use]
    pub fn item_offset(&self, index: usize) -> Option<f32> {
        if index >= self.total_items {
            return None;
        }
        Some((index as f32) * self.config.item_extent)
    }

    #[must_use]
    pub fn visible_range(&self) -> VirtualListRange {
        if self.total_items == 0 || self.config.viewport_extent <= 0.0 {
            return VirtualListRange::default();
        }
        let item_h = self.config.item_extent;
        let first_f = (self.scroll_offset / item_h).floor();
        let visible_start = if first_f.is_finite() && first_f > 0.0 {
            (first_f as usize).min(self.total_items)
        } else {
            0
        };
        let bottom = self.scroll_offset + self.config.viewport_extent;
        let end_f = (bottom / item_h).ceil();
        let visible_end = if end_f.is_finite() && end_f > 0.0 {
            (end_f as usize).clamp(visible_start, self.total_items)
        } else {
            visible_start
        };

        let start = visible_start.saturating_sub(self.config.overscan_items);
        let end = visible_end
            .saturating_add(self.config.overscan_items)
            .min(self.total_items);

        VirtualListRange {
            start,
            end,
            visible_start,
            visible_end,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.total_items as u64);
        hasher.write_u64(u64::from(canonical_f32_bits(self.config.item_extent)));
        hasher.write_u64(u64::from(canonical_f32_bits(self.config.viewport_extent)));
        hasher.write_u64(self.config.overscan_items as u64);
        hasher.write_u64(u64::from(self.config.wrap_around));
        hasher.write_u64(u64::from(canonical_f32_bits(self.scroll_offset)));
        write_opt_usize_hash(&mut hasher, self.focused_index);
        write_opt_usize_hash(&mut hasher, self.selected_index);
        hasher.finish()
    }

    #[must_use]
    pub fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinWriter::new();
        writer.write_raw_bytes(&VIRTUAL_LIST_SNAPSHOT_MAGIC);
        writer.write_u16(VIRTUAL_LIST_SNAPSHOT_VERSION);
        writer.write_u16(0);
        writer.write_u64(self.total_items as u64);
        writer.write_f32(self.config.item_extent);
        writer.write_f32(self.config.viewport_extent);
        writer.write_u64(self.config.overscan_items as u64);
        writer.write_bool(self.config.wrap_around);
        writer.write_f32(self.scroll_offset);
        writer.write_opt_u64(self.focused_index.map(|v| v as u64));
        writer.write_opt_u64(self.selected_index.map(|v| v as u64));
        writer.into_bytes()
    }

    pub fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinReader::new(bytes, VIRTUAL_LIST_PARTICIPANT_NAME);
        let magic = reader.read_exact(4)?;
        if magic != VIRTUAL_LIST_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid VirtualListModel snapshot magic"));
        }
        let version = reader.read_u16()?;
        if version != VIRTUAL_LIST_SNAPSHOT_VERSION {
            return Err(reader.err(format!(
                "unsupported VirtualListModel snapshot version: {version}"
            )));
        }
        let _reserved = reader.read_u16()?;
        let total_items =
            usize::try_from(reader.read_u64()?).map_err(|_| reader.err("total_items overflow"))?;
        let item_extent = reader.read_f32()?;
        let viewport_extent = reader.read_f32()?;
        let overscan_items = usize::try_from(reader.read_u64()?)
            .map_err(|_| reader.err("overscan_items overflow"))?;
        let wrap_around = reader.read_bool()?;
        let scroll_offset = reader.read_f32()?;
        let focused_index = reader
            .read_opt_u64()?
            .map(|v| usize::try_from(v).map_err(|_| reader.err("focused_index overflow")))
            .transpose()?;
        let selected_index = reader
            .read_opt_u64()?
            .map(|v| usize::try_from(v).map_err(|_| reader.err("selected_index overflow")))
            .transpose()?;
        reader.finish()?;

        let config = VirtualListConfig {
            item_extent,
            viewport_extent,
            overscan_items,
            wrap_around,
        }
        .sanitized();

        self.total_items = total_items;
        self.config = config;
        self.scroll_offset = self.clamp_scroll(scroll_offset);
        self.focused_index = focused_index.filter(|&idx| idx < total_items);
        self.selected_index = selected_index.filter(|&idx| idx < total_items);
        Ok(())
    }

    fn clamp_scroll(&self, offset: f32) -> f32 {
        let max_scroll = self.max_scroll_offset();
        if !offset.is_finite() || offset <= 0.0 {
            0.0
        } else {
            offset.min(max_scroll)
        }
    }
}

fn sanitize_positive(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        fallback
    }
}

fn sanitize_non_negative(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn write_opt_usize_hash(hasher: &mut DeterministicHasher, value: Option<usize>) {
    match value {
        Some(v) => {
            hasher.write_u64(1);
            hasher.write_u64(v as u64);
        }
        None => hasher.write_u64(0),
    }
}

#[cfg(test)]
mod tests {
    use super::{VirtualListModel, VirtualListNavDirection};

    #[test]
    fn virtual_list_visible_range_scroll_and_focus_boundaries() {
        let mut list = VirtualListModel::new(100, 50.0, 200.0).with_overscan(2);
        assert_eq!(list.items_per_page(), 4);
        assert_eq!(list.max_scroll_offset(), 4800.0);
        assert_eq!(list.focused_index(), Some(0));

        let r0 = list.visible_range();
        assert_eq!(r0.visible_start, 0);
        assert_eq!(r0.visible_end, 4);
        assert_eq!(r0.start, 0);
        assert_eq!(r0.end, 6);

        assert_eq!(list.move_focus(VirtualListNavDirection::Up), Some(0));
        assert_eq!(list.move_focus(VirtualListNavDirection::PageDown), Some(4));
        assert_eq!(list.scroll_offset(), 50.0);

        let r1 = list.visible_range();
        assert_eq!(r1.visible_start, 1);
        assert_eq!(r1.visible_end, 5);
        assert_eq!(r1.start, 0);
        assert_eq!(r1.end, 7);

        assert_eq!(list.move_focus(VirtualListNavDirection::End), Some(99));
        assert_eq!(list.scroll_offset(), 4800.0);
        assert_eq!(list.move_focus(VirtualListNavDirection::Down), Some(99));

        list.set_total_items(5);
        assert_eq!(list.focused_index(), Some(4));
        assert_eq!(list.scroll_offset(), 50.0);

        list.set_total_items(0);
        assert_eq!(list.focused_index(), None);
        assert_eq!(list.scroll_offset(), 0.0);
        assert!(list.visible_range().is_empty());
    }

    #[test]
    fn virtual_list_wrap_around_and_snapshot_roundtrip() {
        let mut list = VirtualListModel::new(10, 40.0, 120.0)
            .with_overscan(1)
            .with_wrap_around(true);
        assert_eq!(list.move_focus(VirtualListNavDirection::Up), Some(9));
        assert_eq!(list.select_focused(), Some(9));
        let blob = list.encode_snapshot_blob();
        let hash = list.state_hash();

        let mut restored = VirtualListModel::default();
        restored
            .decode_snapshot_blob(&blob)
            .expect("decode virtual list");
        assert_eq!(restored, list);
        assert_eq!(restored.state_hash(), hash);
    }
}
