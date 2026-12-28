//! Deterministic accessibility semantic tree, screen reader announcement queue,
//! and assistive visual/interaction preferences governor for `unbound-engine-ui`.
//!
//! All data structures use ordered collections (`BTreeMap` / `BTreeSet`), explicit
//! floating-point sanitization, logical ticks (no wall-clock or RNG), and
//! domain-separated BLAKE3 hashing so identical semantic states produce bit-exact
//! hashes regardless of insertion order or replay iteration.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, canonical_f32_bits, hash_to_hex};

/// Domain separator for accessibility tree state hashing.
pub const A11Y_TREE_HASH_DOMAIN: &[u8] = b"unbound-engine-ui/accessibility-tree/v1";
/// Domain separator for announcement queue state hashing.
pub const A11Y_ANNOUNCEMENT_HASH_DOMAIN: &[u8] = b"unbound-engine-ui/a11y-announcements/v1";
/// Domain separator for accessibility preferences state hashing.
pub const A11Y_PREFERENCES_HASH_DOMAIN: &[u8] = b"unbound-engine-ui/a11y-preferences/v1";
/// Domain separator for combined accessibility runtime state hashing.
pub const A11Y_RUNTIME_HASH_DOMAIN: &[u8] = b"unbound-engine-ui/a11y-runtime/v1";

/// Minimum allowed text scaling factor.
pub const DEFAULT_TEXT_SCALE_MIN: f32 = 0.75;
/// Maximum allowed text scaling factor.
pub const DEFAULT_TEXT_SCALE_MAX: f32 = 2.5;
/// Default minimum interactive hit target edge length in logical pixels (WCAG / Apple HIG).
pub const DEFAULT_MIN_HIT_TARGET_PX: f32 = 44.0;
/// Minimum configurable hit target threshold in logical pixels.
pub const MIN_HIT_TARGET_THRESHOLD_PX: f32 = 24.0;
/// Maximum configurable hit target threshold in logical pixels.
pub const MAX_HIT_TARGET_THRESHOLD_PX: f32 = 96.0;
/// Default long-press confirmation threshold in milliseconds.
pub const DEFAULT_LONG_PRESS_CONFIRM_MS: u32 = 500;
/// Minimum long-press confirmation threshold in milliseconds.
pub const MIN_LONG_PRESS_CONFIRM_MS: u32 = 150;
/// Maximum long-press confirmation threshold in milliseconds.
pub const MAX_LONG_PRESS_CONFIRM_MS: u32 = 3000;
/// Default maximum pending entries in the screen reader announcement queue.
pub const DEFAULT_ANNOUNCEMENT_QUEUE_CAPACITY: usize = 32;
/// Default deduplication/throttle window in logical ticks.
pub const DEFAULT_ANNOUNCEMENT_DEDUP_WINDOW_TICKS: u64 = 12;
/// Default maximum retained audit records in the announcement queue.
pub const DEFAULT_ANNOUNCEMENT_AUDIT_CAPACITY: usize = 128;

#[inline]
fn sanitize_f32(value: f32, fallback: f32) -> f32 {
    if !value.is_finite() {
        fallback
    } else if value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_clamped_f32(value: f32, min: f32, max: f32, fallback: f32) -> f32 {
    let v = sanitize_f32(value, fallback);
    let clamped = v.clamp(min, max);
    if clamped == 0.0 { 0.0 } else { clamped }
}

/// Stable identifier for a node in the accessibility semantic tree.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct A11yNodeId(pub u64);

impl A11yNodeId {
    /// Well-known root identifier.
    pub const ROOT: Self = Self(0);

    /// Creates a new accessibility node identifier.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric identifier.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` if this identifier is [`Self::ROOT`].
    #[inline]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for A11yNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a11y#{}", self.0)
    }
}

/// Canonical logical-pixel bounding rectangle for an accessibility node.
#[derive(Copy, Clone, Debug, Default)]
pub struct A11yBounds {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl A11yBounds {
    /// Creates sanitized bounds (non-finite values become `0.0`, dimensions clamp `>= 0.0`).
    #[inline]
    pub fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x: sanitize_f32(x, 0.0),
            y: sanitize_f32(y, 0.0),
            width: sanitize_f32(width, 0.0).max(0.0),
            height: sanitize_f32(height, 0.0).max(0.0),
        }
    }

    /// Returns a sanitized copy with canonical zero signs and non-negative dimensions.
    #[inline]
    pub fn sanitized(self) -> Self {
        Self::new(self.x, self.y, self.width, self.height)
    }

    /// Returns `true` when both `width` and `height` are at least `min_edge_px`.
    #[inline]
    pub fn meets_min_target(self, min_edge_px: f32) -> bool {
        let s = self.sanitized();
        let req = sanitize_f32(min_edge_px, 0.0).max(0.0);
        s.width >= req && s.height >= req
    }

    fn write_hash(self, hasher: &mut Blake3Hasher) {
        let s = self.sanitized();
        hasher.write_f32(s.x);
        hasher.write_f32(s.y);
        hasher.write_f32(s.width);
        hasher.write_f32(s.height);
    }
}

impl PartialEq for A11yBounds {
    fn eq(&self, other: &Self) -> bool {
        let a = self.sanitized();
        let b = other.sanitized();
        canonical_f32_bits(a.x) == canonical_f32_bits(b.x)
            && canonical_f32_bits(a.y) == canonical_f32_bits(b.y)
            && canonical_f32_bits(a.width) == canonical_f32_bits(b.width)
            && canonical_f32_bits(a.height) == canonical_f32_bits(b.height)
    }
}

impl Eq for A11yBounds {}

/// Semantic role of an accessibility node.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum A11yRole {
    Window = 0,
    Dialog = 1,
    Button = 2,
    Toggle = 3,
    Slider = 4,
    TextInput = 5,
    #[default]
    Label = 6,
    List = 7,
    ListItem = 8,
    ProgressBar = 9,
    Alert = 10,
    Region = 11,
    Heading = 12,
    Menu = 13,
    MenuItem = 14,
    Tab = 15,
    TabList = 16,
    Tooltip = 17,
    ScrollView = 18,
    Image = 19,
}

impl A11yRole {
    /// Returns a stable lowercase role name for diagnostics and screen readers.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::Dialog => "dialog",
            Self::Button => "button",
            Self::Toggle => "toggle",
            Self::Slider => "slider",
            Self::TextInput => "text_input",
            Self::Label => "label",
            Self::List => "list",
            Self::ListItem => "list_item",
            Self::ProgressBar => "progress_bar",
            Self::Alert => "alert",
            Self::Region => "region",
            Self::Heading => "heading",
            Self::Menu => "menu",
            Self::MenuItem => "menu_item",
            Self::Tab => "tab",
            Self::TabList => "tab_list",
            Self::Tooltip => "tooltip",
            Self::ScrollView => "scroll_view",
            Self::Image => "image",
        }
    }

    /// Returns `true` if this role represents an interactive control that should
    /// satisfy minimum touch/pointer hit-target sizing guidelines.
    #[inline]
    pub const fn is_interactive(self) -> bool {
        matches!(
            self,
            Self::Button
                | Self::Toggle
                | Self::Slider
                | Self::TextInput
                | Self::MenuItem
                | Self::Tab
        )
    }

    #[inline]
    const fn discriminant(self) -> u32 {
        self as u32
    }
}

/// Politeness level for live region announcements.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum A11yLivePoliteness {
    /// Do not automatically announce changes.
    #[default]
    Off = 0,
    /// Queue announcement in FIFO order without interrupting higher-priority speech.
    Polite = 1,
    /// Interrupt and preempt queued polite announcements immediately.
    Assertive = 2,
}

impl A11yLivePoliteness {
    /// Returns a stable lowercase string representation.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Polite => "polite",
            Self::Assertive => "assertive",
        }
    }

    #[inline]
    const fn discriminant(self) -> u32 {
        self as u32
    }
}

/// Bitflag set describing semantic states of an [`A11yNode`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct A11yStateFlags(u32);

impl A11yStateFlags {
    pub const NONE: Self = Self(0);
    pub const DISABLED: Self = Self(1 << 0);
    pub const CHECKED: Self = Self(1 << 1);
    pub const EXPANDED: Self = Self(1 << 2);
    pub const SELECTED: Self = Self(1 << 3);
    pub const HIDDEN: Self = Self(1 << 4);
    pub const MODAL: Self = Self(1 << 5);
    pub const BUSY: Self = Self(1 << 6);

    const ALL_MASK: u32 = Self::DISABLED.0
        | Self::CHECKED.0
        | Self::EXPANDED.0
        | Self::SELECTED.0
        | Self::HIDDEN.0
        | Self::MODAL.0
        | Self::BUSY.0;

    /// Returns an empty flag set.
    #[inline]
    pub const fn empty() -> Self {
        Self::NONE
    }

    /// Constructs flags from raw bits, masking out unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_MASK)
    }

    /// Returns the canonical raw bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0 & Self::ALL_MASK
    }

    /// Returns `true` if all bits in `other` are set.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the union of two flag sets.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::ALL_MASK)
    }

    /// Returns a flag set with `other` removed.
    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        Self((self.0 & !other.0) & Self::ALL_MASK)
    }

    /// Sets `flag` if `enabled` is `true`, otherwise clears it.
    #[inline]
    pub const fn with_flag(self, flag: Self, enabled: bool) -> Self {
        if enabled {
            self.union(flag)
        } else {
            self.difference(flag)
        }
    }

    #[inline]
    pub const fn is_disabled(self) -> bool {
        self.contains(Self::DISABLED)
    }

    #[inline]
    pub const fn is_checked(self) -> bool {
        self.contains(Self::CHECKED)
    }

    #[inline]
    pub const fn is_expanded(self) -> bool {
        self.contains(Self::EXPANDED)
    }

    #[inline]
    pub const fn is_selected(self) -> bool {
        self.contains(Self::SELECTED)
    }

    #[inline]
    pub const fn is_hidden(self) -> bool {
        self.contains(Self::HIDDEN)
    }

    #[inline]
    pub const fn is_modal(self) -> bool {
        self.contains(Self::MODAL)
    }

    #[inline]
    pub const fn is_busy(self) -> bool {
        self.contains(Self::BUSY)
    }
}

/// Semantic value carried by an [`A11yNode`].
#[derive(Clone, Debug, Default)]
pub enum A11yValue {
    #[default]
    None,
    Text(String),
    NumericRange {
        current: f32,
        min: f32,
        max: f32,
        step: Option<f32>,
    },
    Percentage(f32),
}

impl A11yValue {
    /// Creates a sanitized numeric range value (`min <= max`, `current` clamped to `min..=max`).
    pub fn numeric_range(current: f32, min: f32, max: f32, step: Option<f32>) -> Self {
        let clean_min = sanitize_f32(min, 0.0);
        let clean_max = sanitize_f32(max, clean_min).max(clean_min);
        let clean_current = sanitize_clamped_f32(current, clean_min, clean_max, clean_min);
        let clean_step = step.and_then(|s| {
            let v = sanitize_f32(s, 0.0);
            if v > 0.0 { Some(v) } else { None }
        });
        Self::NumericRange {
            current: clean_current,
            min: clean_min,
            max: clean_max,
            step: clean_step,
        }
    }

    /// Creates a sanitized percentage value clamped to `0.0..=100.0`.
    pub fn percentage(percent: f32) -> Self {
        Self::Percentage(sanitize_clamped_f32(percent, 0.0, 100.0, 0.0))
    }

    /// Returns a sanitized copy of this value.
    pub fn sanitized(&self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Text(s) => Self::Text(s.clone()),
            Self::NumericRange {
                current,
                min,
                max,
                step,
            } => Self::numeric_range(*current, *min, *max, *step),
            Self::Percentage(p) => Self::percentage(*p),
        }
    }

    /// Formats a deterministic human-readable value string for screen reader output.
    pub fn describe(&self) -> Option<String> {
        match self.sanitized() {
            Self::None => None,
            Self::Text(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            }
            Self::NumericRange {
                current, min, max, ..
            } => Some(format!("{current:.2} ({min:.2}..{max:.2})")),
            Self::Percentage(p) => Some(format!("{p:.1}%")),
        }
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        match self.sanitized() {
            Self::None => hasher.write_u32(0),
            Self::Text(ref s) => {
                hasher.write_u32(1);
                hasher.write_str(s);
            }
            Self::NumericRange {
                current,
                min,
                max,
                step,
            } => {
                hasher.write_u32(2);
                hasher.write_f32(current);
                hasher.write_f32(min);
                hasher.write_f32(max);
                match step {
                    Some(s) => {
                        hasher.write_bool(true);
                        hasher.write_f32(s);
                    }
                    None => hasher.write_bool(false),
                }
            }
            Self::Percentage(p) => {
                hasher.write_u32(3);
                hasher.write_f32(p);
            }
        }
    }
}

impl PartialEq for A11yValue {
    fn eq(&self, other: &Self) -> bool {
        match (self.sanitized(), other.sanitized()) {
            (Self::None, Self::None) => true,
            (Self::Text(a), Self::Text(b)) => a == b,
            (
                Self::NumericRange {
                    current: c1,
                    min: min1,
                    max: max1,
                    step: s1,
                },
                Self::NumericRange {
                    current: c2,
                    min: min2,
                    max: max2,
                    step: s2,
                },
            ) => {
                canonical_f32_bits(c1) == canonical_f32_bits(c2)
                    && canonical_f32_bits(min1) == canonical_f32_bits(min2)
                    && canonical_f32_bits(max1) == canonical_f32_bits(max2)
                    && s1.map(canonical_f32_bits) == s2.map(canonical_f32_bits)
            }
            (Self::Percentage(a), Self::Percentage(b)) => {
                canonical_f32_bits(a) == canonical_f32_bits(b)
            }
            _ => false,
        }
    }
}

impl Eq for A11yValue {}

/// Node in the deterministic accessibility semantic tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yNode {
    pub id: A11yNodeId,
    pub parent: Option<A11yNodeId>,
    pub role: A11yRole,
    pub label: String,
    pub description: Option<String>,
    pub live: A11yLivePoliteness,
    pub flags: A11yStateFlags,
    pub value: A11yValue,
    pub bounds: A11yBounds,
    /// Deterministic sibling ordering key (ties broken by [`A11yNodeId`]).
    pub sort_order: i32,
    /// Stacking priority when multiple active modal nodes coexist.
    pub modal_layer: u32,
}

impl A11yNode {
    /// Creates a new accessibility node with default flags and empty bounds.
    pub fn new(id: A11yNodeId, role: A11yRole, label: impl Into<String>) -> Self {
        Self {
            id,
            parent: None,
            role,
            label: label.into(),
            description: None,
            live: A11yLivePoliteness::Off,
            flags: A11yStateFlags::NONE,
            value: A11yValue::None,
            bounds: A11yBounds::default(),
            sort_order: 0,
            modal_layer: 0,
        }
    }

    pub fn with_parent(mut self, parent: Option<A11yNodeId>) -> Self {
        self.parent = parent;
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn with_live(mut self, live: A11yLivePoliteness) -> Self {
        self.live = live;
        self
    }

    pub fn with_flags(mut self, flags: A11yStateFlags) -> Self {
        self.flags = A11yStateFlags::from_bits_truncate(flags.bits());
        self
    }

    pub fn with_value(mut self, value: A11yValue) -> Self {
        self.value = value.sanitized();
        self
    }

    pub fn with_bounds(mut self, bounds: A11yBounds) -> Self {
        self.bounds = bounds.sanitized();
        self
    }

    pub fn with_sort_order(mut self, sort_order: i32) -> Self {
        self.sort_order = sort_order;
        self
    }

    pub fn with_modal_layer(mut self, modal_layer: u32) -> Self {
        self.modal_layer = modal_layer;
        self
    }

    /// Returns a sanitized copy with normalized floats and masked state flags.
    pub fn sanitized(mut self) -> Self {
        self.flags = A11yStateFlags::from_bits_truncate(self.flags.bits());
        self.value = self.value.sanitized();
        self.bounds = self.bounds.sanitized();
        self
    }

    /// Builds a concise deterministic announcement phrase for screen readers.
    pub fn announcement_phrase(&self) -> String {
        let mut parts = Vec::new();
        let trimmed_label = self.label.trim();
        if !trimmed_label.is_empty() {
            parts.push(trimmed_label.to_owned());
        }
        if let Some(val) = self.value.describe() {
            parts.push(val);
        }
        if let Some(desc) = self.description.as_deref().map(str::trim)
            && !desc.is_empty()
        {
            parts.push(desc.to_owned());
        }
        parts.join(", ")
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.id.raw());
        match self.parent {
            Some(p) => {
                hasher.write_bool(true);
                hasher.write_u64(p.raw());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u32(self.role.discriminant());
        hasher.write_str(&self.label);
        match self.description.as_deref() {
            Some(desc) => {
                hasher.write_bool(true);
                hasher.write_str(desc);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u32(self.live.discriminant());
        hasher.write_u32(self.flags.bits());
        self.value.write_hash(hasher);
        self.bounds.write_hash(hasher);
        hasher.write_i32(self.sort_order);
        hasher.write_u32(self.modal_layer);
    }
}

/// Error returned by mutating operations on [`A11yTree`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum A11yTreeError {
    /// A node attempted to reference itself as its own parent.
    SelfParent { node: A11yNodeId },
    /// Assigning `parent` to `node` would introduce a cycle in the hierarchy.
    CycleDetected {
        node: A11yNodeId,
        parent: A11yNodeId,
    },
    /// Referenced node does not exist in the tree.
    MissingNode { node: A11yNodeId },
    /// Strict upsert required `parent` to exist, but it was absent.
    MissingParent {
        node: A11yNodeId,
        parent: A11yNodeId,
    },
}

impl fmt::Display for A11yTreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SelfParent { node } => {
                write!(f, "accessibility node {node} cannot be its own parent")
            }
            Self::CycleDetected { node, parent } => {
                write!(
                    f,
                    "reparenting accessibility node {node} under {parent} would create a cycle"
                )
            }
            Self::MissingNode { node } => {
                write!(f, "accessibility node {node} does not exist")
            }
            Self::MissingParent { node, parent } => {
                write!(
                    f,
                    "accessibility node {node} references missing parent {parent}"
                )
            }
        }
    }
}

impl std::error::Error for A11yTreeError {}

/// Kind of semantic difference between two committed [`A11yTreeSnapshot`]s.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum A11yDiffKind {
    Added,
    Updated,
    Removed,
    FocusChanged {
        previous: Option<A11yNodeId>,
        current: Option<A11yNodeId>,
    },
}

/// Single entry in an [`A11yTreeDiff`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct A11yDiffEntry {
    pub node_id: Option<A11yNodeId>,
    pub kind: A11yDiffKind,
}

/// Incremental semantic change set between two snapshots of an [`A11yTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yTreeDiff {
    pub from_revision: u64,
    pub to_revision: u64,
    pub from_hash: [u8; 32],
    pub to_hash: [u8; 32],
    pub changes: Vec<A11yDiffEntry>,
}

impl A11yTreeDiff {
    /// Returns `true` when there are no semantic or focus changes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

/// Immutable committed snapshot of an [`A11yTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yTreeSnapshot {
    pub revision: u64,
    pub nodes: BTreeMap<A11yNodeId, A11yNode>,
    pub focused: Option<A11yNodeId>,
    pub active_modal_root: Option<A11yNodeId>,
    pub state_hash: [u8; 32],
}

impl A11yTreeSnapshot {
    /// Returns the lowercase hex encoding of `state_hash`.
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash)
    }

    /// Computes a deterministic incremental diff from `self` to `next`.
    ///
    /// Ordering is strictly canonical:
    /// 1. `Added` (by ascending `A11yNodeId`)
    /// 2. `Updated` (by ascending `A11yNodeId`)
    /// 3. `Removed` (by ascending `A11yNodeId`)
    /// 4. `FocusChanged` (if focus changed)
    pub fn diff_to(&self, next: &Self) -> A11yTreeDiff {
        let mut added = Vec::new();
        let mut updated = Vec::new();
        let mut removed = Vec::new();

        for (id, next_node) in &next.nodes {
            match self.nodes.get(id) {
                None => added.push(A11yDiffEntry {
                    node_id: Some(*id),
                    kind: A11yDiffKind::Added,
                }),
                Some(prev_node) if prev_node != next_node => updated.push(A11yDiffEntry {
                    node_id: Some(*id),
                    kind: A11yDiffKind::Updated,
                }),
                Some(_) => {}
            }
        }

        for id in self.nodes.keys() {
            if !next.nodes.contains_key(id) {
                removed.push(A11yDiffEntry {
                    node_id: Some(*id),
                    kind: A11yDiffKind::Removed,
                });
            }
        }

        let mut changes = Vec::with_capacity(
            added.len() + updated.len() + removed.len() + usize::from(self.focused != next.focused),
        );
        changes.extend(added);
        changes.extend(updated);
        changes.extend(removed);

        if self.focused != next.focused {
            changes.push(A11yDiffEntry {
                node_id: next.focused,
                kind: A11yDiffKind::FocusChanged {
                    previous: self.focused,
                    current: next.focused,
                },
            });
        }

        A11yTreeDiff {
            from_revision: self.revision,
            to_revision: next.revision,
            from_hash: self.state_hash,
            to_hash: next.state_hash,
            changes,
        }
    }
}

/// Deterministic accessibility semantic tree supporting incremental mutation,
/// cycle rejection, orphan governance, modal subtree isolation, focus validation,
/// snapshot diffs, and order-independent BLAKE3 state hashing.
#[derive(Clone, Debug, Default)]
pub struct A11yTree {
    nodes: BTreeMap<A11yNodeId, A11yNode>,
    focused: Option<A11yNodeId>,
    revision: u64,
    last_committed: Option<A11yTreeSnapshot>,
}

impl A11yTree {
    /// Creates an empty accessibility tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored nodes (including hidden or orphan nodes).
    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if no nodes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns the current committed revision counter.
    #[inline]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Looks up a node by identifier.
    #[inline]
    pub fn get(&self, id: A11yNodeId) -> Option<&A11yNode> {
        self.nodes.get(&id)
    }

    /// Iterates all stored nodes in ascending [`A11yNodeId`] order.
    pub fn iter(&self) -> impl Iterator<Item = (&A11yNodeId, &A11yNode)> {
        self.nodes.iter()
    }

    /// Returns the currently focused node, if any.
    #[inline]
    pub fn focused(&self) -> Option<A11yNodeId> {
        self.focused
    }

    /// Inserts or updates a node while rejecting self-parenting and cycles.
    ///
    /// Returns `Ok(true)` if an existing node was replaced, `Ok(false)` if newly inserted.
    /// Parents that do not yet exist are permitted (governed via [`Self::orphan_nodes`],
    /// [`Self::attach_orphans_to`], or [`Self::prune_orphans`]); use [`Self::upsert_node_strict`]
    /// if missing parents should be rejected immediately.
    pub fn upsert_node(&mut self, node: A11yNode) -> Result<bool, A11yTreeError> {
        let node = node.sanitized();
        self.validate_parent_link(node.id, node.parent)?;
        let replaced = self.nodes.insert(node.id, node).is_some();
        self.reconcile_focus();
        Ok(replaced)
    }

    /// Inserts or updates a node, requiring `node.parent` (when `Some`) to already exist.
    pub fn upsert_node_strict(&mut self, node: A11yNode) -> Result<bool, A11yTreeError> {
        if let Some(parent) = node.parent
            && parent != node.id
            && !self.nodes.contains_key(&parent)
        {
            return Err(A11yTreeError::MissingParent {
                node: node.id,
                parent,
            });
        }
        self.upsert_node(node)
    }

    /// Reparents an existing node after checking for self-parenting and cycles.
    pub fn reparent(
        &mut self,
        node_id: A11yNodeId,
        new_parent: Option<A11yNodeId>,
    ) -> Result<(), A11yTreeError> {
        if !self.nodes.contains_key(&node_id) {
            return Err(A11yTreeError::MissingNode { node: node_id });
        }
        self.validate_parent_link(node_id, new_parent)?;
        if let Some(node) = self.nodes.get_mut(&node_id) {
            node.parent = new_parent;
        }
        self.reconcile_focus();
        Ok(())
    }

    /// Removes a single node. Its direct children become orphans unless reparented or pruned.
    pub fn remove_node(&mut self, id: A11yNodeId) -> Option<A11yNode> {
        let removed = self.nodes.remove(&id);
        if removed.is_some() {
            self.reconcile_focus();
        }
        removed
    }

    /// Removes `root_id` and all of its descendants deterministically.
    ///
    /// Returns the removed node IDs in ascending [`A11yNodeId`] order.
    pub fn remove_subtree(&mut self, root_id: A11yNodeId) -> Vec<A11yNodeId> {
        if !self.nodes.contains_key(&root_id) {
            return Vec::new();
        }
        let mut to_remove = BTreeSet::new();
        to_remove.insert(root_id);

        loop {
            let mut newly_found = Vec::new();
            for (id, node) in &self.nodes {
                if !to_remove.contains(id)
                    && let Some(parent) = node.parent
                    && to_remove.contains(&parent)
                {
                    newly_found.push(*id);
                }
            }
            if newly_found.is_empty() {
                break;
            }
            for id in newly_found {
                to_remove.insert(id);
            }
        }

        let removed_ids: Vec<A11yNodeId> = to_remove.into_iter().collect();
        for id in &removed_ids {
            self.nodes.remove(id);
        }
        self.reconcile_focus();
        removed_ids
    }

    /// Returns all nodes whose `parent` is `Some(p)` where `p` is missing from the tree,
    /// sorted in ascending [`A11yNodeId`] order.
    pub fn orphan_nodes(&self) -> Vec<A11yNodeId> {
        self.nodes
            .iter()
            .filter_map(|(id, node)| match node.parent {
                Some(parent) if !self.nodes.contains_key(&parent) => Some(*id),
                _ => None,
            })
            .collect()
    }

    /// Reattaches all direct orphan nodes to `fallback_parent` (`None` promotes them to roots).
    ///
    /// Returns the number of reattached orphan nodes.
    pub fn attach_orphans_to(
        &mut self,
        fallback_parent: Option<A11yNodeId>,
    ) -> Result<usize, A11yTreeError> {
        if let Some(target) = fallback_parent
            && !self.nodes.contains_key(&target)
        {
            return Err(A11yTreeError::MissingNode { node: target });
        }
        let orphans = self.orphan_nodes();
        for &orphan_id in &orphans {
            self.validate_parent_link(orphan_id, fallback_parent)?;
        }
        for &orphan_id in &orphans {
            if let Some(node) = self.nodes.get_mut(&orphan_id) {
                node.parent = fallback_parent;
            }
        }
        self.reconcile_focus();
        Ok(orphans.len())
    }

    /// Removes all orphan nodes and their descendants deterministically.
    ///
    /// Returns all pruned node IDs in ascending [`A11yNodeId`] order.
    pub fn prune_orphans(&mut self) -> Vec<A11yNodeId> {
        let mut pruned = BTreeSet::new();
        loop {
            let orphans = self.orphan_nodes();
            if orphans.is_empty() {
                break;
            }
            for orphan_id in orphans {
                for id in self.remove_subtree(orphan_id) {
                    pruned.insert(id);
                }
            }
        }
        pruned.into_iter().collect()
    }

    /// Returns direct children of `parent` (`None` for root-level nodes),
    /// ordered canonically by `(sort_order, id)`.
    pub fn children_of(&self, parent: Option<A11yNodeId>) -> Vec<A11yNodeId> {
        let mut children: Vec<(i32, A11yNodeId)> = self
            .nodes
            .values()
            .filter(|n| n.parent == parent)
            .map(|n| (n.sort_order, n.id))
            .collect();
        children.sort_unstable();
        children.into_iter().map(|(_, id)| id).collect()
    }

    /// Returns the ancestor chain of `id` from immediate parent up to root.
    /// Stops if a missing parent is encountered (orphan chain).
    pub fn ancestors_of(&self, id: A11yNodeId) -> Vec<A11yNodeId> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        visited.insert(id);
        let mut cursor = self.nodes.get(&id).and_then(|n| n.parent);
        while let Some(parent_id) = cursor {
            if !visited.insert(parent_id) {
                break;
            }
            if let Some(parent_node) = self.nodes.get(&parent_id) {
                chain.push(parent_id);
                cursor = parent_node.parent;
            } else {
                break;
            }
        }
        chain
    }

    /// Returns the depth of a connected node (`0` for root-level nodes).
    /// Returns `None` if the node does not exist or has a broken ancestor link.
    pub fn depth_of(&self, id: A11yNodeId) -> Option<usize> {
        let mut depth = 0usize;
        let mut visited = BTreeSet::new();
        visited.insert(id);
        let mut cursor = self.nodes.get(&id)?.parent;
        while let Some(parent_id) = cursor {
            if !visited.insert(parent_id) {
                return None;
            }
            let parent_node = self.nodes.get(&parent_id)?;
            depth += 1;
            cursor = parent_node.parent;
        }
        Some(depth)
    }

    /// Returns `true` if `id` is missing, orphaned (broken ancestor chain),
    /// or `id` / any of its ancestors carries [`A11yStateFlags::HIDDEN`].
    pub fn is_effectively_hidden(&self, id: A11yNodeId) -> bool {
        let mut visited = BTreeSet::new();
        let mut current = Some(id);
        while let Some(nid) = current {
            if !visited.insert(nid) {
                return true;
            }
            let Some(node) = self.nodes.get(&nid) else {
                return true;
            };
            if node.flags.is_hidden() {
                return true;
            }
            current = node.parent;
        }
        false
    }

    /// Returns the top-most active modal root, if any visible node carries [`A11yStateFlags::MODAL`].
    ///
    /// Tie-breaking is strictly deterministic by maximum `(modal_layer, depth, id)`.
    pub fn active_modal_root(&self) -> Option<A11yNodeId> {
        let mut best: Option<(u32, usize, A11yNodeId)> = None;
        for node in self.nodes.values() {
            if !node.flags.is_modal() || self.is_effectively_hidden(node.id) {
                continue;
            }
            let Some(depth) = self.depth_of(node.id) else {
                continue;
            };
            let key = (node.modal_layer, depth, node.id);
            if best.is_none_or(|cur| key > cur) {
                best = Some(key);
            }
        }
        best.map(|(_, _, id)| id)
    }

    /// Returns `true` if `id` is currently exposed to assistive technologies.
    ///
    /// A node is exposed iff:
    /// 1. It exists and is not effectively hidden or orphaned, AND
    /// 2. When an active modal root exists, `id` is the modal root itself or a descendant of it.
    pub fn is_node_exposed(&self, id: A11yNodeId) -> bool {
        if self.is_effectively_hidden(id) {
            return false;
        }
        match self.active_modal_root() {
            None => true,
            Some(modal_root) => {
                id == modal_root || self.ancestors_of(id).into_iter().any(|a| a == modal_root)
            }
        }
    }

    /// Returns all currently exposed nodes in deterministic preorder traversal
    /// (siblings ordered by `(sort_order, id)`).
    pub fn exposed_nodes_preorder(&self) -> Vec<A11yNodeId> {
        let mut result = Vec::new();
        let roots = match self.active_modal_root() {
            Some(modal_root) => vec![modal_root],
            None => self.children_of(None),
        };
        for root in roots {
            self.collect_exposed_preorder(root, &mut result);
        }
        result
    }

    /// Sets semantic focus to `target` if exposed and not disabled (or clears focus when `None`).
    ///
    /// Returns `true` if focus was accepted.
    pub fn set_focus(&mut self, target: Option<A11yNodeId>) -> bool {
        match target {
            None => {
                self.focused = None;
                true
            }
            Some(id) => {
                let Some(node) = self.nodes.get(&id) else {
                    return false;
                };
                if node.flags.is_disabled() || !self.is_node_exposed(id) {
                    return false;
                }
                self.focused = Some(id);
                true
            }
        }
    }

    /// Ensures the current focus target remains exposed and enabled; clears it if invalidated.
    /// Returns the cleared focus ID if focus was invalidated.
    pub fn reconcile_focus(&mut self) -> Option<A11yNodeId> {
        let cur = self.focused?;
        let valid = self
            .nodes
            .get(&cur)
            .is_some_and(|n| !n.flags.is_disabled() && self.is_node_exposed(cur));
        if !valid {
            self.focused = None;
            Some(cur)
        } else {
            None
        }
    }

    /// Computes a deterministic, insertion-order-independent BLAKE3 state hash of the entire tree.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(A11Y_TREE_HASH_DOMAIN);
        match self.focused {
            Some(f) => {
                hasher.write_bool(true);
                hasher.write_u64(f.raw());
            }
            None => hasher.write_bool(false),
        }
        match self.active_modal_root() {
            Some(m) => {
                hasher.write_bool(true);
                hasher.write_u64(m.raw());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u64(self.nodes.len() as u64);
        for node in self.nodes.values() {
            node.write_hash(&mut hasher);
        }
        hasher.finalize()
    }

    /// Returns the lowercase hex representation of [`Self::state_hash`].
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// Captures an immutable snapshot of the current tree without advancing `revision`.
    pub fn snapshot(&self) -> A11yTreeSnapshot {
        A11yTreeSnapshot {
            revision: self.revision,
            nodes: self.nodes.clone(),
            focused: self.focused,
            active_modal_root: self.active_modal_root(),
            state_hash: self.state_hash(),
        }
    }

    /// Commits the current state, advances `revision`, and returns the incremental
    /// [`A11yTreeDiff`] relative to the previous committed snapshot (or empty tree on first commit).
    pub fn commit(&mut self) -> A11yTreeDiff {
        self.reconcile_focus();
        let prev = self.last_committed.clone().unwrap_or_else(|| {
            let empty = Self::new();
            empty.snapshot()
        });
        self.revision = self.revision.saturating_add(1);
        let next = self.snapshot();
        let diff = prev.diff_to(&next);
        self.last_committed = Some(next);
        diff
    }

    fn validate_parent_link(
        &self,
        node_id: A11yNodeId,
        parent: Option<A11yNodeId>,
    ) -> Result<(), A11yTreeError> {
        let Some(parent_id) = parent else {
            return Ok(());
        };
        if parent_id == node_id {
            return Err(A11yTreeError::SelfParent { node: node_id });
        }
        let mut visited = BTreeSet::new();
        visited.insert(node_id);
        let mut cursor = Some(parent_id);
        while let Some(curr) = cursor {
            if curr == node_id {
                return Err(A11yTreeError::CycleDetected {
                    node: node_id,
                    parent: parent_id,
                });
            }
            if !visited.insert(curr) {
                // Existing cycle elsewhere in ancestor chain; stop walking safely.
                break;
            }
            cursor = self.nodes.get(&curr).and_then(|n| n.parent);
        }
        Ok(())
    }

    fn collect_exposed_preorder(&self, node_id: A11yNodeId, out: &mut Vec<A11yNodeId>) {
        let Some(node) = self.nodes.get(&node_id) else {
            return;
        };
        if node.flags.is_hidden() {
            return;
        }
        out.push(node_id);
        for child_id in self.children_of(Some(node_id)) {
            self.collect_exposed_preorder(child_id, out);
        }
    }
}

/// Configuration for [`AnnouncementQueue`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AnnouncementQueueConfig {
    /// Maximum number of pending announcements retained in the queue (`>= 1`).
    pub max_capacity: usize,
    /// Logical tick window within which identical `(source_node, politeness, text)`
    /// announcements are deduplicated/throttled (`0` disables deduplication).
    pub dedup_window_ticks: u64,
    /// When `true`, an incoming `Assertive` announcement preempts (clears) all pending `Polite` items.
    pub assertive_preempts_polite: bool,
    /// Maximum number of audit records retained (`0` disables audit retention).
    pub max_audit_entries: usize,
}

impl Default for AnnouncementQueueConfig {
    fn default() -> Self {
        Self {
            max_capacity: DEFAULT_ANNOUNCEMENT_QUEUE_CAPACITY,
            dedup_window_ticks: DEFAULT_ANNOUNCEMENT_DEDUP_WINDOW_TICKS,
            assertive_preempts_polite: true,
            max_audit_entries: DEFAULT_ANNOUNCEMENT_AUDIT_CAPACITY,
        }
    }
}

impl AnnouncementQueueConfig {
    /// Returns a sanitized config with `max_capacity >= 1`.
    pub fn sanitized(mut self) -> Self {
        self.max_capacity = self.max_capacity.max(1);
        self
    }
}

/// Request to enqueue a screen reader announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncementRequest {
    pub source_node: Option<A11yNodeId>,
    pub politeness: A11yLivePoliteness,
    pub text: String,
    /// Optional priority bias within the same politeness tier (higher speaks first).
    pub priority_bias: i16,
}

impl AnnouncementRequest {
    /// Creates a new announcement request with zero priority bias.
    pub fn new(
        source_node: Option<A11yNodeId>,
        politeness: A11yLivePoliteness,
        text: impl Into<String>,
    ) -> Self {
        Self {
            source_node,
            politeness,
            text: text.into(),
            priority_bias: 0,
        }
    }

    pub fn with_priority_bias(mut self, bias: i16) -> Self {
        self.priority_bias = bias;
        self
    }
}

/// Scheduled screen reader announcement entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncementEntry {
    pub seq: u64,
    pub tick: u64,
    pub source_node: Option<A11yNodeId>,
    pub politeness: A11yLivePoliteness,
    pub priority_bias: i16,
    pub text: String,
}

/// Outcome of submitting an [`AnnouncementRequest`] to [`AnnouncementQueue`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AnnouncementDecision {
    Enqueued { seq: u64 },
    PreemptedPolite { seq: u64, evicted_count: usize },
    EvictedLowerPriority { seq: u64, evicted_seq: u64 },
    SuppressedOff,
    SuppressedEmpty,
    Deduplicated { last_tick: u64 },
    DroppedByBackpressure,
}

/// Deterministic audit record of an announcement submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncementAuditRecord {
    pub tick: u64,
    pub source_node: Option<A11yNodeId>,
    pub politeness: A11yLivePoliteness,
    pub text: String,
    pub decision: AnnouncementDecision,
}

/// Deterministic live-region screen reader announcement queue with `Assertive` preemption,
/// `Polite` FIFO ordering, tick-based deduplication/throttling, capacity backpressure,
/// and structured audit logging.
#[derive(Clone, Debug)]
pub struct AnnouncementQueue {
    config: AnnouncementQueueConfig,
    next_seq: u64,
    pending: Vec<AnnouncementEntry>,
    last_seen: BTreeMap<(Option<A11yNodeId>, A11yLivePoliteness, String), u64>,
    audit: Vec<AnnouncementAuditRecord>,
}

impl Default for AnnouncementQueue {
    fn default() -> Self {
        Self::new(AnnouncementQueueConfig::default())
    }
}

impl AnnouncementQueue {
    /// Creates a new announcement queue with the given configuration.
    pub fn new(config: AnnouncementQueueConfig) -> Self {
        Self {
            config: config.sanitized(),
            next_seq: 1,
            pending: Vec::new(),
            last_seen: BTreeMap::new(),
            audit: Vec::new(),
        }
    }

    /// Returns the active queue configuration.
    #[inline]
    pub fn config(&self) -> AnnouncementQueueConfig {
        self.config
    }

    /// Returns the number of pending announcements.
    #[inline]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Returns `true` if no announcements are pending.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Returns pending announcements in deterministic dispatch order.
    #[inline]
    pub fn pending(&self) -> &[AnnouncementEntry] {
        &self.pending
    }

    /// Returns retained audit records in chronological order.
    #[inline]
    pub fn audit_log(&self) -> &[AnnouncementAuditRecord] {
        &self.audit
    }

    /// Submits an announcement at logical `tick`.
    pub fn enqueue(&mut self, tick: u64, req: AnnouncementRequest) -> AnnouncementDecision {
        let normalized_text = req.text.trim().to_owned();
        if req.politeness == A11yLivePoliteness::Off {
            let decision = AnnouncementDecision::SuppressedOff;
            self.record_audit(
                tick,
                req.source_node,
                req.politeness,
                normalized_text,
                decision,
            );
            return decision;
        }
        if normalized_text.is_empty() {
            let decision = AnnouncementDecision::SuppressedEmpty;
            self.record_audit(
                tick,
                req.source_node,
                req.politeness,
                normalized_text,
                decision,
            );
            return decision;
        }

        let dedup_key = (req.source_node, req.politeness, normalized_text.clone());
        if self.config.dedup_window_ticks > 0
            && let Some(&last_tick) = self.last_seen.get(&dedup_key)
            && tick >= last_tick
            && tick.saturating_sub(last_tick) < self.config.dedup_window_ticks
        {
            let decision = AnnouncementDecision::Deduplicated { last_tick };
            self.record_audit(
                tick,
                req.source_node,
                req.politeness,
                normalized_text,
                decision,
            );
            return decision;
        }

        let mut preempted_polite = 0usize;
        if req.politeness == A11yLivePoliteness::Assertive && self.config.assertive_preempts_polite
        {
            let before = self.pending.len();
            self.pending
                .retain(|entry| entry.politeness != A11yLivePoliteness::Polite);
            preempted_polite = before.saturating_sub(self.pending.len());
        }

        let mut evicted_seq: Option<u64> = None;
        if self.pending.len() >= self.config.max_capacity {
            // Find the lowest-priority entry (and oldest among ties) at the tail after sorting.
            self.sort_pending();
            let candidate_idx = self.pending.len() - 1;
            let tail = &self.pending[candidate_idx];
            let incoming_outranks = (req.politeness, req.priority_bias)
                > (tail.politeness, tail.priority_bias)
                || (req.politeness == tail.politeness
                    && req.priority_bias == tail.priority_bias
                    && req.politeness == A11yLivePoliteness::Assertive);

            if incoming_outranks {
                let removed = self.pending.remove(candidate_idx);
                evicted_seq = Some(removed.seq);
            } else {
                let decision = AnnouncementDecision::DroppedByBackpressure;
                self.record_audit(
                    tick,
                    req.source_node,
                    req.politeness,
                    normalized_text,
                    decision,
                );
                return decision;
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.last_seen.insert(dedup_key, tick);

        self.pending.push(AnnouncementEntry {
            seq,
            tick,
            source_node: req.source_node,
            politeness: req.politeness,
            priority_bias: req.priority_bias,
            text: normalized_text.clone(),
        });
        self.sort_pending();

        let decision = if preempted_polite > 0 {
            AnnouncementDecision::PreemptedPolite {
                seq,
                evicted_count: preempted_polite,
            }
        } else if let Some(evicted) = evicted_seq {
            AnnouncementDecision::EvictedLowerPriority {
                seq,
                evicted_seq: evicted,
            }
        } else {
            AnnouncementDecision::Enqueued { seq }
        };

        self.record_audit(
            tick,
            req.source_node,
            req.politeness,
            normalized_text,
            decision,
        );
        decision
    }

    /// Pops the next highest-priority announcement in deterministic order.
    pub fn pop_next(&mut self) -> Option<AnnouncementEntry> {
        if self.pending.is_empty() {
            None
        } else {
            Some(self.pending.remove(0))
        }
    }

    /// Drains all pending announcements in deterministic dispatch order.
    pub fn drain_all(&mut self) -> Vec<AnnouncementEntry> {
        std::mem::take(&mut self.pending)
    }

    /// Clears pending announcements and deduplication history (retains config).
    pub fn clear(&mut self) {
        self.pending.clear();
        self.last_seen.clear();
    }

    /// Computes a deterministic BLAKE3 hash of the queue state.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(A11Y_ANNOUNCEMENT_HASH_DOMAIN);
        hasher.write_u64(self.config.max_capacity as u64);
        hasher.write_u64(self.config.dedup_window_ticks);
        hasher.write_bool(self.config.assertive_preempts_polite);
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.pending.len() as u64);
        for entry in &self.pending {
            hasher.write_u64(entry.seq);
            hasher.write_u64(entry.tick);
            match entry.source_node {
                Some(id) => {
                    hasher.write_bool(true);
                    hasher.write_u64(id.raw());
                }
                None => hasher.write_bool(false),
            }
            hasher.write_u32(entry.politeness.discriminant());
            hasher.write_i32(i32::from(entry.priority_bias));
            hasher.write_str(&entry.text);
        }
        hasher.finalize()
    }

    fn sort_pending(&mut self) {
        self.pending.sort_by(|a, b| {
            b.politeness
                .cmp(&a.politeness)
                .then_with(|| b.priority_bias.cmp(&a.priority_bias))
                .then_with(|| a.seq.cmp(&b.seq))
        });
    }

    fn record_audit(
        &mut self,
        tick: u64,
        source_node: Option<A11yNodeId>,
        politeness: A11yLivePoliteness,
        text: String,
        decision: AnnouncementDecision,
    ) {
        if self.config.max_audit_entries == 0 {
            return;
        }
        if self.audit.len() >= self.config.max_audit_entries {
            let overflow = self.audit.len() + 1 - self.config.max_audit_entries;
            self.audit.drain(0..overflow);
        }
        self.audit.push(AnnouncementAuditRecord {
            tick,
            source_node,
            politeness,
            text,
            decision,
        });
    }
}

/// Color vision deficiency compensation filter preset.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ColorBlindFilterPreset {
    #[default]
    None = 0,
    Protanopia = 1,
    Deuteranopia = 2,
    Tritanopia = 3,
}

impl ColorBlindFilterPreset {
    /// Returns a stable lowercase preset identifier.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Protanopia => "protanopia",
            Self::Deuteranopia => "deuteranopia",
            Self::Tritanopia => "tritanopia",
        }
    }

    #[inline]
    const fn discriminant(self) -> u32 {
        self as u32
    }
}

/// Result of validating a control's bounding box against minimum hit-target rules.
#[derive(Copy, Clone, Debug)]
pub struct HitTargetValidation {
    pub passed: bool,
    pub width_deficit_px: f32,
    pub height_deficit_px: f32,
    pub required_min_px: f32,
}

impl PartialEq for HitTargetValidation {
    fn eq(&self, other: &Self) -> bool {
        self.passed == other.passed
            && canonical_f32_bits(self.width_deficit_px)
                == canonical_f32_bits(other.width_deficit_px)
            && canonical_f32_bits(self.height_deficit_px)
                == canonical_f32_bits(other.height_deficit_px)
            && canonical_f32_bits(self.required_min_px) == canonical_f32_bits(other.required_min_px)
    }
}

impl Eq for HitTargetValidation {}

/// Audit issue reported for an exposed interactive node that violates minimum hit-target bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HitTargetAuditIssue {
    pub node_id: A11yNodeId,
    pub role: A11yRole,
    pub label: String,
    pub validation: HitTargetValidation,
}

/// Assistive visual and interaction preferences governor.
#[derive(Copy, Clone, Debug)]
pub struct AccessibilityPreferences {
    text_scale: f32,
    high_contrast: bool,
    color_blind_filter: ColorBlindFilterPreset,
    reduced_motion: bool,
    screen_reader_enabled: bool,
    long_press_confirm_ms: u32,
    min_hit_target_px: f32,
}

impl Default for AccessibilityPreferences {
    fn default() -> Self {
        Self {
            text_scale: 1.0,
            high_contrast: false,
            color_blind_filter: ColorBlindFilterPreset::None,
            reduced_motion: false,
            screen_reader_enabled: false,
            long_press_confirm_ms: DEFAULT_LONG_PRESS_CONFIRM_MS,
            min_hit_target_px: DEFAULT_MIN_HIT_TARGET_PX,
        }
    }
}

impl PartialEq for AccessibilityPreferences {
    fn eq(&self, other: &Self) -> bool {
        canonical_f32_bits(self.text_scale) == canonical_f32_bits(other.text_scale)
            && self.high_contrast == other.high_contrast
            && self.color_blind_filter == other.color_blind_filter
            && self.reduced_motion == other.reduced_motion
            && self.screen_reader_enabled == other.screen_reader_enabled
            && self.long_press_confirm_ms == other.long_press_confirm_ms
            && canonical_f32_bits(self.min_hit_target_px)
                == canonical_f32_bits(other.min_hit_target_px)
    }
}

impl Eq for AccessibilityPreferences {}

impl AccessibilityPreferences {
    /// Creates default accessibility preferences.
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub const fn text_scale(&self) -> f32 {
        self.text_scale
    }

    #[inline]
    pub const fn high_contrast(&self) -> bool {
        self.high_contrast
    }

    #[inline]
    pub const fn color_blind_filter(&self) -> ColorBlindFilterPreset {
        self.color_blind_filter
    }

    #[inline]
    pub const fn reduced_motion(&self) -> bool {
        self.reduced_motion
    }

    #[inline]
    pub const fn screen_reader_enabled(&self) -> bool {
        self.screen_reader_enabled
    }

    #[inline]
    pub const fn long_press_confirm_ms(&self) -> u32 {
        self.long_press_confirm_ms
    }

    #[inline]
    pub const fn min_hit_target_px(&self) -> f32 {
        self.min_hit_target_px
    }

    /// Sets `text_scale`, clamping to `0.75..=2.5` (non-finite values default to `1.0`).
    pub fn set_text_scale(&mut self, scale: f32) {
        self.text_scale =
            sanitize_clamped_f32(scale, DEFAULT_TEXT_SCALE_MIN, DEFAULT_TEXT_SCALE_MAX, 1.0);
    }

    pub fn with_text_scale(mut self, scale: f32) -> Self {
        self.set_text_scale(scale);
        self
    }

    pub fn set_high_contrast(&mut self, enabled: bool) {
        self.high_contrast = enabled;
    }

    pub fn with_high_contrast(mut self, enabled: bool) -> Self {
        self.high_contrast = enabled;
        self
    }

    pub fn set_color_blind_filter(&mut self, preset: ColorBlindFilterPreset) {
        self.color_blind_filter = preset;
    }

    pub fn with_color_blind_filter(mut self, preset: ColorBlindFilterPreset) -> Self {
        self.color_blind_filter = preset;
        self
    }

    pub fn set_reduced_motion(&mut self, enabled: bool) {
        self.reduced_motion = enabled;
    }

    pub fn with_reduced_motion(mut self, enabled: bool) -> Self {
        self.reduced_motion = enabled;
        self
    }

    pub fn set_screen_reader_enabled(&mut self, enabled: bool) {
        self.screen_reader_enabled = enabled;
    }

    pub fn with_screen_reader_enabled(mut self, enabled: bool) -> Self {
        self.screen_reader_enabled = enabled;
        self
    }

    /// Sets long-press confirmation threshold, clamped to `150..=3000` ms.
    pub fn set_long_press_confirm_ms(&mut self, ms: u32) {
        self.long_press_confirm_ms = ms.clamp(MIN_LONG_PRESS_CONFIRM_MS, MAX_LONG_PRESS_CONFIRM_MS);
    }

    pub fn with_long_press_confirm_ms(mut self, ms: u32) -> Self {
        self.set_long_press_confirm_ms(ms);
        self
    }

    /// Sets minimum hit target size in logical pixels, clamped to `24.0..=96.0`.
    pub fn set_min_hit_target_px(&mut self, px: f32) {
        self.min_hit_target_px = sanitize_clamped_f32(
            px,
            MIN_HIT_TARGET_THRESHOLD_PX,
            MAX_HIT_TARGET_THRESHOLD_PX,
            DEFAULT_MIN_HIT_TARGET_PX,
        );
    }

    pub fn with_min_hit_target_px(mut self, px: f32) -> Self {
        self.set_min_hit_target_px(px);
        self
    }

    /// Deterministically scales a font size in logical pixels, quantized to 0.25 px steps
    /// and clamped to `[min_px, max_px]`.
    pub fn scale_font_size(&self, base_px: f32, min_px: f32, max_px: f32) -> f32 {
        let lo = sanitize_f32(min_px, 1.0).max(1.0);
        let hi = sanitize_f32(max_px, lo).max(lo);
        let base = sanitize_f32(base_px, lo).max(0.0);
        let scaled = (base * self.text_scale).clamp(lo, hi);
        let quantized = (scaled * 4.0).round() * 0.25;
        sanitize_clamped_f32(quantized, lo, hi, lo)
    }

    /// Deterministically scales layout spacing with damped growth (`1.0 + 0.5 * (scale - 1.0)`)
    /// so enlarged text remains readable without blowing out container padding.
    pub fn scale_spacing(&self, base_px: f32, max_px: f32) -> f32 {
        let hi = sanitize_f32(max_px, 0.0).max(0.0);
        let base = sanitize_f32(base_px, 0.0).max(0.0);
        let factor = 1.0 + (self.text_scale - 1.0) * 0.5;
        let scaled = (base * factor).clamp(0.0, hi);
        let quantized = (scaled * 4.0).round() * 0.25;
        sanitize_clamped_f32(quantized, 0.0, hi, 0.0)
    }

    /// Returns effective UI animation duration in milliseconds (`0` when `reduced_motion` is active).
    #[inline]
    pub const fn effective_animation_duration_ms(&self, base_ms: u32) -> u32 {
        if self.reduced_motion { 0 } else { base_ms }
    }

    /// Returns `true` if a press held for `held_ms` satisfies the long-press confirmation threshold.
    #[inline]
    pub const fn is_long_press_confirmed(&self, held_ms: u32) -> bool {
        held_ms >= self.long_press_confirm_ms
    }

    /// Validates a control's bounding rectangle against `min_hit_target_px`.
    pub fn validate_hit_target(&self, bounds: A11yBounds) -> HitTargetValidation {
        let s = bounds.sanitized();
        let req = self.min_hit_target_px;
        let width_deficit = (req - s.width).max(0.0);
        let height_deficit = (req - s.height).max(0.0);
        let width_deficit_px = if width_deficit == 0.0 {
            0.0
        } else {
            width_deficit
        };
        let height_deficit_px = if height_deficit == 0.0 {
            0.0
        } else {
            height_deficit
        };
        HitTargetValidation {
            passed: width_deficit_px == 0.0 && height_deficit_px == 0.0,
            width_deficit_px,
            height_deficit_px,
            required_min_px: req,
        }
    }

    /// Audits all currently exposed interactive enabled nodes in `tree` for hit-target compliance.
    ///
    /// Issues are returned in deterministic ascending [`A11yNodeId`] order.
    pub fn audit_tree_hit_targets(&self, tree: &A11yTree) -> Vec<HitTargetAuditIssue> {
        let mut issues = Vec::new();
        for id in tree.exposed_nodes_preorder() {
            let Some(node) = tree.get(id) else {
                continue;
            };
            if !node.role.is_interactive() || node.flags.is_disabled() {
                continue;
            }
            let validation = self.validate_hit_target(node.bounds);
            if !validation.passed {
                issues.push(HitTargetAuditIssue {
                    node_id: node.id,
                    role: node.role,
                    label: node.label.clone(),
                    validation,
                });
            }
        }
        issues.sort_by_key(|issue| issue.node_id);
        issues
    }

    /// Computes a deterministic BLAKE3 hash of the preferences state.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(A11Y_PREFERENCES_HASH_DOMAIN);
        hasher.write_f32(self.text_scale);
        hasher.write_bool(self.high_contrast);
        hasher.write_u32(self.color_blind_filter.discriminant());
        hasher.write_bool(self.reduced_motion);
        hasher.write_bool(self.screen_reader_enabled);
        hasher.write_u32(self.long_press_confirm_ms);
        hasher.write_f32(self.min_hit_target_px);
        hasher.finalize()
    }
}

/// Combined deterministic accessibility governor coordinating the semantic tree,
/// screen reader announcement queue, and assistive visual preferences.
#[derive(Clone, Debug, Default)]
pub struct AccessibilityRuntime {
    pub tree: A11yTree,
    pub announcements: AnnouncementQueue,
    pub preferences: AccessibilityPreferences,
}

impl AccessibilityRuntime {
    /// Creates a new runtime with default tree, announcement queue, and preferences.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a runtime with custom queue configuration and preferences.
    pub fn with_config(
        queue_config: AnnouncementQueueConfig,
        preferences: AccessibilityPreferences,
    ) -> Self {
        Self {
            tree: A11yTree::new(),
            announcements: AnnouncementQueue::new(queue_config),
            preferences,
        }
    }

    /// Commits pending tree mutations and, when `preferences.screen_reader_enabled()` is `true`,
    /// emits deterministic announcements for exposed live regions and focus changes.
    pub fn commit_and_announce(&mut self, tick: u64) -> A11yTreeDiff {
        let diff = self.tree.commit();
        if !self.preferences.screen_reader_enabled() {
            return diff;
        }

        // Collect live-region announcements from Added/Updated exposed nodes in canonical order.
        let mut live_requests: Vec<(A11yNodeId, A11yLivePoliteness, String)> = Vec::new();
        for entry in &diff.changes {
            match entry.kind {
                A11yDiffKind::Added | A11yDiffKind::Updated => {
                    if let Some(id) = entry.node_id
                        && self.tree.is_node_exposed(id)
                        && let Some(node) = self.tree.get(id)
                        && node.live != A11yLivePoliteness::Off
                    {
                        let phrase = node.announcement_phrase();
                        if !phrase.is_empty() {
                            live_requests.push((id, node.live, phrase));
                        }
                    }
                }
                A11yDiffKind::FocusChanged {
                    current: Some(focused_id),
                    ..
                } => {
                    if self.tree.is_node_exposed(focused_id)
                        && let Some(node) = self.tree.get(focused_id)
                    {
                        let phrase = node.announcement_phrase();
                        if !phrase.is_empty() {
                            let spoken = format!("{}, {}", phrase, node.role.as_str());
                            let _ = self.announcements.enqueue(
                                tick,
                                AnnouncementRequest::new(
                                    Some(focused_id),
                                    A11yLivePoliteness::Polite,
                                    spoken,
                                ),
                            );
                        }
                    }
                }
                A11yDiffKind::Removed | A11yDiffKind::FocusChanged { current: None, .. } => {}
            }
        }

        // Sort deterministically by (politeness ascending so Assertive runs last & preempts, then id).
        live_requests.sort_by(|a, b| match a.1.cmp(&b.1) {
            Ordering::Equal => a.0.cmp(&b.0),
            other => other,
        });

        for (id, politeness, phrase) in live_requests {
            let _ = self
                .announcements
                .enqueue(tick, AnnouncementRequest::new(Some(id), politeness, phrase));
        }

        diff
    }

    /// Runs hit-target compliance audit on the current tree using active preferences.
    pub fn audit_hit_targets(&self) -> Vec<HitTargetAuditIssue> {
        self.preferences.audit_tree_hit_targets(&self.tree)
    }

    /// Computes a combined deterministic BLAKE3 state hash across tree, queue, and preferences.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(A11Y_RUNTIME_HASH_DOMAIN);
        hasher.write_bytes(&self.tree.state_hash());
        hasher.write_bytes(&self.announcements.state_hash());
        hasher.write_bytes(&self.preferences.state_hash());
        hasher.finalize()
    }

    /// Returns the lowercase hex representation of [`Self::state_hash`].
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_rejects_self_parent_and_cycles_and_governs_orphans() {
        let mut tree = A11yTree::new();
        assert_eq!(
            tree.upsert_node(
                A11yNode::new(A11yNodeId::new(1), A11yRole::Window, "Root")
                    .with_parent(Some(A11yNodeId::new(1))),
            ),
            Err(A11yTreeError::SelfParent {
                node: A11yNodeId::new(1)
            })
        );

        assert!(
            !tree
                .upsert_node(A11yNode::new(A11yNodeId::ROOT, A11yRole::Window, "App"))
                .unwrap()
        );
        assert!(
            !tree
                .upsert_node(
                    A11yNode::new(A11yNodeId::new(10), A11yRole::Region, "Panel")
                        .with_parent(Some(A11yNodeId::ROOT))
                )
                .unwrap()
        );
        assert!(
            !tree
                .upsert_node(
                    A11yNode::new(A11yNodeId::new(20), A11yRole::Button, "Play")
                        .with_parent(Some(A11yNodeId::new(10)))
                )
                .unwrap()
        );

        // Reparenting ROOT under descendant 20 must be rejected as a cycle.
        assert_eq!(
            tree.reparent(A11yNodeId::ROOT, Some(A11yNodeId::new(20))),
            Err(A11yTreeError::CycleDetected {
                node: A11yNodeId::ROOT,
                parent: A11yNodeId::new(20),
            })
        );

        // Strict upsert rejects missing parent.
        assert_eq!(
            tree.upsert_node_strict(
                A11yNode::new(A11yNodeId::new(99), A11yRole::Label, "Orphan")
                    .with_parent(Some(A11yNodeId::new(777)))
            ),
            Err(A11yTreeError::MissingParent {
                node: A11yNodeId::new(99),
                parent: A11yNodeId::new(777),
            })
        );

        // Non-strict upsert allows deferred parent attachment and tracks orphans.
        assert!(
            !tree
                .upsert_node(
                    A11yNode::new(A11yNodeId::new(99), A11yRole::Label, "Orphan")
                        .with_parent(Some(A11yNodeId::new(777)))
                )
                .unwrap()
        );
        assert_eq!(tree.orphan_nodes(), vec![A11yNodeId::new(99)]);
        assert!(!tree.is_node_exposed(A11yNodeId::new(99)));

        // Reattaching orphans to Panel makes them exposed.
        assert_eq!(
            tree.attach_orphans_to(Some(A11yNodeId::new(10))).unwrap(),
            1
        );
        assert!(tree.orphan_nodes().is_empty());
        assert!(tree.is_node_exposed(A11yNodeId::new(99)));

        // Removing Panel turns its children into orphans, then pruning cleans them up.
        assert!(tree.remove_node(A11yNodeId::new(10)).is_some());
        assert_eq!(
            tree.orphan_nodes(),
            vec![A11yNodeId::new(20), A11yNodeId::new(99)]
        );
        let pruned = tree.prune_orphans();
        assert_eq!(pruned, vec![A11yNodeId::new(20), A11yNodeId::new(99)]);
        assert_eq!(tree.len(), 1);
    }

    #[test]
    fn modal_subtree_isolates_exposure_and_focus() {
        let mut tree = A11yTree::new();
        tree.upsert_node(A11yNode::new(A11yNodeId::ROOT, A11yRole::Window, "Main"))
            .unwrap();
        tree.upsert_node(
            A11yNode::new(A11yNodeId::new(1), A11yRole::Button, "Background")
                .with_parent(Some(A11yNodeId::ROOT)),
        )
        .unwrap();
        tree.upsert_node(
            A11yNode::new(A11yNodeId::new(2), A11yRole::Dialog, "Confirm")
                .with_parent(Some(A11yNodeId::ROOT))
                .with_flags(A11yStateFlags::MODAL)
                .with_modal_layer(1),
        )
        .unwrap();
        tree.upsert_node(
            A11yNode::new(A11yNodeId::new(3), A11yRole::Button, "OK")
                .with_parent(Some(A11yNodeId::new(2))),
        )
        .unwrap();

        assert_eq!(tree.active_modal_root(), Some(A11yNodeId::new(2)));
        assert!(!tree.is_node_exposed(A11yNodeId::new(1)));
        assert!(tree.is_node_exposed(A11yNodeId::new(2)));
        assert!(tree.is_node_exposed(A11yNodeId::new(3)));
        assert_eq!(
            tree.exposed_nodes_preorder(),
            vec![A11yNodeId::new(2), A11yNodeId::new(3)]
        );

        // Focus outside modal is rejected; focus inside modal is accepted.
        assert!(!tree.set_focus(Some(A11yNodeId::new(1))));
        assert!(tree.set_focus(Some(A11yNodeId::new(3))));
        assert_eq!(tree.focused(), Some(A11yNodeId::new(3)));

        // A higher-layer modal supersedes the first modal and clears stale focus.
        tree.upsert_node(
            A11yNode::new(A11yNodeId::new(4), A11yRole::Dialog, "Critical Alert")
                .with_parent(Some(A11yNodeId::ROOT))
                .with_flags(A11yStateFlags::MODAL)
                .with_modal_layer(2),
        )
        .unwrap();
        assert_eq!(tree.active_modal_root(), Some(A11yNodeId::new(4)));
        assert_eq!(tree.focused(), None);
        assert_eq!(tree.exposed_nodes_preorder(), vec![A11yNodeId::new(4)]);
    }

    #[test]
    fn announcement_queue_handles_fifo_dedup_assertive_preemption_and_backpressure() {
        let mut queue = AnnouncementQueue::new(AnnouncementQueueConfig {
            max_capacity: 2,
            dedup_window_ticks: 10,
            assertive_preempts_polite: true,
            max_audit_entries: 16,
        });

        assert_eq!(
            queue.enqueue(
                1,
                AnnouncementRequest::new(None, A11yLivePoliteness::Off, "Ignored")
            ),
            AnnouncementDecision::SuppressedOff
        );
        assert_eq!(
            queue.enqueue(
                1,
                AnnouncementRequest::new(None, A11yLivePoliteness::Polite, "   ")
            ),
            AnnouncementDecision::SuppressedEmpty
        );

        let d1 = queue.enqueue(
            10,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(1)),
                A11yLivePoliteness::Polite,
                "Saved",
            ),
        );
        assert_eq!(d1, AnnouncementDecision::Enqueued { seq: 1 });

        // Duplicate within window is throttled.
        assert_eq!(
            queue.enqueue(
                15,
                AnnouncementRequest::new(
                    Some(A11yNodeId::new(1)),
                    A11yLivePoliteness::Polite,
                    "Saved"
                ),
            ),
            AnnouncementDecision::Deduplicated { last_tick: 10 }
        );

        let d2 = queue.enqueue(
            16,
            AnnouncementRequest::new(
                Some(A11yNodeId::new(2)),
                A11yLivePoliteness::Polite,
                "Quest Updated",
            ),
        );
        assert_eq!(d2, AnnouncementDecision::Enqueued { seq: 2 });

        // Queue is full at capacity 2; another equal-priority Polite item is dropped by backpressure.
        assert_eq!(
            queue.enqueue(
                17,
                AnnouncementRequest::new(
                    Some(A11yNodeId::new(3)),
                    A11yLivePoliteness::Polite,
                    "Overflow",
                ),
            ),
            AnnouncementDecision::DroppedByBackpressure
        );

        // Assertive preempts both Polite entries.
        assert_eq!(
            queue.enqueue(
                18,
                AnnouncementRequest::new(
                    Some(A11yNodeId::new(9)),
                    A11yLivePoliteness::Assertive,
                    "Low Health!",
                ),
            ),
            AnnouncementDecision::PreemptedPolite {
                seq: 3,
                evicted_count: 2
            }
        );

        let popped = queue.pop_next().expect("assertive item");
        assert_eq!(popped.text, "Low Health!");
        assert!(queue.is_empty());

        // After dedup window expires (tick 20 - 10 == 10 >= 10), "Saved" is accepted again.
        assert_eq!(
            queue.enqueue(
                20,
                AnnouncementRequest::new(
                    Some(A11yNodeId::new(1)),
                    A11yLivePoliteness::Polite,
                    "Saved"
                ),
            ),
            AnnouncementDecision::Enqueued { seq: 4 }
        );
    }

    #[test]
    fn preferences_clamps_scales_and_validates_hit_targets() {
        let prefs = AccessibilityPreferences::new()
            .with_text_scale(5.0)
            .with_high_contrast(true)
            .with_color_blind_filter(ColorBlindFilterPreset::Deuteranopia)
            .with_reduced_motion(true)
            .with_screen_reader_enabled(true)
            .with_long_press_confirm_ms(50)
            .with_min_hit_target_px(48.0);

        assert_eq!(prefs.text_scale(), DEFAULT_TEXT_SCALE_MAX);
        assert_eq!(prefs.long_press_confirm_ms(), MIN_LONG_PRESS_CONFIRM_MS);
        assert_eq!(prefs.effective_animation_duration_ms(250), 0);
        assert!(prefs.is_long_press_confirmed(150));
        assert!(!prefs.is_long_press_confirmed(149));

        // NaN scale falls back to 1.0.
        let nan_prefs = AccessibilityPreferences::new().with_text_scale(f32::NAN);
        assert_eq!(nan_prefs.text_scale(), 1.0);

        // Font scaling respects clamp and 0.25 quantization.
        assert_eq!(prefs.scale_font_size(16.0, 12.0, 36.0), 36.0);
        assert_eq!(prefs.scale_font_size(12.0, 10.0, 40.0), 30.0);
        // Damped spacing: 1.0 + 0.5 * (2.5 - 1.0) = 1.75 => 8.0 * 1.75 = 14.0
        assert_eq!(prefs.scale_spacing(8.0, 24.0), 14.0);

        let small = prefs.validate_hit_target(A11yBounds::new(0.0, 0.0, 32.0, 48.0));
        assert!(!small.passed);
        assert_eq!(small.width_deficit_px, 16.0);
        assert_eq!(small.height_deficit_px, 0.0);

        let ok = prefs.validate_hit_target(A11yBounds::new(0.0, 0.0, 48.0, 52.0));
        assert!(ok.passed);
    }

    #[test]
    fn tree_hash_is_order_independent_and_diff_tracks_incremental_commits() {
        let nodes = vec![
            A11yNode::new(A11yNodeId::ROOT, A11yRole::Window, "Root"),
            A11yNode::new(A11yNodeId::new(1), A11yRole::Button, "Start")
                .with_parent(Some(A11yNodeId::ROOT))
                .with_sort_order(1)
                .with_bounds(A11yBounds::new(10.0, 20.0, 120.0, 48.0)),
            A11yNode::new(A11yNodeId::new(2), A11yRole::Slider, "Volume")
                .with_parent(Some(A11yNodeId::ROOT))
                .with_sort_order(2)
                .with_value(A11yValue::numeric_range(75.0, 0.0, 100.0, Some(5.0)))
                .with_bounds(A11yBounds::new(10.0, 80.0, 200.0, 48.0)),
        ];

        let mut tree_a = A11yTree::new();
        for n in &nodes {
            tree_a.upsert_node(n.clone()).unwrap();
        }
        assert!(tree_a.set_focus(Some(A11yNodeId::new(1))));

        let mut tree_b = A11yTree::new();
        for n in nodes.iter().rev() {
            tree_b.upsert_node(n.clone()).unwrap();
        }
        assert!(tree_b.set_focus(Some(A11yNodeId::new(1))));

        assert_eq!(tree_a.state_hash(), tree_b.state_hash());
        assert_eq!(tree_a.state_hash_hex(), tree_b.state_hash_hex());

        let diff1 = tree_a.commit();
        assert_eq!(diff1.changes.len(), 4); // 3 Added + 1 FocusChanged

        // Update slider value and move focus.
        tree_a
            .upsert_node(
                A11yNode::new(A11yNodeId::new(2), A11yRole::Slider, "Volume")
                    .with_parent(Some(A11yNodeId::ROOT))
                    .with_sort_order(2)
                    .with_value(A11yValue::numeric_range(50.0, 0.0, 100.0, Some(5.0)))
                    .with_bounds(A11yBounds::new(10.0, 80.0, 200.0, 48.0)),
            )
            .unwrap();
        assert!(tree_a.set_focus(Some(A11yNodeId::new(2))));

        let diff2 = tree_a.commit();
        assert_eq!(
            diff2.changes,
            vec![
                A11yDiffEntry {
                    node_id: Some(A11yNodeId::new(2)),
                    kind: A11yDiffKind::Updated,
                },
                A11yDiffEntry {
                    node_id: Some(A11yNodeId::new(2)),
                    kind: A11yDiffKind::FocusChanged {
                        previous: Some(A11yNodeId::new(1)),
                        current: Some(A11yNodeId::new(2)),
                    },
                },
            ]
        );
    }
}
