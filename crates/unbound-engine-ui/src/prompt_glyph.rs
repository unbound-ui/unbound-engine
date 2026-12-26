use std::collections::BTreeMap;

use unbound_engine_core::{DeterministicHasher, TimeMachineError};

use crate::stack::{UiInputSourceKind, UiScreenStack};
use crate::time_machine::{BinReader, BinWriter};

pub const DEFAULT_FALLBACK_GLYPH_ICON_ID: &str = "glyph.generic.unbound";

const MAX_GLYPH_ACTIONS: usize = 4096;
const MAX_GLYPH_BINDINGS_PER_ACTION: usize = 64;
const MAX_GLYPH_SLOTS: usize = 4096;
const MAX_GLYPH_TEXT_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PromptGlyphIconKind {
    KeyCap,
    MouseButton,
    FaceButton,
    ShoulderButton,
    Trigger,
    Dpad,
    Stick,
    TouchBadge,
    TextPill,
    #[default]
    Generic,
}

impl PromptGlyphIconKind {
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::KeyCap => "key_cap",
            Self::MouseButton => "mouse_button",
            Self::FaceButton => "face_button",
            Self::ShoulderButton => "shoulder_button",
            Self::Trigger => "trigger",
            Self::Dpad => "dpad",
            Self::Stick => "stick",
            Self::TouchBadge => "touch_badge",
            Self::TextPill => "text_pill",
            Self::Generic => "generic",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u64 {
        match self {
            Self::KeyCap => 1,
            Self::MouseButton => 2,
            Self::FaceButton => 3,
            Self::ShoulderButton => 4,
            Self::Trigger => 5,
            Self::Dpad => 6,
            Self::Stick => 7,
            Self::TouchBadge => 8,
            Self::TextPill => 9,
            Self::Generic => 10,
        }
    }

    const fn from_discriminant(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::KeyCap),
            2 => Some(Self::MouseButton),
            3 => Some(Self::FaceButton),
            4 => Some(Self::ShoulderButton),
            5 => Some(Self::Trigger),
            6 => Some(Self::Dpad),
            7 => Some(Self::Stick),
            8 => Some(Self::TouchBadge),
            9 => Some(Self::TextPill),
            10 => Some(Self::Generic),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PromptGlyphSpec {
    pub icon_id: String,
    pub label: String,
    pub accessible_label: String,
    pub icon_kind: PromptGlyphIconKind,
}

impl PromptGlyphSpec {
    #[must_use]
    pub fn new(
        icon_id: impl Into<String>,
        label: impl Into<String>,
        accessible_label: impl Into<String>,
    ) -> Self {
        Self {
            icon_id: icon_id.into(),
            label: label.into(),
            accessible_label: accessible_label.into(),
            icon_kind: PromptGlyphIconKind::Generic,
        }
    }

    #[must_use]
    pub const fn with_icon_kind(mut self, icon_kind: PromptGlyphIconKind) -> Self {
        self.icon_kind = icon_kind;
        self
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        write_len_prefixed_str(hasher, &self.icon_id);
        write_len_prefixed_str(hasher, &self.label);
        write_len_prefixed_str(hasher, &self.accessible_label);
        hasher.write_u64(self.icon_kind.discriminant());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PromptGlyphResolutionKind {
    Exact,
    CanonicalFamily,
    GenericGamepadFallback,
    KeyboardMouseFallback,
    ActionNameFallback,
}

impl PromptGlyphResolutionKind {
    #[must_use]
    pub const fn discriminant(self) -> u64 {
        match self {
            Self::Exact => 1,
            Self::CanonicalFamily => 2,
            Self::GenericGamepadFallback => 3,
            Self::KeyboardMouseFallback => 4,
            Self::ActionNameFallback => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedPromptGlyph {
    pub action: String,
    pub requested_source: UiInputSourceKind,
    pub resolved_source: UiInputSourceKind,
    pub resolution: PromptGlyphResolutionKind,
    pub icon_id: String,
    pub label: String,
    pub accessible_label: String,
    pub icon_kind: PromptGlyphIconKind,
    pub prompt_text: Option<String>,
    pub enabled: bool,
}

impl ResolvedPromptGlyph {
    #[must_use]
    pub fn full_accessible_text(&self) -> String {
        match self
            .prompt_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(prompt) => format!("{prompt} ({})", self.accessible_label),
            None => self.accessible_label.clone(),
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        write_len_prefixed_str(&mut hasher, &self.action);
        hasher.write_u64(self.requested_source.state_hash_discriminant());
        hasher.write_u64(self.resolved_source.state_hash_discriminant());
        hasher.write_u64(self.resolution.discriminant());
        write_len_prefixed_str(&mut hasher, &self.icon_id);
        write_len_prefixed_str(&mut hasher, &self.label);
        write_len_prefixed_str(&mut hasher, &self.accessible_label);
        hasher.write_u64(self.icon_kind.discriminant());
        write_opt_str(&mut hasher, self.prompt_text.as_deref());
        hasher.write_u64(u64::from(self.enabled));
        hasher.finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptGlyphStyleTable {
    entries: BTreeMap<String, BTreeMap<UiInputSourceKind, PromptGlyphSpec>>,
    fallback_icon_id: String,
}

impl Default for PromptGlyphStyleTable {
    fn default() -> Self {
        Self::with_standard_ui_defaults()
    }
}

impl PromptGlyphStyleTable {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            fallback_icon_id: DEFAULT_FALLBACK_GLYPH_ICON_ID.to_owned(),
        }
    }

    #[must_use]
    pub fn with_standard_ui_defaults() -> Self {
        let mut table = Self::new();
        table.register_standard_ui_defaults();
        table
    }

    pub fn set_fallback_icon_id(&mut self, icon_id: impl Into<String>) {
        let icon = icon_id.into();
        if !icon.trim().is_empty() {
            self.fallback_icon_id = icon;
        }
    }

    #[must_use]
    pub fn fallback_icon_id(&self) -> &str {
        &self.fallback_icon_id
    }

    pub fn register(
        &mut self,
        action: impl Into<String>,
        source: UiInputSourceKind,
        spec: PromptGlyphSpec,
    ) {
        let action_key = action.into();
        self.entries
            .entry(action_key)
            .or_default()
            .insert(source, spec);
    }

    pub fn register_action_set(
        &mut self,
        action: impl Into<String>,
        bindings: impl IntoIterator<Item = (UiInputSourceKind, PromptGlyphSpec)>,
    ) {
        let action_key = action.into();
        let map = self.entries.entry(action_key).or_default();
        for (source, spec) in bindings {
            map.insert(source, spec);
        }
    }

    pub fn remove_action(&mut self, action: &str) -> bool {
        self.entries.remove(action).is_some()
    }

    pub fn remove_binding(&mut self, action: &str, source: UiInputSourceKind) -> bool {
        let Some(map) = self.entries.get_mut(action) else {
            return false;
        };
        let removed = map.remove(&source).is_some();
        if map.is_empty() {
            self.entries.remove(action);
        }
        removed
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    #[must_use]
    pub fn has_action(&self, action: &str) -> bool {
        self.entries.contains_key(action)
    }

    #[must_use]
    pub fn action_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn resolve(&self, action: &str, source: UiInputSourceKind) -> ResolvedPromptGlyph {
        self.resolve_with_fallback(action, source, None, None, None, true)
    }

    #[must_use]
    pub fn resolve_with_fallback(
        &self,
        action: &str,
        source: UiInputSourceKind,
        prompt_text: Option<&str>,
        fallback_label: Option<&str>,
        accessible_hint: Option<&str>,
        enabled: bool,
    ) -> ResolvedPromptGlyph {
        if let Some(bindings) = self.entries.get(action) {
            if let Some(spec) = bindings.get(&source) {
                return build_resolved(
                    action,
                    source,
                    source,
                    PromptGlyphResolutionKind::Exact,
                    spec,
                    prompt_text,
                    accessible_hint,
                    enabled,
                );
            }

            let canonical = source.canonical_prompt_source();
            if canonical != source
                && let Some(spec) = bindings.get(&canonical)
            {
                return build_resolved(
                    action,
                    source,
                    canonical,
                    PromptGlyphResolutionKind::CanonicalFamily,
                    spec,
                    prompt_text,
                    accessible_hint,
                    enabled,
                );
            }

            if source.is_gamepad() {
                for fallback_src in [
                    UiInputSourceKind::GenericGamepad,
                    UiInputSourceKind::Gamepad,
                ] {
                    if let Some(spec) = bindings.get(&fallback_src) {
                        return build_resolved(
                            action,
                            source,
                            fallback_src,
                            PromptGlyphResolutionKind::GenericGamepadFallback,
                            spec,
                            prompt_text,
                            accessible_hint,
                            enabled,
                        );
                    }
                }
            }

            for fallback_src in [
                UiInputSourceKind::KeyboardMouse,
                UiInputSourceKind::Keyboard,
            ] {
                if let Some(spec) = bindings.get(&fallback_src) {
                    return build_resolved(
                        action,
                        source,
                        fallback_src,
                        PromptGlyphResolutionKind::KeyboardMouseFallback,
                        spec,
                        prompt_text,
                        accessible_hint,
                        enabled,
                    );
                }
            }
        }

        let canonical = source.canonical_prompt_source();
        let clean_label = fallback_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let trimmed = action.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            })
            .unwrap_or("Unbound");

        let accessible_label = accessible_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{clean_label} ({})", canonical.as_tag()));

        ResolvedPromptGlyph {
            action: action.to_owned(),
            requested_source: source,
            resolved_source: canonical,
            resolution: PromptGlyphResolutionKind::ActionNameFallback,
            icon_id: self.fallback_icon_id.clone(),
            label: clean_label.to_owned(),
            accessible_label,
            icon_kind: PromptGlyphIconKind::TextPill,
            prompt_text: prompt_text.map(ToOwned::to_owned),
            enabled,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        write_len_prefixed_str(&mut hasher, &self.fallback_icon_id);
        hasher.write_u64(self.entries.len() as u64);
        for (action, bindings) in &self.entries {
            write_len_prefixed_str(&mut hasher, action);
            hasher.write_u64(bindings.len() as u64);
            for (source, spec) in bindings {
                hasher.write_u64(source.state_hash_discriminant());
                spec.hash_into(&mut hasher);
            }
        }
        hasher.finish()
    }

    fn encode_binary(&self, writer: &mut BinWriter) {
        writer.write_str(&self.fallback_icon_id);
        writer.write_len(self.entries.len());
        for (action, bindings) in &self.entries {
            writer.write_str(action);
            writer.write_len(bindings.len());
            for (source, spec) in bindings {
                writer.write_u8(source.state_hash_discriminant() as u8);
                writer.write_str(&spec.icon_id);
                writer.write_str(&spec.label);
                writer.write_str(&spec.accessible_label);
                writer.write_u8(spec.icon_kind.discriminant() as u8);
            }
        }
    }

    fn decode_binary(reader: &mut BinReader<'_>) -> Result<Self, TimeMachineError> {
        let fallback_icon_id = reader.read_string(MAX_GLYPH_TEXT_BYTES)?;
        let action_count = reader.read_len(MAX_GLYPH_ACTIONS, "glyph_actions")?;
        let mut entries = BTreeMap::new();
        for _ in 0..action_count {
            let action = reader.read_string(MAX_GLYPH_TEXT_BYTES)?;
            let binding_count = reader.read_len(MAX_GLYPH_BINDINGS_PER_ACTION, "glyph_bindings")?;
            let mut bindings = BTreeMap::new();
            for _ in 0..binding_count {
                let raw_src = reader.read_u8()?;
                let source = UiInputSourceKind::from_discriminant(raw_src).ok_or_else(|| {
                    reader.err(format!("invalid glyph UiInputSourceKind tag: {raw_src}"))
                })?;
                let icon_id = reader.read_string(MAX_GLYPH_TEXT_BYTES)?;
                let label = reader.read_string(MAX_GLYPH_TEXT_BYTES)?;
                let accessible_label = reader.read_string(MAX_GLYPH_TEXT_BYTES)?;
                let raw_kind = reader.read_u8()?;
                let icon_kind =
                    PromptGlyphIconKind::from_discriminant(raw_kind).ok_or_else(|| {
                        reader.err(format!("invalid PromptGlyphIconKind tag: {raw_kind}"))
                    })?;
                bindings.insert(
                    source,
                    PromptGlyphSpec {
                        icon_id,
                        label,
                        accessible_label,
                        icon_kind,
                    },
                );
            }
            entries.insert(action, bindings);
        }
        Ok(Self {
            entries,
            fallback_icon_id,
        })
    }

    fn register_standard_ui_defaults(&mut self) {
        self.register_action_set(
            "ui.confirm",
            [
                (
                    UiInputSourceKind::KeyboardMouse,
                    PromptGlyphSpec::new("glyph.kb.enter", "Enter", "Enter key")
                        .with_icon_kind(PromptGlyphIconKind::KeyCap),
                ),
                (
                    UiInputSourceKind::Xbox,
                    PromptGlyphSpec::new("glyph.xbox.a", "A", "Xbox A button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::PlayStation,
                    PromptGlyphSpec::new("glyph.ps.cross", "Cross", "PlayStation Cross button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Nintendo,
                    PromptGlyphSpec::new("glyph.nintendo.a", "A", "Nintendo A button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Touch,
                    PromptGlyphSpec::new("glyph.touch.tap", "Tap", "Tap to confirm")
                        .with_icon_kind(PromptGlyphIconKind::TouchBadge),
                ),
                (
                    UiInputSourceKind::GenericGamepad,
                    PromptGlyphSpec::new("glyph.gamepad.south", "South", "Gamepad South button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
            ],
        );

        self.register_action_set(
            "ui.cancel",
            [
                (
                    UiInputSourceKind::KeyboardMouse,
                    PromptGlyphSpec::new("glyph.kb.esc", "Esc", "Escape key")
                        .with_icon_kind(PromptGlyphIconKind::KeyCap),
                ),
                (
                    UiInputSourceKind::Xbox,
                    PromptGlyphSpec::new("glyph.xbox.b", "B", "Xbox B button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::PlayStation,
                    PromptGlyphSpec::new("glyph.ps.circle", "Circle", "PlayStation Circle button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Nintendo,
                    PromptGlyphSpec::new("glyph.nintendo.b", "B", "Nintendo B button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Touch,
                    PromptGlyphSpec::new("glyph.touch.back", "Back", "Tap back button")
                        .with_icon_kind(PromptGlyphIconKind::TouchBadge),
                ),
                (
                    UiInputSourceKind::GenericGamepad,
                    PromptGlyphSpec::new("glyph.gamepad.east", "East", "Gamepad East button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
            ],
        );

        self.register_action_set(
            "ui.back",
            [
                (
                    UiInputSourceKind::KeyboardMouse,
                    PromptGlyphSpec::new("glyph.kb.esc", "Esc", "Escape key")
                        .with_icon_kind(PromptGlyphIconKind::KeyCap),
                ),
                (
                    UiInputSourceKind::Xbox,
                    PromptGlyphSpec::new("glyph.xbox.b", "B", "Xbox B button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::PlayStation,
                    PromptGlyphSpec::new("glyph.ps.circle", "Circle", "PlayStation Circle button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Nintendo,
                    PromptGlyphSpec::new("glyph.nintendo.b", "B", "Nintendo B button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Touch,
                    PromptGlyphSpec::new("glyph.touch.back", "Back", "Tap back button")
                        .with_icon_kind(PromptGlyphIconKind::TouchBadge),
                ),
                (
                    UiInputSourceKind::GenericGamepad,
                    PromptGlyphSpec::new("glyph.gamepad.east", "East", "Gamepad East button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
            ],
        );

        self.register_action_set(
            "ui.tab_prev",
            [
                (
                    UiInputSourceKind::KeyboardMouse,
                    PromptGlyphSpec::new("glyph.kb.q", "Q", "Q key")
                        .with_icon_kind(PromptGlyphIconKind::KeyCap),
                ),
                (
                    UiInputSourceKind::Xbox,
                    PromptGlyphSpec::new("glyph.xbox.lb", "LB", "Xbox Left Bumper")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
                (
                    UiInputSourceKind::PlayStation,
                    PromptGlyphSpec::new("glyph.ps.l1", "L1", "PlayStation L1 button")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
                (
                    UiInputSourceKind::Nintendo,
                    PromptGlyphSpec::new("glyph.nintendo.l", "L", "Nintendo L button")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
                (
                    UiInputSourceKind::Touch,
                    PromptGlyphSpec::new(
                        "glyph.touch.swipe_right",
                        "Prev",
                        "Swipe to previous tab",
                    )
                    .with_icon_kind(PromptGlyphIconKind::TouchBadge),
                ),
                (
                    UiInputSourceKind::GenericGamepad,
                    PromptGlyphSpec::new("glyph.gamepad.l1", "L1", "Gamepad Left Shoulder button")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
            ],
        );

        self.register_action_set(
            "ui.tab_next",
            [
                (
                    UiInputSourceKind::KeyboardMouse,
                    PromptGlyphSpec::new("glyph.kb.e", "E", "E key")
                        .with_icon_kind(PromptGlyphIconKind::KeyCap),
                ),
                (
                    UiInputSourceKind::Xbox,
                    PromptGlyphSpec::new("glyph.xbox.rb", "RB", "Xbox Right Bumper")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
                (
                    UiInputSourceKind::PlayStation,
                    PromptGlyphSpec::new("glyph.ps.r1", "R1", "PlayStation R1 button")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
                (
                    UiInputSourceKind::Nintendo,
                    PromptGlyphSpec::new("glyph.nintendo.r", "R", "Nintendo R button")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
                (
                    UiInputSourceKind::Touch,
                    PromptGlyphSpec::new("glyph.touch.swipe_left", "Next", "Swipe to next tab")
                        .with_icon_kind(PromptGlyphIconKind::TouchBadge),
                ),
                (
                    UiInputSourceKind::GenericGamepad,
                    PromptGlyphSpec::new("glyph.gamepad.r1", "R1", "Gamepad Right Shoulder button")
                        .with_icon_kind(PromptGlyphIconKind::ShoulderButton),
                ),
            ],
        );

        self.register_action_set(
            "ui.pause",
            [
                (
                    UiInputSourceKind::KeyboardMouse,
                    PromptGlyphSpec::new("glyph.kb.esc", "Esc", "Escape key")
                        .with_icon_kind(PromptGlyphIconKind::KeyCap),
                ),
                (
                    UiInputSourceKind::Xbox,
                    PromptGlyphSpec::new("glyph.xbox.menu", "Menu", "Xbox Menu button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::PlayStation,
                    PromptGlyphSpec::new(
                        "glyph.ps.options",
                        "Options",
                        "PlayStation Options button",
                    )
                    .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Nintendo,
                    PromptGlyphSpec::new("glyph.nintendo.plus", "+", "Nintendo Plus button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
                (
                    UiInputSourceKind::Touch,
                    PromptGlyphSpec::new("glyph.touch.pause", "Pause", "Tap pause button")
                        .with_icon_kind(PromptGlyphIconKind::TouchBadge),
                ),
                (
                    UiInputSourceKind::GenericGamepad,
                    PromptGlyphSpec::new("glyph.gamepad.start", "Start", "Gamepad Start button")
                        .with_icon_kind(PromptGlyphIconKind::FaceButton),
                ),
            ],
        );

        self.register_action_set(
            "ui.scroll",
            [
                (
                    UiInputSourceKind::KeyboardMouse,
                    PromptGlyphSpec::new("glyph.mouse.wheel", "Wheel", "Mouse scroll wheel")
                        .with_icon_kind(PromptGlyphIconKind::MouseButton),
                ),
                (
                    UiInputSourceKind::Xbox,
                    PromptGlyphSpec::new("glyph.xbox.rs", "RS", "Xbox Right Stick")
                        .with_icon_kind(PromptGlyphIconKind::Stick),
                ),
                (
                    UiInputSourceKind::PlayStation,
                    PromptGlyphSpec::new("glyph.ps.r3", "R-Stick", "PlayStation Right Stick")
                        .with_icon_kind(PromptGlyphIconKind::Stick),
                ),
                (
                    UiInputSourceKind::Nintendo,
                    PromptGlyphSpec::new(
                        "glyph.nintendo.rstick",
                        "R-Stick",
                        "Nintendo Right Stick",
                    )
                    .with_icon_kind(PromptGlyphIconKind::Stick),
                ),
                (
                    UiInputSourceKind::Touch,
                    PromptGlyphSpec::new("glyph.touch.drag", "Drag", "Drag to scroll")
                        .with_icon_kind(PromptGlyphIconKind::TouchBadge),
                ),
                (
                    UiInputSourceKind::GenericGamepad,
                    PromptGlyphSpec::new("glyph.gamepad.rstick", "R-Stick", "Gamepad Right Stick")
                        .with_icon_kind(PromptGlyphIconKind::Stick),
                ),
            ],
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PromptGlyphSlot {
    pub slot_id: String,
    pub action: String,
    pub prompt_text: Option<String>,
    pub fallback_label: Option<String>,
    pub accessible_hint: Option<String>,
    pub visible: bool,
    pub enabled: bool,
    pub order: i32,
}

impl PromptGlyphSlot {
    #[must_use]
    pub fn new(slot_id: impl Into<String>, action: impl Into<String>) -> Self {
        Self {
            slot_id: slot_id.into(),
            action: action.into(),
            prompt_text: None,
            fallback_label: None,
            accessible_hint: None,
            visible: true,
            enabled: true,
            order: 0,
        }
    }

    #[must_use]
    pub fn with_prompt_text(mut self, text: impl Into<String>) -> Self {
        self.prompt_text = Some(text.into());
        self
    }

    #[must_use]
    pub fn with_fallback_label(mut self, label: impl Into<String>) -> Self {
        self.fallback_label = Some(label.into());
        self
    }

    #[must_use]
    pub fn with_accessible_hint(mut self, hint: impl Into<String>) -> Self {
        self.accessible_hint = Some(hint.into());
        self
    }

    #[must_use]
    pub const fn with_visible(mut self, visible: bool) -> Self {
        self.visible = visible;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_order(mut self, order: i32) -> Self {
        self.order = order;
        self
    }

    #[must_use]
    pub fn resolve(&self, state: &ActivePromptGlyphState) -> ResolvedPromptGlyph {
        state.style_table.resolve_with_fallback(
            &self.action,
            state.active_source,
            self.prompt_text.as_deref(),
            self.fallback_label.as_deref(),
            self.accessible_hint.as_deref(),
            self.enabled,
        )
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_into(&mut hasher);
        hasher.finish()
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        write_len_prefixed_str(hasher, &self.slot_id);
        write_len_prefixed_str(hasher, &self.action);
        write_opt_str(hasher, self.prompt_text.as_deref());
        write_opt_str(hasher, self.fallback_label.as_deref());
        write_opt_str(hasher, self.accessible_hint.as_deref());
        hasher.write_u64(u64::from(self.visible));
        hasher.write_u64(u64::from(self.enabled));
        hasher.write_u64(self.order as i64 as u64);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePromptGlyphSnapshot {
    active_source: UiInputSourceKind,
    revision: u64,
    style_table: PromptGlyphStyleTable,
    slots: BTreeMap<String, PromptGlyphSlot>,
}

impl ActivePromptGlyphSnapshot {
    #[must_use]
    pub const fn active_source(&self) -> UiInputSourceKind {
        self.active_source
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }
}

#[derive(Debug, Clone, Default)]
struct VisibleSlotsCache {
    revision: Option<u64>,
    slots: Vec<(String, ResolvedPromptGlyph)>,
}

impl VisibleSlotsCache {
    fn invalidate(&mut self) {
        self.revision = None;
    }
}

impl PartialEq for VisibleSlotsCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for VisibleSlotsCache {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePromptGlyphState {
    active_source: UiInputSourceKind,
    revision: u64,
    style_table: PromptGlyphStyleTable,
    slots: BTreeMap<String, PromptGlyphSlot>,
    visible_cache: VisibleSlotsCache,
}

impl Default for ActivePromptGlyphState {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivePromptGlyphState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_source: UiInputSourceKind::KeyboardMouse,
            revision: 0,
            style_table: PromptGlyphStyleTable::with_standard_ui_defaults(),
            slots: BTreeMap::new(),
            visible_cache: VisibleSlotsCache::default(),
        }
    }

    #[must_use]
    pub fn with_style_table(style_table: PromptGlyphStyleTable) -> Self {
        Self {
            active_source: UiInputSourceKind::KeyboardMouse,
            revision: 0,
            style_table,
            slots: BTreeMap::new(),
            visible_cache: VisibleSlotsCache::default(),
        }
    }

    #[must_use]
    pub const fn active_source(&self) -> UiInputSourceKind {
        self.active_source
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn set_active_source(&mut self, source: UiInputSourceKind) -> bool {
        if self.active_source == source {
            return false;
        }
        self.active_source = source;
        self.revision = self.revision.wrapping_add(1);
        true
    }

    pub fn sync_from_stack(&mut self, stack: &UiScreenStack) -> bool {
        self.set_active_source(stack.input_source().canonical_prompt_source())
    }

    #[must_use]
    pub const fn style_table(&self) -> &PromptGlyphStyleTable {
        &self.style_table
    }

    pub fn style_table_mut(&mut self) -> &mut PromptGlyphStyleTable {
        self.revision = self.revision.wrapping_add(1);
        self.visible_cache.invalidate();
        &mut self.style_table
    }

    pub fn register_glyph(
        &mut self,
        action: impl Into<String>,
        source: UiInputSourceKind,
        spec: PromptGlyphSpec,
    ) {
        self.style_table.register(action, source, spec);
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn upsert_slot(&mut self, slot: PromptGlyphSlot) {
        self.slots.insert(slot.slot_id.clone(), slot);
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn remove_slot(&mut self, slot_id: &str) -> Option<PromptGlyphSlot> {
        let removed = self.slots.remove(slot_id);
        if removed.is_some() {
            self.revision = self.revision.wrapping_add(1);
        }
        removed
    }

    pub fn clear_slots(&mut self) {
        if !self.slots.is_empty() {
            self.slots.clear();
            self.revision = self.revision.wrapping_add(1);
        }
    }

    #[must_use]
    pub fn slot(&self, slot_id: &str) -> Option<&PromptGlyphSlot> {
        self.slots.get(slot_id)
    }

    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn resolve_action(&self, action: &str) -> ResolvedPromptGlyph {
        self.style_table.resolve(action, self.active_source)
    }

    #[must_use]
    pub fn resolve_action_for_source(
        &self,
        action: &str,
        source: UiInputSourceKind,
    ) -> ResolvedPromptGlyph {
        self.style_table.resolve(action, source)
    }

    #[must_use]
    pub fn resolve_slot(&self, slot_id: &str) -> Option<ResolvedPromptGlyph> {
        self.slots.get(slot_id).map(|slot| slot.resolve(self))
    }

    #[must_use]
    pub fn resolve_visible_slots(&self) -> Vec<(String, ResolvedPromptGlyph)> {
        if self.visible_cache.revision == Some(self.revision) {
            return self.visible_cache.slots.clone();
        }
        let mut visible: Vec<&PromptGlyphSlot> =
            self.slots.values().filter(|slot| slot.visible).collect();
        visible.sort_unstable_by(|a, b| {
            a.order
                .cmp(&b.order)
                .then_with(|| a.slot_id.cmp(&b.slot_id))
        });
        visible
            .into_iter()
            .map(|slot| (slot.slot_id.clone(), slot.resolve(self)))
            .collect()
    }

    #[must_use]
    pub fn resolve_visible_slots_cached(&mut self) -> &[(String, ResolvedPromptGlyph)] {
        if self.visible_cache.revision != Some(self.revision) {
            self.rebuild_visible_slots_cache();
        }
        &self.visible_cache.slots
    }

    #[must_use]
    pub fn cached_visible_slots(&self) -> Option<&[(String, ResolvedPromptGlyph)]> {
        if self.visible_cache.revision == Some(self.revision) {
            Some(&self.visible_cache.slots)
        } else {
            None
        }
    }

    fn rebuild_visible_slots_cache(&mut self) {
        let mut resolved = core::mem::take(&mut self.visible_cache.slots);
        resolved.clear();
        let mut visible: Vec<&PromptGlyphSlot> =
            self.slots.values().filter(|slot| slot.visible).collect();
        visible.sort_unstable_by(|a, b| {
            a.order
                .cmp(&b.order)
                .then_with(|| a.slot_id.cmp(&b.slot_id))
        });
        resolved.reserve(visible.len());
        for slot in visible {
            resolved.push((slot.slot_id.clone(), slot.resolve(self)));
        }
        self.visible_cache.slots = resolved;
        self.visible_cache.revision = Some(self.revision);
    }

    #[must_use]
    pub fn capture_pie_snapshot(&self) -> ActivePromptGlyphSnapshot {
        ActivePromptGlyphSnapshot {
            active_source: self.active_source,
            revision: self.revision,
            style_table: self.style_table.clone(),
            slots: self.slots.clone(),
        }
    }

    pub fn reset_pie_state(&mut self) {
        self.slots.clear();
        self.active_source = UiInputSourceKind::KeyboardMouse;
        self.revision = 0;
        self.visible_cache.invalidate();
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &ActivePromptGlyphSnapshot) {
        self.active_source = snapshot.active_source;
        self.revision = snapshot.revision;
        self.style_table = snapshot.style_table.clone();
        self.slots = snapshot.slots.clone();
        self.visible_cache.invalidate();
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.active_source.state_hash_discriminant());
        hasher.write_u64(self.revision);
        hasher.write_u64(self.style_table.state_hash());
        hasher.write_u64(self.slots.len() as u64);
        for slot in self.slots.values() {
            slot.hash_into(&mut hasher);
        }
        hasher.finish()
    }

    pub(crate) fn encode_binary(&self, writer: &mut BinWriter) {
        writer.write_u8(self.active_source.state_hash_discriminant() as u8);
        writer.write_u64(self.revision);
        self.style_table.encode_binary(writer);
        writer.write_len(self.slots.len());
        for slot in self.slots.values() {
            writer.write_str(&slot.slot_id);
            writer.write_str(&slot.action);
            writer.write_opt_str(slot.prompt_text.as_deref());
            writer.write_opt_str(slot.fallback_label.as_deref());
            writer.write_opt_str(slot.accessible_hint.as_deref());
            writer.write_bool(slot.visible);
            writer.write_bool(slot.enabled);
            writer.write_i32(slot.order);
        }
    }

    pub(crate) fn decode_binary(reader: &mut BinReader<'_>) -> Result<Self, TimeMachineError> {
        let raw_source = reader.read_u8()?;
        let active_source = UiInputSourceKind::from_discriminant(raw_source)
            .ok_or_else(|| reader.err(format!("invalid active_source tag: {raw_source}")))?;
        let revision = reader.read_u64()?;
        let style_table = PromptGlyphStyleTable::decode_binary(reader)?;
        let slot_count = reader.read_len(MAX_GLYPH_SLOTS, "glyph_slots")?;
        let mut slots = BTreeMap::new();
        for _ in 0..slot_count {
            let slot_id = reader.read_string(MAX_GLYPH_TEXT_BYTES)?;
            let action = reader.read_string(MAX_GLYPH_TEXT_BYTES)?;
            let prompt_text = reader.read_opt_string(MAX_GLYPH_TEXT_BYTES)?;
            let fallback_label = reader.read_opt_string(MAX_GLYPH_TEXT_BYTES)?;
            let accessible_hint = reader.read_opt_string(MAX_GLYPH_TEXT_BYTES)?;
            let visible = reader.read_bool()?;
            let enabled = reader.read_bool()?;
            let order = reader.read_i32()?;
            slots.insert(
                slot_id.clone(),
                PromptGlyphSlot {
                    slot_id,
                    action,
                    prompt_text,
                    fallback_label,
                    accessible_hint,
                    visible,
                    enabled,
                    order,
                },
            );
        }
        Ok(Self {
            active_source,
            revision,
            style_table,
            slots,
            visible_cache: VisibleSlotsCache::default(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn build_resolved(
    action: &str,
    requested_source: UiInputSourceKind,
    resolved_source: UiInputSourceKind,
    resolution: PromptGlyphResolutionKind,
    spec: &PromptGlyphSpec,
    prompt_text: Option<&str>,
    accessible_hint: Option<&str>,
    enabled: bool,
) -> ResolvedPromptGlyph {
    let accessible_label = accessible_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| spec.accessible_label.clone());
    ResolvedPromptGlyph {
        action: action.to_owned(),
        requested_source,
        resolved_source,
        resolution,
        icon_id: spec.icon_id.clone(),
        label: spec.label.clone(),
        accessible_label,
        icon_kind: spec.icon_kind,
        prompt_text: prompt_text.map(ToOwned::to_owned),
        enabled,
    }
}

fn write_len_prefixed_str(hasher: &mut DeterministicHasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn write_opt_str(hasher: &mut DeterministicHasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.write_u64(1);
            write_len_prefixed_str(hasher, text);
        }
        None => hasher.write_u64(0),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ActivePromptGlyphState, DEFAULT_FALLBACK_GLYPH_ICON_ID, PromptGlyphIconKind,
        PromptGlyphResolutionKind, PromptGlyphSlot, PromptGlyphSpec, PromptGlyphStyleTable,
    };
    use crate::stack::{UiInputSourceKind, UiScreenStack};

    #[test]
    fn style_table_mutation_and_hash_sensitivity() {
        let mut table = PromptGlyphStyleTable::with_standard_ui_defaults();
        assert!(table.has_action("ui.confirm"));
        assert!(table.action_count() >= 7);
        let h0 = table.state_hash();

        table.set_fallback_icon_id("glyph.custom.fallback");
        assert_eq!(table.fallback_icon_id(), "glyph.custom.fallback");
        let h1 = table.state_hash();
        assert_ne!(h0, h1);

        table.set_fallback_icon_id("   ");
        assert_eq!(table.fallback_icon_id(), "glyph.custom.fallback");

        assert!(table.remove_binding("ui.confirm", UiInputSourceKind::Nintendo));
        assert!(!table.remove_binding("ui.confirm", UiInputSourceKind::Nintendo));
        let fallback_nintendo = table.resolve("ui.confirm", UiInputSourceKind::Nintendo);
        assert_eq!(
            fallback_nintendo.resolution,
            PromptGlyphResolutionKind::GenericGamepadFallback
        );
        assert_eq!(fallback_nintendo.icon_id, "glyph.gamepad.south");

        assert!(table.remove_action("ui.confirm"));
        assert!(!table.has_action("ui.confirm"));
        let missing = table.resolve("ui.confirm", UiInputSourceKind::Xbox);
        assert_eq!(
            missing.resolution,
            PromptGlyphResolutionKind::ActionNameFallback
        );
        assert_eq!(missing.icon_id, "glyph.custom.fallback");

        table.clear();
        assert_eq!(table.action_count(), 0);
    }

    #[test]
    fn active_state_sync_from_stack_and_slot_lifecycle() {
        let mut stack = UiScreenStack::new();
        let mut state = ActivePromptGlyphState::new();
        assert_eq!(
            state.style_table().fallback_icon_id(),
            DEFAULT_FALLBACK_GLYPH_ICON_ID
        );

        assert!(!state.sync_from_stack(&stack));

        stack.set_input_source(UiInputSourceKind::PlayStation);
        assert!(state.sync_from_stack(&stack));
        assert_eq!(state.active_source(), UiInputSourceKind::PlayStation);

        state.register_glyph(
            "ui.inspect",
            UiInputSourceKind::PlayStation,
            PromptGlyphSpec::new("glyph.ps.triangle", "Triangle", "PlayStation Triangle")
                .with_icon_kind(PromptGlyphIconKind::FaceButton),
        );
        state.upsert_slot(PromptGlyphSlot::new("inspect", "ui.inspect"));
        let resolved = state.resolve_slot("inspect").expect("inspect slot");
        assert_eq!(resolved.label, "Triangle");
        assert_eq!(resolved.icon_kind, PromptGlyphIconKind::FaceButton);
        assert_eq!(resolved.icon_kind.as_tag(), "face_button");

        let removed = state.remove_slot("inspect");
        assert!(removed.is_some());
        assert!(state.slot("inspect").is_none());
        assert_eq!(state.slot_count(), 0);
    }
}
