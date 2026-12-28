use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const SETTINGS_PROFILE_OVERRIDE_STACK_STATE_DOMAIN: &[u8] =
    b"unbound.persist.settings_profile_override_stack.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SettingLayer {
    EngineDefault,
    HardwareTier,
    UserProfile,
    SessionOverride,
}

impl SettingLayer {
    #[must_use]
    pub const fn priority_rank(self) -> u8 {
        match self {
            Self::EngineDefault => 0,
            Self::HardwareTier => 1,
            Self::UserProfile => 2,
            Self::SessionOverride => 3,
        }
    }

    #[must_use]
    pub const fn tag(self) -> u8 {
        self.priority_rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SettingValueKind {
    Bool,
    Int,
    RatioBps,
    Text,
}

impl SettingValueKind {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Bool => 0,
            Self::Int => 1,
            Self::RatioBps => 2,
            Self::Text => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SettingValue {
    Bool(bool),
    Int(i64),
    RatioBps(u32),
    Text(String),
}

impl SettingValue {
    #[must_use]
    pub const fn kind(&self) -> SettingValueKind {
        match self {
            Self::Bool(_) => SettingValueKind::Bool,
            Self::Int(_) => SettingValueKind::Int,
            Self::RatioBps(_) => SettingValueKind::RatioBps,
            Self::Text(_) => SettingValueKind::Text,
        }
    }

    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            Self::Int(_) | Self::RatioBps(_) | Self::Text(_) => None,
        }
    }

    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::Bool(_) | Self::RatioBps(_) | Self::Text(_) => None,
        }
    }

    #[must_use]
    pub const fn as_ratio_bps(&self) -> Option<u32> {
        match self {
            Self::RatioBps(v) => Some(*v),
            Self::Bool(_) | Self::Int(_) | Self::Text(_) => None,
        }
    }

    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(v) => Some(v.as_str()),
            Self::Bool(_) | Self::Int(_) | Self::RatioBps(_) => None,
        }
    }

    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&[self.kind().tag()]);
        match self {
            Self::Bool(v) => {
                hasher.update(&[u8::from(*v)]);
            }
            Self::Int(v) => {
                hasher.update(&v.to_le_bytes());
            }
            Self::RatioBps(v) => {
                hasher.update(&v.to_le_bytes());
            }
            Self::Text(v) => {
                hash_str(hasher, v);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingConstraint {
    pub expected_kind: SettingValueKind,
    pub int_range: Option<(i64, i64)>,
    pub locked: bool,
}

impl SettingConstraint {
    #[must_use]
    pub const fn new(expected_kind: SettingValueKind) -> Self {
        Self {
            expected_kind,
            int_range: None,
            locked: false,
        }
    }

    #[must_use]
    pub const fn with_int_range(mut self, min: i64, max: i64) -> Self {
        self.int_range = Some((min, max));
        self
    }

    #[must_use]
    pub const fn with_locked(mut self, locked: bool) -> Self {
        self.locked = locked;
        self
    }

    #[must_use]
    pub const fn bool_constraint(locked: bool) -> Self {
        Self {
            expected_kind: SettingValueKind::Bool,
            int_range: None,
            locked,
        }
    }

    #[must_use]
    pub const fn int_constraint(int_range: Option<(i64, i64)>, locked: bool) -> Self {
        Self {
            expected_kind: SettingValueKind::Int,
            int_range,
            locked,
        }
    }

    #[must_use]
    pub const fn ratio_bps_constraint(int_range: Option<(i64, i64)>, locked: bool) -> Self {
        Self {
            expected_kind: SettingValueKind::RatioBps,
            int_range,
            locked,
        }
    }

    #[must_use]
    pub const fn text_constraint(locked: bool) -> Self {
        Self {
            expected_kind: SettingValueKind::Text,
            int_range: None,
            locked,
        }
    }

    fn validate_schema(&self, key: &str) -> Result<(), SettingsError> {
        if let Some((min, max)) = self.int_range
            && min > max
        {
            return Err(SettingsError::InvalidRange {
                key: key.to_owned(),
                min,
                max,
            });
        }
        Ok(())
    }

    fn validate_value(&self, key: &str, value: &SettingValue) -> Result<(), SettingsError> {
        let actual = value.kind();
        if actual != self.expected_kind {
            return Err(SettingsError::TypeMismatch {
                key: key.to_owned(),
                expected: self.expected_kind,
                actual,
            });
        }

        if let Some((min, max)) = self.int_range {
            match *value {
                SettingValue::Int(v) if v < min || v > max => {
                    return Err(SettingsError::OutOfRange {
                        key: key.to_owned(),
                        value: v,
                        min,
                        max,
                    });
                }
                SettingValue::RatioBps(v) => {
                    let v_i64 = i64::from(v);
                    if v_i64 < min || v_i64 > max {
                        return Err(SettingsError::OutOfRange {
                            key: key.to_owned(),
                            value: v_i64,
                            min,
                            max,
                        });
                    }
                }
                SettingValue::Bool(_) | SettingValue::Int(_) | SettingValue::Text(_) => {}
            }
        }

        Ok(())
    }

    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&[self.expected_kind.tag()]);
        match self.int_range {
            Some((min, max)) => {
                hasher.update(&[1]);
                hasher.update(&min.to_le_bytes());
                hasher.update(&max.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&[u8::from(self.locked)]);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettingsError {
    EmptyKey,
    DuplicateKey {
        key: String,
    },
    UnknownKey {
        key: String,
    },
    InvalidRange {
        key: String,
        min: i64,
        max: i64,
    },
    TypeMismatch {
        key: String,
        expected: SettingValueKind,
        actual: SettingValueKind,
    },
    OutOfRange {
        key: String,
        value: i64,
        min: i64,
        max: i64,
    },
    LockedSetting {
        key: String,
        layer: SettingLayer,
    },
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey => f.write_str("setting key must not be empty"),
            Self::DuplicateKey { key } => write!(f, "setting key '{key}' is already registered"),
            Self::UnknownKey { key } => write!(f, "setting key '{key}' is not registered"),
            Self::InvalidRange { key, min, max } => write!(
                f,
                "setting '{key}' has invalid integer range ({min}..={max})"
            ),
            Self::TypeMismatch {
                key,
                expected,
                actual,
            } => write!(
                f,
                "setting '{key}' expects value kind {expected:?}, got {actual:?}"
            ),
            Self::OutOfRange {
                key,
                value,
                min,
                max,
            } => write!(
                f,
                "setting '{key}' value {value} is out of allowed range [{min}, {max}]"
            ),
            Self::LockedSetting { key, layer } => write!(
                f,
                "setting '{key}' is read-only locked and cannot be written at layer {layer:?}"
            ),
        }
    }
}

impl std::error::Error for SettingsError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSetting {
    pub value: SettingValue,
    pub source_layer: SettingLayer,
    pub is_dirty_from_baseline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsDiffEntry {
    pub key: String,
    pub previous: Option<SettingValue>,
    pub next: Option<SettingValue>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SettingsProfileOverrideStackState {
    schemas: BTreeMap<String, SettingConstraint>,
    engine_default: BTreeMap<String, SettingValue>,
    hardware_tier: BTreeMap<String, SettingValue>,
    user_profile: BTreeMap<String, SettingValue>,
    session_override: BTreeMap<String, SettingValue>,
    staged_user_changes: BTreeMap<String, SettingValue>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsProfileOverrideStack {
    state: SettingsProfileOverrideStackState,
    pie_snapshot: Option<SettingsProfileOverrideStackState>,
}

impl SettingsProfileOverrideStack {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_schema(
        &mut self,
        key: impl Into<String>,
        default: SettingValue,
        constraint: SettingConstraint,
    ) -> Result<(), SettingsError> {
        let key = key.into();
        if key.is_empty() {
            return Err(SettingsError::EmptyKey);
        }
        if self.state.schemas.contains_key(&key) {
            return Err(SettingsError::DuplicateKey { key });
        }
        constraint.validate_schema(&key)?;
        constraint.validate_value(&key, &default)?;

        self.state.schemas.insert(key.clone(), constraint);
        self.state.engine_default.insert(key, default);
        Ok(())
    }

    pub fn apply_hardware_tier(
        &mut self,
        entries: BTreeMap<String, SettingValue>,
    ) -> Vec<SettingsError> {
        self.state.hardware_tier.clear();
        let mut errors = Vec::new();
        for (key, value) in entries {
            match self.validate_write(SettingLayer::HardwareTier, &key, &value) {
                Ok(()) => {
                    self.state.hardware_tier.insert(key, value);
                }
                Err(err) => {
                    errors.push(err);
                }
            }
        }
        errors
    }

    pub fn set(
        &mut self,
        layer: SettingLayer,
        key: &str,
        value: SettingValue,
    ) -> Result<(), SettingsError> {
        self.validate_write(layer, key, &value)?;
        self.layer_map_mut(layer).insert(key.to_owned(), value);
        Ok(())
    }

    pub fn unset(&mut self, layer: SettingLayer, key: &str) -> bool {
        if layer == SettingLayer::EngineDefault {
            return false;
        }
        let Some(constraint) = self.state.schemas.get(key) else {
            return false;
        };
        if constraint.locked {
            return false;
        }
        self.layer_map_mut(layer).remove(key).is_some()
    }

    pub fn stage_user_change(
        &mut self,
        key: &str,
        value: SettingValue,
    ) -> Result<(), SettingsError> {
        self.validate_write(SettingLayer::UserProfile, key, &value)?;
        self.state.staged_user_changes.insert(key.to_owned(), value);
        Ok(())
    }

    pub fn commit_staged(&mut self) -> Vec<SettingsDiffEntry> {
        let staged = std::mem::take(&mut self.state.staged_user_changes);
        let mut diffs = Vec::new();
        for (key, next) in staged {
            let previous = self.state.user_profile.insert(key.clone(), next.clone());
            if previous.as_ref() != Some(&next) {
                diffs.push(SettingsDiffEntry {
                    key,
                    previous,
                    next: Some(next),
                });
            }
        }
        diffs
    }

    pub fn rollback_staged(&mut self) -> usize {
        let count = self.state.staged_user_changes.len();
        self.state.staged_user_changes.clear();
        count
    }

    #[must_use]
    pub fn resolve(&self, key: &str) -> Option<ResolvedSetting> {
        if !self.state.schemas.contains_key(key) {
            return None;
        }

        let baseline = self.baseline_value(key)?;
        let (value, source_layer) = if let Some(val) = self.state.session_override.get(key) {
            (val, SettingLayer::SessionOverride)
        } else if let Some(val) = self.state.user_profile.get(key) {
            (val, SettingLayer::UserProfile)
        } else if let Some(val) = self.state.hardware_tier.get(key) {
            (val, SettingLayer::HardwareTier)
        } else {
            (
                self.state.engine_default.get(key)?,
                SettingLayer::EngineDefault,
            )
        };

        Some(ResolvedSetting {
            value: value.clone(),
            source_layer,
            is_dirty_from_baseline: value != baseline,
        })
    }

    #[must_use]
    pub fn resolve_all(&self) -> BTreeMap<String, ResolvedSetting> {
        let mut resolved = BTreeMap::new();
        for key in self.state.schemas.keys() {
            if let Some(entry) = self.resolve(key) {
                resolved.insert(key.clone(), entry);
            }
        }
        resolved
    }

    #[must_use]
    pub fn export_dirty_user_profile(&self) -> BTreeMap<String, SettingValue> {
        let mut dirty = BTreeMap::new();
        for (key, user_value) in &self.state.user_profile {
            if self.baseline_value(key) != Some(user_value) {
                dirty.insert(key.clone(), user_value.clone());
            }
        }
        dirty
    }

    #[must_use]
    pub fn schema(&self, key: &str) -> Option<&SettingConstraint> {
        self.state.schemas.get(key)
    }

    #[must_use]
    pub fn schema_len(&self) -> usize {
        self.state.schemas.len()
    }

    #[must_use]
    pub const fn layer_entries(&self, layer: SettingLayer) -> &BTreeMap<String, SettingValue> {
        match layer {
            SettingLayer::EngineDefault => &self.state.engine_default,
            SettingLayer::HardwareTier => &self.state.hardware_tier,
            SettingLayer::UserProfile => &self.state.user_profile,
            SettingLayer::SessionOverride => &self.state.session_override,
        }
    }

    #[must_use]
    pub const fn staged_changes(&self) -> &BTreeMap<String, SettingValue> {
        &self.state.staged_user_changes
    }

    #[must_use]
    pub fn staged_len(&self) -> usize {
        self.state.staged_user_changes.len()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SETTINGS_PROFILE_OVERRIDE_STACK_STATE_DOMAIN);

        hasher.update(b"\0schemas\0");
        let schema_count = u64::try_from(self.state.schemas.len()).unwrap_or(u64::MAX);
        hasher.update(&schema_count.to_le_bytes());
        for (key, constraint) in &self.state.schemas {
            hash_str(&mut hasher, key);
            constraint.hash_into(&mut hasher);
        }

        hasher.update(b"\0engine_default\0");
        hash_layer(&mut hasher, &self.state.engine_default);

        hasher.update(b"\0hardware_tier\0");
        hash_layer(&mut hasher, &self.state.hardware_tier);

        hasher.update(b"\0user_profile\0");
        hash_layer(&mut hasher, &self.state.user_profile);

        hasher.update(b"\0session_override\0");
        hash_layer(&mut hasher, &self.state.session_override);

        hasher.update(b"\0staged_user_changes\0");
        hash_layer(&mut hasher, &self.state.staged_user_changes);

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.state.session_override.clear();
        self.state.staged_user_changes.clear();
    }

    fn baseline_value(&self, key: &str) -> Option<&SettingValue> {
        self.state
            .hardware_tier
            .get(key)
            .or_else(|| self.state.engine_default.get(key))
    }

    fn validate_write(
        &self,
        layer: SettingLayer,
        key: &str,
        value: &SettingValue,
    ) -> Result<(), SettingsError> {
        let Some(constraint) = self.state.schemas.get(key) else {
            return Err(SettingsError::UnknownKey {
                key: key.to_owned(),
            });
        };
        if constraint.locked {
            return Err(SettingsError::LockedSetting {
                key: key.to_owned(),
                layer,
            });
        }
        constraint.validate_value(key, value)
    }

    fn layer_map_mut(&mut self, layer: SettingLayer) -> &mut BTreeMap<String, SettingValue> {
        match layer {
            SettingLayer::EngineDefault => &mut self.state.engine_default,
            SettingLayer::HardwareTier => &mut self.state.hardware_tier,
            SettingLayer::UserProfile => &mut self.state.user_profile,
            SettingLayer::SessionOverride => &mut self.state.session_override,
        }
    }
}

impl PieParticipant for SettingsProfileOverrideStack {
    fn participant_name(&self) -> &'static str {
        "SettingsProfileOverrideStack"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn hash_str(hasher: &mut blake3::Hasher, text: &str) {
    let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(text.as_bytes());
}

fn hash_layer(hasher: &mut blake3::Hasher, layer: &BTreeMap<String, SettingValue>) {
    let len = u64::try_from(layer.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for (key, value) in layer {
        hash_str(hasher, key);
        value.hash_into(hasher);
    }
}
