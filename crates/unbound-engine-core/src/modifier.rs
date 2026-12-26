use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModifierError {
    EmptyTag,
    InvalidTagFormat(String),
    EmptyStatId,
    InvalidValue,
    InvalidDuration,
    InvalidDelta,
    DuplicateModifierId(ModifierId),
    NotFound(ModifierId),
}

impl fmt::Display for ModifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTag => write!(f, "gameplay tag must not be empty"),
            Self::InvalidTagFormat(raw) => {
                write!(f, "gameplay tag '{raw}' has empty segments or whitespace")
            }
            Self::EmptyStatId => write!(f, "stat id must not be empty"),
            Self::InvalidValue => write!(f, "stat value must be finite"),
            Self::InvalidDuration => {
                write!(f, "modifier duration must be finite and greater than 0")
            }
            Self::InvalidDelta => write!(f, "delta time must be finite and non-negative"),
            Self::DuplicateModifierId(id) => write!(f, "duplicate modifier id {}", id.raw()),
            Self::NotFound(id) => write!(f, "modifier {} not found", id.raw()),
        }
    }
}

impl Error for ModifierError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GameplayTag(String);

impl GameplayTag {
    pub fn new(raw: impl Into<String>) -> Result<Self, ModifierError> {
        let value = raw.into();
        if value.is_empty() {
            return Err(ModifierError::EmptyTag);
        }
        if value.chars().any(char::is_whitespace) || value.split('.').any(str::is_empty) {
            return Err(ModifierError::InvalidTagFormat(value));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn matches_prefix(&self, prefix: &Self) -> bool {
        if self.0 == prefix.0 {
            return true;
        }
        self.0
            .strip_prefix(prefix.0.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
    }
}

#[derive(Debug, Clone, Default)]
pub struct GameplayTagSet {
    tags: BTreeSet<GameplayTag>,
    pie_snapshot: Option<BTreeSet<GameplayTag>>,
}

impl PartialEq for GameplayTagSet {
    fn eq(&self, other: &Self) -> bool {
        self.tags == other.tags
    }
}

impl Eq for GameplayTagSet {}

impl GameplayTagSet {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tags: BTreeSet::new(),
            pie_snapshot: None,
        }
    }

    pub fn insert(&mut self, tag: GameplayTag) -> bool {
        self.tags.insert(tag)
    }

    pub fn remove(&mut self, tag: &GameplayTag) -> bool {
        self.tags.remove(tag)
    }

    #[must_use]
    pub fn contains(&self, tag: &GameplayTag) -> bool {
        self.tags.contains(tag)
    }

    #[must_use]
    pub fn has_tag_or_child(&self, prefix: &GameplayTag) -> bool {
        self.tags.iter().any(|tag| tag.matches_prefix(prefix))
    }

    #[must_use]
    pub fn has_all(&self, required: &BTreeSet<GameplayTag>) -> bool {
        required.iter().all(|tag| self.has_tag_or_child(tag))
    }

    #[must_use]
    pub fn has_any(&self, candidates: &BTreeSet<GameplayTag>) -> bool {
        candidates.iter().any(|tag| self.has_tag_or_child(tag))
    }

    #[must_use]
    pub const fn tags(&self) -> &BTreeSet<GameplayTag> {
        &self.tags
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.tags.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    pub fn clear(&mut self) {
        self.tags.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.tags.len() as u64);
        for tag in &self.tags {
            hasher.write_str(tag.as_str());
        }
        hasher.finalize()
    }
}

impl PieParticipant for GameplayTagSet {
    fn participant_name(&self) -> &'static str {
        "gameplay_tag_set"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.tags.clone());
    }

    fn reset_pie_state(&mut self) {
        self.tags.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.tags = saved;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatId(String);

impl StatId {
    pub fn new(name: impl Into<String>) -> Result<Self, ModifierError> {
        let value = name.into();
        if value.is_empty() {
            return Err(ModifierError::EmptyStatId);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModifierId(u64);

impl ModifierId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModifierOp {
    Additive,
    Multiplicative,
    Override,
}

impl ModifierOp {
    #[must_use]
    const fn code(self) -> u32 {
        match self {
            Self::Additive => 1,
            Self::Multiplicative => 2,
            Self::Override => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StatModifier {
    pub id: ModifierId,
    pub stat: StatId,
    pub op: ModifierOp,
    pub value: f64,
    pub priority: i32,
    pub remaining_duration: Option<f64>,
    pub source_tag: Option<GameplayTag>,
}

impl StatModifier {
    pub fn permanent(
        id: ModifierId,
        stat: StatId,
        op: ModifierOp,
        value: f64,
    ) -> Result<Self, ModifierError> {
        if !value.is_finite() {
            return Err(ModifierError::InvalidValue);
        }
        Ok(Self {
            id,
            stat,
            op,
            value: normalize_zero_f64(value),
            priority: 0,
            remaining_duration: None,
            source_tag: None,
        })
    }

    pub fn timed(
        id: ModifierId,
        stat: StatId,
        op: ModifierOp,
        value: f64,
        duration: f64,
    ) -> Result<Self, ModifierError> {
        if !duration.is_finite() || duration <= 0.0 {
            return Err(ModifierError::InvalidDuration);
        }
        let mut modifier = Self::permanent(id, stat, op, value)?;
        modifier.remaining_duration = Some(normalize_zero_f64(duration));
        Ok(modifier)
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub fn with_source_tag(mut self, source_tag: GameplayTag) -> Self {
        self.source_tag = Some(source_tag);
        self
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.id.raw());
        hasher.write_str(self.stat.as_str());
        hasher.write_u32(self.op.code());
        hasher.write_f64(self.value);
        hasher.write_i32(self.priority);
        hasher.write_bool(self.remaining_duration.is_some());
        if let Some(remaining) = self.remaining_duration {
            hasher.write_f64(remaining);
        }
        hasher.write_bool(self.source_tag.is_some());
        if let Some(tag) = &self.source_tag {
            hasher.write_str(tag.as_str());
        }
    }
}

#[derive(Debug, Clone)]
struct StatSetSnapshot {
    base_values: BTreeMap<StatId, f64>,
    modifiers: BTreeMap<ModifierId, StatModifier>,
    computed_values: BTreeMap<StatId, f64>,
    next_modifier_id: u64,
}

#[derive(Debug, Clone)]
pub struct StatSet {
    base_values: BTreeMap<StatId, f64>,
    modifiers: BTreeMap<ModifierId, StatModifier>,
    computed_values: BTreeMap<StatId, f64>,
    next_modifier_id: u64,
    pie_snapshot: Option<StatSetSnapshot>,
}

impl Default for StatSet {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for StatSet {
    fn eq(&self, other: &Self) -> bool {
        self.base_values == other.base_values
            && self.modifiers == other.modifiers
            && self.computed_values == other.computed_values
            && self.next_modifier_id == other.next_modifier_id
    }
}

impl StatSet {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base_values: BTreeMap::new(),
            modifiers: BTreeMap::new(),
            computed_values: BTreeMap::new(),
            next_modifier_id: 1,
            pie_snapshot: None,
        }
    }

    pub fn allocate_modifier_id(&mut self) -> ModifierId {
        let id = ModifierId::new(self.next_modifier_id);
        self.next_modifier_id = self.next_modifier_id.saturating_add(1);
        id
    }

    pub fn set_base(&mut self, stat: StatId, value: f64) -> Result<(), ModifierError> {
        if !value.is_finite() {
            return Err(ModifierError::InvalidValue);
        }
        self.base_values
            .insert(stat.clone(), normalize_zero_f64(value));
        self.recompute_stat(&stat);
        Ok(())
    }

    #[must_use]
    pub fn base_value(&self, stat: &StatId) -> Option<f64> {
        self.base_values.get(stat).copied()
    }

    pub fn add_modifier(&mut self, modifier: StatModifier) -> Result<ModifierId, ModifierError> {
        if !modifier.value.is_finite() {
            return Err(ModifierError::InvalidValue);
        }
        if let Some(duration) = modifier.remaining_duration
            && (!duration.is_finite() || duration <= 0.0)
        {
            return Err(ModifierError::InvalidDuration);
        }
        if self.modifiers.contains_key(&modifier.id) {
            return Err(ModifierError::DuplicateModifierId(modifier.id));
        }
        let id = modifier.id;
        let stat = modifier.stat.clone();
        if id.raw() >= self.next_modifier_id {
            self.next_modifier_id = id.raw().saturating_add(1);
        }
        self.modifiers.insert(id, modifier);
        self.recompute_stat(&stat);
        Ok(id)
    }

    pub fn remove_modifier(&mut self, id: ModifierId) -> Option<StatModifier> {
        let removed = self.modifiers.remove(&id)?;
        self.recompute_stat(&removed.stat);
        Some(removed)
    }

    pub fn remove_by_source_tag(&mut self, prefix: &GameplayTag) -> Vec<ModifierId> {
        let mut to_remove = Vec::new();
        let mut affected_stats = BTreeSet::new();
        for (&id, modifier) in &self.modifiers {
            if modifier
                .source_tag
                .as_ref()
                .is_some_and(|tag| tag.matches_prefix(prefix))
            {
                to_remove.push(id);
                affected_stats.insert(modifier.stat.clone());
            }
        }
        for &id in &to_remove {
            self.modifiers.remove(&id);
        }
        for stat in affected_stats {
            self.recompute_stat(&stat);
        }
        to_remove
    }

    pub fn tick(&mut self, dt: f64) -> Result<Vec<ModifierId>, ModifierError> {
        if !dt.is_finite() || dt < 0.0 {
            return Err(ModifierError::InvalidDelta);
        }
        if dt == 0.0 {
            return Ok(Vec::new());
        }

        let mut expired = Vec::new();
        let mut affected_stats = BTreeSet::new();
        for (&id, modifier) in &mut self.modifiers {
            if let Some(remaining) = &mut modifier.remaining_duration {
                *remaining = normalize_zero_f64((*remaining - dt).max(0.0));
                if *remaining == 0.0 {
                    expired.push(id);
                    affected_stats.insert(modifier.stat.clone());
                }
            }
        }
        for &id in &expired {
            self.modifiers.remove(&id);
        }
        for stat in affected_stats {
            self.recompute_stat(&stat);
        }
        Ok(expired)
    }

    #[must_use]
    pub fn get_value(&self, stat: &StatId) -> Option<f64> {
        self.computed_values.get(stat).copied()
    }

    #[must_use]
    pub fn modifier(&self, id: ModifierId) -> Option<&StatModifier> {
        self.modifiers.get(&id)
    }

    #[must_use]
    pub fn modifier_count(&self) -> usize {
        self.modifiers.len()
    }

    #[must_use]
    pub fn stat_count(&self) -> usize {
        self.base_values.len()
    }

    pub fn clear(&mut self) {
        self.base_values.clear();
        self.modifiers.clear();
        self.computed_values.clear();
        self.next_modifier_id = 1;
    }

    fn recompute_stat(&mut self, stat: &StatId) {
        let Some(&base) = self.base_values.get(stat) else {
            self.computed_values.remove(stat);
            return;
        };

        let mut additive_sum = 0.0_f64;
        let mut multiplicative_product = 1.0_f64;
        let mut selected_override: Option<(i32, ModifierId, f64)> = None;

        for (&id, modifier) in &self.modifiers {
            if &modifier.stat != stat {
                continue;
            }
            match modifier.op {
                ModifierOp::Additive => {
                    additive_sum += modifier.value;
                }
                ModifierOp::Multiplicative => {
                    multiplicative_product *= modifier.value;
                }
                ModifierOp::Override => {
                    let should_replace = match selected_override {
                        None => true,
                        Some((best_prio, best_id, _)) => {
                            (modifier.priority, id) >= (best_prio, best_id)
                        }
                    };
                    if should_replace {
                        selected_override = Some((modifier.priority, id, modifier.value));
                    }
                }
            }
        }

        let final_value = match selected_override {
            Some((_, _, override_val)) => override_val,
            None => {
                let candidate = (base + additive_sum) * multiplicative_product;
                if candidate.is_finite() {
                    candidate
                } else {
                    base
                }
            }
        };

        self.computed_values
            .insert(stat.clone(), normalize_zero_f64(final_value));
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.next_modifier_id);

        hasher.write_u64(self.base_values.len() as u64);
        for (stat, &value) in &self.base_values {
            hasher.write_str(stat.as_str());
            hasher.write_f64(value);
        }

        hasher.write_u64(self.modifiers.len() as u64);
        for modifier in self.modifiers.values() {
            modifier.write_hash(&mut hasher);
        }

        hasher.write_u64(self.computed_values.len() as u64);
        for (stat, &value) in &self.computed_values {
            hasher.write_str(stat.as_str());
            hasher.write_f64(value);
        }

        hasher.finalize()
    }
}

impl PieParticipant for StatSet {
    fn participant_name(&self) -> &'static str {
        "stat_set"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(StatSetSnapshot {
            base_values: self.base_values.clone(),
            modifiers: self.modifiers.clone(),
            computed_values: self.computed_values.clone(),
            next_modifier_id: self.next_modifier_id,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.base_values = saved.base_values;
            self.modifiers = saved.modifiers;
            self.computed_values = saved.computed_values;
            self.next_modifier_id = saved.next_modifier_id;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[inline]
fn normalize_zero_f64(value: f64) -> f64 {
    if value == 0.0 { 0.0 } else { value }
}

#[cfg(test)]
mod tests {
    use super::{
        GameplayTag, GameplayTagSet, ModifierError, ModifierId, ModifierOp, StatId, StatModifier,
        StatSet,
    };
    use crate::pie::PieParticipant;

    #[test]
    fn gameplay_tag_hierarchy_and_validation() {
        assert_eq!(GameplayTag::new(""), Err(ModifierError::EmptyTag));
        assert!(matches!(
            GameplayTag::new("state..stun"),
            Err(ModifierError::InvalidTagFormat(_))
        ));
        assert!(matches!(
            GameplayTag::new("state. stun"),
            Err(ModifierError::InvalidTagFormat(_))
        ));

        let root = GameplayTag::new("status.cc").expect("valid");
        let child = GameplayTag::new("status.cc.freeze").expect("valid");
        let sibling = GameplayTag::new("status.cc_immune").expect("valid");

        assert!(child.matches_prefix(&root));
        assert!(!sibling.matches_prefix(&root));

        let mut tags = GameplayTagSet::new();
        assert!(tags.insert(child.clone()));
        assert!(tags.has_tag_or_child(&root));
        assert!(!tags.has_tag_or_child(&sibling));
    }

    #[test]
    fn stat_modifiers_layer_expire_and_dispel_deterministically() {
        let attack = StatId::new("attack").expect("stat");
        let buff_tag = GameplayTag::new("buff.aura.battle_cry").expect("tag");
        let aura_prefix = GameplayTag::new("buff.aura").expect("prefix");

        let mut stats = StatSet::new();
        stats.set_base(attack.clone(), 100.0).expect("base");
        assert_eq!(stats.get_value(&attack), Some(100.0));

        let add_id = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::permanent(add_id, attack.clone(), ModifierOp::Additive, 20.0)
                    .expect("add")
                    .with_source_tag(buff_tag),
            )
            .expect("insert");
        let mul_id = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(mul_id, attack.clone(), ModifierOp::Multiplicative, 1.5, 2.0)
                    .expect("mul"),
            )
            .expect("insert");
        assert_eq!(stats.get_value(&attack), Some(180.0));

        let ov_low = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(ov_low, attack.clone(), ModifierOp::Override, 50.0, 1.0)
                    .expect("ov")
                    .with_priority(1),
            )
            .expect("insert");
        let ov_high = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(ov_high, attack.clone(), ModifierOp::Override, 999.0, 1.0)
                    .expect("ov")
                    .with_priority(5),
            )
            .expect("insert");
        assert_eq!(stats.get_value(&attack), Some(999.0));

        let expired = stats.tick(1.0).expect("tick 1s");
        assert_eq!(expired, vec![ov_low, ov_high]);
        assert_eq!(stats.get_value(&attack), Some(180.0));

        let dispelled = stats.remove_by_source_tag(&aura_prefix);
        assert_eq!(dispelled, vec![add_id]);
        assert_eq!(stats.get_value(&attack), Some(150.0));

        let expired_2 = stats.tick(1.5).expect("tick 1.5s");
        assert_eq!(expired_2, vec![mul_id]);
        assert_eq!(stats.get_value(&attack), Some(100.0));
    }

    #[test]
    fn tag_set_and_stat_set_support_pie_roundtrip() {
        let mut tags = GameplayTagSet::new();
        tags.insert(GameplayTag::new("state.alive").expect("tag"));
        let base_tag_hash = tags.state_hash();
        tags.capture_pie_snapshot();

        tags.insert(GameplayTag::new("state.burning").expect("tag"));
        assert_ne!(tags.state_hash(), base_tag_hash);

        tags.reset_pie_state();
        tags.restore_pie_snapshot();
        assert_eq!(tags.state_hash(), base_tag_hash);

        let speed = StatId::new("move_speed").expect("stat");
        let mut stats = StatSet::new();
        stats.set_base(speed.clone(), 5.0).expect("base");
        let base_stat_hash = stats.state_hash();
        stats.capture_pie_snapshot();

        stats
            .add_modifier(
                StatModifier::permanent(
                    ModifierId::new(10),
                    speed.clone(),
                    ModifierOp::Additive,
                    3.0,
                )
                .expect("mod"),
            )
            .expect("add");
        assert_eq!(stats.get_value(&speed), Some(8.0));

        stats.reset_pie_state();
        stats.restore_pie_snapshot();
        assert_eq!(stats.state_hash(), base_stat_hash);
        assert_eq!(stats.get_value(&speed), Some(5.0));
    }
}
