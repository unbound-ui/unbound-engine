use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::marker::PhantomData;

use crate::hash::{Blake3Hasher, HashLayer, canonical_f32_bits, canonical_f64_bits};
use crate::math::{Vec2, Vec3};
use crate::modifier::GameplayTag;
use crate::pie::PieParticipant;
use crate::time_machine::{TimeMachineError, TimeMachineParticipant};

const BLACKBOARD_HASH_DOMAIN: &str = "unbound.blackboard.v1";
const BLACKBOARD_SNAPSHOT_MAGIC: [u8; 4] = *b"UBBB";
const BLACKBOARD_SNAPSHOT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlackboardValueKind {
    Bool,
    I64,
    U64,
    F64,
    Vec2,
    Vec3,
    Text,
    Tag,
}

impl BlackboardValueKind {
    #[must_use]
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Bool => 1,
            Self::I64 => 2,
            Self::U64 => 3,
            Self::F64 => 4,
            Self::Vec2 => 5,
            Self::Vec3 => 6,
            Self::Text => 7,
            Self::Tag => 8,
        }
    }

    #[must_use]
    pub const fn from_tag_byte(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Bool),
            2 => Some(Self::I64),
            3 => Some(Self::U64),
            4 => Some(Self::F64),
            5 => Some(Self::Vec2),
            6 => Some(Self::Vec3),
            7 => Some(Self::Text),
            8 => Some(Self::Tag),
            _ => None,
        }
    }
}

impl fmt::Display for BlackboardValueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Bool => "bool",
            Self::I64 => "i64",
            Self::U64 => "u64",
            Self::F64 => "f64",
            Self::Vec2 => "Vec2",
            Self::Vec3 => "Vec3",
            Self::Text => "String",
            Self::Tag => "GameplayTag",
        };
        f.write_str(name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum BlackboardValue {
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    Vec2(Vec2),
    Vec3(Vec3),
    Text(String),
    Tag(GameplayTag),
}

impl BlackboardValue {
    #[must_use]
    pub const fn kind(&self) -> BlackboardValueKind {
        match self {
            Self::Bool(_) => BlackboardValueKind::Bool,
            Self::I64(_) => BlackboardValueKind::I64,
            Self::U64(_) => BlackboardValueKind::U64,
            Self::F64(_) => BlackboardValueKind::F64,
            Self::Vec2(_) => BlackboardValueKind::Vec2,
            Self::Vec3(_) => BlackboardValueKind::Vec3,
            Self::Text(_) => BlackboardValueKind::Text,
            Self::Tag(_) => BlackboardValueKind::Tag,
        }
    }

    #[must_use]
    pub fn is_finite(&self) -> bool {
        match self {
            Self::F64(v) => v.is_finite(),
            Self::Vec2(v) => v.x.is_finite() && v.y.is_finite(),
            Self::Vec3(v) => v.x.is_finite() && v.y.is_finite() && v.z.is_finite(),
            Self::Bool(_) | Self::I64(_) | Self::U64(_) | Self::Text(_) | Self::Tag(_) => true,
        }
    }

    fn normalize(self) -> Self {
        match self {
            Self::F64(v) => Self::F64(if v == 0.0 { 0.0 } else { v }),
            Self::Vec2(v) => Self::Vec2(Vec2::new(
                if v.x == 0.0 { 0.0 } else { v.x },
                if v.y == 0.0 { 0.0 } else { v.y },
            )),
            Self::Vec3(v) => Self::Vec3(Vec3::new(
                if v.x == 0.0 { 0.0 } else { v.x },
                if v.y == 0.0 { 0.0 } else { v.y },
                if v.z == 0.0 { 0.0 } else { v.z },
            )),
            other => other,
        }
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.kind().tag_byte()]);
        match self {
            Self::Bool(v) => hasher.write_bool(*v),
            Self::I64(v) => hasher.write_i64(*v),
            Self::U64(v) => hasher.write_u64(*v),
            Self::F64(v) => hasher.write_f64(*v),
            Self::Vec2(v) => hasher.write_vec2(*v),
            Self::Vec3(v) => hasher.write_vec3(*v),
            Self::Text(v) => hasher.write_str(v),
            Self::Tag(v) => hasher.write_str(v.as_str()),
        }
    }

    fn encode_bytes(&self, out: &mut Vec<u8>) {
        out.push(self.kind().tag_byte());
        match self {
            Self::Bool(v) => out.push(u8::from(*v)),
            Self::I64(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::U64(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::F64(v) => out.extend_from_slice(&canonical_f64_bits(*v).to_le_bytes()),
            Self::Vec2(v) => {
                out.extend_from_slice(&canonical_f32_bits(v.x).to_le_bytes());
                out.extend_from_slice(&canonical_f32_bits(v.y).to_le_bytes());
            }
            Self::Vec3(v) => {
                out.extend_from_slice(&canonical_f32_bits(v.x).to_le_bytes());
                out.extend_from_slice(&canonical_f32_bits(v.y).to_le_bytes());
                out.extend_from_slice(&canonical_f32_bits(v.z).to_le_bytes());
            }
            Self::Text(v) => encode_string(out, v),
            Self::Tag(v) => encode_string(out, v.as_str()),
        }
    }

    fn decode_bytes(cursor: &mut ByteReader<'_>) -> Result<Self, BlackboardError> {
        let tag = cursor.read_u8()?;
        let kind = BlackboardValueKind::from_tag_byte(tag).ok_or_else(|| {
            BlackboardError::CorruptSnapshot(format!("unknown value kind tag {tag}"))
        })?;
        match kind {
            BlackboardValueKind::Bool => {
                let raw = cursor.read_u8()?;
                match raw {
                    0 => Ok(Self::Bool(false)),
                    1 => Ok(Self::Bool(true)),
                    _ => Err(BlackboardError::CorruptSnapshot(format!(
                        "invalid bool byte {raw}"
                    ))),
                }
            }
            BlackboardValueKind::I64 => Ok(Self::I64(cursor.read_i64()?)),
            BlackboardValueKind::U64 => Ok(Self::U64(cursor.read_u64()?)),
            BlackboardValueKind::F64 => {
                let value = f64::from_bits(cursor.read_u64()?);
                if !value.is_finite() {
                    return Err(BlackboardError::CorruptSnapshot(
                        "non-finite f64 in blackboard snapshot".to_owned(),
                    ));
                }
                Ok(Self::F64(value).normalize())
            }
            BlackboardValueKind::Vec2 => {
                let x = f32::from_bits(cursor.read_u32()?);
                let y = f32::from_bits(cursor.read_u32()?);
                if !x.is_finite() || !y.is_finite() {
                    return Err(BlackboardError::CorruptSnapshot(
                        "non-finite Vec2 in blackboard snapshot".to_owned(),
                    ));
                }
                Ok(Self::Vec2(Vec2::new(x, y)).normalize())
            }
            BlackboardValueKind::Vec3 => {
                let x = f32::from_bits(cursor.read_u32()?);
                let y = f32::from_bits(cursor.read_u32()?);
                let z = f32::from_bits(cursor.read_u32()?);
                if !x.is_finite() || !y.is_finite() || !z.is_finite() {
                    return Err(BlackboardError::CorruptSnapshot(
                        "non-finite Vec3 in blackboard snapshot".to_owned(),
                    ));
                }
                Ok(Self::Vec3(Vec3::new(x, y, z)).normalize())
            }
            BlackboardValueKind::Text => Ok(Self::Text(cursor.read_string()?)),
            BlackboardValueKind::Tag => {
                let raw = cursor.read_string()?;
                let tag = GameplayTag::new(raw).map_err(|err| {
                    BlackboardError::CorruptSnapshot(format!("invalid gameplay tag: {err}"))
                })?;
                Ok(Self::Tag(tag))
            }
        }
    }
}

pub trait BlackboardTyped: Sized + Clone + fmt::Debug + 'static {
    const KIND: BlackboardValueKind;

    fn into_value(self) -> BlackboardValue;

    fn from_value_ref(value: &BlackboardValue) -> Option<Self>;

    fn from_value(value: BlackboardValue) -> Option<Self>;
}

impl BlackboardTyped for bool {
    const KIND: BlackboardValueKind = BlackboardValueKind::Bool;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::Bool(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Bool(v) => Some(*v),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Bool(v) => Some(v),
            _ => None,
        }
    }
}

impl BlackboardTyped for i64 {
    const KIND: BlackboardValueKind = BlackboardValueKind::I64;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::I64(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::I64(v) => Some(*v),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::I64(v) => Some(v),
            _ => None,
        }
    }
}

impl BlackboardTyped for u64 {
    const KIND: BlackboardValueKind = BlackboardValueKind::U64;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::U64(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::U64(v) => Some(*v),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::U64(v) => Some(v),
            _ => None,
        }
    }
}

impl BlackboardTyped for f64 {
    const KIND: BlackboardValueKind = BlackboardValueKind::F64;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::F64(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::F64(v) => Some(*v),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::F64(v) => Some(v),
            _ => None,
        }
    }
}

impl BlackboardTyped for Vec2 {
    const KIND: BlackboardValueKind = BlackboardValueKind::Vec2;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::Vec2(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Vec2(v) => Some(*v),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Vec2(v) => Some(v),
            _ => None,
        }
    }
}

impl BlackboardTyped for Vec3 {
    const KIND: BlackboardValueKind = BlackboardValueKind::Vec3;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::Vec3(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Vec3(v) => Some(*v),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Vec3(v) => Some(v),
            _ => None,
        }
    }
}

impl BlackboardTyped for String {
    const KIND: BlackboardValueKind = BlackboardValueKind::Text;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::Text(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Text(v) => Some(v.clone()),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Text(v) => Some(v),
            _ => None,
        }
    }
}

impl BlackboardTyped for GameplayTag {
    const KIND: BlackboardValueKind = BlackboardValueKind::Tag;

    fn into_value(self) -> BlackboardValue {
        BlackboardValue::Tag(self)
    }

    fn from_value_ref(value: &BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Tag(v) => Some(v.clone()),
            _ => None,
        }
    }

    fn from_value(value: BlackboardValue) -> Option<Self> {
        match value {
            BlackboardValue::Tag(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlackboardError {
    EmptyKey,
    InvalidKey(String),
    NonFiniteValue {
        key: String,
    },
    TypeMismatch {
        key: String,
        expected: BlackboardValueKind,
        actual: BlackboardValueKind,
    },
    KeyNotFound {
        key: String,
    },
    CorruptSnapshot(String),
}

impl fmt::Display for BlackboardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey => write!(f, "blackboard key must not be empty"),
            Self::InvalidKey(raw) => {
                write!(f, "blackboard key '{raw}' must not contain whitespace")
            }
            Self::NonFiniteValue { key } => {
                write!(f, "blackboard value for key '{key}' must be finite")
            }
            Self::TypeMismatch {
                key,
                expected,
                actual,
            } => write!(
                f,
                "blackboard type mismatch for key '{key}': expected {expected}, found {actual}"
            ),
            Self::KeyNotFound { key } => write!(f, "blackboard key '{key}' not found"),
            Self::CorruptSnapshot(detail) => {
                write!(f, "corrupt blackboard snapshot: {detail}")
            }
        }
    }
}

impl Error for BlackboardError {}

fn validate_key_name(raw: &str) -> Result<(), BlackboardError> {
    if raw.is_empty() {
        return Err(BlackboardError::EmptyKey);
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(BlackboardError::InvalidKey(raw.to_owned()));
    }
    Ok(())
}

#[derive(Debug)]
pub struct BlackboardKey<T: BlackboardTyped> {
    name: String,
    marker: PhantomData<fn() -> T>,
}

impl<T: BlackboardTyped> Clone for BlackboardKey<T> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            marker: PhantomData,
        }
    }
}

impl<T: BlackboardTyped> PartialEq for BlackboardKey<T> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl<T: BlackboardTyped> Eq for BlackboardKey<T> {}

impl<T: BlackboardTyped> PartialOrd for BlackboardKey<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T: BlackboardTyped> Ord for BlackboardKey<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name.cmp(&other.name)
    }
}

impl<T: BlackboardTyped> BlackboardKey<T> {
    pub fn new(name: impl Into<String>) -> Result<Self, BlackboardError> {
        let name = name.into();
        validate_key_name(&name)?;
        Ok(Self {
            name,
            marker: PhantomData,
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn kind(&self) -> BlackboardValueKind {
        T::KIND
    }
}

#[derive(Debug, Clone)]
struct BlackboardPieSnapshot {
    entries: BTreeMap<String, BlackboardValue>,
    revision: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Blackboard {
    entries: BTreeMap<String, BlackboardValue>,
    revision: u64,
    pie_snapshot: Option<BlackboardPieSnapshot>,
}

impl Blackboard {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            revision: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    #[must_use]
    pub fn contains_name(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    #[must_use]
    pub fn contains_key<T: BlackboardTyped>(&self, key: &BlackboardKey<T>) -> bool {
        self.entries
            .get(key.name())
            .is_some_and(|value| value.kind() == T::KIND)
    }

    #[must_use]
    pub fn get_raw(&self, name: &str) -> Option<&BlackboardValue> {
        self.entries.get(name)
    }

    pub fn set<T: BlackboardTyped>(
        &mut self,
        key: &BlackboardKey<T>,
        value: T,
    ) -> Result<Option<T>, BlackboardError> {
        let boxed = value.into_value().normalize();
        if !boxed.is_finite() {
            return Err(BlackboardError::NonFiniteValue {
                key: key.name().to_owned(),
            });
        }
        if let Some(existing) = self.entries.get_mut(key.name()) {
            if existing.kind() != T::KIND {
                return Err(BlackboardError::TypeMismatch {
                    key: key.name().to_owned(),
                    expected: existing.kind(),
                    actual: T::KIND,
                });
            }
            let previous = std::mem::replace(existing, boxed);
            self.revision = self.revision.saturating_add(1);
            return Ok(T::from_value(previous));
        }
        self.entries.insert(key.name().to_owned(), boxed);
        self.revision = self.revision.saturating_add(1);
        Ok(None)
    }

    pub fn set_overwrite<T: BlackboardTyped>(
        &mut self,
        key: &BlackboardKey<T>,
        value: T,
    ) -> Result<Option<BlackboardValue>, BlackboardError> {
        let boxed = value.into_value().normalize();
        if !boxed.is_finite() {
            return Err(BlackboardError::NonFiniteValue {
                key: key.name().to_owned(),
            });
        }
        if let Some(existing) = self.entries.get_mut(key.name()) {
            let previous = std::mem::replace(existing, boxed);
            self.revision = self.revision.saturating_add(1);
            return Ok(Some(previous));
        }
        self.entries.insert(key.name().to_owned(), boxed);
        self.revision = self.revision.saturating_add(1);
        Ok(None)
    }

    pub fn set_text(
        &mut self,
        key: &BlackboardKey<String>,
        value: &str,
    ) -> Result<(), BlackboardError> {
        if let Some(existing) = self.entries.get_mut(key.name()) {
            match existing {
                BlackboardValue::Text(buf) => {
                    buf.clear();
                    buf.push_str(value);
                    self.revision = self.revision.saturating_add(1);
                    return Ok(());
                }
                other => {
                    return Err(BlackboardError::TypeMismatch {
                        key: key.name().to_owned(),
                        expected: other.kind(),
                        actual: BlackboardValueKind::Text,
                    });
                }
            }
        }
        self.entries.insert(
            key.name().to_owned(),
            BlackboardValue::Text(value.to_owned()),
        );
        self.revision = self.revision.saturating_add(1);
        Ok(())
    }

    pub fn get_text(&self, key: &BlackboardKey<String>) -> Result<Option<&str>, BlackboardError> {
        let Some(value) = self.entries.get(key.name()) else {
            return Ok(None);
        };
        match value {
            BlackboardValue::Text(text) => Ok(Some(text.as_str())),
            other => Err(BlackboardError::TypeMismatch {
                key: key.name().to_owned(),
                expected: BlackboardValueKind::Text,
                actual: other.kind(),
            }),
        }
    }

    pub fn get_tag(
        &self,
        key: &BlackboardKey<GameplayTag>,
    ) -> Result<Option<&GameplayTag>, BlackboardError> {
        let Some(value) = self.entries.get(key.name()) else {
            return Ok(None);
        };
        match value {
            BlackboardValue::Tag(tag) => Ok(Some(tag)),
            other => Err(BlackboardError::TypeMismatch {
                key: key.name().to_owned(),
                expected: BlackboardValueKind::Tag,
                actual: other.kind(),
            }),
        }
    }

    pub fn get<T: BlackboardTyped>(
        &self,
        key: &BlackboardKey<T>,
    ) -> Result<Option<T>, BlackboardError> {
        let Some(value) = self.entries.get(key.name()) else {
            return Ok(None);
        };
        T::from_value_ref(value)
            .map(Some)
            .ok_or_else(|| BlackboardError::TypeMismatch {
                key: key.name().to_owned(),
                expected: T::KIND,
                actual: value.kind(),
            })
    }

    pub fn get_required<T: BlackboardTyped>(
        &self,
        key: &BlackboardKey<T>,
    ) -> Result<T, BlackboardError> {
        self.get(key)?.ok_or_else(|| BlackboardError::KeyNotFound {
            key: key.name().to_owned(),
        })
    }

    pub fn remove<T: BlackboardTyped>(
        &mut self,
        key: &BlackboardKey<T>,
    ) -> Result<Option<T>, BlackboardError> {
        let Some(existing) = self.entries.get(key.name()) else {
            return Ok(None);
        };
        if existing.kind() != T::KIND {
            return Err(BlackboardError::TypeMismatch {
                key: key.name().to_owned(),
                expected: T::KIND,
                actual: existing.kind(),
            });
        }
        let removed = self.entries.remove(key.name()).and_then(T::from_value);
        self.revision = self.revision.saturating_add(1);
        Ok(removed)
    }

    pub fn remove_raw(&mut self, name: &str) -> Option<BlackboardValue> {
        let removed = self.entries.remove(name)?;
        self.revision = self.revision.saturating_add(1);
        Some(removed)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.revision = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(BLACKBOARD_HASH_DOMAIN);
        hasher.write_u64(self.revision);
        hasher.write_u64(self.entries.len() as u64);
        for (key, value) in &self.entries {
            hasher.write_str(key);
            value.write_hash(&mut hasher);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn encode_snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&BLACKBOARD_SNAPSHOT_MAGIC);
        out.extend_from_slice(&BLACKBOARD_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        for (key, value) in &self.entries {
            encode_string(&mut out, key);
            value.encode_bytes(&mut out);
        }
        out
    }

    pub fn decode_snapshot_bytes(&mut self, bytes: &[u8]) -> Result<(), BlackboardError> {
        let mut cursor = ByteReader::new(bytes);
        let magic = cursor.read_exact::<4>()?;
        if magic != BLACKBOARD_SNAPSHOT_MAGIC {
            return Err(BlackboardError::CorruptSnapshot(
                "invalid blackboard snapshot magic".to_owned(),
            ));
        }
        let version = cursor.read_u32()?;
        if version != BLACKBOARD_SNAPSHOT_VERSION {
            return Err(BlackboardError::CorruptSnapshot(format!(
                "unsupported blackboard snapshot version {version}"
            )));
        }
        let revision = cursor.read_u64()?;
        let count_u64 = cursor.read_u64()?;
        let count = usize::try_from(count_u64).map_err(|_| {
            BlackboardError::CorruptSnapshot("entry count exceeds platform usize".to_owned())
        })?;
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let key = cursor.read_string()?;
            validate_key_name(&key)?;
            let value = BlackboardValue::decode_bytes(&mut cursor)?;
            if entries.contains_key(&key) {
                return Err(BlackboardError::CorruptSnapshot(format!(
                    "duplicate key '{key}' in blackboard snapshot"
                )));
            }
            entries.insert(key, value);
        }
        if !cursor.is_eof() {
            return Err(BlackboardError::CorruptSnapshot(
                "trailing bytes in blackboard snapshot".to_owned(),
            ));
        }
        self.entries = entries;
        self.revision = revision;
        Ok(())
    }
}

impl PieParticipant for Blackboard {
    fn participant_name(&self) -> &'static str {
        "blackboard"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(BlackboardPieSnapshot {
            entries: self.entries.clone(),
            revision: self.revision,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entries = saved.entries;
            self.revision = saved.revision;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

impl TimeMachineParticipant for Blackboard {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Ecs
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.encode_snapshot_bytes()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        self.decode_snapshot_bytes(bytes)
            .map_err(|err| TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: err.to_string(),
            })
    }
}

fn encode_string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

struct ByteReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], BlackboardError> {
        let end = self.offset.checked_add(len).ok_or_else(|| {
            BlackboardError::CorruptSnapshot("snapshot offset overflow".to_owned())
        })?;
        if end > self.bytes.len() {
            return Err(BlackboardError::CorruptSnapshot(
                "unexpected end of blackboard snapshot".to_owned(),
            ));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], BlackboardError> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, BlackboardError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, BlackboardError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, BlackboardError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_i64(&mut self) -> Result<i64, BlackboardError> {
        Ok(i64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_string(&mut self) -> Result<String, BlackboardError> {
        let len_u64 = self.read_u64()?;
        let len = usize::try_from(len_u64).map_err(|_| {
            BlackboardError::CorruptSnapshot("string length exceeds platform usize".to_owned())
        })?;
        let slice = self.read_slice(len)?;
        let text = std::str::from_utf8(slice).map_err(|_| {
            BlackboardError::CorruptSnapshot("invalid utf-8 string in snapshot".to_owned())
        })?;
        Ok(text.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{Blackboard, BlackboardError, BlackboardKey, BlackboardValueKind};
    use crate::math::{Vec2, Vec3};
    use crate::modifier::GameplayTag;
    use crate::pie::PieParticipant;
    use crate::time_machine::TimeMachineParticipant;

    #[test]
    fn typed_read_write_and_type_mismatch_rejection() {
        let mut bb = Blackboard::new();
        let flag_key = BlackboardKey::<bool>::new("agent.alerted").expect("key");
        let count_key = BlackboardKey::<i64>::new("agent.retries").expect("key");
        let wrong_count_key = BlackboardKey::<f64>::new("agent.retries").expect("key");
        let pos_key = BlackboardKey::<Vec3>::new("agent.anchor").expect("key");
        let tag_key = BlackboardKey::<GameplayTag>::new("agent.state_tag").expect("key");

        assert_eq!(bb.set(&flag_key, true).expect("set bool"), None);
        assert_eq!(bb.set(&count_key, 3).expect("set i64"), None);
        assert_eq!(
            bb.set(&pos_key, Vec3::new(-0.0, 2.5, -4.0))
                .expect("set vec3"),
            None
        );
        let tag = GameplayTag::new("status.ready").expect("tag");
        assert_eq!(bb.set(&tag_key, tag.clone()).expect("set tag"), None);

        assert_eq!(bb.get(&flag_key).expect("get bool"), Some(true));
        assert_eq!(bb.get_required(&count_key).expect("req i64"), 3);
        assert_eq!(bb.get(&tag_key).expect("get tag"), Some(tag));

        let err = bb.get(&wrong_count_key).expect_err("type mismatch");
        assert_eq!(
            err,
            BlackboardError::TypeMismatch {
                key: "agent.retries".to_owned(),
                expected: BlackboardValueKind::F64,
                actual: BlackboardValueKind::I64,
            }
        );

        let write_err = bb
            .set(&wrong_count_key, 9.0)
            .expect_err("write type mismatch");
        assert_eq!(
            write_err,
            BlackboardError::TypeMismatch {
                key: "agent.retries".to_owned(),
                expected: BlackboardValueKind::I64,
                actual: BlackboardValueKind::F64,
            }
        );

        let removed = bb.remove(&count_key).expect("remove i64");
        assert_eq!(removed, Some(3));
        assert_eq!(bb.get(&count_key).expect("after remove"), None);
    }

    #[test]
    fn key_and_non_finite_validation() {
        assert_eq!(
            BlackboardKey::<u64>::new(""),
            Err(BlackboardError::EmptyKey)
        );
        assert!(matches!(
            BlackboardKey::<u64>::new("bad key"),
            Err(BlackboardError::InvalidKey(_))
        ));

        let mut bb = Blackboard::new();
        let score = BlackboardKey::<f64>::new("metric.score").expect("key");
        let dir = BlackboardKey::<Vec2>::new("metric.dir").expect("key");
        assert!(matches!(
            bb.set(&score, f64::NAN),
            Err(BlackboardError::NonFiniteValue { .. })
        ));
        assert!(matches!(
            bb.set(&dir, Vec2::new(f32::INFINITY, 0.0)),
            Err(BlackboardError::NonFiniteValue { .. })
        ));
    }

    #[test]
    fn deterministic_hash_independent_of_insertion_order_and_negative_zero() {
        let k_a = BlackboardKey::<f64>::new("alpha").expect("key");
        let k_b = BlackboardKey::<String>::new("beta").expect("key");
        let k_c = BlackboardKey::<Vec2>::new("gamma").expect("key");

        let mut bb1 = Blackboard::new();
        bb1.set(&k_a, 0.0).expect("set");
        bb1.set(&k_b, "ok".to_owned()).expect("set");
        bb1.set(&k_c, Vec2::new(0.0, 1.0)).expect("set");

        let mut bb2 = Blackboard::new();
        bb2.set(&k_c, Vec2::new(-0.0, 1.0)).expect("set");
        bb2.set(&k_b, "ok".to_owned()).expect("set");
        bb2.set(&k_a, -0.0).expect("set");

        assert_eq!(bb1.state_hash(), bb2.state_hash());
    }

    #[test]
    fn pie_and_time_machine_snapshot_roundtrip() {
        let mut bb = Blackboard::new();
        let k_u64 = BlackboardKey::<u64>::new("counter").expect("key");
        let k_txt = BlackboardKey::<String>::new("label").expect("key");

        bb.set(&k_u64, 42).expect("set");
        bb.set(&k_txt, "phase_a".to_owned()).expect("set");

        let baseline_hash = bb.state_hash();
        let blob = bb.encode_snapshot_blob();
        bb.capture_pie_snapshot();

        bb.set(&k_u64, 999).expect("mutate");
        bb.set(&k_txt, "phase_b".to_owned()).expect("mutate");
        assert_ne!(bb.state_hash(), baseline_hash);

        bb.reset_pie_state();
        assert!(bb.is_empty());
        bb.restore_pie_snapshot();
        assert_eq!(bb.state_hash(), baseline_hash);

        bb.clear();
        bb.decode_snapshot_blob(&blob).expect("decode");
        assert_eq!(bb.state_hash(), baseline_hash);
        assert_eq!(bb.get(&k_u64).expect("get"), Some(42));
        assert_eq!(bb.get(&k_txt).expect("get"), Some("phase_a".to_owned()));
    }
}
