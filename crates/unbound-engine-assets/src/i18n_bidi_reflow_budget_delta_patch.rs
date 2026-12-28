use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;

pub const I18N_BIDI_REFLOW_BUDGET_SCHEMA_VERSION: u32 = 1;
pub const I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION: u32 = 1;
pub const I18N_BIDI_REFLOW_BPS_DENOMINATOR: u32 = 10_000;
pub const MAX_I18N_BIDI_REFLOW_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
pub const MIN_I18N_BIDI_REFLOW_APPROVAL_TOKEN_LEN: usize = 8;
pub const MAX_I18N_BIDI_REFLOW_APPROVAL_TOKEN_LEN: usize = 128;
pub const MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN: usize = 128;
pub const MAX_I18N_BIDI_REFLOW_LOCALE_LEN: usize = 64;
pub const MAX_I18N_BIDI_REFLOW_SLOT_ID_LEN: usize = 128;
pub const MAX_I18N_BIDI_REFLOW_SLOT_WIDTH_PX: u32 = 16_384;
pub const MAX_I18N_BIDI_REFLOW_SLOT_LINES: u32 = 256;
pub const MIN_I18N_BIDI_REFLOW_FONT_SCALE_BPS: u32 = 1_000;
pub const MAX_I18N_BIDI_REFLOW_EXPANSION_BPS: u32 = 50_000;
pub const MIN_I18N_BIDI_REFLOW_CONTRACTION_BPS: u32 = 1_000;
pub const MAX_I18N_BIDI_REFLOW_LINE_HEIGHT_SCALE_BPS: u32 = 40_000;
pub const MAX_I18N_BIDI_REFLOW_LINE_OVERFLOW_BPS: u32 = 10_000;
pub const MAX_I18N_BIDI_REFLOW_LOCALES: usize = 256;
pub const MAX_I18N_BIDI_REFLOW_ENTRIES: usize = 32_768;

pub const I18N_BIDI_REFLOW_ENTRY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-entry:v1\0";
pub const I18N_BIDI_REFLOW_LOCALE_POLICY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-locale-policy:v1\0";
pub const I18N_BIDI_REFLOW_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-snapshot:v1\0";
pub const I18N_BIDI_REFLOW_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-delta-payload:v1\0";
pub const I18N_BIDI_REFLOW_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-delta-patch:v1\0";
pub const I18N_BIDI_REFLOW_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-rollback-plan:v1\0";
pub const I18N_BIDI_REFLOW_PREFLIGHT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-preflight:v1\0";
pub const I18N_BIDI_REFLOW_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-diagnostic:v1\0";
pub const I18N_BIDI_REFLOW_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-verification:v1\0";
pub const I18N_BIDI_REFLOW_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-bidi-reflow-conflict-report:v1\0";

const MAX_JSON_DEPTH: usize = 32;

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::encode_hex32(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        super::decode_hex32(&raw).map_err(de::Error::custom)
    }
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!(
            "expected 64 lowercase hex chars, got {}",
            raw.len()
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])
            .ok_or_else(|| format!("invalid hex char at byte {}", idx * 2))?;
        let lo = hex_nibble(bytes[idx * 2 + 1])
            .ok_or_else(|| format!("invalid hex char at byte {}", idx * 2 + 1))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[must_use]
pub fn is_valid_bidi_reflow_identifier(raw: &str, max_len: usize) -> bool {
    if raw.is_empty() || raw.len() > max_len {
        return false;
    }
    raw.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
}

#[must_use]
pub fn is_valid_bidi_reflow_locale(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_I18N_BIDI_REFLOW_LOCALE_LEN {
        return false;
    }
    let segments: Vec<&str> = raw.split('-').collect();
    if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
        return false;
    }
    let primary = segments[0];
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    segments[1..]
        .iter()
        .all(|seg| seg.len() <= 8 && seg.bytes().all(|b| b.is_ascii_alphanumeric()))
}

#[must_use]
pub fn is_valid_bidi_reflow_slot_id(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_I18N_BIDI_REFLOW_SLOT_ID_LEN {
        return false;
    }
    if raw.contains("::") || raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return false;
    }
    raw.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[must_use]
pub fn is_valid_bidi_reflow_approval_token(raw: &str) -> bool {
    let len = raw.len();
    if !(MIN_I18N_BIDI_REFLOW_APPROVAL_TOKEN_LEN..=MAX_I18N_BIDI_REFLOW_APPROVAL_TOKEN_LEN)
        .contains(&len)
    {
        return false;
    }
    raw.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

#[must_use]
pub fn bidi_reflow_entry_key(locale: &str, slot_id: &str) -> String {
    format!("{locale}::{slot_id}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BidiDirection {
    Ltr,
    Rtl,
    Auto,
}

impl BidiDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "Ltr",
            Self::Rtl => "Rtl",
            Self::Auto => "Auto",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        match raw {
            "Ltr" => Ok(Self::Ltr),
            "Rtl" => Ok(Self::Rtl),
            "Auto" => Ok(Self::Auto),
            _ => Err(json_err(format!("unknown BidiDirection `{raw}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BidiIsolationMode {
    None,
    FsiIsolate,
    DirectionalIsolate,
    ExplicitOverride,
}

impl BidiIsolationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::FsiIsolate => "FsiIsolate",
            Self::DirectionalIsolate => "DirectionalIsolate",
            Self::ExplicitOverride => "ExplicitOverride",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        match raw {
            "None" => Ok(Self::None),
            "FsiIsolate" => Ok(Self::FsiIsolate),
            "DirectionalIsolate" => Ok(Self::DirectionalIsolate),
            "ExplicitOverride" => Ok(Self::ExplicitOverride),
            _ => Err(json_err(format!("unknown BidiIsolationMode `{raw}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HudMirrorStrategy {
    None,
    MirrorHorizontal,
    MirrorLayoutKeepIcons,
    KeepPhysicalOrientation,
}

impl HudMirrorStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::MirrorHorizontal => "MirrorHorizontal",
            Self::MirrorLayoutKeepIcons => "MirrorLayoutKeepIcons",
            Self::KeepPhysicalOrientation => "KeepPhysicalOrientation",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        match raw {
            "None" => Ok(Self::None),
            "MirrorHorizontal" => Ok(Self::MirrorHorizontal),
            "MirrorLayoutKeepIcons" => Ok(Self::MirrorLayoutKeepIcons),
            "KeepPhysicalOrientation" => Ok(Self::KeepPhysicalOrientation),
            _ => Err(json_err(format!("unknown HudMirrorStrategy `{raw}`"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReflowOverflowPolicy {
    WrapThenEllipsis,
    ShrinkToFit,
    HardTruncate,
    ScrollContainer,
    FailQaGate,
}

impl ReflowOverflowPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WrapThenEllipsis => "WrapThenEllipsis",
            Self::ShrinkToFit => "ShrinkToFit",
            Self::HardTruncate => "HardTruncate",
            Self::ScrollContainer => "ScrollContainer",
            Self::FailQaGate => "FailQaGate",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        match raw {
            "WrapThenEllipsis" => Ok(Self::WrapThenEllipsis),
            "ShrinkToFit" => Ok(Self::ShrinkToFit),
            "HardTruncate" => Ok(Self::HardTruncate),
            "ScrollContainer" => Ok(Self::ScrollContainer),
            "FailQaGate" => Ok(Self::FailQaGate),
            _ => Err(json_err(format!("unknown ReflowOverflowPolicy `{raw}`"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PseudoLocQaGatePolicy {
    pub enabled: bool,
    pub expansion_factor_bps: u32,
    pub max_allowed_truncation_rate_bps: u32,
    pub max_allowed_overflow_rate_bps: u32,
    pub max_bidi_leak_count: u32,
    pub require_rtl_mirror_verification: bool,
    pub require_bracket_delimiters: bool,
    pub fail_on_protected_slot_overflow: bool,
}

impl Default for PseudoLocQaGatePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            expansion_factor_bps: 13_500,
            max_allowed_truncation_rate_bps: 0,
            max_allowed_overflow_rate_bps: 0,
            max_bidi_leak_count: 0,
            require_rtl_mirror_verification: true,
            require_bracket_delimiters: true,
            fail_on_protected_slot_overflow: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleBidiPolicy {
    pub locale: String,
    pub direction: BidiDirection,
    pub isolation_mode: BidiIsolationMode,
    pub default_mirror_strategy: HudMirrorStrategy,
    pub mirror_numeric_badges: bool,
    pub mirror_progress_bars: bool,
    pub force_ltr_hotkeys: bool,
    pub default_expansion_budget_bps: u32,
    pub default_contraction_floor_bps: u32,
    pub max_line_overflow_bps: u32,
    #[serde(with = "hex32_serde")]
    pub policy_digest: [u8; 32],
}

impl LocaleBidiPolicy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        locale: impl Into<String>,
        direction: BidiDirection,
        isolation_mode: BidiIsolationMode,
        default_mirror_strategy: HudMirrorStrategy,
        mirror_numeric_badges: bool,
        mirror_progress_bars: bool,
        force_ltr_hotkeys: bool,
        default_expansion_budget_bps: u32,
        default_contraction_floor_bps: u32,
        max_line_overflow_bps: u32,
    ) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        let mut policy = Self {
            locale: locale.into(),
            direction,
            isolation_mode,
            default_mirror_strategy,
            mirror_numeric_badges,
            mirror_progress_bars,
            force_ltr_hotkeys,
            default_expansion_budget_bps,
            default_contraction_floor_bps,
            max_line_overflow_bps,
            policy_digest: [0u8; 32],
        };
        policy.policy_digest = policy.compute_digest();
        validate_locale_policy(&policy)?;
        Ok(policy)
    }

    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_BIDI_REFLOW_LOCALE_POLICY_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.locale);
        hash_str(&mut hasher, self.direction.as_str());
        hash_str(&mut hasher, self.isolation_mode.as_str());
        hash_str(&mut hasher, self.default_mirror_strategy.as_str());
        hash_bool(&mut hasher, self.mirror_numeric_badges);
        hash_bool(&mut hasher, self.mirror_progress_bars);
        hash_bool(&mut hasher, self.force_ltr_hotkeys);
        hash_u32(&mut hasher, self.default_expansion_budget_bps);
        hash_u32(&mut hasher, self.default_contraction_floor_bps);
        hash_u32(&mut hasher, self.max_line_overflow_bps);
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotReflowBudgetEntry {
    pub locale: String,
    pub slot_id: String,
    pub direction_override: Option<BidiDirection>,
    pub isolation_override: Option<BidiIsolationMode>,
    pub mirror_strategy: HudMirrorStrategy,
    pub max_width_px: u32,
    pub max_lines: u32,
    pub min_font_scale_bps: u32,
    pub max_expansion_bps: u32,
    pub max_contraction_bps: u32,
    pub line_height_scale_bps: u32,
    pub overflow_policy: ReflowOverflowPolicy,
    pub protected_hud_slot: bool,
    #[serde(with = "hex32_serde")]
    pub entry_digest: [u8; 32],
}

impl SlotReflowBudgetEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        locale: impl Into<String>,
        slot_id: impl Into<String>,
        direction_override: Option<BidiDirection>,
        isolation_override: Option<BidiIsolationMode>,
        mirror_strategy: HudMirrorStrategy,
        max_width_px: u32,
        max_lines: u32,
        min_font_scale_bps: u32,
        max_expansion_bps: u32,
        max_contraction_bps: u32,
        line_height_scale_bps: u32,
        overflow_policy: ReflowOverflowPolicy,
        protected_hud_slot: bool,
    ) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        let mut entry = Self {
            locale: locale.into(),
            slot_id: slot_id.into(),
            direction_override,
            isolation_override,
            mirror_strategy,
            max_width_px,
            max_lines,
            min_font_scale_bps,
            max_expansion_bps,
            max_contraction_bps,
            line_height_scale_bps,
            overflow_policy,
            protected_hud_slot,
            entry_digest: [0u8; 32],
        };
        entry.entry_digest = entry.compute_digest();
        validate_slot_entry(&entry)?;
        Ok(entry)
    }

    #[must_use]
    pub fn composite_key(&self) -> String {
        bidi_reflow_entry_key(&self.locale, &self.slot_id)
    }

    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_BIDI_REFLOW_ENTRY_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.locale);
        hash_str(&mut hasher, &self.slot_id);
        hash_opt_str(
            &mut hasher,
            self.direction_override.map(BidiDirection::as_str),
        );
        hash_opt_str(
            &mut hasher,
            self.isolation_override.map(BidiIsolationMode::as_str),
        );
        hash_str(&mut hasher, self.mirror_strategy.as_str());
        hash_u32(&mut hasher, self.max_width_px);
        hash_u32(&mut hasher, self.max_lines);
        hash_u32(&mut hasher, self.min_font_scale_bps);
        hash_u32(&mut hasher, self.max_expansion_bps);
        hash_u32(&mut hasher, self.max_contraction_bps);
        hash_u32(&mut hasher, self.line_height_scale_bps);
        hash_str(&mut hasher, self.overflow_policy.as_str());
        hash_bool(&mut hasher, self.protected_hud_slot);
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_locale: String,
    pub revision: u64,
    pub pseudo_loc_qa_gate: PseudoLocQaGatePolicy,
    pub locked_locales: BTreeSet<String>,
    pub protected_slots: BTreeSet<String>,
    pub locale_policies: BTreeMap<String, LocaleBidiPolicy>,
    pub entries: BTreeMap<String, SlotReflowBudgetEntry>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest: [u8; 32],
}

impl I18nBidiReflowBudgetSnapshot {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_BIDI_REFLOW_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.workspace_id);
        hash_str(&mut hasher, &self.base_locale);
        hash_u64(&mut hasher, self.revision);
        hash_qa_gate_policy(&mut hasher, &self.pseudo_loc_qa_gate);
        hash_str_set(&mut hasher, &self.locked_locales);
        hash_str_set(&mut hasher, &self.protected_slots);
        hash_locale_policy_map(&mut hasher, &self.locale_policies);
        hash_slot_entry_map(&mut hasher, &self.entries);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
        if self.schema_version != I18N_BIDI_REFLOW_BUDGET_SCHEMA_VERSION {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::UnsupportedSchemaVersion {
                    entity: "I18nBidiReflowBudgetSnapshot",
                    found: self.schema_version,
                    expected: I18N_BIDI_REFLOW_BUDGET_SCHEMA_VERSION,
                },
            );
        }
        if !is_valid_bidi_reflow_identifier(&self.workspace_id, MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN)
        {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidIdentifier {
                field: "workspace_id",
                value: self.workspace_id.clone(),
            });
        }
        if !is_valid_bidi_reflow_locale(&self.base_locale) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
                field: "base_locale",
                value: self.base_locale.clone(),
            });
        }
        validate_qa_gate_policy(&self.pseudo_loc_qa_gate)?;
        if self.locale_policies.len() > MAX_I18N_BIDI_REFLOW_LOCALES {
            return Err(I18nBidiReflowBudgetDeltaPatchError::CapacityExceeded {
                field: "locale_policies",
                count: self.locale_policies.len(),
                max: MAX_I18N_BIDI_REFLOW_LOCALES,
            });
        }
        if self.entries.len() > MAX_I18N_BIDI_REFLOW_ENTRIES {
            return Err(I18nBidiReflowBudgetDeltaPatchError::CapacityExceeded {
                field: "entries",
                count: self.entries.len(),
                max: MAX_I18N_BIDI_REFLOW_ENTRIES,
            });
        }
        if !self.locale_policies.contains_key(&self.base_locale) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::MissingLocalePolicy {
                locale: self.base_locale.clone(),
            });
        }
        for locale in &self.locked_locales {
            if !is_valid_bidi_reflow_locale(locale) {
                return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
                    field: "locked_locales",
                    value: locale.clone(),
                });
            }
        }
        for slot in &self.protected_slots {
            if !is_valid_bidi_reflow_slot_id(slot) {
                return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidSlotId {
                    field: "protected_slots",
                    value: slot.clone(),
                });
            }
        }
        for (key, policy) in &self.locale_policies {
            if key != &policy.locale {
                return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                    kind: "locale_policies",
                    map_key: key.clone(),
                    expected_key: policy.locale.clone(),
                });
            }
            validate_locale_policy(policy)?;
        }
        for (key, entry) in &self.entries {
            let expected_key = entry.composite_key();
            if key != &expected_key {
                return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                    kind: "entries",
                    map_key: key.clone(),
                    expected_key,
                });
            }
            validate_slot_entry(entry)?;
            if !self.locale_policies.contains_key(&entry.locale) {
                return Err(I18nBidiReflowBudgetDeltaPatchError::MissingLocalePolicy {
                    locale: entry.locale.clone(),
                });
            }
        }
        let expected = self.compute_digest();
        if self.snapshot_digest != expected {
            return Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
                entity: "I18nBidiReflowBudgetSnapshot",
                expected: encode_hex32(&expected),
                found: encode_hex32(&self.snapshot_digest),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nBidiReflowBudgetDeltaPatchError> {
        self.validate()?;
        let mut out = String::new();
        serialize_ron_canonical_into(self, &mut out)?;
        Ok(out)
    }

    pub fn from_ron_strict(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        let parsed: Self = deserialize_ron_strict(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_deterministic(&self) -> Result<String, I18nBidiReflowBudgetDeltaPatchError> {
        self.validate()?;
        let mut out = String::new();
        write_snapshot_json(self, &mut out);
        out.push('\n');
        check_payload_size(out.len(), "JSON")?;
        Ok(out)
    }

    pub fn from_json_strict(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        check_payload_size(raw.len(), "JSON")?;
        let val = StrictJsonParser::new(raw).parse_root()?;
        let parsed = parse_snapshot_json(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone)]
pub struct I18nBidiReflowBudgetSnapshotBuilder {
    workspace_id: String,
    base_locale: String,
    revision: u64,
    pseudo_loc_qa_gate: PseudoLocQaGatePolicy,
    locked_locales: BTreeSet<String>,
    protected_slots: BTreeSet<String>,
    locale_policies: BTreeMap<String, LocaleBidiPolicy>,
    entries: BTreeMap<String, SlotReflowBudgetEntry>,
}

impl I18nBidiReflowBudgetSnapshotBuilder {
    #[must_use]
    pub fn new(workspace_id: impl Into<String>, base_locale: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            base_locale: base_locale.into(),
            revision: 0,
            pseudo_loc_qa_gate: PseudoLocQaGatePolicy::default(),
            locked_locales: BTreeSet::new(),
            protected_slots: BTreeSet::new(),
            locale_policies: BTreeMap::new(),
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }

    #[must_use]
    pub const fn with_pseudo_loc_qa_gate(mut self, policy: PseudoLocQaGatePolicy) -> Self {
        self.pseudo_loc_qa_gate = policy;
        self
    }

    #[must_use]
    pub fn with_locked_locale(mut self, locale: impl Into<String>) -> Self {
        self.locked_locales.insert(locale.into());
        self
    }

    #[must_use]
    pub fn with_protected_slot(mut self, slot_id: impl Into<String>) -> Self {
        self.protected_slots.insert(slot_id.into());
        self
    }

    #[must_use]
    pub fn with_locale_policy(mut self, policy: LocaleBidiPolicy) -> Self {
        self.locale_policies.insert(policy.locale.clone(), policy);
        self
    }

    #[must_use]
    pub fn with_slot_entry(mut self, entry: SlotReflowBudgetEntry) -> Self {
        self.entries.insert(entry.composite_key(), entry);
        self
    }

    pub fn build(
        self,
    ) -> Result<I18nBidiReflowBudgetSnapshot, I18nBidiReflowBudgetDeltaPatchError> {
        let mut snapshot = I18nBidiReflowBudgetSnapshot {
            schema_version: I18N_BIDI_REFLOW_BUDGET_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            base_locale: self.base_locale,
            revision: self.revision,
            pseudo_loc_qa_gate: self.pseudo_loc_qa_gate,
            locked_locales: self.locked_locales,
            protected_slots: self.protected_slots,
            locale_policies: self.locale_policies,
            entries: self.entries,
            snapshot_digest: [0u8; 32],
        };
        snapshot.snapshot_digest = snapshot.compute_digest();
        snapshot.validate()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetDeltaPayload {
    pub base_locale_change: Option<(String, String)>,
    pub pseudo_loc_qa_gate_change: Option<(PseudoLocQaGatePolicy, PseudoLocQaGatePolicy)>,
    pub locked_locales_added: BTreeSet<String>,
    pub locked_locales_removed: BTreeSet<String>,
    pub protected_slots_added: BTreeSet<String>,
    pub protected_slots_removed: BTreeSet<String>,
    pub locale_policies_added: BTreeMap<String, LocaleBidiPolicy>,
    pub locale_policies_updated: BTreeMap<String, (LocaleBidiPolicy, LocaleBidiPolicy)>,
    pub locale_policies_removed: BTreeMap<String, LocaleBidiPolicy>,
    pub entries_added: BTreeMap<String, SlotReflowBudgetEntry>,
    pub entries_updated: BTreeMap<String, (SlotReflowBudgetEntry, SlotReflowBudgetEntry)>,
    pub entries_removed: BTreeMap<String, SlotReflowBudgetEntry>,
}

impl I18nBidiReflowBudgetDeltaPayload {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.base_locale_change.is_none()
            && self.pseudo_loc_qa_gate_change.is_none()
            && self.locked_locales_added.is_empty()
            && self.locked_locales_removed.is_empty()
            && self.protected_slots_added.is_empty()
            && self.protected_slots_removed.is_empty()
            && self.locale_policies_added.is_empty()
            && self.locale_policies_updated.is_empty()
            && self.locale_policies_removed.is_empty()
            && self.entries_added.is_empty()
            && self.entries_updated.is_empty()
            && self.entries_removed.is_empty()
    }

    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_BIDI_REFLOW_PAYLOAD_DIGEST_DOMAIN);
        match &self.base_locale_change {
            Some((old_v, new_v)) => {
                hash_bool(&mut hasher, true);
                hash_str(&mut hasher, old_v);
                hash_str(&mut hasher, new_v);
            }
            None => hash_bool(&mut hasher, false),
        }
        match &self.pseudo_loc_qa_gate_change {
            Some((old_p, new_p)) => {
                hash_bool(&mut hasher, true);
                hash_qa_gate_policy(&mut hasher, old_p);
                hash_qa_gate_policy(&mut hasher, new_p);
            }
            None => hash_bool(&mut hasher, false),
        }
        hash_str_set(&mut hasher, &self.locked_locales_added);
        hash_str_set(&mut hasher, &self.locked_locales_removed);
        hash_str_set(&mut hasher, &self.protected_slots_added);
        hash_str_set(&mut hasher, &self.protected_slots_removed);
        hash_locale_policy_map(&mut hasher, &self.locale_policies_added);
        hash_locale_policy_pair_map(&mut hasher, &self.locale_policies_updated);
        hash_locale_policy_map(&mut hasher, &self.locale_policies_removed);
        hash_slot_entry_map(&mut hasher, &self.entries_added);
        hash_slot_entry_pair_map(&mut hasher, &self.entries_updated);
        hash_slot_entry_map(&mut hasher, &self.entries_removed);
        *hasher.finalize().as_bytes()
    }

    #[must_use]
    pub fn compute_stats(&self) -> I18nBidiReflowBudgetDeltaStats {
        I18nBidiReflowBudgetDeltaStats {
            base_locale_changed: self.base_locale_change.is_some(),
            qa_gate_changed: self.pseudo_loc_qa_gate_change.is_some(),
            locked_locales_added: self.locked_locales_added.len() as u64,
            locked_locales_removed: self.locked_locales_removed.len() as u64,
            protected_slots_added: self.protected_slots_added.len() as u64,
            protected_slots_removed: self.protected_slots_removed.len() as u64,
            locale_policies_added: self.locale_policies_added.len() as u64,
            locale_policies_updated: self.locale_policies_updated.len() as u64,
            locale_policies_removed: self.locale_policies_removed.len() as u64,
            entries_added: self.entries_added.len() as u64,
            entries_updated: self.entries_updated.len() as u64,
            entries_removed: self.entries_removed.len() as u64,
        }
    }

    #[must_use]
    pub fn invert(&self) -> Self {
        Self {
            base_locale_change: self
                .base_locale_change
                .as_ref()
                .map(|(old_v, new_v)| (new_v.clone(), old_v.clone())),
            pseudo_loc_qa_gate_change: self
                .pseudo_loc_qa_gate_change
                .as_ref()
                .map(|(old_p, new_p)| (new_p.clone(), old_p.clone())),
            locked_locales_added: self.locked_locales_removed.clone(),
            locked_locales_removed: self.locked_locales_added.clone(),
            protected_slots_added: self.protected_slots_removed.clone(),
            protected_slots_removed: self.protected_slots_added.clone(),
            locale_policies_added: self.locale_policies_removed.clone(),
            locale_policies_updated: self
                .locale_policies_updated
                .iter()
                .map(|(k, (old_p, new_p))| (k.clone(), (new_p.clone(), old_p.clone())))
                .collect(),
            locale_policies_removed: self.locale_policies_added.clone(),
            entries_added: self.entries_removed.clone(),
            entries_updated: self
                .entries_updated
                .iter()
                .map(|(k, (old_e, new_e))| (k.clone(), (new_e.clone(), old_e.clone())))
                .collect(),
            entries_removed: self.entries_added.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetDeltaStats {
    pub base_locale_changed: bool,
    pub qa_gate_changed: bool,
    pub locked_locales_added: u64,
    pub locked_locales_removed: u64,
    pub protected_slots_added: u64,
    pub protected_slots_removed: u64,
    pub locale_policies_added: u64,
    pub locale_policies_updated: u64,
    pub locale_policies_removed: u64,
    pub entries_added: u64,
    pub entries_updated: u64,
    pub entries_removed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetDeltaPatch {
    pub schema_version: u32,
    pub patch_id: String,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_snapshot_digest: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub payload_digest: [u8; 32],
    pub stats: I18nBidiReflowBudgetDeltaStats,
    pub payload: I18nBidiReflowBudgetDeltaPayload,
    #[serde(with = "hex32_serde")]
    pub patch_digest: [u8; 32],
}

impl I18nBidiReflowBudgetDeltaPatch {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_BIDI_REFLOW_PATCH_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.workspace_id);
        hash_u64(&mut hasher, self.base_revision);
        hash_u64(&mut hasher, self.target_revision);
        hasher.update(&self.base_snapshot_digest);
        hasher.update(&self.target_snapshot_digest);
        hasher.update(&self.payload_digest);
        hash_stats(&mut hasher, &self.stats);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
        if self.schema_version != I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::UnsupportedSchemaVersion {
                    entity: "I18nBidiReflowBudgetDeltaPatch",
                    found: self.schema_version,
                    expected: I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION,
                },
            );
        }
        if !is_valid_bidi_reflow_identifier(&self.patch_id, MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidIdentifier {
                field: "patch_id",
                value: self.patch_id.clone(),
            });
        }
        if !is_valid_bidi_reflow_identifier(&self.workspace_id, MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN)
        {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidIdentifier {
                field: "workspace_id",
                value: self.workspace_id.clone(),
            });
        }
        validate_payload(&self.payload)?;
        let expected_payload_digest = self.payload.compute_digest();
        if self.payload_digest != expected_payload_digest {
            return Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
                entity: "I18nBidiReflowBudgetDeltaPayload",
                expected: encode_hex32(&expected_payload_digest),
                found: encode_hex32(&self.payload_digest),
            });
        }
        let expected_stats = self.payload.compute_stats();
        if self.stats != expected_stats {
            return Err(I18nBidiReflowBudgetDeltaPatchError::StatsMismatch);
        }
        let expected_patch_digest = self.compute_digest();
        if self.patch_digest != expected_patch_digest {
            return Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
                entity: "I18nBidiReflowBudgetDeltaPatch",
                expected: encode_hex32(&expected_patch_digest),
                found: encode_hex32(&self.patch_digest),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nBidiReflowBudgetDeltaPatchError> {
        self.validate()?;
        let mut out = String::new();
        serialize_ron_canonical_into(self, &mut out)?;
        Ok(out)
    }

    pub fn from_ron_strict(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        let parsed: Self = deserialize_ron_strict(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_deterministic(&self) -> Result<String, I18nBidiReflowBudgetDeltaPatchError> {
        self.validate()?;
        let mut out = String::new();
        write_patch_json(self, &mut out);
        out.push('\n');
        check_payload_size(out.len(), "JSON")?;
        Ok(out)
    }

    pub fn from_json_strict(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        check_payload_size(raw.len(), "JSON")?;
        let val = StrictJsonParser::new(raw).parse_root()?;
        let parsed = parse_patch_json(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetRollbackPlan {
    pub schema_version: u32,
    pub rollback_id: String,
    pub forward_patch_id: String,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest: [u8; 32],
    pub inverse_patch: I18nBidiReflowBudgetDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest: [u8; 32],
}

impl I18nBidiReflowBudgetRollbackPlan {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_BIDI_REFLOW_ROLLBACK_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.rollback_id);
        hash_str(&mut hasher, &self.forward_patch_id);
        hasher.update(&self.forward_patch_digest);
        hasher.update(&self.inverse_patch.patch_digest);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
        if self.schema_version != I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::UnsupportedSchemaVersion {
                    entity: "I18nBidiReflowBudgetRollbackPlan",
                    found: self.schema_version,
                    expected: I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION,
                },
            );
        }
        if !is_valid_bidi_reflow_identifier(&self.rollback_id, MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN)
        {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidIdentifier {
                field: "rollback_id",
                value: self.rollback_id.clone(),
            });
        }
        if !is_valid_bidi_reflow_identifier(
            &self.forward_patch_id,
            MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN,
        ) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidIdentifier {
                field: "forward_patch_id",
                value: self.forward_patch_id.clone(),
            });
        }
        self.inverse_patch.validate()?;
        let expected = self.compute_digest();
        if self.rollback_digest != expected {
            return Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
                entity: "I18nBidiReflowBudgetRollbackPlan",
                expected: encode_hex32(&expected),
                found: encode_hex32(&self.rollback_digest),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nBidiReflowBudgetDeltaPatchError> {
        self.validate()?;
        let mut out = String::new();
        serialize_ron_canonical_into(self, &mut out)?;
        Ok(out)
    }

    pub fn from_ron_strict(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        let parsed: Self = deserialize_ron_strict(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_deterministic(&self) -> Result<String, I18nBidiReflowBudgetDeltaPatchError> {
        self.validate()?;
        let mut out = String::new();
        write_rollback_json(self, &mut out);
        out.push('\n');
        check_payload_size(out.len(), "JSON")?;
        Ok(out)
    }

    pub fn from_json_strict(raw: &str) -> Result<Self, I18nBidiReflowBudgetDeltaPatchError> {
        check_payload_size(raw.len(), "JSON")?;
        let val = StrictJsonParser::new(raw).parse_root()?;
        let parsed = parse_rollback_json(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetApplyOptions {
    pub allow_locked_locale_mutation: bool,
    pub allow_protected_slot_mutation: bool,
    pub approval_token: Option<String>,
    pub allow_idempotent_replay: bool,
}

impl Default for I18nBidiReflowBudgetApplyOptions {
    fn default() -> Self {
        Self {
            allow_locked_locale_mutation: false,
            allow_protected_slot_mutation: false,
            approval_token: None,
            allow_idempotent_replay: true,
        }
    }
}

impl I18nBidiReflowBudgetApplyOptions {
    #[must_use]
    pub fn with_locked_locale_approval(token: impl Into<String>) -> Self {
        Self {
            allow_locked_locale_mutation: true,
            allow_protected_slot_mutation: false,
            approval_token: Some(token.into()),
            allow_idempotent_replay: true,
        }
    }

    #[must_use]
    pub fn with_protected_slot_approval(token: impl Into<String>) -> Self {
        Self {
            allow_locked_locale_mutation: false,
            allow_protected_slot_mutation: true,
            approval_token: Some(token.into()),
            allow_idempotent_replay: true,
        }
    }

    #[must_use]
    pub fn with_full_approval(token: impl Into<String>) -> Self {
        Self {
            allow_locked_locale_mutation: true,
            allow_protected_slot_mutation: true,
            approval_token: Some(token.into()),
            allow_idempotent_replay: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum I18nBidiReflowBudgetPreflightStatus {
    Ready,
    AlreadyApplied,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum I18nBidiReflowBudgetApplyStatus {
    Applied,
    AlreadyApplied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nBidiReflowBudgetIssueSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nBidiReflowBudgetIssueCode {
    WorkspaceMismatch,
    BaseRevisionMismatch,
    BaseDigestMismatch,
    LockedLocaleGateBlocked,
    ProtectedSlotGateBlocked,
    InvalidApprovalToken,
    PreconditionViolation,
    TargetDigestMismatch,
    InvalidResultSnapshot,
    IdempotentReplayDisabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetIssue {
    pub severity: I18nBidiReflowBudgetIssueSeverity,
    pub code: I18nBidiReflowBudgetIssueCode,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetPreflightReport {
    pub status: I18nBidiReflowBudgetPreflightStatus,
    pub patch_id: String,
    pub touched_locked_locales: BTreeSet<String>,
    pub touched_protected_slots: BTreeSet<String>,
    pub issues: Vec<I18nBidiReflowBudgetIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetDiagnosticReport {
    pub status: I18nBidiReflowBudgetPreflightStatus,
    pub patch_id: String,
    pub workspace_id: String,
    pub error_count: u64,
    pub warning_count: u64,
    pub touched_locked_locales: BTreeSet<String>,
    pub touched_protected_slots: BTreeSet<String>,
    pub issues: Vec<I18nBidiReflowBudgetIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetApplyOutcome {
    pub status: I18nBidiReflowBudgetApplyStatus,
    pub patch_id: String,
    pub resulting_revision: u64,
    #[serde(with = "hex32_serde")]
    pub resulting_snapshot_digest: [u8; 32],
    pub touched_locked_locales: BTreeSet<String>,
    pub touched_protected_slots: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetVerificationReport {
    pub verified: bool,
    pub status: I18nBidiReflowBudgetPreflightStatus,
    pub patch_id: String,
    #[serde(with = "hex32_serde")]
    pub expected_target_digest: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest: [u8; 32],
    pub issues: Vec<I18nBidiReflowBudgetIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nBidiReflowBudgetConflictKind {
    BaseLocaleConflict,
    QaGatePolicyConflict,
    LockedLocaleGuardConflict,
    ProtectedSlotGuardConflict,
    LocalePolicyConflict,
    SlotEntryConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetPatchConflict {
    pub kind: I18nBidiReflowBudgetConflictKind,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nBidiReflowBudgetConflictReport {
    pub left_patch_id: String,
    pub right_patch_id: String,
    pub has_conflicts: bool,
    pub conflicts: Vec<I18nBidiReflowBudgetPatchConflict>,
    #[serde(with = "hex32_serde")]
    pub report_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nBidiReflowBudgetDeltaPatchError {
    UnsupportedSchemaVersion {
        entity: &'static str,
        found: u32,
        expected: u32,
    },
    InvalidIdentifier {
        field: &'static str,
        value: String,
    },
    InvalidLocale {
        field: &'static str,
        value: String,
    },
    InvalidSlotId {
        field: &'static str,
        value: String,
    },
    InvalidBudgetValue {
        field: &'static str,
        value: u32,
        min: u32,
        max: u32,
    },
    CapacityExceeded {
        field: &'static str,
        count: usize,
        max: usize,
    },
    MissingLocalePolicy {
        locale: String,
    },
    KeyMismatch {
        kind: &'static str,
        map_key: String,
        expected_key: String,
    },
    DigestMismatch {
        entity: &'static str,
        expected: String,
        found: String,
    },
    StatsMismatch,
    WorkspaceMismatch {
        expected: String,
        found: String,
    },
    BaseRevisionMismatch {
        expected: u64,
        found: u64,
    },
    BaseDigestMismatch {
        expected: String,
        found: String,
    },
    DisjointPayloadViolation {
        field: &'static str,
        key: String,
    },
    NoOpChangeEntry {
        field: &'static str,
        key: String,
    },
    LockedLocaleApprovalRequired {
        locales: BTreeSet<String>,
    },
    ProtectedSlotApprovalRequired {
        slots: BTreeSet<String>,
    },
    InvalidApprovalToken,
    IdempotentReplayDisabled {
        patch_id: String,
    },
    PreconditionViolation {
        subject: String,
        message: String,
    },
    PayloadTooLarge {
        format: &'static str,
        bytes: usize,
        max_bytes: usize,
    },
    Serialize {
        format: &'static str,
        message: String,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
}

impl fmt::Display for I18nBidiReflowBudgetDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                entity,
                found,
                expected,
            } => write!(
                f,
                "unsupported {entity} schema version {found} (expected {expected})"
            ),
            Self::InvalidIdentifier { field, value } => {
                write!(f, "invalid identifier for `{field}`: `{value}`")
            }
            Self::InvalidLocale { field, value } => {
                write!(f, "invalid locale for `{field}`: `{value}`")
            }
            Self::InvalidSlotId { field, value } => {
                write!(f, "invalid slot id for `{field}`: `{value}`")
            }
            Self::InvalidBudgetValue {
                field,
                value,
                min,
                max,
            } => write!(
                f,
                "budget field `{field}` value {value} out of valid range [{min}, {max}]"
            ),
            Self::CapacityExceeded { field, count, max } => {
                write!(f, "field `{field}` count {count} exceeds maximum {max}")
            }
            Self::MissingLocalePolicy { locale } => {
                write!(f, "missing LocaleBidiPolicy for locale `{locale}`")
            }
            Self::KeyMismatch {
                kind,
                map_key,
                expected_key,
            } => write!(
                f,
                "map key mismatch in `{kind}`: key `{map_key}` != expected `{expected_key}`"
            ),
            Self::DigestMismatch {
                entity,
                expected,
                found,
            } => write!(
                f,
                "{entity} BLAKE3 digest mismatch: expected `{expected}`, found `{found}`"
            ),
            Self::StatsMismatch => write!(f, "delta patch stats do not match payload"),
            Self::WorkspaceMismatch { expected, found } => {
                write!(
                    f,
                    "workspace mismatch: expected `{expected}`, found `{found}`"
                )
            }
            Self::BaseRevisionMismatch { expected, found } => {
                write!(
                    f,
                    "base revision mismatch: expected {expected}, found {found}"
                )
            }
            Self::BaseDigestMismatch { expected, found } => {
                write!(
                    f,
                    "base snapshot digest mismatch: expected `{expected}`, found `{found}`"
                )
            }
            Self::DisjointPayloadViolation { field, key } => {
                write!(f, "overlapping delta mutation in `{field}` for `{key}`")
            }
            Self::NoOpChangeEntry { field, key } => {
                write!(f, "no-op delta change entry in `{field}` for `{key}`")
            }
            Self::LockedLocaleApprovalRequired { locales } => {
                write!(f, "approval required to mutate locked locales: {locales:?}")
            }
            Self::ProtectedSlotApprovalRequired { slots } => {
                write!(f, "approval required to mutate protected slots: {slots:?}")
            }
            Self::InvalidApprovalToken => {
                write!(
                    f,
                    "missing or invalid approval token for protected mutation"
                )
            }
            Self::IdempotentReplayDisabled { patch_id } => {
                write!(
                    f,
                    "patch `{patch_id}` is already applied and idempotent replay is disabled"
                )
            }
            Self::PreconditionViolation { subject, message } => {
                write!(f, "precondition violation on `{subject}`: {message}")
            }
            Self::PayloadTooLarge {
                format,
                bytes,
                max_bytes,
            } => write!(
                f,
                "{format} payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Serialize { format, message } => {
                write!(f, "failed to serialize {format}: {message}")
            }
            Self::Deserialize { format, message } => {
                write!(f, "failed to deserialize {format}: {message}")
            }
        }
    }
}

impl std::error::Error for I18nBidiReflowBudgetDeltaPatchError {}

impl From<I18nBidiReflowBudgetDeltaPatchError> for AssetError {
    fn from(err: I18nBidiReflowBudgetDeltaPatchError) -> Self {
        match err {
            I18nBidiReflowBudgetDeltaPatchError::Deserialize { format, message } => {
                Self::Deserialize {
                    path: format!("i18n_bidi_reflow_budget_delta_patch.{format}"),
                    message,
                }
            }
            other => Self::Serialize {
                message: other.to_string(),
            },
        }
    }
}

fn validate_qa_gate_policy(
    policy: &PseudoLocQaGatePolicy,
) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
    if !(I18N_BIDI_REFLOW_BPS_DENOMINATOR..=MAX_I18N_BIDI_REFLOW_EXPANSION_BPS)
        .contains(&policy.expansion_factor_bps)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "pseudo_loc_qa_gate.expansion_factor_bps",
            value: policy.expansion_factor_bps,
            min: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
            max: MAX_I18N_BIDI_REFLOW_EXPANSION_BPS,
        });
    }
    if policy.max_allowed_truncation_rate_bps > I18N_BIDI_REFLOW_BPS_DENOMINATOR {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "pseudo_loc_qa_gate.max_allowed_truncation_rate_bps",
            value: policy.max_allowed_truncation_rate_bps,
            min: 0,
            max: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
        });
    }
    if policy.max_allowed_overflow_rate_bps > I18N_BIDI_REFLOW_BPS_DENOMINATOR {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "pseudo_loc_qa_gate.max_allowed_overflow_rate_bps",
            value: policy.max_allowed_overflow_rate_bps,
            min: 0,
            max: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
        });
    }
    Ok(())
}

fn validate_locale_policy(
    policy: &LocaleBidiPolicy,
) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
    if !is_valid_bidi_reflow_locale(&policy.locale) {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
            field: "locale_policy.locale",
            value: policy.locale.clone(),
        });
    }
    if !(I18N_BIDI_REFLOW_BPS_DENOMINATOR..=MAX_I18N_BIDI_REFLOW_EXPANSION_BPS)
        .contains(&policy.default_expansion_budget_bps)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "locale_policy.default_expansion_budget_bps",
            value: policy.default_expansion_budget_bps,
            min: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
            max: MAX_I18N_BIDI_REFLOW_EXPANSION_BPS,
        });
    }
    if !(MIN_I18N_BIDI_REFLOW_CONTRACTION_BPS..=I18N_BIDI_REFLOW_BPS_DENOMINATOR)
        .contains(&policy.default_contraction_floor_bps)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "locale_policy.default_contraction_floor_bps",
            value: policy.default_contraction_floor_bps,
            min: MIN_I18N_BIDI_REFLOW_CONTRACTION_BPS,
            max: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
        });
    }
    if policy.max_line_overflow_bps > MAX_I18N_BIDI_REFLOW_LINE_OVERFLOW_BPS {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "locale_policy.max_line_overflow_bps",
            value: policy.max_line_overflow_bps,
            min: 0,
            max: MAX_I18N_BIDI_REFLOW_LINE_OVERFLOW_BPS,
        });
    }
    let expected = policy.compute_digest();
    if policy.policy_digest != expected {
        return Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
            entity: "LocaleBidiPolicy",
            expected: encode_hex32(&expected),
            found: encode_hex32(&policy.policy_digest),
        });
    }
    Ok(())
}

fn validate_slot_entry(
    entry: &SlotReflowBudgetEntry,
) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
    if !is_valid_bidi_reflow_locale(&entry.locale) {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
            field: "slot_entry.locale",
            value: entry.locale.clone(),
        });
    }
    if !is_valid_bidi_reflow_slot_id(&entry.slot_id) {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidSlotId {
            field: "slot_entry.slot_id",
            value: entry.slot_id.clone(),
        });
    }
    if entry.max_width_px == 0 || entry.max_width_px > MAX_I18N_BIDI_REFLOW_SLOT_WIDTH_PX {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.max_width_px",
            value: entry.max_width_px,
            min: 1,
            max: MAX_I18N_BIDI_REFLOW_SLOT_WIDTH_PX,
        });
    }
    if entry.max_lines == 0 || entry.max_lines > MAX_I18N_BIDI_REFLOW_SLOT_LINES {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.max_lines",
            value: entry.max_lines,
            min: 1,
            max: MAX_I18N_BIDI_REFLOW_SLOT_LINES,
        });
    }
    if !(MIN_I18N_BIDI_REFLOW_FONT_SCALE_BPS..=I18N_BIDI_REFLOW_BPS_DENOMINATOR)
        .contains(&entry.min_font_scale_bps)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.min_font_scale_bps",
            value: entry.min_font_scale_bps,
            min: MIN_I18N_BIDI_REFLOW_FONT_SCALE_BPS,
            max: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
        });
    }
    if !(I18N_BIDI_REFLOW_BPS_DENOMINATOR..=MAX_I18N_BIDI_REFLOW_EXPANSION_BPS)
        .contains(&entry.max_expansion_bps)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.max_expansion_bps",
            value: entry.max_expansion_bps,
            min: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
            max: MAX_I18N_BIDI_REFLOW_EXPANSION_BPS,
        });
    }
    if !(MIN_I18N_BIDI_REFLOW_CONTRACTION_BPS..=I18N_BIDI_REFLOW_BPS_DENOMINATOR)
        .contains(&entry.max_contraction_bps)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.max_contraction_bps",
            value: entry.max_contraction_bps,
            min: MIN_I18N_BIDI_REFLOW_CONTRACTION_BPS,
            max: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
        });
    }
    if !(I18N_BIDI_REFLOW_BPS_DENOMINATOR..=MAX_I18N_BIDI_REFLOW_LINE_HEIGHT_SCALE_BPS)
        .contains(&entry.line_height_scale_bps)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.line_height_scale_bps",
            value: entry.line_height_scale_bps,
            min: I18N_BIDI_REFLOW_BPS_DENOMINATOR,
            max: MAX_I18N_BIDI_REFLOW_LINE_HEIGHT_SCALE_BPS,
        });
    }
    let expected = entry.compute_digest();
    if entry.entry_digest != expected {
        return Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
            entity: "SlotReflowBudgetEntry",
            expected: encode_hex32(&expected),
            found: encode_hex32(&entry.entry_digest),
        });
    }
    Ok(())
}

fn validate_payload(
    payload: &I18nBidiReflowBudgetDeltaPayload,
) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
    if let Some((old_loc, new_loc)) = &payload.base_locale_change {
        if !is_valid_bidi_reflow_locale(old_loc) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
                field: "payload.base_locale_change.old",
                value: old_loc.clone(),
            });
        }
        if !is_valid_bidi_reflow_locale(new_loc) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
                field: "payload.base_locale_change.new",
                value: new_loc.clone(),
            });
        }
        if old_loc == new_loc {
            return Err(I18nBidiReflowBudgetDeltaPatchError::NoOpChangeEntry {
                field: "base_locale_change",
                key: old_loc.clone(),
            });
        }
    }
    if let Some((old_qa, new_qa)) = &payload.pseudo_loc_qa_gate_change {
        validate_qa_gate_policy(old_qa)?;
        validate_qa_gate_policy(new_qa)?;
        if old_qa == new_qa {
            return Err(I18nBidiReflowBudgetDeltaPatchError::NoOpChangeEntry {
                field: "pseudo_loc_qa_gate_change",
                key: String::from("pseudo_loc_qa_gate"),
            });
        }
    }
    for loc in &payload.locked_locales_added {
        if !is_valid_bidi_reflow_locale(loc) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
                field: "locked_locales_added",
                value: loc.clone(),
            });
        }
        if payload.locked_locales_removed.contains(loc) {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::DisjointPayloadViolation {
                    field: "locked_locales",
                    key: loc.clone(),
                },
            );
        }
    }
    for loc in &payload.locked_locales_removed {
        if !is_valid_bidi_reflow_locale(loc) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidLocale {
                field: "locked_locales_removed",
                value: loc.clone(),
            });
        }
    }
    for slot in &payload.protected_slots_added {
        if !is_valid_bidi_reflow_slot_id(slot) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidSlotId {
                field: "protected_slots_added",
                value: slot.clone(),
            });
        }
        if payload.protected_slots_removed.contains(slot) {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::DisjointPayloadViolation {
                    field: "protected_slots",
                    key: slot.clone(),
                },
            );
        }
    }
    for slot in &payload.protected_slots_removed {
        if !is_valid_bidi_reflow_slot_id(slot) {
            return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidSlotId {
                field: "protected_slots_removed",
                value: slot.clone(),
            });
        }
    }
    for (k, policy) in &payload.locale_policies_added {
        if k != &policy.locale {
            return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                kind: "locale_policies_added",
                map_key: k.clone(),
                expected_key: policy.locale.clone(),
            });
        }
        validate_locale_policy(policy)?;
        if payload.locale_policies_updated.contains_key(k)
            || payload.locale_policies_removed.contains_key(k)
        {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::DisjointPayloadViolation {
                    field: "locale_policies",
                    key: k.clone(),
                },
            );
        }
    }
    for (k, (old_p, new_p)) in &payload.locale_policies_updated {
        if k != &old_p.locale || k != &new_p.locale {
            return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                kind: "locale_policies_updated",
                map_key: k.clone(),
                expected_key: old_p.locale.clone(),
            });
        }
        validate_locale_policy(old_p)?;
        validate_locale_policy(new_p)?;
        if old_p == new_p {
            return Err(I18nBidiReflowBudgetDeltaPatchError::NoOpChangeEntry {
                field: "locale_policies_updated",
                key: k.clone(),
            });
        }
        if payload.locale_policies_removed.contains_key(k) {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::DisjointPayloadViolation {
                    field: "locale_policies",
                    key: k.clone(),
                },
            );
        }
    }
    for (k, policy) in &payload.locale_policies_removed {
        if k != &policy.locale {
            return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                kind: "locale_policies_removed",
                map_key: k.clone(),
                expected_key: policy.locale.clone(),
            });
        }
        validate_locale_policy(policy)?;
    }
    for (k, entry) in &payload.entries_added {
        let expected_key = entry.composite_key();
        if k != &expected_key {
            return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                kind: "entries_added",
                map_key: k.clone(),
                expected_key,
            });
        }
        validate_slot_entry(entry)?;
        if payload.entries_updated.contains_key(k) || payload.entries_removed.contains_key(k) {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::DisjointPayloadViolation {
                    field: "entries",
                    key: k.clone(),
                },
            );
        }
    }
    for (k, (old_e, new_e)) in &payload.entries_updated {
        let old_key = old_e.composite_key();
        let new_key = new_e.composite_key();
        if k != &old_key || k != &new_key {
            return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                kind: "entries_updated",
                map_key: k.clone(),
                expected_key: old_key,
            });
        }
        validate_slot_entry(old_e)?;
        validate_slot_entry(new_e)?;
        if old_e == new_e {
            return Err(I18nBidiReflowBudgetDeltaPatchError::NoOpChangeEntry {
                field: "entries_updated",
                key: k.clone(),
            });
        }
        if payload.entries_removed.contains_key(k) {
            return Err(
                I18nBidiReflowBudgetDeltaPatchError::DisjointPayloadViolation {
                    field: "entries",
                    key: k.clone(),
                },
            );
        }
    }
    for (k, entry) in &payload.entries_removed {
        let expected_key = entry.composite_key();
        if k != &expected_key {
            return Err(I18nBidiReflowBudgetDeltaPatchError::KeyMismatch {
                kind: "entries_removed",
                map_key: k.clone(),
                expected_key,
            });
        }
        validate_slot_entry(entry)?;
    }
    Ok(())
}

// ============================================================================
// Planning & Rollback API
// ============================================================================

pub fn plan_i18n_bidi_reflow_budget_delta(
    base: &I18nBidiReflowBudgetSnapshot,
    target: &I18nBidiReflowBudgetSnapshot,
    patch_id: impl Into<String>,
) -> Result<I18nBidiReflowBudgetDeltaPatch, I18nBidiReflowBudgetDeltaPatchError> {
    base.validate()?;
    target.validate()?;
    if base.workspace_id != target.workspace_id {
        return Err(I18nBidiReflowBudgetDeltaPatchError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            found: target.workspace_id.clone(),
        });
    }
    let patch_id = patch_id.into();
    if !is_valid_bidi_reflow_identifier(&patch_id, MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN) {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidIdentifier {
            field: "patch_id",
            value: patch_id,
        });
    }

    let base_locale_change = if base.base_locale != target.base_locale {
        Some((base.base_locale.clone(), target.base_locale.clone()))
    } else {
        None
    };

    let pseudo_loc_qa_gate_change = if base.pseudo_loc_qa_gate != target.pseudo_loc_qa_gate {
        Some((
            base.pseudo_loc_qa_gate.clone(),
            target.pseudo_loc_qa_gate.clone(),
        ))
    } else {
        None
    };

    let locked_locales_added: BTreeSet<String> = target
        .locked_locales
        .difference(&base.locked_locales)
        .cloned()
        .collect();
    let locked_locales_removed: BTreeSet<String> = base
        .locked_locales
        .difference(&target.locked_locales)
        .cloned()
        .collect();

    let protected_slots_added: BTreeSet<String> = target
        .protected_slots
        .difference(&base.protected_slots)
        .cloned()
        .collect();
    let protected_slots_removed: BTreeSet<String> = base
        .protected_slots
        .difference(&target.protected_slots)
        .cloned()
        .collect();

    let mut locale_policies_added = BTreeMap::new();
    let mut locale_policies_updated = BTreeMap::new();
    let mut locale_policies_removed = BTreeMap::new();
    for (k, target_policy) in &target.locale_policies {
        match base.locale_policies.get(k) {
            None => {
                locale_policies_added.insert(k.clone(), target_policy.clone());
            }
            Some(base_policy) if base_policy != target_policy => {
                locale_policies_updated
                    .insert(k.clone(), (base_policy.clone(), target_policy.clone()));
            }
            Some(_) => {}
        }
    }
    for (k, base_policy) in &base.locale_policies {
        if !target.locale_policies.contains_key(k) {
            locale_policies_removed.insert(k.clone(), base_policy.clone());
        }
    }

    let mut entries_added = BTreeMap::new();
    let mut entries_updated = BTreeMap::new();
    let mut entries_removed = BTreeMap::new();
    for (k, target_entry) in &target.entries {
        match base.entries.get(k) {
            None => {
                entries_added.insert(k.clone(), target_entry.clone());
            }
            Some(base_entry) if base_entry != target_entry => {
                entries_updated.insert(k.clone(), (base_entry.clone(), target_entry.clone()));
            }
            Some(_) => {}
        }
    }
    for (k, base_entry) in &base.entries {
        if !target.entries.contains_key(k) {
            entries_removed.insert(k.clone(), base_entry.clone());
        }
    }

    let payload = I18nBidiReflowBudgetDeltaPayload {
        base_locale_change,
        pseudo_loc_qa_gate_change,
        locked_locales_added,
        locked_locales_removed,
        protected_slots_added,
        protected_slots_removed,
        locale_policies_added,
        locale_policies_updated,
        locale_policies_removed,
        entries_added,
        entries_updated,
        entries_removed,
    };
    let payload_digest = payload.compute_digest();
    let stats = payload.compute_stats();
    let mut patch = I18nBidiReflowBudgetDeltaPatch {
        schema_version: I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION,
        patch_id,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_snapshot_digest: base.snapshot_digest,
        target_snapshot_digest: target.snapshot_digest,
        payload_digest,
        stats,
        payload,
        patch_digest: [0u8; 32],
    };
    patch.patch_digest = patch.compute_digest();
    patch.validate()?;
    Ok(patch)
}

pub fn build_i18n_bidi_reflow_budget_rollback_plan(
    base: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<I18nBidiReflowBudgetRollbackPlan, I18nBidiReflowBudgetDeltaPatchError> {
    base.validate()?;
    patch.validate()?;
    if base.workspace_id != patch.workspace_id {
        return Err(I18nBidiReflowBudgetDeltaPatchError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            found: patch.workspace_id.clone(),
        });
    }
    if base.snapshot_digest != patch.base_snapshot_digest {
        return Err(I18nBidiReflowBudgetDeltaPatchError::BaseDigestMismatch {
            expected: encode_hex32(&patch.base_snapshot_digest),
            found: encode_hex32(&base.snapshot_digest),
        });
    }
    let inverse_payload = patch.payload.invert();
    let inverse_payload_digest = inverse_payload.compute_digest();
    let inverse_stats = inverse_payload.compute_stats();
    let rollback_id = format!("{}-rollback", patch.patch_id);
    if !is_valid_bidi_reflow_identifier(&rollback_id, MAX_I18N_BIDI_REFLOW_IDENTIFIER_LEN) {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidIdentifier {
            field: "rollback_id",
            value: rollback_id,
        });
    }
    let mut inverse_patch = I18nBidiReflowBudgetDeltaPatch {
        schema_version: I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION,
        patch_id: rollback_id.clone(),
        workspace_id: patch.workspace_id.clone(),
        base_revision: patch.target_revision,
        target_revision: patch.base_revision,
        base_snapshot_digest: patch.target_snapshot_digest,
        target_snapshot_digest: patch.base_snapshot_digest,
        payload_digest: inverse_payload_digest,
        stats: inverse_stats,
        payload: inverse_payload,
        patch_digest: [0u8; 32],
    };
    inverse_patch.patch_digest = inverse_patch.compute_digest();
    inverse_patch.validate()?;

    let mut plan = I18nBidiReflowBudgetRollbackPlan {
        schema_version: I18N_BIDI_REFLOW_BUDGET_DELTA_SCHEMA_VERSION,
        rollback_id,
        forward_patch_id: patch.patch_id.clone(),
        forward_patch_digest: patch.patch_digest,
        inverse_patch,
        rollback_digest: [0u8; 32],
    };
    plan.rollback_digest = plan.compute_digest();
    plan.validate()?;
    Ok(plan)
}

pub fn plan_i18n_bidi_reflow_budget_delta_with_rollback(
    base: &I18nBidiReflowBudgetSnapshot,
    target: &I18nBidiReflowBudgetSnapshot,
    patch_id: impl Into<String>,
) -> Result<
    (
        I18nBidiReflowBudgetDeltaPatch,
        I18nBidiReflowBudgetRollbackPlan,
    ),
    I18nBidiReflowBudgetDeltaPatchError,
> {
    let patch = plan_i18n_bidi_reflow_budget_delta(base, target, patch_id)?;
    let rollback = build_i18n_bidi_reflow_budget_rollback_plan(base, &patch)?;
    Ok((patch, rollback))
}

// ============================================================================
// Guard Detection & Simulation Helpers
// ============================================================================

fn collect_touched_guards(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    payload: &I18nBidiReflowBudgetDeltaPayload,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut locked_touched = BTreeSet::new();
    let mut protected_touched = BTreeSet::new();

    if let Some((old_base, new_base)) = &payload.base_locale_change {
        if snapshot.locked_locales.contains(old_base) {
            locked_touched.insert(old_base.clone());
        }
        if snapshot.locked_locales.contains(new_base) {
            locked_touched.insert(new_base.clone());
        }
    }
    for loc in &payload.locked_locales_added {
        locked_touched.insert(loc.clone());
    }
    for loc in &payload.locked_locales_removed {
        locked_touched.insert(loc.clone());
    }
    for slot in &payload.protected_slots_added {
        protected_touched.insert(slot.clone());
    }
    for slot in &payload.protected_slots_removed {
        protected_touched.insert(slot.clone());
    }

    for loc in payload.locale_policies_added.keys() {
        if snapshot.locked_locales.contains(loc) {
            locked_touched.insert(loc.clone());
        }
    }
    for loc in payload.locale_policies_updated.keys() {
        if snapshot.locked_locales.contains(loc) {
            locked_touched.insert(loc.clone());
        }
    }
    for loc in payload.locale_policies_removed.keys() {
        if snapshot.locked_locales.contains(loc) {
            locked_touched.insert(loc.clone());
        }
    }

    for entry in payload.entries_added.values() {
        if snapshot.locked_locales.contains(&entry.locale) {
            locked_touched.insert(entry.locale.clone());
        }
        if snapshot.protected_slots.contains(&entry.slot_id) || entry.protected_hud_slot {
            protected_touched.insert(entry.slot_id.clone());
        }
    }
    for (old_e, new_e) in payload.entries_updated.values() {
        if snapshot.locked_locales.contains(&old_e.locale) {
            locked_touched.insert(old_e.locale.clone());
        }
        if snapshot.protected_slots.contains(&old_e.slot_id)
            || old_e.protected_hud_slot
            || new_e.protected_hud_slot
        {
            protected_touched.insert(old_e.slot_id.clone());
        }
    }
    for entry in payload.entries_removed.values() {
        if snapshot.locked_locales.contains(&entry.locale) {
            locked_touched.insert(entry.locale.clone());
        }
        if snapshot.protected_slots.contains(&entry.slot_id) || entry.protected_hud_slot {
            protected_touched.insert(entry.slot_id.clone());
        }
    }

    (locked_touched, protected_touched)
}

fn has_valid_approval_token(options: &I18nBidiReflowBudgetApplyOptions) -> bool {
    options
        .approval_token
        .as_deref()
        .is_some_and(is_valid_bidi_reflow_approval_token)
}

fn simulate_apply(
    base: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<I18nBidiReflowBudgetSnapshot, Vec<I18nBidiReflowBudgetIssue>> {
    let mut issues = Vec::new();
    let mut next = base.clone();

    if let Some((old_base, new_base)) = &patch.payload.base_locale_change {
        if &next.base_locale != old_base {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: String::from("base_locale"),
                message: format!(
                    "expected base_locale `{old_base}`, found `{}`",
                    next.base_locale
                ),
            });
        } else {
            next.base_locale = new_base.clone();
        }
    }

    if let Some((old_qa, new_qa)) = &patch.payload.pseudo_loc_qa_gate_change {
        if &next.pseudo_loc_qa_gate != old_qa {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: String::from("pseudo_loc_qa_gate"),
                message: String::from(
                    "current pseudo_loc_qa_gate does not match expected prior value",
                ),
            });
        } else {
            next.pseudo_loc_qa_gate = new_qa.clone();
        }
    }

    for loc in &patch.payload.locked_locales_removed {
        if !next.locked_locales.remove(loc) {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("locked_locales:{loc}"),
                message: format!("cannot remove absent locked locale `{loc}`"),
            });
        }
    }
    for loc in &patch.payload.locked_locales_added {
        if !next.locked_locales.insert(loc.clone()) {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("locked_locales:{loc}"),
                message: format!("locked locale `{loc}` already exists"),
            });
        }
    }

    for slot in &patch.payload.protected_slots_removed {
        if !next.protected_slots.remove(slot) {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("protected_slots:{slot}"),
                message: format!("cannot remove absent protected slot `{slot}`"),
            });
        }
    }
    for slot in &patch.payload.protected_slots_added {
        if !next.protected_slots.insert(slot.clone()) {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("protected_slots:{slot}"),
                message: format!("protected slot `{slot}` already exists"),
            });
        }
    }

    for (k, expected_old) in &patch.payload.entries_removed {
        match next.entries.get(k) {
            Some(existing) if existing == expected_old => {
                next.entries.remove(k);
            }
            Some(_) => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("entries:{k}"),
                message: format!("existing slot entry `{k}` does not match expected removal state"),
            }),
            None => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("entries:{k}"),
                message: format!("cannot remove absent slot entry `{k}`"),
            }),
        }
    }

    for (k, expected_old) in &patch.payload.locale_policies_removed {
        match next.locale_policies.get(k) {
            Some(existing) if existing == expected_old => {
                next.locale_policies.remove(k);
            }
            Some(_) => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("locale_policies:{k}"),
                message: format!(
                    "existing locale policy `{k}` does not match expected removal state"
                ),
            }),
            None => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("locale_policies:{k}"),
                message: format!("cannot remove absent locale policy `{k}`"),
            }),
        }
    }

    for (k, new_policy) in &patch.payload.locale_policies_added {
        if next.locale_policies.contains_key(k) {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("locale_policies:{k}"),
                message: format!("locale policy `{k}` already exists"),
            });
        } else {
            next.locale_policies.insert(k.clone(), new_policy.clone());
        }
    }

    for (k, (expected_old, new_policy)) in &patch.payload.locale_policies_updated {
        match next.locale_policies.get(k) {
            Some(existing) if existing == expected_old => {
                next.locale_policies.insert(k.clone(), new_policy.clone());
            }
            Some(_) => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("locale_policies:{k}"),
                message: format!(
                    "existing locale policy `{k}` does not match expected pre-update state"
                ),
            }),
            None => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("locale_policies:{k}"),
                message: format!("cannot update absent locale policy `{k}`"),
            }),
        }
    }

    for (k, new_entry) in &patch.payload.entries_added {
        if next.entries.contains_key(k) {
            issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("entries:{k}"),
                message: format!("slot entry `{k}` already exists"),
            });
        } else {
            next.entries.insert(k.clone(), new_entry.clone());
        }
    }

    for (k, (expected_old, new_entry)) in &patch.payload.entries_updated {
        match next.entries.get(k) {
            Some(existing) if existing == expected_old => {
                next.entries.insert(k.clone(), new_entry.clone());
            }
            Some(_) => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("entries:{k}"),
                message: format!(
                    "existing slot entry `{k}` does not match expected pre-update state"
                ),
            }),
            None => issues.push(I18nBidiReflowBudgetIssue {
                severity: I18nBidiReflowBudgetIssueSeverity::Error,
                code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                subject: format!("entries:{k}"),
                message: format!("cannot update absent slot entry `{k}`"),
            }),
        }
    }

    next.revision = patch.target_revision;
    next.snapshot_digest = next.compute_digest();

    if let Err(err) = next.validate() {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::InvalidResultSnapshot,
            subject: String::from("snapshot"),
            message: err.to_string(),
        });
    }

    if issues.is_empty() && next.snapshot_digest != patch.target_snapshot_digest {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::TargetDigestMismatch,
            subject: String::from("target_snapshot_digest"),
            message: format!(
                "simulated digest `{}` != expected `{}`",
                encode_hex32(&next.snapshot_digest),
                encode_hex32(&patch.target_snapshot_digest)
            ),
        });
    }

    if issues.is_empty() {
        Ok(next)
    } else {
        Err(issues)
    }
}

fn finalize_preflight_report(
    status: I18nBidiReflowBudgetPreflightStatus,
    patch_id: String,
    touched_locked_locales: BTreeSet<String>,
    touched_protected_slots: BTreeSet<String>,
    issues: Vec<I18nBidiReflowBudgetIssue>,
) -> I18nBidiReflowBudgetPreflightReport {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_BIDI_REFLOW_PREFLIGHT_DIGEST_DOMAIN);
    hash_preflight_status(&mut hasher, status);
    hash_str(&mut hasher, &patch_id);
    hash_str_set(&mut hasher, &touched_locked_locales);
    hash_str_set(&mut hasher, &touched_protected_slots);
    hash_issues(&mut hasher, &issues);
    I18nBidiReflowBudgetPreflightReport {
        status,
        patch_id,
        touched_locked_locales,
        touched_protected_slots,
        issues,
        report_digest: *hasher.finalize().as_bytes(),
    }
}

// ============================================================================
// Preflight, Diagnose, Apply, Rollback, Verify, Conflict Detection API
// ============================================================================

pub fn preflight_i18n_bidi_reflow_budget_delta(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<I18nBidiReflowBudgetPreflightReport, I18nBidiReflowBudgetDeltaPatchError> {
    preflight_i18n_bidi_reflow_budget_delta_with_options(
        snapshot,
        patch,
        &I18nBidiReflowBudgetApplyOptions::default(),
    )
}

pub fn preflight_i18n_bidi_reflow_budget_delta_with_options(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
    options: &I18nBidiReflowBudgetApplyOptions,
) -> Result<I18nBidiReflowBudgetPreflightReport, I18nBidiReflowBudgetDeltaPatchError> {
    snapshot.validate()?;
    patch.validate()?;

    let (touched_locked_locales, touched_protected_slots) =
        collect_touched_guards(snapshot, &patch.payload);
    let mut issues = Vec::new();

    if snapshot.workspace_id != patch.workspace_id {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::WorkspaceMismatch,
            subject: String::from("workspace_id"),
            message: format!(
                "workspace mismatch: snapshot `{}` != patch `{}`",
                snapshot.workspace_id, patch.workspace_id
            ),
        });
        return Ok(finalize_preflight_report(
            I18nBidiReflowBudgetPreflightStatus::Blocked,
            patch.patch_id.clone(),
            touched_locked_locales,
            touched_protected_slots,
            issues,
        ));
    }

    if snapshot.snapshot_digest == patch.target_snapshot_digest
        && snapshot.revision == patch.target_revision
    {
        if options.allow_idempotent_replay {
            return Ok(finalize_preflight_report(
                I18nBidiReflowBudgetPreflightStatus::AlreadyApplied,
                patch.patch_id.clone(),
                touched_locked_locales,
                touched_protected_slots,
                issues,
            ));
        }
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::IdempotentReplayDisabled,
            subject: patch.patch_id.clone(),
            message: String::from("patch already applied and idempotent replay is disabled"),
        });
        return Ok(finalize_preflight_report(
            I18nBidiReflowBudgetPreflightStatus::Blocked,
            patch.patch_id.clone(),
            touched_locked_locales,
            touched_protected_slots,
            issues,
        ));
    }

    if snapshot.revision != patch.base_revision {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::BaseRevisionMismatch,
            subject: String::from("revision"),
            message: format!(
                "snapshot revision {} != patch base_revision {}",
                snapshot.revision, patch.base_revision
            ),
        });
    }

    if snapshot.snapshot_digest != patch.base_snapshot_digest {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::BaseDigestMismatch,
            subject: String::from("base_snapshot_digest"),
            message: format!(
                "snapshot digest `{}` != patch base_snapshot_digest `{}`",
                encode_hex32(&snapshot.snapshot_digest),
                encode_hex32(&patch.base_snapshot_digest)
            ),
        });
    }

    let requires_token = !touched_locked_locales.is_empty() || !touched_protected_slots.is_empty();
    if !touched_locked_locales.is_empty() && !options.allow_locked_locale_mutation {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::LockedLocaleGateBlocked,
            subject: touched_locked_locales
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(","),
            message: String::from("mutation touches locked locales without explicit permission"),
        });
    }
    if !touched_protected_slots.is_empty() && !options.allow_protected_slot_mutation {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::ProtectedSlotGateBlocked,
            subject: touched_protected_slots
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(","),
            message: String::from(
                "mutation touches protected HUD slots without explicit permission",
            ),
        });
    }
    if requires_token && !has_valid_approval_token(options) {
        issues.push(I18nBidiReflowBudgetIssue {
            severity: I18nBidiReflowBudgetIssueSeverity::Error,
            code: I18nBidiReflowBudgetIssueCode::InvalidApprovalToken,
            subject: String::from("approval_token"),
            message: String::from(
                "valid approval token is required when mutating locked locales or protected slots",
            ),
        });
    }

    if issues.is_empty()
        && let Err(sim_issues) = simulate_apply(snapshot, patch)
    {
        issues.extend(sim_issues);
    }

    let status = if issues.is_empty() {
        I18nBidiReflowBudgetPreflightStatus::Ready
    } else {
        I18nBidiReflowBudgetPreflightStatus::Blocked
    };
    Ok(finalize_preflight_report(
        status,
        patch.patch_id.clone(),
        touched_locked_locales,
        touched_protected_slots,
        issues,
    ))
}

pub fn diagnose_i18n_bidi_reflow_budget_delta(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<I18nBidiReflowBudgetDiagnosticReport, I18nBidiReflowBudgetDeltaPatchError> {
    diagnose_i18n_bidi_reflow_budget_delta_with_options(
        snapshot,
        patch,
        &I18nBidiReflowBudgetApplyOptions::default(),
    )
}

pub fn diagnose_i18n_bidi_reflow_budget_delta_with_options(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
    options: &I18nBidiReflowBudgetApplyOptions,
) -> Result<I18nBidiReflowBudgetDiagnosticReport, I18nBidiReflowBudgetDeltaPatchError> {
    let preflight = preflight_i18n_bidi_reflow_budget_delta_with_options(snapshot, patch, options)?;
    let error_count = preflight
        .issues
        .iter()
        .filter(|i| i.severity == I18nBidiReflowBudgetIssueSeverity::Error)
        .count() as u64;
    let warning_count = preflight
        .issues
        .iter()
        .filter(|i| i.severity == I18nBidiReflowBudgetIssueSeverity::Warning)
        .count() as u64;

    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_BIDI_REFLOW_DIAGNOSTIC_DIGEST_DOMAIN);
    hash_preflight_status(&mut hasher, preflight.status);
    hash_str(&mut hasher, &preflight.patch_id);
    hash_str(&mut hasher, &snapshot.workspace_id);
    hash_u64(&mut hasher, error_count);
    hash_u64(&mut hasher, warning_count);
    hash_str_set(&mut hasher, &preflight.touched_locked_locales);
    hash_str_set(&mut hasher, &preflight.touched_protected_slots);
    hash_issues(&mut hasher, &preflight.issues);

    Ok(I18nBidiReflowBudgetDiagnosticReport {
        status: preflight.status,
        patch_id: preflight.patch_id,
        workspace_id: snapshot.workspace_id.clone(),
        error_count,
        warning_count,
        touched_locked_locales: preflight.touched_locked_locales,
        touched_protected_slots: preflight.touched_protected_slots,
        issues: preflight.issues,
        report_digest: *hasher.finalize().as_bytes(),
    })
}

pub fn apply_i18n_bidi_reflow_budget_delta(
    snapshot: &mut I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<I18nBidiReflowBudgetApplyOutcome, I18nBidiReflowBudgetDeltaPatchError> {
    apply_i18n_bidi_reflow_budget_delta_with_options(
        snapshot,
        patch,
        &I18nBidiReflowBudgetApplyOptions::default(),
    )
}

pub fn apply_i18n_bidi_reflow_budget_delta_with_options(
    snapshot: &mut I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
    options: &I18nBidiReflowBudgetApplyOptions,
) -> Result<I18nBidiReflowBudgetApplyOutcome, I18nBidiReflowBudgetDeltaPatchError> {
    snapshot.validate()?;
    patch.validate()?;
    if snapshot.workspace_id != patch.workspace_id {
        return Err(I18nBidiReflowBudgetDeltaPatchError::WorkspaceMismatch {
            expected: snapshot.workspace_id.clone(),
            found: patch.workspace_id.clone(),
        });
    }

    let (touched_locked_locales, touched_protected_slots) =
        collect_touched_guards(snapshot, &patch.payload);

    if snapshot.snapshot_digest == patch.target_snapshot_digest
        && snapshot.revision == patch.target_revision
    {
        if options.allow_idempotent_replay {
            return Ok(I18nBidiReflowBudgetApplyOutcome {
                status: I18nBidiReflowBudgetApplyStatus::AlreadyApplied,
                patch_id: patch.patch_id.clone(),
                resulting_revision: snapshot.revision,
                resulting_snapshot_digest: snapshot.snapshot_digest,
                touched_locked_locales,
                touched_protected_slots,
            });
        }
        return Err(
            I18nBidiReflowBudgetDeltaPatchError::IdempotentReplayDisabled {
                patch_id: patch.patch_id.clone(),
            },
        );
    }

    if snapshot.revision != patch.base_revision {
        return Err(I18nBidiReflowBudgetDeltaPatchError::BaseRevisionMismatch {
            expected: patch.base_revision,
            found: snapshot.revision,
        });
    }
    if snapshot.snapshot_digest != patch.base_snapshot_digest {
        return Err(I18nBidiReflowBudgetDeltaPatchError::BaseDigestMismatch {
            expected: encode_hex32(&patch.base_snapshot_digest),
            found: encode_hex32(&snapshot.snapshot_digest),
        });
    }

    if !touched_locked_locales.is_empty() && !options.allow_locked_locale_mutation {
        return Err(
            I18nBidiReflowBudgetDeltaPatchError::LockedLocaleApprovalRequired {
                locales: touched_locked_locales,
            },
        );
    }
    if !touched_protected_slots.is_empty() && !options.allow_protected_slot_mutation {
        return Err(
            I18nBidiReflowBudgetDeltaPatchError::ProtectedSlotApprovalRequired {
                slots: touched_protected_slots,
            },
        );
    }
    if (!touched_locked_locales.is_empty() || !touched_protected_slots.is_empty())
        && !has_valid_approval_token(options)
    {
        return Err(I18nBidiReflowBudgetDeltaPatchError::InvalidApprovalToken);
    }

    let next = match simulate_apply(snapshot, patch) {
        Ok(next_snap) => next_snap,
        Err(issues) => {
            let first = issues
                .into_iter()
                .next()
                .unwrap_or(I18nBidiReflowBudgetIssue {
                    severity: I18nBidiReflowBudgetIssueSeverity::Error,
                    code: I18nBidiReflowBudgetIssueCode::PreconditionViolation,
                    subject: String::from("patch"),
                    message: String::from("patch simulation failed"),
                });
            return Err(I18nBidiReflowBudgetDeltaPatchError::PreconditionViolation {
                subject: first.subject,
                message: first.message,
            });
        }
    };

    *snapshot = next;
    Ok(I18nBidiReflowBudgetApplyOutcome {
        status: I18nBidiReflowBudgetApplyStatus::Applied,
        patch_id: patch.patch_id.clone(),
        resulting_revision: snapshot.revision,
        resulting_snapshot_digest: snapshot.snapshot_digest,
        touched_locked_locales,
        touched_protected_slots,
    })
}

pub fn apply_i18n_bidi_reflow_budget_delta_cloned(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<
    (
        I18nBidiReflowBudgetSnapshot,
        I18nBidiReflowBudgetApplyOutcome,
    ),
    I18nBidiReflowBudgetDeltaPatchError,
> {
    apply_i18n_bidi_reflow_budget_delta_cloned_with_options(
        snapshot,
        patch,
        &I18nBidiReflowBudgetApplyOptions::default(),
    )
}

pub fn apply_i18n_bidi_reflow_budget_delta_cloned_with_options(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
    options: &I18nBidiReflowBudgetApplyOptions,
) -> Result<
    (
        I18nBidiReflowBudgetSnapshot,
        I18nBidiReflowBudgetApplyOutcome,
    ),
    I18nBidiReflowBudgetDeltaPatchError,
> {
    let mut cloned = snapshot.clone();
    let outcome = apply_i18n_bidi_reflow_budget_delta_with_options(&mut cloned, patch, options)?;
    Ok((cloned, outcome))
}

pub fn apply_i18n_bidi_reflow_budget_delta_rollback(
    snapshot: &mut I18nBidiReflowBudgetSnapshot,
    rollback_plan: &I18nBidiReflowBudgetRollbackPlan,
) -> Result<I18nBidiReflowBudgetApplyOutcome, I18nBidiReflowBudgetDeltaPatchError> {
    apply_i18n_bidi_reflow_budget_delta_rollback_with_options(
        snapshot,
        rollback_plan,
        &I18nBidiReflowBudgetApplyOptions::default(),
    )
}

pub fn apply_i18n_bidi_reflow_budget_delta_rollback_with_options(
    snapshot: &mut I18nBidiReflowBudgetSnapshot,
    rollback_plan: &I18nBidiReflowBudgetRollbackPlan,
    options: &I18nBidiReflowBudgetApplyOptions,
) -> Result<I18nBidiReflowBudgetApplyOutcome, I18nBidiReflowBudgetDeltaPatchError> {
    rollback_plan.validate()?;
    apply_i18n_bidi_reflow_budget_delta_with_options(
        snapshot,
        &rollback_plan.inverse_patch,
        options,
    )
}

pub fn apply_i18n_bidi_reflow_budget_delta_rollback_cloned(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    rollback_plan: &I18nBidiReflowBudgetRollbackPlan,
) -> Result<
    (
        I18nBidiReflowBudgetSnapshot,
        I18nBidiReflowBudgetApplyOutcome,
    ),
    I18nBidiReflowBudgetDeltaPatchError,
> {
    apply_i18n_bidi_reflow_budget_delta_rollback_cloned_with_options(
        snapshot,
        rollback_plan,
        &I18nBidiReflowBudgetApplyOptions::default(),
    )
}

pub fn apply_i18n_bidi_reflow_budget_delta_rollback_cloned_with_options(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    rollback_plan: &I18nBidiReflowBudgetRollbackPlan,
    options: &I18nBidiReflowBudgetApplyOptions,
) -> Result<
    (
        I18nBidiReflowBudgetSnapshot,
        I18nBidiReflowBudgetApplyOutcome,
    ),
    I18nBidiReflowBudgetDeltaPatchError,
> {
    rollback_plan.validate()?;
    apply_i18n_bidi_reflow_budget_delta_cloned_with_options(
        snapshot,
        &rollback_plan.inverse_patch,
        options,
    )
}

pub fn verify_i18n_bidi_reflow_budget_delta(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<I18nBidiReflowBudgetVerificationReport, I18nBidiReflowBudgetDeltaPatchError> {
    verify_i18n_bidi_reflow_budget_delta_with_options(
        snapshot,
        patch,
        &I18nBidiReflowBudgetApplyOptions::default(),
    )
}

pub fn verify_i18n_bidi_reflow_budget_delta_with_options(
    snapshot: &I18nBidiReflowBudgetSnapshot,
    patch: &I18nBidiReflowBudgetDeltaPatch,
    options: &I18nBidiReflowBudgetApplyOptions,
) -> Result<I18nBidiReflowBudgetVerificationReport, I18nBidiReflowBudgetDeltaPatchError> {
    let preflight = preflight_i18n_bidi_reflow_budget_delta_with_options(snapshot, patch, options)?;
    let (verified, simulated_target_digest) = match preflight.status {
        I18nBidiReflowBudgetPreflightStatus::AlreadyApplied => (true, snapshot.snapshot_digest),
        I18nBidiReflowBudgetPreflightStatus::Ready => match simulate_apply(snapshot, patch) {
            Ok(next) => (
                next.snapshot_digest == patch.target_snapshot_digest,
                next.snapshot_digest,
            ),
            Err(_) => (false, [0u8; 32]),
        },
        I18nBidiReflowBudgetPreflightStatus::Blocked => (false, [0u8; 32]),
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_BIDI_REFLOW_VERIFICATION_DIGEST_DOMAIN);
    hash_bool(&mut hasher, verified);
    hash_preflight_status(&mut hasher, preflight.status);
    hash_str(&mut hasher, &preflight.patch_id);
    hasher.update(&patch.target_snapshot_digest);
    hasher.update(&simulated_target_digest);
    hash_issues(&mut hasher, &preflight.issues);

    Ok(I18nBidiReflowBudgetVerificationReport {
        verified,
        status: preflight.status,
        patch_id: preflight.patch_id,
        expected_target_digest: patch.target_snapshot_digest,
        simulated_target_digest,
        issues: preflight.issues,
        report_digest: *hasher.finalize().as_bytes(),
    })
}

pub fn detect_i18n_bidi_reflow_budget_patch_conflicts(
    left: &I18nBidiReflowBudgetDeltaPatch,
    right: &I18nBidiReflowBudgetDeltaPatch,
) -> Result<I18nBidiReflowBudgetConflictReport, I18nBidiReflowBudgetDeltaPatchError> {
    left.validate()?;
    right.validate()?;
    if left.workspace_id != right.workspace_id {
        return Err(I18nBidiReflowBudgetDeltaPatchError::WorkspaceMismatch {
            expected: left.workspace_id.clone(),
            found: right.workspace_id.clone(),
        });
    }

    let mut conflicts = Vec::new();

    if let (Some((_, l_new)), Some((_, r_new))) = (
        &left.payload.base_locale_change,
        &right.payload.base_locale_change,
    ) && l_new != r_new
    {
        conflicts.push(I18nBidiReflowBudgetPatchConflict {
            kind: I18nBidiReflowBudgetConflictKind::BaseLocaleConflict,
            subject: String::from("base_locale"),
            detail: format!("left sets `{l_new}`, right sets `{r_new}`"),
        });
    }

    if let (Some((_, l_qa)), Some((_, r_qa))) = (
        &left.payload.pseudo_loc_qa_gate_change,
        &right.payload.pseudo_loc_qa_gate_change,
    ) && l_qa != r_qa
    {
        conflicts.push(I18nBidiReflowBudgetPatchConflict {
            kind: I18nBidiReflowBudgetConflictKind::QaGatePolicyConflict,
            subject: String::from("pseudo_loc_qa_gate"),
            detail: String::from("both patches modify pseudo_loc_qa_gate with divergent values"),
        });
    }

    let left_locked: BTreeSet<&String> = left
        .payload
        .locked_locales_added
        .iter()
        .chain(left.payload.locked_locales_removed.iter())
        .collect();
    let right_locked: BTreeSet<&String> = right
        .payload
        .locked_locales_added
        .iter()
        .chain(right.payload.locked_locales_removed.iter())
        .collect();
    for loc in left_locked.intersection(&right_locked) {
        let same_add = left.payload.locked_locales_added.contains(*loc)
            && right.payload.locked_locales_added.contains(*loc);
        let same_rem = left.payload.locked_locales_removed.contains(*loc)
            && right.payload.locked_locales_removed.contains(*loc);
        if !same_add && !same_rem {
            conflicts.push(I18nBidiReflowBudgetPatchConflict {
                kind: I18nBidiReflowBudgetConflictKind::LockedLocaleGuardConflict,
                subject: (*loc).clone(),
                detail: format!("conflicting locked_locales mutation on `{loc}`"),
            });
        }
    }

    let left_protected: BTreeSet<&String> = left
        .payload
        .protected_slots_added
        .iter()
        .chain(left.payload.protected_slots_removed.iter())
        .collect();
    let right_protected: BTreeSet<&String> = right
        .payload
        .protected_slots_added
        .iter()
        .chain(right.payload.protected_slots_removed.iter())
        .collect();
    for slot in left_protected.intersection(&right_protected) {
        let same_add = left.payload.protected_slots_added.contains(*slot)
            && right.payload.protected_slots_added.contains(*slot);
        let same_rem = left.payload.protected_slots_removed.contains(*slot)
            && right.payload.protected_slots_removed.contains(*slot);
        if !same_add && !same_rem {
            conflicts.push(I18nBidiReflowBudgetPatchConflict {
                kind: I18nBidiReflowBudgetConflictKind::ProtectedSlotGuardConflict,
                subject: (*slot).clone(),
                detail: format!("conflicting protected_slots mutation on `{slot}`"),
            });
        }
    }

    let left_locales: BTreeSet<&String> = left
        .payload
        .locale_policies_added
        .keys()
        .chain(left.payload.locale_policies_updated.keys())
        .chain(left.payload.locale_policies_removed.keys())
        .collect();
    let right_locales: BTreeSet<&String> = right
        .payload
        .locale_policies_added
        .keys()
        .chain(right.payload.locale_policies_updated.keys())
        .chain(right.payload.locale_policies_removed.keys())
        .collect();
    for loc in left_locales.intersection(&right_locales) {
        let identical = left.payload.locale_policies_added.get(*loc)
            == right.payload.locale_policies_added.get(*loc)
            && left.payload.locale_policies_updated.get(*loc)
                == right.payload.locale_policies_updated.get(*loc)
            && left.payload.locale_policies_removed.get(*loc)
                == right.payload.locale_policies_removed.get(*loc);
        if !identical {
            conflicts.push(I18nBidiReflowBudgetPatchConflict {
                kind: I18nBidiReflowBudgetConflictKind::LocalePolicyConflict,
                subject: (*loc).clone(),
                detail: format!("divergent LocaleBidiPolicy mutation on `{loc}`"),
            });
        }
    }

    let left_entries: BTreeSet<&String> = left
        .payload
        .entries_added
        .keys()
        .chain(left.payload.entries_updated.keys())
        .chain(left.payload.entries_removed.keys())
        .collect();
    let right_entries: BTreeSet<&String> = right
        .payload
        .entries_added
        .keys()
        .chain(right.payload.entries_updated.keys())
        .chain(right.payload.entries_removed.keys())
        .collect();
    for key in left_entries.intersection(&right_entries) {
        let identical = left.payload.entries_added.get(*key)
            == right.payload.entries_added.get(*key)
            && left.payload.entries_updated.get(*key) == right.payload.entries_updated.get(*key)
            && left.payload.entries_removed.get(*key) == right.payload.entries_removed.get(*key);
        if !identical {
            conflicts.push(I18nBidiReflowBudgetPatchConflict {
                kind: I18nBidiReflowBudgetConflictKind::SlotEntryConflict,
                subject: (*key).clone(),
                detail: format!("divergent SlotReflowBudgetEntry mutation on `{key}`"),
            });
        }
    }

    let has_conflicts = !conflicts.is_empty();
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_BIDI_REFLOW_CONFLICT_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, &left.patch_id);
    hash_str(&mut hasher, &right.patch_id);
    hash_bool(&mut hasher, has_conflicts);
    hash_u64(&mut hasher, conflicts.len() as u64);
    for c in &conflicts {
        hash_conflict_kind(&mut hasher, c.kind);
        hash_str(&mut hasher, &c.subject);
        hash_str(&mut hasher, &c.detail);
    }

    Ok(I18nBidiReflowBudgetConflictReport {
        left_patch_id: left.patch_id.clone(),
        right_patch_id: right.patch_id.clone(),
        has_conflicts,
        conflicts,
        report_digest: *hasher.finalize().as_bytes(),
    })
}

// ============================================================================
// Hashing Helpers
// ============================================================================

fn hash_bool(hasher: &mut blake3::Hasher, v: bool) {
    hasher.update(&[u8::from(v)]);
}

fn hash_u32(hasher: &mut blake3::Hasher, v: u32) {
    hasher.update(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, v: u64) {
    hasher.update(&v.to_le_bytes());
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hash_u64(hasher, s.len() as u64);
    hasher.update(s.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, opt: Option<&str>) {
    match opt {
        Some(s) => {
            hash_bool(hasher, true);
            hash_str(hasher, s);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_u64(hasher, set.len() as u64);
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_qa_gate_policy(hasher: &mut blake3::Hasher, p: &PseudoLocQaGatePolicy) {
    hash_bool(hasher, p.enabled);
    hash_u32(hasher, p.expansion_factor_bps);
    hash_u32(hasher, p.max_allowed_truncation_rate_bps);
    hash_u32(hasher, p.max_allowed_overflow_rate_bps);
    hash_u32(hasher, p.max_bidi_leak_count);
    hash_bool(hasher, p.require_rtl_mirror_verification);
    hash_bool(hasher, p.require_bracket_delimiters);
    hash_bool(hasher, p.fail_on_protected_slot_overflow);
}

fn hash_locale_policy_map(hasher: &mut blake3::Hasher, map: &BTreeMap<String, LocaleBidiPolicy>) {
    hash_u64(hasher, map.len() as u64);
    for (k, policy) in map {
        hash_str(hasher, k);
        hasher.update(&policy.policy_digest);
    }
}

fn hash_locale_policy_pair_map(
    hasher: &mut blake3::Hasher,
    map: &BTreeMap<String, (LocaleBidiPolicy, LocaleBidiPolicy)>,
) {
    hash_u64(hasher, map.len() as u64);
    for (k, (old_p, new_p)) in map {
        hash_str(hasher, k);
        hasher.update(&old_p.policy_digest);
        hasher.update(&new_p.policy_digest);
    }
}

fn hash_slot_entry_map(hasher: &mut blake3::Hasher, map: &BTreeMap<String, SlotReflowBudgetEntry>) {
    hash_u64(hasher, map.len() as u64);
    for (k, entry) in map {
        hash_str(hasher, k);
        hasher.update(&entry.entry_digest);
    }
}

fn hash_slot_entry_pair_map(
    hasher: &mut blake3::Hasher,
    map: &BTreeMap<String, (SlotReflowBudgetEntry, SlotReflowBudgetEntry)>,
) {
    hash_u64(hasher, map.len() as u64);
    for (k, (old_e, new_e)) in map {
        hash_str(hasher, k);
        hasher.update(&old_e.entry_digest);
        hasher.update(&new_e.entry_digest);
    }
}

fn hash_stats(hasher: &mut blake3::Hasher, s: &I18nBidiReflowBudgetDeltaStats) {
    hash_bool(hasher, s.base_locale_changed);
    hash_bool(hasher, s.qa_gate_changed);
    hash_u64(hasher, s.locked_locales_added);
    hash_u64(hasher, s.locked_locales_removed);
    hash_u64(hasher, s.protected_slots_added);
    hash_u64(hasher, s.protected_slots_removed);
    hash_u64(hasher, s.locale_policies_added);
    hash_u64(hasher, s.locale_policies_updated);
    hash_u64(hasher, s.locale_policies_removed);
    hash_u64(hasher, s.entries_added);
    hash_u64(hasher, s.entries_updated);
    hash_u64(hasher, s.entries_removed);
}

fn hash_preflight_status(hasher: &mut blake3::Hasher, status: I18nBidiReflowBudgetPreflightStatus) {
    let tag: u8 = match status {
        I18nBidiReflowBudgetPreflightStatus::Ready => 0,
        I18nBidiReflowBudgetPreflightStatus::AlreadyApplied => 1,
        I18nBidiReflowBudgetPreflightStatus::Blocked => 2,
    };
    hasher.update(&[tag]);
}

fn hash_issues(hasher: &mut blake3::Hasher, issues: &[I18nBidiReflowBudgetIssue]) {
    hash_u64(hasher, issues.len() as u64);
    for issue in issues {
        let sev: u8 = match issue.severity {
            I18nBidiReflowBudgetIssueSeverity::Warning => 0,
            I18nBidiReflowBudgetIssueSeverity::Error => 1,
        };
        let code: u8 = match issue.code {
            I18nBidiReflowBudgetIssueCode::WorkspaceMismatch => 0,
            I18nBidiReflowBudgetIssueCode::BaseRevisionMismatch => 1,
            I18nBidiReflowBudgetIssueCode::BaseDigestMismatch => 2,
            I18nBidiReflowBudgetIssueCode::LockedLocaleGateBlocked => 3,
            I18nBidiReflowBudgetIssueCode::ProtectedSlotGateBlocked => 4,
            I18nBidiReflowBudgetIssueCode::InvalidApprovalToken => 5,
            I18nBidiReflowBudgetIssueCode::PreconditionViolation => 6,
            I18nBidiReflowBudgetIssueCode::TargetDigestMismatch => 7,
            I18nBidiReflowBudgetIssueCode::InvalidResultSnapshot => 8,
            I18nBidiReflowBudgetIssueCode::IdempotentReplayDisabled => 9,
        };
        hasher.update(&[sev, code]);
        hash_str(hasher, &issue.subject);
        hash_str(hasher, &issue.message);
    }
}

fn hash_conflict_kind(hasher: &mut blake3::Hasher, kind: I18nBidiReflowBudgetConflictKind) {
    let tag: u8 = match kind {
        I18nBidiReflowBudgetConflictKind::BaseLocaleConflict => 0,
        I18nBidiReflowBudgetConflictKind::QaGatePolicyConflict => 1,
        I18nBidiReflowBudgetConflictKind::LockedLocaleGuardConflict => 2,
        I18nBidiReflowBudgetConflictKind::ProtectedSlotGuardConflict => 3,
        I18nBidiReflowBudgetConflictKind::LocalePolicyConflict => 4,
        I18nBidiReflowBudgetConflictKind::SlotEntryConflict => 5,
    };
    hasher.update(&[tag]);
}

// ============================================================================
// Canonical LF RON Helpers
// ============================================================================

fn check_payload_size(
    bytes: usize,
    format: &'static str,
) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
    if bytes > MAX_I18N_BIDI_REFLOW_PAYLOAD_BYTES {
        return Err(I18nBidiReflowBudgetDeltaPatchError::PayloadTooLarge {
            format,
            bytes,
            max_bytes: MAX_I18N_BIDI_REFLOW_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

fn serialize_ron_canonical_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), I18nBidiReflowBudgetDeltaPatchError> {
    let cfg = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line(String::from("\n"));
    let rendered = ron::ser::to_string_pretty(value, cfg).map_err(|err| {
        I18nBidiReflowBudgetDeltaPatchError::Serialize {
            format: "RON",
            message: err.to_string(),
        }
    })?;
    out.clear();
    out.reserve(rendered.len() + 1);
    for ch in rendered.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    check_payload_size(out.len(), "RON")
}

fn deserialize_ron_strict<T: for<'de> Deserialize<'de>>(
    raw: &str,
) -> Result<T, I18nBidiReflowBudgetDeltaPatchError> {
    check_payload_size(raw.len(), "RON")?;
    ron::from_str(raw).map_err(|err| I18nBidiReflowBudgetDeltaPatchError::Deserialize {
        format: "RON",
        message: err.to_string(),
    })
}

// ============================================================================
// Deterministic Strict JSON Writer & Parser (zero floats, zero duplicate keys)
// ============================================================================

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_bool(v: bool, out: &mut String) {
    out.push_str(if v { "true" } else { "false" });
}

fn write_json_u32(v: u32, out: &mut String) {
    use fmt::Write as _;
    let _ = write!(out, "{v}");
}

fn write_json_u64(v: u64, out: &mut String) {
    use fmt::Write as _;
    let _ = write!(out, "{v}");
}

fn write_json_str_set(set: &BTreeSet<String>, out: &mut String) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_qa_gate_json(p: &PseudoLocQaGatePolicy, out: &mut String) {
    out.push_str("{\"enabled\":");
    write_json_bool(p.enabled, out);
    out.push_str(",\"expansion_factor_bps\":");
    write_json_u32(p.expansion_factor_bps, out);
    out.push_str(",\"fail_on_protected_slot_overflow\":");
    write_json_bool(p.fail_on_protected_slot_overflow, out);
    out.push_str(",\"max_allowed_overflow_rate_bps\":");
    write_json_u32(p.max_allowed_overflow_rate_bps, out);
    out.push_str(",\"max_allowed_truncation_rate_bps\":");
    write_json_u32(p.max_allowed_truncation_rate_bps, out);
    out.push_str(",\"max_bidi_leak_count\":");
    write_json_u32(p.max_bidi_leak_count, out);
    out.push_str(",\"require_bracket_delimiters\":");
    write_json_bool(p.require_bracket_delimiters, out);
    out.push_str(",\"require_rtl_mirror_verification\":");
    write_json_bool(p.require_rtl_mirror_verification, out);
    out.push('}');
}

fn write_locale_policy_json(p: &LocaleBidiPolicy, out: &mut String) {
    out.push_str("{\"default_contraction_floor_bps\":");
    write_json_u32(p.default_contraction_floor_bps, out);
    out.push_str(",\"default_expansion_budget_bps\":");
    write_json_u32(p.default_expansion_budget_bps, out);
    out.push_str(",\"default_mirror_strategy\":");
    write_json_str(p.default_mirror_strategy.as_str(), out);
    out.push_str(",\"direction\":");
    write_json_str(p.direction.as_str(), out);
    out.push_str(",\"force_ltr_hotkeys\":");
    write_json_bool(p.force_ltr_hotkeys, out);
    out.push_str(",\"isolation_mode\":");
    write_json_str(p.isolation_mode.as_str(), out);
    out.push_str(",\"locale\":");
    write_json_str(&p.locale, out);
    out.push_str(",\"max_line_overflow_bps\":");
    write_json_u32(p.max_line_overflow_bps, out);
    out.push_str(",\"mirror_numeric_badges\":");
    write_json_bool(p.mirror_numeric_badges, out);
    out.push_str(",\"mirror_progress_bars\":");
    write_json_bool(p.mirror_progress_bars, out);
    out.push_str(",\"policy_digest\":");
    write_json_str(&encode_hex32(&p.policy_digest), out);
    out.push('}');
}

fn write_locale_policy_map_json(map: &BTreeMap<String, LocaleBidiPolicy>, out: &mut String) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_locale_policy_json(v, out);
    }
    out.push('}');
}

fn write_locale_policy_pair_map_json(
    map: &BTreeMap<String, (LocaleBidiPolicy, LocaleBidiPolicy)>,
    out: &mut String,
) {
    out.push('{');
    for (idx, (k, (old_v, new_v))) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push_str(":[");
        write_locale_policy_json(old_v, out);
        out.push(',');
        write_locale_policy_json(new_v, out);
        out.push(']');
    }
    out.push('}');
}

fn write_slot_entry_json(e: &SlotReflowBudgetEntry, out: &mut String) {
    out.push_str("{\"direction_override\":");
    match e.direction_override {
        Some(d) => write_json_str(d.as_str(), out),
        None => out.push_str("null"),
    }
    out.push_str(",\"entry_digest\":");
    write_json_str(&encode_hex32(&e.entry_digest), out);
    out.push_str(",\"isolation_override\":");
    match e.isolation_override {
        Some(m) => write_json_str(m.as_str(), out),
        None => out.push_str("null"),
    }
    out.push_str(",\"line_height_scale_bps\":");
    write_json_u32(e.line_height_scale_bps, out);
    out.push_str(",\"locale\":");
    write_json_str(&e.locale, out);
    out.push_str(",\"max_contraction_bps\":");
    write_json_u32(e.max_contraction_bps, out);
    out.push_str(",\"max_expansion_bps\":");
    write_json_u32(e.max_expansion_bps, out);
    out.push_str(",\"max_lines\":");
    write_json_u32(e.max_lines, out);
    out.push_str(",\"max_width_px\":");
    write_json_u32(e.max_width_px, out);
    out.push_str(",\"min_font_scale_bps\":");
    write_json_u32(e.min_font_scale_bps, out);
    out.push_str(",\"mirror_strategy\":");
    write_json_str(e.mirror_strategy.as_str(), out);
    out.push_str(",\"overflow_policy\":");
    write_json_str(e.overflow_policy.as_str(), out);
    out.push_str(",\"protected_hud_slot\":");
    write_json_bool(e.protected_hud_slot, out);
    out.push_str(",\"slot_id\":");
    write_json_str(&e.slot_id, out);
    out.push('}');
}

fn write_slot_entry_map_json(map: &BTreeMap<String, SlotReflowBudgetEntry>, out: &mut String) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_slot_entry_json(v, out);
    }
    out.push('}');
}

fn write_slot_entry_pair_map_json(
    map: &BTreeMap<String, (SlotReflowBudgetEntry, SlotReflowBudgetEntry)>,
    out: &mut String,
) {
    out.push('{');
    for (idx, (k, (old_v, new_v))) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push_str(":[");
        write_slot_entry_json(old_v, out);
        out.push(',');
        write_slot_entry_json(new_v, out);
        out.push(']');
    }
    out.push('}');
}

fn write_snapshot_json(s: &I18nBidiReflowBudgetSnapshot, out: &mut String) {
    out.push_str("{\"base_locale\":");
    write_json_str(&s.base_locale, out);
    out.push_str(",\"entries\":");
    write_slot_entry_map_json(&s.entries, out);
    out.push_str(",\"locale_policies\":");
    write_locale_policy_map_json(&s.locale_policies, out);
    out.push_str(",\"locked_locales\":");
    write_json_str_set(&s.locked_locales, out);
    out.push_str(",\"protected_slots\":");
    write_json_str_set(&s.protected_slots, out);
    out.push_str(",\"pseudo_loc_qa_gate\":");
    write_qa_gate_json(&s.pseudo_loc_qa_gate, out);
    out.push_str(",\"revision\":");
    write_json_u64(s.revision, out);
    out.push_str(",\"schema_version\":");
    write_json_u32(s.schema_version, out);
    out.push_str(",\"snapshot_digest\":");
    write_json_str(&encode_hex32(&s.snapshot_digest), out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&s.workspace_id, out);
    out.push('}');
}

fn write_stats_json(s: &I18nBidiReflowBudgetDeltaStats, out: &mut String) {
    out.push_str("{\"base_locale_changed\":");
    write_json_bool(s.base_locale_changed, out);
    out.push_str(",\"entries_added\":");
    write_json_u64(s.entries_added, out);
    out.push_str(",\"entries_removed\":");
    write_json_u64(s.entries_removed, out);
    out.push_str(",\"entries_updated\":");
    write_json_u64(s.entries_updated, out);
    out.push_str(",\"locale_policies_added\":");
    write_json_u64(s.locale_policies_added, out);
    out.push_str(",\"locale_policies_removed\":");
    write_json_u64(s.locale_policies_removed, out);
    out.push_str(",\"locale_policies_updated\":");
    write_json_u64(s.locale_policies_updated, out);
    out.push_str(",\"locked_locales_added\":");
    write_json_u64(s.locked_locales_added, out);
    out.push_str(",\"locked_locales_removed\":");
    write_json_u64(s.locked_locales_removed, out);
    out.push_str(",\"protected_slots_added\":");
    write_json_u64(s.protected_slots_added, out);
    out.push_str(",\"protected_slots_removed\":");
    write_json_u64(s.protected_slots_removed, out);
    out.push_str(",\"qa_gate_changed\":");
    write_json_bool(s.qa_gate_changed, out);
    out.push('}');
}

fn write_payload_json(p: &I18nBidiReflowBudgetDeltaPayload, out: &mut String) {
    out.push_str("{\"base_locale_change\":");
    match &p.base_locale_change {
        Some((old_v, new_v)) => {
            out.push('[');
            write_json_str(old_v, out);
            out.push(',');
            write_json_str(new_v, out);
            out.push(']');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"entries_added\":");
    write_slot_entry_map_json(&p.entries_added, out);
    out.push_str(",\"entries_removed\":");
    write_slot_entry_map_json(&p.entries_removed, out);
    out.push_str(",\"entries_updated\":");
    write_slot_entry_pair_map_json(&p.entries_updated, out);
    out.push_str(",\"locale_policies_added\":");
    write_locale_policy_map_json(&p.locale_policies_added, out);
    out.push_str(",\"locale_policies_removed\":");
    write_locale_policy_map_json(&p.locale_policies_removed, out);
    out.push_str(",\"locale_policies_updated\":");
    write_locale_policy_pair_map_json(&p.locale_policies_updated, out);
    out.push_str(",\"locked_locales_added\":");
    write_json_str_set(&p.locked_locales_added, out);
    out.push_str(",\"locked_locales_removed\":");
    write_json_str_set(&p.locked_locales_removed, out);
    out.push_str(",\"protected_slots_added\":");
    write_json_str_set(&p.protected_slots_added, out);
    out.push_str(",\"protected_slots_removed\":");
    write_json_str_set(&p.protected_slots_removed, out);
    out.push_str(",\"pseudo_loc_qa_gate_change\":");
    match &p.pseudo_loc_qa_gate_change {
        Some((old_q, new_q)) => {
            out.push('[');
            write_qa_gate_json(old_q, out);
            out.push(',');
            write_qa_gate_json(new_q, out);
            out.push(']');
        }
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_patch_json(p: &I18nBidiReflowBudgetDeltaPatch, out: &mut String) {
    out.push_str("{\"base_revision\":");
    write_json_u64(p.base_revision, out);
    out.push_str(",\"base_snapshot_digest\":");
    write_json_str(&encode_hex32(&p.base_snapshot_digest), out);
    out.push_str(",\"patch_digest\":");
    write_json_str(&encode_hex32(&p.patch_digest), out);
    out.push_str(",\"patch_id\":");
    write_json_str(&p.patch_id, out);
    out.push_str(",\"payload\":");
    write_payload_json(&p.payload, out);
    out.push_str(",\"payload_digest\":");
    write_json_str(&encode_hex32(&p.payload_digest), out);
    out.push_str(",\"schema_version\":");
    write_json_u32(p.schema_version, out);
    out.push_str(",\"stats\":");
    write_stats_json(&p.stats, out);
    out.push_str(",\"target_revision\":");
    write_json_u64(p.target_revision, out);
    out.push_str(",\"target_snapshot_digest\":");
    write_json_str(&encode_hex32(&p.target_snapshot_digest), out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&p.workspace_id, out);
    out.push('}');
}

fn write_rollback_json(r: &I18nBidiReflowBudgetRollbackPlan, out: &mut String) {
    out.push_str("{\"forward_patch_digest\":");
    write_json_str(&encode_hex32(&r.forward_patch_digest), out);
    out.push_str(",\"forward_patch_id\":");
    write_json_str(&r.forward_patch_id, out);
    out.push_str(",\"inverse_patch\":");
    write_patch_json(&r.inverse_patch, out);
    out.push_str(",\"rollback_digest\":");
    write_json_str(&encode_hex32(&r.rollback_digest), out);
    out.push_str(",\"rollback_id\":");
    write_json_str(&r.rollback_id, out);
    out.push_str(",\"schema_version\":");
    write_json_u32(r.schema_version, out);
    out.push('}');
}

enum JsonVal {
    Null,
    Bool(bool),
    UInt(u64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> I18nBidiReflowBudgetDeltaPatchError {
        I18nBidiReflowBudgetDeltaPatchError::Deserialize {
            format: "JSON",
            message: format!("offset {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonVal, I18nBidiReflowBudgetDeltaPatchError> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing bytes after JSON root"));
        }
        Ok(val)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nBidiReflowBudgetDeltaPatchError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeds maximum"));
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonVal::Null),
            b'0'..=b'9' => self.parse_uint().map(JsonVal::UInt),
            b'-' => Err(self.err("negative numbers are not permitted in strict integer JSON")),
            _ => Err(self.err(format!("unexpected byte `{}`", b as char))),
        }
    }

    fn expect_literal(
        &mut self,
        lit: &[u8],
        val: JsonVal,
    ) -> Result<JsonVal, I18nBidiReflowBudgetDeltaPatchError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, I18nBidiReflowBudgetDeltaPatchError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'0') {
            self.pos += 1;
            if let Some(&next) = self.bytes.get(self.pos) {
                if next.is_ascii_digit() {
                    return Err(self.err("leading zeros are not allowed in JSON integers"));
                }
                if matches!(next, b'.' | b'e' | b'E') {
                    return Err(self.err("floating-point numbers are forbidden in strict JSON"));
                }
            }
            return Ok(0);
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(self.err("floating-point numbers are forbidden in strict JSON"));
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("u64 overflow: `{slice}`")))
    }

    fn parse_string(&mut self) -> Result<String, I18nBidiReflowBudgetDeltaPatchError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| self.err("invalid \\uXXXX escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| self.err("invalid hex in \\uXXXX escape"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar in \\uXXXX"))?;
                            self.pos += 4;
                            out.push(ch);
                        }
                        _ => return Err(self.err("unsupported JSON escape character")),
                    }
                }
                c if c < 0x20 => return Err(self.err("unescaped control character in JSON string")),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nBidiReflowBudgetDeltaPatchError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nBidiReflowBudgetDeltaPatchError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate JSON object key `{key}`")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(msg: impl Into<String>) -> I18nBidiReflowBudgetDeltaPatchError {
    I18nBidiReflowBudgetDeltaPatchError::Deserialize {
        format: "JSON",
        message: msg.into(),
    }
}

fn as_object<'a>(
    v: &'a JsonVal,
    allowed_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonVal>, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::Object(map) = v else {
        return Err(json_err("expected JSON object"));
    };
    for key in map.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(json_err(format!("unknown JSON field `{key}`")));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonVal>,
    field: &str,
) -> Result<&'a JsonVal, I18nBidiReflowBudgetDeltaPatchError> {
    map.get(field)
        .ok_or_else(|| json_err(format!("missing required JSON field `{field}`")))
}

fn as_u32(v: &JsonVal, field: &str) -> Result<u32, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::UInt(n) = v else {
        return Err(json_err(format!(
            "field `{field}` must be unsigned integer"
        )));
    };
    u32::try_from(*n).map_err(|_| json_err(format!("field `{field}` overflows u32")))
}

fn as_u64(v: &JsonVal, field: &str) -> Result<u64, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::UInt(n) = v else {
        return Err(json_err(format!(
            "field `{field}` must be unsigned integer"
        )));
    };
    Ok(*n)
}

fn as_bool(v: &JsonVal, field: &str) -> Result<bool, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::Bool(b) = v else {
        return Err(json_err(format!("field `{field}` must be boolean")));
    };
    Ok(*b)
}

fn as_str<'a>(v: &'a JsonVal, field: &str) -> Result<&'a str, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::Str(s) = v else {
        return Err(json_err(format!("field `{field}` must be string")));
    };
    Ok(s.as_str())
}

fn as_hex32(v: &JsonVal, field: &str) -> Result<[u8; 32], I18nBidiReflowBudgetDeltaPatchError> {
    let raw = as_str(v, field)?;
    decode_hex32(raw).map_err(|msg| json_err(format!("field `{field}`: {msg}")))
}

fn as_str_set(
    v: &JsonVal,
    field: &str,
) -> Result<BTreeSet<String>, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::Array(items) = v else {
        return Err(json_err(format!("field `{field}` must be array")));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = as_str(item, field)?;
        if !set.insert(s.to_owned()) {
            return Err(json_err(format!("duplicate item `{s}` in set `{field}`")));
        }
    }
    Ok(set)
}

fn parse_qa_gate_json(
    v: &JsonVal,
) -> Result<PseudoLocQaGatePolicy, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "enabled",
        "expansion_factor_bps",
        "max_allowed_truncation_rate_bps",
        "max_allowed_overflow_rate_bps",
        "max_bidi_leak_count",
        "require_rtl_mirror_verification",
        "require_bracket_delimiters",
        "fail_on_protected_slot_overflow",
    ];
    let map = as_object(v, KEYS)?;
    Ok(PseudoLocQaGatePolicy {
        enabled: as_bool(req_field(map, "enabled")?, "enabled")?,
        expansion_factor_bps: as_u32(
            req_field(map, "expansion_factor_bps")?,
            "expansion_factor_bps",
        )?,
        max_allowed_truncation_rate_bps: as_u32(
            req_field(map, "max_allowed_truncation_rate_bps")?,
            "max_allowed_truncation_rate_bps",
        )?,
        max_allowed_overflow_rate_bps: as_u32(
            req_field(map, "max_allowed_overflow_rate_bps")?,
            "max_allowed_overflow_rate_bps",
        )?,
        max_bidi_leak_count: as_u32(
            req_field(map, "max_bidi_leak_count")?,
            "max_bidi_leak_count",
        )?,
        require_rtl_mirror_verification: as_bool(
            req_field(map, "require_rtl_mirror_verification")?,
            "require_rtl_mirror_verification",
        )?,
        require_bracket_delimiters: as_bool(
            req_field(map, "require_bracket_delimiters")?,
            "require_bracket_delimiters",
        )?,
        fail_on_protected_slot_overflow: as_bool(
            req_field(map, "fail_on_protected_slot_overflow")?,
            "fail_on_protected_slot_overflow",
        )?,
    })
}

fn parse_locale_policy_json(
    v: &JsonVal,
) -> Result<LocaleBidiPolicy, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "locale",
        "direction",
        "isolation_mode",
        "default_mirror_strategy",
        "mirror_numeric_badges",
        "mirror_progress_bars",
        "force_ltr_hotkeys",
        "default_expansion_budget_bps",
        "default_contraction_floor_bps",
        "max_line_overflow_bps",
        "policy_digest",
    ];
    let map = as_object(v, KEYS)?;
    Ok(LocaleBidiPolicy {
        locale: as_str(req_field(map, "locale")?, "locale")?.to_owned(),
        direction: BidiDirection::parse_str(as_str(req_field(map, "direction")?, "direction")?)?,
        isolation_mode: BidiIsolationMode::parse_str(as_str(
            req_field(map, "isolation_mode")?,
            "isolation_mode",
        )?)?,
        default_mirror_strategy: HudMirrorStrategy::parse_str(as_str(
            req_field(map, "default_mirror_strategy")?,
            "default_mirror_strategy",
        )?)?,
        mirror_numeric_badges: as_bool(
            req_field(map, "mirror_numeric_badges")?,
            "mirror_numeric_badges",
        )?,
        mirror_progress_bars: as_bool(
            req_field(map, "mirror_progress_bars")?,
            "mirror_progress_bars",
        )?,
        force_ltr_hotkeys: as_bool(req_field(map, "force_ltr_hotkeys")?, "force_ltr_hotkeys")?,
        default_expansion_budget_bps: as_u32(
            req_field(map, "default_expansion_budget_bps")?,
            "default_expansion_budget_bps",
        )?,
        default_contraction_floor_bps: as_u32(
            req_field(map, "default_contraction_floor_bps")?,
            "default_contraction_floor_bps",
        )?,
        max_line_overflow_bps: as_u32(
            req_field(map, "max_line_overflow_bps")?,
            "max_line_overflow_bps",
        )?,
        policy_digest: as_hex32(req_field(map, "policy_digest")?, "policy_digest")?,
    })
}

fn parse_locale_policy_map_json(
    v: &JsonVal,
) -> Result<BTreeMap<String, LocaleBidiPolicy>, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::Object(map) = v else {
        return Err(json_err("expected JSON object for locale policy map"));
    };
    let mut out = BTreeMap::new();
    for (k, val) in map {
        out.insert(k.clone(), parse_locale_policy_json(val)?);
    }
    Ok(out)
}

fn parse_locale_policy_pair_map_json(
    v: &JsonVal,
) -> Result<
    BTreeMap<String, (LocaleBidiPolicy, LocaleBidiPolicy)>,
    I18nBidiReflowBudgetDeltaPatchError,
> {
    let JsonVal::Object(map) = v else {
        return Err(json_err("expected JSON object for locale policy pair map"));
    };
    let mut out = BTreeMap::new();
    for (k, val) in map {
        let JsonVal::Array(pair) = val else {
            return Err(json_err(
                "expected 2-element array for updated locale policy",
            ));
        };
        if pair.len() != 2 {
            return Err(json_err(
                "expected 2-element array for updated locale policy",
            ));
        }
        out.insert(
            k.clone(),
            (
                parse_locale_policy_json(&pair[0])?,
                parse_locale_policy_json(&pair[1])?,
            ),
        );
    }
    Ok(out)
}

fn parse_slot_entry_json(
    v: &JsonVal,
) -> Result<SlotReflowBudgetEntry, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "locale",
        "slot_id",
        "direction_override",
        "isolation_override",
        "mirror_strategy",
        "max_width_px",
        "max_lines",
        "min_font_scale_bps",
        "max_expansion_bps",
        "max_contraction_bps",
        "line_height_scale_bps",
        "overflow_policy",
        "protected_hud_slot",
        "entry_digest",
    ];
    let map = as_object(v, KEYS)?;
    let direction_override = match req_field(map, "direction_override")? {
        JsonVal::Null => None,
        other => Some(BidiDirection::parse_str(as_str(
            other,
            "direction_override",
        )?)?),
    };
    let isolation_override = match req_field(map, "isolation_override")? {
        JsonVal::Null => None,
        other => Some(BidiIsolationMode::parse_str(as_str(
            other,
            "isolation_override",
        )?)?),
    };
    Ok(SlotReflowBudgetEntry {
        locale: as_str(req_field(map, "locale")?, "locale")?.to_owned(),
        slot_id: as_str(req_field(map, "slot_id")?, "slot_id")?.to_owned(),
        direction_override,
        isolation_override,
        mirror_strategy: HudMirrorStrategy::parse_str(as_str(
            req_field(map, "mirror_strategy")?,
            "mirror_strategy",
        )?)?,
        max_width_px: as_u32(req_field(map, "max_width_px")?, "max_width_px")?,
        max_lines: as_u32(req_field(map, "max_lines")?, "max_lines")?,
        min_font_scale_bps: as_u32(req_field(map, "min_font_scale_bps")?, "min_font_scale_bps")?,
        max_expansion_bps: as_u32(req_field(map, "max_expansion_bps")?, "max_expansion_bps")?,
        max_contraction_bps: as_u32(
            req_field(map, "max_contraction_bps")?,
            "max_contraction_bps",
        )?,
        line_height_scale_bps: as_u32(
            req_field(map, "line_height_scale_bps")?,
            "line_height_scale_bps",
        )?,
        overflow_policy: ReflowOverflowPolicy::parse_str(as_str(
            req_field(map, "overflow_policy")?,
            "overflow_policy",
        )?)?,
        protected_hud_slot: as_bool(req_field(map, "protected_hud_slot")?, "protected_hud_slot")?,
        entry_digest: as_hex32(req_field(map, "entry_digest")?, "entry_digest")?,
    })
}

fn parse_slot_entry_map_json(
    v: &JsonVal,
) -> Result<BTreeMap<String, SlotReflowBudgetEntry>, I18nBidiReflowBudgetDeltaPatchError> {
    let JsonVal::Object(map) = v else {
        return Err(json_err("expected JSON object for slot entry map"));
    };
    let mut out = BTreeMap::new();
    for (k, val) in map {
        out.insert(k.clone(), parse_slot_entry_json(val)?);
    }
    Ok(out)
}

fn parse_slot_entry_pair_map_json(
    v: &JsonVal,
) -> Result<
    BTreeMap<String, (SlotReflowBudgetEntry, SlotReflowBudgetEntry)>,
    I18nBidiReflowBudgetDeltaPatchError,
> {
    let JsonVal::Object(map) = v else {
        return Err(json_err("expected JSON object for slot entry pair map"));
    };
    let mut out = BTreeMap::new();
    for (k, val) in map {
        let JsonVal::Array(pair) = val else {
            return Err(json_err("expected 2-element array for updated slot entry"));
        };
        if pair.len() != 2 {
            return Err(json_err("expected 2-element array for updated slot entry"));
        }
        out.insert(
            k.clone(),
            (
                parse_slot_entry_json(&pair[0])?,
                parse_slot_entry_json(&pair[1])?,
            ),
        );
    }
    Ok(out)
}

fn parse_snapshot_json(
    v: &JsonVal,
) -> Result<I18nBidiReflowBudgetSnapshot, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "schema_version",
        "workspace_id",
        "base_locale",
        "revision",
        "pseudo_loc_qa_gate",
        "locked_locales",
        "protected_slots",
        "locale_policies",
        "entries",
        "snapshot_digest",
    ];
    let map = as_object(v, KEYS)?;
    Ok(I18nBidiReflowBudgetSnapshot {
        schema_version: as_u32(req_field(map, "schema_version")?, "schema_version")?,
        workspace_id: as_str(req_field(map, "workspace_id")?, "workspace_id")?.to_owned(),
        base_locale: as_str(req_field(map, "base_locale")?, "base_locale")?.to_owned(),
        revision: as_u64(req_field(map, "revision")?, "revision")?,
        pseudo_loc_qa_gate: parse_qa_gate_json(req_field(map, "pseudo_loc_qa_gate")?)?,
        locked_locales: as_str_set(req_field(map, "locked_locales")?, "locked_locales")?,
        protected_slots: as_str_set(req_field(map, "protected_slots")?, "protected_slots")?,
        locale_policies: parse_locale_policy_map_json(req_field(map, "locale_policies")?)?,
        entries: parse_slot_entry_map_json(req_field(map, "entries")?)?,
        snapshot_digest: as_hex32(req_field(map, "snapshot_digest")?, "snapshot_digest")?,
    })
}

fn parse_stats_json(
    v: &JsonVal,
) -> Result<I18nBidiReflowBudgetDeltaStats, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "base_locale_changed",
        "qa_gate_changed",
        "locked_locales_added",
        "locked_locales_removed",
        "protected_slots_added",
        "protected_slots_removed",
        "locale_policies_added",
        "locale_policies_updated",
        "locale_policies_removed",
        "entries_added",
        "entries_updated",
        "entries_removed",
    ];
    let map = as_object(v, KEYS)?;
    Ok(I18nBidiReflowBudgetDeltaStats {
        base_locale_changed: as_bool(
            req_field(map, "base_locale_changed")?,
            "base_locale_changed",
        )?,
        qa_gate_changed: as_bool(req_field(map, "qa_gate_changed")?, "qa_gate_changed")?,
        locked_locales_added: as_u64(
            req_field(map, "locked_locales_added")?,
            "locked_locales_added",
        )?,
        locked_locales_removed: as_u64(
            req_field(map, "locked_locales_removed")?,
            "locked_locales_removed",
        )?,
        protected_slots_added: as_u64(
            req_field(map, "protected_slots_added")?,
            "protected_slots_added",
        )?,
        protected_slots_removed: as_u64(
            req_field(map, "protected_slots_removed")?,
            "protected_slots_removed",
        )?,
        locale_policies_added: as_u64(
            req_field(map, "locale_policies_added")?,
            "locale_policies_added",
        )?,
        locale_policies_updated: as_u64(
            req_field(map, "locale_policies_updated")?,
            "locale_policies_updated",
        )?,
        locale_policies_removed: as_u64(
            req_field(map, "locale_policies_removed")?,
            "locale_policies_removed",
        )?,
        entries_added: as_u64(req_field(map, "entries_added")?, "entries_added")?,
        entries_updated: as_u64(req_field(map, "entries_updated")?, "entries_updated")?,
        entries_removed: as_u64(req_field(map, "entries_removed")?, "entries_removed")?,
    })
}

fn parse_payload_json(
    v: &JsonVal,
) -> Result<I18nBidiReflowBudgetDeltaPayload, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "base_locale_change",
        "pseudo_loc_qa_gate_change",
        "locked_locales_added",
        "locked_locales_removed",
        "protected_slots_added",
        "protected_slots_removed",
        "locale_policies_added",
        "locale_policies_updated",
        "locale_policies_removed",
        "entries_added",
        "entries_updated",
        "entries_removed",
    ];
    let map = as_object(v, KEYS)?;
    let base_locale_change = match req_field(map, "base_locale_change")? {
        JsonVal::Null => None,
        JsonVal::Array(pair) if pair.len() == 2 => Some((
            as_str(&pair[0], "base_locale_change[0]")?.to_owned(),
            as_str(&pair[1], "base_locale_change[1]")?.to_owned(),
        )),
        _ => return Err(json_err("base_locale_change must be null or [old, new]")),
    };
    let pseudo_loc_qa_gate_change = match req_field(map, "pseudo_loc_qa_gate_change")? {
        JsonVal::Null => None,
        JsonVal::Array(pair) if pair.len() == 2 => {
            Some((parse_qa_gate_json(&pair[0])?, parse_qa_gate_json(&pair[1])?))
        }
        _ => {
            return Err(json_err(
                "pseudo_loc_qa_gate_change must be null or [old, new]",
            ));
        }
    };
    Ok(I18nBidiReflowBudgetDeltaPayload {
        base_locale_change,
        pseudo_loc_qa_gate_change,
        locked_locales_added: as_str_set(
            req_field(map, "locked_locales_added")?,
            "locked_locales_added",
        )?,
        locked_locales_removed: as_str_set(
            req_field(map, "locked_locales_removed")?,
            "locked_locales_removed",
        )?,
        protected_slots_added: as_str_set(
            req_field(map, "protected_slots_added")?,
            "protected_slots_added",
        )?,
        protected_slots_removed: as_str_set(
            req_field(map, "protected_slots_removed")?,
            "protected_slots_removed",
        )?,
        locale_policies_added: parse_locale_policy_map_json(req_field(
            map,
            "locale_policies_added",
        )?)?,
        locale_policies_updated: parse_locale_policy_pair_map_json(req_field(
            map,
            "locale_policies_updated",
        )?)?,
        locale_policies_removed: parse_locale_policy_map_json(req_field(
            map,
            "locale_policies_removed",
        )?)?,
        entries_added: parse_slot_entry_map_json(req_field(map, "entries_added")?)?,
        entries_updated: parse_slot_entry_pair_map_json(req_field(map, "entries_updated")?)?,
        entries_removed: parse_slot_entry_map_json(req_field(map, "entries_removed")?)?,
    })
}

fn parse_patch_json(
    v: &JsonVal,
) -> Result<I18nBidiReflowBudgetDeltaPatch, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "schema_version",
        "patch_id",
        "workspace_id",
        "base_revision",
        "target_revision",
        "base_snapshot_digest",
        "target_snapshot_digest",
        "payload_digest",
        "stats",
        "payload",
        "patch_digest",
    ];
    let map = as_object(v, KEYS)?;
    Ok(I18nBidiReflowBudgetDeltaPatch {
        schema_version: as_u32(req_field(map, "schema_version")?, "schema_version")?,
        patch_id: as_str(req_field(map, "patch_id")?, "patch_id")?.to_owned(),
        workspace_id: as_str(req_field(map, "workspace_id")?, "workspace_id")?.to_owned(),
        base_revision: as_u64(req_field(map, "base_revision")?, "base_revision")?,
        target_revision: as_u64(req_field(map, "target_revision")?, "target_revision")?,
        base_snapshot_digest: as_hex32(
            req_field(map, "base_snapshot_digest")?,
            "base_snapshot_digest",
        )?,
        target_snapshot_digest: as_hex32(
            req_field(map, "target_snapshot_digest")?,
            "target_snapshot_digest",
        )?,
        payload_digest: as_hex32(req_field(map, "payload_digest")?, "payload_digest")?,
        stats: parse_stats_json(req_field(map, "stats")?)?,
        payload: parse_payload_json(req_field(map, "payload")?)?,
        patch_digest: as_hex32(req_field(map, "patch_digest")?, "patch_digest")?,
    })
}

fn parse_rollback_json(
    v: &JsonVal,
) -> Result<I18nBidiReflowBudgetRollbackPlan, I18nBidiReflowBudgetDeltaPatchError> {
    const KEYS: &[&str] = &[
        "schema_version",
        "rollback_id",
        "forward_patch_id",
        "forward_patch_digest",
        "inverse_patch",
        "rollback_digest",
    ];
    let map = as_object(v, KEYS)?;
    Ok(I18nBidiReflowBudgetRollbackPlan {
        schema_version: as_u32(req_field(map, "schema_version")?, "schema_version")?,
        rollback_id: as_str(req_field(map, "rollback_id")?, "rollback_id")?.to_owned(),
        forward_patch_id: as_str(req_field(map, "forward_patch_id")?, "forward_patch_id")?
            .to_owned(),
        forward_patch_digest: as_hex32(
            req_field(map, "forward_patch_digest")?,
            "forward_patch_digest",
        )?,
        inverse_patch: parse_patch_json(req_field(map, "inverse_patch")?)?,
        rollback_digest: as_hex32(req_field(map, "rollback_digest")?, "rollback_digest")?,
    })
}
