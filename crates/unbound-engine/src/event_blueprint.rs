use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_animation::{
    AnimEventPayload, AnimGraphEvalState, AnimNotifyPhase, AnimParamKind, AnimParamLiteral,
    BlackboardParamBindingDef, BlackboardParamConversion, CompareOp, CompiledAnimGraph,
    DiagnosticSeverity, EmittedGraphEvent, EntityAnimationEvent, GraphDiagnostic,
    GraphValidationReport,
};
use unbound_engine_audio::{
    AttenuationCurve, AudioBus, AudioCommandEvent, AudioPlayRequest, AudioSource,
    SpatialAudioParams,
};
use unbound_engine_core::{
    Blackboard, BlackboardKey, BlackboardValue, BlackboardValueKind, Blake3Hasher, Entity,
    GameplayTag, GameplayTagSet, GlobalTransform, HashLayer, PieParticipant, Quat, SystemContext,
    TimeMachineError, TimeMachineParticipant, Transform, Vec2, Vec3, canonical_f32_bits,
    canonical_f64_bits,
};
use unbound_engine_input::{HapticCommand, HapticTarget, InputRuntime};
use unbound_engine_physics::PhysicsWorld;

use crate::bridge::AnimEventPhaseFilter;

/// Supported schema version for `.eventbp.ron` / [`EventBlueprintAsset`].
pub const EVENT_BLUEPRINT_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`CompiledEventBlueprint::structure_hash`].
pub const EVENT_BLUEPRINT_STRUCTURE_HASH_DOMAIN: &str = "unbound.eventbp.structure.v1:";

/// Binary snapshot magic header for EventBlueprint runtime state (`ANBP`).
pub const MAGIC_EVENT_BP: [u8; 4] = *b"ANBP";

/// Binary snapshot wire format version for `ANBP`.
pub const EVENT_BP_SNAPSHOT_VERSION: u32 = 1;

/// Hard budget: maximum nesting depth of [`BpConditionExpr`].
pub const BP_MAX_EXPR_DEPTH: usize = 16;

/// Hard budget: maximum number of actions in a single [`EventBlueprintRuleDef`].
pub const BP_MAX_ACTIONS_PER_RULE: usize = 32;

/// Hard budget: maximum rules fired per entity in a single simulation tick.
pub const BP_MAX_RULES_FIRED_PER_ENTITY_PER_TICK: usize = 32;

/// Hard budget: maximum commands emitted per entity in a single simulation tick.
pub const BP_MAX_COMMANDS_PER_ENTITY_PER_TICK: usize = 64;

/// Hard budget: maximum intra-tick cascade rounds per entity.
pub const BP_MAX_CASCADE_DEPTH: usize = 4;

/// Maximum number of trace records retained in [`EventBlueprintRuntime`].
pub const BP_MAX_RETAINED_TRACES: usize = 256;

const DEFAULT_SPATIAL_MIN_DISTANCE: f32 = 1.0;
const DEFAULT_SPATIAL_MAX_DISTANCE: f32 = 30.0;
const FLOAT_CMP_EPSILON_F32: f32 = 1e-6;
const FLOAT_CMP_EPSILON_F64: f64 = 1e-9;

/// Diagnostic code: unsupported `schema_version` or unknown RON field.
pub const E_BP_SCHEMA_VERSION: &str = "E_BP_SCHEMA_VERSION";
/// Diagnostic code: duplicate rule identifier.
pub const E_BP_DUPLICATE_RULE_ID: &str = "E_BP_DUPLICATE_RULE_ID";
/// Diagnostic code: invalid or incompatible parameter/state/event/tag target.
pub const E_BP_INVALID_ACTION_TARGET: &str = "E_BP_INVALID_ACTION_TARGET";
/// Diagnostic code: condition AST depth or action budget exceeded.
pub const E_BP_DEPTH_OR_BUDGET_EXCEEDED: &str = "E_BP_DEPTH_OR_BUDGET_EXCEEDED";
/// Diagnostic code: non-finite float or invalid negative magnitude.
pub const E_BP_NON_FINITE_FLOAT: &str = "E_BP_NON_FINITE_FLOAT";
/// Diagnostic code: static zero-cooldown feedback loop detected.
pub const E_BP_STATIC_FEEDBACK_LOOP: &str = "E_BP_STATIC_FEEDBACK_LOOP";
/// Diagnostic code: runtime cascade or command budget truncated.
pub const W_BP_CASCADE_BUDGET_EXCEEDED: &str = "W_BP_CASCADE_BUDGET_EXCEEDED";

#[inline]
#[must_use]
fn sanitize_signed_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
#[must_use]
fn sanitize_signed_f64(value: f64) -> f64 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

/// Type alias matching ADR-0009 Section 4.1 schema naming.
pub type EventBlueprintAssetDef = EventBlueprintAsset;

/// Pure-data deterministic event blueprint asset definition (`.eventbp.ron`).
///
/// `editor_layout` is view-only metadata and is strictly excluded from
/// [`CompiledEventBlueprint::structure_hash`].
#[derive(Debug, Clone, PartialEq)]
pub struct EventBlueprintAsset {
    pub schema_version: u32,
    pub blueprint_id: String,
    pub rules: Vec<EventBlueprintRuleDef>,
    pub editor_layout: Option<BTreeMap<String, [f32; 2]>>,
}

impl EventBlueprintAsset {
    #[must_use]
    pub fn new(blueprint_id: impl Into<String>) -> Self {
        Self {
            schema_version: EVENT_BLUEPRINT_SCHEMA_VERSION,
            blueprint_id: blueprint_id.into(),
            rules: Vec::new(),
            editor_layout: None,
        }
    }

    pub fn add_rule(&mut self, rule: EventBlueprintRuleDef) -> &mut Self {
        self.rules.push(rule);
        self
    }

    #[must_use]
    pub fn with_rule(mut self, rule: EventBlueprintRuleDef) -> Self {
        self.rules.push(rule);
        self
    }
}

/// Declarative rule inside an [`EventBlueprintAsset`].
#[derive(Debug, Clone, PartialEq)]
pub struct EventBlueprintRuleDef {
    pub rule_id: String,
    pub priority: i32,
    pub trigger: EventTriggerDef,
    pub guard: BpConditionExpr,
    pub cooldown_ticks: u32,
    pub actions: Vec<BpActionExpr>,
}

/// Tag transition edge for [`EventTriggerDef::OnGameplayTagChanged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GameplayTagChange {
    Added,
    Removed,
}

impl GameplayTagChange {
    #[inline]
    const fn tag_u8(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
        }
    }
}

/// Mutation operation for [`BpActionExpr::ModifyGameplayTag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GameplayTagOp {
    Add,
    Remove,
}

impl GameplayTagOp {
    #[inline]
    const fn tag_u8(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Remove => 1,
        }
    }
}

/// Event trigger source for an [`EventBlueprintRuleDef`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventTriggerDef {
    OnAnimEvent {
        event_id: String,
        phase_filter: AnimEventPhaseFilter,
    },
    OnAnimStateEnter {
        machine_id: String,
        state_id: String,
    },
    OnAnimStateExit {
        machine_id: String,
        state_id: String,
    },
    OnBlackboardChanged {
        key: String,
    },
    OnBtSignal {
        signal_id: String,
    },
    OnGameplayTagChanged {
        tag: String,
        change: GameplayTagChange,
    },
}

/// Pure-data literal used in blackboard comparisons and writes.
#[derive(Debug, Clone, PartialEq)]
pub enum BpBlackboardLiteral {
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    Text(String),
    Tag(String),
}

impl BpBlackboardLiteral {
    #[must_use]
    pub const fn kind(&self) -> BlackboardValueKind {
        match self {
            Self::Bool(_) => BlackboardValueKind::Bool,
            Self::I64(_) => BlackboardValueKind::I64,
            Self::U64(_) => BlackboardValueKind::U64,
            Self::F64(_) => BlackboardValueKind::F64,
            Self::Text(_) => BlackboardValueKind::Text,
            Self::Tag(_) => BlackboardValueKind::Tag,
        }
    }

    #[must_use]
    pub fn is_finite(&self) -> bool {
        match self {
            Self::F64(v) => v.is_finite(),
            Self::Bool(_) | Self::I64(_) | Self::U64(_) | Self::Text(_) | Self::Tag(_) => true,
        }
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        match self {
            Self::F64(v) => Self::F64(sanitize_signed_f64(*v)),
            other => other.clone(),
        }
    }

    pub fn to_blackboard_value(&self) -> Result<BlackboardValue, String> {
        match self {
            Self::Bool(v) => Ok(BlackboardValue::Bool(*v)),
            Self::I64(v) => Ok(BlackboardValue::I64(*v)),
            Self::U64(v) => Ok(BlackboardValue::U64(*v)),
            Self::F64(v) => {
                if !v.is_finite() {
                    return Err("non-finite f64 literal".to_owned());
                }
                Ok(BlackboardValue::F64(sanitize_signed_f64(*v)))
            }
            Self::Text(v) => Ok(BlackboardValue::Text(v.clone())),
            Self::Tag(raw) => GameplayTag::new(raw.clone())
                .map(BlackboardValue::Tag)
                .map_err(|err| err.to_string()),
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self.sanitized() {
            Self::Bool(v) => {
                hasher.write_u32(0);
                hasher.write_bool(v);
            }
            Self::I64(v) => {
                hasher.write_u32(1);
                hasher.write_i64(v);
            }
            Self::U64(v) => {
                hasher.write_u32(2);
                hasher.write_u64(v);
            }
            Self::F64(v) => {
                hasher.write_u32(3);
                hasher.write_u64(canonical_f64_bits(v));
            }
            Self::Text(v) => {
                hasher.write_u32(4);
                hasher.write_str(&v);
            }
            Self::Tag(v) => {
                hasher.write_u32(5);
                hasher.write_str(&v);
            }
        }
    }
}

/// Value source for [`BpActionExpr::WriteBlackboard`].
#[derive(Debug, Clone, PartialEq)]
pub enum BpBlackboardWriteValue {
    Literal(BpBlackboardLiteral),
    CurrentSimTick,
}

/// Bounded pure-data guard AST for [`EventBlueprintRuleDef`].
#[derive(Debug, Clone, PartialEq)]
pub enum BpConditionExpr {
    Always,
    HasGameplayTag(String),
    BlackboardCmp {
        key: String,
        op: CompareOp,
        rhs: BpBlackboardLiteral,
    },
    AnimParamCmp {
        param: String,
        op: CompareOp,
        rhs: AnimParamLiteral,
    },
    PayloadTagEquals(String),
    PayloadIntCmp {
        op: CompareOp,
        rhs: i64,
    },
    Not(Box<BpConditionExpr>),
    And(Vec<BpConditionExpr>),
    Or(Vec<BpConditionExpr>),
}

impl BpConditionExpr {
    /// Returns the AST nesting depth (a leaf node has depth `1`).
    #[must_use]
    pub fn depth(&self) -> usize {
        match self {
            Self::Always
            | Self::HasGameplayTag(_)
            | Self::BlackboardCmp { .. }
            | Self::AnimParamCmp { .. }
            | Self::PayloadTagEquals(_)
            | Self::PayloadIntCmp { .. } => 1,
            Self::Not(inner) => 1 + inner.depth(),
            Self::And(children) | Self::Or(children) => {
                1 + children.iter().map(Self::depth).max().unwrap_or(0)
            }
        }
    }

    /// Returns `true` if the expression is statically equivalent to `Always`.
    #[must_use]
    pub fn is_trivially_always(&self) -> bool {
        match self {
            Self::Always => true,
            Self::And(children) => children.iter().all(Self::is_trivially_always),
            Self::Or(children) => children.iter().any(Self::is_trivially_always),
            Self::Not(_)
            | Self::HasGameplayTag(_)
            | Self::BlackboardCmp { .. }
            | Self::AnimParamCmp { .. }
            | Self::PayloadTagEquals(_)
            | Self::PayloadIntCmp { .. } => false,
        }
    }
}

/// Declarative deferred action emitted when a blueprint rule fires.
#[derive(Debug, Clone, PartialEq)]
pub enum BpActionExpr {
    PlayAudio {
        cue_id: String,
        bus: AudioBus,
        spatial_from_entity: bool,
        volume_scale: f32,
        pitch: f32,
    },
    TriggerHaptic {
        low_frequency: f32,
        high_frequency: f32,
        duration_ticks: u32,
    },
    ApplyImpulse {
        impulse: [f32; 3],
        use_entity_forward: bool,
    },
    RecordTelemetry {
        tag: String,
    },
    SetAnimParam {
        param: String,
        value: AnimParamLiteral,
    },
    FireAnimTrigger {
        param: String,
    },
    WriteBlackboard {
        key: String,
        value: BpBlackboardWriteValue,
    },
    ModifyGameplayTag {
        op: GameplayTagOp,
        tag: String,
    },
    EmitBtSignal {
        signal_id: String,
    },
}

/// Errors produced when parsing or compiling an [`EventBlueprintAsset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventBlueprintError {
    ParseError {
        line: usize,
        column: usize,
        message: String,
    },
    ValidationFailed(GraphValidationReport),
}

impl fmt::Display for EventBlueprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseError {
                line,
                column,
                message,
            } => write!(
                f,
                "event blueprint RON parse error at {line}:{column}: {message}"
            ),
            Self::ValidationFailed(report) => write!(
                f,
                "event blueprint validation failed with {} error(s)",
                report.error_count()
            ),
        }
    }
}

impl std::error::Error for EventBlueprintError {}

/// Compiled, validated, deterministically ordered event blueprint.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledEventBlueprint {
    blueprint_id: String,
    structure_hash: [u8; 32],
    rules: Vec<EventBlueprintRuleDef>,
    rule_ids: BTreeSet<String>,
}

impl CompiledEventBlueprint {
    #[must_use]
    pub fn blueprint_id(&self) -> &str {
        &self.blueprint_id
    }

    #[must_use]
    pub const fn structure_hash(&self) -> [u8; 32] {
        self.structure_hash
    }

    #[must_use]
    pub fn rules(&self) -> &[EventBlueprintRuleDef] {
        &self.rules
    }

    #[must_use]
    pub fn contains_rule(&self, rule_id: &str) -> bool {
        self.rule_ids.contains(rule_id)
    }
}

/// Computes the canonical BLAKE3 structure hash of an [`EventBlueprintAsset`],
/// intentionally excluding view-only `editor_layout`.
#[must_use]
pub fn compute_blueprint_structure_hash(asset: &EventBlueprintAsset) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(EVENT_BLUEPRINT_STRUCTURE_HASH_DOMAIN);
    hasher.write_u32(asset.schema_version);
    hasher.write_str(&asset.blueprint_id);

    let mut ordered_rules: Vec<&EventBlueprintRuleDef> = asset.rules.iter().collect();
    ordered_rules.sort_by(|a, b| {
        Reverse(a.priority)
            .cmp(&Reverse(b.priority))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    hasher.write_u64(ordered_rules.len() as u64);
    for rule in ordered_rules {
        hasher.write_str(&rule.rule_id);
        hasher.write_i32(rule.priority);
        hasher.write_u32(rule.cooldown_ticks);
        hash_trigger(&rule.trigger, &mut hasher);
        hash_condition(&rule.guard, &mut hasher);
        hasher.write_u64(rule.actions.len() as u64);
        for action in &rule.actions {
            hash_action(action, &mut hasher);
        }
    }

    hasher.finalize()
}

fn phase_filter_tag(filter: AnimEventPhaseFilter) -> u8 {
    match filter {
        AnimEventPhaseFilter::InstantOrBegin => 0,
        AnimEventPhaseFilter::InstantOnly => 1,
        AnimEventPhaseFilter::BeginOnly => 2,
        AnimEventPhaseFilter::TickOnly => 3,
        AnimEventPhaseFilter::EndOnly => 4,
        AnimEventPhaseFilter::Any => 5,
    }
}

fn audio_bus_tag(bus: AudioBus) -> u8 {
    match bus {
        AudioBus::BgmAmbience => 0,
        AudioBus::WorldSfx => 1,
        AudioBus::PlayerCritical => 2,
        AudioBus::Ui => 3,
    }
}

fn compare_op_tag(op: CompareOp) -> u8 {
    match op {
        CompareOp::Equal => 0,
        CompareOp::NotEqual => 1,
        CompareOp::Greater => 2,
        CompareOp::GreaterOrEqual => 3,
        CompareOp::Less => 4,
        CompareOp::LessOrEqual => 5,
    }
}

fn hash_trigger(trigger: &EventTriggerDef, hasher: &mut Blake3Hasher) {
    match trigger {
        EventTriggerDef::OnAnimEvent {
            event_id,
            phase_filter,
        } => {
            hasher.write_u32(0);
            hasher.write_str(event_id);
            hasher.write_bytes(&[phase_filter_tag(*phase_filter)]);
        }
        EventTriggerDef::OnAnimStateEnter {
            machine_id,
            state_id,
        } => {
            hasher.write_u32(1);
            hasher.write_str(machine_id);
            hasher.write_str(state_id);
        }
        EventTriggerDef::OnAnimStateExit {
            machine_id,
            state_id,
        } => {
            hasher.write_u32(2);
            hasher.write_str(machine_id);
            hasher.write_str(state_id);
        }
        EventTriggerDef::OnBlackboardChanged { key } => {
            hasher.write_u32(3);
            hasher.write_str(key);
        }
        EventTriggerDef::OnBtSignal { signal_id } => {
            hasher.write_u32(4);
            hasher.write_str(signal_id);
        }
        EventTriggerDef::OnGameplayTagChanged { tag, change } => {
            hasher.write_u32(5);
            hasher.write_str(tag);
            hasher.write_bytes(&[change.tag_u8()]);
        }
    }
}

fn hash_condition(expr: &BpConditionExpr, hasher: &mut Blake3Hasher) {
    match expr {
        BpConditionExpr::Always => hasher.write_u32(0),
        BpConditionExpr::HasGameplayTag(tag) => {
            hasher.write_u32(1);
            hasher.write_str(tag);
        }
        BpConditionExpr::BlackboardCmp { key, op, rhs } => {
            hasher.write_u32(2);
            hasher.write_str(key);
            hasher.write_bytes(&[compare_op_tag(*op)]);
            rhs.hash_into(hasher);
        }
        BpConditionExpr::AnimParamCmp { param, op, rhs } => {
            hasher.write_u32(3);
            hasher.write_str(param);
            hasher.write_bytes(&[compare_op_tag(*op)]);
            rhs.hash_into(hasher);
        }
        BpConditionExpr::PayloadTagEquals(tag) => {
            hasher.write_u32(4);
            hasher.write_str(tag);
        }
        BpConditionExpr::PayloadIntCmp { op, rhs } => {
            hasher.write_u32(5);
            hasher.write_bytes(&[compare_op_tag(*op)]);
            hasher.write_i64(*rhs);
        }
        BpConditionExpr::Not(inner) => {
            hasher.write_u32(6);
            hash_condition(inner, hasher);
        }
        BpConditionExpr::And(children) => {
            hasher.write_u32(7);
            hasher.write_u64(children.len() as u64);
            for child in children {
                hash_condition(child, hasher);
            }
        }
        BpConditionExpr::Or(children) => {
            hasher.write_u32(8);
            hasher.write_u64(children.len() as u64);
            for child in children {
                hash_condition(child, hasher);
            }
        }
    }
}

fn hash_action(action: &BpActionExpr, hasher: &mut Blake3Hasher) {
    match action {
        BpActionExpr::PlayAudio {
            cue_id,
            bus,
            spatial_from_entity,
            volume_scale,
            pitch,
        } => {
            hasher.write_u32(0);
            hasher.write_str(cue_id);
            hasher.write_bytes(&[audio_bus_tag(*bus)]);
            hasher.write_bool(*spatial_from_entity);
            hasher.write_u32(canonical_f32_bits(*volume_scale));
            hasher.write_u32(canonical_f32_bits(*pitch));
        }
        BpActionExpr::TriggerHaptic {
            low_frequency,
            high_frequency,
            duration_ticks,
        } => {
            hasher.write_u32(1);
            hasher.write_u32(canonical_f32_bits(*low_frequency));
            hasher.write_u32(canonical_f32_bits(*high_frequency));
            hasher.write_u32(*duration_ticks);
        }
        BpActionExpr::ApplyImpulse {
            impulse,
            use_entity_forward,
        } => {
            hasher.write_u32(2);
            hasher.write_u32(canonical_f32_bits(impulse[0]));
            hasher.write_u32(canonical_f32_bits(impulse[1]));
            hasher.write_u32(canonical_f32_bits(impulse[2]));
            hasher.write_bool(*use_entity_forward);
        }
        BpActionExpr::RecordTelemetry { tag } => {
            hasher.write_u32(3);
            hasher.write_str(tag);
        }
        BpActionExpr::SetAnimParam { param, value } => {
            hasher.write_u32(4);
            hasher.write_str(param);
            value.hash_into(hasher);
        }
        BpActionExpr::FireAnimTrigger { param } => {
            hasher.write_u32(5);
            hasher.write_str(param);
        }
        BpActionExpr::WriteBlackboard { key, value } => {
            hasher.write_u32(6);
            hasher.write_str(key);
            match value {
                BpBlackboardWriteValue::Literal(lit) => {
                    hasher.write_u32(0);
                    lit.hash_into(hasher);
                }
                BpBlackboardWriteValue::CurrentSimTick => {
                    hasher.write_u32(1);
                }
            }
        }
        BpActionExpr::ModifyGameplayTag { op, tag } => {
            hasher.write_u32(7);
            hasher.write_bytes(&[op.tag_u8()]);
            hasher.write_str(tag);
        }
        BpActionExpr::EmitBtSignal { signal_id } => {
            hasher.write_u32(8);
            hasher.write_str(signal_id);
        }
    }
}

fn push_diag(
    diagnostics: &mut Vec<GraphDiagnostic>,
    severity: DiagnosticSeverity,
    code: &str,
    asset_id: &str,
    location: impl Into<String>,
    message: impl Into<String>,
) {
    diagnostics.push(GraphDiagnostic {
        severity,
        code: code.to_owned(),
        asset_id: asset_id.to_owned(),
        location: location.into(),
        message: message.into(),
    });
}

fn is_valid_identifier(raw: &str) -> bool {
    !raw.is_empty() && !raw.chars().any(char::is_whitespace)
}

fn compare_op_valid_for_bb_kind(op: CompareOp, kind: BlackboardValueKind) -> bool {
    match kind {
        BlackboardValueKind::Bool
        | BlackboardValueKind::Text
        | BlackboardValueKind::Tag
        | BlackboardValueKind::Vec2
        | BlackboardValueKind::Vec3 => matches!(op, CompareOp::Equal | CompareOp::NotEqual),
        BlackboardValueKind::I64 | BlackboardValueKind::U64 | BlackboardValueKind::F64 => true,
    }
}

fn compare_op_valid_for_anim_kind(op: CompareOp, kind: AnimParamKind) -> bool {
    match kind {
        AnimParamKind::Bool | AnimParamKind::Trigger | AnimParamKind::Vec2 => {
            matches!(op, CompareOp::Equal | CompareOp::NotEqual)
        }
        AnimParamKind::Int | AnimParamKind::Float => true,
    }
}

/// Runs the deterministic static validator over an [`EventBlueprintAsset`].
///
/// When `anim_graph` is supplied, all referenced state machines, states, and
/// animation parameters are cross-checked against the compiled animation graph.
#[must_use]
pub fn validate_event_blueprint(
    asset: &EventBlueprintAsset,
    anim_graph: Option<&CompiledAnimGraph>,
) -> GraphValidationReport {
    let mut diagnostics = Vec::new();
    let asset_id = asset.blueprint_id.as_str();

    if asset.schema_version != EVENT_BLUEPRINT_SCHEMA_VERSION {
        push_diag(
            &mut diagnostics,
            DiagnosticSeverity::Error,
            E_BP_SCHEMA_VERSION,
            asset_id,
            "schema_version",
            format!(
                "unsupported schema_version {} (expected {})",
                asset.schema_version, EVENT_BLUEPRINT_SCHEMA_VERSION
            ),
        );
    }

    if !is_valid_identifier(&asset.blueprint_id) {
        push_diag(
            &mut diagnostics,
            DiagnosticSeverity::Error,
            E_BP_INVALID_ACTION_TARGET,
            asset_id,
            "blueprint_id",
            "blueprint_id must be non-empty and contain no whitespace",
        );
    }

    let mut seen_rule_ids = BTreeSet::new();

    for (rule_idx, rule) in asset.rules.iter().enumerate() {
        let rule_loc = format!("rules[{rule_idx}]({})", rule.rule_id);

        if !is_valid_identifier(&rule.rule_id) {
            push_diag(
                &mut diagnostics,
                DiagnosticSeverity::Error,
                E_BP_INVALID_ACTION_TARGET,
                asset_id,
                format!("rules[{rule_idx}].rule_id"),
                "rule_id must be non-empty and contain no whitespace",
            );
        } else if !seen_rule_ids.insert(rule.rule_id.clone()) {
            push_diag(
                &mut diagnostics,
                DiagnosticSeverity::Error,
                E_BP_DUPLICATE_RULE_ID,
                asset_id,
                format!("{rule_loc}.rule_id"),
                format!("duplicate rule_id '{}'", rule.rule_id),
            );
        }

        let guard_depth = rule.guard.depth();
        if guard_depth > BP_MAX_EXPR_DEPTH {
            push_diag(
                &mut diagnostics,
                DiagnosticSeverity::Error,
                E_BP_DEPTH_OR_BUDGET_EXCEEDED,
                asset_id,
                format!("{rule_loc}.guard"),
                format!("guard AST depth {guard_depth} exceeds hard limit {BP_MAX_EXPR_DEPTH}"),
            );
        }

        if rule.actions.len() > BP_MAX_ACTIONS_PER_RULE {
            push_diag(
                &mut diagnostics,
                DiagnosticSeverity::Error,
                E_BP_DEPTH_OR_BUDGET_EXCEEDED,
                asset_id,
                format!("{rule_loc}.actions"),
                format!(
                    "rule '{}' has {} actions, exceeding hard limit {BP_MAX_ACTIONS_PER_RULE}",
                    rule.rule_id,
                    rule.actions.len()
                ),
            );
        }

        validate_trigger(
            &rule.trigger,
            asset_id,
            &format!("{rule_loc}.trigger"),
            anim_graph,
            &mut diagnostics,
        );
        validate_condition(
            &rule.guard,
            asset_id,
            &format!("{rule_loc}.guard"),
            anim_graph,
            &mut diagnostics,
        );

        for (action_idx, action) in rule.actions.iter().enumerate() {
            validate_action(
                action,
                asset_id,
                &format!("{rule_loc}.actions[{action_idx}]"),
                anim_graph,
                &mut diagnostics,
            );
        }
    }

    detect_static_feedback_loops(asset, &mut diagnostics);

    diagnostics.sort_by(|a, b| {
        (
            Reverse(a.severity),
            a.code.as_str(),
            a.asset_id.as_str(),
            a.location.as_str(),
            a.message.as_str(),
        )
            .cmp(&(
                Reverse(b.severity),
                b.code.as_str(),
                b.asset_id.as_str(),
                b.location.as_str(),
                b.message.as_str(),
            ))
    });

    GraphValidationReport { diagnostics }
}

fn validate_trigger(
    trigger: &EventTriggerDef,
    asset_id: &str,
    loc: &str,
    anim_graph: Option<&CompiledAnimGraph>,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    match trigger {
        EventTriggerDef::OnAnimEvent { event_id, .. } => {
            if !is_valid_identifier(event_id) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "OnAnimEvent.event_id must be non-empty and contain no whitespace",
                );
            }
        }
        EventTriggerDef::OnAnimStateEnter {
            machine_id,
            state_id,
        }
        | EventTriggerDef::OnAnimStateExit {
            machine_id,
            state_id,
        } => {
            if !is_valid_identifier(machine_id) || !is_valid_identifier(state_id) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "animation state trigger requires non-empty machine_id and state_id",
                );
                return;
            }
            if let Some(graph) = anim_graph {
                let maybe_machine = graph
                    .state_machines()
                    .iter()
                    .find(|sm| sm.node_id == *machine_id);
                match maybe_machine {
                    None => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_BP_INVALID_ACTION_TARGET,
                        asset_id,
                        loc,
                        format!("unknown animation state machine '{machine_id}'"),
                    ),
                    Some(sm) => {
                        if !sm.state_index_by_id.contains_key(state_id) {
                            push_diag(
                                diagnostics,
                                DiagnosticSeverity::Error,
                                E_BP_INVALID_ACTION_TARGET,
                                asset_id,
                                loc,
                                format!(
                                    "unknown state '{state_id}' in animation state machine '{machine_id}'"
                                ),
                            );
                        }
                    }
                }
            }
        }
        EventTriggerDef::OnBlackboardChanged { key } => {
            if !is_valid_identifier(key) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "OnBlackboardChanged.key must be non-empty and contain no whitespace",
                );
            }
        }
        EventTriggerDef::OnBtSignal { signal_id } => {
            if !is_valid_identifier(signal_id) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "OnBtSignal.signal_id must be non-empty and contain no whitespace",
                );
            }
        }
        EventTriggerDef::OnGameplayTagChanged { tag, .. } => {
            if let Err(err) = GameplayTag::new(tag.clone()) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    format!("invalid gameplay tag '{tag}': {err}"),
                );
            }
        }
    }
}

fn validate_condition(
    expr: &BpConditionExpr,
    asset_id: &str,
    loc: &str,
    anim_graph: Option<&CompiledAnimGraph>,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    match expr {
        BpConditionExpr::Always | BpConditionExpr::PayloadIntCmp { .. } => {}
        BpConditionExpr::HasGameplayTag(tag) => {
            if let Err(err) = GameplayTag::new(tag.clone()) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    format!("invalid gameplay tag '{tag}' in guard: {err}"),
                );
            }
        }
        BpConditionExpr::BlackboardCmp { key, op, rhs } => {
            if !is_valid_identifier(key) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "BlackboardCmp.key must be non-empty and contain no whitespace",
                );
            }
            if !rhs.is_finite() {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    format!("BlackboardCmp on '{key}' contains non-finite float"),
                );
            }
            if let BpBlackboardLiteral::Tag(raw) = rhs
                && let Err(err) = GameplayTag::new(raw.clone())
            {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    format!("invalid gameplay tag literal '{raw}': {err}"),
                );
            }
            if !compare_op_valid_for_bb_kind(*op, rhs.kind()) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    format!(
                        "operator {op:?} is incompatible with blackboard literal kind {:?}",
                        rhs.kind()
                    ),
                );
            }
        }
        BpConditionExpr::AnimParamCmp { param, op, rhs } => {
            if !is_valid_identifier(param) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "AnimParamCmp.param must be non-empty and contain no whitespace",
                );
            }
            if !rhs.is_finite() {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    format!("AnimParamCmp on '{param}' contains non-finite float"),
                );
            }
            if !compare_op_valid_for_anim_kind(*op, rhs.kind()) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    format!(
                        "operator {op:?} is incompatible with animation param literal kind {:?}",
                        rhs.kind()
                    ),
                );
            }
            if let Some(graph) = anim_graph {
                match graph.param_index(param) {
                    None => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_BP_INVALID_ACTION_TARGET,
                        asset_id,
                        loc,
                        format!("undefined animation parameter '{param}' in guard"),
                    ),
                    Some(pid) => {
                        let def = graph.param_defs()[pid as usize];
                        if def.kind != rhs.kind() {
                            push_diag(
                                diagnostics,
                                DiagnosticSeverity::Error,
                                E_BP_INVALID_ACTION_TARGET,
                                asset_id,
                                loc,
                                format!(
                                    "animation parameter '{param}' is {:?} but guard compares {:?}",
                                    def.kind,
                                    rhs.kind()
                                ),
                            );
                        }
                    }
                }
            }
        }
        BpConditionExpr::PayloadTagEquals(tag) => {
            if tag.is_empty() {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "PayloadTagEquals tag must not be empty",
                );
            }
        }
        BpConditionExpr::Not(inner) => {
            validate_condition(
                inner,
                asset_id,
                &format!("{loc}.not"),
                anim_graph,
                diagnostics,
            );
        }
        BpConditionExpr::And(children) | BpConditionExpr::Or(children) => {
            for (idx, child) in children.iter().enumerate() {
                validate_condition(
                    child,
                    asset_id,
                    &format!("{loc}[{idx}]"),
                    anim_graph,
                    diagnostics,
                );
            }
        }
    }
}

fn validate_action(
    action: &BpActionExpr,
    asset_id: &str,
    loc: &str,
    anim_graph: Option<&CompiledAnimGraph>,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    match action {
        BpActionExpr::PlayAudio {
            cue_id,
            volume_scale,
            pitch,
            ..
        } => {
            if !is_valid_identifier(cue_id) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "PlayAudio.cue_id must be non-empty and contain no whitespace",
                );
            }
            if !volume_scale.is_finite()
                || *volume_scale < 0.0
                || !pitch.is_finite()
                || *pitch <= 0.0
            {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "PlayAudio requires finite volume_scale >= 0.0 and pitch > 0.0",
                );
            }
        }
        BpActionExpr::TriggerHaptic {
            low_frequency,
            high_frequency,
            ..
        } => {
            if !low_frequency.is_finite()
                || !high_frequency.is_finite()
                || *low_frequency < 0.0
                || *low_frequency > 1.0
                || *high_frequency < 0.0
                || *high_frequency > 1.0
            {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "TriggerHaptic frequencies must be finite and within [0.0, 1.0]",
                );
            }
        }
        BpActionExpr::ApplyImpulse { impulse, .. } => {
            if !impulse[0].is_finite() || !impulse[1].is_finite() || !impulse[2].is_finite() {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    "ApplyImpulse vector must contain only finite components",
                );
            }
        }
        BpActionExpr::RecordTelemetry { tag } => {
            if !is_valid_identifier(tag) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "RecordTelemetry.tag must be non-empty and contain no whitespace",
                );
            }
        }
        BpActionExpr::SetAnimParam { param, value } => {
            if !is_valid_identifier(param) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "SetAnimParam.param must be non-empty and contain no whitespace",
                );
            }
            if !value.is_finite() {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    loc,
                    format!("SetAnimParam '{param}' contains non-finite float"),
                );
            }
            if let Some(graph) = anim_graph {
                match graph.param_index(param) {
                    None => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_BP_INVALID_ACTION_TARGET,
                        asset_id,
                        loc,
                        format!("undefined animation parameter '{param}' in SetAnimParam"),
                    ),
                    Some(pid) => {
                        let def = graph.param_defs()[pid as usize];
                        if def.kind != value.kind() {
                            push_diag(
                                diagnostics,
                                DiagnosticSeverity::Error,
                                E_BP_INVALID_ACTION_TARGET,
                                asset_id,
                                loc,
                                format!(
                                    "SetAnimParam '{param}' expects {:?} but got {:?}",
                                    def.kind,
                                    value.kind()
                                ),
                            );
                        }
                    }
                }
            }
        }
        BpActionExpr::FireAnimTrigger { param } => {
            if !is_valid_identifier(param) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "FireAnimTrigger.param must be non-empty and contain no whitespace",
                );
            }
            if let Some(graph) = anim_graph {
                match graph.param_index(param) {
                    None => push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_BP_INVALID_ACTION_TARGET,
                        asset_id,
                        loc,
                        format!("undefined animation trigger '{param}' in FireAnimTrigger"),
                    ),
                    Some(pid) => {
                        let def = graph.param_defs()[pid as usize];
                        if def.kind != AnimParamKind::Trigger {
                            push_diag(
                                diagnostics,
                                DiagnosticSeverity::Error,
                                E_BP_INVALID_ACTION_TARGET,
                                asset_id,
                                loc,
                                format!(
                                    "FireAnimTrigger target '{param}' is {:?}, expected Trigger",
                                    def.kind
                                ),
                            );
                        }
                    }
                }
            }
        }
        BpActionExpr::WriteBlackboard { key, value } => {
            if !is_valid_identifier(key) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "WriteBlackboard.key must be non-empty and contain no whitespace",
                );
            }
            if let BpBlackboardWriteValue::Literal(lit) = value {
                if !lit.is_finite() {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_BP_NON_FINITE_FLOAT,
                        asset_id,
                        loc,
                        format!("WriteBlackboard '{key}' contains non-finite float"),
                    );
                }
                if let BpBlackboardLiteral::Tag(raw) = lit
                    && let Err(err) = GameplayTag::new(raw.clone())
                {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_BP_INVALID_ACTION_TARGET,
                        asset_id,
                        loc,
                        format!("invalid gameplay tag '{raw}' in WriteBlackboard: {err}"),
                    );
                }
            }
        }
        BpActionExpr::ModifyGameplayTag { tag, .. } => {
            if let Err(err) = GameplayTag::new(tag.clone()) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    format!("invalid gameplay tag '{tag}' in ModifyGameplayTag: {err}"),
                );
            }
        }
        BpActionExpr::EmitBtSignal { signal_id } => {
            if !is_valid_identifier(signal_id) {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    loc,
                    "EmitBtSignal.signal_id must be non-empty and contain no whitespace",
                );
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum FeedbackSignalNode {
    Blackboard(String),
    BtSignal(String),
    GameplayTag(String, GameplayTagChange),
}

fn trigger_feedback_node(trigger: &EventTriggerDef) -> Option<FeedbackSignalNode> {
    match trigger {
        EventTriggerDef::OnBlackboardChanged { key } if is_valid_identifier(key) => {
            Some(FeedbackSignalNode::Blackboard(key.clone()))
        }
        EventTriggerDef::OnBtSignal { signal_id } if is_valid_identifier(signal_id) => {
            Some(FeedbackSignalNode::BtSignal(signal_id.clone()))
        }
        EventTriggerDef::OnGameplayTagChanged { tag, change } if GameplayTag::new(tag).is_ok() => {
            Some(FeedbackSignalNode::GameplayTag(tag.clone(), *change))
        }
        _ => None,
    }
}

fn action_feedback_node(action: &BpActionExpr) -> Option<FeedbackSignalNode> {
    match action {
        BpActionExpr::WriteBlackboard { key, .. } if is_valid_identifier(key) => {
            Some(FeedbackSignalNode::Blackboard(key.clone()))
        }
        BpActionExpr::EmitBtSignal { signal_id } if is_valid_identifier(signal_id) => {
            Some(FeedbackSignalNode::BtSignal(signal_id.clone()))
        }
        BpActionExpr::ModifyGameplayTag { op, tag } if GameplayTag::new(tag).is_ok() => {
            let change = match op {
                GameplayTagOp::Add => GameplayTagChange::Added,
                GameplayTagOp::Remove => GameplayTagChange::Removed,
            };
            Some(FeedbackSignalNode::GameplayTag(tag.clone(), change))
        }
        _ => None,
    }
}

/// Detects static zero-cooldown feedback loops across unconditional rules.
fn detect_static_feedback_loops(
    asset: &EventBlueprintAsset,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    let mut adj: BTreeMap<FeedbackSignalNode, BTreeSet<(FeedbackSignalNode, String)>> =
        BTreeMap::new();

    for rule in &asset.rules {
        if rule.cooldown_ticks != 0 || !rule.guard.is_trivially_always() {
            continue;
        }
        let Some(src) = trigger_feedback_node(&rule.trigger) else {
            continue;
        };
        for action in &rule.actions {
            let Some(dst) = action_feedback_node(action) else {
                continue;
            };
            if src == dst {
                push_diag(
                    diagnostics,
                    DiagnosticSeverity::Error,
                    E_BP_STATIC_FEEDBACK_LOOP,
                    &asset.blueprint_id,
                    format!("rules({})", rule.rule_id),
                    format!(
                        "zero-cooldown unconditional self-feedback loop in rule '{}'",
                        rule.rule_id
                    ),
                );
            } else {
                adj.entry(src.clone())
                    .or_default()
                    .insert((dst, rule.rule_id.clone()));
            }
        }
    }

    // Deterministic DFS cycle detection over zero-cooldown unconditional signal edges.
    let mut visited: BTreeSet<FeedbackSignalNode> = BTreeSet::new();
    let mut on_stack: BTreeSet<FeedbackSignalNode> = BTreeSet::new();
    let mut reported_rules: BTreeSet<String> = BTreeSet::new();

    let all_nodes: Vec<FeedbackSignalNode> = adj.keys().cloned().collect();
    for start in all_nodes {
        if visited.contains(&start) {
            continue;
        }
        dfs_feedback_cycle(
            &start,
            &adj,
            &mut visited,
            &mut on_stack,
            &mut reported_rules,
            &asset.blueprint_id,
            diagnostics,
        );
    }
}

fn dfs_feedback_cycle(
    node: &FeedbackSignalNode,
    adj: &BTreeMap<FeedbackSignalNode, BTreeSet<(FeedbackSignalNode, String)>>,
    visited: &mut BTreeSet<FeedbackSignalNode>,
    on_stack: &mut BTreeSet<FeedbackSignalNode>,
    reported_rules: &mut BTreeSet<String>,
    asset_id: &str,
    diagnostics: &mut Vec<GraphDiagnostic>,
) {
    visited.insert(node.clone());
    on_stack.insert(node.clone());

    if let Some(edges) = adj.get(node) {
        for (next, rule_id) in edges {
            if on_stack.contains(next) {
                if reported_rules.insert(rule_id.clone()) {
                    push_diag(
                        diagnostics,
                        DiagnosticSeverity::Error,
                        E_BP_STATIC_FEEDBACK_LOOP,
                        asset_id,
                        format!("rules({rule_id})"),
                        format!(
                            "zero-cooldown unconditional feedback cycle involving rule '{rule_id}'"
                        ),
                    );
                }
            } else if !visited.contains(next) {
                dfs_feedback_cycle(
                    next,
                    adj,
                    visited,
                    on_stack,
                    reported_rules,
                    asset_id,
                    diagnostics,
                );
            }
        }
    }

    on_stack.remove(node);
}

/// Validates and compiles an [`EventBlueprintAsset`] into a deterministically
/// ordered [`CompiledEventBlueprint`].
pub fn compile_event_blueprint(
    asset: &EventBlueprintAsset,
    anim_graph: Option<&CompiledAnimGraph>,
) -> Result<CompiledEventBlueprint, EventBlueprintError> {
    let report = validate_event_blueprint(asset, anim_graph);
    if report.has_errors() {
        return Err(EventBlueprintError::ValidationFailed(report));
    }

    let mut rules = asset.rules.clone();
    rules.sort_by(|a, b| {
        Reverse(a.priority)
            .cmp(&Reverse(b.priority))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    let rule_ids = rules.iter().map(|r| r.rule_id.clone()).collect();
    let structure_hash = compute_blueprint_structure_hash(asset);

    Ok(CompiledEventBlueprint {
        blueprint_id: asset.blueprint_id.clone(),
        structure_hash,
        rules,
        rule_ids,
    })
}

/// Concrete deferred command kind emitted by [`EventBlueprintRuntime`].
#[derive(Debug, Clone, PartialEq)]
pub enum BlueprintCommandKind {
    PlayAudio {
        cue_id: String,
        bus: AudioBus,
        spatial_from_entity: bool,
        volume_scale: f32,
        pitch: f32,
    },
    TriggerHaptic {
        low_frequency: f32,
        high_frequency: f32,
        duration_ticks: u32,
    },
    ApplyImpulse {
        impulse: [f32; 3],
        use_entity_forward: bool,
    },
    RecordTelemetry {
        tag: String,
    },
    SetAnimParam {
        param: String,
        value: AnimParamLiteral,
    },
    FireAnimTrigger {
        param: String,
    },
    WriteBlackboard {
        key: String,
        value: BlackboardValue,
    },
    ModifyGameplayTag {
        op: GameplayTagOp,
        tag: String,
    },
    EmitBtSignal {
        signal_id: String,
    },
}

/// Deterministically orderable command emitted into [`BlueprintCommandBuffer`].
#[derive(Debug, Clone, PartialEq)]
pub struct BlueprintCommand {
    pub entity: Entity,
    pub sim_tick: u64,
    pub cascade_depth: u8,
    pub rule_priority: i32,
    pub rule_id: String,
    pub action_index: u32,
    pub kind: BlueprintCommandKind,
}

/// Buffered commands collected during Phase 3 and deterministically dispatched
/// during Phase 4 of `Stage::FixedUpdate`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlueprintCommandBuffer {
    commands: Vec<BlueprintCommand>,
}

impl BlueprintCommandBuffer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            commands: Vec::new(),
        }
    }

    pub fn push(&mut self, command: BlueprintCommand) {
        self.commands.push(command);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.commands.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    #[must_use]
    pub fn as_slice(&self) -> &[BlueprintCommand] {
        &self.commands
    }

    pub fn clear(&mut self) {
        self.commands.clear();
    }

    /// Sorts buffered commands into strict total deterministic order:
    /// `(entity_bits ASC, sim_tick ASC, cascade_depth ASC, rule_priority DESC, rule_id ASC, action_index ASC)`.
    pub fn sort_deterministic(&mut self) {
        self.commands.sort_by(|a, b| {
            (
                a.entity.to_bits().get(),
                a.sim_tick,
                a.cascade_depth,
                Reverse(a.rule_priority),
                a.rule_id.as_str(),
                a.action_index,
            )
                .cmp(&(
                    b.entity.to_bits().get(),
                    b.sim_tick,
                    b.cascade_depth,
                    Reverse(b.rule_priority),
                    b.rule_id.as_str(),
                    b.action_index,
                ))
        });
    }

    /// Sorts deterministically and drains all commands for dispatch.
    pub fn drain_sorted(&mut self) -> Vec<BlueprintCommand> {
        self.sort_deterministic();
        std::mem::take(&mut self.commands)
    }

    /// Sorts deterministically and drains commands in place while preserving
    /// the underlying buffer capacity across steady-state ticks.
    pub fn drain_sorted_iter(&mut self) -> std::vec::Drain<'_, BlueprintCommand> {
        self.sort_deterministic();
        self.commands.drain(..)
    }
}

/// Runtime trigger event fed into Phase 3 blueprint evaluation.
#[derive(Debug, Clone, PartialEq)]
pub enum BlueprintTriggerEvent {
    AnimEvent {
        event_id: String,
        phase: AnimNotifyPhase,
        payload: AnimEventPayload,
    },
    AnimStateEnter {
        machine_id: String,
        state_id: String,
    },
    AnimStateExit {
        machine_id: String,
        state_id: String,
    },
    BlackboardChanged {
        key: String,
    },
    BtSignal {
        signal_id: String,
    },
    GameplayTagChanged {
        tag: String,
        change: GameplayTagChange,
    },
}

/// Entity-scoped trigger input for [`EventBlueprintRuntime::evaluate_tick`].
#[derive(Debug, Clone, PartialEq)]
pub struct BlueprintTriggerInput {
    pub entity: Entity,
    pub sim_tick: u64,
    pub event: BlueprintTriggerEvent,
}

impl BlueprintTriggerInput {
    #[must_use]
    pub fn from_entity_animation_event(ev: &EntityAnimationEvent) -> Self {
        Self {
            entity: ev.entity,
            sim_tick: ev.sim_tick,
            event: BlueprintTriggerEvent::AnimEvent {
                event_id: ev.event_id.clone(),
                phase: ev.phase,
                payload: ev.payload.clone(),
            },
        }
    }

    #[must_use]
    pub fn from_emitted_graph_events(
        entity: Entity,
        sim_tick: u64,
        graph: &CompiledAnimGraph,
        emitted: &[EmittedGraphEvent],
    ) -> Vec<Self> {
        let mut out = Vec::with_capacity(emitted.len() * 2);
        Self::push_from_emitted_graph_events(entity, sim_tick, graph, emitted, &mut out);
        out
    }

    /// Appends trigger inputs derived from emitted animation graph events into
    /// a caller-owned buffer so steady-state ticks can reuse capacity.
    pub fn push_from_emitted_graph_events(
        entity: Entity,
        sim_tick: u64,
        graph: &CompiledAnimGraph,
        emitted: &[EmittedGraphEvent],
        out: &mut Vec<Self>,
    ) {
        out.reserve(emitted.len() * 2);
        for ev in emitted {
            if let Some(sm) = graph.state_machine(ev.machine_id) {
                let state_ev = if ev.is_enter {
                    BlueprintTriggerEvent::AnimStateEnter {
                        machine_id: sm.node_id.clone(),
                        state_id: ev.state_id.clone(),
                    }
                } else {
                    BlueprintTriggerEvent::AnimStateExit {
                        machine_id: sm.node_id.clone(),
                        state_id: ev.state_id.clone(),
                    }
                };
                out.push(Self {
                    entity,
                    sim_tick,
                    event: state_ev,
                });
            }
            out.push(Self {
                entity,
                sim_tick,
                event: BlueprintTriggerEvent::AnimEvent {
                    event_id: ev.event_id.clone(),
                    phase: AnimNotifyPhase::Instant,
                    payload: ev.payload.clone(),
                },
            });
        }
    }
}

/// Per-entity mutable context consulted during blueprint evaluation and dispatch.
#[derive(Debug, Clone, Default)]
pub struct BlueprintEntityState {
    pub blackboard: Blackboard,
    pub tags: GameplayTagSet,
    pub anim_state: Option<AnimGraphEvalState>,
}

/// Single rule trace record produced during tick evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlueprintTraceEntry {
    pub sim_tick: u64,
    pub entity_bits: u64,
    pub cascade_depth: u8,
    pub rule_id: String,
    pub guard_passed: bool,
    pub commands_emitted: u32,
    pub truncated: bool,
}

/// Summary returned by [`EventBlueprintRuntime::evaluate_tick`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlueprintTickReport {
    pub sim_tick: u64,
    pub rules_evaluated: u64,
    pub rules_fired: u64,
    pub commands_emitted: u64,
    pub cascade_rounds_used: usize,
    pub cascade_truncated: bool,
    pub command_budget_truncated: bool,
}

/// Summary returned by [`dispatch_blueprint_commands_to_world`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlueprintDispatchSummary {
    pub commands_dispatched: u64,
    pub audio_commands_emitted: u64,
    pub haptics_submitted: u64,
    pub impulses_applied: u64,
    pub telemetry_records: u64,
    pub anim_params_set: u64,
    pub anim_triggers_fired: u64,
    pub blackboard_writes: u64,
    pub blackboard_write_errors: u64,
    pub gameplay_tags_modified: u64,
    pub bt_signals_emitted: u64,
}

/// Result of attempting a two-stage hot reload on [`EventBlueprintRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlueprintHotReloadOutcome {
    Applied {
        preserved_cooldowns: usize,
        dropped_cooldowns: usize,
    },
    DeferredWhileLocked,
    Rejected(GraphValidationReport),
}

/// Phase 1 helper: deterministically projects [`Blackboard`] entries into an
/// [`AnimGraphEvalState`] according to the compiled graph's bindings.
pub fn project_blackboard_to_anim_graph(
    blackboard: &Blackboard,
    bindings: &[BlackboardParamBindingDef],
    graph: &CompiledAnimGraph,
    eval_state: &mut AnimGraphEvalState,
) -> usize {
    let mut applied = 0_usize;
    for binding in bindings {
        let Some(raw) = blackboard.get_raw(&binding.blackboard_key) else {
            continue;
        };
        let converted = match (binding.conversion, raw) {
            (BlackboardParamConversion::ExactBool, BlackboardValue::Bool(v)) => {
                Some(AnimParamLiteral::Bool(*v))
            }
            (BlackboardParamConversion::ExactI64, BlackboardValue::I64(v)) => {
                Some(AnimParamLiteral::Int(*v))
            }
            (BlackboardParamConversion::F64ToF32Clamp { min, max }, BlackboardValue::F64(v)) => {
                if v.is_finite() {
                    let clamped = (*v as f32).clamp(min, max);
                    Some(AnimParamLiteral::Float(sanitize_signed_f32(clamped)))
                } else {
                    None
                }
            }
            (BlackboardParamConversion::ExactVec2, BlackboardValue::Vec2(v)) => {
                Some(AnimParamLiteral::Vec2([
                    sanitize_signed_f32(v.x),
                    sanitize_signed_f32(v.y),
                ]))
            }
            _ => None,
        };
        if let Some(value) = converted
            && eval_state.set_param(graph, &binding.target_param, value)
        {
            applied += 1;
        }
    }
    applied
}

#[derive(Debug, Default)]
struct EventBlueprintScratch {
    current_round: Vec<(u64, Entity, Vec<BlueprintTriggerEvent>)>,
    next_round: Vec<(u64, Entity, Vec<BlueprintTriggerEvent>)>,
    event_vec_pool: Vec<Vec<BlueprintTriggerEvent>>,
    rules_fired_by_entity: Vec<(u64, usize)>,
    cmds_emitted_by_entity: Vec<(u64, usize)>,
    dispatch_audio: Vec<AudioCommandEvent>,
    dispatch_haptics: Vec<(u64, HapticCommand)>,
    dispatch_impulses: Vec<(Entity, Vec3)>,
}

impl Clone for EventBlueprintScratch {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl EventBlueprintScratch {
    fn clear_for_tick(&mut self) {
        Self::recycle_round(&mut self.current_round, &mut self.event_vec_pool);
        Self::recycle_round(&mut self.next_round, &mut self.event_vec_pool);
        self.rules_fired_by_entity.clear();
        self.cmds_emitted_by_entity.clear();
    }

    fn clear_dispatch(&mut self) {
        self.dispatch_audio.clear();
        self.dispatch_haptics.clear();
        self.dispatch_impulses.clear();
    }

    fn recycle_round(
        round: &mut Vec<(u64, Entity, Vec<BlueprintTriggerEvent>)>,
        pool: &mut Vec<Vec<BlueprintTriggerEvent>>,
    ) {
        for (_, _, mut events) in round.drain(..) {
            events.clear();
            pool.push(events);
        }
    }

    fn push_round_event(
        round: &mut Vec<(u64, Entity, Vec<BlueprintTriggerEvent>)>,
        pool: &mut Vec<Vec<BlueprintTriggerEvent>>,
        entity_bits: u64,
        entity: Entity,
        event: BlueprintTriggerEvent,
    ) {
        match round.binary_search_by_key(&entity_bits, |(bits, _, _)| *bits) {
            Ok(idx) => round[idx].2.push(event),
            Err(idx) => {
                let mut events = pool.pop().unwrap_or_default();
                events.push(event);
                round.insert(idx, (entity_bits, entity, events));
            }
        }
    }

    fn counter_mut(counters: &mut Vec<(u64, usize)>, entity_bits: u64) -> &mut usize {
        match counters.binary_search_by_key(&entity_bits, |(bits, _)| *bits) {
            Ok(idx) => &mut counters[idx].1,
            Err(idx) => {
                counters.insert(idx, (entity_bits, 0));
                &mut counters[idx].1
            }
        }
    }
}

/// Deterministic EventBlueprint runtime with bounded evaluation, `ANBP`
/// TimeMachine snapshot codec, PIE restoration, and `.replay`-locked hot reload.
#[derive(Debug, Clone)]
pub struct EventBlueprintRuntime {
    compiled: CompiledEventBlueprint,
    last_fired_tick: BTreeMap<u64, BTreeMap<String, u64>>,
    pending_bt_signals: BTreeMap<u64, Vec<String>>,
    pending_anim_params: BTreeMap<u64, Vec<(String, AnimParamLiteral)>>,
    pending_anim_triggers: BTreeMap<u64, Vec<String>>,
    telemetry_records: BTreeMap<String, u64>,
    audio_event_seq: u32,
    total_rules_fired: u64,
    total_commands_emitted: u64,
    truncated_cascade_count: u64,
    truncated_command_count: u64,
    blackboard_type_errors: u64,
    recent_traces: Vec<BlueprintTraceEntry>,
    runtime_diagnostics: Vec<GraphDiagnostic>,
    hot_reload_locked: bool,
    pending_hot_reload: Option<EventBlueprintAsset>,
    hot_reload_commit_count: u64,
    hot_reload_rejected_count: u64,
    hot_reload_deferred_count: u64,
    pie_snapshot: Option<Vec<u8>>,
    scratch: EventBlueprintScratch,
}

impl EventBlueprintRuntime {
    #[must_use]
    pub fn new(compiled: CompiledEventBlueprint) -> Self {
        Self {
            compiled,
            last_fired_tick: BTreeMap::new(),
            pending_bt_signals: BTreeMap::new(),
            pending_anim_params: BTreeMap::new(),
            pending_anim_triggers: BTreeMap::new(),
            telemetry_records: BTreeMap::new(),
            audio_event_seq: 0,
            total_rules_fired: 0,
            total_commands_emitted: 0,
            truncated_cascade_count: 0,
            truncated_command_count: 0,
            blackboard_type_errors: 0,
            recent_traces: Vec::new(),
            runtime_diagnostics: Vec::new(),
            hot_reload_locked: false,
            pending_hot_reload: None,
            hot_reload_commit_count: 0,
            hot_reload_rejected_count: 0,
            hot_reload_deferred_count: 0,
            pie_snapshot: None,
            scratch: EventBlueprintScratch::default(),
        }
    }

    #[must_use]
    pub const fn compiled(&self) -> &CompiledEventBlueprint {
        &self.compiled
    }

    #[must_use]
    pub const fn structure_hash(&self) -> [u8; 32] {
        self.compiled.structure_hash()
    }

    #[must_use]
    pub const fn total_rules_fired(&self) -> u64 {
        self.total_rules_fired
    }

    #[must_use]
    pub const fn total_commands_emitted(&self) -> u64 {
        self.total_commands_emitted
    }

    #[must_use]
    pub const fn truncated_cascade_count(&self) -> u64 {
        self.truncated_cascade_count
    }

    #[must_use]
    pub const fn truncated_command_count(&self) -> u64 {
        self.truncated_command_count
    }

    #[must_use]
    pub const fn blackboard_type_errors(&self) -> u64 {
        self.blackboard_type_errors
    }

    #[must_use]
    pub fn telemetry_count(&self, tag: &str) -> u64 {
        self.telemetry_records.get(tag).copied().unwrap_or(0)
    }

    #[must_use]
    pub const fn telemetry_records(&self) -> &BTreeMap<String, u64> {
        &self.telemetry_records
    }

    #[must_use]
    pub fn recent_traces(&self) -> &[BlueprintTraceEntry] {
        &self.recent_traces
    }

    #[must_use]
    pub fn runtime_diagnostics(&self) -> &[GraphDiagnostic] {
        &self.runtime_diagnostics
    }

    #[must_use]
    pub fn pending_bt_signals(&self, entity: Entity) -> &[String] {
        self.pending_bt_signals
            .get(&entity.to_bits().get())
            .map_or(&[], Vec::as_slice)
    }

    pub fn take_bt_signals(&mut self, entity: Entity) -> Vec<String> {
        self.pending_bt_signals
            .remove(&entity.to_bits().get())
            .unwrap_or_default()
    }

    pub fn take_pending_anim_params(&mut self, entity: Entity) -> Vec<(String, AnimParamLiteral)> {
        self.pending_anim_params
            .remove(&entity.to_bits().get())
            .unwrap_or_default()
    }

    pub fn take_pending_anim_triggers(&mut self, entity: Entity) -> Vec<String> {
        self.pending_anim_triggers
            .remove(&entity.to_bits().get())
            .unwrap_or_default()
    }

    /// Locks or unlocks Stage 2 hot-reload commits (e.g. during `.replay` or
    /// `TimeMachine` recording/playback/seeking).
    pub fn set_replay_or_time_machine_lock(&mut self, locked: bool) {
        self.hot_reload_locked = locked;
    }

    #[must_use]
    pub const fn is_hot_reload_locked(&self) -> bool {
        self.hot_reload_locked
    }

    #[must_use]
    pub const fn has_pending_hot_reload(&self) -> bool {
        self.pending_hot_reload.is_some()
    }

    #[must_use]
    pub const fn hot_reload_commit_count(&self) -> u64 {
        self.hot_reload_commit_count
    }

    #[must_use]
    pub const fn hot_reload_rejected_count(&self) -> u64 {
        self.hot_reload_rejected_count
    }

    #[must_use]
    pub const fn hot_reload_deferred_count(&self) -> u64 {
        self.hot_reload_deferred_count
    }

    /// Two-stage hot reload:
    /// - Stage 1 validates and compiles offline (zero mutation on failure).
    /// - Stage 2 commits atomically at a frame boundary unless locked by
    ///   `.replay` / `TimeMachine`, in which case the validated candidate is
    ///   queued until unlocked.
    pub fn stage_hot_reload(
        &mut self,
        candidate: EventBlueprintAsset,
        anim_graph: Option<&CompiledAnimGraph>,
    ) -> BlueprintHotReloadOutcome {
        let compiled_next = match compile_event_blueprint(&candidate, anim_graph) {
            Ok(compiled) => compiled,
            Err(EventBlueprintError::ValidationFailed(report)) => {
                self.hot_reload_rejected_count = self.hot_reload_rejected_count.saturating_add(1);
                return BlueprintHotReloadOutcome::Rejected(report);
            }
            Err(EventBlueprintError::ParseError { message, .. }) => {
                self.hot_reload_rejected_count = self.hot_reload_rejected_count.saturating_add(1);
                return BlueprintHotReloadOutcome::Rejected(GraphValidationReport {
                    diagnostics: vec![GraphDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        code: E_BP_SCHEMA_VERSION.to_owned(),
                        asset_id: candidate.blueprint_id,
                        location: "ron".to_owned(),
                        message,
                    }],
                });
            }
        };

        if self.hot_reload_locked {
            self.pending_hot_reload = Some(candidate);
            self.hot_reload_deferred_count = self.hot_reload_deferred_count.saturating_add(1);
            return BlueprintHotReloadOutcome::DeferredWhileLocked;
        }

        self.apply_compiled_hot_reload(compiled_next)
    }

    /// Commits any deferred hot-reload candidate once `.replay` / `TimeMachine`
    /// lock has been released.
    pub fn flush_deferred_hot_reload(
        &mut self,
        anim_graph: Option<&CompiledAnimGraph>,
    ) -> Option<BlueprintHotReloadOutcome> {
        if self.hot_reload_locked {
            return Some(BlueprintHotReloadOutcome::DeferredWhileLocked);
        }
        let candidate = self.pending_hot_reload.take()?;
        Some(self.stage_hot_reload(candidate, anim_graph))
    }

    fn apply_compiled_hot_reload(
        &mut self,
        compiled_next: CompiledEventBlueprint,
    ) -> BlueprintHotReloadOutcome {
        let mut preserved = 0_usize;
        let mut dropped = 0_usize;
        let mut next_cooldowns: BTreeMap<u64, BTreeMap<String, u64>> = BTreeMap::new();
        for (&entity_bits, rules) in &self.last_fired_tick {
            for (rule_id, &tick) in rules {
                if compiled_next.contains_rule(rule_id) {
                    next_cooldowns
                        .entry(entity_bits)
                        .or_default()
                        .insert(rule_id.clone(), tick);
                    preserved += 1;
                } else {
                    dropped += 1;
                }
            }
        }
        self.compiled = compiled_next;
        self.last_fired_tick = next_cooldowns;
        self.hot_reload_commit_count = self.hot_reload_commit_count.saturating_add(1);
        BlueprintHotReloadOutcome::Applied {
            preserved_cooldowns: preserved,
            dropped_cooldowns: dropped,
        }
    }

    pub fn reset_runtime_state(&mut self) {
        self.last_fired_tick.clear();
        self.pending_bt_signals.clear();
        self.pending_anim_params.clear();
        self.pending_anim_triggers.clear();
        self.telemetry_records.clear();
        self.audio_event_seq = 0;
        self.total_rules_fired = 0;
        self.total_commands_emitted = 0;
        self.truncated_cascade_count = 0;
        self.truncated_command_count = 0;
        self.blackboard_type_errors = 0;
        self.recent_traces.clear();
        self.runtime_diagnostics.clear();
        self.scratch.clear_for_tick();
        self.scratch.clear_dispatch();
    }

    /// Phase 3 bounded evaluation over a batch of trigger inputs for `sim_tick`.
    ///
    /// Enforces:
    /// - `BP_MAX_RULES_FIRED_PER_ENTITY_PER_TICK` (32)
    /// - `BP_MAX_COMMANDS_PER_ENTITY_PER_TICK` (64)
    /// - `BP_MAX_CASCADE_DEPTH` (4)
    ///
    /// Intra-tick blackboard, gameplay tag, and BT signal actions generated in
    /// round `d` are staged into the entity's local state view so downstream
    /// blueprint rules may cascade up to `BP_MAX_CASCADE_DEPTH` rounds, while
    /// all commands are also emitted into `buffer` in deterministic order.
    pub fn evaluate_tick(
        &mut self,
        sim_tick: u64,
        inputs: &[BlueprintTriggerInput],
        entities: &mut BTreeMap<Entity, BlueprintEntityState>,
        anim_graph: Option<&CompiledAnimGraph>,
        buffer: &mut BlueprintCommandBuffer,
    ) -> BlueprintTickReport {
        let mut report = BlueprintTickReport {
            sim_tick,
            ..BlueprintTickReport::default()
        };

        if inputs.is_empty() {
            buffer.sort_deterministic();
            return report;
        }

        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.clear_for_tick();

        for input in inputs {
            let bits = input.entity.to_bits().get();
            EventBlueprintScratch::push_round_event(
                &mut scratch.current_round,
                &mut scratch.event_vec_pool,
                bits,
                input.entity,
                input.event.clone(),
            );
        }

        for cascade_depth in 0..BP_MAX_CASCADE_DEPTH {
            if scratch.current_round.is_empty() {
                break;
            }
            report.cascade_rounds_used = cascade_depth + 1;

            for &(entity_bits, entity, ref events) in &scratch.current_round {
                for trigger_event in events {
                    for rule in self.compiled.rules() {
                        if !trigger_matches(&rule.trigger, trigger_event) {
                            continue;
                        }

                        if rule.cooldown_ticks > 0
                            && let Some(&prev_tick) = self
                                .last_fired_tick
                                .get(&entity_bits)
                                .and_then(|rules| rules.get(rule.rule_id.as_str()))
                            && sim_tick.saturating_sub(prev_tick) < u64::from(rule.cooldown_ticks)
                        {
                            continue;
                        }

                        report.rules_evaluated = report.rules_evaluated.saturating_add(1);

                        let guard_passed = evaluate_condition(
                            &rule.guard,
                            entities.get(&entity),
                            anim_graph,
                            trigger_event,
                        );

                        if !guard_passed {
                            push_trace_entry(
                                &mut self.recent_traces,
                                BlueprintTraceEntry {
                                    sim_tick,
                                    entity_bits,
                                    cascade_depth: cascade_depth as u8,
                                    rule_id: rule.rule_id.clone(),
                                    guard_passed: false,
                                    commands_emitted: 0,
                                    truncated: false,
                                },
                            );
                            continue;
                        }

                        let fired_count = EventBlueprintScratch::counter_mut(
                            &mut scratch.rules_fired_by_entity,
                            entity_bits,
                        );
                        if *fired_count >= BP_MAX_RULES_FIRED_PER_ENTITY_PER_TICK {
                            report.command_budget_truncated = true;
                            self.truncated_command_count =
                                self.truncated_command_count.saturating_add(1);
                            push_cascade_budget_diagnostic(
                                &mut self.runtime_diagnostics,
                                self.compiled.blueprint_id(),
                                entity_bits,
                                &rule.rule_id,
                                format!(
                                    "entity {entity_bits} reached BP_MAX_RULES_FIRED_PER_ENTITY_PER_TICK ({BP_MAX_RULES_FIRED_PER_ENTITY_PER_TICK}) at tick {sim_tick}"
                                ),
                            );
                            push_trace_entry(
                                &mut self.recent_traces,
                                BlueprintTraceEntry {
                                    sim_tick,
                                    entity_bits,
                                    cascade_depth: cascade_depth as u8,
                                    rule_id: rule.rule_id.clone(),
                                    guard_passed: true,
                                    commands_emitted: 0,
                                    truncated: true,
                                },
                            );
                            break;
                        }

                        *fired_count += 1;
                        report.rules_fired = report.rules_fired.saturating_add(1);
                        self.total_rules_fired = self.total_rules_fired.saturating_add(1);
                        let entity_cooldowns = self.last_fired_tick.entry(entity_bits).or_default();
                        if let Some(slot) = entity_cooldowns.get_mut(rule.rule_id.as_str()) {
                            *slot = sim_tick;
                        } else {
                            entity_cooldowns.insert(rule.rule_id.clone(), sim_tick);
                        }

                        let mut emitted_for_rule = 0_u32;
                        let mut rule_truncated = false;

                        for (action_idx, action) in rule.actions.iter().enumerate() {
                            let cmd_count = EventBlueprintScratch::counter_mut(
                                &mut scratch.cmds_emitted_by_entity,
                                entity_bits,
                            );
                            if *cmd_count >= BP_MAX_COMMANDS_PER_ENTITY_PER_TICK {
                                report.command_budget_truncated = true;
                                rule_truncated = true;
                                self.truncated_command_count =
                                    self.truncated_command_count.saturating_add(1);
                                push_cascade_budget_diagnostic(
                                    &mut self.runtime_diagnostics,
                                    self.compiled.blueprint_id(),
                                    entity_bits,
                                    &rule.rule_id,
                                    format!(
                                        "entity {entity_bits} reached BP_MAX_COMMANDS_PER_ENTITY_PER_TICK ({BP_MAX_COMMANDS_PER_ENTITY_PER_TICK}) at tick {sim_tick}"
                                    ),
                                );
                                break;
                            }

                            let Some(cmd_kind) = lower_action_to_command_kind(action, sim_tick)
                            else {
                                continue;
                            };

                            if let Some(cascade_ev) =
                                apply_intra_tick_cascade_effect(entities, entity, &cmd_kind)
                            {
                                EventBlueprintScratch::push_round_event(
                                    &mut scratch.next_round,
                                    &mut scratch.event_vec_pool,
                                    entity_bits,
                                    entity,
                                    cascade_ev,
                                );
                            }

                            buffer.push(BlueprintCommand {
                                entity,
                                sim_tick,
                                cascade_depth: cascade_depth as u8,
                                rule_priority: rule.priority,
                                rule_id: rule.rule_id.clone(),
                                action_index: action_idx as u32,
                                kind: cmd_kind,
                            });

                            *cmd_count += 1;
                            emitted_for_rule = emitted_for_rule.saturating_add(1);
                            report.commands_emitted = report.commands_emitted.saturating_add(1);
                            self.total_commands_emitted =
                                self.total_commands_emitted.saturating_add(1);
                        }

                        push_trace_entry(
                            &mut self.recent_traces,
                            BlueprintTraceEntry {
                                sim_tick,
                                entity_bits,
                                cascade_depth: cascade_depth as u8,
                                rule_id: rule.rule_id.clone(),
                                guard_passed: true,
                                commands_emitted: emitted_for_rule,
                                truncated: rule_truncated,
                            },
                        );
                    }
                }
            }

            if cascade_depth + 1 == BP_MAX_CASCADE_DEPTH && !scratch.next_round.is_empty() {
                report.cascade_truncated = true;
                self.truncated_cascade_count = self.truncated_cascade_count.saturating_add(1);
                for &(entity_bits, _, _) in &scratch.next_round {
                    push_cascade_budget_diagnostic(
                        &mut self.runtime_diagnostics,
                        self.compiled.blueprint_id(),
                        entity_bits,
                        "cascade",
                        format!(
                            "entity {entity_bits} reached BP_MAX_CASCADE_DEPTH ({BP_MAX_CASCADE_DEPTH}) at tick {sim_tick}; remaining cascade events truncated"
                        ),
                    );
                }
                break;
            }

            EventBlueprintScratch::recycle_round(
                &mut scratch.current_round,
                &mut scratch.event_vec_pool,
            );
            std::mem::swap(&mut scratch.current_round, &mut scratch.next_round);
        }

        scratch.clear_for_tick();
        self.scratch = scratch;
        buffer.sort_deterministic();
        report
    }

    /// Computes a deterministic BLAKE3 hash covering blueprint structure and
    /// all runtime state.
    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("unbound.eventbp.runtime.v1:");
        hasher.write_bytes(&self.compiled.structure_hash());
        hasher.write_u32(self.audio_event_seq);
        hasher.write_u64(self.total_rules_fired);
        hasher.write_u64(self.total_commands_emitted);
        hasher.write_u64(self.truncated_cascade_count);
        hasher.write_u64(self.truncated_command_count);
        hasher.write_u64(self.blackboard_type_errors);

        let cooldown_count: usize = self.last_fired_tick.values().map(BTreeMap::len).sum();
        hasher.write_u64(cooldown_count as u64);
        for (&entity_bits, rules) in &self.last_fired_tick {
            for (rule_id, &tick) in rules {
                hasher.write_u64(entity_bits);
                hasher.write_str(rule_id);
                hasher.write_u64(tick);
            }
        }

        hasher.write_u64(self.pending_bt_signals.len() as u64);
        for (&entity_bits, signals) in &self.pending_bt_signals {
            hasher.write_u64(entity_bits);
            hasher.write_u64(signals.len() as u64);
            for sig in signals {
                hasher.write_str(sig);
            }
        }

        hasher.write_u64(self.pending_anim_params.len() as u64);
        for (&entity_bits, params) in &self.pending_anim_params {
            hasher.write_u64(entity_bits);
            hasher.write_u64(params.len() as u64);
            for (name, val) in params {
                hasher.write_str(name);
                val.hash_into(&mut hasher);
            }
        }

        hasher.write_u64(self.pending_anim_triggers.len() as u64);
        for (&entity_bits, triggers) in &self.pending_anim_triggers {
            hasher.write_u64(entity_bits);
            hasher.write_u64(triggers.len() as u64);
            for trig in triggers {
                hasher.write_str(trig);
            }
        }

        hasher.write_u64(self.telemetry_records.len() as u64);
        for (tag, &count) in &self.telemetry_records {
            hasher.write_str(tag);
            hasher.write_u64(count);
        }

        hasher.finalize()
    }

    /// Encodes the runtime state into an `ANBP` binary snapshot blob.
    #[must_use]
    pub fn encode_anbp_snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        self.encode_anbp_snapshot_into(&mut out);
        out
    }

    /// Appends the `ANBP` binary snapshot encoding into a caller-owned buffer.
    pub fn encode_anbp_snapshot_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&MAGIC_EVENT_BP);
        out.extend_from_slice(&EVENT_BP_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.compiled.structure_hash());
        out.extend_from_slice(&self.audio_event_seq.to_le_bytes());
        out.extend_from_slice(&self.total_rules_fired.to_le_bytes());
        out.extend_from_slice(&self.total_commands_emitted.to_le_bytes());
        out.extend_from_slice(&self.truncated_cascade_count.to_le_bytes());
        out.extend_from_slice(&self.truncated_command_count.to_le_bytes());
        out.extend_from_slice(&self.blackboard_type_errors.to_le_bytes());

        let cooldown_count: usize = self.last_fired_tick.values().map(BTreeMap::len).sum();
        out.extend_from_slice(&(cooldown_count as u32).to_le_bytes());
        for (&entity_bits, rules) in &self.last_fired_tick {
            for (rule_id, &tick) in rules {
                out.extend_from_slice(&entity_bits.to_le_bytes());
                encode_str(out, rule_id);
                out.extend_from_slice(&tick.to_le_bytes());
            }
        }

        out.extend_from_slice(&(self.pending_bt_signals.len() as u32).to_le_bytes());
        for (&entity_bits, signals) in &self.pending_bt_signals {
            out.extend_from_slice(&entity_bits.to_le_bytes());
            out.extend_from_slice(&(signals.len() as u32).to_le_bytes());
            for sig in signals {
                encode_str(out, sig);
            }
        }

        out.extend_from_slice(&(self.pending_anim_params.len() as u32).to_le_bytes());
        for (&entity_bits, params) in &self.pending_anim_params {
            out.extend_from_slice(&entity_bits.to_le_bytes());
            out.extend_from_slice(&(params.len() as u32).to_le_bytes());
            for (name, val) in params {
                encode_str(out, name);
                encode_anim_param_literal(out, *val);
            }
        }

        out.extend_from_slice(&(self.pending_anim_triggers.len() as u32).to_le_bytes());
        for (&entity_bits, triggers) in &self.pending_anim_triggers {
            out.extend_from_slice(&entity_bits.to_le_bytes());
            out.extend_from_slice(&(triggers.len() as u32).to_le_bytes());
            for trig in triggers {
                encode_str(out, trig);
            }
        }

        out.extend_from_slice(&(self.telemetry_records.len() as u32).to_le_bytes());
        for (tag, &count) in &self.telemetry_records {
            encode_str(out, tag);
            out.extend_from_slice(&count.to_le_bytes());
        }
    }

    /// Decodes an `ANBP` binary snapshot blob into this runtime.
    ///
    /// Rejects blobs with mismatched magic, unsupported version, trailing data,
    /// or mismatched `structure_hash`.
    pub fn decode_anbp_snapshot(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = AnbpReader::new(bytes);
        let magic = reader.read_exact::<4>()?;
        if magic != MAGIC_EVENT_BP {
            return Err(decode_err("invalid ANBP snapshot magic header"));
        }
        let version = reader.read_u32()?;
        if version != EVENT_BP_SNAPSHOT_VERSION {
            return Err(decode_err(format!(
                "unsupported ANBP snapshot version {version}"
            )));
        }
        let structure_hash = reader.read_exact::<32>()?;
        if structure_hash != self.compiled.structure_hash() {
            return Err(decode_err(
                "ANBP snapshot structure_hash mismatch with active EventBlueprint",
            ));
        }

        let audio_event_seq = reader.read_u32()?;
        let total_rules_fired = reader.read_u64()?;
        let total_commands_emitted = reader.read_u64()?;
        let truncated_cascade_count = reader.read_u64()?;
        let truncated_command_count = reader.read_u64()?;
        let blackboard_type_errors = reader.read_u64()?;

        let cooldown_len = reader.read_u32()? as usize;
        let mut last_fired_tick: BTreeMap<u64, BTreeMap<String, u64>> = BTreeMap::new();
        for _ in 0..cooldown_len {
            let entity_bits = reader.read_u64()?;
            let rule_id = reader.read_str()?;
            let tick = reader.read_u64()?;
            last_fired_tick
                .entry(entity_bits)
                .or_default()
                .insert(rule_id, tick);
        }

        let bt_map_len = reader.read_u32()? as usize;
        let mut pending_bt_signals = BTreeMap::new();
        for _ in 0..bt_map_len {
            let entity_bits = reader.read_u64()?;
            let count = reader.read_u32()? as usize;
            let mut list = Vec::with_capacity(count);
            for _ in 0..count {
                list.push(reader.read_str()?);
            }
            pending_bt_signals.insert(entity_bits, list);
        }

        let param_map_len = reader.read_u32()? as usize;
        let mut pending_anim_params = BTreeMap::new();
        for _ in 0..param_map_len {
            let entity_bits = reader.read_u64()?;
            let count = reader.read_u32()? as usize;
            let mut list = Vec::with_capacity(count);
            for _ in 0..count {
                let name = reader.read_str()?;
                let lit = decode_anim_param_literal(&mut reader)?;
                list.push((name, lit));
            }
            pending_anim_params.insert(entity_bits, list);
        }

        let trig_map_len = reader.read_u32()? as usize;
        let mut pending_anim_triggers = BTreeMap::new();
        for _ in 0..trig_map_len {
            let entity_bits = reader.read_u64()?;
            let count = reader.read_u32()? as usize;
            let mut list = Vec::with_capacity(count);
            for _ in 0..count {
                list.push(reader.read_str()?);
            }
            pending_anim_triggers.insert(entity_bits, list);
        }

        let telemetry_len = reader.read_u32()? as usize;
        let mut telemetry_records = BTreeMap::new();
        for _ in 0..telemetry_len {
            let tag = reader.read_str()?;
            let count = reader.read_u64()?;
            telemetry_records.insert(tag, count);
        }

        if !reader.is_eof() {
            return Err(decode_err("unexpected trailing bytes in ANBP snapshot"));
        }

        self.audio_event_seq = audio_event_seq;
        self.total_rules_fired = total_rules_fired;
        self.total_commands_emitted = total_commands_emitted;
        self.truncated_cascade_count = truncated_cascade_count;
        self.truncated_command_count = truncated_command_count;
        self.blackboard_type_errors = blackboard_type_errors;
        self.last_fired_tick = last_fired_tick;
        self.pending_bt_signals = pending_bt_signals;
        self.pending_anim_params = pending_anim_params;
        self.pending_anim_triggers = pending_anim_triggers;
        self.telemetry_records = telemetry_records;
        self.recent_traces.clear();
        self.runtime_diagnostics.clear();
        Ok(())
    }
}

impl PieParticipant for EventBlueprintRuntime {
    fn participant_name(&self) -> &'static str {
        "event_blueprint_runtime"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.encode_anbp_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(blob) = self.pie_snapshot.take() {
            if self.decode_anbp_snapshot(&blob).is_err() {
                self.reset_runtime_state();
            }
        } else {
            self.reset_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_hash_blake3()
    }
}

impl TimeMachineParticipant for EventBlueprintRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Ecs
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.encode_anbp_snapshot()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        self.decode_anbp_snapshot(bytes)
    }
}

/// Phase 4 deterministic command dispatcher for [`SystemContext`].
///
/// Drains `buffer` in canonical order and dispatches audio, haptics, physics
/// impulses, telemetry, animation params/triggers, blackboard writes, gameplay
/// tag mutations, and BT signals.
pub fn dispatch_blueprint_commands_to_world(
    ctx: &mut SystemContext<'_>,
    runtime: &mut EventBlueprintRuntime,
    entities: &mut BTreeMap<Entity, BlueprintEntityState>,
    anim_graph: Option<&CompiledAnimGraph>,
    buffer: &mut BlueprintCommandBuffer,
) -> BlueprintDispatchSummary {
    let mut summary = BlueprintDispatchSummary::default();

    runtime.scratch.clear_dispatch();

    for cmd in buffer.drain_sorted_iter() {
        summary.commands_dispatched = summary.commands_dispatched.saturating_add(1);
        let entity_bits = cmd.entity.to_bits().get();

        match cmd.kind {
            BlueprintCommandKind::PlayAudio {
                cue_id,
                bus,
                spatial_from_entity,
                volume_scale,
                pitch,
            } => {
                let mut request =
                    AudioPlayRequest::new(cue_id.clone(), bus, AudioSource::file(cue_id, None))
                        .with_volume(volume_scale)
                        .with_pitch(pitch);
                if spatial_from_entity
                    && let Some(position) = resolve_entity_world_position(ctx, cmd.entity)
                {
                    request = request.with_spatial(SpatialAudioParams::new(
                        position,
                        DEFAULT_SPATIAL_MIN_DISTANCE,
                        DEFAULT_SPATIAL_MAX_DISTANCE,
                        AttenuationCurve::InverseDistance,
                    ));
                }
                let seq = runtime.audio_event_seq;
                runtime.audio_event_seq = runtime.audio_event_seq.saturating_add(1);
                runtime.scratch.dispatch_audio.push(AudioCommandEvent::play(
                    cmd.sim_tick,
                    seq,
                    request,
                ));
            }
            BlueprintCommandKind::TriggerHaptic {
                low_frequency,
                high_frequency,
                duration_ticks,
            } => {
                let haptic = HapticCommand::new(
                    HapticTarget::ActiveGamepad,
                    low_frequency,
                    high_frequency,
                    duration_ticks,
                );
                runtime
                    .scratch
                    .dispatch_haptics
                    .push((cmd.sim_tick, haptic));
            }
            BlueprintCommandKind::ApplyImpulse {
                impulse,
                use_entity_forward,
            } => {
                let raw = Vec3::new(impulse[0], impulse[1], impulse[2]);
                let world_impulse = if use_entity_forward {
                    let rot = resolve_entity_world_rotation(ctx, cmd.entity);
                    let rotated = rot * raw;
                    if rotated.is_finite() { rotated } else { raw }
                } else {
                    raw
                };
                runtime
                    .scratch
                    .dispatch_impulses
                    .push((cmd.entity, world_impulse));
            }
            BlueprintCommandKind::RecordTelemetry { tag } => {
                let counter = runtime.telemetry_records.entry(tag).or_insert(0);
                *counter = counter.saturating_add(1);
                summary.telemetry_records = summary.telemetry_records.saturating_add(1);
            }
            BlueprintCommandKind::SetAnimParam { param, value } => {
                let applied_direct = if let (Some(graph), Some(ent)) =
                    (anim_graph, entities.get_mut(&cmd.entity))
                    && let Some(anim_state) = ent.anim_state.as_mut()
                {
                    anim_state.set_param(graph, &param, value)
                } else {
                    false
                };
                if !applied_direct {
                    runtime
                        .pending_anim_params
                        .entry(entity_bits)
                        .or_default()
                        .push((param, value));
                }
                summary.anim_params_set = summary.anim_params_set.saturating_add(1);
            }
            BlueprintCommandKind::FireAnimTrigger { param } => {
                let applied_direct = if let (Some(graph), Some(ent)) =
                    (anim_graph, entities.get_mut(&cmd.entity))
                    && let Some(anim_state) = ent.anim_state.as_mut()
                {
                    anim_state.fire_trigger(graph, &param)
                } else {
                    false
                };
                if !applied_direct {
                    runtime
                        .pending_anim_triggers
                        .entry(entity_bits)
                        .or_default()
                        .push(param);
                }
                summary.anim_triggers_fired = summary.anim_triggers_fired.saturating_add(1);
            }
            BlueprintCommandKind::WriteBlackboard { key, value } => {
                let ent = entities.entry(cmd.entity).or_default();
                if write_blackboard_value(&mut ent.blackboard, &key, value).is_ok() {
                    summary.blackboard_writes = summary.blackboard_writes.saturating_add(1);
                } else {
                    runtime.blackboard_type_errors =
                        runtime.blackboard_type_errors.saturating_add(1);
                    summary.blackboard_write_errors =
                        summary.blackboard_write_errors.saturating_add(1);
                }
            }
            BlueprintCommandKind::ModifyGameplayTag { op, tag } => {
                if let Ok(parsed) = GameplayTag::new(tag) {
                    let ent = entities.entry(cmd.entity).or_default();
                    match op {
                        GameplayTagOp::Add => {
                            ent.tags.insert(parsed);
                        }
                        GameplayTagOp::Remove => {
                            ent.tags.remove(&parsed);
                        }
                    }
                    summary.gameplay_tags_modified =
                        summary.gameplay_tags_modified.saturating_add(1);
                }
            }
            BlueprintCommandKind::EmitBtSignal { signal_id } => {
                runtime
                    .pending_bt_signals
                    .entry(entity_bits)
                    .or_default()
                    .push(signal_id);
                summary.bt_signals_emitted = summary.bt_signals_emitted.saturating_add(1);
            }
        }
    }

    for audio_ev in runtime.scratch.dispatch_audio.drain(..) {
        ctx.events.send(audio_ev);
        summary.audio_commands_emitted = summary.audio_commands_emitted.saturating_add(1);
    }

    if !runtime.scratch.dispatch_haptics.is_empty()
        && let Some(input) = ctx.resources.get_mut::<InputRuntime>()
    {
        for (tick, command) in runtime.scratch.dispatch_haptics.drain(..) {
            input.submit_haptic(tick, command);
            summary.haptics_submitted = summary.haptics_submitted.saturating_add(1);
        }
    } else {
        runtime.scratch.dispatch_haptics.clear();
    }

    if !runtime.scratch.dispatch_impulses.is_empty()
        && let Some(physics) = ctx.resources.get_mut::<PhysicsWorld>()
    {
        for (entity, impulse) in runtime.scratch.dispatch_impulses.drain(..) {
            if physics.apply_impulse(entity, impulse).is_ok() {
                summary.impulses_applied = summary.impulses_applied.saturating_add(1);
            }
        }
    } else {
        runtime.scratch.dispatch_impulses.clear();
    }

    summary
}

fn resolve_entity_world_position(ctx: &SystemContext<'_>, entity: Entity) -> Option<Vec3> {
    if let Ok(global) = ctx.world.get::<GlobalTransform>(entity) {
        let pos = global.matrix().w_axis.truncate();
        if pos.is_finite() {
            return Some(pos);
        }
    }
    if let Ok(transform) = ctx.world.get::<Transform>(entity)
        && transform.translation.is_finite()
    {
        return Some(transform.translation);
    }
    None
}

fn resolve_entity_world_rotation(ctx: &SystemContext<'_>, entity: Entity) -> Quat {
    if let Ok(transform) = ctx.world.get::<Transform>(entity)
        && transform.rotation.is_finite()
        && transform.rotation.length_squared() > 1e-6
    {
        return transform.rotation.normalize();
    }
    if let Ok(global) = ctx.world.get::<GlobalTransform>(entity) {
        let (_, rotation, _) = global.matrix().to_scale_rotation_translation();
        if rotation.is_finite() && rotation.length_squared() > 1e-6 {
            return rotation.normalize();
        }
    }
    Quat::IDENTITY
}

fn write_blackboard_value(
    blackboard: &mut Blackboard,
    key: &str,
    value: BlackboardValue,
) -> Result<(), String> {
    match value {
        BlackboardValue::Bool(v) => {
            let k = BlackboardKey::<bool>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
        BlackboardValue::I64(v) => {
            let k = BlackboardKey::<i64>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
        BlackboardValue::U64(v) => {
            let k = BlackboardKey::<u64>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
        BlackboardValue::F64(v) => {
            let k = BlackboardKey::<f64>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
        BlackboardValue::Vec2(v) => {
            let k = BlackboardKey::<Vec2>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
        BlackboardValue::Vec3(v) => {
            let k = BlackboardKey::<Vec3>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
        BlackboardValue::Text(v) => {
            let k = BlackboardKey::<String>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
        BlackboardValue::Tag(v) => {
            let k = BlackboardKey::<GameplayTag>::new(key).map_err(|e| e.to_string())?;
            blackboard.set(&k, v).map(|_| ()).map_err(|e| e.to_string())
        }
    }
}

fn trigger_matches(def: &EventTriggerDef, actual: &BlueprintTriggerEvent) -> bool {
    match (def, actual) {
        (
            EventTriggerDef::OnAnimEvent {
                event_id,
                phase_filter,
            },
            BlueprintTriggerEvent::AnimEvent {
                event_id: actual_id,
                phase,
                ..
            },
        ) => event_id == actual_id && phase_filter.matches(phase),
        (
            EventTriggerDef::OnAnimStateEnter {
                machine_id,
                state_id,
            },
            BlueprintTriggerEvent::AnimStateEnter {
                machine_id: actual_machine,
                state_id: actual_state,
            },
        )
        | (
            EventTriggerDef::OnAnimStateExit {
                machine_id,
                state_id,
            },
            BlueprintTriggerEvent::AnimStateExit {
                machine_id: actual_machine,
                state_id: actual_state,
            },
        ) => machine_id == actual_machine && state_id == actual_state,
        (
            EventTriggerDef::OnBlackboardChanged { key },
            BlueprintTriggerEvent::BlackboardChanged { key: actual_key },
        ) => key == actual_key,
        (
            EventTriggerDef::OnBtSignal { signal_id },
            BlueprintTriggerEvent::BtSignal {
                signal_id: actual_sig,
            },
        ) => signal_id == actual_sig,
        (
            EventTriggerDef::OnGameplayTagChanged { tag, change },
            BlueprintTriggerEvent::GameplayTagChanged {
                tag: actual_tag,
                change: actual_change,
            },
        ) => tag == actual_tag && change == actual_change,
        _ => false,
    }
}

fn evaluate_condition(
    expr: &BpConditionExpr,
    entity_state: Option<&BlueprintEntityState>,
    anim_graph: Option<&CompiledAnimGraph>,
    trigger_event: &BlueprintTriggerEvent,
) -> bool {
    match expr {
        BpConditionExpr::Always => true,
        BpConditionExpr::HasGameplayTag(raw) => {
            let Some(state) = entity_state else {
                return false;
            };
            GameplayTag::new(raw.clone()).is_ok_and(|tag| state.tags.has_tag_or_child(&tag))
        }
        BpConditionExpr::BlackboardCmp { key, op, rhs } => {
            let Some(state) = entity_state else {
                return false;
            };
            let Some(actual) = state.blackboard.get_raw(key) else {
                return false;
            };
            compare_blackboard_value(actual, *op, rhs)
        }
        BpConditionExpr::AnimParamCmp { param, op, rhs } => {
            let Some(state) = entity_state else {
                return false;
            };
            let (Some(graph), Some(anim_state)) = (anim_graph, state.anim_state.as_ref()) else {
                return false;
            };
            let Some(actual) = anim_state.param(graph, param) else {
                return false;
            };
            compare_anim_param_literal(actual, *op, *rhs)
        }
        BpConditionExpr::PayloadTagEquals(expected) => match trigger_event {
            BlueprintTriggerEvent::AnimEvent {
                payload: AnimEventPayload::Tag(actual),
                ..
            } => actual == expected,
            _ => false,
        },
        BpConditionExpr::PayloadIntCmp { op, rhs } => match trigger_event {
            BlueprintTriggerEvent::AnimEvent {
                payload: AnimEventPayload::Int(actual),
                ..
            } => compare_i64(*actual, *op, *rhs),
            _ => false,
        },
        BpConditionExpr::Not(inner) => {
            !evaluate_condition(inner, entity_state, anim_graph, trigger_event)
        }
        BpConditionExpr::And(children) => children
            .iter()
            .all(|child| evaluate_condition(child, entity_state, anim_graph, trigger_event)),
        BpConditionExpr::Or(children) => children
            .iter()
            .any(|child| evaluate_condition(child, entity_state, anim_graph, trigger_event)),
    }
}

fn compare_i64(lhs: i64, op: CompareOp, rhs: i64) -> bool {
    match op {
        CompareOp::Equal => lhs == rhs,
        CompareOp::NotEqual => lhs != rhs,
        CompareOp::Greater => lhs > rhs,
        CompareOp::GreaterOrEqual => lhs >= rhs,
        CompareOp::Less => lhs < rhs,
        CompareOp::LessOrEqual => lhs <= rhs,
    }
}

fn compare_u64(lhs: u64, op: CompareOp, rhs: u64) -> bool {
    match op {
        CompareOp::Equal => lhs == rhs,
        CompareOp::NotEqual => lhs != rhs,
        CompareOp::Greater => lhs > rhs,
        CompareOp::GreaterOrEqual => lhs >= rhs,
        CompareOp::Less => lhs < rhs,
        CompareOp::LessOrEqual => lhs <= rhs,
    }
}

fn compare_f32(lhs: f32, op: CompareOp, rhs: f32) -> bool {
    let l = sanitize_signed_f32(lhs);
    let r = sanitize_signed_f32(rhs);
    match op {
        CompareOp::Equal => (l - r).abs() <= FLOAT_CMP_EPSILON_F32,
        CompareOp::NotEqual => (l - r).abs() > FLOAT_CMP_EPSILON_F32,
        CompareOp::Greater => l > r + FLOAT_CMP_EPSILON_F32,
        CompareOp::GreaterOrEqual => l >= r - FLOAT_CMP_EPSILON_F32,
        CompareOp::Less => l < r - FLOAT_CMP_EPSILON_F32,
        CompareOp::LessOrEqual => l <= r + FLOAT_CMP_EPSILON_F32,
    }
}

fn compare_f64(lhs: f64, op: CompareOp, rhs: f64) -> bool {
    let l = sanitize_signed_f64(lhs);
    let r = sanitize_signed_f64(rhs);
    match op {
        CompareOp::Equal => (l - r).abs() <= FLOAT_CMP_EPSILON_F64,
        CompareOp::NotEqual => (l - r).abs() > FLOAT_CMP_EPSILON_F64,
        CompareOp::Greater => l > r + FLOAT_CMP_EPSILON_F64,
        CompareOp::GreaterOrEqual => l >= r - FLOAT_CMP_EPSILON_F64,
        CompareOp::Less => l < r - FLOAT_CMP_EPSILON_F64,
        CompareOp::LessOrEqual => l <= r + FLOAT_CMP_EPSILON_F64,
    }
}

fn compare_blackboard_value(
    actual: &BlackboardValue,
    op: CompareOp,
    rhs: &BpBlackboardLiteral,
) -> bool {
    match (actual, rhs) {
        (BlackboardValue::Bool(l), BpBlackboardLiteral::Bool(r)) => match op {
            CompareOp::Equal => l == r,
            CompareOp::NotEqual => l != r,
            _ => false,
        },
        (BlackboardValue::I64(l), BpBlackboardLiteral::I64(r)) => compare_i64(*l, op, *r),
        (BlackboardValue::U64(l), BpBlackboardLiteral::U64(r)) => compare_u64(*l, op, *r),
        (BlackboardValue::F64(l), BpBlackboardLiteral::F64(r)) => compare_f64(*l, op, *r),
        (BlackboardValue::Text(l), BpBlackboardLiteral::Text(r)) => match op {
            CompareOp::Equal => l == r,
            CompareOp::NotEqual => l != r,
            _ => false,
        },
        (BlackboardValue::Tag(l), BpBlackboardLiteral::Tag(r)) => match op {
            CompareOp::Equal => l.as_str() == r.as_str(),
            CompareOp::NotEqual => l.as_str() != r.as_str(),
            _ => false,
        },
        _ => false,
    }
}

fn compare_anim_param_literal(
    actual: AnimParamLiteral,
    op: CompareOp,
    rhs: AnimParamLiteral,
) -> bool {
    match (actual, rhs) {
        (AnimParamLiteral::Bool(l), AnimParamLiteral::Bool(r))
        | (AnimParamLiteral::Trigger(l), AnimParamLiteral::Trigger(r)) => match op {
            CompareOp::Equal => l == r,
            CompareOp::NotEqual => l != r,
            _ => false,
        },
        (AnimParamLiteral::Int(l), AnimParamLiteral::Int(r)) => compare_i64(l, op, r),
        (AnimParamLiteral::Float(l), AnimParamLiteral::Float(r)) => compare_f32(l, op, r),
        (AnimParamLiteral::Vec2([lx, ly]), AnimParamLiteral::Vec2([rx, ry])) => {
            let eq = compare_f32(lx, CompareOp::Equal, rx) && compare_f32(ly, CompareOp::Equal, ry);
            match op {
                CompareOp::Equal => eq,
                CompareOp::NotEqual => !eq,
                _ => false,
            }
        }
        _ => false,
    }
}

fn lower_action_to_command_kind(
    action: &BpActionExpr,
    sim_tick: u64,
) -> Option<BlueprintCommandKind> {
    match action {
        BpActionExpr::PlayAudio {
            cue_id,
            bus,
            spatial_from_entity,
            volume_scale,
            pitch,
        } => Some(BlueprintCommandKind::PlayAudio {
            cue_id: cue_id.clone(),
            bus: *bus,
            spatial_from_entity: *spatial_from_entity,
            volume_scale: sanitize_signed_f32(*volume_scale),
            pitch: sanitize_signed_f32(*pitch),
        }),
        BpActionExpr::TriggerHaptic {
            low_frequency,
            high_frequency,
            duration_ticks,
        } => Some(BlueprintCommandKind::TriggerHaptic {
            low_frequency: sanitize_signed_f32(*low_frequency).clamp(0.0, 1.0),
            high_frequency: sanitize_signed_f32(*high_frequency).clamp(0.0, 1.0),
            duration_ticks: *duration_ticks,
        }),
        BpActionExpr::ApplyImpulse {
            impulse,
            use_entity_forward,
        } => Some(BlueprintCommandKind::ApplyImpulse {
            impulse: [
                sanitize_signed_f32(impulse[0]),
                sanitize_signed_f32(impulse[1]),
                sanitize_signed_f32(impulse[2]),
            ],
            use_entity_forward: *use_entity_forward,
        }),
        BpActionExpr::RecordTelemetry { tag } => {
            Some(BlueprintCommandKind::RecordTelemetry { tag: tag.clone() })
        }
        BpActionExpr::SetAnimParam { param, value } => Some(BlueprintCommandKind::SetAnimParam {
            param: param.clone(),
            value: value.sanitized(),
        }),
        BpActionExpr::FireAnimTrigger { param } => Some(BlueprintCommandKind::FireAnimTrigger {
            param: param.clone(),
        }),
        BpActionExpr::WriteBlackboard { key, value } => {
            let resolved = match value {
                BpBlackboardWriteValue::Literal(lit) => lit.to_blackboard_value().ok()?,
                BpBlackboardWriteValue::CurrentSimTick => BlackboardValue::U64(sim_tick),
            };
            Some(BlueprintCommandKind::WriteBlackboard {
                key: key.clone(),
                value: resolved,
            })
        }
        BpActionExpr::ModifyGameplayTag { op, tag } => {
            Some(BlueprintCommandKind::ModifyGameplayTag {
                op: *op,
                tag: tag.clone(),
            })
        }
        BpActionExpr::EmitBtSignal { signal_id } => Some(BlueprintCommandKind::EmitBtSignal {
            signal_id: signal_id.clone(),
        }),
    }
}

/// Applies intra-tick state mutations that can cascade into subsequent
/// blueprint evaluation rounds (bounded by `BP_MAX_CASCADE_DEPTH`).
fn apply_intra_tick_cascade_effect(
    entities: &mut BTreeMap<Entity, BlueprintEntityState>,
    entity: Entity,
    kind: &BlueprintCommandKind,
) -> Option<BlueprintTriggerEvent> {
    match kind {
        BlueprintCommandKind::WriteBlackboard { key, value } => {
            let ent = entities.entry(entity).or_default();
            let prev_hash = ent.blackboard.get_raw(key).map(blackboard_value_hash);
            if write_blackboard_value(&mut ent.blackboard, key, value.clone()).is_ok() {
                let next_hash = ent.blackboard.get_raw(key).map(blackboard_value_hash);
                if prev_hash != next_hash {
                    return Some(BlueprintTriggerEvent::BlackboardChanged { key: key.clone() });
                }
            }
            None
        }
        BlueprintCommandKind::ModifyGameplayTag { op, tag } => {
            let parsed = GameplayTag::new(tag.clone()).ok()?;
            let ent = entities.entry(entity).or_default();
            let changed = match op {
                GameplayTagOp::Add => ent.tags.insert(parsed),
                GameplayTagOp::Remove => ent.tags.remove(&parsed),
            };
            if changed {
                let change = match op {
                    GameplayTagOp::Add => GameplayTagChange::Added,
                    GameplayTagOp::Remove => GameplayTagChange::Removed,
                };
                return Some(BlueprintTriggerEvent::GameplayTagChanged {
                    tag: tag.clone(),
                    change,
                });
            }
            None
        }
        BlueprintCommandKind::EmitBtSignal { signal_id } => Some(BlueprintTriggerEvent::BtSignal {
            signal_id: signal_id.clone(),
        }),
        _ => None,
    }
}

fn blackboard_value_hash(val: &BlackboardValue) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    match val {
        BlackboardValue::Bool(v) => {
            hasher.write_u32(1);
            hasher.write_bool(*v);
        }
        BlackboardValue::I64(v) => {
            hasher.write_u32(2);
            hasher.write_i64(*v);
        }
        BlackboardValue::U64(v) => {
            hasher.write_u32(3);
            hasher.write_u64(*v);
        }
        BlackboardValue::F64(v) => {
            hasher.write_u32(4);
            hasher.write_u64(canonical_f64_bits(*v));
        }
        BlackboardValue::Vec2(v) => {
            hasher.write_u32(5);
            hasher.write_u32(canonical_f32_bits(v.x));
            hasher.write_u32(canonical_f32_bits(v.y));
        }
        BlackboardValue::Vec3(v) => {
            hasher.write_u32(6);
            hasher.write_u32(canonical_f32_bits(v.x));
            hasher.write_u32(canonical_f32_bits(v.y));
            hasher.write_u32(canonical_f32_bits(v.z));
        }
        BlackboardValue::Text(v) => {
            hasher.write_u32(7);
            hasher.write_str(v);
        }
        BlackboardValue::Tag(v) => {
            hasher.write_u32(8);
            hasher.write_str(v.as_str());
        }
    }
    hasher.finalize()
}

fn encode_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn encode_anim_param_literal(out: &mut Vec<u8>, lit: AnimParamLiteral) {
    match lit.sanitized() {
        AnimParamLiteral::Bool(v) => {
            out.push(0);
            out.push(u8::from(v));
        }
        AnimParamLiteral::Int(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
        }
        AnimParamLiteral::Float(v) => {
            out.push(2);
            out.extend_from_slice(&canonical_f32_bits(v).to_le_bytes());
        }
        AnimParamLiteral::Vec2([x, y]) => {
            out.push(3);
            out.extend_from_slice(&canonical_f32_bits(x).to_le_bytes());
            out.extend_from_slice(&canonical_f32_bits(y).to_le_bytes());
        }
        AnimParamLiteral::Trigger(v) => {
            out.push(4);
            out.push(u8::from(v));
        }
    }
}

fn decode_anim_param_literal(
    reader: &mut AnbpReader<'_>,
) -> Result<AnimParamLiteral, TimeMachineError> {
    let tag = reader.read_u8()?;
    match tag {
        0 => Ok(AnimParamLiteral::Bool(reader.read_bool()?)),
        1 => Ok(AnimParamLiteral::Int(reader.read_i64()?)),
        2 => {
            let v = f32::from_bits(reader.read_u32()?);
            if !v.is_finite() {
                return Err(decode_err("non-finite float in ANBP snapshot"));
            }
            Ok(AnimParamLiteral::Float(sanitize_signed_f32(v)))
        }
        3 => {
            let x = f32::from_bits(reader.read_u32()?);
            let y = f32::from_bits(reader.read_u32()?);
            if !x.is_finite() || !y.is_finite() {
                return Err(decode_err("non-finite Vec2 in ANBP snapshot"));
            }
            Ok(AnimParamLiteral::Vec2([
                sanitize_signed_f32(x),
                sanitize_signed_f32(y),
            ]))
        }
        4 => Ok(AnimParamLiteral::Trigger(reader.read_bool()?)),
        _ => Err(decode_err(format!("invalid AnimParamLiteral tag {tag}"))),
    }
}

fn decode_err(detail: impl Into<String>) -> TimeMachineError {
    TimeMachineError::ParticipantDecodeFailed {
        participant_name: "event_blueprint_runtime".to_owned(),
        detail: detail.into(),
    }
}

struct AnbpReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> AnbpReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], TimeMachineError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or_else(|| decode_err("ANBP snapshot offset overflow"))?;
        if end > self.bytes.len() {
            return Err(decode_err("unexpected EOF in ANBP snapshot"));
        }
        let mut buf = [0_u8; N];
        buf.copy_from_slice(&self.bytes[self.offset..end]);
        self.offset = end;
        Ok(buf)
    }

    fn read_u8(&mut self) -> Result<u8, TimeMachineError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, TimeMachineError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(decode_err(format!("invalid bool byte {other} in ANBP"))),
        }
    }

    fn read_u32(&mut self) -> Result<u32, TimeMachineError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_i64(&mut self) -> Result<i64, TimeMachineError> {
        Ok(i64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_u64(&mut self) -> Result<u64, TimeMachineError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_str(&mut self) -> Result<String, TimeMachineError> {
        let len = self.read_u32()? as usize;
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| decode_err("ANBP string length overflow"))?;
        if end > self.bytes.len() {
            return Err(decode_err("unexpected EOF while reading ANBP string"));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| decode_err("invalid UTF-8 string in ANBP snapshot"))
    }
}

/// Parses an `.eventbp.ron` document using a strict zero-dependency deterministic
/// RON subset parser that rejects unknown fields (`deny_unknown_fields`).
pub fn parse_event_blueprint_ron(input: &str) -> Result<EventBlueprintAsset, EventBlueprintError> {
    let mut parser = RonParser::new(input);
    parser.skip_ws_and_comments();
    let asset = parser.parse_asset()?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(parser.err("unexpected trailing tokens after EventBlueprintAssetDef"));
    }
    Ok(asset)
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> RonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn err(&self, message: impl Into<String>) -> EventBlueprintError {
        EventBlueprintError::ParseError {
            line: self.line,
            column: self.col,
            message: message.into(),
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'/') {
                while let Some(b) = self.bump() {
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), EventBlueprintError> {
        self.skip_ws_and_comments();
        match self.bump() {
            Some(b) if b == expected => Ok(()),
            _ => Err(self.err(format!("expected '{}'", expected as char))),
        }
    }

    fn consume_optional_comma(&mut self) {
        self.skip_ws_and_comments();
        if self.peek() == Some(b',') {
            self.bump();
        }
    }

    fn parse_ident(&mut self) -> Result<String, EventBlueprintError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| self.err("invalid UTF-8 in identifier"))
    }

    fn parse_string(&mut self) -> Result<String, EventBlueprintError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err(self.err("unsupported string escape")),
                    }
                }
                other => out.push(other as char),
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn parse_number_token(&mut self) -> Result<String, EventBlueprintError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.' | b'_') {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected number literal"));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(|s| s.replace('_', ""))
            .map_err(|_| self.err("invalid UTF-8 in number"))
    }

    fn parse_u32(&mut self) -> Result<u32, EventBlueprintError> {
        let tok = self.parse_number_token()?;
        tok.parse::<u32>()
            .map_err(|_| self.err(format!("invalid u32 literal '{tok}'")))
    }

    fn parse_i32(&mut self) -> Result<i32, EventBlueprintError> {
        let tok = self.parse_number_token()?;
        tok.parse::<i32>()
            .map_err(|_| self.err(format!("invalid i32 literal '{tok}'")))
    }

    fn parse_i64(&mut self) -> Result<i64, EventBlueprintError> {
        let tok = self.parse_number_token()?;
        tok.parse::<i64>()
            .map_err(|_| self.err(format!("invalid i64 literal '{tok}'")))
    }

    fn parse_u64(&mut self) -> Result<u64, EventBlueprintError> {
        let tok = self.parse_number_token()?;
        tok.parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 literal '{tok}'")))
    }

    fn parse_f32(&mut self) -> Result<f32, EventBlueprintError> {
        let tok = self.parse_number_token()?;
        tok.parse::<f32>()
            .map_err(|_| self.err(format!("invalid f32 literal '{tok}'")))
    }

    fn parse_f64(&mut self) -> Result<f64, EventBlueprintError> {
        let tok = self.parse_number_token()?;
        tok.parse::<f64>()
            .map_err(|_| self.err(format!("invalid f64 literal '{tok}'")))
    }

    fn parse_bool(&mut self) -> Result<bool, EventBlueprintError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(self.err(format!("expected bool, got '{ident}'"))),
        }
    }

    fn parse_asset(&mut self) -> Result<EventBlueprintAsset, EventBlueprintError> {
        self.skip_ws_and_comments();
        if self.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            let type_name = self.parse_ident()?;
            if type_name != "EventBlueprintAssetDef" && type_name != "EventBlueprintAsset" {
                return Err(self.err(format!("unexpected root type '{type_name}'")));
            }
        }
        self.expect_byte(b'(')?;

        let mut schema_version: Option<u32> = None;
        let mut blueprint_id: Option<String> = None;
        let mut rules: Option<Vec<EventBlueprintRuleDef>> = None;
        let mut editor_layout: Option<BTreeMap<String, [f32; 2]>> = None;

        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                self.bump();
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field.as_str() {
                "schema_version" => schema_version = Some(self.parse_u32()?),
                "blueprint_id" => blueprint_id = Some(self.parse_string()?),
                "rules" => rules = Some(self.parse_list(Self::parse_rule)?),
                "editor_layout" => editor_layout = self.parse_optional_layout()?,
                other => return Err(self.err(format!("unknown field '{other}' in asset"))),
            }
            self.consume_optional_comma();
        }

        Ok(EventBlueprintAsset {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing required field 'schema_version'"))?,
            blueprint_id: blueprint_id
                .ok_or_else(|| self.err("missing required field 'blueprint_id'"))?,
            rules: rules.ok_or_else(|| self.err("missing required field 'rules'"))?,
            editor_layout,
        })
    }

    fn parse_optional_layout(
        &mut self,
    ) -> Result<Option<BTreeMap<String, [f32; 2]>>, EventBlueprintError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "None" => Ok(None),
            "Some" => {
                self.expect_byte(b'(')?;
                self.expect_byte(b'{')?;
                let mut map = BTreeMap::new();
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b'}') {
                        self.bump();
                        break;
                    }
                    let key = self.parse_string()?;
                    self.expect_byte(b':')?;
                    self.expect_byte(b'(')?;
                    let x = self.parse_f32()?;
                    self.expect_byte(b',')?;
                    let y = self.parse_f32()?;
                    self.consume_optional_comma();
                    self.expect_byte(b')')?;
                    map.insert(key, [x, y]);
                    self.consume_optional_comma();
                }
                self.expect_byte(b')')?;
                Ok(Some(map))
            }
            _ => Err(self.err(format!(
                "expected None or Some for editor_layout, got '{ident}'"
            ))),
        }
    }

    fn parse_list<T>(
        &mut self,
        mut parse_item: impl FnMut(&mut Self) -> Result<T, EventBlueprintError>,
    ) -> Result<Vec<T>, EventBlueprintError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.bump();
                break;
            }
            items.push(parse_item(self)?);
            self.consume_optional_comma();
        }
        Ok(items)
    }

    fn parse_rule(&mut self) -> Result<EventBlueprintRuleDef, EventBlueprintError> {
        self.skip_ws_and_comments();
        if self.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            let name = self.parse_ident()?;
            if name != "EventBlueprintRuleDef" {
                return Err(self.err(format!("unexpected rule type '{name}'")));
            }
        }
        self.expect_byte(b'(')?;

        let mut rule_id: Option<String> = None;
        let mut priority: Option<i32> = None;
        let mut trigger: Option<EventTriggerDef> = None;
        let mut guard: Option<BpConditionExpr> = None;
        let mut cooldown_ticks: Option<u32> = None;
        let mut actions: Option<Vec<BpActionExpr>> = None;

        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                self.bump();
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field.as_str() {
                "rule_id" => rule_id = Some(self.parse_string()?),
                "priority" => priority = Some(self.parse_i32()?),
                "trigger" => trigger = Some(self.parse_trigger()?),
                "guard" => guard = Some(self.parse_condition()?),
                "cooldown_ticks" => cooldown_ticks = Some(self.parse_u32()?),
                "actions" => actions = Some(self.parse_list(Self::parse_action)?),
                other => return Err(self.err(format!("unknown field '{other}' in rule"))),
            }
            self.consume_optional_comma();
        }

        Ok(EventBlueprintRuleDef {
            rule_id: rule_id.ok_or_else(|| self.err("missing field 'rule_id'"))?,
            priority: priority.ok_or_else(|| self.err("missing field 'priority'"))?,
            trigger: trigger.ok_or_else(|| self.err("missing field 'trigger'"))?,
            guard: guard.ok_or_else(|| self.err("missing field 'guard'"))?,
            cooldown_ticks: cooldown_ticks
                .ok_or_else(|| self.err("missing field 'cooldown_ticks'"))?,
            actions: actions.ok_or_else(|| self.err("missing field 'actions'"))?,
        })
    }

    fn parse_trigger(&mut self) -> Result<EventTriggerDef, EventBlueprintError> {
        let variant = self.parse_ident()?;
        self.expect_byte(b'(')?;
        let result = match variant.as_str() {
            "OnAnimEvent" => {
                let mut event_id = None;
                let mut phase_filter = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "event_id" => event_id = Some(self.parse_string()?),
                        "phase_filter" => phase_filter = Some(self.parse_phase_filter()?),
                        other => {
                            return Err(self.err(format!("unknown field '{other}' in OnAnimEvent")));
                        }
                    }
                    self.consume_optional_comma();
                }
                EventTriggerDef::OnAnimEvent {
                    event_id: event_id.ok_or_else(|| self.err("missing 'event_id'"))?,
                    phase_filter: phase_filter.ok_or_else(|| self.err("missing 'phase_filter'"))?,
                }
            }
            "OnAnimStateEnter" | "OnAnimStateExit" => {
                let mut machine_id = None;
                let mut state_id = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "machine_id" => machine_id = Some(self.parse_string()?),
                        "state_id" => state_id = Some(self.parse_string()?),
                        other => {
                            return Err(self.err(format!("unknown field '{other}' in {variant}")));
                        }
                    }
                    self.consume_optional_comma();
                }
                let m = machine_id.ok_or_else(|| self.err("missing 'machine_id'"))?;
                let s = state_id.ok_or_else(|| self.err("missing 'state_id'"))?;
                if variant == "OnAnimStateEnter" {
                    EventTriggerDef::OnAnimStateEnter {
                        machine_id: m,
                        state_id: s,
                    }
                } else {
                    EventTriggerDef::OnAnimStateExit {
                        machine_id: m,
                        state_id: s,
                    }
                }
            }
            "OnBlackboardChanged" => {
                let field = self.parse_ident()?;
                if field != "key" {
                    return Err(self.err(format!("unknown field '{field}' in OnBlackboardChanged")));
                }
                self.expect_byte(b':')?;
                let key = self.parse_string()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                EventTriggerDef::OnBlackboardChanged { key }
            }
            "OnBtSignal" => {
                let field = self.parse_ident()?;
                if field != "signal_id" {
                    return Err(self.err(format!("unknown field '{field}' in OnBtSignal")));
                }
                self.expect_byte(b':')?;
                let signal_id = self.parse_string()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                EventTriggerDef::OnBtSignal { signal_id }
            }
            "OnGameplayTagChanged" => {
                let mut tag = None;
                let mut change = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "tag" => tag = Some(self.parse_string()?),
                        "change" => {
                            let c = self.parse_ident()?;
                            change = Some(match c.as_str() {
                                "Added" => GameplayTagChange::Added,
                                "Removed" => GameplayTagChange::Removed,
                                _ => {
                                    return Err(
                                        self.err(format!("invalid GameplayTagChange '{c}'"))
                                    );
                                }
                            });
                        }
                        other => {
                            return Err(self
                                .err(format!("unknown field '{other}' in OnGameplayTagChanged")));
                        }
                    }
                    self.consume_optional_comma();
                }
                EventTriggerDef::OnGameplayTagChanged {
                    tag: tag.ok_or_else(|| self.err("missing 'tag'"))?,
                    change: change.ok_or_else(|| self.err("missing 'change'"))?,
                }
            }
            other => return Err(self.err(format!("unknown trigger variant '{other}'"))),
        };
        Ok(result)
    }

    fn parse_phase_filter(&mut self) -> Result<AnimEventPhaseFilter, EventBlueprintError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "InstantOrBegin" => Ok(AnimEventPhaseFilter::InstantOrBegin),
            "InstantOnly" => Ok(AnimEventPhaseFilter::InstantOnly),
            "BeginOnly" => Ok(AnimEventPhaseFilter::BeginOnly),
            "TickOnly" => Ok(AnimEventPhaseFilter::TickOnly),
            "EndOnly" => Ok(AnimEventPhaseFilter::EndOnly),
            "Any" => Ok(AnimEventPhaseFilter::Any),
            _ => Err(self.err(format!("unknown AnimEventPhaseFilter '{ident}'"))),
        }
    }

    fn parse_compare_op(&mut self) -> Result<CompareOp, EventBlueprintError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "Equal" => Ok(CompareOp::Equal),
            "NotEqual" => Ok(CompareOp::NotEqual),
            "Greater" => Ok(CompareOp::Greater),
            "GreaterOrEqual" => Ok(CompareOp::GreaterOrEqual),
            "Less" => Ok(CompareOp::Less),
            "LessOrEqual" => Ok(CompareOp::LessOrEqual),
            _ => Err(self.err(format!("unknown CompareOp '{ident}'"))),
        }
    }

    fn parse_bb_literal(&mut self) -> Result<BpBlackboardLiteral, EventBlueprintError> {
        let variant = self.parse_ident()?;
        self.expect_byte(b'(')?;
        let lit = match variant.as_str() {
            "Bool" => BpBlackboardLiteral::Bool(self.parse_bool()?),
            "I64" => BpBlackboardLiteral::I64(self.parse_i64()?),
            "U64" => BpBlackboardLiteral::U64(self.parse_u64()?),
            "F64" => BpBlackboardLiteral::F64(self.parse_f64()?),
            "Text" => BpBlackboardLiteral::Text(self.parse_string()?),
            "Tag" => BpBlackboardLiteral::Tag(self.parse_string()?),
            _ => return Err(self.err(format!("unknown BpBlackboardLiteral '{variant}'"))),
        };
        self.consume_optional_comma();
        self.expect_byte(b')')?;
        Ok(lit)
    }

    fn parse_anim_literal(&mut self) -> Result<AnimParamLiteral, EventBlueprintError> {
        let variant = self.parse_ident()?;
        self.expect_byte(b'(')?;
        let lit = match variant.as_str() {
            "Bool" => AnimParamLiteral::Bool(self.parse_bool()?),
            "Int" => AnimParamLiteral::Int(self.parse_i64()?),
            "Float" => AnimParamLiteral::Float(self.parse_f32()?),
            "Vec2" => {
                let x = self.parse_f32()?;
                self.expect_byte(b',')?;
                let y = self.parse_f32()?;
                AnimParamLiteral::Vec2([x, y])
            }
            "Trigger" => AnimParamLiteral::Trigger(self.parse_bool()?),
            _ => return Err(self.err(format!("unknown AnimParamLiteral '{variant}'"))),
        };
        self.consume_optional_comma();
        self.expect_byte(b')')?;
        Ok(lit)
    }

    fn parse_condition(&mut self) -> Result<BpConditionExpr, EventBlueprintError> {
        let variant = self.parse_ident()?;
        match variant.as_str() {
            "Always" => Ok(BpConditionExpr::Always),
            "HasGameplayTag" => {
                self.expect_byte(b'(')?;
                let tag = self.parse_string()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                Ok(BpConditionExpr::HasGameplayTag(tag))
            }
            "PayloadTagEquals" => {
                self.expect_byte(b'(')?;
                let tag = self.parse_string()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                Ok(BpConditionExpr::PayloadTagEquals(tag))
            }
            "PayloadIntCmp" => {
                self.expect_byte(b'(')?;
                let mut op = None;
                let mut rhs = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "op" => op = Some(self.parse_compare_op()?),
                        "rhs" => rhs = Some(self.parse_i64()?),
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in PayloadIntCmp"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                Ok(BpConditionExpr::PayloadIntCmp {
                    op: op.ok_or_else(|| self.err("missing 'op'"))?,
                    rhs: rhs.ok_or_else(|| self.err("missing 'rhs'"))?,
                })
            }
            "BlackboardCmp" => {
                self.expect_byte(b'(')?;
                let mut key = None;
                let mut op = None;
                let mut rhs = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "key" => key = Some(self.parse_string()?),
                        "op" => op = Some(self.parse_compare_op()?),
                        "rhs" => rhs = Some(self.parse_bb_literal()?),
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in BlackboardCmp"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                Ok(BpConditionExpr::BlackboardCmp {
                    key: key.ok_or_else(|| self.err("missing 'key'"))?,
                    op: op.ok_or_else(|| self.err("missing 'op'"))?,
                    rhs: rhs.ok_or_else(|| self.err("missing 'rhs'"))?,
                })
            }
            "AnimParamCmp" => {
                self.expect_byte(b'(')?;
                let mut param = None;
                let mut op = None;
                let mut rhs = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "param" => param = Some(self.parse_string()?),
                        "op" => op = Some(self.parse_compare_op()?),
                        "rhs" => rhs = Some(self.parse_anim_literal()?),
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in AnimParamCmp"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                Ok(BpConditionExpr::AnimParamCmp {
                    param: param.ok_or_else(|| self.err("missing 'param'"))?,
                    op: op.ok_or_else(|| self.err("missing 'op'"))?,
                    rhs: rhs.ok_or_else(|| self.err("missing 'rhs'"))?,
                })
            }
            "Not" => {
                self.expect_byte(b'(')?;
                let inner = self.parse_condition()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                Ok(BpConditionExpr::Not(Box::new(inner)))
            }
            "And" => {
                self.expect_byte(b'(')?;
                let items = self.parse_list(Self::parse_condition)?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                Ok(BpConditionExpr::And(items))
            }
            "Or" => {
                self.expect_byte(b'(')?;
                let items = self.parse_list(Self::parse_condition)?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                Ok(BpConditionExpr::Or(items))
            }
            other => Err(self.err(format!("unknown BpConditionExpr '{other}'"))),
        }
    }

    fn parse_audio_bus(&mut self) -> Result<AudioBus, EventBlueprintError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "BgmAmbience" => Ok(AudioBus::BgmAmbience),
            "WorldSfx" | "Sfx" => Ok(AudioBus::WorldSfx),
            "PlayerCritical" => Ok(AudioBus::PlayerCritical),
            "Ui" => Ok(AudioBus::Ui),
            _ => Err(self.err(format!("unknown AudioBus '{ident}'"))),
        }
    }

    fn parse_action(&mut self) -> Result<BpActionExpr, EventBlueprintError> {
        let variant = self.parse_ident()?;
        self.expect_byte(b'(')?;
        let action = match variant.as_str() {
            "PlayAudio" => {
                let mut cue_id = None;
                let mut bus = None;
                let mut spatial_from_entity = None;
                let mut volume_scale = None;
                let mut pitch = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "cue_id" => cue_id = Some(self.parse_string()?),
                        "bus" => bus = Some(self.parse_audio_bus()?),
                        "spatial_from_entity" => spatial_from_entity = Some(self.parse_bool()?),
                        "volume_scale" => volume_scale = Some(self.parse_f32()?),
                        "pitch" => pitch = Some(self.parse_f32()?),
                        other => {
                            return Err(self.err(format!("unknown field '{other}' in PlayAudio")));
                        }
                    }
                    self.consume_optional_comma();
                }
                BpActionExpr::PlayAudio {
                    cue_id: cue_id.ok_or_else(|| self.err("missing 'cue_id'"))?,
                    bus: bus.ok_or_else(|| self.err("missing 'bus'"))?,
                    spatial_from_entity: spatial_from_entity
                        .ok_or_else(|| self.err("missing 'spatial_from_entity'"))?,
                    volume_scale: volume_scale.ok_or_else(|| self.err("missing 'volume_scale'"))?,
                    pitch: pitch.ok_or_else(|| self.err("missing 'pitch'"))?,
                }
            }
            "TriggerHaptic" => {
                let mut low_frequency = None;
                let mut high_frequency = None;
                let mut duration_ticks = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "low_frequency" => low_frequency = Some(self.parse_f32()?),
                        "high_frequency" => high_frequency = Some(self.parse_f32()?),
                        "duration_ticks" => duration_ticks = Some(self.parse_u32()?),
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in TriggerHaptic"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                BpActionExpr::TriggerHaptic {
                    low_frequency: low_frequency
                        .ok_or_else(|| self.err("missing 'low_frequency'"))?,
                    high_frequency: high_frequency
                        .ok_or_else(|| self.err("missing 'high_frequency'"))?,
                    duration_ticks: duration_ticks
                        .ok_or_else(|| self.err("missing 'duration_ticks'"))?,
                }
            }
            "ApplyImpulse" => {
                let mut impulse = None;
                let mut use_entity_forward = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "impulse" => {
                            self.expect_byte(b'(')?;
                            let x = self.parse_f32()?;
                            self.expect_byte(b',')?;
                            let y = self.parse_f32()?;
                            self.expect_byte(b',')?;
                            let z = self.parse_f32()?;
                            self.consume_optional_comma();
                            self.expect_byte(b')')?;
                            impulse = Some([x, y, z]);
                        }
                        "use_entity_forward" => use_entity_forward = Some(self.parse_bool()?),
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in ApplyImpulse"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                BpActionExpr::ApplyImpulse {
                    impulse: impulse.ok_or_else(|| self.err("missing 'impulse'"))?,
                    use_entity_forward: use_entity_forward
                        .ok_or_else(|| self.err("missing 'use_entity_forward'"))?,
                }
            }
            "RecordTelemetry" => {
                let field = self.parse_ident()?;
                if field != "tag" {
                    return Err(self.err(format!("unknown field '{field}' in RecordTelemetry")));
                }
                self.expect_byte(b':')?;
                let tag = self.parse_string()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                BpActionExpr::RecordTelemetry { tag }
            }
            "SetAnimParam" => {
                let mut param = None;
                let mut value = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "param" => param = Some(self.parse_string()?),
                        "value" => value = Some(self.parse_anim_literal()?),
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in SetAnimParam"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                BpActionExpr::SetAnimParam {
                    param: param.ok_or_else(|| self.err("missing 'param'"))?,
                    value: value.ok_or_else(|| self.err("missing 'value'"))?,
                }
            }
            "FireAnimTrigger" => {
                let field = self.parse_ident()?;
                if field != "param" {
                    return Err(self.err(format!("unknown field '{field}' in FireAnimTrigger")));
                }
                self.expect_byte(b':')?;
                let param = self.parse_string()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                BpActionExpr::FireAnimTrigger { param }
            }
            "WriteBlackboard" => {
                let mut key = None;
                let mut value = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "key" => key = Some(self.parse_string()?),
                        "value" => {
                            self.skip_ws_and_comments();
                            let saved_pos = self.pos;
                            let saved_line = self.line;
                            let saved_col = self.col;
                            let tag_ident = self.parse_ident()?;
                            if tag_ident == "CurrentSimTick" {
                                value = Some(BpBlackboardWriteValue::CurrentSimTick);
                            } else {
                                self.pos = saved_pos;
                                self.line = saved_line;
                                self.col = saved_col;
                                value =
                                    Some(BpBlackboardWriteValue::Literal(self.parse_bb_literal()?));
                            }
                        }
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in WriteBlackboard"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                BpActionExpr::WriteBlackboard {
                    key: key.ok_or_else(|| self.err("missing 'key'"))?,
                    value: value.ok_or_else(|| self.err("missing 'value'"))?,
                }
            }
            "ModifyGameplayTag" => {
                let mut op = None;
                let mut tag = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        self.bump();
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "op" => {
                            let ident = self.parse_ident()?;
                            op = Some(match ident.as_str() {
                                "Add" => GameplayTagOp::Add,
                                "Remove" => GameplayTagOp::Remove,
                                _ => {
                                    return Err(
                                        self.err(format!("invalid GameplayTagOp '{ident}'"))
                                    );
                                }
                            });
                        }
                        "tag" => tag = Some(self.parse_string()?),
                        other => {
                            return Err(
                                self.err(format!("unknown field '{other}' in ModifyGameplayTag"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                BpActionExpr::ModifyGameplayTag {
                    op: op.ok_or_else(|| self.err("missing 'op'"))?,
                    tag: tag.ok_or_else(|| self.err("missing 'tag'"))?,
                }
            }
            "EmitBtSignal" => {
                let field = self.parse_ident()?;
                if field != "signal_id" {
                    return Err(self.err(format!("unknown field '{field}' in EmitBtSignal")));
                }
                self.expect_byte(b':')?;
                let signal_id = self.parse_string()?;
                self.consume_optional_comma();
                self.expect_byte(b')')?;
                BpActionExpr::EmitBtSignal { signal_id }
            }
            other => return Err(self.err(format!("unknown BpActionExpr '{other}'"))),
        };
        Ok(action)
    }
}

fn push_trace_entry(traces: &mut Vec<BlueprintTraceEntry>, entry: BlueprintTraceEntry) {
    if traces.len() >= BP_MAX_RETAINED_TRACES {
        traces.remove(0);
    }
    traces.push(entry);
}

fn push_cascade_budget_diagnostic(
    diagnostics: &mut Vec<GraphDiagnostic>,
    blueprint_id: &str,
    entity_bits: u64,
    rule_id: &str,
    msg: String,
) {
    if diagnostics.len() >= BP_MAX_RETAINED_TRACES {
        diagnostics.remove(0);
    }
    diagnostics.push(GraphDiagnostic {
        severity: DiagnosticSeverity::Warning,
        code: W_BP_CASCADE_BUDGET_EXCEEDED.to_owned(),
        asset_id: blueprint_id.to_owned(),
        location: format!("entity({entity_bits}).{rule_id}"),
        message: msg,
    });
}
