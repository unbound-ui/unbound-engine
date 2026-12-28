use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::mod_manifest::{
    MAX_ACTIVE_MODS, MOD_MANIFEST_SCHEMA_VERSION, ModId, ModLoadOrder, ModManifest, ModSemVer,
    ModValidationOptions, ModVersionReq,
};

pub const MOD_RESOLVE_PLAN_SCHEMA_VERSION: u32 = 1;

pub const MOD_RESOLVE_PLAN_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:mod-resolve-plan:v1\0";

pub const MOD_RESOLVE_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-resolve-report:v1\0";

mod hex32_serde {
    use serde::{Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut out);
        serializer.serialize_str(&out)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Hex32Visitor;

        impl de::Visitor<'_> for Hex32Visitor {
            type Value = [u8; 32];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-character lowercase hexadecimal 32-byte digest")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_lower_hex_32(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Hex32Visitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModConstraintStrength {
    Hard,
    Soft,
}

impl ModConstraintStrength {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Soft => "soft",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderConstraint {
    pub target: ModId,
    pub order: ModLoadOrder,
    pub strength: ModConstraintStrength,
}

impl ModLoadOrderConstraint {
    #[must_use]
    pub const fn hard_before(target: ModId) -> Self {
        Self {
            target,
            order: ModLoadOrder::LoadBefore,
            strength: ModConstraintStrength::Hard,
        }
    }

    #[must_use]
    pub const fn hard_after(target: ModId) -> Self {
        Self {
            target,
            order: ModLoadOrder::LoadAfter,
            strength: ModConstraintStrength::Hard,
        }
    }

    #[must_use]
    pub const fn soft_before(target: ModId) -> Self {
        Self {
            target,
            order: ModLoadOrder::LoadBefore,
            strength: ModConstraintStrength::Soft,
        }
    }

    #[must_use]
    pub const fn soft_after(target: ModId) -> Self {
        Self {
            target,
            order: ModLoadOrder::LoadAfter,
            strength: ModConstraintStrength::Soft,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModResolveInput {
    pub manifest: ModManifest,
    pub priority: i32,
    pub order_constraints: Vec<ModLoadOrderConstraint>,
    pub conflicts_with: BTreeSet<ModId>,
}

impl ModResolveInput {
    #[must_use]
    pub fn from_manifest(manifest: ModManifest) -> Self {
        Self {
            manifest,
            priority: 0,
            order_constraints: Vec::new(),
            conflicts_with: BTreeSet::new(),
        }
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub fn with_order_constraint(mut self, constraint: ModLoadOrderConstraint) -> Self {
        self.order_constraints.push(constraint);
        self
    }

    #[must_use]
    pub fn with_conflict(mut self, target: ModId) -> Self {
        self.conflicts_with.insert(target);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModResolveOptions {
    pub engine_version: Option<ModSemVer>,
    pub game_id: Option<String>,
    pub game_version: Option<ModSemVer>,
    pub max_active_mods: usize,
}

impl Default for ModResolveOptions {
    fn default() -> Self {
        Self {
            engine_version: None,
            game_id: None,
            game_version: None,
            max_active_mods: MAX_ACTIVE_MODS,
        }
    }
}

impl ModResolveOptions {
    #[must_use]
    pub fn from_validation_options(options: &ModValidationOptions) -> Self {
        Self {
            engine_version: options.engine_version.clone(),
            game_id: options.game_id.clone(),
            game_version: options.game_version.clone(),
            max_active_mods: MAX_ACTIVE_MODS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModResolveSeverity {
    Error,
    Warning,
}

impl ModResolveSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModResolveDiagnosticCode {
    MaxActiveModsExceeded,
    DuplicateModId,
    InvalidManifest,
    InvalidEngineCompat,
    EngineVersionIncompatible,
    InvalidGameCompat,
    GameIncompatible,
    MissingDependency,
    InvalidDependencyVersionReq,
    DependencyVersionMismatch,
    MutualConflict,
    SelfConstraint,
    MissingHardOrderTarget,
    DependencyCycle,
    SoftOrderConstraintDropped,
}

impl ModResolveDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxActiveModsExceeded => "MOD_RESOLVE_MAX_ACTIVE_MODS_EXCEEDED",
            Self::DuplicateModId => "MOD_RESOLVE_DUPLICATE_MOD_ID",
            Self::InvalidManifest => "MOD_RESOLVE_INVALID_MANIFEST",
            Self::InvalidEngineCompat => "MOD_RESOLVE_INVALID_ENGINE_COMPAT",
            Self::EngineVersionIncompatible => "MOD_RESOLVE_ENGINE_VERSION_INCOMPATIBLE",
            Self::InvalidGameCompat => "MOD_RESOLVE_INVALID_GAME_COMPAT",
            Self::GameIncompatible => "MOD_RESOLVE_GAME_INCOMPATIBLE",
            Self::MissingDependency => "MOD_RESOLVE_MISSING_DEPENDENCY",
            Self::InvalidDependencyVersionReq => "MOD_RESOLVE_INVALID_DEPENDENCY_VERSION_REQ",
            Self::DependencyVersionMismatch => "MOD_RESOLVE_DEPENDENCY_VERSION_MISMATCH",
            Self::MutualConflict => "MOD_RESOLVE_MUTUAL_CONFLICT",
            Self::SelfConstraint => "MOD_RESOLVE_SELF_CONSTRAINT",
            Self::MissingHardOrderTarget => "MOD_RESOLVE_MISSING_HARD_ORDER_TARGET",
            Self::DependencyCycle => "MOD_RESOLVE_DEPENDENCY_CYCLE",
            Self::SoftOrderConstraintDropped => "MOD_RESOLVE_SOFT_ORDER_CONSTRAINT_DROPPED",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MaxActiveModsExceeded => 0,
            Self::DuplicateModId => 1,
            Self::InvalidManifest => 2,
            Self::InvalidEngineCompat => 3,
            Self::EngineVersionIncompatible => 4,
            Self::InvalidGameCompat => 5,
            Self::GameIncompatible => 6,
            Self::MissingDependency => 7,
            Self::InvalidDependencyVersionReq => 8,
            Self::DependencyVersionMismatch => 9,
            Self::MutualConflict => 10,
            Self::SelfConstraint => 11,
            Self::MissingHardOrderTarget => 12,
            Self::DependencyCycle => 13,
            Self::SoftOrderConstraintDropped => 14,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModResolveDiagnostic {
    pub severity: ModResolveSeverity,
    pub code: ModResolveDiagnosticCode,
    pub mod_id: Option<ModId>,
    pub related_mod_id: Option<ModId>,
    pub cycle_path: Vec<ModId>,
    pub message: String,
}

impl ModResolveDiagnostic {
    #[must_use]
    pub fn new(
        severity: ModResolveSeverity,
        code: ModResolveDiagnosticCode,
        mod_id: Option<ModId>,
        related_mod_id: Option<ModId>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code,
            mod_id,
            related_mod_id,
            cycle_path: Vec::new(),
            message: message.into(),
        }
    }

    #[must_use]
    pub fn cycle(cycle_path: Vec<ModId>, message: impl Into<String>) -> Self {
        let mod_id = cycle_path.first().cloned();
        let related_mod_id = cycle_path.get(1).cloned();
        Self {
            severity: ModResolveSeverity::Error,
            code: ModResolveDiagnosticCode::DependencyCycle,
            mod_id,
            related_mod_id,
            cycle_path,
            message: message.into(),
        }
    }
}

impl fmt::Display for ModResolveDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}:{}]", self.severity.as_str(), self.code.as_str())?;
        if let Some(mod_id) = &self.mod_id {
            write!(f, " mod={mod_id}")?;
        }
        if let Some(related) = &self.related_mod_id {
            write!(f, " related={related}")?;
        }
        write!(f, ": {}", self.message)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadPlanEntry {
    pub index: usize,
    pub id: ModId,
    pub version: ModSemVer,
    pub priority: i32,
    pub depends_on: Vec<ModId>,
    pub ordered_after: Vec<ModId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadPlan {
    pub schema_version: u32,
    pub entries: Vec<ModLoadPlanEntry>,
    pub applied_hard_edges: usize,
    pub applied_soft_edges: usize,
    pub dropped_soft_edges: usize,
    #[serde(with = "hex32_serde")]
    pub plan_digest_blake3: [u8; 32],
}

impl ModLoadPlan {
    #[must_use]
    pub fn empty() -> Self {
        let mut plan = Self {
            schema_version: MOD_RESOLVE_PLAN_SCHEMA_VERSION,
            entries: Vec::new(),
            applied_hard_edges: 0,
            applied_soft_edges: 0,
            dropped_soft_edges: 0,
            plan_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(64);
        plan.plan_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
        plan
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn mod_ids(&self) -> Vec<ModId> {
        self.entries.iter().map(|entry| entry.id.clone()).collect()
    }

    #[must_use]
    pub fn position_of(&self, id: &ModId) -> Option<usize> {
        self.entries
            .iter()
            .find(|entry| &entry.id == id)
            .map(|entry| entry.index)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_RESOLVE_PLAN_DIGEST_DOMAIN);
        encode_plan_body(out, self);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn plan_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.plan_digest_blake3, &mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_plan_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(256);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModResolveReport {
    pub schema_version: u32,
    pub plan: Option<ModLoadPlan>,
    pub diagnostics: Vec<ModResolveDiagnostic>,
    pub cycles: Vec<Vec<ModId>>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModResolveReport {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        !self.has_errors() && self.plan.is_some()
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diag| diag.severity == ModResolveSeverity::Error)
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == ModResolveSeverity::Error)
            .count()
    }

    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == ModResolveSeverity::Warning)
            .count()
    }

    #[must_use]
    pub fn load_order(&self) -> Vec<ModId> {
        self.plan
            .as_ref()
            .map(ModLoadPlan::mod_ids)
            .unwrap_or_default()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_RESOLVE_REPORT_DIGEST_DOMAIN);
        out.extend_from_slice(&self.schema_version.to_le_bytes());

        match &self.plan {
            Some(plan) => {
                out.push(1);
                encode_plan_body(out, plan);
                out.extend_from_slice(&plan.plan_digest_blake3);
            }
            None => out.push(0),
        }

        out.extend_from_slice(&(self.diagnostics.len() as u64).to_le_bytes());
        for diag in &self.diagnostics {
            out.push(diag.severity.tag());
            out.push(diag.code.tag());
            encode_opt_mod_id(out, diag.mod_id.as_ref());
            encode_opt_mod_id(out, diag.related_mod_id.as_ref());
            out.extend_from_slice(&(diag.cycle_path.len() as u64).to_le_bytes());
            for node in &diag.cycle_path {
                write_len_prefixed_str(out, node.as_str());
            }
            write_len_prefixed_str(out, &diag.message);
        }

        out.extend_from_slice(&(self.cycles.len() as u64).to_le_bytes());
        for cycle in &self.cycles {
            out.extend_from_slice(&(cycle.len() as u64).to_le_bytes());
            for node in cycle {
                write_len_prefixed_str(out, node.as_str());
            }
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.report_digest_blake3, &mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

struct CanonicalMod<'a> {
    manifest: &'a ModManifest,
    priority: i32,
    order_constraints: BTreeSet<ModLoadOrderConstraint>,
    conflicts: BTreeSet<ModId>,
}

#[must_use]
pub fn resolve_mod_manifests(
    manifests: &[ModManifest],
    options: &ModResolveOptions,
) -> ModResolveReport {
    let inputs: Vec<ModResolveInput> = manifests
        .iter()
        .cloned()
        .map(ModResolveInput::from_manifest)
        .collect();
    resolve_mod_plan(&inputs, options)
}

#[must_use]
pub fn resolve_mod_plan(
    inputs: &[ModResolveInput],
    options: &ModResolveOptions,
) -> ModResolveReport {
    let mut diagnostics: Vec<ModResolveDiagnostic> = Vec::new();

    if inputs.len() > options.max_active_mods {
        diagnostics.push(ModResolveDiagnostic::new(
            ModResolveSeverity::Error,
            ModResolveDiagnosticCode::MaxActiveModsExceeded,
            None,
            None,
            format!(
                "requested {} active mods exceeds hard limit of {}",
                inputs.len(),
                options.max_active_mods
            ),
        ));
    }

    let mut grouped: BTreeMap<ModId, Vec<&ModResolveInput>> = BTreeMap::new();
    for input in inputs {
        grouped
            .entry(input.manifest.id.clone())
            .or_default()
            .push(input);
    }

    let mut mods: BTreeMap<ModId, CanonicalMod<'_>> = BTreeMap::new();
    for (id, mut group) in grouped {
        if group.len() > 1 {
            diagnostics.push(ModResolveDiagnostic::new(
                ModResolveSeverity::Error,
                ModResolveDiagnosticCode::DuplicateModId,
                Some(id.clone()),
                None,
                format!("duplicate mod id `{id}` appeared {} times", group.len()),
            ));
        }
        group.sort_by(|lhs, rhs| {
            lhs.priority
                .cmp(&rhs.priority)
                .then_with(|| lhs.manifest.version.cmp(&rhs.manifest.version))
                .then_with(|| lhs.manifest.name.cmp(&rhs.manifest.name))
        });
        let chosen = group[0];
        let mut conflicts = chosen.manifest.conflicts.clone();
        conflicts.extend(chosen.conflicts_with.iter().cloned());
        let order_constraints: BTreeSet<ModLoadOrderConstraint> =
            chosen.order_constraints.iter().cloned().collect();
        mods.insert(
            id,
            CanonicalMod {
                manifest: &chosen.manifest,
                priority: chosen.priority,
                order_constraints,
                conflicts,
            },
        );
    }

    for (id, entry) in &mods {
        validate_entry_compat(id, entry.manifest, options, &mut diagnostics);
    }

    let mut conflict_declarers: BTreeMap<(ModId, ModId), BTreeSet<ModId>> = BTreeMap::new();
    for (id, entry) in &mods {
        for target in &entry.conflicts {
            if target == id {
                diagnostics.push(ModResolveDiagnostic::new(
                    ModResolveSeverity::Error,
                    ModResolveDiagnosticCode::SelfConstraint,
                    Some(id.clone()),
                    Some(id.clone()),
                    format!("mod `{id}` must not declare a conflict with itself"),
                ));
                continue;
            }
            if mods.contains_key(target) {
                let pair = if id <= target {
                    (id.clone(), target.clone())
                } else {
                    (target.clone(), id.clone())
                };
                conflict_declarers
                    .entry(pair)
                    .or_default()
                    .insert(id.clone());
            }
        }
    }
    for ((left, right), declarers) in conflict_declarers {
        let declarer_list: Vec<&str> = declarers.iter().map(ModId::as_str).collect();
        diagnostics.push(ModResolveDiagnostic::new(
            ModResolveSeverity::Error,
            ModResolveDiagnosticCode::MutualConflict,
            Some(left.clone()),
            Some(right.clone()),
            format!(
                "mods `{left}` and `{right}` are mutually incompatible (declared by: {})",
                declarer_list.join(", ")
            ),
        ));
    }

    let mut hard_edges: BTreeSet<(ModId, ModId)> = BTreeSet::new();
    let mut soft_edges: BTreeSet<(ModId, ModId)> = BTreeSet::new();
    let mut active_deps: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
    for id in mods.keys() {
        active_deps.insert(id.clone(), BTreeSet::new());
    }

    for (id, entry) in &mods {
        for (dep_id, dep) in &entry.manifest.dependencies {
            if dep_id == id {
                diagnostics.push(ModResolveDiagnostic::new(
                    ModResolveSeverity::Error,
                    ModResolveDiagnosticCode::SelfConstraint,
                    Some(id.clone()),
                    Some(dep_id.clone()),
                    format!("mod `{id}` must not depend on itself"),
                ));
                continue;
            }

            let parsed_req = match ModVersionReq::parse(&dep.version_req) {
                Ok(req) => Some(req),
                Err(err) => {
                    diagnostics.push(ModResolveDiagnostic::new(
                        ModResolveSeverity::Error,
                        ModResolveDiagnosticCode::InvalidDependencyVersionReq,
                        Some(id.clone()),
                        Some(dep_id.clone()),
                        format!(
                            "dependency `{dep_id}` on mod `{id}` has invalid version_req `{}`: {err}",
                            dep.version_req
                        ),
                    ));
                    None
                }
            };

            let Some(target) = mods.get(dep_id) else {
                if !dep.optional {
                    diagnostics.push(ModResolveDiagnostic::new(
                        ModResolveSeverity::Error,
                        ModResolveDiagnosticCode::MissingDependency,
                        Some(id.clone()),
                        Some(dep_id.clone()),
                        format!("mod `{id}` requires missing dependency `{dep_id}`"),
                    ));
                }
                continue;
            };

            if let Some(req) = parsed_req
                && !req.matches(&target.manifest.version)
            {
                diagnostics.push(ModResolveDiagnostic::new(
                    ModResolveSeverity::Error,
                    ModResolveDiagnosticCode::DependencyVersionMismatch,
                    Some(id.clone()),
                    Some(dep_id.clone()),
                    format!(
                        "mod `{id}` requires `{dep_id}` matching `{}`, found `{}`",
                        dep.version_req, target.manifest.version
                    ),
                ));
            }

            if let Some(deps_set) = active_deps.get_mut(id) {
                deps_set.insert(dep_id.clone());
            }

            let edge = directed_edge(id, dep_id, dep.order);
            hard_edges.insert(edge);
        }

        for constraint in &entry.order_constraints {
            if &constraint.target == id {
                diagnostics.push(ModResolveDiagnostic::new(
                    ModResolveSeverity::Error,
                    ModResolveDiagnosticCode::SelfConstraint,
                    Some(id.clone()),
                    Some(constraint.target.clone()),
                    format!("mod `{id}` must not declare an ordering constraint on itself"),
                ));
                continue;
            }
            if !mods.contains_key(&constraint.target) {
                if constraint.strength == ModConstraintStrength::Hard {
                    diagnostics.push(ModResolveDiagnostic::new(
                        ModResolveSeverity::Error,
                        ModResolveDiagnosticCode::MissingHardOrderTarget,
                        Some(id.clone()),
                        Some(constraint.target.clone()),
                        format!(
                            "mod `{id}` has hard ordering constraint referencing missing mod `{}`",
                            constraint.target
                        ),
                    ));
                }
                continue;
            }

            let edge = directed_edge(id, &constraint.target, constraint.order);
            match constraint.strength {
                ModConstraintStrength::Hard => {
                    hard_edges.insert(edge);
                }
                ModConstraintStrength::Soft => {
                    soft_edges.insert(edge);
                }
            }
        }
    }

    soft_edges.retain(|edge| !hard_edges.contains(edge));

    let mut adj: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
    for id in mods.keys() {
        adj.insert(id.clone(), BTreeSet::new());
    }
    for (from, to) in &hard_edges {
        if let Some(neighbors) = adj.get_mut(from) {
            neighbors.insert(to.clone());
        }
    }

    let cycles = extract_canonical_cycles(&adj);
    for cycle in &cycles {
        let formatted: Vec<&str> = cycle.iter().map(ModId::as_str).collect();
        diagnostics.push(ModResolveDiagnostic::cycle(
            cycle.clone(),
            format!("dependency cycle detected: {}", formatted.join(" -> ")),
        ));
    }

    let mut applied_soft_edges = 0usize;
    let mut dropped_soft_edges = 0usize;
    if cycles.is_empty() {
        for (from, to) in &soft_edges {
            if can_reach(&adj, to, from) {
                dropped_soft_edges += 1;
                diagnostics.push(ModResolveDiagnostic::new(
                    ModResolveSeverity::Warning,
                    ModResolveDiagnosticCode::SoftOrderConstraintDropped,
                    Some(from.clone()),
                    Some(to.clone()),
                    format!(
                        "dropped soft ordering constraint `{from} -> {to}` because it would introduce a cycle"
                    ),
                ));
            } else {
                if let Some(neighbors) = adj.get_mut(from) {
                    neighbors.insert(to.clone());
                }
                applied_soft_edges += 1;
            }
        }
    }

    diagnostics.sort();
    diagnostics.dedup();

    let has_errors = diagnostics
        .iter()
        .any(|diag| diag.severity == ModResolveSeverity::Error);

    let plan = if has_errors {
        None
    } else {
        let ordered_ids = kahn_toposort(&mods, &adj);
        let mut predecessors: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
        for id in mods.keys() {
            predecessors.insert(id.clone(), BTreeSet::new());
        }
        for (from, neighbors) in &adj {
            for to in neighbors {
                if let Some(preds) = predecessors.get_mut(to) {
                    preds.insert(from.clone());
                }
            }
        }

        let mut entries = Vec::with_capacity(ordered_ids.len());
        for (index, id) in ordered_ids.into_iter().enumerate() {
            let entry = &mods[&id];
            let depends_on = active_deps
                .get(&id)
                .map(|set| set.iter().cloned().collect())
                .unwrap_or_default();
            let ordered_after = predecessors
                .get(&id)
                .map(|set| set.iter().cloned().collect())
                .unwrap_or_default();
            entries.push(ModLoadPlanEntry {
                index,
                id,
                version: entry.manifest.version.clone(),
                priority: entry.priority,
                depends_on,
                ordered_after,
            });
        }

        let mut plan = ModLoadPlan {
            schema_version: MOD_RESOLVE_PLAN_SCHEMA_VERSION,
            entries,
            applied_hard_edges: hard_edges.len(),
            applied_soft_edges,
            dropped_soft_edges,
            plan_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(256);
        plan.plan_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
        Some(plan)
    };

    let mut report = ModResolveReport {
        schema_version: MOD_RESOLVE_PLAN_SCHEMA_VERSION,
        plan,
        diagnostics,
        cycles,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn validate_entry_compat(
    id: &ModId,
    manifest: &ModManifest,
    options: &ModResolveOptions,
    diagnostics: &mut Vec<ModResolveDiagnostic>,
) {
    if manifest.schema_version != MOD_MANIFEST_SCHEMA_VERSION {
        diagnostics.push(ModResolveDiagnostic::new(
            ModResolveSeverity::Error,
            ModResolveDiagnosticCode::InvalidManifest,
            Some(id.clone()),
            None,
            format!(
                "mod `{id}` declares unsupported schema_version {} (expected {MOD_MANIFEST_SCHEMA_VERSION})",
                manifest.schema_version
            ),
        ));
    }

    if !manifest.id.is_valid() {
        diagnostics.push(ModResolveDiagnostic::new(
            ModResolveSeverity::Error,
            ModResolveDiagnosticCode::InvalidManifest,
            Some(id.clone()),
            None,
            format!("mod id `{id}` violates `[a-z0-9][a-z0-9._-]{{1,63}}`"),
        ));
    }

    if manifest.name.trim().is_empty() {
        diagnostics.push(ModResolveDiagnostic::new(
            ModResolveSeverity::Error,
            ModResolveDiagnosticCode::InvalidManifest,
            Some(id.clone()),
            None,
            format!("mod `{id}` name must not be empty"),
        ));
    }

    match ModVersionReq::parse(&manifest.engine_compat) {
        Ok(req) => {
            if let Some(engine_version) = &options.engine_version
                && !req.matches(engine_version)
            {
                diagnostics.push(ModResolveDiagnostic::new(
                    ModResolveSeverity::Error,
                    ModResolveDiagnosticCode::EngineVersionIncompatible,
                    Some(id.clone()),
                    None,
                    format!(
                        "mod `{id}` requires engine `{}` but active engine is `{engine_version}`",
                        manifest.engine_compat
                    ),
                ));
            }
        }
        Err(err) => {
            diagnostics.push(ModResolveDiagnostic::new(
                ModResolveSeverity::Error,
                ModResolveDiagnosticCode::InvalidEngineCompat,
                Some(id.clone()),
                None,
                format!(
                    "mod `{id}` has invalid engine_compat `{}`: {err}",
                    manifest.engine_compat
                ),
            ));
        }
    }

    if let Some(game_compat) = &manifest.game_compat {
        if game_compat.game_id.trim().is_empty() {
            diagnostics.push(ModResolveDiagnostic::new(
                ModResolveSeverity::Error,
                ModResolveDiagnosticCode::InvalidGameCompat,
                Some(id.clone()),
                None,
                format!("mod `{id}` game_compat.game_id must not be empty"),
            ));
        } else if let Some(expected_game_id) = &options.game_id
            && expected_game_id != &game_compat.game_id
        {
            diagnostics.push(ModResolveDiagnostic::new(
                ModResolveSeverity::Error,
                ModResolveDiagnosticCode::GameIncompatible,
                Some(id.clone()),
                None,
                format!(
                    "mod `{id}` targets game `{}` but active game is `{expected_game_id}`",
                    game_compat.game_id
                ),
            ));
        }

        match ModVersionReq::parse(&game_compat.version_req) {
            Ok(req) => {
                if let Some(game_version) = &options.game_version
                    && !req.matches(game_version)
                {
                    diagnostics.push(ModResolveDiagnostic::new(
                        ModResolveSeverity::Error,
                        ModResolveDiagnosticCode::GameIncompatible,
                        Some(id.clone()),
                        None,
                        format!(
                            "mod `{id}` requires game version `{}` but active game version is `{game_version}`",
                            game_compat.version_req
                        ),
                    ));
                }
            }
            Err(err) => {
                diagnostics.push(ModResolveDiagnostic::new(
                    ModResolveSeverity::Error,
                    ModResolveDiagnosticCode::InvalidGameCompat,
                    Some(id.clone()),
                    None,
                    format!(
                        "mod `{id}` has invalid game_compat.version_req `{}`: {err}",
                        game_compat.version_req
                    ),
                ));
            }
        }
    }
}

fn directed_edge(owner: &ModId, target: &ModId, order: ModLoadOrder) -> (ModId, ModId) {
    match order {
        ModLoadOrder::LoadAfter => (target.clone(), owner.clone()),
        ModLoadOrder::LoadBefore => (owner.clone(), target.clone()),
    }
}

fn can_reach(adj: &BTreeMap<ModId, BTreeSet<ModId>>, start: &ModId, goal: &ModId) -> bool {
    if start == goal {
        return true;
    }
    let mut visited: BTreeSet<&ModId> = BTreeSet::new();
    let mut queue: VecDeque<&ModId> = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);

    while let Some(node) = queue.pop_front() {
        if let Some(neighbors) = adj.get(node) {
            for next in neighbors {
                if next == goal {
                    return true;
                }
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }
    false
}

fn kahn_toposort(
    mods: &BTreeMap<ModId, CanonicalMod<'_>>,
    adj: &BTreeMap<ModId, BTreeSet<ModId>>,
) -> Vec<ModId> {
    let mut in_degree: BTreeMap<ModId, usize> = BTreeMap::new();
    for id in mods.keys() {
        in_degree.insert(id.clone(), 0);
    }
    for neighbors in adj.values() {
        for to in neighbors {
            if let Some(deg) = in_degree.get_mut(to) {
                *deg += 1;
            }
        }
    }

    let mut ready: BTreeSet<(i32, ModId)> = BTreeSet::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            let priority = mods[id].priority;
            ready.insert((priority, id.clone()));
        }
    }

    let mut ordered = Vec::with_capacity(mods.len());
    while let Some((_, next_id)) = ready.pop_first() {
        ordered.push(next_id.clone());
        if let Some(neighbors) = adj.get(&next_id) {
            for neighbor in neighbors {
                if let Some(deg) = in_degree.get_mut(neighbor) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        let priority = mods[neighbor].priority;
                        ready.insert((priority, neighbor.clone()));
                    }
                }
            }
        }
    }
    ordered
}

fn extract_canonical_cycles(adj: &BTreeMap<ModId, BTreeSet<ModId>>) -> Vec<Vec<ModId>> {
    struct TarjanState<'a> {
        adj: &'a BTreeMap<ModId, BTreeSet<ModId>>,
        next_index: usize,
        indices: BTreeMap<ModId, usize>,
        lowlink: BTreeMap<ModId, usize>,
        on_stack: BTreeSet<ModId>,
        stack: Vec<ModId>,
        sccs: Vec<BTreeSet<ModId>>,
    }

    fn strongconnect(node: &ModId, state: &mut TarjanState<'_>) {
        let current_index = state.next_index;
        state.next_index += 1;
        state.indices.insert(node.clone(), current_index);
        state.lowlink.insert(node.clone(), current_index);
        state.stack.push(node.clone());
        state.on_stack.insert(node.clone());

        if let Some(neighbors) = state.adj.get(node) {
            for next in neighbors {
                if !state.indices.contains_key(next) {
                    strongconnect(next, state);
                    let next_low = state.lowlink[next];
                    if let Some(low) = state.lowlink.get_mut(node) {
                        *low = (*low).min(next_low);
                    }
                } else if state.on_stack.contains(next) {
                    let next_idx = state.indices[next];
                    if let Some(low) = state.lowlink.get_mut(node) {
                        *low = (*low).min(next_idx);
                    }
                }
            }
        }

        if state.lowlink[node] == state.indices[node] {
            let mut component = BTreeSet::new();
            while let Some(member) = state.stack.pop() {
                state.on_stack.remove(&member);
                let done = &member == node;
                component.insert(member);
                if done {
                    break;
                }
            }
            state.sccs.push(component);
        }
    }

    let mut state = TarjanState {
        adj,
        next_index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        on_stack: BTreeSet::new(),
        stack: Vec::new(),
        sccs: Vec::new(),
    };

    for node in adj.keys() {
        if !state.indices.contains_key(node) {
            strongconnect(node, &mut state);
        }
    }

    let mut cycles: Vec<Vec<ModId>> = Vec::new();
    for scc in state.sccs {
        if scc.len() == 1 {
            if let Some(only) = scc.first()
                && adj.get(only).is_some_and(|edges| edges.contains(only))
            {
                cycles.push(vec![only.clone(), only.clone()]);
            }
            continue;
        }
        if let Some(cycle) = shortest_canonical_cycle_in_scc(adj, &scc) {
            cycles.push(cycle);
        }
    }

    cycles.sort();
    cycles.dedup();
    cycles
}

fn shortest_canonical_cycle_in_scc(
    adj: &BTreeMap<ModId, BTreeSet<ModId>>,
    scc: &BTreeSet<ModId>,
) -> Option<Vec<ModId>> {
    let start = scc.first()?;
    let mut parent: BTreeMap<&ModId, &ModId> = BTreeMap::new();
    let mut queue: VecDeque<&ModId> = VecDeque::new();

    if let Some(neighbors) = adj.get(start) {
        for next in neighbors {
            if !scc.contains(next) {
                continue;
            }
            if next == start {
                return Some(vec![start.clone(), start.clone()]);
            }
            if !parent.contains_key(next) {
                parent.insert(next, start);
                queue.push_back(next);
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(neighbors) = adj.get(curr) {
            for next in neighbors {
                if !scc.contains(next) {
                    continue;
                }
                if next == start {
                    let mut path = vec![start.clone()];
                    let mut trace = curr;
                    let mut reversed = Vec::new();
                    while trace != start {
                        reversed.push(trace.clone());
                        trace = parent[trace];
                    }
                    reversed.reverse();
                    path.extend(reversed);
                    path.push(start.clone());
                    return Some(canonicalize_cycle_path(path));
                }
                if !parent.contains_key(next) {
                    parent.insert(next, curr);
                    queue.push_back(next);
                }
            }
        }
    }
    None
}

fn canonicalize_cycle_path(mut cycle: Vec<ModId>) -> Vec<ModId> {
    if cycle.len() <= 2 {
        return cycle;
    }
    if cycle.first() == cycle.last() {
        cycle.pop();
    }
    let min_pos = cycle
        .iter()
        .enumerate()
        .min_by(|(_, lhs), (_, rhs)| lhs.cmp(rhs))
        .map_or(0, |(idx, _)| idx);
    cycle.rotate_left(min_pos);
    if let Some(first) = cycle.first().cloned() {
        cycle.push(first);
    }
    cycle
}

fn encode_plan_body(out: &mut Vec<u8>, plan: &ModLoadPlan) {
    out.extend_from_slice(&plan.schema_version.to_le_bytes());
    out.extend_from_slice(&(plan.applied_hard_edges as u64).to_le_bytes());
    out.extend_from_slice(&(plan.applied_soft_edges as u64).to_le_bytes());
    out.extend_from_slice(&(plan.dropped_soft_edges as u64).to_le_bytes());
    out.extend_from_slice(&(plan.entries.len() as u64).to_le_bytes());
    for entry in &plan.entries {
        out.extend_from_slice(&(entry.index as u64).to_le_bytes());
        write_len_prefixed_str(out, entry.id.as_str());
        encode_semver(out, &entry.version);
        out.extend_from_slice(&entry.priority.to_le_bytes());
        out.extend_from_slice(&(entry.depends_on.len() as u64).to_le_bytes());
        for dep in &entry.depends_on {
            write_len_prefixed_str(out, dep.as_str());
        }
        out.extend_from_slice(&(entry.ordered_after.len() as u64).to_le_bytes());
        for pred in &entry.ordered_after {
            write_len_prefixed_str(out, pred.as_str());
        }
    }
}

fn encode_semver(out: &mut Vec<u8>, ver: &ModSemVer) {
    out.extend_from_slice(&ver.major.to_le_bytes());
    out.extend_from_slice(&ver.minor.to_le_bytes());
    out.extend_from_slice(&ver.patch.to_le_bytes());
    encode_opt_str(out, ver.pre.as_deref());
}

fn encode_opt_mod_id(out: &mut Vec<u8>, value: Option<&ModId>) {
    encode_opt_str(out, value.map(ModId::as_str));
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push(1);
            write_len_prefixed_str(out, text);
        }
        None => out.push(0),
    }
}

fn write_len_prefixed_str(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn decode_lower_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = input.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-char lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_lower_hex_nibble(chunk[0])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2))?;
        let lo = decode_lower_hex_nibble(chunk[1])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2 + 1))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

struct JsonWriter<'a> {
    buf: &'a mut String,
    pretty: bool,
    depth: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(buf: &'a mut String, pretty: bool) -> Self {
        Self {
            buf,
            pretty,
            depth: 0,
        }
    }

    fn finish_lf(self) {
        self.buf.push('\n');
    }

    fn push_newline_indent(&mut self) {
        if self.pretty {
            self.buf.push('\n');
            for _ in 0..self.depth {
                self.buf.push_str("  ");
            }
        }
    }

    fn begin_object(&mut self) {
        self.buf.push('{');
        self.depth += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push('}');
    }

    fn begin_array(&mut self) {
        self.buf.push('[');
        self.depth += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push(']');
    }

    fn field(&mut self, key: &str, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
        self.write_str(key);
        self.buf.push(':');
        if self.pretty {
            self.buf.push(' ');
        }
    }

    fn write_str(&mut self, text: &str) {
        self.buf.push('"');
        for ch in text.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\u{08}' => self.buf.push_str("\\b"),
                '\u{0C}' => self.buf.push_str("\\f"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => self.write_str(text),
            None => self.buf.push_str("null"),
        }
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i32(&mut self, value: i32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        let mut hex = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut hex);
        self.write_str(&hex);
    }

    fn write_mod_id_array(&mut self, ids: &[ModId]) {
        self.begin_array();
        for (idx, id) in ids.iter().enumerate() {
            if idx > 0 {
                self.buf.push(',');
            }
            self.push_newline_indent();
            self.write_str(id.as_str());
        }
        self.end_array(ids.is_empty());
    }
}

fn write_plan_json(writer: &mut JsonWriter<'_>, plan: &ModLoadPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(plan.schema_version));
    writer.field("plan_digest_blake3", false);
    writer.write_hex32(&plan.plan_digest_blake3);
    writer.field("applied_hard_edges", false);
    writer.write_usize(plan.applied_hard_edges);
    writer.field("applied_soft_edges", false);
    writer.write_usize(plan.applied_soft_edges);
    writer.field("dropped_soft_edges", false);
    writer.write_usize(plan.dropped_soft_edges);

    writer.field("entries", false);
    writer.begin_array();
    for (idx, entry) in plan.entries.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.begin_object();
        writer.field("index", true);
        writer.write_usize(entry.index);
        writer.field("id", false);
        writer.write_str(entry.id.as_str());
        writer.field("version", false);
        let ver_text = entry.version.to_string();
        writer.write_str(&ver_text);
        writer.field("priority", false);
        writer.write_i32(entry.priority);
        writer.field("depends_on", false);
        writer.write_mod_id_array(&entry.depends_on);
        writer.field("ordered_after", false);
        writer.write_mod_id_array(&entry.ordered_after);
        writer.end_object(false);
    }
    writer.end_array(plan.entries.is_empty());
    writer.end_object(false);
}

fn write_diagnostic_json(writer: &mut JsonWriter<'_>, diag: &ModResolveDiagnostic) {
    writer.begin_object();
    writer.field("severity", true);
    writer.write_str(diag.severity.as_str());
    writer.field("code", false);
    writer.write_str(diag.code.as_str());
    writer.field("mod_id", false);
    writer.write_opt_str(diag.mod_id.as_ref().map(ModId::as_str));
    writer.field("related_mod_id", false);
    writer.write_opt_str(diag.related_mod_id.as_ref().map(ModId::as_str));
    writer.field("cycle_path", false);
    writer.write_mod_id_array(&diag.cycle_path);
    writer.field("message", false);
    writer.write_str(&diag.message);
    writer.end_object(false);
}

fn write_report_json(writer: &mut JsonWriter<'_>, report: &ModResolveReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(report.schema_version));
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.field("error_count", false);
    writer.write_usize(report.error_count());
    writer.field("warning_count", false);
    writer.write_usize(report.warning_count());

    writer.field("plan", false);
    match &report.plan {
        Some(plan) => write_plan_json(writer, plan),
        None => writer.write_opt_str(None),
    }

    writer.field("cycles", false);
    writer.begin_array();
    for (idx, cycle) in report.cycles.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.write_mod_id_array(cycle);
    }
    writer.end_array(report.cycles.is_empty());

    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_diagnostic_json(writer, diag);
    }
    writer.end_array(report.diagnostics.is_empty());
    writer.end_object(false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_manifest::{
        ModCapability, ModDependency, ModIntegrityAlgorithm, ModIntegrityManifest,
    };

    fn make_manifest(id: &str, version: ModSemVer) -> ModManifest {
        let mut capabilities = BTreeSet::new();
        capabilities.insert(ModCapability::AssetsOverlay);
        ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(id).expect("valid mod id"),
            name: format!("Mod {id}"),
            version,
            engine_compat: String::from(">=0.1.0, <0.2.0"),
            game_compat: None,
            dependencies: BTreeMap::new(),
            conflicts: BTreeSet::new(),
            capabilities,
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files: BTreeMap::new(),
                bundle_sha256: None,
            },
        }
    }

    fn default_opts() -> ModResolveOptions {
        ModResolveOptions {
            engine_version: Some(ModSemVer::new(0, 1, 5)),
            game_id: None,
            game_version: None,
            max_active_mods: MAX_ACTIVE_MODS,
        }
    }

    #[test]
    fn empty_input_produces_canonical_empty_plan() {
        let report = resolve_mod_plan(&[], &default_opts());
        assert!(report.is_ok());
        assert!(report.diagnostics.is_empty());
        assert!(report.cycles.is_empty());
        let plan = report.plan.as_ref().expect("empty plan");
        assert!(plan.is_empty());
        assert_eq!(
            plan.plan_digest_blake3,
            ModLoadPlan::empty().plan_digest_blake3
        );
        let json = report.to_deterministic_json(false);
        assert!(json.ends_with('\n'));
        assert!(!json.contains("\r\n"));
    }

    #[test]
    fn priority_and_lexicographic_tie_breaking_is_permutation_invariant() {
        let a = ModResolveInput::from_manifest(make_manifest("mod.alpha", ModSemVer::new(1, 0, 0)))
            .with_priority(10);
        let b = ModResolveInput::from_manifest(make_manifest("mod.beta", ModSemVer::new(1, 0, 0)))
            .with_priority(5);
        let c = ModResolveInput::from_manifest(make_manifest("mod.gamma", ModSemVer::new(1, 0, 0)))
            .with_priority(5);

        let r1 = resolve_mod_plan(&[a.clone(), b.clone(), c.clone()], &default_opts());
        let r2 = resolve_mod_plan(&[c, a, b], &default_opts());
        assert!(r1.is_ok());
        assert_eq!(r1.report_digest_blake3, r2.report_digest_blake3);
        assert_eq!(
            r1.to_deterministic_json(true),
            r2.to_deterministic_json(true)
        );
        let ids: Vec<String> = r1
            .load_order()
            .into_iter()
            .map(|id| id.to_string())
            .collect();
        assert_eq!(ids, vec!["mod.beta", "mod.gamma", "mod.alpha"]);
    }

    #[test]
    fn bidirectional_conflict_detected_once_regardless_of_declarer() {
        let a = ModResolveInput::from_manifest(make_manifest("mod.alpha", ModSemVer::new(1, 0, 0)))
            .with_conflict(ModId::parse("mod.beta").expect("id"));
        let b = ModResolveInput::from_manifest(make_manifest("mod.beta", ModSemVer::new(1, 0, 0)));

        let r1 = resolve_mod_plan(&[a.clone(), b.clone()], &default_opts());
        let r2 = resolve_mod_plan(&[b, a], &default_opts());
        assert!(!r1.is_ok());
        assert_eq!(r1.report_digest_blake3, r2.report_digest_blake3);
        assert_eq!(r1.diagnostics.len(), 1);
        assert_eq!(
            r1.diagnostics[0].code,
            ModResolveDiagnosticCode::MutualConflict
        );
        assert_eq!(
            r1.diagnostics[0].mod_id.as_ref().map(ModId::as_str),
            Some("mod.alpha")
        );
        assert_eq!(
            r1.diagnostics[0].related_mod_id.as_ref().map(ModId::as_str),
            Some("mod.beta")
        );
    }

    #[test]
    fn canonical_cycle_path_is_rotated_to_minimum_id() {
        let mut a = make_manifest("mod.alpha", ModSemVer::new(1, 0, 0));
        let mut b = make_manifest("mod.beta", ModSemVer::new(1, 0, 0));
        let mut c = make_manifest("mod.gamma", ModSemVer::new(1, 0, 0));
        a.dependencies.insert(
            ModId::parse("mod.gamma").expect("id"),
            ModDependency {
                version_req: String::from("^1.0.0"),
                optional: false,
                order: ModLoadOrder::LoadAfter,
            },
        );
        b.dependencies.insert(
            ModId::parse("mod.alpha").expect("id"),
            ModDependency {
                version_req: String::from("^1.0.0"),
                optional: false,
                order: ModLoadOrder::LoadAfter,
            },
        );
        c.dependencies.insert(
            ModId::parse("mod.beta").expect("id"),
            ModDependency {
                version_req: String::from("^1.0.0"),
                optional: false,
                order: ModLoadOrder::LoadAfter,
            },
        );

        let r1 = resolve_mod_manifests(&[c.clone(), b.clone(), a.clone()], &default_opts());
        let r2 = resolve_mod_manifests(&[a, b, c], &default_opts());
        assert!(!r1.is_ok());
        assert_eq!(r1.report_digest_blake3, r2.report_digest_blake3);
        assert_eq!(r1.cycles.len(), 1);
        let cycle_strs: Vec<&str> = r1.cycles[0].iter().map(ModId::as_str).collect();
        assert_eq!(
            cycle_strs,
            vec!["mod.alpha", "mod.beta", "mod.gamma", "mod.alpha"]
        );
    }

    #[test]
    fn soft_constraint_dropped_with_warning_when_conflicting_with_hard_edge() {
        let a = ModResolveInput::from_manifest(make_manifest("mod.alpha", ModSemVer::new(1, 0, 0)))
            .with_order_constraint(ModLoadOrderConstraint::hard_before(
                ModId::parse("mod.beta").expect("id"),
            ))
            .with_order_constraint(ModLoadOrderConstraint::soft_after(
                ModId::parse("mod.beta").expect("id"),
            ));
        let b = ModResolveInput::from_manifest(make_manifest("mod.beta", ModSemVer::new(1, 0, 0)));

        let report = resolve_mod_plan(&[b, a], &default_opts());
        assert!(report.is_ok());
        assert_eq!(report.error_count(), 0);
        assert_eq!(report.warning_count(), 1);
        assert_eq!(
            report.diagnostics[0].code,
            ModResolveDiagnosticCode::SoftOrderConstraintDropped
        );
        let plan = report.plan.as_ref().expect("valid plan");
        assert_eq!(plan.applied_hard_edges, 1);
        assert_eq!(plan.applied_soft_edges, 0);
        assert_eq!(plan.dropped_soft_edges, 1);
        let ids: Vec<String> = plan
            .mod_ids()
            .into_iter()
            .map(|id| id.to_string())
            .collect();
        assert_eq!(ids, vec!["mod.alpha", "mod.beta"]);
    }
}
