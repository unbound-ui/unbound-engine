use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const SCENARIO_DETERMINISM_HARNESS_DOMAIN: &str =
    "unbound.engine.scenario_determinism_harness.v1";
pub const SCENARIO_DETERMINISM_HARNESS_PARTICIPANT_NAME: &str = "scenario_determinism_harness";
pub const SCENARIO_DETERMINISM_HARNESS_SCHEMA_VERSION: u32 = 1;

const TICK_DIGEST_COMBINED_DOMAIN: &str =
    "unbound.engine.scenario_determinism_harness.tick_digest.v1";

pub trait DeterminismProbe {
    fn domain_name(&self) -> &str;

    fn step_tick(&mut self, tick: u64, seed: u64);

    fn state_hash(&self) -> [u8; 32];

    fn reset_pie(&mut self);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioConfig {
    pub scenario_name: String,
    pub seed: u64,
    pub total_ticks: u64,
    pub checkpoint_interval: u64,
    pub pie_cycle_count: u32,
}

impl ScenarioConfig {
    #[must_use]
    pub fn new(
        scenario_name: impl Into<String>,
        seed: u64,
        total_ticks: u64,
        checkpoint_interval: u64,
        pie_cycle_count: u32,
    ) -> Self {
        Self {
            scenario_name: scenario_name.into(),
            seed,
            total_ticks,
            checkpoint_interval,
            pie_cycle_count,
        }
    }

    #[must_use]
    pub const fn effective_checkpoint_interval(&self) -> u64 {
        if self.checkpoint_interval == 0 {
            1
        } else {
            self.checkpoint_interval
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickDigest {
    pub tick: u64,
    pub combined_hash: [u8; 32],
    pub domain_hashes: BTreeMap<String, [u8; 32]>,
}

impl TickDigest {
    #[must_use]
    pub fn compute_combined_hash(
        tick: u64,
        domain_hashes: &BTreeMap<String, [u8; 32]>,
    ) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(TICK_DIGEST_COMBINED_DOMAIN);
        hasher.write_u64(tick);
        hasher.write_u64(domain_hashes.len() as u64);
        for (domain, hash) in domain_hashes {
            hasher.write_str(domain);
            hasher.write_bytes(hash);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn from_domain_hashes(tick: u64, domain_hashes: BTreeMap<String, [u8; 32]>) -> Self {
        let combined_hash = Self::compute_combined_hash(tick, &domain_hashes);
        Self {
            tick,
            combined_hash,
            domain_hashes,
        }
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        write_tick_digest_json(&mut out, self);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceReport {
    pub first_divergent_tick: u64,
    pub divergent_domains: Vec<String>,
    pub expected_hash: [u8; 32],
    pub actual_hash: [u8; 32],
    pub pie_residue_detected: bool,
}

impl DivergenceReport {
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        write_divergence_report_json(&mut out, self);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessVerdict {
    Passed {
        final_digest: TickDigest,
        cycles_verified: u32,
    },
    Failed(DivergenceReport),
}

impl HarnessVerdict {
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self, Self::Passed { .. })
    }

    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }

    #[must_use]
    pub const fn divergence(&self) -> Option<&DivergenceReport> {
        match self {
            Self::Failed(report) => Some(report),
            Self::Passed { .. } => None,
        }
    }

    #[must_use]
    pub const fn final_digest(&self) -> Option<&TickDigest> {
        match self {
            Self::Passed { final_digest, .. } => Some(final_digest),
            Self::Failed(_) => None,
        }
    }

    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        write_verdict_json(&mut out, self);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessError {
    DuplicateDomain { domain_name: String },
    EmptyDomainName,
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateDomain { domain_name } => {
                write!(f, "duplicate determinism probe domain: {domain_name}")
            }
            Self::EmptyDomainName => f.write_str("determinism probe domain_name must not be empty"),
        }
    }
}

impl std::error::Error for HarnessError {}

#[derive(Debug, Clone)]
struct HarnessPieSnapshot {
    current_cycle: u32,
    last_checkpoint: Option<TickDigest>,
    baseline_digests: Vec<TickDigest>,
    last_verdict: Option<HarnessVerdict>,
}

#[derive(Default)]
pub struct ScenarioDeterminismHarness {
    probes: BTreeMap<String, Box<dyn DeterminismProbe>>,
    current_cycle: u32,
    last_checkpoint: Option<TickDigest>,
    baseline_digests: Vec<TickDigest>,
    last_verdict: Option<HarnessVerdict>,
    pie_snapshot: Option<HarnessPieSnapshot>,
}

impl fmt::Debug for ScenarioDeterminismHarness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let domains: Vec<&str> = self.probes.keys().map(String::as_str).collect();
        f.debug_struct("ScenarioDeterminismHarness")
            .field("domains", &domains)
            .field("current_cycle", &self.current_cycle)
            .field("last_checkpoint", &self.last_checkpoint)
            .field("baseline_digests_len", &self.baseline_digests.len())
            .field("last_verdict", &self.last_verdict)
            .finish()
    }
}

impl ScenarioDeterminismHarness {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_probe(&mut self, probe: Box<dyn DeterminismProbe>) -> Result<(), HarnessError> {
        let domain_name = probe.domain_name().to_owned();
        if domain_name.trim().is_empty() {
            return Err(HarnessError::EmptyDomainName);
        }
        if self.probes.contains_key(&domain_name) {
            return Err(HarnessError::DuplicateDomain { domain_name });
        }
        self.probes.insert(domain_name, probe);
        Ok(())
    }

    pub fn register<P: DeterminismProbe + 'static>(
        &mut self,
        probe: P,
    ) -> Result<(), HarnessError> {
        self.register_probe(Box::new(probe))
    }

    #[must_use]
    pub fn probe_count(&self) -> usize {
        self.probes.len()
    }

    #[must_use]
    pub fn domain_names(&self) -> Vec<String> {
        self.probes.keys().cloned().collect()
    }

    #[must_use]
    pub const fn current_cycle(&self) -> u32 {
        self.current_cycle
    }

    #[must_use]
    pub const fn last_checkpoint(&self) -> Option<&TickDigest> {
        self.last_checkpoint.as_ref()
    }

    #[must_use]
    pub fn baseline_digests(&self) -> &[TickDigest] {
        &self.baseline_digests
    }

    #[must_use]
    pub const fn last_verdict(&self) -> Option<&HarnessVerdict> {
        self.last_verdict.as_ref()
    }

    #[must_use]
    pub fn capture_tick_digest(&self, tick: u64) -> TickDigest {
        let mut domain_hashes = BTreeMap::new();
        for (domain, probe) in &self.probes {
            domain_hashes.insert(domain.clone(), probe.state_hash());
        }
        TickDigest::from_domain_hashes(tick, domain_hashes)
    }

    pub fn run_gate(&mut self, config: &ScenarioConfig) -> HarnessVerdict {
        let interval = config.effective_checkpoint_interval();
        self.current_cycle = 0;
        self.last_checkpoint = None;
        self.baseline_digests.clear();
        self.last_verdict = None;

        let initial_digest = self.capture_tick_digest(0);

        if config.total_ticks == 0 {
            self.last_checkpoint = Some(initial_digest.clone());
            self.baseline_digests.push(initial_digest.clone());
        } else {
            for tick in 1..=config.total_ticks {
                for probe in self.probes.values_mut() {
                    probe.step_tick(tick, config.seed);
                }
                if tick % interval == 0 || tick == config.total_ticks {
                    let digest = self.capture_tick_digest(tick);
                    self.last_checkpoint = Some(digest.clone());
                    self.baseline_digests.push(digest);
                }
            }
        }

        let final_digest = self
            .baseline_digests
            .last()
            .cloned()
            .unwrap_or_else(|| initial_digest.clone());

        for cycle in 1..=config.pie_cycle_count {
            self.current_cycle = cycle;
            for probe in self.probes.values_mut() {
                probe.reset_pie();
            }

            let post_reset_digest = self.capture_tick_digest(0);
            if let Some(report) = compare_digests(0, &initial_digest, &post_reset_digest, true) {
                self.last_checkpoint = Some(post_reset_digest);
                let verdict = HarnessVerdict::Failed(report);
                self.last_verdict = Some(verdict.clone());
                return verdict;
            }

            if config.total_ticks == 0 {
                self.last_checkpoint = Some(post_reset_digest);
                continue;
            }

            let mut checkpoint_idx = 0_usize;
            for tick in 1..=config.total_ticks {
                for probe in self.probes.values_mut() {
                    probe.step_tick(tick, config.seed);
                }
                if tick % interval == 0 || tick == config.total_ticks {
                    let actual_digest = self.capture_tick_digest(tick);
                    self.last_checkpoint = Some(actual_digest.clone());
                    if let Some(expected_digest) = self.baseline_digests.get(checkpoint_idx)
                        && let Some(report) =
                            compare_digests(tick, expected_digest, &actual_digest, false)
                    {
                        let verdict = HarnessVerdict::Failed(report);
                        self.last_verdict = Some(verdict.clone());
                        return verdict;
                    }
                    checkpoint_idx += 1;
                }
            }
        }

        let verdict = HarnessVerdict::Passed {
            final_digest,
            cycles_verified: config.pie_cycle_count,
        };
        self.last_verdict = Some(verdict.clone());
        verdict
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SCENARIO_DETERMINISM_HARNESS_DOMAIN);
        hasher.write_u32(SCENARIO_DETERMINISM_HARNESS_SCHEMA_VERSION);
        hasher.write_u64(self.probes.len() as u64);
        for (domain, probe) in &self.probes {
            hasher.write_str(domain);
            hasher.write_bytes(&probe.state_hash());
        }
        hasher.write_u32(self.current_cycle);
        match &self.last_checkpoint {
            Some(digest) => {
                hasher.write_bool(true);
                write_tick_digest_hash(&mut hasher, digest);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u64(self.baseline_digests.len() as u64);
        for digest in &self.baseline_digests {
            write_tick_digest_hash(&mut hasher, digest);
        }
        match &self.last_verdict {
            Some(verdict) => {
                hasher.write_bool(true);
                write_verdict_hash(&mut hasher, verdict);
            }
            None => hasher.write_bool(false),
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn export_summary_json(&self, config: &ScenarioConfig, verdict: &HarnessVerdict) -> String {
        let mut out = String::new();
        out.push('{');
        push_json_key(&mut out, "schema_version", true);
        let _ = write!(out, "{SCENARIO_DETERMINISM_HARNESS_SCHEMA_VERSION}");

        push_json_key(&mut out, "scenario_name", false);
        push_json_str(&mut out, &config.scenario_name);

        push_json_key(&mut out, "seed", false);
        let _ = write!(out, "{}", config.seed);

        push_json_key(&mut out, "total_ticks", false);
        let _ = write!(out, "{}", config.total_ticks);

        push_json_key(&mut out, "checkpoint_interval", false);
        let _ = write!(out, "{}", config.effective_checkpoint_interval());

        push_json_key(&mut out, "pie_cycle_count", false);
        let _ = write!(out, "{}", config.pie_cycle_count);

        push_json_key(&mut out, "domains", false);
        out.push('[');
        for (idx, domain) in self.probes.keys().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, domain);
        }
        out.push(']');

        push_json_key(&mut out, "harness_state_hash", false);
        push_json_str(&mut out, &hash_to_hex(&self.state_hash()));

        push_json_key(&mut out, "verdict", false);
        write_verdict_json(&mut out, verdict);

        out.push('}');
        out
    }
}

impl PieParticipant for ScenarioDeterminismHarness {
    fn participant_name(&self) -> &'static str {
        SCENARIO_DETERMINISM_HARNESS_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(HarnessPieSnapshot {
            current_cycle: self.current_cycle,
            last_checkpoint: self.last_checkpoint.clone(),
            baseline_digests: self.baseline_digests.clone(),
            last_verdict: self.last_verdict.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.current_cycle = 0;
        self.last_checkpoint = None;
        self.baseline_digests.clear();
        self.last_verdict = None;
        for probe in self.probes.values_mut() {
            probe.reset_pie();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_cycle = saved.current_cycle;
            self.last_checkpoint = saved.last_checkpoint;
            self.baseline_digests = saved.baseline_digests;
            self.last_verdict = saved.last_verdict;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn compare_digests(
    tick: u64,
    expected: &TickDigest,
    actual: &TickDigest,
    pie_residue_detected: bool,
) -> Option<DivergenceReport> {
    let mut divergent_domains = Vec::new();
    for (domain, expected_hash) in &expected.domain_hashes {
        if actual.domain_hashes.get(domain) != Some(expected_hash) {
            divergent_domains.push(domain.clone());
        }
    }
    for domain in actual.domain_hashes.keys() {
        if !expected.domain_hashes.contains_key(domain) {
            divergent_domains.push(domain.clone());
        }
    }
    divergent_domains.sort();
    divergent_domains.dedup();

    if divergent_domains.is_empty() && expected.combined_hash == actual.combined_hash {
        return None;
    }

    Some(DivergenceReport {
        first_divergent_tick: tick,
        divergent_domains,
        expected_hash: expected.combined_hash,
        actual_hash: actual.combined_hash,
        pie_residue_detected,
    })
}

fn write_tick_digest_hash(hasher: &mut Blake3Hasher, digest: &TickDigest) {
    hasher.write_u64(digest.tick);
    hasher.write_bytes(&digest.combined_hash);
    hasher.write_u64(digest.domain_hashes.len() as u64);
    for (domain, hash) in &digest.domain_hashes {
        hasher.write_str(domain);
        hasher.write_bytes(hash);
    }
}

fn write_verdict_hash(hasher: &mut Blake3Hasher, verdict: &HarnessVerdict) {
    match verdict {
        HarnessVerdict::Passed {
            final_digest,
            cycles_verified,
        } => {
            hasher.write_u32(1);
            hasher.write_u32(*cycles_verified);
            write_tick_digest_hash(hasher, final_digest);
        }
        HarnessVerdict::Failed(report) => {
            hasher.write_u32(2);
            hasher.write_u64(report.first_divergent_tick);
            hasher.write_u64(report.divergent_domains.len() as u64);
            for domain in &report.divergent_domains {
                hasher.write_str(domain);
            }
            hasher.write_bytes(&report.expected_hash);
            hasher.write_bytes(&report.actual_hash);
            hasher.write_bool(report.pie_residue_detected);
        }
    }
}

fn push_json_key(out: &mut String, key: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_tick_digest_json(out: &mut String, digest: &TickDigest) {
    out.push('{');
    push_json_key(out, "tick", true);
    let _ = write!(out, "{}", digest.tick);
    push_json_key(out, "combined_hash", false);
    push_json_str(out, &hash_to_hex(&digest.combined_hash));
    push_json_key(out, "domain_hashes", false);
    out.push('{');
    for (idx, (domain, hash)) in digest.domain_hashes.iter().enumerate() {
        push_json_key(out, domain, idx == 0);
        push_json_str(out, &hash_to_hex(hash));
    }
    out.push('}');
    out.push('}');
}

fn write_divergence_report_json(out: &mut String, report: &DivergenceReport) {
    out.push('{');
    push_json_key(out, "first_divergent_tick", true);
    let _ = write!(out, "{}", report.first_divergent_tick);
    push_json_key(out, "divergent_domains", false);
    out.push('[');
    for (idx, domain) in report.divergent_domains.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, domain);
    }
    out.push(']');
    push_json_key(out, "expected_hash", false);
    push_json_str(out, &hash_to_hex(&report.expected_hash));
    push_json_key(out, "actual_hash", false);
    push_json_str(out, &hash_to_hex(&report.actual_hash));
    push_json_key(out, "pie_residue_detected", false);
    out.push_str(if report.pie_residue_detected {
        "true"
    } else {
        "false"
    });
    out.push('}');
}

fn write_verdict_json(out: &mut String, verdict: &HarnessVerdict) {
    out.push('{');
    match verdict {
        HarnessVerdict::Passed {
            final_digest,
            cycles_verified,
        } => {
            push_json_key(out, "status", true);
            push_json_str(out, "passed");
            push_json_key(out, "cycles_verified", false);
            let _ = write!(out, "{cycles_verified}");
            push_json_key(out, "final_digest", false);
            write_tick_digest_json(out, final_digest);
        }
        HarnessVerdict::Failed(report) => {
            push_json_key(out, "status", true);
            push_json_str(out, "failed");
            push_json_key(out, "divergence", false);
            write_divergence_report_json(out, report);
        }
    }
    out.push('}');
}
