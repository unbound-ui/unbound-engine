//! Headless deterministic frame pass dependency graph, Kahn topological sorting
//! with lexicographical tie-breaking, cycle detection, and resource conflict validation.
//!
//! 100% pure CPU, headless-testable, strictly uses `BTreeMap`/`BTreeSet` for
//! bit-exact input-order invariance and deterministic diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Logical category of a declared frame resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum FrameResourceKind {
    /// Color render target or offscreen color texture.
    #[default]
    ColorTarget,
    /// Depth or depth-stencil attachment.
    DepthTarget,
    /// Shadow map atlas or cascade array.
    ShadowMap,
    /// Structured GPU storage or uniform buffer.
    Buffer,
    /// Generic transient intermediate resource.
    Transient,
}

/// Declaration of a named resource participating in a [`HeadlessFrameGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameResourceDesc {
    /// Unique non-empty resource name.
    pub name: String,
    /// Resource kind for diagnostics and lifetime inspection.
    pub kind: FrameResourceKind,
    /// Whether the resource is imported with valid initial data prior to frame execution.
    pub imported: bool,
}

impl FrameResourceDesc {
    /// Declares a transient resource produced and consumed within the frame.
    #[must_use]
    pub fn transient(name: impl Into<String>, kind: FrameResourceKind) -> Self {
        Self {
            name: name.into(),
            kind,
            imported: false,
        }
    }

    /// Declares an externally imported resource (e.g., swapchain target or history buffer).
    #[must_use]
    pub fn imported(name: impl Into<String>, kind: FrameResourceKind) -> Self {
        Self {
            name: name.into(),
            kind,
            imported: true,
        }
    }
}

/// Declarative pass node specifying resource reads/writes and explicit pass dependencies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramePassDesc {
    /// Unique non-empty pass name.
    pub name: String,
    /// Declared resource names read by this pass.
    pub reads: BTreeSet<String>,
    /// Declared resource names written by this pass.
    pub writes: BTreeSet<String>,
    /// Names of passes that must execute strictly before this pass.
    pub explicit_deps: BTreeSet<String>,
}

impl FramePassDesc {
    /// Creates a new pass declaration with the given unique name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            reads: BTreeSet::new(),
            writes: BTreeSet::new(),
            explicit_deps: BTreeSet::new(),
        }
    }

    /// Declares that this pass reads the named resource.
    #[must_use]
    pub fn reads(mut self, resource: impl Into<String>) -> Self {
        self.reads.insert(resource.into());
        self
    }

    /// Declares that this pass writes the named resource.
    #[must_use]
    pub fn writes(mut self, resource: impl Into<String>) -> Self {
        self.writes.insert(resource.into());
        self
    }

    /// Declares an explicit ordering edge `dependency -> self`.
    #[must_use]
    pub fn depends_on(mut self, dependency: impl Into<String>) -> Self {
        self.explicit_deps.insert(dependency.into());
        self
    }
}

/// Structured validation and topology compilation errors for [`HeadlessFrameGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameGraphError {
    /// Attempted to declare a resource with an empty or whitespace-only name.
    EmptyResourceName,
    /// Attempted to declare a resource whose name is already registered.
    DuplicateResource {
        /// Conflicting resource name.
        name: String,
    },
    /// Attempted to register a pass with an empty or whitespace-only name.
    EmptyPassName,
    /// Attempted to register a pass whose name is already registered.
    DuplicatePass {
        /// Conflicting pass name.
        name: String,
    },
    /// A pass declared a read against an undeclared resource.
    UndeclaredResourceRead {
        /// Pass referencing the missing resource.
        pass: String,
        /// Missing resource name.
        resource: String,
    },
    /// A pass declared a write against an undeclared resource.
    UndeclaredResourceWrite {
        /// Pass referencing the missing resource.
        pass: String,
        /// Missing resource name.
        resource: String,
    },
    /// A pass declared an explicit dependency on itself.
    SelfDependency {
        /// Pass with a self-loop edge.
        pass: String,
    },
    /// A pass declared an explicit dependency on a pass that was never registered.
    MissingDependencyPass {
        /// Pass declaring the dependency.
        pass: String,
        /// Missing predecessor pass name.
        dependency: String,
    },
    /// A pass reads a transient (non-imported) resource that no pass writes.
    ReadWithoutWriter {
        /// Pass reading the unwritten resource.
        pass: String,
        /// Transient resource lacking any writer.
        resource: String,
    },
    /// Multiple passes write to the same resource without an explicit ordering between them.
    ResourceWriteWriteConflict {
        /// Conflicting resource name.
        resource: String,
        /// Lexicographically sorted pass names writing to the resource without ordering.
        writers: Vec<String>,
    },
    /// Dependency graph contains one or more directed cycles.
    CycleDetected {
        /// Deterministic closed cycle path `[p0, p1, ..., p0]`.
        cycle: Vec<String>,
    },
}

impl fmt::Display for FrameGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyResourceName => write!(f, "resource name must not be empty"),
            Self::DuplicateResource { name } => write!(f, "duplicate resource `{name}`"),
            Self::EmptyPassName => write!(f, "pass name must not be empty"),
            Self::DuplicatePass { name } => write!(f, "duplicate pass `{name}`"),
            Self::UndeclaredResourceRead { pass, resource } => {
                write!(f, "pass `{pass}` reads undeclared resource `{resource}`")
            }
            Self::UndeclaredResourceWrite { pass, resource } => {
                write!(f, "pass `{pass}` writes undeclared resource `{resource}`")
            }
            Self::SelfDependency { pass } => {
                write!(f, "pass `{pass}` cannot depend on itself")
            }
            Self::MissingDependencyPass { pass, dependency } => {
                write!(f, "pass `{pass}` depends on missing pass `{dependency}`")
            }
            Self::ReadWithoutWriter { pass, resource } => {
                write!(
                    f,
                    "pass `{pass}` reads transient resource `{resource}` that has no writer"
                )
            }
            Self::ResourceWriteWriteConflict { resource, writers } => {
                write!(
                    f,
                    "unordered write-write conflict on resource `{resource}` between passes [{}]",
                    writers.join(", ")
                )
            }
            Self::CycleDetected { cycle } => {
                write!(f, "dependency cycle detected: {}", cycle.join(" -> "))
            }
        }
    }
}

impl std::error::Error for FrameGraphError {}

/// Computed lifetime summary of a declared resource across the compiled pass order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameResourceLifetime {
    /// Resource name.
    pub name: String,
    /// Resource category.
    pub kind: FrameResourceKind,
    /// Whether the resource is externally imported.
    pub imported: bool,
    /// First execution index accessing this resource (`None` if unused).
    pub first_pass: Option<usize>,
    /// Last execution index accessing this resource (`None` if unused).
    pub last_pass: Option<usize>,
    /// Passes writing this resource (in topological execution order).
    pub writers: Vec<String>,
    /// Passes reading this resource (in topological execution order).
    pub readers: Vec<String>,
}

/// Validated, topologically sorted frame pass execution plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFrameGraph {
    /// Pass names in deterministic Kahn topological execution order (lexicographical tie-break).
    pub execution_order: Vec<String>,
    /// Mapping from pass name to its zero-based execution index.
    pub pass_indices: BTreeMap<String, usize>,
    /// All directed dependency edges `(from_pass, to_pass)` (explicit + data-driven).
    pub edges: BTreeSet<(String, String)>,
    /// Per-resource lifetime diagnostics keyed by resource name.
    pub resource_lifetimes: BTreeMap<String, FrameResourceLifetime>,
}

impl CompiledFrameGraph {
    /// Returns the execution order slice.
    #[inline]
    #[must_use]
    pub fn execution_order(&self) -> &[String] {
        &self.execution_order
    }

    /// Returns the zero-based execution index of `pass_name`, if present.
    #[inline]
    #[must_use]
    pub fn index_of(&self, pass_name: &str) -> Option<usize> {
        self.pass_indices.get(pass_name).copied()
    }

    /// Computes a deterministic 64-bit FNV-1a hash over execution order, edges, and lifetimes.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        fnv_u64(&mut h, self.execution_order.len() as u64);
        for pass in &self.execution_order {
            fnv_str(&mut h, pass);
        }
        fnv_u64(&mut h, self.edges.len() as u64);
        for (from, to) in &self.edges {
            fnv_str(&mut h, from);
            fnv_str(&mut h, to);
        }
        fnv_u64(&mut h, self.resource_lifetimes.len() as u64);
        for (name, life) in &self.resource_lifetimes {
            fnv_str(&mut h, name);
            fnv_u64(&mut h, life.kind as u64);
            fnv_u64(&mut h, u64::from(life.imported));
            fnv_u64(&mut h, life.first_pass.map_or(u64::MAX, |idx| idx as u64));
            fnv_u64(&mut h, life.last_pass.map_or(u64::MAX, |idx| idx as u64));
            fnv_u64(&mut h, life.writers.len() as u64);
            for w in &life.writers {
                fnv_str(&mut h, w);
            }
            fnv_u64(&mut h, life.readers.len() as u64);
            for r in &life.readers {
                fnv_str(&mut h, r);
            }
        }
        h
    }
}

/// Declarative headless frame pass graph supporting deterministic topological compilation,
/// cycle detection, resource conflict validation, and PIE zero-residue reset.
#[derive(Debug, Default, Clone)]
pub struct HeadlessFrameGraph {
    resources: BTreeMap<String, FrameResourceDesc>,
    passes: BTreeMap<String, FramePassDesc>,
    last_compiled: Option<CompiledFrameGraph>,
    compile_count: u64,
}

impl HeadlessFrameGraph {
    /// Creates an empty headless frame graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares a named resource; rejects empty or duplicate names.
    pub fn declare_resource(
        &mut self,
        desc: FrameResourceDesc,
    ) -> Result<&mut Self, FrameGraphError> {
        if desc.name.trim().is_empty() {
            return Err(FrameGraphError::EmptyResourceName);
        }
        if self.resources.contains_key(&desc.name) {
            return Err(FrameGraphError::DuplicateResource { name: desc.name });
        }
        self.resources.insert(desc.name.clone(), desc);
        Ok(self)
    }

    /// Registers a pass node; rejects empty or duplicate pass names.
    pub fn add_pass(&mut self, pass: FramePassDesc) -> Result<&mut Self, FrameGraphError> {
        if pass.name.trim().is_empty() {
            return Err(FrameGraphError::EmptyPassName);
        }
        if self.passes.contains_key(&pass.name) {
            return Err(FrameGraphError::DuplicatePass { name: pass.name });
        }
        self.passes.insert(pass.name.clone(), pass);
        Ok(self)
    }

    /// Returns the number of declared resources.
    #[inline]
    #[must_use]
    pub fn resource_count(&self) -> usize {
        self.resources.len()
    }

    /// Returns the number of registered passes.
    #[inline]
    #[must_use]
    pub fn pass_count(&self) -> usize {
        self.passes.len()
    }

    /// Returns `true` when neither resources nor passes are registered.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.resources.is_empty() && self.passes.is_empty()
    }

    /// Returns the most recently compiled graph plan, if any.
    #[inline]
    #[must_use]
    pub fn last_compiled(&self) -> Option<&CompiledFrameGraph> {
        self.last_compiled.as_ref()
    }

    /// Returns the number of successful compilations since creation or PIE reset.
    #[inline]
    #[must_use]
    pub const fn compile_count(&self) -> u64 {
        self.compile_count
    }

    /// Validates declarations, checks resource conflicts, detects cycles, and computes
    /// a deterministic Kahn topological execution order (lexicographical tie-break).
    pub fn compile(&mut self) -> Result<CompiledFrameGraph, FrameGraphError> {
        // 1. Validate resource references and explicit pass dependencies.
        for (pass_name, pass) in &self.passes {
            for res in &pass.reads {
                if !self.resources.contains_key(res) {
                    return Err(FrameGraphError::UndeclaredResourceRead {
                        pass: pass_name.clone(),
                        resource: res.clone(),
                    });
                }
            }
            for res in &pass.writes {
                if !self.resources.contains_key(res) {
                    return Err(FrameGraphError::UndeclaredResourceWrite {
                        pass: pass_name.clone(),
                        resource: res.clone(),
                    });
                }
            }
            for dep in &pass.explicit_deps {
                if dep == pass_name {
                    return Err(FrameGraphError::SelfDependency {
                        pass: pass_name.clone(),
                    });
                }
                if !self.passes.contains_key(dep) {
                    return Err(FrameGraphError::MissingDependencyPass {
                        pass: pass_name.clone(),
                        dependency: dep.clone(),
                    });
                }
            }
        }

        // 2. Build explicit adjacency graph and compute transitive reachability.
        let mut explicit_adj: BTreeMap<String, BTreeSet<String>> = self
            .passes
            .keys()
            .map(|name| (name.clone(), BTreeSet::new()))
            .collect();
        for (pass_name, pass) in &self.passes {
            for dep in &pass.explicit_deps {
                explicit_adj
                    .entry(dep.clone())
                    .or_default()
                    .insert(pass_name.clone());
            }
        }

        let explicit_reachability = compute_reachability(&explicit_adj);

        // 3. Collect per-resource writers and readers, validate conflicts, and derive data edges.
        let mut adj = explicit_adj;
        for (res_name, res_desc) in &self.resources {
            let mut writers = Vec::new();
            let mut readers = Vec::new();
            for (pass_name, pass) in &self.passes {
                if pass.writes.contains(res_name) {
                    writers.push(pass_name.clone());
                }
                if pass.reads.contains(res_name) {
                    readers.push(pass_name.clone());
                }
            }

            if !res_desc.imported
                && writers.is_empty()
                && let Some(first_reader) = readers.first()
            {
                return Err(FrameGraphError::ReadWithoutWriter {
                    pass: first_reader.clone(),
                    resource: res_name.clone(),
                });
            }

            // Multiple writers to the same resource must be totally ordered via explicit deps.
            if writers.len() > 1 {
                for i in 0..writers.len() {
                    for j in (i + 1)..writers.len() {
                        let a = &writers[i];
                        let b = &writers[j];
                        let a_reaches_b = explicit_reachability
                            .get(a)
                            .is_some_and(|set| set.contains(b));
                        let b_reaches_a = explicit_reachability
                            .get(b)
                            .is_some_and(|set| set.contains(a));
                        if !a_reaches_b && !b_reaches_a {
                            return Err(FrameGraphError::ResourceWriteWriteConflict {
                                resource: res_name.clone(),
                                writers,
                            });
                        }
                    }
                }
            }

            // Add write -> read edges unless the reader explicitly precedes the writer.
            for writer in &writers {
                for reader in &readers {
                    if writer == reader {
                        continue;
                    }
                    let reader_precedes_writer = explicit_reachability
                        .get(reader)
                        .is_some_and(|set| set.contains(writer));
                    if !reader_precedes_writer {
                        adj.entry(writer.clone())
                            .or_default()
                            .insert(reader.clone());
                    }
                }
            }
        }

        // 4. Deterministic Kahn topological sort with lexicographical tie-break.
        let mut in_degree: BTreeMap<String, usize> = self
            .passes
            .keys()
            .map(|name| (name.clone(), 0usize))
            .collect();
        let mut edges = BTreeSet::new();
        for (from, targets) in &adj {
            for to in targets {
                edges.insert((from.clone(), to.clone()));
                if let Some(deg) = in_degree.get_mut(to) {
                    *deg += 1;
                }
            }
        }

        let mut ready: BTreeSet<String> = in_degree
            .iter()
            .filter(|&(_, &deg)| deg == 0)
            .map(|(name, _)| name.clone())
            .collect();

        let mut execution_order = Vec::with_capacity(self.passes.len());
        while let Some(pass_name) = ready.pop_first() {
            execution_order.push(pass_name.clone());
            if let Some(neighbors) = adj.get(&pass_name) {
                for next in neighbors {
                    if let Some(deg) = in_degree.get_mut(next) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(next.clone());
                        }
                    }
                }
            }
        }

        if execution_order.len() < self.passes.len() {
            let remaining: BTreeSet<String> = in_degree
                .iter()
                .filter(|&(_, &deg)| deg > 0)
                .map(|(name, _)| name.clone())
                .collect();
            let cycle = extract_deterministic_cycle(&adj, &remaining);
            return Err(FrameGraphError::CycleDetected { cycle });
        }

        // 5. Compute execution indices and resource lifetimes.
        let mut pass_indices = BTreeMap::new();
        for (idx, name) in execution_order.iter().enumerate() {
            pass_indices.insert(name.clone(), idx);
        }

        let mut resource_lifetimes = BTreeMap::new();
        for (res_name, res_desc) in &self.resources {
            let mut first_pass: Option<usize> = None;
            let mut last_pass: Option<usize> = None;
            let mut writers = Vec::new();
            let mut readers = Vec::new();

            for (idx, pass_name) in execution_order.iter().enumerate() {
                if let Some(pass) = self.passes.get(pass_name) {
                    let writes = pass.writes.contains(res_name);
                    let reads = pass.reads.contains(res_name);
                    if writes {
                        writers.push(pass_name.clone());
                    }
                    if reads {
                        readers.push(pass_name.clone());
                    }
                    if writes || reads {
                        first_pass = Some(first_pass.map_or(idx, |prev| prev.min(idx)));
                        last_pass = Some(last_pass.map_or(idx, |prev| prev.max(idx)));
                    }
                }
            }

            resource_lifetimes.insert(
                res_name.clone(),
                FrameResourceLifetime {
                    name: res_name.clone(),
                    kind: res_desc.kind,
                    imported: res_desc.imported,
                    first_pass,
                    last_pass,
                    writers,
                    readers,
                },
            );
        }

        let compiled = CompiledFrameGraph {
            execution_order,
            pass_indices,
            edges,
            resource_lifetimes,
        };
        self.compile_count = self.compile_count.saturating_add(1);
        self.last_compiled = Some(compiled.clone());
        Ok(compiled)
    }

    /// Computes a deterministic 64-bit FNV-1a hash over registered resources, passes,
    /// compile counter, and the latest compiled graph.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        fnv_u64(&mut h, self.compile_count);
        fnv_u64(&mut h, self.resources.len() as u64);
        for (name, res) in &self.resources {
            fnv_str(&mut h, name);
            fnv_u64(&mut h, res.kind as u64);
            fnv_u64(&mut h, u64::from(res.imported));
        }
        fnv_u64(&mut h, self.passes.len() as u64);
        for (name, pass) in &self.passes {
            fnv_str(&mut h, name);
            fnv_u64(&mut h, pass.reads.len() as u64);
            for r in &pass.reads {
                fnv_str(&mut h, r);
            }
            fnv_u64(&mut h, pass.writes.len() as u64);
            for w in &pass.writes {
                fnv_str(&mut h, w);
            }
            fnv_u64(&mut h, pass.explicit_deps.len() as u64);
            for d in &pass.explicit_deps {
                fnv_str(&mut h, d);
            }
        }
        match &self.last_compiled {
            Some(compiled) => {
                fnv_u64(&mut h, 1);
                fnv_u64(&mut h, compiled.state_hash());
            }
            None => fnv_u64(&mut h, 0),
        }
        h
    }

    /// Clears all declared resources, passes, compiled cache, and compile counter for PIE isolation.
    pub fn reset_for_pie(&mut self) {
        self.resources.clear();
        self.passes.clear();
        self.last_compiled = None;
        self.compile_count = 0;
    }
}

fn compute_reachability(
    adj: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut reachability = BTreeMap::new();
    for start in adj.keys() {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<String> = adj
            .get(start)
            .map(|neighbors| neighbors.iter().cloned().collect())
            .unwrap_or_default();
        while let Some(node) = stack.pop() {
            if visited.insert(node.clone())
                && let Some(neighbors) = adj.get(&node)
            {
                for next in neighbors {
                    if !visited.contains(next) {
                        stack.push(next.clone());
                    }
                }
            }
        }
        reachability.insert(start.clone(), visited);
    }
    reachability
}

fn extract_deterministic_cycle(
    adj: &BTreeMap<String, BTreeSet<String>>,
    remaining: &BTreeSet<String>,
) -> Vec<String> {
    // 0 = unvisited, 1 = on current DFS stack, 2 = fully explored.
    let mut state: BTreeMap<String, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();

    for start in remaining {
        if state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        if let Some(cycle) = dfs_find_cycle(start, adj, remaining, &mut state, &mut stack) {
            return cycle;
        }
    }

    remaining.iter().cloned().collect()
}

fn dfs_find_cycle(
    node: &str,
    adj: &BTreeMap<String, BTreeSet<String>>,
    remaining: &BTreeSet<String>,
    state: &mut BTreeMap<String, u8>,
    stack: &mut Vec<String>,
) -> Option<Vec<String>> {
    state.insert(node.to_owned(), 1);
    stack.push(node.to_owned());

    if let Some(neighbors) = adj.get(node) {
        for next in neighbors {
            if !remaining.contains(next) {
                continue;
            }
            match state.get(next).copied().unwrap_or(0) {
                0 => {
                    if let Some(cycle) = dfs_find_cycle(next, adj, remaining, state, stack) {
                        return Some(cycle);
                    }
                }
                1 => {
                    if let Some(pos) = stack.iter().position(|n| n == next) {
                        let mut cycle = stack[pos..].to_vec();
                        cycle.push(next.clone());
                        return Some(cycle);
                    }
                }
                _ => {}
            }
        }
    }

    stack.pop();
    state.insert(node.to_owned(), 2);
    None
}

#[inline]
fn fnv_u64(hash: &mut u64, value: u64) {
    for b in value.to_le_bytes() {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

#[inline]
fn fnv_str(hash: &mut u64, s: &str) {
    fnv_u64(hash, s.len() as u64);
    for b in s.as_bytes() {
        *hash ^= u64::from(*b);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}
