//! 基于 `BTreeMap` 与规范化 RON 的确定性快照结构差分与补丁引擎。
//!
//! 全部操作均为 100% 纯 CPU 无头确定性实现：
//! - 严禁使用 `HashMap`、`HashSet`、`Instant::now` 或 `SystemTime`；
//! - 所有键路径与条目严格按全序排列，确保跨平台双跑逐字节与 `BLAKE3` 摘要完全一致；
//! - 任何畸形 RON、非有限浮点、超深嵌套或补丁基线冲突均以结构化 [`PersistError`] 优雅返回，零 panic。

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::canonical_ron::{
    CanonicalRonDocument, parse_ron_strict_bytes_with_depth, parse_ron_strict_with_depth,
    to_canonical_ron, to_canonical_ron_string,
};
use crate::envelope::{
    DEFAULT_MAX_NESTING_DEPTH, PayloadEncoding, compute_content_digest, compute_content_digest_hex,
    encode_payload,
};
use crate::error::{PersistError, PersistResult};

/// 根节点标量或类型替换的规范化路径标识。
const ROOT_PATH: &str = "$";

/// 单个键在 [`SnapshotDiff`] 中的状态跃迁记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotEntryDiff<V> {
    /// 基线快照不存在该键，目标快照新增。
    Added(V),
    /// 基线快照存在该键，目标快照移除。
    Removed(V),
    /// 基线与目标快照均存在该键，但值发生变化。
    Modified {
        /// 基线快照中的原始值。
        before: V,
        /// 目标快照中的新值。
        after: V,
    },
}

/// 两个有序键值快照之间的确定性增量差分。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotDiff<K: Ord, V> {
    entries: BTreeMap<K, SnapshotEntryDiff<V>>,
}

impl<K: Ord, V> Default for SnapshotDiff<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<K, V> SnapshotDiff<K, V>
where
    K: Ord,
{
    /// 返回按键全序排列的差分条目映射表。
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<K, SnapshotEntryDiff<V>> {
        &self.entries
    }

    /// 当基线与目标快照之间没有任何差异时返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回发生变更的键数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<K, V> SnapshotDiff<K, V>
where
    K: Ord + Clone,
    V: PartialEq + Clone,
{
    /// 计算将 `base` 转换为 `target` 的最小确定性差分。
    #[must_use]
    pub fn compute(base: &BTreeMap<K, V>, target: &BTreeMap<K, V>) -> Self {
        let mut entries = BTreeMap::new();

        for (key, base_val) in base {
            match target.get(key) {
                None => {
                    entries.insert(key.clone(), SnapshotEntryDiff::Removed(base_val.clone()));
                }
                Some(target_val) if target_val != base_val => {
                    entries.insert(
                        key.clone(),
                        SnapshotEntryDiff::Modified {
                            before: base_val.clone(),
                            after: target_val.clone(),
                        },
                    );
                }
                Some(_) => {}
            }
        }

        for (key, target_val) in target {
            if !base.contains_key(key) {
                entries.insert(key.clone(), SnapshotEntryDiff::Added(target_val.clone()));
            }
        }

        Self { entries }
    }

    /// 将当前差分应用于 `base` 并重建目标快照。
    ///
    /// # Errors
    ///
    /// 当 `base` 不满足差分记录的前置条件（如新增已存在键或修改/删除不匹配键）时返回
    /// [`PersistError::SnapshotDiffConflict`]。
    pub fn apply(&self, base: &BTreeMap<K, V>) -> PersistResult<BTreeMap<K, V>>
    where
        K: fmt::Display,
    {
        let mut next = base.clone();

        for (key, change) in &self.entries {
            match change {
                SnapshotEntryDiff::Added(val) => {
                    if next.contains_key(key) {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from("cannot add key that already exists in base"),
                        });
                    }
                    next.insert(key.clone(), val.clone());
                }
                SnapshotEntryDiff::Removed(expected) => {
                    let Some(existing) = next.get(key) else {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from("cannot remove key missing from base"),
                        });
                    };
                    if existing != expected {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from(
                                "base value does not match expected removed value",
                            ),
                        });
                    }
                    next.remove(key);
                }
                SnapshotEntryDiff::Modified { before, after } => {
                    let Some(existing) = next.get(key) else {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from("cannot modify key missing from base"),
                        });
                    };
                    if existing != before {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from(
                                "base value does not match expected pre-modification value",
                            ),
                        });
                    }
                    next.insert(key.clone(), after.clone());
                }
            }
        }

        Ok(next)
    }
}

impl<K, V> SnapshotDiff<K, V>
where
    K: Ord + Serialize,
    V: Serialize,
{
    /// 计算当前差分规范化编码后的 32 字节 `BLAKE3` 摘要。
    ///
    /// # Errors
    ///
    /// 当 MessagePack 序列化失败时返回 [`PersistError::MsgPackEncode`]。
    pub fn content_digest(&self) -> PersistResult<[u8; 32]> {
        let encoded = encode_payload(self, PayloadEncoding::MsgPackNamed)?;
        Ok(compute_content_digest(&encoded))
    }
}

/// 规范化 RON 结构差分条目的变更类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PersistDiffKind {
    /// 目标快照中新增的键路径。
    Added,
    /// 基线快照中被移除的键路径。
    Removed,
    /// 基线与目标快照值不同的键路径。
    Modified,
}

impl fmt::Display for PersistDiffKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Added => f.write_str("Added"),
            Self::Removed => f.write_str("Removed"),
            Self::Modified => f.write_str("Modified"),
        }
    }
}

/// 按键路径全序排列的单条规范化 RON 结构差分记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistDiffEntry {
    /// 确定性键路径（如 `"player.stats.hp"`、`"entities[0].counter"` 或 `"$"`）。
    pub path: String,
    /// 变更类别（`Added` / `Removed` / `Modified`）。
    pub kind: PersistDiffKind,
    /// 变更前的规范化 RON 文本（`Added` 时为 `None`）。
    pub before: Option<String>,
    /// 变更后的规范化 RON 文本（`Removed` 时为 `None`）。
    pub after: Option<String>,
}

/// 确定性规范化 RON 结构差分报告与可审计诊断汇总。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistDiffReport {
    /// 按键路径严格字典序升序排列的全部差分条目（基于 `BTreeMap` 保证全序确定性）。
    pub entries: BTreeMap<String, PersistDiffEntry>,
    /// 新增路径计数。
    pub added_count: usize,
    /// 移除路径计数。
    pub removed_count: usize,
    /// 修改路径计数。
    pub modified_count: usize,
    /// 规范化基线 RON 树的 32 字节 `BLAKE3` 摘要。
    pub base_digest: [u8; 32],
    /// 规范化目标 RON 树的 32 字节 `BLAKE3` 摘要。
    pub target_digest: [u8; 32],
    /// 报告核心内容规范化编码后的 32 字节 `BLAKE3` 摘要。
    pub report_digest: [u8; 32],
    /// 报告核心内容的小写十六进制 `BLAKE3` 摘要。
    pub report_digest_hex: String,
}

/// 用于计算 `report_digest` 的无自引用载荷视图。
#[derive(Serialize)]
struct DiffReportDigestPayload<'a> {
    entries: &'a BTreeMap<String, PersistDiffEntry>,
    added_count: usize,
    removed_count: usize,
    modified_count: usize,
    base_digest: [u8; 32],
    target_digest: [u8; 32],
}

impl PersistDiffReport {
    /// 当基线与目标在规范化语义下完全一致（零差异）时返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回总变更条目数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 返回按键路径严格字典序升序排列的差分条目切片视图。
    #[must_use]
    pub fn ordered_entries(&self) -> Vec<&PersistDiffEntry> {
        self.entries.values().collect()
    }

    /// 将完整差分报告编码为跨平台规范化 RON 文档与 `BLAKE3` 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化 RON 编码失败时返回 [`PersistError`]。
    pub fn canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    /// 计算完整差分报告规范化 RON 字节流的 32 字节 `BLAKE3` 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化 RON 编码失败时返回 [`PersistError`]。
    pub fn content_digest(&self) -> PersistResult<[u8; 32]> {
        Ok(self.canonical_ron()?.digest)
    }

    /// 生成确定性、跨平台统一 LF 换行符的可读诊断汇总文本。
    #[must_use]
    pub fn diagnostic_summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "PersistDiffReport: total={} (added={}, removed={}, modified={})",
            self.entries.len(),
            self.added_count,
            self.removed_count,
            self.modified_count
        );
        let _ = writeln!(
            out,
            "  base_digest={} target_digest={} report_digest={}",
            encode_hex_bytes(&self.base_digest),
            encode_hex_bytes(&self.target_digest),
            self.report_digest_hex
        );
        for entry in self.entries.values() {
            match entry.kind {
                PersistDiffKind::Added => {
                    let after = entry.after.as_deref().unwrap_or("");
                    let _ = writeln!(out, "  + {}: {}", entry.path, flatten_preview(after));
                }
                PersistDiffKind::Removed => {
                    let before = entry.before.as_deref().unwrap_or("");
                    let _ = writeln!(out, "  - {}: {}", entry.path, flatten_preview(before));
                }
                PersistDiffKind::Modified => {
                    let before = entry.before.as_deref().unwrap_or("");
                    let after = entry.after.as_deref().unwrap_or("");
                    let _ = writeln!(
                        out,
                        "  ~ {}: {} -> {}",
                        entry.path,
                        flatten_preview(before),
                        flatten_preview(after)
                    );
                }
            }
        }
        out
    }
}

/// 对两段 RON 文本执行规范化解析与确定性路径级结构差分。
///
/// 同构但键序、缩进、注释或换行符（CRLF/LF）不同的 RON 文档会先归约至规范化有序树，
/// 因此产生零误报差分且 `base_digest == target_digest`。
///
/// # Errors
///
/// 当任一输入包含语法错误、非有限浮点（`NaN`/`±Inf`）或超过最大嵌套深度时返回结构化 [`PersistError`]。
pub fn diff_ron_str(base_ron: &str, target_ron: &str) -> PersistResult<PersistDiffReport> {
    let base_raw: ron::Value =
        parse_ron_strict_with_depth(base_ron, "diff base RON", DEFAULT_MAX_NESTING_DEPTH)?;
    let target_raw: ron::Value =
        parse_ron_strict_with_depth(target_ron, "diff target RON", DEFAULT_MAX_NESTING_DEPTH)?;
    diff_ron_values(base_raw, target_raw)
}

/// 对两段原始 RON UTF-8 字节流执行严格校验与确定性路径级结构差分。
///
/// # Errors
///
/// 当任一输入不是合法 UTF-8、语法非法、包含非有限浮点或超过最大嵌套深度时返回 [`PersistError`]。
pub fn diff_ron_bytes(base_bytes: &[u8], target_bytes: &[u8]) -> PersistResult<PersistDiffReport> {
    let base_raw: ron::Value = parse_ron_strict_bytes_with_depth(
        base_bytes,
        "diff base RON bytes",
        DEFAULT_MAX_NESTING_DEPTH,
    )?;
    let target_raw: ron::Value = parse_ron_strict_bytes_with_depth(
        target_bytes,
        "diff target RON bytes",
        DEFAULT_MAX_NESTING_DEPTH,
    )?;
    diff_ron_values(base_raw, target_raw)
}

/// 对两个可序列化快照值执行规范化 RON 编码与确定性路径级结构差分。
///
/// # Errors
///
/// 当任一值包含非有限浮点或无法序列化为规范化 RON 时返回 [`PersistError`]。
pub fn diff_serialized<T: Serialize>(base: &T, target: &T) -> PersistResult<PersistDiffReport> {
    let base_text = to_canonical_ron_string(base)?;
    let target_text = to_canonical_ron_string(target)?;
    diff_ron_str(&base_text, &target_text)
}

/// 将 [`PersistDiffReport`] 作为确定性补丁应用于基线 RON 文本，输出重建后的规范化 RON 文档。
///
/// 应用前会严格校验每条变更的 `before` 前置条件与键存在性；任何冲突均返回
/// [`PersistError::SnapshotDiffConflict`]，零 panic。
///
/// # Errors
///
/// 当基线 RON 非法、路径语法非法或前置条件冲突时返回结构化 [`PersistError`]。
pub fn apply_ron_patch(
    base_ron: &str,
    report: &PersistDiffReport,
) -> PersistResult<CanonicalRonDocument> {
    let base_raw: ron::Value =
        parse_ron_strict_with_depth(base_ron, "patch base RON", DEFAULT_MAX_NESTING_DEPTH)?;
    let patched = apply_patch_to_value(normalize_ron_value(base_raw), report)?;
    to_canonical_ron(&normalize_ron_value(patched))
}

/// 将 [`PersistDiffReport`] 补丁应用于强类型基线值并反序列化还原目标类型 `T`。
///
/// # Errors
///
/// 当基线编码、补丁前置校验或目标类型 `T` 反序列化失败时返回结构化 [`PersistError`]。
pub fn apply_serialized_patch<T>(base: &T, report: &PersistDiffReport) -> PersistResult<T>
where
    T: Serialize + DeserializeOwned,
{
    let base_text = to_canonical_ron_string(base)?;
    let base_raw: ron::Value =
        parse_ron_strict_with_depth(&base_text, "patch base value", DEFAULT_MAX_NESTING_DEPTH)?;
    let patched = apply_patch_to_value(normalize_ron_value(base_raw), report)?;
    patched.into_rust::<T>().map_err(|err| {
        PersistError::MalformedPayload(format!("patched value decode failed: {err}"))
    })
}

fn diff_ron_values(
    base_raw: ron::Value,
    target_raw: ron::Value,
) -> PersistResult<PersistDiffReport> {
    let base = normalize_ron_value(base_raw);
    let target = normalize_ron_value(target_raw);

    let base_doc = to_canonical_ron(&base)?;
    let target_doc = to_canonical_ron(&target)?;

    let mut entries = BTreeMap::new();
    collect_value_diffs("", &base, &target, &mut entries)?;

    let mut added_count = 0_usize;
    let mut removed_count = 0_usize;
    let mut modified_count = 0_usize;
    for entry in entries.values() {
        match entry.kind {
            PersistDiffKind::Added => added_count += 1,
            PersistDiffKind::Removed => removed_count += 1,
            PersistDiffKind::Modified => modified_count += 1,
        }
    }

    let digest_payload = DiffReportDigestPayload {
        entries: &entries,
        added_count,
        removed_count,
        modified_count,
        base_digest: base_doc.digest,
        target_digest: target_doc.digest,
    };
    let digest_text = to_canonical_ron_string(&digest_payload)?;
    let report_digest = compute_content_digest(digest_text.as_bytes());
    let report_digest_hex = compute_content_digest_hex(digest_text.as_bytes());

    Ok(PersistDiffReport {
        entries,
        added_count,
        removed_count,
        modified_count,
        base_digest: base_doc.digest,
        target_digest: target_doc.digest,
        report_digest,
        report_digest_hex,
    })
}

/// 递归归一化 `ron::Value`：将所有 `Map` 经由 `BTreeMap` 按全序重排，消除键序漂移。
fn normalize_ron_value(value: ron::Value) -> ron::Value {
    match value {
        ron::Value::Map(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(normalize_ron_value(k), normalize_ron_value(v));
            }
            let mut out = ron::value::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            ron::Value::Map(out)
        }
        ron::Value::Seq(seq) => ron::Value::Seq(seq.into_iter().map(normalize_ron_value).collect()),
        ron::Value::Option(opt) => {
            ron::Value::Option(opt.map(|inner| Box::new(normalize_ron_value(*inner))))
        }
        other => other,
    }
}

fn collect_value_diffs(
    prefix: &str,
    base: &ron::Value,
    target: &ron::Value,
    entries: &mut BTreeMap<String, PersistDiffEntry>,
) -> PersistResult<()> {
    if base == target {
        return Ok(());
    }

    match (base, target) {
        (ron::Value::Map(base_map), ron::Value::Map(target_map)) => {
            let base_ordered: BTreeMap<&ron::Value, &ron::Value> = base_map.iter().collect();
            let target_ordered: BTreeMap<&ron::Value, &ron::Value> = target_map.iter().collect();

            for (key, base_val) in &base_ordered {
                let child_path = format_key_path(prefix, key)?;
                match target_ordered.get(key) {
                    None => {
                        let before_text = to_canonical_ron_string(base_val)?;
                        entries.insert(
                            child_path.clone(),
                            PersistDiffEntry {
                                path: child_path,
                                kind: PersistDiffKind::Removed,
                                before: Some(before_text),
                                after: None,
                            },
                        );
                    }
                    Some(target_val) => {
                        collect_value_diffs(&child_path, base_val, target_val, entries)?;
                    }
                }
            }

            for (key, target_val) in &target_ordered {
                if !base_ordered.contains_key(key) {
                    let child_path = format_key_path(prefix, key)?;
                    let after_text = to_canonical_ron_string(target_val)?;
                    entries.insert(
                        child_path.clone(),
                        PersistDiffEntry {
                            path: child_path,
                            kind: PersistDiffKind::Added,
                            before: None,
                            after: Some(after_text),
                        },
                    );
                }
            }
        }
        (ron::Value::Seq(base_seq), ron::Value::Seq(target_seq)) => {
            let shared_len = base_seq.len().min(target_seq.len());
            for idx in 0..shared_len {
                let child_path = format_index_path(prefix, idx);
                collect_value_diffs(&child_path, &base_seq[idx], &target_seq[idx], entries)?;
            }
            for (idx, item) in base_seq.iter().enumerate().skip(shared_len) {
                let child_path = format_index_path(prefix, idx);
                let before_text = to_canonical_ron_string(item)?;
                entries.insert(
                    child_path.clone(),
                    PersistDiffEntry {
                        path: child_path,
                        kind: PersistDiffKind::Removed,
                        before: Some(before_text),
                        after: None,
                    },
                );
            }
            for (idx, item) in target_seq.iter().enumerate().skip(shared_len) {
                let child_path = format_index_path(prefix, idx);
                let after_text = to_canonical_ron_string(item)?;
                entries.insert(
                    child_path.clone(),
                    PersistDiffEntry {
                        path: child_path,
                        kind: PersistDiffKind::Added,
                        before: None,
                        after: Some(after_text),
                    },
                );
            }
        }
        _ => {
            let path = if prefix.is_empty() {
                String::from(ROOT_PATH)
            } else {
                prefix.to_owned()
            };
            let before_text = to_canonical_ron_string(base)?;
            let after_text = to_canonical_ron_string(target)?;
            if before_text != after_text {
                entries.insert(
                    path.clone(),
                    PersistDiffEntry {
                        path,
                        kind: PersistDiffKind::Modified,
                        before: Some(before_text),
                        after: Some(after_text),
                    },
                );
            }
        }
    }

    Ok(())
}

/// 路径解析段，区分 Map 键与序列下标。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PathSegment {
    Key(ron::Value),
    Index(usize),
}

fn is_simple_path_ident(s: &str) -> bool {
    !s.is_empty()
        && s != ROOT_PATH
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn format_key_path(prefix: &str, key: &ron::Value) -> PersistResult<String> {
    if let ron::Value::String(s) = key
        && is_simple_path_ident(s)
    {
        return Ok(if prefix.is_empty() {
            s.clone()
        } else {
            format!("{prefix}.{s}")
        });
    }
    let compact =
        ron::ser::to_string(key).map_err(|err| PersistError::RonEncode(err.to_string()))?;
    Ok(format!("{prefix}[key:{compact}]"))
}

fn format_index_path(prefix: &str, index: usize) -> String {
    format!("{prefix}[{index}]")
}

fn parse_diff_path(path: &str) -> PersistResult<Vec<PathSegment>> {
    if path == ROOT_PATH {
        return Ok(Vec::new());
    }
    if path.is_empty() {
        return Err(PersistError::SnapshotDiffConflict {
            key: String::new(),
            reason: String::from("empty diff path"),
        });
    }

    let bytes = path.as_bytes();
    let mut i = 0_usize;
    let mut segments = Vec::new();

    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                if start == i {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: path.to_owned(),
                        reason: String::from("empty path segment after '.'"),
                    });
                }
                segments.push(PathSegment::Key(ron::Value::String(
                    path[start..i].to_owned(),
                )));
            }
            b'[' => {
                if path[i..].starts_with("[key:") {
                    let content_start = i + 5;
                    let close_idx = find_matching_bracket(path, i).ok_or_else(|| {
                        PersistError::SnapshotDiffConflict {
                            key: path.to_owned(),
                            reason: String::from("unterminated '[key:...]' path segment"),
                        }
                    })?;
                    let inner = &path[content_start..close_idx];
                    let parsed: ron::Value = parse_ron_strict_with_depth(
                        inner,
                        "diff path key",
                        DEFAULT_MAX_NESTING_DEPTH,
                    )?;
                    segments.push(PathSegment::Key(normalize_ron_value(parsed)));
                    i = close_idx + 1;
                } else {
                    let content_start = i + 1;
                    let close_idx = find_matching_bracket(path, i).ok_or_else(|| {
                        PersistError::SnapshotDiffConflict {
                            key: path.to_owned(),
                            reason: String::from("unterminated '[index]' path segment"),
                        }
                    })?;
                    let digits = &path[content_start..close_idx];
                    let idx = digits.parse::<usize>().map_err(|_| {
                        PersistError::SnapshotDiffConflict {
                            key: path.to_owned(),
                            reason: format!("invalid sequence index '{digits}'"),
                        }
                    })?;
                    segments.push(PathSegment::Index(idx));
                    i = close_idx + 1;
                }
            }
            _ => {
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                segments.push(PathSegment::Key(ron::Value::String(
                    path[start..i].to_owned(),
                )));
            }
        }
    }

    Ok(segments)
}

fn find_matching_bracket(path: &str, open_idx: usize) -> Option<usize> {
    let bytes = path.as_bytes();
    let mut i = open_idx + 1;
    let mut depth = 1_usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'[' => depth = depth.saturating_add(1),
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn apply_patch_to_value(
    mut root: ron::Value,
    report: &PersistDiffReport,
) -> PersistResult<ron::Value> {
    let mut modified_ops: Vec<(Vec<PathSegment>, &PersistDiffEntry)> = Vec::new();
    let mut added_ops: Vec<(Vec<PathSegment>, &PersistDiffEntry)> = Vec::new();
    let mut removed_ops: Vec<(Vec<PathSegment>, &PersistDiffEntry)> = Vec::new();

    for entry in report.entries.values() {
        let segments = parse_diff_path(&entry.path)?;
        match entry.kind {
            PersistDiffKind::Modified => modified_ops.push((segments, entry)),
            PersistDiffKind::Added => added_ops.push((segments, entry)),
            PersistDiffKind::Removed => removed_ops.push((segments, entry)),
        }
    }

    // 阶段 1：就地修改。
    for (segments, entry) in modified_ops {
        let expected_before =
            entry
                .before
                .as_deref()
                .ok_or_else(|| PersistError::SnapshotDiffConflict {
                    key: entry.path.clone(),
                    reason: String::from("modified entry missing 'before' value"),
                })?;
        let after_text =
            entry
                .after
                .as_deref()
                .ok_or_else(|| PersistError::SnapshotDiffConflict {
                    key: entry.path.clone(),
                    reason: String::from("modified entry missing 'after' value"),
                })?;
        let after_val = normalize_ron_value(parse_ron_strict_with_depth::<ron::Value>(
            after_text,
            "patch modified value",
            DEFAULT_MAX_NESTING_DEPTH,
        )?);
        apply_modify(
            &mut root,
            &segments,
            &entry.path,
            expected_before,
            after_val,
        )?;
    }

    // 阶段 2：新增（按路径段升序排列，确保序列尾部追加严格按 0, 1, ..., N 递增）。
    added_ops.sort_by(|a, b| compare_segments(&a.0, &b.0));
    for (segments, entry) in added_ops {
        let after_text =
            entry
                .after
                .as_deref()
                .ok_or_else(|| PersistError::SnapshotDiffConflict {
                    key: entry.path.clone(),
                    reason: String::from("added entry missing 'after' value"),
                })?;
        let after_val = normalize_ron_value(parse_ron_strict_with_depth::<ron::Value>(
            after_text,
            "patch added value",
            DEFAULT_MAX_NESTING_DEPTH,
        )?);
        apply_add(&mut root, &segments, &entry.path, after_val)?;
    }

    // 阶段 3：移除（按路径段降序排列，确保序列尾部删除严格从高下标向低下标收缩）。
    removed_ops.sort_by(|a, b| compare_segments(&b.0, &a.0));
    for (segments, entry) in removed_ops {
        let expected_before =
            entry
                .before
                .as_deref()
                .ok_or_else(|| PersistError::SnapshotDiffConflict {
                    key: entry.path.clone(),
                    reason: String::from("removed entry missing 'before' value"),
                })?;
        apply_remove(&mut root, &segments, &entry.path, expected_before)?;
    }

    Ok(root)
}

fn compare_segments(a: &[PathSegment], b: &[PathSegment]) -> Ordering {
    for (seg_a, seg_b) in a.iter().zip(b.iter()) {
        let ord = seg_a.cmp(seg_b);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn navigate_parent_mut<'a>(
    root: &'a mut ron::Value,
    parent_segments: &[PathSegment],
    full_path: &str,
) -> PersistResult<&'a mut ron::Value> {
    let mut current = root;
    for seg in parent_segments {
        match (current, seg) {
            (ron::Value::Map(map), PathSegment::Key(key)) => {
                let Some(next) = map.get_mut(key) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: full_path.to_owned(),
                        reason: String::from("missing parent map key in base snapshot"),
                    });
                };
                current = next;
            }
            (ron::Value::Seq(seq), PathSegment::Index(idx)) => {
                let Some(next) = seq.get_mut(*idx) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: full_path.to_owned(),
                        reason: format!("parent sequence index {idx} out of bounds"),
                    });
                };
                current = next;
            }
            _ => {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from("parent container type mismatch in base snapshot"),
                });
            }
        }
    }
    Ok(current)
}

fn apply_modify(
    root: &mut ron::Value,
    segments: &[PathSegment],
    full_path: &str,
    expected_before: &str,
    after_val: ron::Value,
) -> PersistResult<()> {
    if segments.is_empty() {
        let current_text = to_canonical_ron_string(root)?;
        if current_text != expected_before {
            return Err(PersistError::SnapshotDiffConflict {
                key: full_path.to_owned(),
                reason: String::from("root value does not match expected pre-modification value"),
            });
        }
        *root = after_val;
        return Ok(());
    }

    let (last, parent_segments) =
        segments
            .split_last()
            .ok_or_else(|| PersistError::SnapshotDiffConflict {
                key: full_path.to_owned(),
                reason: String::from("empty diff path"),
            })?;
    let parent = navigate_parent_mut(root, parent_segments, full_path)?;

    match (parent, last) {
        (ron::Value::Map(map), PathSegment::Key(key)) => {
            let Some(existing) = map.get_mut(key) else {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from("cannot modify missing map key"),
                });
            };
            let current_text = to_canonical_ron_string(existing)?;
            if current_text != expected_before {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from(
                        "base value does not match expected pre-modification value",
                    ),
                });
            }
            *existing = after_val;
            Ok(())
        }
        (ron::Value::Seq(seq), PathSegment::Index(idx)) => {
            let Some(existing) = seq.get_mut(*idx) else {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: format!("cannot modify missing sequence index {idx}"),
                });
            };
            let current_text = to_canonical_ron_string(existing)?;
            if current_text != expected_before {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from(
                        "base value does not match expected pre-modification value",
                    ),
                });
            }
            *existing = after_val;
            Ok(())
        }
        _ => Err(PersistError::SnapshotDiffConflict {
            key: full_path.to_owned(),
            reason: String::from("container type mismatch for modify operation"),
        }),
    }
}

fn apply_add(
    root: &mut ron::Value,
    segments: &[PathSegment],
    full_path: &str,
    after_val: ron::Value,
) -> PersistResult<()> {
    let (last, parent_segments) =
        segments
            .split_last()
            .ok_or_else(|| PersistError::SnapshotDiffConflict {
                key: full_path.to_owned(),
                reason: String::from("cannot apply add at root path"),
            })?;
    let parent = navigate_parent_mut(root, parent_segments, full_path)?;

    match (parent, last) {
        (ron::Value::Map(map), PathSegment::Key(key)) => {
            if map.get(key).is_some() {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from("cannot add key that already exists in base"),
                });
            }
            map.insert(key.clone(), after_val);
            Ok(())
        }
        (ron::Value::Seq(seq), PathSegment::Index(idx)) => {
            if *idx != seq.len() {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: format!(
                        "cannot append sequence index {idx} when current length is {}",
                        seq.len()
                    ),
                });
            }
            seq.push(after_val);
            Ok(())
        }
        _ => Err(PersistError::SnapshotDiffConflict {
            key: full_path.to_owned(),
            reason: String::from("container type mismatch for add operation"),
        }),
    }
}

fn apply_remove(
    root: &mut ron::Value,
    segments: &[PathSegment],
    full_path: &str,
    expected_before: &str,
) -> PersistResult<()> {
    let (last, parent_segments) =
        segments
            .split_last()
            .ok_or_else(|| PersistError::SnapshotDiffConflict {
                key: full_path.to_owned(),
                reason: String::from("cannot apply remove at root path"),
            })?;
    let parent = navigate_parent_mut(root, parent_segments, full_path)?;

    match (parent, last) {
        (ron::Value::Map(map), PathSegment::Key(key)) => {
            let Some(existing) = map.get(key) else {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from("cannot remove key missing from base"),
                });
            };
            let current_text = to_canonical_ron_string(existing)?;
            if current_text != expected_before {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from("base value does not match expected removed value"),
                });
            }
            map.remove(key);
            Ok(())
        }
        (ron::Value::Seq(seq), PathSegment::Index(idx)) => {
            if *idx + 1 != seq.len() {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: format!(
                        "cannot remove sequence index {idx} when current length is {}",
                        seq.len()
                    ),
                });
            }
            let current_text = to_canonical_ron_string(&seq[*idx])?;
            if current_text != expected_before {
                return Err(PersistError::SnapshotDiffConflict {
                    key: full_path.to_owned(),
                    reason: String::from("base value does not match expected removed value"),
                });
            }
            let _ = seq.pop();
            Ok(())
        }
        _ => Err(PersistError::SnapshotDiffConflict {
            key: full_path.to_owned(),
            reason: String::from("container type mismatch for remove operation"),
        }),
    }
}

fn flatten_preview(ron_text: &str) -> String {
    ron_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{PersistDiffKind, SnapshotDiff, SnapshotEntryDiff, apply_ron_patch, diff_ron_str};
    use crate::error::PersistError;

    #[test]
    fn compute_apply_and_digest_are_deterministic() {
        let mut base = BTreeMap::new();
        base.insert(1_u64, String::from("alpha"));
        base.insert(2_u64, String::from("beta"));

        let mut target = BTreeMap::new();
        target.insert(1_u64, String::from("alpha_v2"));
        target.insert(3_u64, String::from("gamma"));

        let diff_a = SnapshotDiff::compute(&base, &target);
        let diff_b = SnapshotDiff::compute(&base, &target);
        assert_eq!(diff_a, diff_b);
        assert_eq!(diff_a.len(), 3);
        assert_eq!(
            diff_a.entries().get(&1),
            Some(&SnapshotEntryDiff::Modified {
                before: String::from("alpha"),
                after: String::from("alpha_v2"),
            })
        );
        assert_eq!(
            diff_a.entries().get(&2),
            Some(&SnapshotEntryDiff::Removed(String::from("beta")))
        );
        assert_eq!(
            diff_a.entries().get(&3),
            Some(&SnapshotEntryDiff::Added(String::from("gamma")))
        );

        let Ok(digest_a) = diff_a.content_digest() else {
            panic!("digest_a failed");
        };
        let Ok(digest_b) = diff_b.content_digest() else {
            panic!("digest_b failed");
        };
        assert_eq!(digest_a, digest_b);

        let Ok(rebuilt) = diff_a.apply(&base) else {
            panic!("apply failed");
        };
        assert_eq!(rebuilt, target);
    }

    #[test]
    fn apply_rejects_conflicting_base_without_panic() {
        let mut base = BTreeMap::new();
        base.insert(1_u64, String::from("alpha"));

        let mut target = BTreeMap::new();
        target.insert(1_u64, String::from("beta"));

        let diff = SnapshotDiff::compute(&base, &target);

        let mut stale_base = BTreeMap::new();
        stale_base.insert(1_u64, String::from("unexpected"));

        let err = diff.apply(&stale_base);
        assert!(matches!(
            err,
            Err(PersistError::SnapshotDiffConflict { .. })
        ));
    }

    #[test]
    fn ron_structural_diff_and_patch_roundtrip() {
        let base = r#"(
            player: (
                hp: 100,
                mana: 50,
                tags: ["starter", "human"],
            ),
            world_seed: 42,
        )"#;
        let target = r#"(
            world_seed: 42,
            player: (
                hp: 85,
                stamina: 30,
                tags: ["starter", "veteran", "guild"],
            ),
        )"#;

        let Ok(report) = diff_ron_str(base, target) else {
            panic!("diff_ron_str failed");
        };
        assert_eq!(report.added_count, 2);
        assert_eq!(report.removed_count, 1);
        assert_eq!(report.modified_count, 2);
        assert_eq!(
            report.entries.get("player.hp").map(|e| e.kind),
            Some(PersistDiffKind::Modified)
        );
        assert_eq!(
            report.entries.get("player.mana").map(|e| e.kind),
            Some(PersistDiffKind::Removed)
        );
        assert_eq!(
            report.entries.get("player.stamina").map(|e| e.kind),
            Some(PersistDiffKind::Added)
        );
        assert_eq!(
            report.entries.get("player.tags[1]").map(|e| e.kind),
            Some(PersistDiffKind::Modified)
        );
        assert_eq!(
            report.entries.get("player.tags[2]").map(|e| e.kind),
            Some(PersistDiffKind::Added)
        );

        let summary = report.diagnostic_summary();
        assert!(summary.contains("added=2, removed=1, modified=2"));
        assert!(!summary.contains("\r\n"));

        let Ok(patched) = apply_ron_patch(base, &report) else {
            panic!("apply_ron_patch failed");
        };
        let Ok(verify_diff) = diff_ron_str(patched.as_str(), target) else {
            panic!("post-patch diff failed");
        };
        assert!(verify_diff.is_empty());
        assert_eq!(verify_diff.base_digest, verify_diff.target_digest);
    }

    #[test]
    fn ron_diff_isomorphic_key_order_and_crlf_has_zero_false_positives() {
        let lf = "(\n    alpha: 1,\n    beta: (x: 10, y: 20),\n)\n";
        let crlf_reordered =
            "// header comment\r\n(\r\n  beta: (y: 20, x: 10),\r\n  alpha: 1,\r\n)\r\n";

        let Ok(report) = diff_ron_str(lf, crlf_reordered) else {
            panic!("isomorphic diff failed");
        };
        assert!(report.is_empty());
        assert_eq!(report.base_digest, report.target_digest);
    }
}
