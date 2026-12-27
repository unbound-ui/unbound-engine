//! 人类可读的 RON 解析、语义校验与安全槽位存档错误诊断基础设施。
//!
//! 本模块将底层 `ron::error::SpannedError`、结构安全扫描错误（非有限浮点、超深嵌套、非法 UTF-8）、
//! Scene / Prefab 语义校验错误以及槽位坏档/版本不兼容错误统一转换为结构化 [`RonDiagnostic`]，
//! 携带 1-based 行列号、源码片段、字段路径与可执行修复建议，避免开发者面对黑盒解析报错。

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::parse_ron_strict;
use crate::error::PersistError;
use crate::save::{MigrationReport, SaveCodec};
use crate::slot_manager::SaveSlotManager;
use crate::storage::{LoadRecoveryOutcome, ReadSource};

/// 诊断条目严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticSeverity {
    /// 阻断加载或保存的错误。
    Error,
    /// 非阻断告警（例如主档损坏但已从 `.bak` 滚动备份安全恢复）。
    Warning,
}

impl DiagnosticSeverity {
    /// 返回面向人类诊断输出的小写英文标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

/// 源码中的 1-based 行列定位与可选源码行上下文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticLocation {
    /// 1-based 行号。
    pub line: usize,
    /// 1-based 列号。
    pub col: usize,
    /// 触发诊断的原始文本行（去除行尾换行符）。
    pub source_line: Option<String>,
}

/// 单条结构化诊断记录（含错误码、行列号、字段路径与可执行修复建议）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RonDiagnostic {
    /// 严重级别（错误或告警）。
    pub severity: DiagnosticSeverity,
    /// 稳定机器可读错误码（例如 `RON_UNKNOWN_FIELD`、`SCENE_DANGLING_PARENT`）。
    pub code: String,
    /// 发生问题的文档名、文件路径或槽位上下文。
    pub context: String,
    /// 可选的源码 1-based 行列定位与源码行切片。
    pub location: Option<DiagnosticLocation>,
    /// 可选的逻辑字段路径（例如 `nodes["hero"].parent`）。
    pub field_path: Option<String>,
    /// 面向开发者的清晰英文问题描述。
    pub message: String,
    /// 可直接执行的英文修复建议。
    pub suggestion: String,
}

impl RonDiagnostic {
    /// 构造一条 `Error` 级别的结构化诊断。
    #[must_use]
    pub fn error(
        code: impl Into<String>,
        context: impl Into<String>,
        message: impl Into<String>,
        suggestion: impl Into<String>,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            code: code.into(),
            context: context.into(),
            location: None,
            field_path: None,
            message: message.into(),
            suggestion: suggestion.into(),
        }
    }

    /// 构造一条 `Warning` 级别的结构化诊断。
    #[must_use]
    pub fn warning(
        code: impl Into<String>,
        context: impl Into<String>,
        message: impl Into<String>,
        suggestion: impl Into<String>,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Warning,
            code: code.into(),
            context: context.into(),
            location: None,
            field_path: None,
            message: message.into(),
            suggestion: suggestion.into(),
        }
    }

    /// 附加源码 1-based 行列定位。
    #[must_use]
    pub fn with_location(mut self, location: DiagnosticLocation) -> Self {
        self.location = Some(location);
        self
    }

    /// 附加逻辑字段路径。
    #[must_use]
    pub fn with_field_path(mut self, field_path: impl Into<String>) -> Self {
        self.field_path = Some(field_path.into());
        self
    }

    /// 渲染为多行人类可读诊断文本（含源码行号与 `^` 指示符）。
    #[must_use]
    pub fn render_human_readable(&self) -> String {
        let mut out = String::new();
        out.push_str(self.severity.as_str());
        out.push('[');
        out.push_str(&self.code);
        out.push_str("] in ");
        out.push_str(&self.context);

        if let Some(loc) = &self.location {
            out.push_str(&format!(":{}:{}", loc.line, loc.col));
        }
        if let Some(path) = &self.field_path {
            out.push_str(" (field: ");
            out.push_str(path);
            out.push(')');
        }
        out.push('\n');

        if let Some(loc) = &self.location
            && let Some(src) = &loc.source_line
        {
            let line_label = loc.line.to_string();
            let gutter_pad = " ".repeat(line_label.len());
            let caret_offset = loc.col.saturating_sub(1).min(src.len());
            let caret_pad = " ".repeat(caret_offset);
            out.push_str(&format!("  {line_label} | {src}\n"));
            out.push_str(&format!("  {gutter_pad} | {caret_pad}^\n"));
        }

        out.push_str("  reason: ");
        out.push_str(&self.message);
        out.push('\n');
        out.push_str("  hint: ");
        out.push_str(&self.suggestion);
        out
    }
}

impl fmt::Display for RonDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render_human_readable())
    }
}

/// 聚合多条诊断条目的结构化报告，确保单次校验一次性汇总全部错误而非提前中止。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RonDiagnosticReport {
    diagnostics: Vec<RonDiagnostic>,
}

impl RonDiagnosticReport {
    /// 创建空的诊断报告。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 由单条诊断构造报告。
    #[must_use]
    pub fn single(diagnostic: RonDiagnostic) -> Self {
        Self {
            diagnostics: vec![diagnostic],
        }
    }

    /// 追加一条诊断记录。
    pub fn push(&mut self, diagnostic: RonDiagnostic) {
        self.diagnostics.push(diagnostic);
    }

    /// 合并另一份报告中的全部诊断记录。
    pub fn extend(&mut self, other: Self) {
        self.diagnostics.extend(other.diagnostics);
    }

    /// 返回全部诊断条目只读切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[RonDiagnostic] {
        &self.diagnostics
    }

    /// 当不存在任何 `Error` 级别诊断时返回 `true`（允许存在 `Warning`）。
    #[must_use]
    pub fn is_ok(&self) -> bool {
        !self.has_errors()
    }

    /// 判断是否包含至少一条 `Error` 级别诊断。
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diag| diag.severity == DiagnosticSeverity::Error)
    }

    /// 统计 `Error` 级别诊断数量。
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == DiagnosticSeverity::Error)
            .count()
    }

    /// 统计 `Warning` 级别诊断数量。
    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == DiagnosticSeverity::Warning)
            .count()
    }

    /// 判断报告中是否包含指定错误码的诊断条目。
    #[must_use]
    pub fn contains_code(&self, code: &str) -> bool {
        self.diagnostics.iter().any(|diag| diag.code == code)
    }

    /// 将整份报告渲染为面向人类阅读的多段诊断文本。
    #[must_use]
    pub fn render_human_readable(&self) -> String {
        if self.diagnostics.is_empty() {
            return String::from("ok: no diagnostics");
        }
        let mut out = String::new();
        for (idx, diag) in self.diagnostics.iter().enumerate() {
            if idx > 0 {
                out.push_str("\n\n");
            }
            out.push_str(&diag.render_human_readable());
        }
        out
    }
}

impl fmt::Display for RonDiagnosticReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render_human_readable())
    }
}

impl std::error::Error for RonDiagnosticReport {}

/// 严格解析 RON 文本；失败时返回带行列号、源码片段、字段路径与修复建议的 [`RonDiagnosticReport`]。
///
/// # Errors
///
/// 当输入包含语法错误、未知字段、缺失必填字段、类型不匹配、非有限浮点或超深嵌套时返回结构化诊断报告。
pub fn parse_ron_diagnosed<T: DeserializeOwned>(
    input: &str,
    context: &str,
) -> Result<T, RonDiagnosticReport> {
    parse_ron_strict(input, context).map_err(|err| {
        RonDiagnosticReport::single(diagnose_persist_error(Some(input), context, &err))
    })
}

/// 将任意 [`PersistError`] 转换为携带定位与修复建议的结构化 [`RonDiagnostic`]。
#[must_use]
pub fn diagnose_persist_error(
    source_text: Option<&str>,
    context: &str,
    err: &PersistError,
) -> RonDiagnostic {
    match err {
        PersistError::RonDecode {
            context: err_ctx,
            source,
        } => {
            let line = source.span.start.line;
            let col = source.span.start.col;
            let src_line = source_text.and_then(|text| extract_source_line(text, line));
            let inferred_field =
                source_text.and_then(|text| infer_field_name_near(text, line, col));
            let (code, field_from_err, suggestion) = classify_ron_error(&source.code);
            let field_path = field_from_err.or(inferred_field);

            let mut diag = RonDiagnostic::error(
                code,
                if err_ctx.is_empty() {
                    context
                } else {
                    err_ctx.as_str()
                },
                source.code.to_string(),
                suggestion,
            )
            .with_location(DiagnosticLocation {
                line,
                col,
                source_line: src_line,
            });
            if let Some(path) = field_path {
                diag = diag.with_field_path(path);
            }
            diag
        }
        PersistError::NonFiniteFloat {
            context: err_ctx,
            field,
            literal,
            line,
            col,
        } => {
            let src_line = source_text.and_then(|text| extract_source_line(text, *line));
            let mut diag = RonDiagnostic::error(
                "RON_NON_FINITE_FLOAT",
                if err_ctx.is_empty() {
                    context
                } else {
                    err_ctx.as_str()
                },
                format!("non-finite float literal `{literal}` is forbidden for deterministic persistence"),
                format!("Replace `{literal}` with a finite decimal number such as `0.0` or `1.0`."),
            )
            .with_location(DiagnosticLocation {
                line: *line,
                col: *col,
                source_line: src_line,
            });
            if let Some(field_name) = field {
                diag = diag.with_field_path(field_name.clone());
            }
            diag
        }
        PersistError::NestingDepthExceeded { depth, max_depth } => RonDiagnostic::error(
            "RON_NESTING_DEPTH",
            context,
            format!("container nesting depth {depth} exceeds maximum allowed depth {max_depth}"),
            format!("Flatten nested containers so nesting depth stays at or below {max_depth}."),
        ),
        PersistError::InvalidUtf8 {
            context: err_ctx,
            valid_up_to,
            message,
        } => RonDiagnostic::error(
            "RON_INVALID_UTF8",
            if err_ctx.is_empty() {
                context
            } else {
                err_ctx.as_str()
            },
            format!("invalid UTF-8 byte sequence at offset {valid_up_to}: {message}"),
            "Re-save the file using UTF-8 encoding without binary corruption.",
        ),
        PersistError::VersionTooNew { found, current } => RonDiagnostic::error(
            "SCHEMA_VERSION_TOO_NEW",
            context,
            format!("schema version {found} is newer than supported version {current}"),
            format!(
                "Upgrade the engine/editor to a build supporting schema v{found}; do not overwrite the file."
            ),
        )
        .with_field_path("schema_version"),
        PersistError::MissingMigration { from, to } => RonDiagnostic::error(
            "MIGRATION_MISSING_HOP",
            context,
            format!("no schema migration step registered from v{from} to v{to}"),
            format!("Register a migration hook for v{from} -> v{to} in MigrationRegistry before loading."),
        )
        .with_field_path("schema_version"),
        PersistError::MigrationCycle { version } => RonDiagnostic::error(
            "MIGRATION_CYCLE",
            context,
            format!("migration graph contains a cycle at schema v{version}"),
            format!("Remove cyclic migration edges involving v{version} so versions advance strictly upward."),
        ),
        PersistError::MigrationDowngrade { from, to } => RonDiagnostic::error(
            "MIGRATION_DOWNGRADE",
            context,
            format!("migration edge v{from} -> v{to} attempts to downgrade schema version"),
            format!("Ensure every registered migration targets a version strictly greater than v{from}."),
        ),
        PersistError::DuplicateMigration { from } => RonDiagnostic::error(
            "MIGRATION_DUPLICATE",
            context,
            format!("duplicate migration step registered for source schema v{from}"),
            format!("Register at most one outgoing migration step from v{from}."),
        ),
        PersistError::MigrationFailed { from, to, message } => RonDiagnostic::error(
            "MIGRATION_STEP_FAILED",
            context,
            format!("schema migration v{from} -> v{to} failed: {message}"),
            format!("Inspect the legacy payload against the v{from} schema and keep the original slot intact."),
        ),
        PersistError::ChecksumMismatch {
            kind,
            expected,
            actual,
        } => RonDiagnostic::error(
            "SLOT_CHECKSUM_MISMATCH",
            context,
            format!("{kind:?} checksum mismatch (expected {expected}, computed {actual})"),
            "The save file was corrupted or tampered with. Restore from the `.bak` backup or an earlier healthy slot without overwriting player data.",
        ),
        PersistError::TruncatedEnvelope { expected, actual } => RonDiagnostic::error(
            "SLOT_TRUNCATED",
            context,
            format!("save envelope is truncated: expected at least {expected} bytes, found {actual}"),
            "The save likely suffered an interrupted write. Recover from the `.bak` backup if present.",
        ),
        PersistError::BackupFallbackFailed { primary, backup } => RonDiagnostic::error(
            "SLOT_PRIMARY_AND_BACKUP_FAILED",
            context,
            format!("primary save failed ({primary}) and backup fallback also failed ({backup})"),
            "Preserve both `.ubnd` and `.ubnd.bak` files for inspection; do not silently clear the slot.",
        ),
        PersistError::DirectoryLockBusy { path, attempts } => RonDiagnostic::error(
            "SAVE_DIR_LOCK_BUSY",
            context,
            format!(
                "save directory write lock busy at {} after {attempts} attempt(s)",
                path.display()
            ),
            "Close any concurrent writer holding `.save.lock` or retry after the active save finishes.",
        ),
        PersistError::IndexCorrupted { path, reason } => RonDiagnostic::error(
            "SAVE_INDEX_CORRUPTED",
            context,
            format!("save slot index corrupted at {}: {reason}", path.display()),
            "Rebuild `index.ron` from on-disk `.ubnd` envelopes using `rebuild_index_from_disk`.",
        ),
        PersistError::IndexDigestMismatch { expected, actual } => RonDiagnostic::error(
            "SAVE_INDEX_DIGEST_MISMATCH",
            context,
            format!(
                "save slot index BLAKE3 digest mismatch (expected {expected}, computed {actual})"
            ),
            "Rebuild `index.ron` from on-disk `.ubnd` envelopes using `rebuild_index_from_disk`.",
        ),
        PersistError::UnsupportedIndexVersion { found, expected } => RonDiagnostic::error(
            "SAVE_INDEX_VERSION_UNSUPPORTED",
            context,
            format!("unsupported save slot index schema v{found} (expected v{expected})"),
            "Upgrade the client or rebuild `index.ron` from compatible `.ubnd` envelopes.",
        ),
        PersistError::ModStackIncompatible { report } => RonDiagnostic::error(
            "MOD_STACK_INCOMPATIBLE",
            context,
            report.to_string(),
            "Align active mods and VFS snapshot with the save slot fingerprint, or reload using ModMismatchPolicy::Warn.",
        ),
        other => RonDiagnostic::error(
            "PERSIST_ERROR",
            context,
            other.to_string(),
            "Inspect the error reason and verify the input schema, file integrity, and permissions.",
        ),
    }
}

/// 在 RON 原文中查找指定键或值片段的首次出现位置（1-based 行列号与源码行），用于为语义校验补充行号定位。
#[must_use]
pub fn locate_token_in_ron(input: &str, needle: &str) -> Option<DiagnosticLocation> {
    if needle.is_empty() {
        return None;
    }
    for (idx, line) in input.lines().enumerate() {
        if let Some(byte_col) = line.find(needle) {
            return Some(DiagnosticLocation {
                line: idx + 1,
                col: byte_col + 1,
                source_line: Some(line.trim_end_matches('\r').to_owned()),
            });
        }
    }
    None
}

/// 安全槽位读取的结构化结果，完整携带数据、恢复来源、可选迁移报告与非阻断告警诊断。
#[derive(Debug)]
pub struct SafeSlotLoadReport<T> {
    /// 成功解码与恢复后的存档结果。
    pub outcome: LoadRecoveryOutcome<T>,
    /// 若触发了版本迁移，附带迁移报告。
    pub migration_report: Option<MigrationReport>,
    /// 非阻断告警（例如主档损坏后已从 `.bak` 滚动备份恢复）。
    pub diagnostics: RonDiagnosticReport,
}

impl<T> SafeSlotLoadReport<T> {
    /// 判断本次加载是否通过 `.bak` 滚动备份恢复。
    #[must_use]
    pub const fn recovered_from_backup(&self) -> bool {
        matches!(self.outcome.source, ReadSource::BackupFallback)
    }
}

/// 带完整结构化诊断与坏档保护的安全槽位读取入口：
/// - 主档健康时直接返回数据与可选迁移报告；
/// - 主档损坏且 `.bak` 健康时自动回退至 `.bak` 恢复，并附带 `Warning` 级诊断，绝不静默清空玩家进度；
/// - 主档与 `.bak` 均不可用、或存在版本过高/缺迁移时返回带可执行建议的 [`RonDiagnosticReport`]，且保持磁盘文件原样不动。
///
/// # Errors
///
/// 当槽位名非法、文件不存在、版本不兼容或主/备双损坏时返回 [`RonDiagnosticReport`]。
pub fn load_slot_with_diagnostics<T>(
    manager: &SaveSlotManager,
    slot: &str,
    codec: &SaveCodec<T>,
) -> Result<SafeSlotLoadReport<T>, RonDiagnosticReport>
where
    T: Serialize + DeserializeOwned,
{
    let outcome = manager
        .load_slot(slot, codec)
        .map_err(|err| RonDiagnosticReport::single(diagnose_persist_error(None, slot, &err)))?;

    let mut diagnostics = RonDiagnosticReport::new();
    if outcome.recovered_from_backup() {
        let reason = outcome
            .primary_error_summary
            .as_deref()
            .unwrap_or("primary save file failed integrity verification");
        let backup_label = match outcome.backup_generation() {
            Some(2) => ".bak2 secondary backup",
            _ => ".bak backup",
        };
        diagnostics.push(RonDiagnostic::warning(
            "SLOT_RECOVERED_FROM_BACKUP",
            slot,
            format!("primary save failed ({reason}); recovered safely from {backup_label}"),
            "Save a fresh checkpoint or run `heal_slot_from_backup` once verified to promote a healthy primary file without losing player progress.",
        ));
    }

    let migration_report = if let Some(from_version) = outcome.loaded.migrated_from {
        let plan = codec.migrator().plan(from_version).ok();
        plan.map(|p| MigrationReport {
            from_version,
            target_version: codec.current_version(),
            encoding: outcome.loaded.header.encoding,
            dry_run: false,
            version_path: p.version_path,
            steps: Vec::new(),
            initial_digest: outcome.content_digest,
            final_digest: outcome.content_digest,
        })
    } else {
        None
    };

    Ok(SafeSlotLoadReport {
        outcome,
        migration_report,
        diagnostics,
    })
}

fn extract_source_line(input: &str, line: usize) -> Option<String> {
    if line == 0 {
        return None;
    }
    input
        .lines()
        .nth(line - 1)
        .map(|raw| raw.trim_end_matches('\r').to_owned())
}

fn infer_field_name_near(input: &str, line: usize, col: usize) -> Option<String> {
    let target_line = extract_source_line(input, line)?;
    let prefix = if col > 0 && col <= target_line.len() {
        &target_line[..col]
    } else {
        target_line.as_str()
    };

    if let Some(colon_idx) = prefix.rfind(':') {
        let before = prefix[..colon_idx].trim_end();
        let ident: String = before
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if !ident.is_empty() {
            return Some(ident);
        }
    }
    None
}

fn classify_ron_error(err: &ron::error::Error) -> (&'static str, Option<String>, String) {
    match err {
        ron::error::Error::NoSuchStructField {
            expected, found, ..
        } => {
            let suggestion = if expected.is_empty() {
                format!("Remove unknown field `{found}`; this struct accepts no fields.")
            } else {
                format!(
                    "Remove unknown field `{found}` or rename it to one of: {}.",
                    expected.join(", ")
                )
            };
            ("RON_UNKNOWN_FIELD", Some(found.clone()), suggestion)
        }
        ron::error::Error::MissingStructField { field, .. } => (
            "RON_MISSING_FIELD",
            Some(field.to_string()),
            format!("Add the required field `{field}` to this struct."),
        ),
        ron::error::Error::DuplicateStructField { field, .. } => (
            "RON_DUPLICATE_FIELD",
            Some(field.to_string()),
            format!("Remove the duplicate definition of field `{field}` so it appears only once."),
        ),
        ron::error::Error::NoSuchEnumVariant {
            expected, found, ..
        } => {
            let suggestion = if expected.is_empty() {
                format!("Replace invalid enum variant `{found}` with a valid schema variant.")
            } else {
                format!(
                    "Replace `{found}` with one of the valid variants: {}.",
                    expected.join(", ")
                )
            };
            ("RON_UNKNOWN_VARIANT", None, suggestion)
        }
        ron::error::Error::Eof => (
            "RON_UNEXPECTED_EOF",
            None,
            String::from(
                "Check for unclosed parentheses `()`, brackets `[]`, braces `{}`, or strings.",
            ),
        ),
        ron::error::Error::TrailingCharacters => (
            "RON_TRAILING_CHARACTERS",
            None,
            String::from("Remove unexpected trailing tokens after the root RON value."),
        ),
        ron::error::Error::ExpectedComma => (
            "RON_EXPECTED_COMMA",
            None,
            String::from("Insert a comma `,` between adjacent fields or list/map elements."),
        ),
        ron::error::Error::ExpectedMapColon => (
            "RON_EXPECTED_COLON",
            None,
            String::from("Insert a colon `:` between the field/map key and its value."),
        ),
        ron::error::Error::InvalidValueForType { expected, .. } => (
            "RON_TYPE_MISMATCH",
            None,
            format!("Provide a value matching the expected type: {expected}."),
        ),
        _ => (
            "RON_SYNTAX_ERROR",
            None,
            String::from("Fix the RON syntax at the highlighted line and column."),
        ),
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::{DiagnosticSeverity, locate_token_in_ron, parse_ron_diagnosed};

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code)]
    struct SampleDoc {
        schema_version: u32,
        name: String,
        speed: f32,
    }

    #[test]
    fn unknown_field_produces_line_col_snippet_and_suggestion() {
        let input = "(\n    schema_version: 1,\n    name: \"hero\",\n    speeed: 5.0,\n)";
        let Err(report) = parse_ron_diagnosed::<SampleDoc>(input, "hero.scene.ron") else {
            panic!("expected diagnostic report for unknown field");
        };
        assert!(report.has_errors());
        assert_eq!(report.error_count(), 1);
        assert!(report.contains_code("RON_UNKNOWN_FIELD"));
        let diag = &report.diagnostics()[0];
        assert_eq!(diag.severity, DiagnosticSeverity::Error);
        assert_eq!(diag.field_path.as_deref(), Some("speeed"));
        assert!(diag.location.is_some());
        let rendered = report.render_human_readable();
        assert!(rendered.contains("hero.scene.ron:"));
        assert!(rendered.contains("speeed"));
        assert!(rendered.contains("hint:"));
    }

    #[test]
    fn missing_field_and_non_finite_float_produce_actionable_diagnostics() {
        let missing = "(\n    schema_version: 1,\n    name: \"hero\",\n)";
        let Err(report) = parse_ron_diagnosed::<SampleDoc>(missing, "missing.ron") else {
            panic!("expected diagnostic for missing field");
        };
        assert!(report.contains_code("RON_MISSING_FIELD"));
        assert_eq!(report.diagnostics()[0].field_path.as_deref(), Some("speed"));

        let nan_input = "(\n    schema_version: 1,\n    name: \"hero\",\n    speed: NaN,\n)";
        let Err(nan_report) = parse_ron_diagnosed::<SampleDoc>(nan_input, "nan.ron") else {
            panic!("expected diagnostic for NaN");
        };
        assert!(nan_report.contains_code("RON_NON_FINITE_FLOAT"));
        assert_eq!(
            nan_report.diagnostics()[0]
                .location
                .as_ref()
                .map(|l| l.line),
            Some(4)
        );
        assert!(nan_report.render_human_readable().contains("finite"));
    }

    #[test]
    fn locate_token_finds_exact_line_and_column() {
        let text = "(\n    parent: Some(\"missing_parent\"),\n)";
        let loc = locate_token_in_ron(text, "\"missing_parent\"");
        assert!(loc.is_some());
        if let Some(loc) = loc {
            assert_eq!(loc.line, 2);
            assert_eq!(loc.col, 18);
        }
    }
}
