//! 原子化 RON 热重载校验助手与防半写文件保护。
//!
//! 本模块面向 E2 编辑器实时热改 `.scene.ron` / `.prefab.ron` 与配置表：
//! - [`validate_ron_file_atomic`] 提供安全文件读取、大小上限守卫、连续双读一致性防撕裂（防半写）、
//!   UTF-8/括号完整性预检、有限次退避重试与结构化 [`RonDiagnosticReport`] 输出；
//! - [`atomic_write_ron_file`] 通过同目录临时文件 + `sync_all` + BLAKE3 读回校验 + 原子替换写入规范化 RON；
//! - [`RonHotReloader`] 与 [`SceneHotReloader`] 严格执行事务性状态切换：任何坏文件、半写文件、
//!   语法或语义错误都只会返回 `Rejected` 并保留完整诊断，**绝不覆盖内存中当前有效的状态**。

use std::fmt;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

use serde::Serialize;
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{CanonicalRonDocument, to_canonical_ron};
use crate::diagnostics::{RonDiagnostic, RonDiagnosticReport};
use crate::envelope::{compute_content_digest, verify_content_digest};
use crate::error::{PersistError, PersistResult};
use crate::scene::{PrefabLibrary, SceneDocument};
use crate::scene_patch::ScenePatch;
use crate::storage::TEMP_FILE_SUFFIX;

/// 默认单文件热重载大小上限（16 MiB），防止误读取巨型二进制或异常文件导致 OOM。
pub const DEFAULT_HOT_RELOAD_MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

const ATOMIC_RON_PERSIST_MAX_ATTEMPTS: usize = 5;

/// 原子化 RON 热重载读取与防半写重试策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotReloadPolicy {
    /// 遇到半写、空文件、内容抖动或瞬时文件锁时的最大尝试次数（至少为 1）。
    pub max_attempts: usize,
    /// 相邻重试之间的退避时长（毫秒）。
    pub retry_delay_ms: u64,
    /// 是否要求相邻两次读取的内容 BLAKE3 摘要完全一致，以拦截编辑器非原子写入时的撕裂读。
    pub require_stable_read: bool,
    /// 允许读取的单个 RON 文件最大字节数。
    pub max_file_bytes: usize,
}

impl Default for HotReloadPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            retry_delay_ms: 10,
            require_stable_read: true,
            max_file_bytes: DEFAULT_HOT_RELOAD_MAX_FILE_BYTES,
        }
    }
}

impl HotReloadPolicy {
    /// 无等待、单次立即校验策略（适用于离线校验与确定性零休眠单元测试）。
    #[must_use]
    pub const fn immediate() -> Self {
        Self {
            max_attempts: 1,
            retry_delay_ms: 0,
            require_stable_read: false,
            max_file_bytes: DEFAULT_HOT_RELOAD_MAX_FILE_BYTES,
        }
    }

    #[must_use]
    const fn effective_attempts(self) -> usize {
        if self.max_attempts == 0 {
            1
        } else {
            self.max_attempts
        }
    }
}

/// 通过原子校验的 RON 文件读取结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRonFile<T> {
    /// 解析并通过语义校验后的值。
    pub value: T,
    /// 磁盘原始 UTF-8 字节流的 BLAKE3 摘要（用于快速去重判断文件是否变化）。
    pub raw_digest: [u8; 32],
    /// 读取的字节数。
    pub bytes_read: usize,
    /// 本次加载实际消耗的读取尝试次数（`>= 1`）。
    pub attempts: usize,
}

/// 原子化 RON 热重载失败时返回的结构化错误报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RonHotReloadError {
    /// 人类可读且机器可判定的完整诊断报告。
    pub diagnostics: RonDiagnosticReport,
    /// 失败前已执行的尝试次数。
    pub attempts: usize,
    /// 是否高度疑似外部编辑器半写/截断/撕裂读。
    pub suspected_partial_write: bool,
}

impl fmt::Display for RonHotReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.suspected_partial_write {
            write!(
                f,
                "RON hot reload failed after {} attempt(s) (suspected partial write): {}",
                self.attempts, self.diagnostics
            )
        } else {
            write!(
                f,
                "RON hot reload failed after {} attempt(s): {}",
                self.attempts, self.diagnostics
            )
        }
    }
}

impl std::error::Error for RonHotReloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.diagnostics)
    }
}

/// 单次通用 RON 热重载的执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotReloadOutcome {
    /// 磁盘文件与当前内存中已加载内容摘要完全一致，无需重建。
    Unchanged {
        /// 当前有效内容的 BLAKE3 摘要。
        digest: [u8; 32],
    },
    /// 新文件校验全部通过，已原子切换为内存当前有效状态。
    Reloaded {
        /// 新内容的 BLAKE3 摘要。
        digest: [u8; 32],
        /// 本次读取字节数。
        bytes_read: usize,
        /// 实际尝试次数。
        attempts: usize,
    },
    /// 文件读取或校验失败；内存中原有有效状态保持 100% 未变。
    Rejected {
        /// 结构化错误诊断报告。
        diagnostics: RonDiagnosticReport,
        /// 实际尝试次数。
        attempts: usize,
        /// 是否疑似半写或截断文件。
        suspected_partial_write: bool,
    },
}

/// 事务性通用 RON 热重载守卫：保存最后一份健康状态，保证坏文件永不污染内存有效状态。
#[derive(Debug, Clone)]
pub struct RonHotReloader<T> {
    current: T,
    raw_digest: [u8; 32],
    policy: HotReloadPolicy,
    last_error: Option<RonDiagnosticReport>,
    reload_count: u64,
    rejected_count: u64,
}

impl<T> RonHotReloader<T> {
    /// 以已验证的初始内存状态与内容摘要构造热重载守卫。
    #[must_use]
    pub const fn new(initial: T, raw_digest: [u8; 32], policy: HotReloadPolicy) -> Self {
        Self {
            current: initial,
            raw_digest,
            policy,
            last_error: None,
            reload_count: 0,
            rejected_count: 0,
        }
    }

    /// 从磁盘文件冷启动加载并构造热重载守卫。
    ///
    /// # Errors
    ///
    /// 当初始文件无法读取、疑似半写或未通过解析/语义校验时返回 [`RonHotReloadError`]。
    pub fn from_file<F>(
        path: &Path,
        policy: HotReloadPolicy,
        validator: F,
    ) -> Result<Self, RonHotReloadError>
    where
        F: Fn(&str, &str) -> Result<T, RonDiagnosticReport>,
    {
        let validated = validate_ron_file_atomic(path, policy, validator)?;
        Ok(Self::new(validated.value, validated.raw_digest, policy))
    }

    /// 返回当前内存中保证有效的只读状态引用。
    #[must_use]
    pub const fn current(&self) -> &T {
        &self.current
    }

    /// 返回当前内存状态对应的内容 BLAKE3 摘要。
    #[must_use]
    pub const fn raw_digest(&self) -> [u8; 32] {
        self.raw_digest
    }

    /// 返回最近一次被拒绝的热重载诊断报告（成功重载或回到一致状态后自动清空）。
    #[must_use]
    pub const fn last_error(&self) -> Option<&RonDiagnosticReport> {
        self.last_error.as_ref()
    }

    /// 返回累计成功热重载次数。
    #[must_use]
    pub const fn reload_count(&self) -> u64 {
        self.reload_count
    }

    /// 返回累计拦截并回退的坏文件次数。
    #[must_use]
    pub const fn rejected_count(&self) -> u64 {
        self.rejected_count
    }

    /// 返回当前热重载策略。
    #[must_use]
    pub const fn policy(&self) -> HotReloadPolicy {
        self.policy
    }

    /// 从内存 RON 字符串执行事务性热重载校验与切换；校验失败时当前有效状态保持原样不动。
    pub fn reload_from_str<F>(
        &mut self,
        input: &str,
        context: &str,
        validator: F,
    ) -> HotReloadOutcome
    where
        F: Fn(&str, &str) -> Result<T, RonDiagnosticReport>,
    {
        let digest = compute_content_digest(input.as_bytes());
        if digest == self.raw_digest {
            self.last_error = None;
            return HotReloadOutcome::Unchanged { digest };
        }

        if let Some(diag) = detect_partial_ron_text(input, context) {
            let report = RonDiagnosticReport::single(diag);
            self.last_error = Some(report.clone());
            self.rejected_count = self.rejected_count.saturating_add(1);
            return HotReloadOutcome::Rejected {
                diagnostics: report,
                attempts: 1,
                suspected_partial_write: true,
            };
        }

        match validator(input, context) {
            Ok(next_val) => {
                self.current = next_val;
                self.raw_digest = digest;
                self.last_error = None;
                self.reload_count = self.reload_count.saturating_add(1);
                HotReloadOutcome::Reloaded {
                    digest,
                    bytes_read: input.len(),
                    attempts: 1,
                }
            }
            Err(report) => {
                let suspected = report.contains_code("RON_UNEXPECTED_EOF");
                self.last_error = Some(report.clone());
                self.rejected_count = self.rejected_count.saturating_add(1);
                HotReloadOutcome::Rejected {
                    diagnostics: report,
                    attempts: 1,
                    suspected_partial_write: suspected,
                }
            }
        }
    }

    /// 从磁盘路径执行原子化热重载（含防半写重试与摘要去重）；任何错误都不会覆盖当前有效状态。
    pub fn reload_from_file<F>(&mut self, path: &Path, validator: F) -> HotReloadOutcome
    where
        F: Fn(&str, &str) -> Result<T, RonDiagnosticReport>,
    {
        // 若磁盘内容与当前已加载摘要一致，先快速短路（仅在策略关闭稳定读或单次确认稳定后）。
        if let Ok(bytes) = fs::read(path)
            && !bytes.is_empty()
            && bytes.len() <= self.policy.max_file_bytes
        {
            let quick_digest = compute_content_digest(&bytes);
            if quick_digest == self.raw_digest {
                self.last_error = None;
                return HotReloadOutcome::Unchanged {
                    digest: quick_digest,
                };
            }
        }

        match validate_ron_file_atomic(path, self.policy, validator) {
            Ok(validated) => {
                if validated.raw_digest == self.raw_digest {
                    self.last_error = None;
                    return HotReloadOutcome::Unchanged {
                        digest: validated.raw_digest,
                    };
                }
                self.current = validated.value;
                self.raw_digest = validated.raw_digest;
                self.last_error = None;
                self.reload_count = self.reload_count.saturating_add(1);
                HotReloadOutcome::Reloaded {
                    digest: validated.raw_digest,
                    bytes_read: validated.bytes_read,
                    attempts: validated.attempts,
                }
            }
            Err(err) => {
                self.last_error = Some(err.diagnostics.clone());
                self.rejected_count = self.rejected_count.saturating_add(1);
                HotReloadOutcome::Rejected {
                    diagnostics: err.diagnostics,
                    attempts: err.attempts,
                    suspected_partial_write: err.suspected_partial_write,
                }
            }
        }
    }
}

/// 面向 [`SceneDocument`] 的事务性热重载结果，成功时直接附带确定性 [`ScenePatch`]。
#[derive(Debug, Clone, PartialEq)]
pub enum SceneHotReloadOutcome {
    /// 磁盘文件未发生实质变化。
    Unchanged {
        /// 当前场景文档内容摘要。
        digest: [u8; 32],
    },
    /// 新场景文档通过全部解析与语义校验并已原子切换，附带 `旧场景 -> 新场景` 确定性补丁。
    Reloaded {
        /// 从上一次有效场景到本次热重载场景的结构化可逆补丁。
        patch: ScenePatch,
        /// 新内容的 BLAKE3 摘要。
        digest: [u8; 32],
        /// 本次读取字节数。
        bytes_read: usize,
        /// 实际读取尝试次数。
        attempts: usize,
    },
    /// 磁盘场景文件存在半写、语法错误或语义校验错误；内存中原有场景保持原样未动。
    Rejected {
        /// 结构化诊断报告。
        diagnostics: RonDiagnosticReport,
        /// 实际尝试次数。
        attempts: usize,
        /// 是否疑似半写或截断文件。
        suspected_partial_write: bool,
    },
}

/// 专用于 [`SceneDocument`] 的原子热重载守卫，串联防半写校验与 [`ScenePatch`] 增量产出。
#[derive(Debug, Clone)]
pub struct SceneHotReloader {
    inner: RonHotReloader<SceneDocument>,
}

impl SceneHotReloader {
    /// 以初始有效 [`SceneDocument`] 构造场景热重载守卫。
    ///
    /// # Errors
    ///
    /// 当初始场景规范化编码失败（如包含非有限浮点）时返回 [`PersistError`]。
    pub fn from_scene(scene: SceneDocument, policy: HotReloadPolicy) -> PersistResult<Self> {
        let canonical = scene.to_canonical_ron()?;
        Ok(Self {
            inner: RonHotReloader::new(scene, canonical.digest, policy),
        })
    }

    /// 从磁盘 `.scene.ron` 文件冷启动加载并构造场景热重载守卫。
    ///
    /// # Errors
    ///
    /// 当初始场景文件读取或校验失败时返回 [`RonHotReloadError`]。
    pub fn from_file(
        path: &Path,
        prefabs: Option<&PrefabLibrary>,
        policy: HotReloadPolicy,
    ) -> Result<Self, RonHotReloadError> {
        let inner = RonHotReloader::from_file(path, policy, |src, ctx| {
            SceneDocument::from_ron_str(src, ctx, prefabs)
        })?;
        Ok(Self { inner })
    }

    /// 返回当前内存中保证有效的 [`SceneDocument`]。
    #[must_use]
    pub const fn current(&self) -> &SceneDocument {
        self.inner.current()
    }

    /// 返回当前场景内容摘要。
    #[must_use]
    pub const fn raw_digest(&self) -> [u8; 32] {
        self.inner.raw_digest()
    }

    /// 返回最近一次被拒绝的热重载诊断报告。
    #[must_use]
    pub const fn last_error(&self) -> Option<&RonDiagnosticReport> {
        self.inner.last_error()
    }

    /// 返回累计成功热重载次数。
    #[must_use]
    pub const fn reload_count(&self) -> u64 {
        self.inner.reload_count()
    }

    /// 返回累计被拦截的坏文件次数。
    #[must_use]
    pub const fn rejected_count(&self) -> u64 {
        self.inner.rejected_count()
    }

    /// 从磁盘路径执行场景热重载；成功时产出 [`ScenePatch`]，失败时保持内存场景原样不动。
    pub fn reload_from_file(
        &mut self,
        path: &Path,
        prefabs: Option<&PrefabLibrary>,
    ) -> SceneHotReloadOutcome {
        let previous = self.inner.current().clone();
        match self.inner.reload_from_file(path, |src, ctx| {
            SceneDocument::from_ron_str(src, ctx, prefabs)
        }) {
            HotReloadOutcome::Unchanged { digest } => SceneHotReloadOutcome::Unchanged { digest },
            HotReloadOutcome::Reloaded {
                digest,
                bytes_read,
                attempts,
            } => {
                let patch = ScenePatch::diff(&previous, self.inner.current());
                SceneHotReloadOutcome::Reloaded {
                    patch,
                    digest,
                    bytes_read,
                    attempts,
                }
            }
            HotReloadOutcome::Rejected {
                diagnostics,
                attempts,
                suspected_partial_write,
            } => SceneHotReloadOutcome::Rejected {
                diagnostics,
                attempts,
                suspected_partial_write,
            },
        }
    }

    /// 从内存 RON 字符串执行场景热重载；成功时产出 [`ScenePatch`]，失败时保持原场景不动。
    pub fn reload_from_str(
        &mut self,
        input: &str,
        context: &str,
        prefabs: Option<&PrefabLibrary>,
    ) -> SceneHotReloadOutcome {
        let previous = self.inner.current().clone();
        match self.inner.reload_from_str(input, context, |src, ctx| {
            SceneDocument::from_ron_str(src, ctx, prefabs)
        }) {
            HotReloadOutcome::Unchanged { digest } => SceneHotReloadOutcome::Unchanged { digest },
            HotReloadOutcome::Reloaded {
                digest,
                bytes_read,
                attempts,
            } => {
                let patch = ScenePatch::diff(&previous, self.inner.current());
                SceneHotReloadOutcome::Reloaded {
                    patch,
                    digest,
                    bytes_read,
                    attempts,
                }
            }
            HotReloadOutcome::Rejected {
                diagnostics,
                attempts,
                suspected_partial_write,
            } => SceneHotReloadOutcome::Rejected {
                diagnostics,
                attempts,
                suspected_partial_write,
            },
        }
    }
}

/// 安全读取并校验磁盘 RON 文件，内置防半写保护（空文件拦截、双读摘要稳定校验、括号完整性检查与有限退避重试）。
///
/// # Errors
///
/// 当文件不存在、超出大小上限、持续处于半写状态、非合法 UTF-8 或未通过 `validator` 校验时返回 [`RonHotReloadError`]。
pub fn validate_ron_file_atomic<T, F>(
    path: &Path,
    policy: HotReloadPolicy,
    validator: F,
) -> Result<ValidatedRonFile<T>, RonHotReloadError>
where
    F: Fn(&str, &str) -> Result<T, RonDiagnosticReport>,
{
    let context = path.display().to_string();
    let max_attempts = policy.effective_attempts();
    let mut last_err: Option<RonHotReloadError> = None;

    for attempt in 1..=max_attempts {
        match try_validate_once(path, &context, policy, &validator) {
            Ok((value, raw_digest, bytes_read)) => {
                return Ok(ValidatedRonFile {
                    value,
                    raw_digest,
                    bytes_read,
                    attempts: attempt,
                });
            }
            Err(attempt_err) => {
                let should_retry = attempt_err.retryable && attempt < max_attempts;
                last_err = Some(RonHotReloadError {
                    diagnostics: attempt_err.diagnostics,
                    attempts: attempt,
                    suspected_partial_write: attempt_err.suspected_partial_write,
                });
                if should_retry {
                    if policy.retry_delay_ms > 0 {
                        thread::sleep(Duration::from_millis(policy.retry_delay_ms));
                    }
                    continue;
                }
                break;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| RonHotReloadError {
        diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
            "RON_HOT_RELOAD_FAILED",
            context,
            "failed to validate RON file for hot reload",
            "Verify the file exists, is readable UTF-8, and conforms to the expected schema.",
        )),
        attempts: max_attempts,
        suspected_partial_write: false,
    }))
}

/// 将任意可序列化值编码为规范化 RON，并通过同目录临时文件 + `sync_all` + BLAKE3 读回校验原子写入磁盘。
///
/// 配合 [`validate_ron_file_atomic`] 可从写入端彻底消除编辑器保存时的半写窗口。
///
/// # Errors
///
/// 当编码失败、目录创建失败、落盘校验失败或原子替换重试耗尽时返回 [`PersistError`]。
pub fn atomic_write_ron_file<T: Serialize>(
    path: &Path,
    value: &T,
) -> PersistResult<CanonicalRonDocument> {
    let canonical = to_canonical_ron(value)?;
    let bytes = canonical.as_bytes();
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| PersistError::io("create_dir_all", parent, err))?;

    let mut temp = Builder::new()
        .prefix(".ron-")
        .suffix(TEMP_FILE_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| PersistError::io("create_temp_ron", parent, err))?;
    temp.write_all(bytes)
        .map_err(|err| PersistError::io("write_temp_ron", path, err))?;
    temp.flush()
        .map_err(|err| PersistError::io("flush_temp_ron", path, err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| PersistError::io("fsync_temp_ron", path, err))?;

    let mut verify_buf = Vec::with_capacity(bytes.len());
    temp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|err| PersistError::io("seek_temp_ron", path, err))?;
    temp.as_file_mut()
        .read_to_end(&mut verify_buf)
        .map_err(|err| PersistError::io("verify_read_temp_ron", path, err))?;
    verify_content_digest(&verify_buf, &canonical.digest)?;

    persist_ron_temp_with_retry(temp, path)?;
    sync_dir_best_effort(parent);
    Ok(canonical)
}

struct AttemptError {
    diagnostics: RonDiagnosticReport,
    suspected_partial_write: bool,
    retryable: bool,
}

fn try_validate_once<T, F>(
    path: &Path,
    context: &str,
    policy: HotReloadPolicy,
    validator: &F,
) -> Result<(T, [u8; 32], usize), AttemptError>
where
    F: Fn(&str, &str) -> Result<T, RonDiagnosticReport>,
{
    let meta = fs::metadata(path).map_err(|err| {
        let retryable = matches!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::Interrupted
        );
        AttemptError {
            diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
                "RON_IO_ERROR",
                context,
                format!("failed to read file metadata: {err}"),
                "Ensure the RON file exists and is readable by the editor/runtime process.",
            )),
            suspected_partial_write: retryable,
            retryable,
        }
    })?;

    let declared_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if declared_len > policy.max_file_bytes {
        return Err(AttemptError {
            diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
                "RON_FILE_TOO_LARGE",
                context,
                format!(
                    "RON file size {declared_len} bytes exceeds hot-reload limit ({} bytes)",
                    policy.max_file_bytes
                ),
                "Split oversized scene/prefab assets or raise HotReloadPolicy::max_file_bytes.",
            )),
            suspected_partial_write: false,
            retryable: false,
        });
    }

    let first_bytes = fs::read(path).map_err(|err| {
        let retryable = matches!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::Interrupted
        );
        AttemptError {
            diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
                "RON_IO_ERROR",
                context,
                format!("failed to read RON file: {err}"),
                "Ensure the file is not locked exclusively and retry saving.",
            )),
            suspected_partial_write: retryable,
            retryable,
        }
    })?;

    if first_bytes.len() > policy.max_file_bytes {
        return Err(AttemptError {
            diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
                "RON_FILE_TOO_LARGE",
                context,
                format!(
                    "RON file size {} bytes exceeds hot-reload limit ({} bytes)",
                    first_bytes.len(),
                    policy.max_file_bytes
                ),
                "Split oversized scene/prefab assets or raise HotReloadPolicy::max_file_bytes.",
            )),
            suspected_partial_write: false,
            retryable: false,
        });
    }

    let first_digest = compute_content_digest(&first_bytes);
    if policy.require_stable_read {
        let second_bytes = fs::read(path).map_err(|err| AttemptError {
            diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
                "RON_IO_ERROR",
                context,
                format!("failed to verify stable RON read: {err}"),
                "Wait for the external editor to finish saving and retry.",
            )),
            suspected_partial_write: true,
            retryable: true,
        })?;
        let second_digest = compute_content_digest(&second_bytes);
        if second_digest != first_digest {
            return Err(AttemptError {
                diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
                    "RON_UNSTABLE_PARTIAL_WRITE",
                    context,
                    "file contents changed between consecutive stability reads (suspected in-progress write)",
                    "Use atomic save or wait for the writer to flush before hot-reloading.",
                )),
                suspected_partial_write: true,
                retryable: true,
            });
        }
    }

    let text = std::str::from_utf8(&first_bytes).map_err(|err| AttemptError {
        diagnostics: RonDiagnosticReport::single(RonDiagnostic::error(
            "RON_INVALID_UTF8",
            context,
            format!(
                "invalid UTF-8 byte sequence at offset {}: {err}",
                err.valid_up_to()
            ),
            "Re-save the RON document as valid UTF-8 text without binary corruption.",
        )),
        suspected_partial_write: true,
        retryable: true,
    })?;

    if let Some(partial_diag) = detect_partial_ron_text(text, context) {
        return Err(AttemptError {
            diagnostics: RonDiagnosticReport::single(partial_diag),
            suspected_partial_write: true,
            retryable: true,
        });
    }

    match validator(text, context) {
        Ok(value) => Ok((value, first_digest, first_bytes.len())),
        Err(report) => {
            let eof = report.contains_code("RON_UNEXPECTED_EOF");
            Err(AttemptError {
                diagnostics: report,
                suspected_partial_write: eof,
                retryable: eof,
            })
        }
    }
}

/// 轻量扫描 RON 文本，拦截空文件、未闭合字符串或未闭合括号/花括号/方括号等典型半写文件。
fn detect_partial_ron_text(input: &str, context: &str) -> Option<RonDiagnostic> {
    if input.trim().is_empty() {
        return Some(RonDiagnostic::error(
            "RON_PARTIAL_EMPTY_FILE",
            context,
            "RON file is empty or whitespace-only (suspected truncated or in-progress write)",
            "Wait for the file write to finish or restore the document from a valid backup.",
        ));
    }

    let bytes = input.as_bytes();
    let mut i = 0_usize;
    let mut parens: i32 = 0;
    let mut brackets: i32 = 0;
    let mut braces: i32 = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // 单行注释 `// ...`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // 块注释 `/* ... */`（支持嵌套）
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1_usize;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Some(RonDiagnostic::error(
                    "RON_PARTIAL_UNCLOSED_COMMENT",
                    context,
                    "unterminated block comment `/* ...` (suspected truncated or half-written file)",
                    "Close the block comment with `*/` or wait for the editor write to complete.",
                ));
            }
            continue;
        }

        // 双引号字符串
        if b == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Some(RonDiagnostic::error(
                    "RON_PARTIAL_UNTERMINATED_STRING",
                    context,
                    "unterminated string literal (suspected truncated or half-written file)",
                    "Close the string with `\"` or wait for the file write to finish.",
                ));
            }
            continue;
        }

        match b {
            b'(' => parens += 1,
            b')' => parens -= 1,
            b'[' => brackets += 1,
            b']' => brackets -= 1,
            b'{' => braces += 1,
            b'}' => braces -= 1,
            _ => {}
        }
        i += 1;
    }

    if parens > 0 || brackets > 0 || braces > 0 {
        return Some(RonDiagnostic::error(
            "RON_PARTIAL_UNCLOSED_DELIMITER",
            context,
            format!(
                "unclosed RON delimiters detected (unclosed `(`={parens}, `[`={brackets}, `{{`={braces}); suspected half-written file"
            ),
            "Close all open delimiters or wait for the external editor to finish flushing the file.",
        ));
    }

    None
}

fn persist_ron_temp_with_retry(mut temp: NamedTempFile, target: &Path) -> PersistResult<()> {
    for attempt in 0..ATOMIC_RON_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(_) => return Ok(()),
            Err(persist_err) => {
                let retryable = matches!(
                    persist_err.error.kind(),
                    std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::AlreadyExists
                        | std::io::ErrorKind::Interrupted
                );
                if retryable && attempt + 1 < ATOMIC_RON_PERSIST_MAX_ATTEMPTS {
                    temp = persist_err.file;
                    let backoff_ms = 5_u64.saturating_mul(u64::try_from(attempt + 1).unwrap_or(1));
                    thread::sleep(Duration::from_millis(backoff_ms));
                } else {
                    return Err(PersistError::io(
                        "atomic_persist_ron",
                        target,
                        persist_err.error,
                    ));
                }
            }
        }
    }
    Err(PersistError::io(
        "atomic_persist_ron",
        target,
        std::io::Error::other("exhausted atomic RON persist retries"),
    ))
}

#[cfg(unix)]
fn sync_dir_best_effort(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir_best_effort(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{HotReloadPolicy, SceneHotReloadOutcome, SceneHotReloader, atomic_write_ron_file};
    use crate::scene::{ComponentData, PropertyValue, SceneDocument, SceneNode};

    fn make_scene(title: &str, gravity: f64) -> SceneDocument {
        let mut scene = SceneDocument::new("levels/test_arena", title);
        let mut root = SceneNode::new("root", "WorldRoot");
        root.components.insert(
            String::from("Physics"),
            ComponentData::new().with_field("gravity", PropertyValue::Float(gravity)),
        );
        scene.insert_node(root);
        scene
    }

    #[test]
    fn bad_and_truncated_ron_never_overwrite_valid_in_memory_scene() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("TempDir failed");
        };
        let scene_path = temp_dir.path().join("arena.scene.ron");
        let initial = make_scene("Arena V1", -9.81);
        assert!(atomic_write_ron_file(&scene_path, &initial).is_ok());

        let Ok(mut reloader) =
            SceneHotReloader::from_file(&scene_path, None, HotReloadPolicy::immediate())
        else {
            panic!("initial scene load must succeed");
        };
        assert_eq!(reloader.current(), &initial);

        // 1. 模拟半写/截断文件：必须被拦截且标记 suspected_partial_write，内存状态不受影响。
        let Ok(full_ron) = fs::read_to_string(&scene_path) else {
            panic!("read scene failed");
        };
        let half = &full_ron[..full_ron.len() / 2];
        assert!(fs::write(&scene_path, half).is_ok());

        let half_outcome = reloader.reload_from_file(&scene_path, None);
        assert!(matches!(
            half_outcome,
            SceneHotReloadOutcome::Rejected {
                suspected_partial_write: true,
                ..
            }
        ));
        assert_eq!(reloader.current(), &initial);
        assert_eq!(reloader.rejected_count(), 1);
        assert!(reloader.last_error().is_some());

        // 2. 模拟空文件（编辑器先 truncate 尚未 write）：同样必须拦截且保持原内存状态。
        assert!(fs::write(&scene_path, "").is_ok());
        let empty_outcome = reloader.reload_from_file(&scene_path, None);
        assert!(matches!(
            empty_outcome,
            SceneHotReloadOutcome::Rejected {
                suspected_partial_write: true,
                ..
            }
        ));
        assert_eq!(reloader.current(), &initial);
        assert_eq!(reloader.rejected_count(), 2);

        // 3. 写入合法新版本：热重载成功、产出可逆 ScenePatch、清除 last_error。
        let updated = make_scene("Arena V2", -12.5);
        assert!(atomic_write_ron_file(&scene_path, &updated).is_ok());
        let ok_outcome = reloader.reload_from_file(&scene_path, None);
        let SceneHotReloadOutcome::Reloaded { patch, .. } = ok_outcome else {
            panic!("valid updated scene must reload cleanly");
        };
        assert_eq!(reloader.current(), &updated);
        assert_eq!(reloader.reload_count(), 1);
        assert!(reloader.last_error().is_none());
        assert_eq!(patch.apply(&initial).ok(), Some(updated.clone()));
        assert_eq!(patch.invert().apply(&updated).ok(), Some(initial));

        // 4. 未修改再次重载：返回 Unchanged，零抖动。
        assert!(matches!(
            reloader.reload_from_file(&scene_path, None),
            SceneHotReloadOutcome::Unchanged { .. }
        ));
    }

    #[test]
    fn ron_hot_reload_error_implements_display_and_std_error() {
        use std::error::Error;

        use super::RonHotReloadError;
        use crate::diagnostics::{RonDiagnostic, RonDiagnosticReport};

        fn propagate(result: Result<(), RonHotReloadError>) -> Result<(), Box<dyn Error>> {
            result?;
            Ok(())
        }

        let report = RonDiagnosticReport::single(RonDiagnostic::error(
            "RON_SYNTAX_ERROR",
            "arena.scene.ron",
            "unexpected EOF",
            "save the complete RON document",
        ));

        let err = RonHotReloadError {
            diagnostics: report.clone(),
            attempts: 3,
            suspected_partial_write: false,
        };
        let rendered = err.to_string();
        assert!(rendered.contains("RON hot reload failed after 3 attempt(s):"));
        assert!(!rendered.contains("suspected partial write"));
        assert!(rendered.contains("RON_SYNTAX_ERROR"));
        let Some(source) = err.source() else {
            panic!("source must expose RonDiagnosticReport");
        };
        assert_eq!(source.to_string(), report.to_string());
        assert!(propagate(Err(err)).is_err());

        let partial = RonHotReloadError {
            diagnostics: report,
            attempts: 4,
            suspected_partial_write: true,
        };
        let partial_rendered = partial.to_string();
        assert!(partial_rendered.contains("after 4 attempt(s) (suspected partial write):"));
        assert!(partial.source().is_some());
    }
}
