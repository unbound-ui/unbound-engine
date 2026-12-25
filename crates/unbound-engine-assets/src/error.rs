//! 资产子系统统一错误类型与校验模式定义。
//!
//! 遵循纯 CPU 无头零 `panic!` 原则，所有解析、索引、Cook 与热重载失败
//! 均通过结构化 [`AssetError`] 返回。

use std::fmt;

use crate::uid::AssetUid;

/// 资产管线校验严格度模式。
///
/// 对齐 M2/M3 质量基线：开发态宽容降级，发布态 Cook 严苛阻断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationMode {
    /// 开发模式：遇到坏 `.meta` 或孤儿覆写时记录告警并尝试安全兜底。
    #[default]
    Dev,
    /// 发布态离线 Cook 门禁：任何缺文件、坏 `.meta`、重复 UID 或非法覆写均返回错误。
    ShipCook,
}

/// 资产校验告警或错误级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationSeverity {
    /// 可恢复告警（例如孤儿 `LocalId` 覆写或缺失 `.meta` 兜底）。
    Warning,
    /// 阻断级错误（例如重复 `AssetUid`、损坏 `.meta` 或循环 Prefab）。
    Error,
}

/// 单条可机检资产校验诊断记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    /// 问题严重级别。
    pub severity: ValidationSeverity,
    /// 关联的资产唯一标识（若可解析）。
    pub uid: Option<AssetUid>,
    /// 关联的规范化相对资产路径。
    pub path: String,
    /// 英文结构化错误说明。
    pub message: String,
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.severity {
            ValidationSeverity::Warning => "warning",
            ValidationSeverity::Error => "error",
        };
        if let Some(uid) = self.uid {
            write!(f, "[{level}] {} ({uid}): {}", self.path, self.message)
        } else {
            write!(f, "[{level}] {}: {}", self.path, self.message)
        }
    }
}

/// 资产管线、VFS、Cook 打包与 Scene/Prefab 序列化统一错误枚举。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetError {
    /// 文件系统或字节读取 I/O 错误。
    Io {
        /// 触发错误的路径。
        path: String,
        /// 具体错误文本。
        message: String,
    },
    /// 请求的资产引用无法在索引或存储中解析。
    NotFound {
        /// 请求的 UID 或路径描述。
        reference: String,
    },
    /// `.meta` 边车文件语法损坏、版本不兼容或字段非法。
    InvalidMeta {
        /// 边车或资产路径。
        path: String,
        /// 具体失败原因。
        message: String,
    },
    /// 检测到多个不同资产共享同一个 `AssetUid`。
    DuplicateUid {
        /// 冲突的 `AssetUid`。
        uid: AssetUid,
        /// 首个占用的资产路径。
        first_path: String,
        /// 后续冲突的资产路径。
        second_path: String,
    },
    /// 路径非法（例如包含路径穿越 `..`）或不受支持的格式。
    InvalidPath {
        /// 原始路径文本。
        path: String,
        /// 非法原因。
        message: String,
    },
    /// 请求加载的目标类型与已注册加载器或资产槽类型不匹配。
    TypeMismatch {
        /// 资产标识。
        uid: AssetUid,
        /// 期望类型名。
        expected: &'static str,
        /// 实际类型名。
        actual: &'static str,
    },
    /// 对应类型尚未注册 [`crate::loader::AssetLoader`]。
    MissingLoader {
        /// 缺失加载器的 Rust 类型名。
        type_name: &'static str,
    },
    /// 资产内容反序列化或格式校验失败。
    Deserialize {
        /// 资产路径。
        path: String,
        /// 解析失败详情。
        message: String,
    },
    /// 资产内容序列化失败。
    Serialize {
        /// 序列化失败详情。
        message: String,
    },
    /// Schema 版本不受当前引擎支持。
    UnsupportedSchemaVersion {
        /// 资产或文档类别名。
        kind: &'static str,
        /// 期望版本号。
        expected: u32,
        /// 实际读取到的版本号。
        found: u32,
    },
    /// Ship Cook 二进制包头损坏或越界。
    InvalidCookArchive {
        /// 失败详情。
        message: String,
    },
    /// Ship Cook 资产条目的 CRC32 校验和不匹配。
    ChecksumMismatch {
        /// 条目路径。
        path: String,
        /// 期望 CRC32 值。
        expected: u32,
        /// 实际计算 CRC32 值。
        actual: u32,
    },
    /// 嵌套 Prefab 引用形成循环依赖（例如 `A -> B -> A`）。
    PrefabCycle {
        /// 循环引用链路。
        chain: Vec<String>,
    },
    /// Cyclic dependency detected in the asset dependency graph (e.g. `A -> B -> A`).
    DependencyCycle {
        /// Deterministic closed [`AssetUid`] cycle chain (matching first and last elements).
        chain: Vec<AssetUid>,
    },
    /// 稀疏覆写指向不存在的目标 `LocalId` 或组件。
    UnknownOverrideTarget {
        /// 孤儿目标 `LocalId`。
        local_id: u64,
        /// 目标组件名。
        component: String,
    },
    /// 经由 `Inspectable` 读写组件字段失败。
    Inspect {
        /// 字段名。
        field: String,
        /// 失败详情。
        message: String,
    },
    /// 批量校验（如 `ShipCook` 模式）发现阻断性问题。
    ValidationFailed {
        /// 全部校验诊断记录。
        issues: Vec<ValidationIssue>,
    },
}

impl AssetError {
    /// 从标准库 I/O 错误构造 [`AssetError::Io`]。
    #[must_use]
    pub fn io(path: impl Into<String>, err: &std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for AssetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "asset io error at `{path}`: {message}"),
            Self::NotFound { reference } => write!(f, "asset not found: `{reference}`"),
            Self::InvalidMeta { path, message } => {
                write!(f, "invalid asset meta at `{path}`: {message}")
            }
            Self::DuplicateUid {
                uid,
                first_path,
                second_path,
            } => write!(
                f,
                "duplicate asset uid `{uid}` shared by `{first_path}` and `{second_path}`"
            ),
            Self::InvalidPath { path, message } => {
                write!(f, "invalid asset path `{path}`: {message}")
            }
            Self::TypeMismatch {
                uid,
                expected,
                actual,
            } => write!(
                f,
                "asset `{uid}` type mismatch: expected `{expected}`, got `{actual}`"
            ),
            Self::MissingLoader { type_name } => {
                write!(f, "no asset loader registered for `{type_name}`")
            }
            Self::Deserialize { path, message } => {
                write!(f, "failed to deserialize asset `{path}`: {message}")
            }
            Self::Serialize { message } => write!(f, "failed to serialize asset: {message}"),
            Self::UnsupportedSchemaVersion {
                kind,
                expected,
                found,
            } => write!(
                f,
                "unsupported {kind} schema version: expected {expected}, found {found}"
            ),
            Self::InvalidCookArchive { message } => {
                write!(f, "invalid ship cook archive: {message}")
            }
            Self::ChecksumMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "checksum mismatch for `{path}`: expected {expected:#010x}, got {actual:#010x}"
            ),
            Self::PrefabCycle { chain } => {
                write!(
                    f,
                    "cyclic prefab reference detected: {}",
                    chain.join(" -> ")
                )
            }
            Self::DependencyCycle { chain } => {
                let rendered: Vec<String> = chain.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "cyclic asset dependency detected: {}",
                    rendered.join(" -> ")
                )
            }
            Self::UnknownOverrideTarget {
                local_id,
                component,
            } => write!(
                f,
                "override target local_id `{local_id}` component `{component}` not found"
            ),
            Self::Inspect { field, message } => {
                write!(f, "inspectable field `{field}` error: {message}")
            }
            Self::ValidationFailed { issues } => {
                write!(f, "asset validation failed with {} issue(s)", issues.len())
            }
        }
    }
}

impl std::error::Error for AssetError {}
