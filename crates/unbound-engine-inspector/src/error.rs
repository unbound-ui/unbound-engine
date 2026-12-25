//! `unbound-engine-inspector` 统一错误类型定义。

use std::fmt;

use unbound_engine_assets::AssetError;
use unbound_engine_core::InspectError;

/// 检视器观测、属性读写、撤销重做、PIE 生命周期、失步二分、时间线编解码与序列化错误。
#[derive(Debug, Clone, PartialEq)]
pub enum InspectorError {
    /// 目标实体句柄无效或已销毁。
    EntityNotFound {
        /// 实体编码位（`Entity::to_bits().get()`）。
        entity_bits: u64,
    },
    /// 组件类型未注册到 [`crate::InspectorComponentRegistry`]。
    UnregisteredComponent {
        /// 请求的组件类型名。
        component: String,
    },
    /// 目标实体未挂载指定组件。
    MissingComponent {
        /// 实体编码位。
        entity_bits: u64,
        /// 缺失的组件名。
        component: String,
    },
    /// 底层 `#[derive(Inspectable)]` 字段校验或读写失败。
    Inspect(InspectError),
    /// 场景/预制体序列化或展开失败。
    Asset(String),
    /// JSON/RON 快照或布局序列化/反序列化失败。
    Serialization {
        /// 格式名称（`"json"` / `"ron"`）。
        format: &'static str,
        /// 错误详情。
        message: String,
    },
    /// PIE 生命周期状态机非法调用。
    InvalidPieState {
        /// 期望状态描述。
        expected: &'static str,
        /// 当前状态描述。
        actual: &'static str,
    },
    /// 布局树校验或恢复失败。
    LayoutValidation {
        /// 校验失败详情。
        message: String,
    },
    /// `.replay` 失步二分输入或分层哈希校验失败。
    BisectValidation {
        /// 校验失败详情。
        message: String,
    },
    /// 时间线增量压缩编码、解码、随机定位或诊断导出校验失败。
    TimelineCodec {
        /// 错误分类标识（如 `"unsupported_version"` / `"corrupt_payload"` / `"truncated_input"` / `"tick_out_of_range"` / `"invalid_timeline"`）。
        kind: &'static str,
        /// 错误详情。
        message: String,
    },
}

impl fmt::Display for InspectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntityNotFound { entity_bits } => {
                write!(f, "entity {entity_bits} does not exist")
            }
            Self::UnregisteredComponent { component } => {
                write!(f, "component `{component}` is not registered in inspector")
            }
            Self::MissingComponent {
                entity_bits,
                component,
            } => write!(
                f,
                "entity {entity_bits} does not have component `{component}`"
            ),
            Self::Inspect(err) => write!(f, "inspect error: {err}"),
            Self::Asset(message) => write!(f, "asset error: {message}"),
            Self::Serialization { format, message } => {
                write!(f, "{format} serialization error: {message}")
            }
            Self::InvalidPieState { expected, actual } => {
                write!(f, "invalid PIE state: expected {expected}, got {actual}")
            }
            Self::LayoutValidation { message } => {
                write!(f, "dock layout validation error: {message}")
            }
            Self::BisectValidation { message } => {
                write!(f, "replay bisect validation error: {message}")
            }
            Self::TimelineCodec { kind, message } => {
                write!(f, "timeline codec error ({kind}): {message}")
            }
        }
    }
}

impl std::error::Error for InspectorError {}

impl From<InspectError> for InspectorError {
    fn from(value: InspectError) -> Self {
        Self::Inspect(value)
    }
}

impl From<AssetError> for InspectorError {
    fn from(value: AssetError) -> Self {
        Self::Asset(value.to_string())
    }
}
