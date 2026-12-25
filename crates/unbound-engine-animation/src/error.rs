//! 动画子系统错误类型定义。

use std::fmt;

/// 动画子系统统一错误枚举。
#[derive(Debug, Clone, PartialEq)]
pub enum AnimationError {
    /// glTF 文档或二进制块解析失败。
    GltfParse(String),
    /// glTF 缓冲区索引缺失或超出范围。
    MissingBuffer {
        /// 缺失的缓冲区索引。
        buffer_index: usize,
    },
    /// glTF 访问器数据非法或长度不匹配。
    InvalidAccessor {
        /// 英文错误原因描述。
        reason: String,
    },
    /// glTF 文档中未包含任何蒙皮定义。
    NoSkinsFound,
    /// 请求的蒙皮索引越界。
    InvalidSkinIndex {
        /// 请求的索引。
        index: usize,
        /// 实际蒙皮数量。
        count: usize,
    },
    /// 骨骼关节列表为空。
    EmptySkeleton,
    /// 骨骼父节点索引越界或指向自身。
    InvalidParentIndex {
        /// 当前关节索引。
        joint: usize,
        /// 非法的父关节索引。
        parent: usize,
    },
    /// 骨骼层级中存在循环引用。
    CycleInSkeleton {
        /// 检测到循环的关节索引。
        joint: usize,
    },
    /// Inverse Bind Matrices 数量与关节数量不一致。
    InverseBindMatrixCountMismatch {
        /// 关节数量。
        joints: usize,
        /// IBM 矩阵数量。
        matrices: usize,
    },
    /// 关节索引越界。
    InvalidJointIndex {
        /// 请求的关节索引。
        index: usize,
        /// 骨骼关节总数。
        joint_count: usize,
    },
    /// 动画剪辑索引越界。
    InvalidClipIndex {
        /// 请求的剪辑索引。
        index: usize,
        /// 剪辑总数。
        clip_count: usize,
    },
    /// 动画层索引越界。
    InvalidLayerIndex {
        /// 请求的层索引。
        index: usize,
        /// 动画层总数。
        layer_count: usize,
    },
    /// 动画剪辑时长非法（非有限数或为负）。
    InvalidClipDuration(f32),
    /// 未找到指定名称的骨骼。
    BoneNotFound(String),
    /// 补间时长非法（非有限数或小于等于零）。
    InvalidTweenDuration(f32),
    /// 补间目标类型与起止值类型不匹配。
    TweenValueTypeMismatch {
        /// 目标期望的值类型名称。
        expected: &'static str,
        /// 实际提供的值类型名称。
        actual: &'static str,
    },
    /// 全局 SSBO 骨骼矩阵池索引或数量超出 `u32` 可寻址上限。
    PaletteOverflow {
        /// 当前池起始偏移。
        offset: usize,
        /// 本次待追加的关节数量。
        count: usize,
    },
    /// Bone mask length does not match the target skeleton joint count.
    InvalidBoneMaskLength {
        /// Number of weights in the bone mask.
        mask_len: usize,
        /// Number of joints in the target skeleton.
        joint_count: usize,
    },
    /// 动画状态机中未找到指定名称的状态。
    StateNotFound(String),
}

impl fmt::Display for AnimationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GltfParse(msg) => write!(f, "failed to parse glTF asset: {msg}"),
            Self::MissingBuffer { buffer_index } => {
                write!(f, "missing glTF buffer at index {buffer_index}")
            }
            Self::InvalidAccessor { reason } => write!(f, "invalid glTF accessor: {reason}"),
            Self::NoSkinsFound => write!(f, "no skins found in glTF document"),
            Self::InvalidSkinIndex { index, count } => {
                write!(f, "skin index {index} out of bounds for {count} skins")
            }
            Self::EmptySkeleton => write!(f, "skeleton must contain at least one joint"),
            Self::InvalidParentIndex { joint, parent } => {
                write!(f, "joint {joint} has invalid parent index {parent}")
            }
            Self::CycleInSkeleton { joint } => {
                write!(f, "cycle detected in skeleton hierarchy at joint {joint}")
            }
            Self::InverseBindMatrixCountMismatch { joints, matrices } => {
                write!(
                    f,
                    "inverse bind matrix count {matrices} does not match joint count {joints}"
                )
            }
            Self::InvalidJointIndex { index, joint_count } => {
                write!(
                    f,
                    "joint index {index} out of bounds for skeleton with {joint_count} joints"
                )
            }
            Self::InvalidClipIndex { index, clip_count } => {
                write!(
                    f,
                    "clip index {index} out of bounds for player with {clip_count} clips"
                )
            }
            Self::InvalidLayerIndex { index, layer_count } => {
                write!(
                    f,
                    "layer index {index} out of bounds for player with {layer_count} layers"
                )
            }
            Self::InvalidClipDuration(duration) => {
                write!(f, "invalid clip duration: {duration}")
            }
            Self::BoneNotFound(name) => write!(f, "bone not found in skeleton: {name}"),
            Self::InvalidTweenDuration(duration) => {
                write!(
                    f,
                    "tween duration must be finite and positive, got {duration}"
                )
            }
            Self::TweenValueTypeMismatch { expected, actual } => {
                write!(
                    f,
                    "tween value type mismatch: expected {expected}, got {actual}"
                )
            }
            Self::PaletteOverflow { offset, count } => {
                write!(
                    f,
                    "skinning palette overflow at offset {offset} with {count} joints"
                )
            }
            Self::InvalidBoneMaskLength {
                mask_len,
                joint_count,
            } => {
                write!(
                    f,
                    "bone mask length {mask_len} does not match skeleton joint count {joint_count}"
                )
            }
            Self::StateNotFound(name) => write!(f, "animation state not found: {name}"),
        }
    }
}

impl std::error::Error for AnimationError {}
