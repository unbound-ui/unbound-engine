use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum AnimationError {
    GltfParse(String),
    MissingBuffer {
        buffer_index: usize,
    },
    InvalidAccessor {
        reason: String,
    },
    NoSkinsFound,
    InvalidSkinIndex {
        index: usize,
        count: usize,
    },
    EmptySkeleton,
    InvalidParentIndex {
        joint: usize,
        parent: usize,
    },
    CycleInSkeleton {
        joint: usize,
    },
    InverseBindMatrixCountMismatch {
        joints: usize,
        matrices: usize,
    },
    InvalidJointIndex {
        index: usize,
        joint_count: usize,
    },
    InvalidClipIndex {
        index: usize,
        clip_count: usize,
    },
    InvalidLayerIndex {
        index: usize,
        layer_count: usize,
    },
    InvalidClipDuration(f32),
    BoneNotFound(String),
    InvalidTweenDuration(f32),
    TweenValueTypeMismatch {
        expected: &'static str,
        actual: &'static str,
    },
    PaletteOverflow {
        offset: usize,
        count: usize,
    },
    InvalidBoneMaskLength {
        mask_len: usize,
        joint_count: usize,
    },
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
