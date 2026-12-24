//! 零反射开销静态字段元数据契约与动态读写访问器。
//!
//! 配合 `#[derive(Inspectable)]` 宏使用，为 `assets` 序列化与 `inspector` 属性面板
//! 提供编译期静态元数据表及类型安全的字段级读写接口。
//!
//! # 编译失败（compile-fail）校验用例
//!
//! 枚举不受支持：
//! ```compile_fail
//! use unbound_engine_core::Inspectable;
//!
//! #[derive(Inspectable)]
//! enum BadEnum {
//!     A,
//!     B,
//! }
//! ```
//!
//! 元组结构体不受支持：
//! ```compile_fail
//! use unbound_engine_core::Inspectable;
//!
//! #[derive(Inspectable)]
//! struct BadTuple(f32, f32);
//! ```
//!
//! `min > max` 范围倒置在编译期报错：
//! ```compile_fail
//! use unbound_engine_core::Inspectable;
//!
//! #[derive(Inspectable)]
//! struct BadRange {
//!     #[inspect(min = 10.0, max = 5.0)]
//!     speed: f32,
//! }
//! ```
//!
//! 非正数步长 `step <= 0.0` 在编译期报错：
//! ```compile_fail
//! use unbound_engine_core::Inspectable;
//!
//! #[derive(Inspectable)]
//! struct BadStep {
//!     #[inspect(step = 0.0)]
//!     weight: f32,
//! }
//! ```
//!
//! 未知 `#[inspect(...)]` 属性键在编译期报错：
//! ```compile_fail
//! use unbound_engine_core::Inspectable;
//!
//! #[derive(Inspectable)]
//! struct BadAttr {
//!     #[inspect(unknown_flag = 1)]
//!     value: i32,
//! }
//! ```

use std::fmt;

use crate::math::{Quat, Vec2, Vec3};

/// 字段数值范围与步长约束元数据。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NumericRange {
    /// 允许的最小值（包含）。
    pub min: Option<f64>,
    /// 允许的最大值（包含）。
    pub max: Option<f64>,
    /// 编辑器拖拽或步进调整的推荐步长。
    pub step: Option<f64>,
}

/// 可检视字段的静态类型分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    /// 布尔值。
    Bool,
    /// 32 位有符号整数。
    I32,
    /// 64 位有符号整数。
    I64,
    /// 32 位无符号整数。
    U32,
    /// 64 位无符号整数。
    U64,
    /// 平台指针宽度无符号整数。
    Usize,
    /// 单精度浮点数。
    F32,
    /// 双精度浮点数。
    F64,
    /// UTF-8 字符串。
    String,
    /// `glam::Vec2` 二维向量。
    Vec2,
    /// `glam::Vec3` 三维向量。
    Vec3,
    /// `glam::Quat` 旋转四元数。
    Quat,
}

/// 单个结构体字段的编译期静态描述元数据。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldMeta {
    /// 字段标识符名称。
    pub name: &'static str,
    /// 字段 Rust 类型文本描述。
    pub type_name: &'static str,
    /// 字段基础分类。
    pub kind: FieldKind,
    /// 可选数值范围与步长约束。
    pub range: Option<NumericRange>,
    /// 是否为只读字段（禁止通过 `set_field` 写入）。
    pub read_only: bool,
}

/// 面向属性面板与无头状态观测的动态字段值容器。
#[derive(Debug, Clone, PartialEq)]
pub enum FieldValue {
    /// 布尔值。
    Bool(bool),
    /// 32 位有符号整数。
    I32(i32),
    /// 64 位有符号整数。
    I64(i64),
    /// 32 位无符号整数。
    U32(u32),
    /// 64 位无符号整数。
    U64(u64),
    /// 平台无符号整数。
    Usize(usize),
    /// 单精度浮点数。
    F32(f32),
    /// 双精度浮点数。
    F64(f64),
    /// 字符串值。
    String(String),
    /// 二维向量。
    Vec2(Vec2),
    /// 三维向量。
    Vec3(Vec3),
    /// 旋转四元数。
    Quat(Quat),
}

impl FieldValue {
    /// 返回当前动态值对应的 [`FieldKind`]。
    #[must_use]
    pub const fn kind(&self) -> FieldKind {
        match self {
            Self::Bool(_) => FieldKind::Bool,
            Self::I32(_) => FieldKind::I32,
            Self::I64(_) => FieldKind::I64,
            Self::U32(_) => FieldKind::U32,
            Self::U64(_) => FieldKind::U64,
            Self::Usize(_) => FieldKind::Usize,
            Self::F32(_) => FieldKind::F32,
            Self::F64(_) => FieldKind::F64,
            Self::String(_) => FieldKind::String,
            Self::Vec2(_) => FieldKind::Vec2,
            Self::Vec3(_) => FieldKind::Vec3,
            Self::Quat(_) => FieldKind::Quat,
        }
    }

    /// 若当前值为标量数值类型，则转为 `f64` 供范围检查使用。
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::I32(v) => Some(f64::from(v)),
            Self::I64(v) => Some(v as f64),
            Self::U32(v) => Some(f64::from(v)),
            Self::U64(v) => Some(v as f64),
            Self::Usize(v) => Some(v as f64),
            Self::F32(v) => Some(f64::from(v)),
            Self::F64(v) => Some(v),
            Self::Bool(_) | Self::String(_) | Self::Vec2(_) | Self::Vec3(_) | Self::Quat(_) => None,
        }
    }
}

/// 动态字段读写失败原因。
#[derive(Debug, Clone, PartialEq)]
pub enum InspectError {
    /// 请求的字段名不存在。
    UnknownField(String),
    /// 字段被标记为只读，拒绝写入。
    ReadOnly(String),
    /// 传入的动态值类型与字段实际类型不匹配。
    TypeMismatch {
        /// 字段名。
        field: String,
        /// 期望类型。
        expected: FieldKind,
        /// 实际传入类型。
        actual: FieldKind,
    },
    /// 传入数值超出 `#[inspect(min = ..., max = ...)]` 声明的合法范围。
    OutOfRange {
        /// 字段名。
        field: String,
        /// 传入数值。
        value: f64,
        /// 最小允许值。
        min: Option<f64>,
        /// 最大允许值。
        max: Option<f64>,
    },
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownField(name) => write!(f, "unknown inspectable field `{name}`"),
            Self::ReadOnly(name) => write!(f, "field `{name}` is read-only"),
            Self::TypeMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "field `{field}` type mismatch: expected {expected:?}, got {actual:?}"
            ),
            Self::OutOfRange {
                field,
                value,
                min,
                max,
            } => write!(
                f,
                "field `{field}` value {value} out of range (min={min:?}, max={max:?})"
            ),
        }
    }
}

impl std::error::Error for InspectError {}

/// 由 `#[derive(Inspectable)]` 自动生成的字段范围校验辅助函数。
pub fn validate_field_range(
    field: &str,
    value: &FieldValue,
    min: Option<f64>,
    max: Option<f64>,
) -> Result<(), InspectError> {
    let Some(num) = value.as_f64() else {
        return Ok(());
    };
    if !num.is_finite() {
        return Err(InspectError::OutOfRange {
            field: field.to_string(),
            value: num,
            min,
            max,
        });
    }
    if let Some(lo) = min
        && num < lo
    {
        return Err(InspectError::OutOfRange {
            field: field.to_string(),
            value: num,
            min,
            max,
        });
    }
    if let Some(hi) = max
        && num > hi
    {
        return Err(InspectError::OutOfRange {
            field: field.to_string(),
            value: num,
            min,
            max,
        });
    }
    Ok(())
}

/// 单个可检视字段类型的装箱/拆箱适配契约。
pub trait InspectField {
    /// 编译期静态字段类型分类。
    const KIND: FieldKind;

    /// 将当前字段值转为 [`FieldValue`]。
    fn to_field_value(&self) -> FieldValue;

    /// 从 [`FieldValue`] 写回当前字段；类型不匹配时返回 [`InspectError::TypeMismatch`]。
    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError>;
}

macro_rules! impl_inspect_field_copy {
    ($ty:ty, $variant:ident) => {
        impl InspectField for $ty {
            const KIND: FieldKind = FieldKind::$variant;

            fn to_field_value(&self) -> FieldValue {
                FieldValue::$variant(*self)
            }

            fn set_from_field_value(
                &mut self,
                field: &str,
                value: FieldValue,
            ) -> Result<(), InspectError> {
                match value {
                    FieldValue::$variant(v) => {
                        *self = v;
                        Ok(())
                    }
                    other => Err(InspectError::TypeMismatch {
                        field: field.to_string(),
                        expected: Self::KIND,
                        actual: other.kind(),
                    }),
                }
            }
        }
    };
}

impl_inspect_field_copy!(bool, Bool);
impl_inspect_field_copy!(i32, I32);
impl_inspect_field_copy!(i64, I64);
impl_inspect_field_copy!(u32, U32);
impl_inspect_field_copy!(u64, U64);
impl_inspect_field_copy!(usize, Usize);
impl_inspect_field_copy!(f32, F32);
impl_inspect_field_copy!(f64, F64);
impl_inspect_field_copy!(Vec2, Vec2);
impl_inspect_field_copy!(Vec3, Vec3);
impl_inspect_field_copy!(Quat, Quat);

impl InspectField for String {
    const KIND: FieldKind = FieldKind::String;

    fn to_field_value(&self) -> FieldValue {
        FieldValue::String(self.clone())
    }

    fn set_from_field_value(&mut self, field: &str, value: FieldValue) -> Result<(), InspectError> {
        match value {
            FieldValue::String(v) => {
                *self = v;
                Ok(())
            }
            other => Err(InspectError::TypeMismatch {
                field: field.to_string(),
                expected: Self::KIND,
                actual: other.kind(),
            }),
        }
    }
}

/// 结构体静态元数据导出与动态读写契约（推荐通过 `#[derive(Inspectable)]` 自动实现）。
pub trait Inspectable {
    /// 返回结构体名称。
    fn type_name() -> &'static str
    where
        Self: Sized;

    /// 返回编译期静态字段元数据切片。
    fn fields() -> &'static [FieldMeta]
    where
        Self: Sized;

    /// 对象安全版本的静态字段元数据查询。
    fn field_metas(&self) -> &'static [FieldMeta];

    /// 按字段名读取当前动态值。
    fn get_field(&self, name: &str) -> Result<FieldValue, InspectError>;

    /// 按字段名写入动态值，自动执行只读与范围约束检查。
    fn set_field(&mut self, name: &str, value: FieldValue) -> Result<(), InspectError>;
}

#[cfg(test)]
mod tests {
    use unbound_engine_macros::Inspectable;

    use super::{FieldKind, FieldValue, InspectError, Inspectable, NumericRange};
    use crate::math::Vec3;

    #[derive(Debug, Inspectable)]
    #[inspect(crate = "crate")]
    struct MotorSpec {
        #[inspect(min = 0.0, max = 100.0, step = 0.5)]
        speed: f32,
        #[inspect(read_only)]
        serial_id: u64,
        label: String,
        offset: Vec3,
        #[inspect(skip)]
        internal_cache: u32,
    }

    #[test]
    fn derive_inspectable_exports_static_metadata_and_enforces_constraints() {
        assert_eq!(MotorSpec::type_name(), "MotorSpec");
        let fields = MotorSpec::fields();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0].name, "speed");
        assert_eq!(fields[0].kind, FieldKind::F32);
        assert_eq!(
            fields[0].range,
            Some(NumericRange {
                min: Some(0.0),
                max: Some(100.0),
                step: Some(0.5),
            })
        );
        assert!(!fields[0].read_only);
        assert!(fields[1].read_only);
        assert!(fields.iter().all(|f| f.name != "internal_cache"));

        let mut spec = MotorSpec {
            speed: 12.5,
            serial_id: 77,
            label: "thruster".to_string(),
            offset: Vec3::new(1.0, 2.0, 3.0),
            internal_cache: 999,
        };

        assert_eq!(spec.get_field("speed"), Ok(FieldValue::F32(12.5)));
        assert_eq!(
            spec.get_field("offset"),
            Ok(FieldValue::Vec3(Vec3::new(1.0, 2.0, 3.0)))
        );
        assert!(matches!(
            spec.get_field("internal_cache"),
            Err(InspectError::UnknownField(_))
        ));

        spec.set_field("speed", FieldValue::F32(42.0))
            .expect("valid speed update");
        assert_eq!(spec.speed, 42.0);
        assert_eq!(spec.internal_cache, 999);

        assert!(matches!(
            spec.set_field("speed", FieldValue::F32(120.0)),
            Err(InspectError::OutOfRange { .. })
        ));
        assert!(matches!(
            spec.set_field("serial_id", FieldValue::U64(88)),
            Err(InspectError::ReadOnly(_))
        ));
        assert!(matches!(
            spec.set_field("label", FieldValue::Bool(true)),
            Err(InspectError::TypeMismatch { .. })
        ));
    }
}
