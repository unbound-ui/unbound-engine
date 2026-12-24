//! RON 双阶段配置表校验加载、稠密 `u32` ID 索引压平与 TOML 用户偏好设置读写。
//!
//! - 主数值配置表严格采用 RON，阶段一依赖 `#[serde(deny_unknown_fields)]` 拦截未知字段；
//! - 阶段二通过 [`ValidatableDb::validate_db`] 一次性汇总全部跨表外键悬空引用与数值范围错误；
//! - 校验通过后将 `BTreeMap<String, Def>` 确定性压平为稠密 `Vec<Def>` + `u32` ID 索引实现 `O(1)` 查表；
//! - TOML 仅保留用于用户偏好设置（如音频音量、语言偏好等），严禁用于主数值配置表。

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{PersistError, PersistResult};

/// 强类型稠密 `u32` 定义索引，对应 [`DenseTable`] 中的确定性槽位。
#[repr(transparent)]
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct DefId<T> {
    raw: u32,
    #[serde(skip)]
    marker: PhantomData<fn() -> T>,
}

impl<T> DefId<T> {
    /// 从原始 `u32` 序号构造强类型索引。
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self {
            raw,
            marker: PhantomData,
        }
    }

    /// 返回底层 `u32` 序号。
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.raw
    }

    /// 转换为 `usize` 数组下标用于 `O(1)` 查表。
    #[must_use]
    pub const fn index(self) -> usize {
        self.raw as usize
    }
}

impl<T> Copy for DefId<T> {}

impl<T> Clone for DefId<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> fmt::Debug for DefId<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DefId").field(&self.raw).finish()
    }
}

impl<T> PartialEq for DefId<T> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl<T> Eq for DefId<T> {}

impl<T> PartialOrd for DefId<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for DefId<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl<T> Hash for DefId<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

/// 二阶段配置表校验错误分类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationErrorKind {
    /// 跨表外键引用目标不存在（悬空引用）。
    DanglingReference {
        /// 被引用的目标表名称。
        target_table: String,
        /// 缺失的目标键名。
        missing_key: String,
    },
    /// 数值超出允许范围或为非有限浮点数（`NaN` / `inf`）。
    OutOfRange {
        /// 允许的最小值字符串表示。
        min: String,
        /// 允许的最大值字符串表示。
        max: String,
        /// 实际配置值字符串表示。
        actual: String,
    },
    /// 必填字符串键或字段为空。
    EmptyValue,
    /// 其他自定义业务约束违例。
    Custom,
}

/// 单条配置表语义校验错误记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// 发生错误的配置表名称。
    pub table: String,
    /// 发生错误的条目键名。
    pub entry_key: String,
    /// 发生错误的字段名称。
    pub field: String,
    /// 错误分类详情。
    pub kind: ValidationErrorKind,
    /// 面向诊断的英文错误描述。
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}[{}].{}: {}",
            self.table, self.entry_key, self.field, self.message
        )
    }
}

/// 二阶段校验错误收集器，保证单次 `validate_db` 一次性收集全部跨表与范围错误而不提前中断。
#[derive(Debug, Default, Clone)]
pub struct ValidationReport {
    errors: Vec<ValidationError>,
}

impl ValidationReport {
    /// 创建空的校验报告。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一条自定义校验错误。
    pub fn push(&mut self, error: ValidationError) {
        self.errors.push(error);
    }

    /// 校验跨表外键引用是否存在；缺失时追加一条 `DanglingReference` 错误。
    pub fn check_reference(
        &mut self,
        table: impl Into<String>,
        entry_key: impl Into<String>,
        field: impl Into<String>,
        target_table: impl Into<String>,
        target_key: impl Into<String>,
        exists: bool,
    ) {
        if exists {
            return;
        }
        let target_table = target_table.into();
        let missing_key = target_key.into();
        let message = format!("dangling reference to {target_table}[{missing_key}]");
        self.errors.push(ValidationError {
            table: table.into(),
            entry_key: entry_key.into(),
            field: field.into(),
            kind: ValidationErrorKind::DanglingReference {
                target_table,
                missing_key,
            },
            message,
        });
    }

    /// 校验 `f32` 字段是否为有限数且位于闭区间 `[min, max]` 内。
    pub fn check_range_f32(
        &mut self,
        table: impl Into<String>,
        entry_key: impl Into<String>,
        field: impl Into<String>,
        value: f32,
        min: f32,
        max: f32,
    ) {
        if value.is_finite() && (min..=max).contains(&value) {
            return;
        }
        let min_s = format!("{min}");
        let max_s = format!("{max}");
        let actual_s = format!("{value}");
        let message = format!("value {actual_s} is outside finite range [{min_s}, {max_s}]");
        self.errors.push(ValidationError {
            table: table.into(),
            entry_key: entry_key.into(),
            field: field.into(),
            kind: ValidationErrorKind::OutOfRange {
                min: min_s,
                max: max_s,
                actual: actual_s,
            },
            message,
        });
    }

    /// 校验 `i64` 字段是否位于闭区间 `[min, max]` 内。
    pub fn check_range_i64(
        &mut self,
        table: impl Into<String>,
        entry_key: impl Into<String>,
        field: impl Into<String>,
        value: i64,
        min: i64,
        max: i64,
    ) {
        if (min..=max).contains(&value) {
            return;
        }
        let min_s = min.to_string();
        let max_s = max.to_string();
        let actual_s = value.to_string();
        let message = format!("value {actual_s} is outside range [{min_s}, {max_s}]");
        self.errors.push(ValidationError {
            table: table.into(),
            entry_key: entry_key.into(),
            field: field.into(),
            kind: ValidationErrorKind::OutOfRange {
                min: min_s,
                max: max_s,
                actual: actual_s,
            },
            message,
        });
    }

    /// 校验 `u32` 字段是否位于闭区间 `[min, max]` 内。
    pub fn check_range_u32(
        &mut self,
        table: impl Into<String>,
        entry_key: impl Into<String>,
        field: impl Into<String>,
        value: u32,
        min: u32,
        max: u32,
    ) {
        if (min..=max).contains(&value) {
            return;
        }
        let min_s = min.to_string();
        let max_s = max.to_string();
        let actual_s = value.to_string();
        let message = format!("value {actual_s} is outside range [{min_s}, {max_s}]");
        self.errors.push(ValidationError {
            table: table.into(),
            entry_key: entry_key.into(),
            field: field.into(),
            kind: ValidationErrorKind::OutOfRange {
                min: min_s,
                max: max_s,
                actual: actual_s,
            },
            message,
        });
    }

    /// 校验字符串字段去除空白后非空。
    pub fn check_non_empty(
        &mut self,
        table: impl Into<String>,
        entry_key: impl Into<String>,
        field: impl Into<String>,
        value: &str,
    ) {
        if !value.trim().is_empty() {
            return;
        }
        self.errors.push(ValidationError {
            table: table.into(),
            entry_key: entry_key.into(),
            field: field.into(),
            kind: ValidationErrorKind::EmptyValue,
            message: String::from("value must not be empty"),
        });
    }

    /// 判断当前是否未收集到任何校验错误。
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// 返回当前已收集的全部校验错误切片。
    #[must_use]
    pub fn errors(&self) -> &[ValidationError] {
        &self.errors
    }

    /// 将报告转换为 `PersistResult<()>`；若存在任意错误则返回 `PersistError::ValidationFailed`。
    pub fn into_result(self) -> PersistResult<()> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(PersistError::ValidationFailed(self.errors))
        }
    }
}

/// 确定性稠密配置表，由 `BTreeMap<String, T>` 按键字典序压平为 `Vec<T>` 与 `u32` ID 索引。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenseTable<T> {
    items: Vec<T>,
    keys: Vec<String>,
    key_to_id: BTreeMap<String, DefId<T>>,
}

impl<T> DenseTable<T> {
    /// 将 `BTreeMap<String, T>` 按键字典序压平为稠密表，分配连续确定性 `DefId<T>`（`0..N`）。
    ///
    /// # Errors
    ///
    /// 当表条目数超过 `u32::MAX` 时返回 [`PersistError::TableCapacityExceeded`]。
    pub fn from_btree(map: BTreeMap<String, T>) -> PersistResult<Self> {
        let len = map.len();
        if u32::try_from(len).is_err() {
            return Err(PersistError::TableCapacityExceeded { len });
        }

        let mut items = Vec::with_capacity(len);
        let mut keys = Vec::with_capacity(len);
        let mut key_to_id = BTreeMap::new();

        for (idx, (key, value)) in map.into_iter().enumerate() {
            let raw =
                u32::try_from(idx).map_err(|_| PersistError::TableCapacityExceeded { len })?;
            let id = DefId::new(raw);
            key_to_id.insert(key.clone(), id);
            keys.push(key);
            items.push(value);
        }

        Ok(Self {
            items,
            keys,
            key_to_id,
        })
    }

    /// 按强类型稠密 ID 进行 `O(1)` 查表。
    #[must_use]
    pub fn get(&self, id: DefId<T>) -> Option<&T> {
        self.items.get(id.index())
    }

    /// 查询原始字符串键对应的稠密 `DefId<T>`。
    #[must_use]
    pub fn id_of(&self, key: &str) -> Option<DefId<T>> {
        self.key_to_id.get(key).copied()
    }

    /// 反查稠密 `DefId<T>` 对应的原始字符串键。
    #[must_use]
    pub fn key_of(&self, id: DefId<T>) -> Option<&str> {
        self.keys.get(id.index()).map(String::as_str)
    }

    /// 返回稠密表底层切片，便于线性扫描与缓存友好访问。
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.items
    }

    /// 返回条目总数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// 判断表是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 按稠密 `u32` ID 升序遍历所有 `(DefId<T>, &str, &T)` 条目。
    pub fn iter(&self) -> impl Iterator<Item = (DefId<T>, &str, &T)> + '_ {
        self.keys
            .iter()
            .zip(self.items.iter())
            .enumerate()
            .filter_map(|(idx, (key, item))| {
                let raw = u32::try_from(idx).ok()?;
                Some((DefId::new(raw), key.as_str(), item))
            })
    }
}

/// 原始配置库二阶段校验与压平编译契约。
///
/// 实现类型应在结构体及其子结构体上标注 `#[serde(deny_unknown_fields)]`，确保阶段一拦截未知字段。
pub trait ValidatableDb: Sized {
    /// 阶段二通过后压平生成的运行时只读配置库类型。
    type Compiled;

    /// 独立二阶段语义校验入口，须将全部跨表外键与范围错误写入 `report`。
    fn validate_db(&self, report: &mut ValidationReport);

    /// 将校验通过的原始配置表压平编译为稠密 `Vec<Def>` + `u32` ID 运行时结构。
    ///
    /// # Errors
    ///
    /// 当编译过程出现容量超限或内部引用解析异常时返回错误。
    fn compile(self) -> PersistResult<Self::Compiled>;
}

/// 阶段一：严格解析 RON 文本（配合目标类型上的 `#[serde(deny_unknown_fields)]` 拒绝未知字段）。
///
/// # Errors
///
/// 当 RON 语法非法、字段类型不匹配或存在未知字段时返回 [`PersistError::RonDecode`]。
pub fn parse_ron_strict<T: DeserializeOwned>(input: &str, context: &str) -> PersistResult<T> {
    ron::Options::default()
        .from_str(input)
        .map_err(|source| PersistError::RonDecode {
            context: context.to_owned(),
            source: Box::new(source),
        })
}

/// 完整执行 RON 配置表双阶段加载流水线：
/// 1. 阶段一：严格 RON 反序列化（拒绝未知字段）；
/// 2. 阶段二：调用 `validate_db` 一次性收集全部跨表外键与数值范围错误；
/// 3. 压平编译：`BTreeMap -> DenseTable<Def>`（稠密 `Vec<Def>` + `u32` ID）。
///
/// # Errors
///
/// 任一阶段失败均返回结构化 [`PersistError`]，零 panic。
pub fn load_config_db<R>(ron_text: &str, context: &str) -> PersistResult<R::Compiled>
where
    R: DeserializeOwned + ValidatableDb,
{
    let raw: R = parse_ron_strict(ron_text, context)?;
    let mut report = ValidationReport::new();
    raw.validate_db(&mut report);
    report.into_result()?;
    raw.compile()
}

/// 从 TOML 文本加载用户偏好设置（仅限用户偏好，严禁用于主数值配置表）。
///
/// # Errors
///
/// 当 TOML 语法或字段反序列化失败时返回 [`PersistError::TomlDecode`]。
pub fn load_preferences_toml<T: DeserializeOwned>(input: &str) -> PersistResult<T> {
    toml::from_str(input).map_err(|err| PersistError::TomlDecode(err.to_string()))
}

/// 将用户偏好设置序列化为易读 TOML 文本（仅限用户偏好，严禁用于主数值配置表）。
///
/// # Errors
///
/// 当偏好结构体无法序列化为 TOML 时返回 [`PersistError::TomlEncode`]。
pub fn save_preferences_toml<T: Serialize>(prefs: &T) -> PersistResult<String> {
    toml::to_string_pretty(prefs).map_err(|err| PersistError::TomlEncode(err.to_string()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    use super::{
        DefId, DenseTable, ValidatableDb, ValidationErrorKind, ValidationReport, load_config_db,
        load_preferences_toml, save_preferences_toml,
    };
    use crate::error::{PersistError, PersistResult};

    #[derive(Debug, Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawMaterialDef {
        density: f32,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawPartDef {
        material: String,
        mass_scale: f32,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawCatalogDb {
        materials: BTreeMap<String, RawMaterialDef>,
        parts: BTreeMap<String, RawPartDef>,
    }

    #[derive(Debug, Clone, PartialEq)]
    struct CompiledMaterialDef {
        density: f32,
    }

    #[derive(Debug, Clone, PartialEq)]
    struct CompiledPartDef {
        material_id: DefId<CompiledMaterialDef>,
        mass_scale: f32,
    }

    #[derive(Debug)]
    struct CompiledCatalogDb {
        materials: DenseTable<CompiledMaterialDef>,
        parts: DenseTable<CompiledPartDef>,
    }

    impl ValidatableDb for RawCatalogDb {
        type Compiled = CompiledCatalogDb;

        fn validate_db(&self, report: &mut ValidationReport) {
            for (key, mat) in &self.materials {
                report.check_non_empty("materials", key, "key", key);
                report.check_range_f32("materials", key, "density", mat.density, 0.01, 1000.0);
            }
            for (key, part) in &self.parts {
                report.check_non_empty("parts", key, "key", key);
                report.check_reference(
                    "parts",
                    key,
                    "material",
                    "materials",
                    &part.material,
                    self.materials.contains_key(&part.material),
                );
                report.check_range_f32("parts", key, "mass_scale", part.mass_scale, 0.1, 100.0);
            }
        }

        fn compile(self) -> PersistResult<Self::Compiled> {
            let compiled_materials: BTreeMap<String, CompiledMaterialDef> = self
                .materials
                .into_iter()
                .map(|(k, v)| (k, CompiledMaterialDef { density: v.density }))
                .collect();
            let materials = DenseTable::from_btree(compiled_materials)?;

            let mut compiled_parts = BTreeMap::new();
            for (key, part) in self.parts {
                let material_id = materials.id_of(&part.material).ok_or_else(|| {
                    PersistError::ValidationFailed(vec![super::ValidationError {
                        table: String::from("parts"),
                        entry_key: key.clone(),
                        field: String::from("material"),
                        kind: ValidationErrorKind::DanglingReference {
                            target_table: String::from("materials"),
                            missing_key: part.material.clone(),
                        },
                        message: format!("missing compiled material {}", part.material),
                    }])
                })?;
                compiled_parts.insert(
                    key,
                    CompiledPartDef {
                        material_id,
                        mass_scale: part.mass_scale,
                    },
                );
            }
            let parts = DenseTable::from_btree(compiled_parts)?;

            Ok(CompiledCatalogDb { materials, parts })
        }
    }

    #[test]
    fn unknown_field_is_rejected_in_stage_one() {
        let ron_input = r#"(
            materials: {
                "steel": (density: 7.85, unexpected_flag: true),
            },
            parts: {},
        )"#;
        let result = load_config_db::<RawCatalogDb>(ron_input, "catalog.ron");
        assert!(matches!(result, Err(PersistError::RonDecode { .. })));
    }

    #[test]
    fn validate_db_collects_all_dangling_refs_and_range_errors() {
        let ron_input = r#"(
            materials: {
                "bad_mat": (density: -1.0),
            },
            parts: {
                "bracket": (material: "missing_alloy", mass_scale: 999.0),
            },
        )"#;
        let result = load_config_db::<RawCatalogDb>(ron_input, "catalog.ron");
        match result {
            Err(PersistError::ValidationFailed(errors)) => {
                assert_eq!(errors.len(), 3);
                assert!(
                    errors
                        .iter()
                        .any(|e| matches!(e.kind, ValidationErrorKind::DanglingReference { .. }))
                );
                assert_eq!(
                    errors
                        .iter()
                        .filter(|e| matches!(e.kind, ValidationErrorKind::OutOfRange { .. }))
                        .count(),
                    2
                );
            }
            other => panic!("expected ValidationFailed, got {other:?}"),
        }
    }

    #[test]
    fn btreemap_flattens_to_deterministic_dense_u32_ids() {
        let ron_input_a = r#"(
            materials: {
                "zinc": (density: 7.14),
                "aluminum": (density: 2.70),
                "copper": (density: 8.96),
            },
            parts: {
                "plate": (material: "copper", mass_scale: 1.5),
                "bolt": (material: "aluminum", mass_scale: 0.5),
            },
        )"#;
        let ron_input_b = r#"(
            materials: {
                "copper": (density: 8.96),
                "zinc": (density: 7.14),
                "aluminum": (density: 2.70),
            },
            parts: {
                "bolt": (material: "aluminum", mass_scale: 0.5),
                "plate": (material: "copper", mass_scale: 1.5),
            },
        )"#;

        let db_a = load_config_db::<RawCatalogDb>(ron_input_a, "a.ron");
        let db_b = load_config_db::<RawCatalogDb>(ron_input_b, "b.ron");
        assert!(db_a.is_ok() && db_b.is_ok());

        let (Ok(db_a), Ok(db_b)) = (db_a, db_b) else {
            return;
        };

        let keys_a: Vec<(u32, &str)> = db_a
            .materials
            .iter()
            .map(|(id, k, _)| (id.raw(), k))
            .collect();
        let keys_b: Vec<(u32, &str)> = db_b
            .materials
            .iter()
            .map(|(id, k, _)| (id.raw(), k))
            .collect();
        assert_eq!(keys_a, vec![(0, "aluminum"), (1, "copper"), (2, "zinc")]);
        assert_eq!(keys_a, keys_b);

        let plate_id = db_a.parts.id_of("plate");
        assert_eq!(plate_id.map(DefId::raw), Some(1));
        if let Some(pid) = plate_id
            && let Some(part) = db_a.parts.get(pid)
        {
            assert_eq!(part.material_id.raw(), 1);
            assert!((part.mass_scale - 1.5).abs() < f32::EPSILON);
            assert_eq!(db_a.materials.key_of(part.material_id), Some("copper"));
            if let Some(mat) = db_a.materials.get(part.material_id) {
                assert!((mat.density - 8.96).abs() < f32::EPSILON);
            }
        }
    }

    #[test]
    fn toml_preferences_roundtrip() {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct UserPrefs {
            locale: String,
            master_volume: f32,
            vsync: bool,
        }

        let prefs = UserPrefs {
            locale: String::from("en-US"),
            master_volume: 0.75,
            vsync: true,
        };
        let encoded = save_preferences_toml(&prefs);
        assert!(encoded.is_ok());
        if let Ok(toml_text) = encoded {
            let decoded: PersistResult<UserPrefs> = load_preferences_toml(&toml_text);
            assert_eq!(decoded.ok(), Some(prefs));
        }
    }
}
