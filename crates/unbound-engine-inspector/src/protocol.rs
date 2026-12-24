//! 第一层：零 UI AI 无头观测与控制协议（纯 CPU 确定性，零 GPU/UI 依赖）。

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::EngineApp;

use crate::error::InspectorError;
use crate::registry::{
    EntitySnapshot, InspectorComponentRegistry, SnapshotFieldKind, find_entity_by_bits,
};

/// 无头世界快照导出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SnapshotFormat {
    /// 紧凑确定性 JSON 格式。
    Json,
    /// 可读确定性 RON 格式。
    Ron,
}

/// 面向无头观测的实体过滤与分页查询条件。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityQuery {
    /// 仅返回包含指定已注册组件名的实体。
    pub component: Option<String>,
    /// 仅返回匹配指定编码位的单个实体。
    pub entity_bits: Option<u64>,
    /// 分页偏移量（从 `0` 开始）。
    pub offset: usize,
    /// 可选单页最大实体数。
    pub limit: Option<usize>,
}

/// 确定性结构化世界观测摘要。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldSummary {
    /// 当前累计固定仿真 Tick 数。
    pub tick: u64,
    /// 当前累计渲染帧计数。
    pub frame_count: u64,
    /// 世界当前存活实体总数（未受分页裁剪）。
    pub total_entity_count: usize,
    /// 本次查询命中的实体总数（分页前）。
    pub matched_entity_count: usize,
    /// 基于 `blake3` 计算的确定性世界状态哈希（64 位十六进制字符串）。
    pub world_hash: String,
    /// 当前页实体及其可检视组件快照列表（按 `entity_bits` 升序）。
    pub entities: Vec<EntitySnapshot>,
}

/// 单次推进仿真步后的无头执行报告。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepExecutionReport {
    /// 推进后的最新 Tick 数。
    pub tick: u64,
    /// 推进后的最新帧计数。
    pub frame_count: u64,
    /// 本次执行的 `FixedUpdate` 步数。
    pub fixed_steps: u32,
    /// 推进后的确定性世界状态哈希。
    pub world_hash: String,
}

/// 零 UI AI 无头控制协议命令集。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HeadlessCommand {
    /// 查询并返回结构化世界摘要。
    InspectWorld {
        /// 过滤与分页参数。
        query: EntityQuery,
    },
    /// 读取指定实体组件的单个可检视字段。
    GetField {
        /// 目标实体编码位。
        entity_bits: u64,
        /// 已注册组件名。
        component: String,
        /// 字段名。
        field: String,
    },
    /// 修改指定实体组件的单个可检视字段（受只读与范围约束校验）。
    SetField {
        /// 目标实体编码位。
        entity_bits: u64,
        /// 已注册组件名。
        component: String,
        /// 字段名。
        field: String,
        /// 写入的新值。
        value: SerializedFieldValue,
    },
    /// 确定性推进指定数量的固定仿真步。
    StepFixedTicks {
        /// 要推进的固定步数量。
        ticks: u32,
    },
    /// 以显式逻辑帧间隔推进一帧主循环（严禁使用墙钟时间）。
    StepFrame {
        /// 逻辑帧耗时（秒）。
        delta_seconds: f32,
    },
}

/// 零 UI AI 无头控制协议响应集。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HeadlessResponse {
    /// 世界结构化摘要。
    World(WorldSummary),
    /// 单个字段读取结果。
    FieldValue {
        /// 目标实体编码位。
        entity_bits: u64,
        /// 组件名。
        component: String,
        /// 字段名。
        field: String,
        /// 当前值。
        value: SerializedFieldValue,
    },
    /// 单个字段更新确认（含前后值）。
    FieldUpdated {
        /// 目标实体编码位。
        entity_bits: u64,
        /// 组件名。
        component: String,
        /// 字段名。
        field: String,
        /// 更新前的值。
        previous: SerializedFieldValue,
        /// 更新后的值。
        current: SerializedFieldValue,
    },
    /// 仿真步进结果报告。
    Stepped(StepExecutionReport),
}

/// 第一层零 UI AI 无头观测与控制入口。
#[derive(Debug, Default)]
pub struct HeadlessInspector {
    registry: InspectorComponentRegistry,
}

impl HeadlessInspector {
    /// 创建空无头检视器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 使用已配置好的 [`InspectorComponentRegistry`] 构造无头检视器。
    #[must_use]
    pub fn with_registry(registry: InspectorComponentRegistry) -> Self {
        Self { registry }
    }

    /// 返回内部组件反射注册表的只读引用。
    #[must_use]
    pub const fn registry(&self) -> &InspectorComponentRegistry {
        &self.registry
    }

    /// 返回内部组件反射注册表的可变引用。
    #[must_use]
    pub fn registry_mut(&mut self) -> &mut InspectorComponentRegistry {
        &mut self.registry
    }

    /// 计算当前 [`EngineApp`] 的确定性 `blake3` 世界状态哈希。
    ///
    /// 对 `-0.0` 执行 `+0.0` 规范化并对 `NaN` 统一位模式，保证跨平台逐字节一致。
    #[must_use]
    pub fn compute_world_hash(&self, app: &EngineApp) -> String {
        compute_app_world_hash(app, &self.registry)
    }

    /// 按查询条件采集确定性结构化 [`WorldSummary`]。
    #[must_use]
    pub fn snapshot_world(&self, app: &EngineApp, query: &EntityQuery) -> WorldSummary {
        let world = app.world();
        let all_entities = world.entities_sorted();
        let total_entity_count = all_entities.len();

        let mut matched = Vec::new();
        for entity in all_entities {
            let bits = entity.to_bits().get();
            if let Some(target_bits) = query.entity_bits
                && bits != target_bits
            {
                continue;
            }
            if let Ok(snapshot) = self.registry.inspect_entity(world, entity) {
                if let Some(ref comp_filter) = query.component
                    && !snapshot.components.iter().any(|c| c.name == *comp_filter)
                {
                    continue;
                }
                matched.push(snapshot);
            }
        }

        let matched_entity_count = matched.len();
        let start = query.offset.min(matched_entity_count);
        let end = match query.limit {
            Some(limit) => start.saturating_add(limit).min(matched_entity_count),
            None => matched_entity_count,
        };
        let page = matched[start..end].to_vec();

        WorldSummary {
            tick: app.tick(),
            frame_count: app.frame_count(),
            total_entity_count,
            matched_entity_count,
            world_hash: self.compute_world_hash(app),
            entities: page,
        }
    }

    /// 将当前世界状态导出为确定性 JSON 或 RON 字符串。
    pub fn export_world_snapshot(
        &self,
        app: &EngineApp,
        query: &EntityQuery,
        format: SnapshotFormat,
    ) -> Result<String, InspectorError> {
        let summary = self.snapshot_world(app, query);
        match format {
            SnapshotFormat::Json => {
                serde_json::to_string(&summary).map_err(|err| InspectorError::Serialization {
                    format: "json",
                    message: err.to_string(),
                })
            }
            SnapshotFormat::Ron => {
                let config = PrettyConfig::new()
                    .struct_names(true)
                    .separate_tuple_members(true)
                    .enumerate_arrays(false);
                ron::ser::to_string_pretty(&summary, config).map_err(|err| {
                    InspectorError::Serialization {
                        format: "ron",
                        message: err.to_string(),
                    }
                })
            }
        }
    }

    /// 执行一条无头控制/观测协议命令并返回结构化响应。
    pub fn execute(
        &self,
        app: &mut EngineApp,
        command: HeadlessCommand,
    ) -> Result<HeadlessResponse, InspectorError> {
        match command {
            HeadlessCommand::InspectWorld { query } => {
                Ok(HeadlessResponse::World(self.snapshot_world(app, &query)))
            }
            HeadlessCommand::GetField {
                entity_bits,
                component,
                field,
            } => {
                let entity = find_entity_by_bits(app.world(), entity_bits)
                    .ok_or(InspectorError::EntityNotFound { entity_bits })?;
                let value = self
                    .registry
                    .get_field(app.world(), entity, &component, &field)?;
                Ok(HeadlessResponse::FieldValue {
                    entity_bits,
                    component,
                    field,
                    value: SerializedFieldValue::from(value),
                })
            }
            HeadlessCommand::SetField {
                entity_bits,
                component,
                field,
                value,
            } => {
                let entity = find_entity_by_bits(app.world(), entity_bits)
                    .ok_or(InspectorError::EntityNotFound { entity_bits })?;
                let previous = self.registry.set_field(
                    app.world_mut(),
                    entity,
                    &component,
                    &field,
                    value.to_field_value(),
                )?;
                Ok(HeadlessResponse::FieldUpdated {
                    entity_bits,
                    component,
                    field,
                    previous: SerializedFieldValue::from(previous),
                    current: value,
                })
            }
            HeadlessCommand::StepFixedTicks { ticks } => {
                app.step_fixed_ticks(ticks);
                Ok(HeadlessResponse::Stepped(StepExecutionReport {
                    tick: app.tick(),
                    frame_count: app.frame_count(),
                    fixed_steps: ticks,
                    world_hash: self.compute_world_hash(app),
                }))
            }
            HeadlessCommand::StepFrame { delta_seconds } => {
                let report = app.step_frame(delta_seconds);
                Ok(HeadlessResponse::Stepped(StepExecutionReport {
                    tick: report.tick,
                    frame_count: report.frame_count,
                    fixed_steps: report.fixed_steps,
                    world_hash: self.compute_world_hash(app),
                }))
            }
        }
    }
}

/// 计算任意 [`EngineApp`] 的确定性 `blake3` 世界状态哈希。
#[must_use]
pub fn compute_app_world_hash(app: &EngineApp, registry: &InspectorComponentRegistry) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&app.tick().to_le_bytes());
    hasher.update(&app.frame_count().to_le_bytes());

    let world = app.world();
    let entities = world.entities_sorted();
    hasher.update(&(entities.len() as u64).to_le_bytes());

    for entity in entities {
        if let Ok(snapshot) = registry.inspect_entity(world, entity) {
            hasher.update(&snapshot.entity_bits.to_le_bytes());
            if let Some(name) = &snapshot.name {
                hasher.update(&[1]);
                hasher.update(&(name.len() as u64).to_le_bytes());
                hasher.update(name.as_bytes());
            } else {
                hasher.update(&[0]);
            }
            if let Some(parent_bits) = snapshot.parent_bits {
                hasher.update(&[1]);
                hasher.update(&parent_bits.to_le_bytes());
            } else {
                hasher.update(&[0]);
            }
            hasher.update(&(snapshot.components.len() as u64).to_le_bytes());
            for comp in &snapshot.components {
                hasher.update(&(comp.name.len() as u64).to_le_bytes());
                hasher.update(comp.name.as_bytes());
                hasher.update(&(comp.fields.len() as u64).to_le_bytes());
                for field in &comp.fields {
                    hasher.update(&(field.name.len() as u64).to_le_bytes());
                    hasher.update(field.name.as_bytes());
                    hash_kind(&mut hasher, field.kind);
                    hash_field_value(&mut hasher, &field.value);
                }
            }
        }
    }

    hasher.finalize().to_hex().to_string()
}

fn canonical_f32_bits(v: f32) -> u32 {
    if v.is_nan() {
        0x7fc0_0000
    } else if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

fn canonical_f64_bits(v: f64) -> u64 {
    if v.is_nan() {
        0x7ff8_0000_0000_0000
    } else if v == 0.0 {
        0.0_f64.to_bits()
    } else {
        v.to_bits()
    }
}

fn hash_kind(hasher: &mut blake3::Hasher, kind: SnapshotFieldKind) {
    let tag: u8 = match kind {
        SnapshotFieldKind::Bool => 1,
        SnapshotFieldKind::I32 => 2,
        SnapshotFieldKind::I64 => 3,
        SnapshotFieldKind::U32 => 4,
        SnapshotFieldKind::U64 => 5,
        SnapshotFieldKind::Usize => 6,
        SnapshotFieldKind::F32 => 7,
        SnapshotFieldKind::F64 => 8,
        SnapshotFieldKind::String => 9,
        SnapshotFieldKind::Vec2 => 10,
        SnapshotFieldKind::Vec3 => 11,
        SnapshotFieldKind::Quat => 12,
    };
    hasher.update(&[tag]);
}

fn hash_field_value(hasher: &mut blake3::Hasher, value: &SerializedFieldValue) {
    match value {
        SerializedFieldValue::Bool(v) => {
            hasher.update(&[u8::from(*v)]);
        }
        SerializedFieldValue::I32(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::I64(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U32(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U64(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::Usize(v) => {
            hasher.update(&(*v as u64).to_le_bytes());
        }
        SerializedFieldValue::F32(v) => {
            hasher.update(&canonical_f32_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::F64(v) => {
            hasher.update(&canonical_f64_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::String(v) => {
            hasher.update(&(v.len() as u64).to_le_bytes());
            hasher.update(v.as_bytes());
        }
        SerializedFieldValue::Vec2(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Vec3(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Quat(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
    }
}
