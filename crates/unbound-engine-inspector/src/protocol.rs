//! 第一层：零 UI AI 无头观测与控制协议（纯 CPU 确定性，零 GPU/UI 依赖）。

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{
    DeterministicRng, EngineApp, FixedTimestepClock, HashLayer, LayeredWorldHash,
    canonical_f32_bits, canonical_f64_bits, hash_rng_clock, hash_to_hex,
};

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

/// 外部 L1 子系统向分层世界哈希贡献的 32 字节摘要集合（保持 L2 零 L1 运行时强耦合）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SubsystemHashes {
    /// 物理世界刚体、碰撞体与 KCC 子层摘要。
    pub physics_hash: [u8; 32],
    /// 导航网格、代理与流场子层摘要。
    pub nav_hash: [u8; 32],
    /// 输入队列、动作缓冲与上下文栈子层摘要。
    pub input_hash: [u8; 32],
    /// 骨骼动画播放器、混合槽位与挂点子层摘要。
    pub animation_hash: [u8; 32],
}

impl SubsystemHashes {
    /// 创建全零占位子系统哈希集合。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            physics_hash: [0; 32],
            nav_hash: [0; 32],
            input_hash: [0; 32],
            animation_hash: [0; 32],
        }
    }

    /// 设置物理子层哈希。
    #[must_use]
    pub const fn with_physics(mut self, hash: [u8; 32]) -> Self {
        self.physics_hash = hash;
        self
    }

    /// 设置导航子层哈希。
    #[must_use]
    pub const fn with_nav(mut self, hash: [u8; 32]) -> Self {
        self.nav_hash = hash;
        self
    }

    /// 设置输入子层哈希。
    #[must_use]
    pub const fn with_input(mut self, hash: [u8; 32]) -> Self {
        self.input_hash = hash;
        self
    }

    /// 设置骨骼动画子层哈希。
    #[must_use]
    pub const fn with_animation(mut self, hash: [u8; 32]) -> Self {
        self.animation_hash = hash;
        self
    }
}

/// 可稳定序列化为 JSON/RON 的 6 子层世界状态哈希摘要（与 [`LayeredWorldHash`] 一一对应）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SerializedLayeredWorldHash {
    /// ECS 实体与组件子层哈希（64 字符小写十六进制）。
    pub ecs_hash: String,
    /// 物理子层哈希（64 字符小写十六进制）。
    pub physics_hash: String,
    /// 导航子层哈希（64 字符小写十六进制）。
    pub nav_hash: String,
    /// 输入子层哈希（64 字符小写十六进制）。
    pub input_hash: String,
    /// RNG 与固定步长时钟子层哈希（64 字符小写十六进制）。
    pub rng_clock_hash: String,
    /// 骨骼动画子层哈希（64 字符小写十六进制）。
    pub animation_hash: String,
    /// 6 子层按规范顺序汇总的世界总哈希（64 字符小写十六进制）。
    pub world_hash: String,
}

impl Default for SerializedLayeredWorldHash {
    fn default() -> Self {
        Self::from_layered(&LayeredWorldHash::default())
    }
}

impl From<LayeredWorldHash> for SerializedLayeredWorldHash {
    fn from(value: LayeredWorldHash) -> Self {
        Self::from_layered(&value)
    }
}

impl From<&LayeredWorldHash> for SerializedLayeredWorldHash {
    fn from(value: &LayeredWorldHash) -> Self {
        Self::from_layered(value)
    }
}

impl SerializedLayeredWorldHash {
    /// 从 [`LayeredWorldHash`] 构造可序列化十六进制表示。
    #[must_use]
    pub fn from_layered(hash: &LayeredWorldHash) -> Self {
        Self {
            ecs_hash: hash_to_hex(&hash.ecs_hash),
            physics_hash: hash_to_hex(&hash.physics_hash),
            nav_hash: hash_to_hex(&hash.nav_hash),
            input_hash: hash_to_hex(&hash.input_hash),
            rng_clock_hash: hash_to_hex(&hash.rng_clock_hash),
            animation_hash: hash_to_hex(&hash.animation_hash),
            world_hash: hash_to_hex(&hash.world_hash),
        }
    }

    /// 反向解码为 [`LayeredWorldHash`] 并校验 `world_hash` 与 6 个子层哈希一致。
    pub fn to_layered(&self) -> Result<LayeredWorldHash, InspectorError> {
        let ecs = decode_hex_32("ecs_hash", &self.ecs_hash)?;
        let physics = decode_hex_32("physics_hash", &self.physics_hash)?;
        let nav = decode_hex_32("nav_hash", &self.nav_hash)?;
        let input = decode_hex_32("input_hash", &self.input_hash)?;
        let rng_clock = decode_hex_32("rng_clock_hash", &self.rng_clock_hash)?;
        let animation = decode_hex_32("animation_hash", &self.animation_hash)?;
        let expected_world = decode_hex_32("world_hash", &self.world_hash)?;

        let layered = LayeredWorldHash::from_layers(ecs, physics, nav, input, rng_clock, animation);
        if layered.world_hash != expected_world {
            return Err(InspectorError::BisectValidation {
                message: "serialized world_hash does not match recomputed 6-layer BLAKE3 hash"
                    .to_owned(),
            });
        }
        Ok(layered)
    }

    /// 按 [`HashLayer`] 读取对应子层的十六进制哈希字符串。
    #[must_use]
    pub fn layer_hex(&self, layer: HashLayer) -> &str {
        match layer {
            HashLayer::Ecs => &self.ecs_hash,
            HashLayer::Physics => &self.physics_hash,
            HashLayer::Nav => &self.nav_hash,
            HashLayer::Input => &self.input_hash,
            HashLayer::RngClock => &self.rng_clock_hash,
            HashLayer::Animation => &self.animation_hash,
        }
    }
}

/// 纯确定性帧预算与固定步长时钟摘要（零墙钟依赖）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FrameBudgetSummary {
    /// 单个固定仿真步长（毫秒）。
    pub fixed_dt_ms: f32,
    /// 单帧允许的最大钳制步长（毫秒）。
    pub max_frame_dt_ms: f32,
    /// 单帧最大固定步预算上限。
    pub max_fixed_steps_per_frame: u32,
    /// 当前仿真时间缩放倍率（`0.0` 表示暂停，`1.0` 为正常速率）。
    pub time_scale: f32,
    /// 当前未消耗累加时间（毫秒）。
    pub accumulator_ms: f32,
    /// 当前渲染插值因子 `alpha`（区间 `[0.0, 1.0]`）。
    pub interpolation_alpha: f32,
    /// 本次步进注入的逻辑帧间隔（毫秒；纯快照观测时为 `0.0`）。
    pub frame_dt_ms: f32,
    /// 逻辑帧间隔相对单步固定预算的占比（`frame_dt_ms / fixed_dt_ms`）。
    pub budget_utilization: f32,
    /// 本次注入帧间隔是否触发了 `max_frame_dt` 钳制天花板。
    pub clamped: bool,
}

impl FrameBudgetSummary {
    /// 从确定性固定步长时钟与显式逻辑帧间隔构造帧预算摘要。
    #[must_use]
    pub fn from_clock(clock: &FixedTimestepClock, frame_dt_seconds: f32) -> Self {
        let fixed_dt = clock.fixed_dt();
        let max_frame_dt = clock.max_frame_dt();
        let fixed_dt_ms = fixed_dt * 1000.0;
        let max_frame_dt_ms = max_frame_dt * 1000.0;
        let max_fixed_steps_per_frame = if fixed_dt > 0.0 {
            (max_frame_dt / fixed_dt).floor().max(1.0) as u32
        } else {
            1
        };
        let safe_frame_dt = if frame_dt_seconds.is_finite() && frame_dt_seconds > 0.0 {
            frame_dt_seconds
        } else {
            0.0
        };
        let frame_dt_ms = safe_frame_dt * 1000.0;
        let budget_utilization = if fixed_dt_ms > 0.0 {
            frame_dt_ms / fixed_dt_ms
        } else {
            0.0
        };
        let clamped = safe_frame_dt > max_frame_dt;

        Self {
            fixed_dt_ms,
            max_frame_dt_ms,
            max_fixed_steps_per_frame,
            time_scale: clock.time_scale(),
            accumulator_ms: clock.accumulator() * 1000.0,
            interpolation_alpha: clock.alpha(),
            frame_dt_ms,
            budget_utilization,
            clamped,
        }
    }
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
    /// 基于 `BLAKE3` 6 子层汇总计算得到的确定性世界总哈希（64 字符小写十六进制）。
    pub world_hash: String,
    /// 6 子层分层世界状态哈希摘要。
    pub layered_hash: SerializedLayeredWorldHash,
    /// 固定步长时钟与帧预算确定性摘要。
    pub frame_budget: FrameBudgetSummary,
    /// 当前页实体及其可检视组件快照列表（按 `entity_bits` 升序）。
    pub entities: Vec<EntitySnapshot>,
}

impl WorldSummary {
    /// 导出为确定性 JSON 字符串。
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    /// 从 JSON 字符串反序列化世界观测摘要。
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    /// 导出为确定性可读 RON 字符串。
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    /// 从 RON 字符串反序列化世界观测摘要。
    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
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
    /// 推进后世界当前存活实体总数。
    pub entity_count: usize,
    /// 推进后的确定性世界总哈希（与 `layered_hash.world_hash` 一致）。
    pub world_hash: String,
    /// 推进后的 6 子层分层世界状态哈希摘要。
    pub layered_hash: SerializedLayeredWorldHash,
    /// 本次步进对应的确定性帧预算摘要。
    pub frame_budget: FrameBudgetSummary,
}

impl StepExecutionReport {
    /// 导出为确定性 JSON 字符串。
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    /// 从 JSON 字符串反序列化步进执行报告。
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    /// 导出为确定性可读 RON 字符串。
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    /// 从 RON 字符串反序列化步进执行报告。
    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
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

    /// 计算当前 [`EngineApp`] 的 6 子层确定性 [`LayeredWorldHash`]（外部 L1 子层采用全零占位）。
    #[must_use]
    pub fn compute_layered_world_hash(&self, app: &EngineApp) -> LayeredWorldHash {
        compute_app_layered_world_hash(app, &self.registry, &SubsystemHashes::default())
    }

    /// 结合外部 L1 子系统哈希计算当前 [`EngineApp`] 的完整 6 子层 [`LayeredWorldHash`]。
    #[must_use]
    pub fn compute_layered_world_hash_with_subsystems(
        &self,
        app: &EngineApp,
        subsystems: &SubsystemHashes,
    ) -> LayeredWorldHash {
        compute_app_layered_world_hash(app, &self.registry, subsystems)
    }

    /// 计算当前 [`EngineApp`] 的确定性 `BLAKE3` 世界总哈希（64 字符小写十六进制）。
    ///
    /// 对 `-0.0` 执行 `+0.0` 规范化并对 `NaN` 统一位模式，保证跨平台逐字节一致。
    #[must_use]
    pub fn compute_world_hash(&self, app: &EngineApp) -> String {
        compute_app_world_hash(app, &self.registry)
    }

    /// 按查询条件采集确定性结构化 [`WorldSummary`]。
    #[must_use]
    pub fn snapshot_world(&self, app: &EngineApp, query: &EntityQuery) -> WorldSummary {
        self.snapshot_world_with_subsystems(app, query, &SubsystemHashes::default())
    }

    /// 按查询条件并融合外部子系统哈希采集确定性结构化 [`WorldSummary`]。
    #[must_use]
    pub fn snapshot_world_with_subsystems(
        &self,
        app: &EngineApp,
        query: &EntityQuery,
        subsystems: &SubsystemHashes,
    ) -> WorldSummary {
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

        let layered = self.compute_layered_world_hash_with_subsystems(app, subsystems);
        let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
        let world_hash = layered_hash.world_hash.clone();

        WorldSummary {
            tick: app.tick(),
            frame_count: app.frame_count(),
            total_entity_count,
            matched_entity_count,
            world_hash,
            layered_hash,
            frame_budget: FrameBudgetSummary::from_clock(app.clock(), 0.0),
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
            SnapshotFormat::Json => summary.to_json(),
            SnapshotFormat::Ron => summary.to_ron(),
        }
    }

    /// 执行一条无头控制/观测协议命令并返回结构化响应。
    pub fn execute(
        &self,
        app: &mut EngineApp,
        command: HeadlessCommand,
    ) -> Result<HeadlessResponse, InspectorError> {
        self.execute_with_subsystems(app, command, &SubsystemHashes::default())
    }

    /// 携带外部 L1 子系统哈希执行一条无头控制/观测协议命令并返回结构化响应。
    pub fn execute_with_subsystems(
        &self,
        app: &mut EngineApp,
        command: HeadlessCommand,
        subsystems: &SubsystemHashes,
    ) -> Result<HeadlessResponse, InspectorError> {
        match command {
            HeadlessCommand::InspectWorld { query } => Ok(HeadlessResponse::World(
                self.snapshot_world_with_subsystems(app, &query, subsystems),
            )),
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
                let layered = self.compute_layered_world_hash_with_subsystems(app, subsystems);
                let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
                let world_hash = layered_hash.world_hash.clone();
                let step_dt = app.clock().fixed_dt() * (ticks as f32);
                Ok(HeadlessResponse::Stepped(StepExecutionReport {
                    tick: app.tick(),
                    frame_count: app.frame_count(),
                    fixed_steps: ticks,
                    entity_count: app.world().len() as usize,
                    world_hash,
                    layered_hash,
                    frame_budget: FrameBudgetSummary::from_clock(app.clock(), step_dt),
                }))
            }
            HeadlessCommand::StepFrame { delta_seconds } => {
                let report = app.step_frame(delta_seconds);
                let layered = self.compute_layered_world_hash_with_subsystems(app, subsystems);
                let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
                let world_hash = layered_hash.world_hash.clone();
                Ok(HeadlessResponse::Stepped(StepExecutionReport {
                    tick: report.tick,
                    frame_count: report.frame_count,
                    fixed_steps: report.fixed_steps,
                    entity_count: app.world().len() as usize,
                    world_hash,
                    layered_hash,
                    frame_budget: FrameBudgetSummary::from_clock(app.clock(), delta_seconds),
                }))
            }
        }
    }
}

/// 计算任意 [`EngineApp`] 的 ECS 实体与组件子层 32 字节 `BLAKE3` 哈希。
#[must_use]
pub fn compute_app_ecs_hash(app: &EngineApp, registry: &InspectorComponentRegistry) -> [u8; 32] {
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

    *hasher.finalize().as_bytes()
}

/// 计算任意 [`EngineApp`] 的 6 子层确定性 [`LayeredWorldHash`]。
///
/// 其中 `ecs_hash` 由可检视 ECS 快照计算，`rng_clock_hash` 优先读取 `EngineApp` 资源中的
/// [`DeterministicRng`] 并结合固定步长时钟通过 [`hash_rng_clock`] 生成。
#[must_use]
pub fn compute_app_layered_world_hash(
    app: &EngineApp,
    registry: &InspectorComponentRegistry,
    subsystems: &SubsystemHashes,
) -> LayeredWorldHash {
    let ecs_hash = compute_app_ecs_hash(app, registry);
    let default_rng = DeterministicRng::new(0);
    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .unwrap_or(&default_rng);
    let rng_clock_hash = hash_rng_clock(rng, app.clock());

    LayeredWorldHash::from_layers(
        ecs_hash,
        subsystems.physics_hash,
        subsystems.nav_hash,
        subsystems.input_hash,
        rng_clock_hash,
        subsystems.animation_hash,
    )
}

/// 计算任意 [`EngineApp`] 的确定性 `BLAKE3` 世界总哈希（64 字符小写十六进制）。
#[must_use]
pub fn compute_app_world_hash(app: &EngineApp, registry: &InspectorComponentRegistry) -> String {
    compute_app_layered_world_hash(app, registry, &SubsystemHashes::default()).world_hash_hex()
}

pub(crate) fn serialize_json<T: Serialize>(value: &T) -> Result<String, InspectorError> {
    serde_json::to_string(value).map_err(|err| InspectorError::Serialization {
        format: "json",
        message: err.to_string(),
    })
}

pub(crate) fn deserialize_json<T: for<'de> Deserialize<'de>>(
    input: &str,
) -> Result<T, InspectorError> {
    serde_json::from_str(input).map_err(|err| InspectorError::Serialization {
        format: "json",
        message: err.to_string(),
    })
}

pub(crate) fn serialize_ron<T: Serialize>(value: &T) -> Result<String, InspectorError> {
    let config = PrettyConfig::new()
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false);
    ron::ser::to_string_pretty(value, config).map_err(|err| InspectorError::Serialization {
        format: "ron",
        message: err.to_string(),
    })
}

pub(crate) fn deserialize_ron<T: for<'de> Deserialize<'de>>(
    input: &str,
) -> Result<T, InspectorError> {
    ron::from_str(input).map_err(|err| InspectorError::Serialization {
        format: "ron",
        message: err.to_string(),
    })
}

fn decode_hex_32(field: &str, hex: &str) -> Result<[u8; 32], InspectorError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(InspectorError::BisectValidation {
            message: format!(
                "invalid hex length for `{field}`: expected 64 chars, got {}",
                bytes.len()
            ),
        });
    }
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| InspectorError::BisectValidation {
            message: format!("invalid hex character in `{field}` at offset {}", idx * 2),
        })?;
        let lo =
            hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| InspectorError::BisectValidation {
                message: format!(
                    "invalid hex character in `{field}` at offset {}",
                    idx * 2 + 1
                ),
            })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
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
