//! 确定性时间线增量压缩编解码器、关键帧随机定位索引与 AI-First 预算受控诊断导出。
//!
//! 严格保持 100% 纯 CPU 无头确定性（仅使用 `BTreeMap`/`BTreeSet`，零墙钟依赖，零 panic 清洗畸形输入）：
//! - **周期关键帧 + 增量补丁**：按 `keyframe_interval`（非法 `0` 自动归一化为 `1`）周期性存储完整
//!   [`WorldSummary`] 关键帧，中间帧仅存储实体/组件增量补丁与 `world_hash`。
//! - **快速随机定位**：通过有序 `keyframe_index` 二分查找定位最近关键帧，并按序回放增量补丁，
//!   无损重建任意 `tick` 的完整帧快照。
//! - **确定性统计与完整性校验**：提供原始估算字节、压缩字节、关键帧数、增量帧数、压缩比与
//!   `BLAKE3` 负载校验，对截断、损坏、版本不兼容或越界输入返回结构化 [`InspectorError::TimelineCodec`]。
//! - **AI-First 诊断导出包**：支持 `JSON` / `RON` / `Markdown` 三种格式及
//!   `max_frames` / `max_entities_per_frame` / `max_bytes` 确定性预算裁剪与精确截断审计元信息。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash_to_hex;

use crate::error::InspectorError;
use crate::protocol::{
    FrameBudgetSummary, SerializedLayeredWorldHash, WorldSummary, deserialize_json,
    deserialize_ron, serialize_json, serialize_ron,
};
use crate::registry::{ComponentSnapshot, EntitySnapshot};

/// 时间线压缩编码 Schema 版本号。
pub const TIMELINE_CODEC_SCHEMA_VERSION: u32 = 1;

/// 默认关键帧间隔（每 16 帧插入 1 个完整关键帧）。
pub const DEFAULT_KEYFRAME_INTERVAL: usize = 16;

/// 二进制封装魔数（8 字节固定头）。
pub const TIMELINE_BINARY_MAGIC: [u8; 8] = *b"UBTLCD01";

/// 二进制封装固定头部字节数：`magic(8) + version(4) + payload_len(4) + blake3(32) = 48`。
const BINARY_HEADER_LEN: usize = 48;

/// 时间线压缩编码器配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineCodecConfig {
    /// 关键帧采样间隔（非法 `0` 将在编码时自动归一化为 `1`）。
    pub keyframe_interval: usize,
}

impl Default for TimelineCodecConfig {
    fn default() -> Self {
        Self {
            keyframe_interval: DEFAULT_KEYFRAME_INTERVAL,
        }
    }
}

impl TimelineCodecConfig {
    /// 以指定关键帧间隔构造配置（`0` 将被归一化为 `1`）。
    #[must_use]
    pub const fn new(keyframe_interval: usize) -> Self {
        Self { keyframe_interval }
    }

    /// 返回归一化后的有效关键帧间隔（严格 `>= 1`）。
    #[must_use]
    pub const fn normalized_keyframe_interval(&self) -> usize {
        if self.keyframe_interval == 0 {
            1
        } else {
            self.keyframe_interval
        }
    }
}

/// 关键帧二分查找索引条目。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyframeIndexEntry {
    /// 关键帧对应的仿真 Tick。
    pub tick: u64,
    /// 该关键帧在 [`CompressedTimeline::frames`] 中的下标位置。
    pub frame_index: usize,
}

/// 单个存续实体在相邻两帧之间的确定性增量补丁。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityDelta {
    /// 实体编码位（`Entity::to_bits().get()`）。
    pub entity_bits: u64,
    /// 实体名称变更（`Some(new_name)` 表示变更，`None` 表示未变更）。
    pub name: Option<Option<String>>,
    /// 父实体编码位变更（`Some(new_parent)` 表示变更，`None` 表示未变更）。
    pub parent_bits: Option<Option<u64>>,
    /// 新增或发生字段变更的组件完整快照列表（按组件名升序）。
    pub upserted_components: Vec<ComponentSnapshot>,
    /// 本帧从该实体移除的组件名列表（按组件名升序）。
    pub removed_components: Vec<String>,
}

/// 相邻两帧之间的完整世界增量补丁。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineFrameDelta {
    /// 当前帧累计固定仿真 Tick。
    pub tick: u64,
    /// 当前帧累计渲染帧计数。
    pub frame_count: u64,
    /// 当前帧存活实体总数。
    pub total_entity_count: usize,
    /// 当前帧命中查询实体总数。
    pub matched_entity_count: usize,
    /// 6 子层汇总世界总哈希（64 字符小写十六进制）。
    pub world_hash: String,
    /// 6 子层分层世界状态哈希摘要。
    pub layered_hash: SerializedLayeredWorldHash,
    /// 确定性帧预算与固定步长时钟摘要。
    pub frame_budget: FrameBudgetSummary,
    /// 本帧新生成的实体快照列表（按 `entity_bits` 升序）。
    pub spawned_entities: Vec<EntitySnapshot>,
    /// 本帧销毁的实体编码位列表（升序）。
    pub removed_entities: Vec<u64>,
    /// 本帧发生属性或组件变更的实体增量补丁列表（按 `entity_bits` 升序）。
    pub updated_entities: Vec<EntityDelta>,
}

/// 压缩时间线中的单帧编码条目（关键帧或增量补丁帧）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CompressedTimelineFrame {
    /// 完整关键帧快照。
    Keyframe(WorldSummary),
    /// 相对上一帧的确定性实体/组件增量补丁。
    Delta(TimelineFrameDelta),
}

impl CompressedTimelineFrame {
    /// 返回该帧对应的仿真 Tick。
    #[must_use]
    pub const fn tick(&self) -> u64 {
        match self {
            Self::Keyframe(summary) => summary.tick,
            Self::Delta(delta) => delta.tick,
        }
    }

    /// 返回该帧记录的世界总哈希字符串切片。
    #[must_use]
    pub fn world_hash(&self) -> &str {
        match self {
            Self::Keyframe(summary) => &summary.world_hash,
            Self::Delta(delta) => &delta.world_hash,
        }
    }

    /// 返回该帧是否为完整关键帧。
    #[must_use]
    pub const fn is_keyframe(&self) -> bool {
        matches!(self, Self::Keyframe(_))
    }
}

/// 时间线压缩统计摘要（100% 确定性）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TimelineCompressionStats {
    /// 时间线总帧数（`keyframe_count + delta_frame_count`）。
    pub total_frames: usize,
    /// 关键帧数量。
    pub keyframe_count: usize,
    /// 增量补丁帧数量。
    pub delta_frame_count: usize,
    /// 生效的归一化关键帧间隔。
    pub keyframe_interval: usize,
    /// 原始未压缩全量帧序列化估算字节数（紧凑 JSON UTF-8 字节长度）。
    pub raw_estimated_bytes: usize,
    /// 压缩后时间线序列化字节数（紧凑 JSON UTF-8 字节长度）。
    pub compressed_bytes: usize,
    /// 压缩比（`compressed_bytes / raw_estimated_bytes`；空时间线时为 `1.0`，`< 1.0` 表示产生压缩收益）。
    pub compression_ratio: f64,
}

impl TimelineCompressionStats {
    /// 返回空间节省比例（`1.0 - compression_ratio`）。
    #[must_use]
    pub fn space_savings_ratio(&self) -> f64 {
        1.0 - self.compression_ratio
    }
}

/// 压缩后的确定性时间线载体（含关键帧二分查找索引与 `BLAKE3` 完整性摘要）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompressedTimeline {
    /// 编码格式 Schema 版本号。
    pub schema_version: u32,
    /// 生效的归一化关键帧间隔（严格 `>= 1`）。
    pub keyframe_interval: usize,
    /// 按 `tick` 与 `frame_index` 严格升序排列的关键帧索引。
    pub keyframe_index: Vec<KeyframeIndexEntry>,
    /// 按 `tick` 严格升序排列的压缩帧序列。
    pub frames: Vec<CompressedTimelineFrame>,
    /// 覆盖版本、关键帧索引与帧序列的确定性 `BLAKE3` 十六进制摘要。
    pub payload_blake3: String,
}

#[derive(Serialize)]
struct TimelineDigestPayload<'a> {
    schema_version: u32,
    keyframe_interval: usize,
    keyframe_index: &'a [KeyframeIndexEntry],
    frames: &'a [CompressedTimelineFrame],
}

impl CompressedTimeline {
    /// 将按 `tick` 严格升序排列的 [`WorldSummary`] 序列编码为 [`CompressedTimeline`]。
    ///
    /// - `config.keyframe_interval == 0` 自动归一化为 `1`（全关键帧模式）。
    /// - 对空序列返回合法空时间线；若存在非严格递增或重复 `tick`，返回结构化错误。
    pub fn encode(
        frames: &[WorldSummary],
        config: TimelineCodecConfig,
    ) -> Result<Self, InspectorError> {
        let mut encoder = TimelineEncoder::new(config);
        for frame in frames {
            encoder.push_frame(frame.clone())?;
        }
        encoder.finish()
    }

    /// 返回时间线包含的总帧数。
    #[must_use]
    pub const fn len(&self) -> usize {
        self.frames.len()
    }

    /// 返回时间线是否为空。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// 返回时间线覆盖的 `(first_tick, last_tick)` 区间（空时间线返回 `None`）。
    #[must_use]
    pub fn tick_range(&self) -> Option<(u64, u64)> {
        let first = self.frames.first()?.tick();
        let last = self.frames.last()?.tick();
        Some((first, last))
    }

    /// 返回关键帧总数。
    #[must_use]
    pub const fn keyframe_count(&self) -> usize {
        self.keyframe_index.len()
    }

    /// 返回增量补丁帧总数。
    #[must_use]
    pub const fn delta_frame_count(&self) -> usize {
        self.frames.len().saturating_sub(self.keyframe_index.len())
    }

    /// 全面校验版本、关键帧索引、`BLAKE3` 摘要与增量补丁链完整性。
    pub fn validate(&self) -> Result<(), InspectorError> {
        if self.schema_version != TIMELINE_CODEC_SCHEMA_VERSION {
            return Err(codec_err(
                "unsupported_version",
                format!(
                    "unsupported timeline codec schema version {}: expected {}",
                    self.schema_version, TIMELINE_CODEC_SCHEMA_VERSION
                ),
            ));
        }

        if self.keyframe_interval == 0 {
            return Err(codec_err(
                "corrupt_payload",
                "keyframe_interval must be >= 1 in encoded timeline",
            ));
        }

        let expected_digest = compute_timeline_digest(
            self.schema_version,
            self.keyframe_interval,
            &self.keyframe_index,
            &self.frames,
        )?;
        if self.payload_blake3 != expected_digest {
            return Err(codec_err(
                "corrupt_payload",
                "timeline payload_blake3 checksum mismatch",
            ));
        }

        if self.frames.is_empty() {
            if !self.keyframe_index.is_empty() {
                return Err(codec_err(
                    "corrupt_payload",
                    "empty timeline cannot contain keyframe_index entries",
                ));
            }
            return Ok(());
        }

        if !self.frames[0].is_keyframe() {
            return Err(codec_err(
                "corrupt_payload",
                "first frame in non-empty compressed timeline must be a keyframe",
            ));
        }

        let mut expected_index = Vec::new();
        let mut prev_tick: Option<u64> = None;
        for (idx, frame) in self.frames.iter().enumerate() {
            let tick = frame.tick();
            if let Some(prev) = prev_tick
                && tick <= prev
            {
                return Err(codec_err(
                    "invalid_timeline",
                    format!(
                        "non-monotonic tick at frame index {idx}: previous {prev}, current {tick}"
                    ),
                ));
            }
            prev_tick = Some(tick);

            if frame.is_keyframe() {
                expected_index.push(KeyframeIndexEntry {
                    tick,
                    frame_index: idx,
                });
            }
        }

        if self.keyframe_index != expected_index {
            return Err(codec_err(
                "corrupt_payload",
                "keyframe_index does not match encoded keyframe positions",
            ));
        }

        // 验证所有增量补丁链均可无损应用，避免静默损坏延迟到随机定位阶段。
        let _ = self.decode_all_unchecked()?;
        Ok(())
    }

    /// 通过关键帧二分查找 + 增量顺序回放快速随机定位并重建指定 `tick` 的完整 [`WorldSummary`]。
    pub fn reconstruct_tick(&self, target_tick: u64) -> Result<WorldSummary, InspectorError> {
        if self.schema_version != TIMELINE_CODEC_SCHEMA_VERSION {
            return Err(codec_err(
                "unsupported_version",
                format!(
                    "unsupported timeline codec schema version {}: expected {}",
                    self.schema_version, TIMELINE_CODEC_SCHEMA_VERSION
                ),
            ));
        }

        if self.frames.is_empty() || self.keyframe_index.is_empty() {
            return Err(codec_err(
                "tick_out_of_range",
                format!("timeline is empty; tick {target_tick} is out of range"),
            ));
        }

        match self
            .keyframe_index
            .binary_search_by_key(&target_tick, |entry| entry.tick)
        {
            Ok(kf_pos) => {
                let frame_idx = self.keyframe_index[kf_pos].frame_index;
                match self.frames.get(frame_idx) {
                    Some(CompressedTimelineFrame::Keyframe(summary)) => Ok(summary.clone()),
                    _ => Err(codec_err(
                        "corrupt_payload",
                        format!(
                            "keyframe index entry {kf_pos} points to invalid frame {frame_idx}"
                        ),
                    )),
                }
            }
            Err(0) => Err(codec_err(
                "tick_out_of_range",
                format!(
                    "target tick {target_tick} precedes first keyframe tick {}",
                    self.keyframe_index[0].tick
                ),
            )),
            Err(insert_pos) => {
                let anchor = self.keyframe_index[insert_pos - 1];
                let next_kf_frame_idx = self
                    .keyframe_index
                    .get(insert_pos)
                    .map_or(self.frames.len(), |entry| entry.frame_index);

                let mut working = match self.frames.get(anchor.frame_index) {
                    Some(CompressedTimelineFrame::Keyframe(summary)) => summary.clone(),
                    _ => {
                        return Err(codec_err(
                            "corrupt_payload",
                            format!(
                                "keyframe anchor at frame index {} is missing or not a keyframe",
                                anchor.frame_index
                            ),
                        ));
                    }
                };

                let replay_end = next_kf_frame_idx.min(self.frames.len());
                let replay_start = anchor.frame_index.saturating_add(1);
                for frame in self.frames.get(replay_start..replay_end).unwrap_or(&[]) {
                    match frame {
                        CompressedTimelineFrame::Delta(delta) => {
                            if delta.tick > target_tick {
                                break;
                            }
                            working = apply_frame_delta(&working, delta)?;
                            if working.tick == target_tick {
                                return Ok(working);
                            }
                        }
                        CompressedTimelineFrame::Keyframe(_) => {
                            return Err(codec_err(
                                "corrupt_payload",
                                "unexpected keyframe inside delta replay span",
                            ));
                        }
                    }
                }

                Err(codec_err(
                    "tick_out_of_range",
                    format!("tick {target_tick} does not exist in compressed timeline"),
                ))
            }
        }
    }

    /// 按时间顺序完整解码并还原所有帧的 [`WorldSummary`] 快照。
    pub fn decode_all(&self) -> Result<Vec<WorldSummary>, InspectorError> {
        self.validate()?;
        self.decode_all_unchecked()
    }

    fn decode_all_unchecked(&self) -> Result<Vec<WorldSummary>, InspectorError> {
        let mut decoded = Vec::with_capacity(self.frames.len());
        let mut current: Option<WorldSummary> = None;

        for (idx, frame) in self.frames.iter().enumerate() {
            match frame {
                CompressedTimelineFrame::Keyframe(summary) => {
                    let canonical = canonicalize_world_summary(summary);
                    current = Some(canonical.clone());
                    decoded.push(canonical);
                }
                CompressedTimelineFrame::Delta(delta) => {
                    let Some(prev) = current.as_ref() else {
                        return Err(codec_err(
                            "corrupt_payload",
                            format!("delta frame at index {idx} has no preceding keyframe"),
                        ));
                    };
                    let next = apply_frame_delta(prev, delta)?;
                    current = Some(next.clone());
                    decoded.push(next);
                }
            }
        }

        Ok(decoded)
    }

    /// 计算确定性压缩统计摘要（原始估算字节、压缩字节、关键帧数、增量帧数与压缩比）。
    pub fn stats(&self) -> Result<TimelineCompressionStats, InspectorError> {
        self.validate()?;
        let decoded = self.decode_all_unchecked()?;
        let raw_estimated_bytes = if decoded.is_empty() {
            0
        } else {
            serialize_json(&decoded)?.len()
        };
        let compressed_bytes = if self.frames.is_empty() {
            0
        } else {
            self.to_json()?.len()
        };
        let compression_ratio = if raw_estimated_bytes == 0 {
            1.0
        } else {
            compressed_bytes as f64 / raw_estimated_bytes as f64
        };

        Ok(TimelineCompressionStats {
            total_frames: self.frames.len(),
            keyframe_count: self.keyframe_count(),
            delta_frame_count: self.delta_frame_count(),
            keyframe_interval: self.keyframe_interval,
            raw_estimated_bytes,
            compressed_bytes,
            compression_ratio,
        })
    }

    /// 编码为带魔数、版本号、长度前缀与 `BLAKE3` 校验和的确定性二进制字节流。
    pub fn to_bytes(&self) -> Result<Vec<u8>, InspectorError> {
        self.validate()?;
        let payload = serialize_json(self)?;
        let payload_bytes = payload.as_bytes();
        let payload_len = u32::try_from(payload_bytes.len()).map_err(|_| {
            codec_err(
                "invalid_timeline",
                format!(
                    "compressed timeline payload exceeds u32::MAX bytes ({})",
                    payload_bytes.len()
                ),
            )
        })?;
        let digest = blake3::hash(payload_bytes);

        let mut out = Vec::with_capacity(BINARY_HEADER_LEN + payload_bytes.len());
        out.extend_from_slice(&TIMELINE_BINARY_MAGIC);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(digest.as_bytes());
        out.extend_from_slice(payload_bytes);
        Ok(out)
    }

    /// 从确定性二进制字节流解码并完整校验，对任何截断、损坏或版本不兼容输入返回结构化错误且零 panic。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InspectorError> {
        if bytes.len() < BINARY_HEADER_LEN {
            return Err(codec_err(
                "truncated_input",
                format!(
                    "binary timeline header truncated: expected at least {BINARY_HEADER_LEN} bytes, got {}",
                    bytes.len()
                ),
            ));
        }

        if bytes[..8] != TIMELINE_BINARY_MAGIC {
            return Err(codec_err(
                "corrupt_payload",
                "invalid binary timeline magic header",
            ));
        }

        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != TIMELINE_CODEC_SCHEMA_VERSION {
            return Err(codec_err(
                "unsupported_version",
                format!(
                    "unsupported binary timeline version {version}: expected {TIMELINE_CODEC_SCHEMA_VERSION}"
                ),
            ));
        }

        let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = BINARY_HEADER_LEN.checked_add(payload_len).ok_or_else(|| {
            codec_err("corrupt_payload", "binary timeline payload length overflow")
        })?;

        if bytes.len() < expected_total {
            return Err(codec_err(
                "truncated_input",
                format!(
                    "binary timeline payload truncated: expected {expected_total} bytes, got {}",
                    bytes.len()
                ),
            ));
        }

        if bytes.len() > expected_total {
            return Err(codec_err(
                "corrupt_payload",
                format!(
                    "binary timeline has unexpected trailing bytes: expected {expected_total}, got {}",
                    bytes.len()
                ),
            ));
        }

        let expected_checksum = &bytes[16..48];
        let payload_slice = &bytes[BINARY_HEADER_LEN..expected_total];
        let actual_checksum = blake3::hash(payload_slice);
        if actual_checksum.as_bytes() != expected_checksum {
            return Err(codec_err(
                "corrupt_payload",
                "binary timeline BLAKE3 checksum mismatch",
            ));
        }

        let json_str = std::str::from_utf8(payload_slice).map_err(|err| {
            codec_err(
                "corrupt_payload",
                format!("binary timeline payload is not valid UTF-8: {err}"),
            )
        })?;

        let decoded: Self = deserialize_json(json_str).map_err(|err| {
            codec_err(
                "corrupt_payload",
                format!("failed to parse binary timeline JSON body: {err}"),
            )
        })?;
        decoded.validate()?;
        Ok(decoded)
    }

    /// 导出为确定性紧凑 JSON 字符串。
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    /// 从 JSON 字符串解码并校验压缩时间线（畸形/截断输入返回结构化错误，零 panic）。
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        let decoded: Self = deserialize_json(input).map_err(|err| {
            if is_likely_truncated_text(input) {
                codec_err("truncated_input", format!("truncated JSON timeline: {err}"))
            } else {
                codec_err("corrupt_payload", format!("invalid JSON timeline: {err}"))
            }
        })?;
        decoded.validate()?;
        Ok(decoded)
    }

    /// 导出为确定性可读 RON 字符串。
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    /// 从 RON 字符串解码并校验压缩时间线（畸形/截断输入返回结构化错误，零 panic）。
    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        let decoded: Self = deserialize_ron(input).map_err(|err| {
            if is_likely_truncated_text(input) {
                codec_err("truncated_input", format!("truncated RON timeline: {err}"))
            } else {
                codec_err("corrupt_payload", format!("invalid RON timeline: {err}"))
            }
        })?;
        decoded.validate()?;
        Ok(decoded)
    }

    /// 按指定格式与预算上限导出 AI-First 确定性诊断包。
    pub fn export_diagnostic(
        &self,
        format: DiagnosticExportFormat,
        budget: DiagnosticExportBudget,
    ) -> Result<DiagnosticExportOutput, InspectorError> {
        export_timeline_diagnostic(self, format, budget)
    }
}

/// 增量式确定性时间线编码构建器。
#[derive(Debug, Clone)]
pub struct TimelineEncoder {
    keyframe_interval: usize,
    keyframe_index: Vec<KeyframeIndexEntry>,
    frames: Vec<CompressedTimelineFrame>,
    last_frame: Option<WorldSummary>,
}

impl Default for TimelineEncoder {
    fn default() -> Self {
        Self::new(TimelineCodecConfig::default())
    }
}

impl TimelineEncoder {
    /// 使用给定配置创建时间线编码器（`keyframe_interval == 0` 自动归一化为 `1`）。
    #[must_use]
    pub const fn new(config: TimelineCodecConfig) -> Self {
        Self {
            keyframe_interval: config.normalized_keyframe_interval(),
            keyframe_index: Vec::new(),
            frames: Vec::new(),
            last_frame: None,
        }
    }

    /// 返回生效的归一化关键帧间隔（严格 `>= 1`）。
    #[must_use]
    pub const fn keyframe_interval(&self) -> usize {
        self.keyframe_interval
    }

    /// 返回已推入的帧数量。
    #[must_use]
    pub const fn len(&self) -> usize {
        self.frames.len()
    }

    /// 返回当前是否尚未推入任何帧。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// 按时间顺序推入一帧 [`WorldSummary`]（要求 `tick` 相对前一帧严格递增）。
    pub fn push_frame(&mut self, frame: WorldSummary) -> Result<(), InspectorError> {
        let canonical = canonicalize_world_summary(&frame);
        if let Some(prev) = self.last_frame.as_ref()
            && canonical.tick <= prev.tick
        {
            return Err(codec_err(
                "invalid_timeline",
                format!(
                    "timeline tick must be strictly increasing: previous {}, got {}",
                    prev.tick, canonical.tick
                ),
            ));
        }

        let frame_index = self.frames.len();
        if frame_index.is_multiple_of(self.keyframe_interval) {
            self.keyframe_index.push(KeyframeIndexEntry {
                tick: canonical.tick,
                frame_index,
            });
            self.frames
                .push(CompressedTimelineFrame::Keyframe(canonical.clone()));
        } else {
            let prev = self.last_frame.as_ref().ok_or_else(|| {
                codec_err(
                    "invalid_timeline",
                    "cannot encode delta frame without preceding frame",
                )
            })?;
            let delta = compute_frame_delta(prev, &canonical);
            self.frames.push(CompressedTimelineFrame::Delta(delta));
        }

        self.last_frame = Some(canonical);
        Ok(())
    }

    /// 结束编码并生成带 `BLAKE3` 完整性校验的 [`CompressedTimeline`]。
    pub fn finish(self) -> Result<CompressedTimeline, InspectorError> {
        let payload_blake3 = compute_timeline_digest(
            TIMELINE_CODEC_SCHEMA_VERSION,
            self.keyframe_interval,
            &self.keyframe_index,
            &self.frames,
        )?;
        Ok(CompressedTimeline {
            schema_version: TIMELINE_CODEC_SCHEMA_VERSION,
            keyframe_interval: self.keyframe_interval,
            keyframe_index: self.keyframe_index,
            frames: self.frames,
            payload_blake3,
        })
    }
}

/// AI-First 诊断导出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DiagnosticExportFormat {
    /// 紧凑确定性 JSON 格式。
    Json,
    /// 可读确定性 RON 格式。
    Ron,
    /// 面向 AI 审阅与人工排障的确定性 Markdown 报告格式。
    Markdown,
}

/// AI-First 诊断导出预算控制参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticExportBudget {
    /// 最多导出的帧数上限（`None` 表示不限制）。
    pub max_frames: Option<usize>,
    /// 单帧最多导出的实体数量上限（`None` 表示不限制）。
    pub max_entities_per_frame: Option<usize>,
    /// 导出负载总 UTF-8 字节数上限（`None` 表示不限制）。
    pub max_bytes: Option<usize>,
}

impl Default for DiagnosticExportBudget {
    fn default() -> Self {
        Self {
            max_frames: Some(64),
            max_entities_per_frame: Some(128),
            max_bytes: Some(256 * 1024),
        }
    }
}

impl DiagnosticExportBudget {
    /// 构造无任何上限约束的导出预算。
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            max_frames: None,
            max_entities_per_frame: None,
            max_bytes: None,
        }
    }

    /// 设置最大导出帧数上限。
    #[must_use]
    pub const fn with_max_frames(mut self, max_frames: Option<usize>) -> Self {
        self.max_frames = max_frames;
        self
    }

    /// 设置单帧最大导出实体数上限。
    #[must_use]
    pub const fn with_max_entities_per_frame(
        mut self,
        max_entities_per_frame: Option<usize>,
    ) -> Self {
        self.max_entities_per_frame = max_entities_per_frame;
        self
    }

    /// 设置导出负载最大字节数上限。
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: Option<usize>) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

/// AI-First 诊断导出包元信息（精确标注截断状态与省略计数）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticExportMetadata {
    /// 导出 Schema 版本号。
    pub schema_version: u32,
    /// 导出格式。
    pub format: DiagnosticExportFormat,
    /// 原始时间线总帧数。
    pub total_frames: usize,
    /// 实际导出的帧数。
    pub exported_frames: usize,
    /// 因帧数或字节预算被省略的帧数。
    pub omitted_frames: usize,
    /// 在保留帧中因单帧实体预算或字节预算被省略的实体总数。
    pub omitted_entities: usize,
    /// 是否发生任何形式的确定性截断。
    pub truncated: bool,
    /// 是否触发了 `max_bytes` 字节上限裁剪。
    pub byte_budget_exceeded: bool,
    /// 本次生效的预算上限参数。
    pub budget: DiagnosticExportBudget,
    /// 压缩时间线的确定性统计摘要。
    pub compression_stats: TimelineCompressionStats,
    /// 实际导出帧覆盖的 `(first_tick, last_tick)` 区间（空导出为 `None`）。
    pub tick_range: Option<(u64, u64)>,
}

/// 诊断导出包中的单帧摘要记录。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticExportFrame {
    /// 仿真 Tick。
    pub tick: u64,
    /// 渲染帧计数。
    pub frame_count: u64,
    /// 该帧在压缩时间线中是否为关键帧。
    pub is_keyframe: bool,
    /// 世界总哈希（64 字符小写十六进制）。
    pub world_hash: String,
    /// 该帧原始存活实体总数。
    pub total_entity_count: usize,
    /// 本次导出的实体列表（按 `entity_bits` 升序）。
    pub entities: Vec<EntitySnapshot>,
    /// 本帧因预算上限省略的实体数量。
    pub omitted_entities: usize,
}

/// 结构化诊断导出包（JSON / RON 的直接序列化载体，也是 Markdown 渲染输入）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticExportBundle {
    /// 导出审计元信息。
    pub metadata: DiagnosticExportMetadata,
    /// 按时间升序排列的导出帧列表。
    pub frames: Vec<DiagnosticExportFrame>,
}

/// AI-First 诊断导出最终输出（含负载文本、字节数与 `BLAKE3` 摘要）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticExportOutput {
    /// 导出格式。
    pub format: DiagnosticExportFormat,
    /// 审计元信息（含 `truncated`、`omitted_frames`、`omitted_entities`）。
    pub metadata: DiagnosticExportMetadata,
    /// 确定性导出负载文本（严格满足 `max_bytes` 上限）。
    pub payload: String,
    /// 负载 UTF-8 字节长度（等于 `payload.len()`）。
    pub byte_len: usize,
    /// 负载 `BLAKE3` 十六进制摘要（64 字符小写十六进制）。
    pub payload_blake3: String,
}

/// 将 [`CompressedTimeline`] 按确定性预算上限导出为 JSON / RON / Markdown 诊断包。
///
/// 截断遵循严格确定性顺序：
/// 1. 应用 `max_frames` 保留前导帧序列；
/// 2. 对每帧应用 `max_entities_per_frame` 保留按 `entity_bits` 升序的前导实体；
/// 3. 若序列化结果超出 `max_bytes`，按二分搜索确定性缩减导出帧数（必要时进一步缩减首帧实体数），
///    并在极限小预算下回退到确定性紧凑截断负载，严格保证 `output.byte_len <= max_bytes` 且零 panic。
pub fn export_timeline_diagnostic(
    timeline: &CompressedTimeline,
    format: DiagnosticExportFormat,
    budget: DiagnosticExportBudget,
) -> Result<DiagnosticExportOutput, InspectorError> {
    timeline.validate()?;
    let stats = timeline.stats()?;
    let decoded = timeline.decode_all_unchecked()?;
    let total_frames = decoded.len();

    let frame_cap = budget.max_frames.unwrap_or(total_frames).min(total_frames);
    let mut base_frames = Vec::with_capacity(frame_cap);
    for (idx, summary) in decoded.into_iter().take(frame_cap).enumerate() {
        let is_keyframe = timeline
            .frames
            .get(idx)
            .is_some_and(CompressedTimelineFrame::is_keyframe);
        let original_entity_count = summary.entities.len();
        let entity_cap = budget
            .max_entities_per_frame
            .unwrap_or(original_entity_count)
            .min(original_entity_count);
        let omitted = original_entity_count.saturating_sub(entity_cap);
        let entities = summary.entities.into_iter().take(entity_cap).collect();

        base_frames.push(DiagnosticExportFrame {
            tick: summary.tick,
            frame_count: summary.frame_count,
            is_keyframe,
            world_hash: summary.world_hash,
            total_entity_count: summary.total_entity_count,
            entities,
            omitted_entities: omitted,
        });
    }

    let initial_bundle = build_bundle(
        format,
        budget,
        stats,
        total_frames,
        base_frames.clone(),
        false,
    );
    let initial_payload = render_bundle(&initial_bundle, format)?;

    let (final_metadata, final_payload) = match budget.max_bytes {
        Some(byte_limit) if initial_payload.len() > byte_limit => shrink_to_byte_budget(
            format,
            budget,
            stats,
            total_frames,
            &base_frames,
            byte_limit,
        )?,
        _ => (initial_bundle.metadata, initial_payload),
    };

    let byte_len = final_payload.len();
    let payload_blake3 = hash_to_hex(blake3::hash(final_payload.as_bytes()).as_bytes());

    Ok(DiagnosticExportOutput {
        format,
        metadata: final_metadata,
        payload: final_payload,
        byte_len,
        payload_blake3,
    })
}

fn build_bundle(
    format: DiagnosticExportFormat,
    budget: DiagnosticExportBudget,
    stats: TimelineCompressionStats,
    total_frames: usize,
    frames: Vec<DiagnosticExportFrame>,
    byte_budget_exceeded: bool,
) -> DiagnosticExportBundle {
    let exported_frames = frames.len();
    let omitted_frames = total_frames.saturating_sub(exported_frames);
    let omitted_entities: usize = frames.iter().map(|f| f.omitted_entities).sum();
    let truncated = omitted_frames > 0 || omitted_entities > 0 || byte_budget_exceeded;
    let tick_range = match (frames.first(), frames.last()) {
        (Some(first), Some(last)) => Some((first.tick, last.tick)),
        _ => None,
    };

    DiagnosticExportBundle {
        metadata: DiagnosticExportMetadata {
            schema_version: TIMELINE_CODEC_SCHEMA_VERSION,
            format,
            total_frames,
            exported_frames,
            omitted_frames,
            omitted_entities,
            truncated,
            byte_budget_exceeded,
            budget,
            compression_stats: stats,
            tick_range,
        },
        frames,
    }
}

fn shrink_to_byte_budget(
    format: DiagnosticExportFormat,
    budget: DiagnosticExportBudget,
    stats: TimelineCompressionStats,
    total_frames: usize,
    base_frames: &[DiagnosticExportFrame],
    byte_limit: usize,
) -> Result<(DiagnosticExportMetadata, String), InspectorError> {
    // 1. 先检查 0 帧完整元数据壳是否能放进 byte_limit。
    let empty_bundle = build_bundle(format, budget, stats, total_frames, Vec::new(), true);
    let empty_payload = render_bundle(&empty_bundle, format)?;
    if empty_payload.len() > byte_limit {
        let fallback_payload = render_minimal_truncated_payload(
            format,
            empty_bundle.metadata.omitted_frames,
            empty_bundle.metadata.omitted_entities,
            byte_limit,
        );
        return Ok((empty_bundle.metadata, fallback_payload));
    }

    // 2. 二分查找最大可容纳的完整前导帧数 k in 0..=base_frames.len()。
    let mut low = 0usize;
    let mut high = base_frames.len();
    let mut best_bundle = empty_bundle;
    let mut best_payload = empty_payload;

    while low < high {
        let mid = low + (high - low).div_ceil(2);
        let candidate_frames = base_frames[..mid].to_vec();
        let candidate_bundle =
            build_bundle(format, budget, stats, total_frames, candidate_frames, true);
        let candidate_payload = render_bundle(&candidate_bundle, format)?;
        if candidate_payload.len() <= byte_limit {
            best_bundle = candidate_bundle;
            best_payload = candidate_payload;
            low = mid;
        } else {
            high = mid - 1;
        }
    }

    // 3. 若 1 个完整帧都放不下但存在首帧，尝试对首帧实体数做二分裁剪以最大化诊断信息密度。
    if low == 0
        && let Some(first_frame) = base_frames.first()
        && !first_frame.entities.is_empty()
    {
        let mut ent_low = 0usize;
        let mut ent_high = first_frame.entities.len();
        while ent_low < ent_high {
            let mid = ent_low + (ent_high - ent_low).div_ceil(2);
            let mut trimmed = first_frame.clone();
            let extra_omitted = trimmed.entities.len().saturating_sub(mid);
            trimmed.entities.truncate(mid);
            trimmed.omitted_entities = trimmed.omitted_entities.saturating_add(extra_omitted);

            let candidate_bundle =
                build_bundle(format, budget, stats, total_frames, vec![trimmed], true);
            let candidate_payload = render_bundle(&candidate_bundle, format)?;
            if candidate_payload.len() <= byte_limit {
                best_bundle = candidate_bundle;
                best_payload = candidate_payload;
                ent_low = mid;
            } else {
                ent_high = mid - 1;
            }
        }
    }

    Ok((best_bundle.metadata, best_payload))
}

fn render_bundle(
    bundle: &DiagnosticExportBundle,
    format: DiagnosticExportFormat,
) -> Result<String, InspectorError> {
    match format {
        DiagnosticExportFormat::Json => serialize_json(bundle),
        DiagnosticExportFormat::Ron => serialize_ron(bundle),
        DiagnosticExportFormat::Markdown => Ok(render_diagnostic_markdown(bundle)),
    }
}

fn render_diagnostic_markdown(bundle: &DiagnosticExportBundle) -> String {
    let meta = &bundle.metadata;
    let mut out = String::new();
    let _ = writeln!(out, "# Unbound Engine Timeline Diagnostic Export");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Schema Version: `{}`", meta.schema_version);
    let _ = writeln!(
        out,
        "- Frames: `{}` exported / `{}` total (`{}` omitted)",
        meta.exported_frames, meta.total_frames, meta.omitted_frames
    );
    let _ = writeln!(out, "- Omitted Entities: `{}`", meta.omitted_entities);
    let _ = writeln!(out, "- Truncated: `{}`", meta.truncated);
    let _ = writeln!(
        out,
        "- Byte Budget Exceeded: `{}`",
        meta.byte_budget_exceeded
    );
    match meta.tick_range {
        Some((start, end)) => {
            let _ = writeln!(out, "- Tick Range: `{}..={}`", start, end);
        }
        None => {
            let _ = writeln!(out, "- Tick Range: `none`");
        }
    }
    let _ = writeln!(
        out,
        "- Compression: `{}` keyframes, `{}` deltas, raw `{}` B -> compressed `{}` B (ratio `{:.4}`)",
        meta.compression_stats.keyframe_count,
        meta.compression_stats.delta_frame_count,
        meta.compression_stats.raw_estimated_bytes,
        meta.compression_stats.compressed_bytes,
        meta.compression_stats.compression_ratio
    );

    for frame in &bundle.frames {
        let kind_label = if frame.is_keyframe {
            "keyframe"
        } else {
            "delta"
        };
        let _ = writeln!(out);
        let _ = writeln!(out, "## Frame tick={} ({kind_label})", frame.tick);
        let _ = writeln!(out, "- frame_count: `{}`", frame.frame_count);
        let _ = writeln!(out, "- world_hash: `{}`", frame.world_hash);
        let _ = writeln!(
            out,
            "- entities: `{}` exported / `{}` total (`{}` omitted)",
            frame.entities.len(),
            frame.total_entity_count,
            frame.omitted_entities
        );
        for entity in &frame.entities {
            let name_label = entity.name.as_deref().unwrap_or("<unnamed>");
            let comp_names: Vec<&str> = entity.components.iter().map(|c| c.name.as_str()).collect();
            let _ = writeln!(
                out,
                "  - entity `{}` (`{name_label}`): components=[{}]",
                entity.entity_bits,
                comp_names.join(", ")
            );
        }
    }

    out
}

fn render_minimal_truncated_payload(
    format: DiagnosticExportFormat,
    omitted_frames: usize,
    omitted_entities: usize,
    byte_limit: usize,
) -> String {
    if byte_limit == 0 {
        return String::new();
    }

    let candidate = match format {
        DiagnosticExportFormat::Json => format!(
            "{{\"truncated\":true,\"omitted_frames\":{omitted_frames},\"omitted_entities\":{omitted_entities}}}"
        ),
        DiagnosticExportFormat::Ron => format!(
            "(truncated:true,omitted_frames:{omitted_frames},omitted_entities:{omitted_entities})"
        ),
        DiagnosticExportFormat::Markdown => format!(
            "# Timeline Truncated (omitted_frames={omitted_frames}, omitted_entities={omitted_entities})\n"
        ),
    };

    if candidate.len() <= byte_limit {
        return candidate;
    }

    let minimal_empty = match format {
        DiagnosticExportFormat::Json => "{}",
        DiagnosticExportFormat::Ron => "()",
        DiagnosticExportFormat::Markdown => "# Truncated",
    };
    if minimal_empty.len() <= byte_limit {
        return minimal_empty.to_owned();
    }

    truncate_utf8_to_bytes(&candidate, byte_limit)
}

fn truncate_utf8_to_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn canonicalize_entity(entity: &EntitySnapshot) -> EntitySnapshot {
    let mut comp_map: BTreeMap<&str, &ComponentSnapshot> = BTreeMap::new();
    for comp in &entity.components {
        comp_map.insert(comp.name.as_str(), comp);
    }
    EntitySnapshot {
        entity_bits: entity.entity_bits,
        name: entity.name.clone(),
        parent_bits: entity.parent_bits,
        components: comp_map.into_values().cloned().collect(),
    }
}

fn canonicalize_world_summary(summary: &WorldSummary) -> WorldSummary {
    let mut entity_map: BTreeMap<u64, EntitySnapshot> = BTreeMap::new();
    for entity in &summary.entities {
        entity_map.insert(entity.entity_bits, canonicalize_entity(entity));
    }
    WorldSummary {
        tick: summary.tick,
        frame_count: summary.frame_count,
        total_entity_count: summary.total_entity_count,
        matched_entity_count: summary.matched_entity_count,
        world_hash: summary.world_hash.clone(),
        layered_hash: summary.layered_hash.clone(),
        frame_budget: summary.frame_budget,
        entities: entity_map.into_values().collect(),
    }
}

fn compute_frame_delta(prev: &WorldSummary, curr: &WorldSummary) -> TimelineFrameDelta {
    let prev_map: BTreeMap<u64, &EntitySnapshot> =
        prev.entities.iter().map(|e| (e.entity_bits, e)).collect();
    let curr_map: BTreeMap<u64, &EntitySnapshot> =
        curr.entities.iter().map(|e| (e.entity_bits, e)).collect();

    let mut spawned_entities = Vec::new();
    let mut updated_entities = Vec::new();
    let mut removed_entities = Vec::new();

    for &entity_bits in prev_map.keys() {
        if !curr_map.contains_key(&entity_bits) {
            removed_entities.push(entity_bits);
        }
    }

    for (&entity_bits, &curr_entity) in &curr_map {
        match prev_map.get(&entity_bits) {
            None => spawned_entities.push(curr_entity.clone()),
            Some(&prev_entity) => {
                let name = if prev_entity.name != curr_entity.name {
                    Some(curr_entity.name.clone())
                } else {
                    None
                };
                let parent_bits = if prev_entity.parent_bits != curr_entity.parent_bits {
                    Some(curr_entity.parent_bits)
                } else {
                    None
                };

                let prev_comps: BTreeMap<&str, &ComponentSnapshot> = prev_entity
                    .components
                    .iter()
                    .map(|c| (c.name.as_str(), c))
                    .collect();
                let curr_comps: BTreeMap<&str, &ComponentSnapshot> = curr_entity
                    .components
                    .iter()
                    .map(|c| (c.name.as_str(), c))
                    .collect();

                let mut upserted_components = Vec::new();
                for (&cname, &curr_comp) in &curr_comps {
                    if prev_comps
                        .get(cname)
                        .is_none_or(|prev_comp| *prev_comp != curr_comp)
                    {
                        upserted_components.push(curr_comp.clone());
                    }
                }

                let mut removed_components = Vec::new();
                for &cname in prev_comps.keys() {
                    if !curr_comps.contains_key(cname) {
                        removed_components.push(cname.to_owned());
                    }
                }

                if name.is_some()
                    || parent_bits.is_some()
                    || !upserted_components.is_empty()
                    || !removed_components.is_empty()
                {
                    updated_entities.push(EntityDelta {
                        entity_bits,
                        name,
                        parent_bits,
                        upserted_components,
                        removed_components,
                    });
                }
            }
        }
    }

    TimelineFrameDelta {
        tick: curr.tick,
        frame_count: curr.frame_count,
        total_entity_count: curr.total_entity_count,
        matched_entity_count: curr.matched_entity_count,
        world_hash: curr.world_hash.clone(),
        layered_hash: curr.layered_hash.clone(),
        frame_budget: curr.frame_budget,
        spawned_entities,
        removed_entities,
        updated_entities,
    }
}

fn apply_frame_delta(
    base: &WorldSummary,
    delta: &TimelineFrameDelta,
) -> Result<WorldSummary, InspectorError> {
    let mut entities_map: BTreeMap<u64, EntitySnapshot> = base
        .entities
        .iter()
        .map(|e| (e.entity_bits, canonicalize_entity(e)))
        .collect();

    let mut seen_removed = BTreeSet::new();
    for &entity_bits in &delta.removed_entities {
        if !seen_removed.insert(entity_bits) {
            return Err(codec_err(
                "corrupt_payload",
                format!(
                    "duplicate removed entity {entity_bits} at tick {}",
                    delta.tick
                ),
            ));
        }
        if entities_map.remove(&entity_bits).is_none() {
            return Err(codec_err(
                "corrupt_payload",
                format!(
                    "delta at tick {} removes nonexistent entity {entity_bits}",
                    delta.tick
                ),
            ));
        }
    }

    let mut seen_updated = BTreeSet::new();
    for upd in &delta.updated_entities {
        if !seen_updated.insert(upd.entity_bits) {
            return Err(codec_err(
                "corrupt_payload",
                format!(
                    "duplicate updated entity {} at tick {}",
                    upd.entity_bits, delta.tick
                ),
            ));
        }
        let entity = entities_map.get_mut(&upd.entity_bits).ok_or_else(|| {
            codec_err(
                "corrupt_payload",
                format!(
                    "delta at tick {} updates nonexistent entity {}",
                    delta.tick, upd.entity_bits
                ),
            )
        })?;

        if let Some(new_name) = &upd.name {
            entity.name.clone_from(new_name);
        }
        if let Some(new_parent) = upd.parent_bits {
            entity.parent_bits = new_parent;
        }

        let mut comp_map: BTreeMap<String, ComponentSnapshot> = entity
            .components
            .iter()
            .cloned()
            .map(|c| (c.name.clone(), c))
            .collect();

        for comp_name in &upd.removed_components {
            if comp_map.remove(comp_name).is_none() {
                return Err(codec_err(
                    "corrupt_payload",
                    format!(
                        "delta at tick {} removes nonexistent component `{comp_name}` on entity {}",
                        delta.tick, upd.entity_bits
                    ),
                ));
            }
        }
        for comp in &upd.upserted_components {
            comp_map.insert(comp.name.clone(), comp.clone());
        }
        entity.components = comp_map.into_values().collect();
    }

    for spawned in &delta.spawned_entities {
        if entities_map.contains_key(&spawned.entity_bits) {
            return Err(codec_err(
                "corrupt_payload",
                format!(
                    "delta at tick {} spawns already-existing entity {}",
                    delta.tick, spawned.entity_bits
                ),
            ));
        }
        entities_map.insert(spawned.entity_bits, canonicalize_entity(spawned));
    }

    Ok(WorldSummary {
        tick: delta.tick,
        frame_count: delta.frame_count,
        total_entity_count: delta.total_entity_count,
        matched_entity_count: delta.matched_entity_count,
        world_hash: delta.world_hash.clone(),
        layered_hash: delta.layered_hash.clone(),
        frame_budget: delta.frame_budget,
        entities: entities_map.into_values().collect(),
    })
}

fn compute_timeline_digest(
    schema_version: u32,
    keyframe_interval: usize,
    keyframe_index: &[KeyframeIndexEntry],
    frames: &[CompressedTimelineFrame],
) -> Result<String, InspectorError> {
    let digest_payload = TimelineDigestPayload {
        schema_version,
        keyframe_interval,
        keyframe_index,
        frames,
    };
    let canonical_json = serialize_json(&digest_payload)?;
    Ok(hash_to_hex(
        blake3::hash(canonical_json.as_bytes()).as_bytes(),
    ))
}

fn is_likely_truncated_text(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return true;
    }
    let last = trimmed.as_bytes()[trimmed.len() - 1];
    !matches!(last, b'}' | b')' | b']')
}

fn codec_err(kind: &'static str, message: impl Into<String>) -> InspectorError {
    InspectorError::TimelineCodec {
        kind,
        message: message.into(),
    }
}
