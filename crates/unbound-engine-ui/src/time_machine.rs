use unbound_engine_core::{
    HashLayer, Mat4, PieParticipant, TimeMachineError, TimeMachineParticipant, Vec2, Vec3,
    blake3_hash, canonical_f32_bits,
};
use unbound_i18n::Locale;

use crate::arbiter::UiInputArbiter;
use crate::i18n::LocalePreference;
use crate::nav_bridge::UiNavBridge;
use crate::projection::{
    CanvasScaler, ProjectedAnchor2D, SafeAreaInsets, ScalePolicy, UiPassOrder, UiRenderPassContract,
};
use crate::prompt_glyph::ActivePromptGlyphState;
use crate::runtime::UiRuntime;
use crate::stack::UiScreenStack;

pub const UI_TIME_MACHINE_PARTICIPANT_NAME: &str = "unbound_engine_ui::UiRuntime";

pub const UI_SNAPSHOT_MAGIC: [u8; 4] = *b"UBUI";

pub const UI_SNAPSHOT_VERSION: u16 = 1;

const MAX_PROJECTED_ANCHORS: usize = 65_536;

pub(crate) struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn write_raw_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    pub(crate) fn write_f32(&mut self, v: f32) {
        self.write_u32(canonical_f32_bits(v));
    }

    pub(crate) fn write_vec2(&mut self, v: Vec2) {
        self.write_f32(v.x);
        self.write_f32(v.y);
    }

    pub(crate) fn write_vec3(&mut self, v: Vec3) {
        self.write_f32(v.x);
        self.write_f32(v.y);
        self.write_f32(v.z);
    }

    pub(crate) fn write_len(&mut self, len: usize) {
        let clamped = u32::try_from(len).unwrap_or(u32::MAX);
        self.write_u32(clamped);
    }

    pub(crate) fn write_str(&mut self, value: &str) {
        let bytes = value.as_bytes();
        self.write_len(bytes.len());
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => {
                self.write_u8(1);
                self.write_str(text);
            }
            None => self.write_u8(0),
        }
    }

    pub(crate) fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => {
                self.write_u8(1);
                self.write_u64(v);
            }
            None => self.write_u8(0),
        }
    }
}

pub(crate) struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    participant: &'static str,
}

impl<'a> BinReader<'a> {
    pub(crate) const fn new(bytes: &'a [u8], participant: &'static str) -> Self {
        Self {
            bytes,
            pos: 0,
            participant,
        }
    }

    pub(crate) fn err(&self, detail: impl Into<String>) -> TimeMachineError {
        TimeMachineError::ParticipantDecodeFailed {
            participant_name: self.participant.to_owned(),
            detail: detail.into(),
        }
    }

    pub(crate) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], TimeMachineError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| self.err("length overflow"))?;
        if end > self.bytes.len() {
            return Err(self.err(format!(
                "unexpected EOF: need {len} bytes at offset {}, total {}",
                self.pos,
                self.bytes.len()
            )));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, TimeMachineError> {
        let slice = self.read_exact(1)?;
        Ok(slice[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, TimeMachineError> {
        let slice = self.read_exact(2)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, TimeMachineError> {
        let slice = self.read_exact(4)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, TimeMachineError> {
        let slice = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    pub(crate) fn read_i32(&mut self) -> Result<i32, TimeMachineError> {
        let slice = self.read_exact(4)?;
        Ok(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub(crate) fn read_bool(&mut self) -> Result<bool, TimeMachineError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(self.err(format!("invalid bool tag: {other}"))),
        }
    }

    pub(crate) fn read_f32(&mut self) -> Result<f32, TimeMachineError> {
        Ok(f32::from_bits(self.read_u32()?))
    }

    pub(crate) fn read_vec2(&mut self) -> Result<Vec2, TimeMachineError> {
        let x = self.read_f32()?;
        let y = self.read_f32()?;
        Ok(Vec2::new(x, y))
    }

    pub(crate) fn read_vec3(&mut self) -> Result<Vec3, TimeMachineError> {
        let x = self.read_f32()?;
        let y = self.read_f32()?;
        let z = self.read_f32()?;
        Ok(Vec3::new(x, y, z))
    }

    pub(crate) fn read_len(
        &mut self,
        max_count: usize,
        label: &str,
    ) -> Result<usize, TimeMachineError> {
        let len = self.read_u32()? as usize;
        if len > max_count {
            return Err(self.err(format!("{label} count {len} exceeds limit {max_count}")));
        }
        Ok(len)
    }

    pub(crate) fn read_string(&mut self, max_bytes: usize) -> Result<String, TimeMachineError> {
        let len = self.read_len(max_bytes, "string")?;
        let raw = self.read_exact(len)?;
        std::str::from_utf8(raw)
            .map(ToOwned::to_owned)
            .map_err(|_| self.err("invalid UTF-8 string"))
    }

    pub(crate) fn read_opt_string(
        &mut self,
        max_bytes: usize,
    ) -> Result<Option<String>, TimeMachineError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_string(max_bytes)?)),
            other => Err(self.err(format!("invalid option tag: {other}"))),
        }
    }

    pub(crate) fn read_opt_u64(&mut self) -> Result<Option<u64>, TimeMachineError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u64()?)),
            other => Err(self.err(format!("invalid option tag: {other}"))),
        }
    }

    pub(crate) fn finish(self) -> Result<(), TimeMachineError> {
        if self.pos != self.bytes.len() {
            return Err(self.err(format!(
                "trailing {} bytes after decode",
                self.bytes.len().saturating_sub(self.pos)
            )));
        }
        Ok(())
    }
}

impl UiRuntime {
    #[must_use]
    pub fn encode_time_machine_snapshot(&self) -> Vec<u8> {
        let mut writer = BinWriter::new();
        writer.write_raw_bytes(&UI_SNAPSHOT_MAGIC);
        writer.write_u16(UI_SNAPSHOT_VERSION);
        writer.write_u16(0);

        self.stack.encode_binary(&mut writer);
        self.nav_bridge.encode_binary(&mut writer);
        self.arbiter.encode_binary(&mut writer);
        self.hud.encode_binary(&mut writer);
        self.prompt_glyphs.encode_binary(&mut writer);

        writer.write_vec2(self.scaler.reference_resolution);
        writer.write_u8(match self.scaler.policy {
            ScalePolicy::Expand => 1,
            ScalePolicy::Integer => 2,
        });
        writer.write_f32(self.scaler.safe_area.left);
        writer.write_f32(self.scaler.safe_area.top);
        writer.write_f32(self.scaler.safe_area.right);
        writer.write_f32(self.scaler.safe_area.bottom);

        writer.write_u8(match self.pass_contract.pass_order {
            UiPassOrder::PostTonemap => 1,
        });
        writer.write_bool(self.pass_contract.premultiplied_alpha);
        writer.write_bool(self.pass_contract.bypass_scene_tonemap);

        writer.write_vec2(self.viewport_size);

        match self.active_view_proj {
            Some(mat) => {
                writer.write_u8(1);
                for value in mat.to_cols_array() {
                    writer.write_f32(value);
                }
            }
            None => writer.write_u8(0),
        }

        writer.write_len(self.projected_anchors.len());
        for anchor in &self.projected_anchors {
            writer.write_u64(anchor.id);
            writer.write_vec2(anchor.screen_position);
            writer.write_vec3(anchor.ndc);
            writer.write_f32(anchor.clip_w);
            writer.write_bool(anchor.visible);
            writer.write_bool(anchor.behind_camera);
            writer.write_bool(anchor.in_viewport);
        }

        match self.locale_preference {
            LocalePreference::Auto => writer.write_u8(0),
            LocalePreference::Fixed(locale) => {
                writer.write_u8(1);
                writer.write_u8(locale.index() as u8);
            }
        }

        writer.into_bytes()
    }

    pub fn decode_time_machine_snapshot(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinReader::new(bytes, UI_TIME_MACHINE_PARTICIPANT_NAME);
        let magic = reader.read_exact(4)?;
        if magic != UI_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid UI snapshot magic"));
        }
        let version = reader.read_u16()?;
        if version != UI_SNAPSHOT_VERSION {
            return Err(reader.err(format!("unsupported UI snapshot version: {version}")));
        }
        let _reserved = reader.read_u16()?;

        let stack = UiScreenStack::decode_binary(&mut reader)?;
        let nav_bridge = UiNavBridge::decode_binary(&mut reader)?;
        let arbiter = UiInputArbiter::decode_binary(&mut reader)?;
        let hud_decoded = self.hud.decode_binary_staged(&mut reader)?;
        let prompt_glyphs = ActivePromptGlyphState::decode_binary(&mut reader)?;

        let reference_resolution = reader.read_vec2()?;
        let policy = match reader.read_u8()? {
            1 => ScalePolicy::Expand,
            2 => ScalePolicy::Integer,
            other => return Err(reader.err(format!("invalid ScalePolicy tag: {other}"))),
        };
        let safe_area = SafeAreaInsets {
            left: reader.read_f32()?,
            top: reader.read_f32()?,
            right: reader.read_f32()?,
            bottom: reader.read_f32()?,
        };
        let scaler = CanvasScaler {
            reference_resolution,
            policy,
            safe_area,
        };

        let pass_order = match reader.read_u8()? {
            1 => UiPassOrder::PostTonemap,
            other => return Err(reader.err(format!("invalid UiPassOrder tag: {other}"))),
        };
        let premultiplied_alpha = reader.read_bool()?;
        let bypass_scene_tonemap = reader.read_bool()?;
        let pass_contract = UiRenderPassContract {
            pass_order,
            premultiplied_alpha,
            bypass_scene_tonemap,
        };

        let viewport_size = reader.read_vec2()?;

        let active_view_proj = match reader.read_u8()? {
            0 => None,
            1 => {
                let mut cols = [0.0_f32; 16];
                for slot in &mut cols {
                    *slot = reader.read_f32()?;
                }
                Some(Mat4::from_cols_array(&cols))
            }
            other => return Err(reader.err(format!("invalid active_view_proj tag: {other}"))),
        };

        let anchor_count = reader.read_len(MAX_PROJECTED_ANCHORS, "projected_anchors")?;
        let mut projected_anchors = Vec::with_capacity(anchor_count);
        for _ in 0..anchor_count {
            projected_anchors.push(ProjectedAnchor2D {
                id: reader.read_u64()?,
                screen_position: reader.read_vec2()?,
                ndc: reader.read_vec3()?,
                clip_w: reader.read_f32()?,
                visible: reader.read_bool()?,
                behind_camera: reader.read_bool()?,
                in_viewport: reader.read_bool()?,
            });
        }

        let locale_preference = match reader.read_u8()? {
            0 => LocalePreference::Auto,
            1 => {
                let idx = usize::from(reader.read_u8()?);
                let locale = Locale::ALL
                    .get(idx)
                    .copied()
                    .ok_or_else(|| reader.err(format!("invalid Locale index: {idx}")))?;
                LocalePreference::Fixed(locale)
            }
            other => return Err(reader.err(format!("invalid LocalePreference tag: {other}"))),
        };

        reader.finish()?;

        self.stack = stack;
        self.nav_bridge = nav_bridge;
        self.arbiter = arbiter;
        self.hud.apply_decoded_staged(hud_decoded);
        self.prompt_glyphs = prompt_glyphs;
        self.scaler = scaler;
        self.pass_contract = pass_contract;
        self.viewport_size = viewport_size;
        self.active_view_proj = active_view_proj;
        self.projected_anchors = projected_anchors;
        self.locale_preference = locale_preference;
        Ok(())
    }

    #[must_use]
    pub fn time_machine_hash(&self) -> [u8; 32] {
        blake3_hash(&self.encode_time_machine_snapshot())
    }
}

impl PieParticipant for UiRuntime {
    fn participant_name(&self) -> &'static str {
        UI_TIME_MACHINE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot_slot = Some(UiRuntime::capture_pie_snapshot(self));
    }

    fn reset_pie_state(&mut self) {
        UiRuntime::reset_pie_state(self);
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot_slot.clone() {
            UiRuntime::restore_pie_snapshot(self, &snapshot);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.time_machine_hash()
    }
}

impl TimeMachineParticipant for UiRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Input
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.encode_time_machine_snapshot()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        self.decode_time_machine_snapshot(bytes)
    }
}
