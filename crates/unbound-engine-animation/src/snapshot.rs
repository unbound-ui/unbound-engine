use std::collections::{BTreeMap, BTreeSet};

use glam::{Mat3, Mat4, Quat, Vec3, Vec4};
use unbound_engine_core::hash::canonical_f32_bits;
use unbound_engine_core::time_machine::{TimeMachineError, TimeMachineParticipant};
use unbound_engine_core::{Blake3Hasher, HashLayer, PieParticipant, World};

use crate::event_track::{
    AnimEventPayload, AnimNotifyPhase, AnimationEvent, EventTriggerCursor,
    EventTriggerCursorRawParts, NotifyEndReason,
};
use crate::graph_runtime::{
    AnimGraphRuntime, CrossFadeRuntime, NodePlaybackRuntime, SampleCursorState, StateMachineRuntime,
};
use crate::graph_schema::{AnimParamLiteral, sanitize_non_negative_f32};
use crate::mixer::{
    AnimationPlayer, ClipPlayback, FallbackClip, FiredAnimationEvent, LayerBlendMode, PlaybackMode,
};
use crate::plugin::AnimatedSkeleton;
use crate::pose::{BoneSocketSet, SkeletonPose};
use crate::root_motion::RootMotionDelta;
use crate::skeleton::JointTransform;
use crate::state_machine::{
    AnimParamValue, AnimStateId, AnimStateMachine, AnimStateMachineRuntimeParts,
    CrossFadeTransition,
};
use crate::tween::{Ease, Tween, TweenLoopMode, TweenPlayer, TweenTarget, TweenValue};

const SNAPSHOT_VERSION: u32 = 1;
const MAGIC_CURSOR: [u8; 4] = *b"ANEC";
const MAGIC_STATE_MACHINE: [u8; 4] = *b"ANSM";
const MAGIC_PLAYER: [u8; 4] = *b"ANPL";
const MAGIC_SKELETON: [u8; 4] = *b"ANSK";
const MAGIC_TWEEN: [u8; 4] = *b"ANTW";
const MAGIC_RUNTIME: [u8; 4] = *b"ANRT";
const MAGIC_WORLD: [u8; 4] = *b"ANWD";
pub const MAGIC_ANIM_GRAPH: [u8; 4] = *b"ANGP";

fn decode_err(participant_name: &str, detail: impl Into<String>) -> TimeMachineError {
    TimeMachineError::ParticipantDecodeFailed {
        participant_name: participant_name.to_owned(),
        detail: detail.into(),
    }
}

struct BinaryWriter {
    buf: Vec<u8>,
}

impl BinaryWriter {
    fn new(magic: [u8; 4]) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&magic);
        buf.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        Self { buf }
    }

    fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    fn write_bool(&mut self, value: bool) {
        self.write_u8(u8::from(value));
    }

    fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn write_i32(&mut self, value: i32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn write_i64(&mut self, value: i64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn write_f32(&mut self, value: f32) {
        let clean = if !value.is_finite() || value == 0.0 {
            0.0_f32
        } else {
            value
        };
        self.write_u32(clean.to_bits());
    }

    fn write_str(&mut self, value: &str) {
        self.write_u64(value.len() as u64);
        self.buf.extend_from_slice(value.as_bytes());
    }

    fn write_bytes_prefixed(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    fn write_vec3(&mut self, v: Vec3) {
        self.write_f32(v.x);
        self.write_f32(v.y);
        self.write_f32(v.z);
    }

    fn write_vec4(&mut self, v: Vec4) {
        self.write_f32(v.x);
        self.write_f32(v.y);
        self.write_f32(v.z);
        self.write_f32(v.w);
    }

    fn write_quat(&mut self, q: Quat) {
        self.write_f32(q.x);
        self.write_f32(q.y);
        self.write_f32(q.z);
        self.write_f32(q.w);
    }

    fn write_joint_transform(&mut self, jt: JointTransform) {
        self.write_vec3(jt.translation);
        self.write_quat(jt.rotation);
        self.write_vec3(jt.scale);
    }

    fn write_mat4(&mut self, mat: Mat4) {
        for v in mat.to_cols_array() {
            self.write_f32(v);
        }
    }

    fn write_mat3(&mut self, mat: Mat3) {
        for v in mat.to_cols_array() {
            self.write_f32(v);
        }
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

struct BinaryReader<'a> {
    participant_name: &'static str,
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinaryReader<'a> {
    fn new(
        participant_name: &'static str,
        expected_magic: [u8; 4],
        data: &'a [u8],
    ) -> Result<Self, TimeMachineError> {
        let mut reader = Self {
            participant_name,
            data,
            pos: 0,
        };
        let magic = reader.read_fixed::<4>()?;
        if magic != expected_magic {
            return Err(decode_err(
                participant_name,
                format!("unexpected snapshot magic: {magic:?}"),
            ));
        }
        let version = reader.read_u32()?;
        if version != SNAPSHOT_VERSION {
            return Err(decode_err(
                participant_name,
                format!("unsupported snapshot version {version}"),
            ));
        }
        Ok(reader)
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], TimeMachineError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| decode_err(self.participant_name, "snapshot length overflow"))?;
        if end > self.data.len() {
            return Err(decode_err(
                self.participant_name,
                "unexpected end of snapshot blob",
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], TimeMachineError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, TimeMachineError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, TimeMachineError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(decode_err(
                self.participant_name,
                format!("invalid boolean byte {other}"),
            )),
        }
    }

    fn read_u32(&mut self) -> Result<u32, TimeMachineError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_i32(&mut self) -> Result<i32, TimeMachineError> {
        Ok(i32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, TimeMachineError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_i64(&mut self) -> Result<i64, TimeMachineError> {
        Ok(i64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_usize(&mut self) -> Result<usize, TimeMachineError> {
        let raw = self.read_u64()?;
        usize::try_from(raw)
            .map_err(|_| decode_err(self.participant_name, format!("usize overflow: {raw}")))
    }

    fn read_count(&mut self, min_elem_bytes: usize) -> Result<usize, TimeMachineError> {
        let count = self.read_usize()?;
        let min_bytes = count
            .checked_mul(min_elem_bytes)
            .ok_or_else(|| decode_err(self.participant_name, "element count overflow"))?;
        if min_bytes > self.remaining() {
            return Err(decode_err(
                self.participant_name,
                "snapshot count exceeds remaining bytes",
            ));
        }
        Ok(count)
    }

    fn read_f32(&mut self) -> Result<f32, TimeMachineError> {
        let value = f32::from_bits(self.read_u32()?);
        if !value.is_finite() {
            return Err(decode_err(
                self.participant_name,
                "non-finite f32 in snapshot",
            ));
        }
        Ok(if value == 0.0 { 0.0 } else { value })
    }

    fn read_str(&mut self) -> Result<String, TimeMachineError> {
        let len = self.read_count(1)?;
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|err| {
                decode_err(
                    self.participant_name,
                    format!("invalid utf-8 string: {err}"),
                )
            })
    }

    fn read_bytes_prefixed(&mut self) -> Result<&'a [u8], TimeMachineError> {
        let len = self.read_count(1)?;
        self.read_slice(len)
    }

    fn read_vec3(&mut self) -> Result<Vec3, TimeMachineError> {
        Ok(Vec3::new(
            self.read_f32()?,
            self.read_f32()?,
            self.read_f32()?,
        ))
    }

    fn read_vec4(&mut self) -> Result<Vec4, TimeMachineError> {
        Ok(Vec4::new(
            self.read_f32()?,
            self.read_f32()?,
            self.read_f32()?,
            self.read_f32()?,
        ))
    }

    fn read_quat(&mut self) -> Result<Quat, TimeMachineError> {
        Ok(Quat::from_xyzw(
            self.read_f32()?,
            self.read_f32()?,
            self.read_f32()?,
            self.read_f32()?,
        ))
    }

    fn read_joint_transform(&mut self) -> Result<JointTransform, TimeMachineError> {
        Ok(JointTransform {
            translation: self.read_vec3()?,
            rotation: self.read_quat()?,
            scale: self.read_vec3()?,
        })
    }

    fn read_mat4(&mut self) -> Result<Mat4, TimeMachineError> {
        let mut cols = [0.0_f32; 16];
        for slot in &mut cols {
            *slot = self.read_f32()?;
        }
        Ok(Mat4::from_cols_array(&cols))
    }

    fn read_mat3(&mut self) -> Result<Mat3, TimeMachineError> {
        let mut cols = [0.0_f32; 9];
        for slot in &mut cols {
            *slot = self.read_f32()?;
        }
        Ok(Mat3::from_cols_array(&cols))
    }

    fn ensure_eof(&self) -> Result<(), TimeMachineError> {
        if self.pos != self.data.len() {
            return Err(decode_err(
                self.participant_name,
                format!(
                    "trailing {} unconsumed bytes in snapshot",
                    self.data.len().saturating_sub(self.pos)
                ),
            ));
        }
        Ok(())
    }
}

fn write_payload(writer: &mut BinaryWriter, payload: &AnimEventPayload) {
    match payload {
        AnimEventPayload::None => writer.write_u8(0),
        AnimEventPayload::Tag(tag) => {
            writer.write_u8(1);
            writer.write_str(tag);
        }
        AnimEventPayload::Int(value) => {
            writer.write_u8(2);
            writer.write_i64(*value);
        }
        AnimEventPayload::FloatBits(bits) => {
            writer.write_u8(3);
            writer.write_u32(*bits);
        }
        AnimEventPayload::Vec3Bits(bits) => {
            writer.write_u8(4);
            writer.write_u32(bits[0]);
            writer.write_u32(bits[1]);
            writer.write_u32(bits[2]);
        }
        AnimEventPayload::Pairs(entries) => {
            writer.write_u8(5);
            writer.write_u64(entries.len() as u64);
            for (k, v) in entries {
                writer.write_str(k);
                writer.write_str(v);
            }
        }
    }
}

fn read_payload(reader: &mut BinaryReader<'_>) -> Result<AnimEventPayload, TimeMachineError> {
    match reader.read_u8()? {
        0 => Ok(AnimEventPayload::None),
        1 => Ok(AnimEventPayload::Tag(reader.read_str()?)),
        2 => Ok(AnimEventPayload::Int(reader.read_i64()?)),
        3 => Ok(AnimEventPayload::FloatBits(reader.read_u32()?).canonicalized()),
        4 => Ok(AnimEventPayload::Vec3Bits([
            reader.read_u32()?,
            reader.read_u32()?,
            reader.read_u32()?,
        ])
        .canonicalized()),
        5 => {
            let count = reader.read_count(16)?;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let k = reader.read_str()?;
                let v = reader.read_str()?;
                entries.push((k, v));
            }
            Ok(AnimEventPayload::Pairs(entries).canonicalized())
        }
        tag => Err(decode_err(
            reader.participant_name,
            format!("invalid AnimEventPayload tag {tag}"),
        )),
    }
}

fn write_notify_end_reason(writer: &mut BinaryWriter, reason: NotifyEndReason) {
    writer.write_u8(match reason {
        NotifyEndReason::Completed => 0,
        NotifyEndReason::Cancelled => 1,
        NotifyEndReason::Seeked => 2,
        NotifyEndReason::StateExited => 3,
        NotifyEndReason::LoopWrapped => 4,
    });
}

fn read_notify_end_reason(
    reader: &mut BinaryReader<'_>,
) -> Result<NotifyEndReason, TimeMachineError> {
    match reader.read_u8()? {
        0 => Ok(NotifyEndReason::Completed),
        1 => Ok(NotifyEndReason::Cancelled),
        2 => Ok(NotifyEndReason::Seeked),
        3 => Ok(NotifyEndReason::StateExited),
        4 => Ok(NotifyEndReason::LoopWrapped),
        tag => Err(decode_err(
            reader.participant_name,
            format!("invalid NotifyEndReason tag {tag}"),
        )),
    }
}

fn write_notify_phase(writer: &mut BinaryWriter, phase: AnimNotifyPhase) {
    match phase {
        AnimNotifyPhase::Instant => writer.write_u8(0),
        AnimNotifyPhase::Begin { notify_id } => {
            writer.write_u8(1);
            writer.write_u64(notify_id);
        }
        AnimNotifyPhase::Tick {
            notify_id,
            elapsed,
            duration,
            alpha,
        } => {
            writer.write_u8(2);
            writer.write_u64(notify_id);
            writer.write_f32(elapsed);
            writer.write_f32(duration);
            writer.write_f32(alpha);
        }
        AnimNotifyPhase::End { notify_id, reason } => {
            writer.write_u8(3);
            writer.write_u64(notify_id);
            write_notify_end_reason(writer, reason);
        }
    }
}

fn read_notify_phase(reader: &mut BinaryReader<'_>) -> Result<AnimNotifyPhase, TimeMachineError> {
    match reader.read_u8()? {
        0 => Ok(AnimNotifyPhase::Instant),
        1 => Ok(AnimNotifyPhase::Begin {
            notify_id: reader.read_u64()?,
        }),
        2 => Ok(AnimNotifyPhase::Tick {
            notify_id: reader.read_u64()?,
            elapsed: reader.read_f32()?,
            duration: reader.read_f32()?,
            alpha: reader.read_f32()?,
        }
        .canonicalized()),
        3 => Ok(AnimNotifyPhase::End {
            notify_id: reader.read_u64()?,
            reason: read_notify_end_reason(reader)?,
        }),
        tag => Err(decode_err(
            reader.participant_name,
            format!("invalid AnimNotifyPhase tag {tag}"),
        )),
    }
}

fn write_animation_event(writer: &mut BinaryWriter, event: &AnimationEvent) {
    writer.write_u32(event.timestamp_bits());
    writer.write_u64(event.registration_order);
    writer.write_str(&event.name);
    write_payload(writer, &event.payload);
    write_notify_phase(writer, event.phase);
}

fn read_animation_event(reader: &mut BinaryReader<'_>) -> Result<AnimationEvent, TimeMachineError> {
    let timestamp_bits = reader.read_u32()?;
    let registration_order = reader.read_u64()?;
    let name = reader.read_str()?;
    let payload = read_payload(reader)?;
    let phase = read_notify_phase(reader)?;
    Ok(AnimationEvent::from_raw_parts(
        timestamp_bits,
        registration_order,
        name,
        payload,
        phase,
    ))
}

fn write_fired_event(writer: &mut BinaryWriter, event: &FiredAnimationEvent) {
    writer.write_u64(event.layer_index as u64);
    writer.write_u64(event.clip_index as u64);
    writer.write_str(&event.event_id);
    write_payload(writer, &event.payload);
    write_notify_phase(writer, event.phase);
}

fn read_fired_event(
    reader: &mut BinaryReader<'_>,
) -> Result<FiredAnimationEvent, TimeMachineError> {
    Ok(FiredAnimationEvent {
        layer_index: reader.read_usize()?,
        clip_index: reader.read_usize()?,
        event_id: reader.read_str()?,
        payload: read_payload(reader)?,
        phase: read_notify_phase(reader)?,
    })
}

fn write_playback_mode(writer: &mut BinaryWriter, mode: PlaybackMode) {
    match mode {
        PlaybackMode::Loop => writer.write_u8(0),
        PlaybackMode::OnceClamp => writer.write_u8(1),
        PlaybackMode::OnceAutoFadeOut { fade_out_duration } => {
            writer.write_u8(2);
            writer.write_f32(fade_out_duration);
        }
    }
}

fn read_playback_mode(reader: &mut BinaryReader<'_>) -> Result<PlaybackMode, TimeMachineError> {
    match reader.read_u8()? {
        0 => Ok(PlaybackMode::Loop),
        1 => Ok(PlaybackMode::OnceClamp),
        2 => Ok(PlaybackMode::OnceAutoFadeOut {
            fade_out_duration: reader.read_f32()?,
        }),
        tag => Err(decode_err(
            reader.participant_name,
            format!("invalid PlaybackMode tag {tag}"),
        )),
    }
}

fn write_cursor_body(writer: &mut BinaryWriter, cursor: &EventTriggerCursor) {
    let parts = cursor.raw_parts();
    writer.write_u32(parts.current_time_bits);
    writer.write_bool(parts.looping);
    writer.write_bool(parts.start_boundary_pending);
    writer.write_bool(parts.end_boundary_pending);
    writer.write_bool(parts.zero_duration_fired);
    writer.write_u64(parts.total_triggered_count);
    writer.write_u64(parts.wrap_count);
    writer.write_u64(parts.active_notifies.len() as u64);
    for notify_id in parts.active_notifies {
        writer.write_u64(notify_id);
    }
    writer.write_u64(parts.last_fired.len() as u64);
    for event in &parts.last_fired {
        write_animation_event(writer, event);
    }
}

fn read_cursor_body(reader: &mut BinaryReader<'_>) -> Result<EventTriggerCursor, TimeMachineError> {
    let current_time_bits = reader.read_u32()?;
    let looping = reader.read_bool()?;
    let start_boundary_pending = reader.read_bool()?;
    let end_boundary_pending = reader.read_bool()?;
    let zero_duration_fired = reader.read_bool()?;
    let total_triggered_count = reader.read_u64()?;
    let wrap_count = reader.read_u64()?;
    let active_count = reader.read_count(8)?;
    let mut active_notifies = BTreeSet::new();
    for _ in 0..active_count {
        active_notifies.insert(reader.read_u64()?);
    }
    let fired_count = reader.read_count(22)?;
    let mut last_fired = Vec::with_capacity(fired_count);
    for _ in 0..fired_count {
        last_fired.push(read_animation_event(reader)?);
    }
    let mut cursor = EventTriggerCursor::new(looping);
    cursor.restore_raw_parts(EventTriggerCursorRawParts {
        current_time_bits,
        looping,
        start_boundary_pending,
        end_boundary_pending,
        zero_duration_fired,
        total_triggered_count,
        wrap_count,
        active_notifies,
        last_fired,
    });
    Ok(cursor)
}

impl TimeMachineParticipant for EventTriggerCursor {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Animation
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinaryWriter::new(MAGIC_CURSOR);
        write_cursor_body(&mut writer, self);
        writer.finish()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinaryReader::new(self.participant_name(), MAGIC_CURSOR, bytes)?;
        let decoded = read_cursor_body(&mut reader)?;
        reader.ensure_eof()?;
        self.restore_raw_parts(decoded.raw_parts());
        Ok(())
    }
}

fn write_state_machine_body(writer: &mut BinaryWriter, sm: &AnimStateMachine) {
    let parts = sm.runtime_parts();
    match &parts.current_state {
        Some(id) => {
            writer.write_bool(true);
            writer.write_str(id.as_str());
        }
        None => writer.write_bool(false),
    }
    writer.write_f32(parts.state_time);
    writer.write_f32(parts.time_since_last_transition);
    writer.write_f32(parts.min_transition_interval);
    writer.write_u64(parts.transition_count);
    writer.write_u64(parts.interrupt_count);
    match &parts.active_transition {
        Some(cf) => {
            writer.write_bool(true);
            writer.write_str(cf.from.as_str());
            writer.write_str(cf.to.as_str());
            writer.write_f32(cf.duration);
            writer.write_f32(cf.elapsed);
            writer.write_i32(cf.priority);
            writer.write_bool(cf.interrupted);
        }
        None => writer.write_bool(false),
    }
    writer.write_u64(parts.params.len() as u64);
    for (name, value) in &parts.params {
        writer.write_str(name);
        match *value {
            AnimParamValue::Bool(v) => {
                writer.write_u8(0);
                writer.write_bool(v);
            }
            AnimParamValue::Int(v) => {
                writer.write_u8(1);
                writer.write_i64(v);
            }
            AnimParamValue::Float(v) => {
                writer.write_u8(2);
                writer.write_f32(v);
            }
        }
    }
}

fn read_state_machine_body(
    reader: &mut BinaryReader<'_>,
) -> Result<AnimStateMachineRuntimeParts, TimeMachineError> {
    let current_state = if reader.read_bool()? {
        Some(AnimStateId::new(reader.read_str()?))
    } else {
        None
    };
    let state_time = reader.read_f32()?;
    let time_since_last_transition = reader.read_f32()?;
    let min_transition_interval = reader.read_f32()?;
    let transition_count = reader.read_u64()?;
    let interrupt_count = reader.read_u64()?;
    let active_transition = if reader.read_bool()? {
        Some(CrossFadeTransition {
            from: AnimStateId::new(reader.read_str()?),
            to: AnimStateId::new(reader.read_str()?),
            duration: reader.read_f32()?,
            elapsed: reader.read_f32()?,
            priority: reader.read_i32()?,
            interrupted: reader.read_bool()?,
        })
    } else {
        None
    };
    let param_count = reader.read_count(10)?;
    let mut params = BTreeMap::new();
    for _ in 0..param_count {
        let name = reader.read_str()?;
        let value = match reader.read_u8()? {
            0 => AnimParamValue::Bool(reader.read_bool()?),
            1 => AnimParamValue::Int(reader.read_i64()?),
            2 => AnimParamValue::Float(reader.read_f32()?),
            tag => {
                return Err(decode_err(
                    reader.participant_name,
                    format!("invalid AnimParamValue tag {tag}"),
                ));
            }
        };
        params.insert(name, value);
    }
    Ok(AnimStateMachineRuntimeParts {
        params,
        current_state,
        state_time,
        time_since_last_transition,
        min_transition_interval,
        active_transition,
        transition_count,
        interrupt_count,
    })
}

impl TimeMachineParticipant for AnimStateMachine {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Animation
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinaryWriter::new(MAGIC_STATE_MACHINE);
        write_state_machine_body(&mut writer, self);
        writer.finish()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinaryReader::new(self.participant_name(), MAGIC_STATE_MACHINE, bytes)?;
        let parts = read_state_machine_body(&mut reader)?;
        reader.ensure_eof()?;
        self.restore_runtime_parts(parts)
            .map_err(|detail| decode_err(self.participant_name(), detail))
    }
}

fn write_player_body(writer: &mut BinaryWriter, player: &AnimationPlayer) {
    writer.write_u64(player.layers().len() as u64);
    for layer in player.layers() {
        writer.write_f32(layer.weight);
        writer.write_u8(match layer.blend_mode {
            LayerBlendMode::Override => 0,
            LayerBlendMode::Additive => 1,
        });
        writer.write_u64(layer.slots().len() as u64);
        for slot in layer.slots() {
            writer.write_u64(slot.clip_index as u64);
            writer.write_f32(slot.time);
            writer.write_f32(slot.speed);
            write_playback_mode(writer, slot.mode);
            writer.write_f32(slot.weight);
            writer.write_f32(slot.target_weight());
            writer.write_f32(slot.fade_rate());
            writer.write_bool(slot.is_fading_out());
            write_cursor_body(writer, slot.event_cursor());
        }
        match layer.fallback_clip() {
            Some(fb) => {
                writer.write_bool(true);
                writer.write_u64(fb.clip_index as u64);
                write_playback_mode(writer, fb.mode);
                writer.write_f32(fb.speed);
            }
            None => writer.write_bool(false),
        }
        writer.write_u64(layer.pending_events().len() as u64);
        for ev in layer.pending_events() {
            write_fired_event(writer, ev);
        }
    }
}

fn decode_player_body(
    reader: &mut BinaryReader<'_>,
    player: &mut AnimationPlayer,
) -> Result<(), TimeMachineError> {
    let layer_count = reader.read_count(14)?;
    if layer_count != player.layers().len() {
        return Err(decode_err(
            reader.participant_name,
            format!(
                "layer count mismatch: snapshot has {layer_count}, player has {}",
                player.layers().len()
            ),
        ));
    }
    let clip_count = player.clips().len();
    let mut decoded_layers = Vec::with_capacity(layer_count);
    for _ in 0..layer_count {
        let weight = reader.read_f32()?;
        let blend_mode = match reader.read_u8()? {
            0 => LayerBlendMode::Override,
            1 => LayerBlendMode::Additive,
            tag => {
                return Err(decode_err(
                    reader.participant_name,
                    format!("invalid LayerBlendMode tag {tag}"),
                ));
            }
        };
        let slot_count = reader.read_count(30)?;
        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            let clip_index = reader.read_usize()?;
            if clip_count > 0 && clip_index >= clip_count {
                return Err(decode_err(
                    reader.participant_name,
                    format!("clip index {clip_index} out of bounds for {clip_count} clips"),
                ));
            }
            let time = reader.read_f32()?;
            let speed = reader.read_f32()?;
            let mode = read_playback_mode(reader)?;
            let slot_weight = reader.read_f32()?;
            let target_weight = reader.read_f32()?;
            let fade_rate = reader.read_f32()?;
            let fading_out = reader.read_bool()?;
            let cursor = read_cursor_body(reader)?;
            slots.push(ClipPlayback::from_snapshot_parts(
                clip_index,
                time,
                speed,
                mode,
                slot_weight,
                target_weight,
                fade_rate,
                fading_out,
                cursor,
            ));
        }
        let fallback_clip = if reader.read_bool()? {
            let clip_index = reader.read_usize()?;
            if clip_count > 0 && clip_index >= clip_count {
                return Err(decode_err(
                    reader.participant_name,
                    format!(
                        "fallback clip index {clip_index} out of bounds for {clip_count} clips"
                    ),
                ));
            }
            let mode = read_playback_mode(reader)?;
            let speed = reader.read_f32()?;
            Some(FallbackClip {
                clip_index,
                mode,
                speed,
            })
        } else {
            None
        };
        let pending_count = reader.read_count(26)?;
        let mut pending_events = Vec::with_capacity(pending_count);
        for _ in 0..pending_count {
            pending_events.push(read_fired_event(reader)?);
        }
        decoded_layers.push((weight, blend_mode, slots, fallback_clip, pending_events));
    }

    for (layer, (weight, blend_mode, slots, fallback_clip, pending_events)) in
        player.layers_mut().iter_mut().zip(decoded_layers)
    {
        layer.restore_runtime_parts(weight, blend_mode, slots, fallback_clip, pending_events);
    }
    Ok(())
}

impl AnimationPlayer {
    #[must_use]
    pub fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinaryWriter::new(MAGIC_PLAYER);
        write_player_body(&mut writer, self);
        writer.finish()
    }

    pub fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinaryReader::new("animation_player", MAGIC_PLAYER, bytes)?;
        decode_player_body(&mut reader, self)?;
        reader.ensure_eof()
    }
}

fn write_pose_body(writer: &mut BinaryWriter, pose: &SkeletonPose) {
    let count = pose.local_poses().len();
    writer.write_u64(count as u64);
    for jt in pose.prev_local_poses() {
        writer.write_joint_transform(*jt);
    }
    for jt in pose.cur_local_poses() {
        writer.write_joint_transform(*jt);
    }
    for jt in pose.local_poses() {
        writer.write_joint_transform(*jt);
    }
    for mat in pose.model_matrices() {
        writer.write_mat4(*mat);
    }
    for mat in pose.world_matrices() {
        writer.write_mat4(*mat);
    }
    for mat in pose.skin_matrices() {
        writer.write_mat4(*mat);
    }
    for mat in pose.normal_matrices() {
        writer.write_mat3(*mat);
    }
}

fn decode_pose_body(
    reader: &mut BinaryReader<'_>,
    expected_joints: usize,
    pose: &mut SkeletonPose,
) -> Result<(), TimeMachineError> {
    let count = reader.read_count(1)?;
    if count != expected_joints {
        return Err(decode_err(
            reader.participant_name,
            format!("pose joint count mismatch: snapshot has {count}, expected {expected_joints}"),
        ));
    }
    let mut prev_local = Vec::with_capacity(count);
    for _ in 0..count {
        prev_local.push(reader.read_joint_transform()?);
    }
    let mut cur_local = Vec::with_capacity(count);
    for _ in 0..count {
        cur_local.push(reader.read_joint_transform()?);
    }
    let mut local = Vec::with_capacity(count);
    for _ in 0..count {
        local.push(reader.read_joint_transform()?);
    }
    let mut model_matrices = Vec::with_capacity(count);
    for _ in 0..count {
        model_matrices.push(reader.read_mat4()?);
    }
    let mut world_matrices = Vec::with_capacity(count);
    for _ in 0..count {
        world_matrices.push(reader.read_mat4()?);
    }
    let mut skin_matrices = Vec::with_capacity(count);
    for _ in 0..count {
        skin_matrices.push(reader.read_mat4()?);
    }
    let mut normal_matrices = Vec::with_capacity(count);
    for _ in 0..count {
        normal_matrices.push(reader.read_mat3()?);
    }
    pose.restore_snapshot_parts(
        prev_local,
        cur_local,
        local,
        model_matrices,
        world_matrices,
        skin_matrices,
        normal_matrices,
    );
    Ok(())
}

fn write_sockets_body(writer: &mut BinaryWriter, sockets: &BoneSocketSet) {
    writer.write_u64(sockets.len() as u64);
    for (name, socket) in sockets.sockets() {
        writer.write_str(name);
        match socket.resolved_bone_index() {
            Some(idx) => {
                writer.write_bool(true);
                writer.write_u64(idx as u64);
            }
            None => writer.write_bool(false),
        }
        writer.write_mat4(socket.world_matrix());
    }
}

fn decode_sockets_body(
    reader: &mut BinaryReader<'_>,
    sockets: &mut BoneSocketSet,
) -> Result<(), TimeMachineError> {
    let count = reader.read_count(73)?;
    if count != sockets.len() {
        return Err(decode_err(
            reader.participant_name,
            format!(
                "socket count mismatch: snapshot has {count}, skeleton has {}",
                sockets.len()
            ),
        ));
    }
    let mut decoded = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.read_str()?;
        let bone_index = if reader.read_bool()? {
            Some(reader.read_usize()?)
        } else {
            None
        };
        let world_matrix = reader.read_mat4()?;
        decoded.push((name, bone_index, world_matrix));
    }
    for (name, bone_index, world_matrix) in decoded {
        let Some(socket) = sockets.sockets_mut().get_mut(&name) else {
            return Err(decode_err(
                reader.participant_name,
                format!("unknown bone socket `{name}` in snapshot"),
            ));
        };
        socket.restore_runtime_parts(bone_index, world_matrix);
    }
    Ok(())
}

fn write_anim_graph_body(writer: &mut BinaryWriter, runtime: &AnimGraphRuntime) {
    writer
        .buf
        .extend_from_slice(&runtime.compiled.structure_hash());

    writer.write_u64(runtime.params.len() as u64);
    for (name, param) in runtime.compiled.param_names().iter().zip(&runtime.params) {
        writer.write_str(name);
        match param.sanitized() {
            AnimParamLiteral::Bool(v) => {
                writer.write_u8(0);
                writer.write_bool(v);
            }
            AnimParamLiteral::Int(v) => {
                writer.write_u8(1);
                writer.write_i64(v);
            }
            AnimParamLiteral::Float(v) => {
                writer.write_u8(2);
                writer.write_f32(v);
            }
            AnimParamLiteral::Vec2([x, y]) => {
                writer.write_u8(3);
                writer.write_f32(x);
                writer.write_f32(y);
            }
            AnimParamLiteral::Trigger(v) => {
                writer.write_u8(4);
                writer.write_bool(v);
            }
        }
    }

    writer.write_u64(runtime.machines.len() as u64);
    for (sm, m) in runtime
        .compiled
        .state_machines()
        .iter()
        .zip(&runtime.machines)
    {
        let active_id = sm
            .states
            .get(m.active_state as usize)
            .map_or("", |s| s.state_id.as_str());
        writer.write_str(&sm.node_id);
        writer.write_str(active_id);
        writer.write_u32(canonical_f32_bits(sanitize_non_negative_f32(
            m.state_time_sec,
        )));
        writer.write_u32(canonical_f32_bits(sanitize_non_negative_f32(
            m.time_since_last_transition_sec,
        )));
        writer.write_u64(m.transition_count);
        writer.write_u64(m.interrupt_count);
        writer.write_u32(m.transitions_this_tick);
        match m.active_crossfade {
            Some(cf) => {
                let from_id = sm
                    .states
                    .get(cf.from_state as usize)
                    .map_or("", |s| s.state_id.as_str());
                let to_id = sm
                    .states
                    .get(cf.to_state as usize)
                    .map_or("", |s| s.state_id.as_str());
                writer.write_bool(true);
                writer.write_str(from_id);
                writer.write_str(to_id);
                writer.write_f32(cf.elapsed_sec);
                writer.write_f32(cf.duration_sec);
                writer.write_bool(cf.interruptible);
            }
            None => writer.write_bool(false),
        }
    }

    writer.write_u64(runtime.node_playbacks.len() as u64);
    for (node_id, pb) in runtime
        .compiled
        .node_ids()
        .iter()
        .zip(&runtime.node_playbacks)
    {
        writer.write_str(node_id);
        match pb {
            NodePlaybackRuntime::None => writer.write_u8(0),
            NodePlaybackRuntime::Clip { time_sec, cursor } => {
                writer.write_u8(1);
                writer.write_f32(*time_sec);
                write_cursor_body(writer, cursor);
            }
            NodePlaybackRuntime::Blend {
                normalized_phase,
                sample_cursors,
            } => {
                writer.write_u8(2);
                writer.write_f32(*normalized_phase);
                writer.write_u64(sample_cursors.len() as u64);
                for (&clip_idx, sc) in sample_cursors {
                    writer.write_u64(clip_idx as u64);
                    writer.write_f32(sc.time_sec);
                    write_cursor_body(writer, &sc.cursor);
                }
            }
        }
    }

    writer.write_u64(runtime.manual_active_notifies.len() as u64);
    for name in &runtime.manual_active_notifies {
        writer.write_str(name);
    }
    writer.write_u64(runtime.derived_active_notifies.len() as u64);
    for name in &runtime.derived_active_notifies {
        writer.write_str(name);
    }

    write_pose_body(writer, &runtime.pose);
    writer.write_vec3(runtime.last_root_motion.delta_translation);
    writer.write_f32(runtime.last_root_motion.delta_yaw);
    writer.write_quat(runtime.last_root_motion.delta_rotation);

    writer.write_u64(runtime.last_events.len() as u64);
    for ev in &runtime.last_events {
        write_fired_event(writer, ev);
    }
}

fn decode_anim_graph_body(
    reader: &mut BinaryReader<'_>,
    runtime: &mut AnimGraphRuntime,
) -> Result<(), TimeMachineError> {
    let blob_hash = reader.read_fixed::<32>()?;
    let expected_hash = runtime.compiled.structure_hash();
    if blob_hash != expected_hash {
        return Err(decode_err(
            reader.participant_name,
            "ANGP snapshot graph_structure_hash mismatch with compiled anim graph",
        ));
    }

    let param_count = reader.read_count(9)?;
    if param_count != runtime.compiled.param_defs().len() {
        return Err(decode_err(
            reader.participant_name,
            format!(
                "ANGP param count mismatch: snapshot has {param_count}, graph has {}",
                runtime.compiled.param_defs().len()
            ),
        ));
    }
    let mut decoded_params = Vec::with_capacity(param_count);
    for idx in 0..param_count {
        let name = reader.read_str()?;
        let expected_name = &runtime.compiled.param_names()[idx];
        if &name != expected_name {
            return Err(decode_err(
                reader.participant_name,
                format!(
                    "ANGP param name mismatch at {idx}: snapshot has '{name}', expected '{expected_name}'"
                ),
            ));
        }
        let val = match reader.read_u8()? {
            0 => AnimParamLiteral::Bool(reader.read_bool()?),
            1 => AnimParamLiteral::Int(reader.read_i64()?),
            2 => AnimParamLiteral::Float(reader.read_f32()?),
            3 => AnimParamLiteral::Vec2([reader.read_f32()?, reader.read_f32()?]),
            4 => AnimParamLiteral::Trigger(reader.read_bool()?),
            tag => {
                return Err(decode_err(
                    reader.participant_name,
                    format!("invalid ANGP AnimParamLiteral tag {tag}"),
                ));
            }
        }
        .sanitized();
        let expected_kind = runtime.compiled.param_defs()[idx].kind;
        if val.kind() != expected_kind {
            return Err(decode_err(
                reader.participant_name,
                format!(
                    "ANGP param '{name}' kind mismatch: snapshot has {:?}, expected {:?}",
                    val.kind(),
                    expected_kind
                ),
            ));
        }
        decoded_params.push(val);
    }

    let machine_count = reader.read_count(16)?;
    if machine_count != runtime.compiled.state_machines().len() {
        return Err(decode_err(
            reader.participant_name,
            format!(
                "ANGP state machine count mismatch: snapshot has {machine_count}, graph has {}",
                runtime.compiled.state_machines().len()
            ),
        ));
    }
    let mut decoded_machines = Vec::with_capacity(machine_count);
    for (idx, sm) in runtime.compiled.state_machines().iter().enumerate() {
        let node_id = reader.read_str()?;
        if node_id != sm.node_id {
            return Err(decode_err(
                reader.participant_name,
                format!(
                    "ANGP state machine node_id mismatch at {idx}: snapshot has '{node_id}', expected '{}'",
                    sm.node_id
                ),
            ));
        }
        let active_id = reader.read_str()?;
        let Some(&active_state) = sm.state_index_by_id.get(&active_id) else {
            return Err(decode_err(
                reader.participant_name,
                format!(
                    "ANGP unknown active_state '{active_id}' in machine '{}'",
                    sm.node_id
                ),
            ));
        };
        let state_time_raw = f32::from_bits(reader.read_u32()?);
        if !state_time_raw.is_finite() {
            return Err(decode_err(
                reader.participant_name,
                "non-finite state_time in ANGP snapshot",
            ));
        }
        let since_raw = f32::from_bits(reader.read_u32()?);
        if !since_raw.is_finite() {
            return Err(decode_err(
                reader.participant_name,
                "non-finite time_since_last_transition in ANGP snapshot",
            ));
        }
        let transition_count = reader.read_u64()?;
        let interrupt_count = reader.read_u64()?;
        let transitions_this_tick = reader.read_u32()?;
        let active_crossfade = if reader.read_bool()? {
            let from_id = reader.read_str()?;
            let to_id = reader.read_str()?;
            let Some(&from_state) = sm.state_index_by_id.get(&from_id) else {
                return Err(decode_err(
                    reader.participant_name,
                    format!("ANGP unknown crossfade from_state '{from_id}'"),
                ));
            };
            let Some(&to_state) = sm.state_index_by_id.get(&to_id) else {
                return Err(decode_err(
                    reader.participant_name,
                    format!("ANGP unknown crossfade to_state '{to_id}'"),
                ));
            };
            let elapsed_sec = sanitize_non_negative_f32(reader.read_f32()?);
            let duration_sec = sanitize_non_negative_f32(reader.read_f32()?);
            let interruptible = reader.read_bool()?;
            Some(CrossFadeRuntime {
                from_state,
                to_state,
                elapsed_sec,
                duration_sec,
                interruptible,
            })
        } else {
            None
        };
        decoded_machines.push(StateMachineRuntime {
            active_state,
            state_time_sec: sanitize_non_negative_f32(state_time_raw),
            time_since_last_transition_sec: sanitize_non_negative_f32(since_raw),
            active_crossfade,
            transition_count,
            interrupt_count,
            transitions_this_tick,
        });
    }

    let playback_count = reader.read_count(9)?;
    if playback_count != runtime.compiled.nodes().len() {
        return Err(decode_err(
            reader.participant_name,
            format!(
                "ANGP node playback count mismatch: snapshot has {playback_count}, graph has {}",
                runtime.compiled.nodes().len()
            ),
        ));
    }
    let mut decoded_playbacks = Vec::with_capacity(playback_count);
    for idx in 0..playback_count {
        let node_id = reader.read_str()?;
        let expected_id = &runtime.compiled.node_ids()[idx];
        if &node_id != expected_id {
            return Err(decode_err(
                reader.participant_name,
                format!(
                    "ANGP node_id mismatch at {idx}: snapshot has '{node_id}', expected '{expected_id}'"
                ),
            ));
        }
        let pb = match reader.read_u8()? {
            0 => NodePlaybackRuntime::None,
            1 => {
                let time_sec = sanitize_non_negative_f32(reader.read_f32()?);
                let cursor = read_cursor_body(reader)?;
                NodePlaybackRuntime::Clip { time_sec, cursor }
            }
            2 => {
                let normalized_phase = sanitize_non_negative_f32(reader.read_f32()?);
                let sc_count = reader.read_count(12)?;
                let mut sample_cursors = BTreeMap::new();
                for _ in 0..sc_count {
                    let clip_idx = reader.read_usize()?;
                    let time_sec = sanitize_non_negative_f32(reader.read_f32()?);
                    let cursor = read_cursor_body(reader)?;
                    sample_cursors.insert(clip_idx, SampleCursorState { time_sec, cursor });
                }
                NodePlaybackRuntime::Blend {
                    normalized_phase,
                    sample_cursors,
                }
            }
            tag => {
                return Err(decode_err(
                    reader.participant_name,
                    format!("invalid ANGP NodePlaybackRuntime tag {tag}"),
                ));
            }
        };
        decoded_playbacks.push(pb);
    }

    let manual_count = reader.read_count(8)?;
    let mut manual_active_notifies = BTreeSet::new();
    for _ in 0..manual_count {
        manual_active_notifies.insert(reader.read_str()?);
    }
    let derived_count = reader.read_count(8)?;
    let mut derived_active_notifies = BTreeSet::new();
    for _ in 0..derived_count {
        derived_active_notifies.insert(reader.read_str()?);
    }

    let expected_joints = runtime.pose.local_poses().len();
    let mut decoded_pose = runtime.pose.clone();
    decode_pose_body(reader, expected_joints, &mut decoded_pose)?;

    let delta_translation = reader.read_vec3()?;
    let delta_yaw = reader.read_f32()?;
    let delta_rotation = reader.read_quat()?;

    let event_count = reader.read_count(26)?;
    let mut decoded_events = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        decoded_events.push(read_fired_event(reader)?);
    }

    runtime.params = decoded_params;
    runtime.triggers_consumed_this_tick.fill(false);
    runtime.machines = decoded_machines;
    runtime.node_playbacks = decoded_playbacks;
    runtime.manual_active_notifies = manual_active_notifies;
    runtime.derived_active_notifies = derived_active_notifies;
    runtime.pose = decoded_pose;
    runtime.last_root_motion = RootMotionDelta {
        delta_translation,
        delta_yaw,
        delta_rotation,
    };
    runtime.last_events = decoded_events;
    Ok(())
}

impl PieParticipant for AnimGraphRuntime {
    fn participant_name(&self) -> &'static str {
        "anim_graph_runtime"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.encode_snapshot_blob());
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime_fields(None);
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(blob) = self.pie_snapshot.take() {
            let _ = self.decode_snapshot_blob(&blob);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.blake3_state_hash()
    }
}

impl TimeMachineParticipant for AnimGraphRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Animation
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinaryWriter::new(MAGIC_ANIM_GRAPH);
        write_anim_graph_body(&mut writer, self);
        writer.finish()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinaryReader::new(self.participant_name(), MAGIC_ANIM_GRAPH, bytes)?;
        decode_anim_graph_body(&mut reader, self)?;
        reader.ensure_eof()
    }
}

fn write_skeleton_body(writer: &mut BinaryWriter, anim: &AnimatedSkeleton) {
    write_player_body(writer, &anim.player);
    write_pose_body(writer, &anim.pose);
    write_sockets_body(writer, &anim.sockets);
    writer.write_vec3(anim.last_root_motion.delta_translation);
    writer.write_f32(anim.last_root_motion.delta_yaw);
    writer.write_quat(anim.last_root_motion.delta_rotation);
    writer.write_u64(anim.state_machine_layer as u64);
    match anim.state_machine.as_ref() {
        Some(sm) => {
            writer.write_bool(true);
            write_state_machine_body(writer, sm);
        }
        None => writer.write_bool(false),
    }
    match anim.anim_graph.as_ref() {
        Some(graph) => {
            writer.write_bool(true);
            let blob = graph.encode_snapshot_blob();
            writer.write_bytes_prefixed(&blob);
        }
        None => writer.write_bool(false),
    }
}

fn decode_skeleton_body(
    reader: &mut BinaryReader<'_>,
    anim: &mut AnimatedSkeleton,
) -> Result<(), TimeMachineError> {
    decode_player_body(reader, &mut anim.player)?;
    let joint_count = anim.skeleton.joint_count();
    decode_pose_body(reader, joint_count, &mut anim.pose)?;
    decode_sockets_body(reader, &mut anim.sockets)?;
    let delta_translation = reader.read_vec3()?;
    let delta_yaw = reader.read_f32()?;
    let delta_rotation = reader.read_quat()?;
    let state_machine_layer = reader.read_usize()?;
    let has_sm = reader.read_bool()?;
    match (has_sm, anim.state_machine.as_mut()) {
        (true, Some(sm)) => {
            let parts = read_state_machine_body(reader)?;
            sm.restore_runtime_parts(parts)
                .map_err(|detail| decode_err(reader.participant_name, detail))?;
        }
        (false, None) => {}
        (true, None) => {
            return Err(decode_err(
                reader.participant_name,
                "snapshot contains state machine but target skeleton has none",
            ));
        }
        (false, Some(_)) => {
            return Err(decode_err(
                reader.participant_name,
                "snapshot omits state machine but target skeleton has one",
            ));
        }
    }
    let has_graph = reader.read_bool()?;
    match (has_graph, anim.anim_graph.as_mut()) {
        (true, Some(graph)) => {
            let blob = reader.read_bytes_prefixed()?;
            graph.decode_snapshot_blob(blob)?;
        }
        (false, None) => {}
        (true, None) => {
            return Err(decode_err(
                reader.participant_name,
                "snapshot contains anim graph runtime but target skeleton has none",
            ));
        }
        (false, Some(_)) => {
            return Err(decode_err(
                reader.participant_name,
                "snapshot omits anim graph runtime but target skeleton has one",
            ));
        }
    }
    anim.last_root_motion = RootMotionDelta {
        delta_translation,
        delta_yaw,
        delta_rotation,
    };
    anim.state_machine_layer = state_machine_layer;
    Ok(())
}

impl TimeMachineParticipant for AnimatedSkeleton {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Animation
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinaryWriter::new(MAGIC_SKELETON);
        write_skeleton_body(&mut writer, self);
        writer.finish()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinaryReader::new(self.participant_name(), MAGIC_SKELETON, bytes)?;
        decode_skeleton_body(&mut reader, self)?;
        reader.ensure_eof()
    }
}

fn write_tween_value(writer: &mut BinaryWriter, value: TweenValue) {
    match value {
        TweenValue::Scalar(v) => {
            writer.write_u8(0);
            writer.write_f32(v);
        }
        TweenValue::Vec3(v) => {
            writer.write_u8(1);
            writer.write_vec3(v);
        }
        TweenValue::Vec4(v) => {
            writer.write_u8(2);
            writer.write_vec4(v);
        }
        TweenValue::Quat(q) => {
            writer.write_u8(3);
            writer.write_quat(q);
        }
    }
}

fn read_tween_value(reader: &mut BinaryReader<'_>) -> Result<TweenValue, TimeMachineError> {
    match reader.read_u8()? {
        0 => Ok(TweenValue::Scalar(reader.read_f32()?)),
        1 => Ok(TweenValue::Vec3(reader.read_vec3()?)),
        2 => Ok(TweenValue::Vec4(reader.read_vec4()?)),
        3 => Ok(TweenValue::Quat(reader.read_quat()?)),
        tag => Err(decode_err(
            reader.participant_name,
            format!("invalid TweenValue tag {tag}"),
        )),
    }
}

fn write_tween_player_body(writer: &mut BinaryWriter, player: &TweenPlayer) {
    writer.write_u64(player.tweens().len() as u64);
    for tween in player.tweens() {
        match tween.target() {
            TweenTarget::Translation => writer.write_u8(0),
            TweenTarget::Rotation => writer.write_u8(1),
            TweenTarget::Scale => writer.write_u8(2),
            TweenTarget::UniformScale => writer.write_u8(3),
            TweenTarget::MaterialOpacity => writer.write_u8(4),
            TweenTarget::MaterialEmissiveIntensity => writer.write_u8(5),
            TweenTarget::MaterialBaseColor => writer.write_u8(6),
            TweenTarget::MaterialRoughness => writer.write_u8(7),
            TweenTarget::MaterialMetallic => writer.write_u8(8),
            TweenTarget::LayerWeight(idx) => {
                writer.write_u8(9);
                writer.write_u64(idx as u64);
            }
        }
        write_tween_value(writer, tween.from_value());
        write_tween_value(writer, tween.to_value());
        writer.write_f32(tween.duration());
        writer.write_u8(match tween.ease() {
            Ease::Linear => 0,
            Ease::QuadIn => 1,
            Ease::QuadOut => 2,
            Ease::QuadInOut => 3,
            Ease::CubicIn => 4,
            Ease::CubicOut => 5,
            Ease::CubicInOut => 6,
            Ease::SineIn => 7,
            Ease::SineOut => 8,
            Ease::SineInOut => 9,
            Ease::ExpoIn => 10,
            Ease::ExpoOut => 11,
            Ease::BackOut => 12,
        });
        match tween.loop_mode() {
            TweenLoopMode::Once => writer.write_u8(0),
            TweenLoopMode::Loop { max_loops } => {
                writer.write_u8(1);
                writer.write_bool(max_loops.is_some());
                if let Some(limit) = max_loops {
                    writer.write_u32(limit);
                }
            }
            TweenLoopMode::PingPong { max_half_cycles } => {
                writer.write_u8(2);
                writer.write_bool(max_half_cycles.is_some());
                if let Some(limit) = max_half_cycles {
                    writer.write_u32(limit);
                }
            }
        }
        writer.write_f32(tween.elapsed());
        writer.write_bool(tween.is_finished());
    }
}

fn decode_tween_player_body(
    reader: &mut BinaryReader<'_>,
    player: &mut TweenPlayer,
) -> Result<(), TimeMachineError> {
    let count = reader.read_count(21)?;
    let mut tweens = Vec::with_capacity(count);
    for _ in 0..count {
        let target = match reader.read_u8()? {
            0 => TweenTarget::Translation,
            1 => TweenTarget::Rotation,
            2 => TweenTarget::Scale,
            3 => TweenTarget::UniformScale,
            4 => TweenTarget::MaterialOpacity,
            5 => TweenTarget::MaterialEmissiveIntensity,
            6 => TweenTarget::MaterialBaseColor,
            7 => TweenTarget::MaterialRoughness,
            8 => TweenTarget::MaterialMetallic,
            9 => TweenTarget::LayerWeight(reader.read_usize()?),
            tag => {
                return Err(decode_err(
                    reader.participant_name,
                    format!("invalid TweenTarget tag {tag}"),
                ));
            }
        };
        let from = read_tween_value(reader)?;
        let to = read_tween_value(reader)?;
        let duration = reader.read_f32()?;
        let ease = match reader.read_u8()? {
            0 => Ease::Linear,
            1 => Ease::QuadIn,
            2 => Ease::QuadOut,
            3 => Ease::QuadInOut,
            4 => Ease::CubicIn,
            5 => Ease::CubicOut,
            6 => Ease::CubicInOut,
            7 => Ease::SineIn,
            8 => Ease::SineOut,
            9 => Ease::SineInOut,
            10 => Ease::ExpoIn,
            11 => Ease::ExpoOut,
            12 => Ease::BackOut,
            tag => {
                return Err(decode_err(
                    reader.participant_name,
                    format!("invalid Ease tag {tag}"),
                ));
            }
        };
        let loop_mode = match reader.read_u8()? {
            0 => TweenLoopMode::Once,
            1 => {
                let max_loops = if reader.read_bool()? {
                    Some(reader.read_u32()?)
                } else {
                    None
                };
                TweenLoopMode::Loop { max_loops }
            }
            2 => {
                let max_half_cycles = if reader.read_bool()? {
                    Some(reader.read_u32()?)
                } else {
                    None
                };
                TweenLoopMode::PingPong { max_half_cycles }
            }
            tag => {
                return Err(decode_err(
                    reader.participant_name,
                    format!("invalid TweenLoopMode tag {tag}"),
                ));
            }
        };
        let elapsed = reader.read_f32()?;
        let finished = reader.read_bool()?;
        let tween = Tween::from_snapshot_parts(
            target, from, to, duration, ease, loop_mode, elapsed, finished,
        )
        .map_err(|err| decode_err(reader.participant_name, err.to_string()))?;
        tweens.push(tween);
    }
    player.restore_tweens(tweens);
    Ok(())
}

impl TweenPlayer {
    #[must_use]
    pub fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinaryWriter::new(MAGIC_TWEEN);
        write_tween_player_body(&mut writer, self);
        writer.finish()
    }

    pub fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinaryReader::new("animation_tween_player", MAGIC_TWEEN, bytes)?;
        decode_tween_player_body(&mut reader, self)?;
        reader.ensure_eof()
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct AnimationTimeMachineParticipant {
    pub skeletons: Vec<AnimatedSkeleton>,
    pub tweens: Vec<TweenPlayer>,
    pub anim_graphs: Vec<AnimGraphRuntime>,
    pie_snapshot: Option<Vec<u8>>,
}

impl AnimationTimeMachineParticipant {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            skeletons: Vec::new(),
            tweens: Vec::new(),
            anim_graphs: Vec::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn with_skeleton(mut self, skeleton: AnimatedSkeleton) -> Self {
        self.skeletons.push(skeleton);
        self
    }

    #[must_use]
    pub fn with_tween_player(mut self, tween_player: TweenPlayer) -> Self {
        self.tweens.push(tween_player);
        self
    }

    #[must_use]
    pub fn with_anim_graph(mut self, anim_graph: AnimGraphRuntime) -> Self {
        self.anim_graphs.push(anim_graph);
        self
    }

    pub fn add_skeleton(&mut self, skeleton: AnimatedSkeleton) -> usize {
        let idx = self.skeletons.len();
        self.skeletons.push(skeleton);
        idx
    }

    pub fn add_tween_player(&mut self, tween_player: TweenPlayer) -> usize {
        let idx = self.tweens.len();
        self.tweens.push(tween_player);
        idx
    }

    pub fn add_anim_graph(&mut self, anim_graph: AnimGraphRuntime) -> usize {
        let idx = self.anim_graphs.len();
        self.anim_graphs.push(anim_graph);
        idx
    }
}

impl PieParticipant for AnimationTimeMachineParticipant {
    fn participant_name(&self) -> &'static str {
        "animation_time_machine"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.encode_snapshot_blob());
    }

    fn reset_pie_state(&mut self) {
        for skeleton in &mut self.skeletons {
            skeleton.reset_pie_state();
        }
        for tween in &mut self.tweens {
            tween.reset_all();
        }
        for graph in &mut self.anim_graphs {
            graph.reset_pie_state();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(blob) = self.pie_snapshot.take() {
            let _ = self.decode_snapshot_blob(&blob);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.skeletons.len() as u64);
        for skeleton in &self.skeletons {
            hasher.write_bytes(&skeleton.blake3_state_hash());
        }
        hasher.write_u64(self.tweens.len() as u64);
        for tween in &self.tweens {
            hasher.write_bytes(&tween.state_hash());
        }
        if !self.anim_graphs.is_empty() {
            hasher.write_bytes(&MAGIC_ANIM_GRAPH);
            hasher.write_u64(self.anim_graphs.len() as u64);
            for graph in &self.anim_graphs {
                hasher.write_bytes(&graph.blake3_state_hash());
            }
        }
        hasher.finalize()
    }
}

impl TimeMachineParticipant for AnimationTimeMachineParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Animation
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinaryWriter::new(MAGIC_RUNTIME);
        writer.write_u64(self.skeletons.len() as u64);
        for skeleton in &self.skeletons {
            write_skeleton_body(&mut writer, skeleton);
        }
        writer.write_u64(self.tweens.len() as u64);
        for tween in &self.tweens {
            write_tween_player_body(&mut writer, tween);
        }
        if !self.anim_graphs.is_empty() {
            writer.write_u64(self.anim_graphs.len() as u64);
            for graph in &self.anim_graphs {
                let blob = graph.encode_snapshot_blob();
                writer.write_bytes_prefixed(&blob);
            }
        }
        writer.finish()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinaryReader::new(self.participant_name(), MAGIC_RUNTIME, bytes)?;
        let skel_count = reader.read_count(1)?;
        if skel_count != self.skeletons.len() {
            return Err(decode_err(
                self.participant_name(),
                format!(
                    "skeleton count mismatch: snapshot has {skel_count}, participant has {}",
                    self.skeletons.len()
                ),
            ));
        }
        for skeleton in &mut self.skeletons {
            decode_skeleton_body(&mut reader, skeleton)?;
        }
        let tween_count = reader.read_count(1)?;
        if tween_count != self.tweens.len() {
            return Err(decode_err(
                self.participant_name(),
                format!(
                    "tween player count mismatch: snapshot has {tween_count}, participant has {}",
                    self.tweens.len()
                ),
            ));
        }
        for tween in &mut self.tweens {
            decode_tween_player_body(&mut reader, tween)?;
        }
        if reader.remaining() > 0 {
            let graph_count = reader.read_count(8)?;
            if graph_count != self.anim_graphs.len() {
                return Err(decode_err(
                    self.participant_name(),
                    format!(
                        "anim graph count mismatch: snapshot has {graph_count}, participant has {}",
                        self.anim_graphs.len()
                    ),
                ));
            }
            for graph in &mut self.anim_graphs {
                let blob = reader.read_bytes_prefixed()?;
                graph.decode_snapshot_blob(blob)?;
            }
        } else if !self.anim_graphs.is_empty() {
            return Err(decode_err(
                self.participant_name(),
                format!(
                    "snapshot omits anim graphs but participant has {}",
                    self.anim_graphs.len()
                ),
            ));
        }
        reader.ensure_eof()
    }
}

#[must_use]
pub fn animation_world_state_hash_blake3(world: &World) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();

    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    hasher.write_u64(anim_entities.len() as u64);
    for entity in anim_entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(anim) = world.get::<AnimatedSkeleton>(entity) {
            hasher.write_bytes(&anim.blake3_state_hash());
        }
    }

    let tween_entities = world.query_entities_sorted::<&TweenPlayer>();
    hasher.write_u64(tween_entities.len() as u64);
    for entity in tween_entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(tween_player) = world.get::<TweenPlayer>(entity) {
            hasher.write_bytes(&tween_player.state_hash());
        }
    }

    hasher.finalize()
}

#[must_use]
pub fn capture_animation_world_snapshot_blob(world: &World) -> Vec<u8> {
    let mut writer = BinaryWriter::new(MAGIC_WORLD);

    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    writer.write_u64(anim_entities.len() as u64);
    for entity in anim_entities {
        writer.write_u64(entity.to_bits().get());
        if let Ok(anim) = world.get::<AnimatedSkeleton>(entity) {
            let blob = anim.encode_snapshot_blob();
            writer.write_bytes_prefixed(&blob);
        } else {
            writer.write_bytes_prefixed(&[]);
        }
    }

    let tween_entities = world.query_entities_sorted::<&TweenPlayer>();
    writer.write_u64(tween_entities.len() as u64);
    for entity in tween_entities {
        writer.write_u64(entity.to_bits().get());
        if let Ok(tween_player) = world.get::<TweenPlayer>(entity) {
            let blob = tween_player.encode_snapshot_blob();
            writer.write_bytes_prefixed(&blob);
        } else {
            writer.write_bytes_prefixed(&[]);
        }
    }

    writer.finish()
}

pub fn restore_animation_world_snapshot_blob(
    world: &mut World,
    bytes: &[u8],
) -> Result<(), TimeMachineError> {
    const NAME: &str = "animation_world";
    let mut reader = BinaryReader::new(NAME, MAGIC_WORLD, bytes)?;

    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    let anim_count = reader.read_count(16)?;
    if anim_count != anim_entities.len() {
        return Err(decode_err(
            NAME,
            format!(
                "animated skeleton entity count mismatch: snapshot has {anim_count}, world has {}",
                anim_entities.len()
            ),
        ));
    }
    let mut anim_blobs = Vec::with_capacity(anim_count);
    for &entity in &anim_entities {
        let bits = reader.read_u64()?;
        if bits != entity.to_bits().get() {
            return Err(decode_err(
                NAME,
                format!(
                    "animated skeleton entity id mismatch: snapshot has {bits}, world has {}",
                    entity.to_bits().get()
                ),
            ));
        }
        let blob = reader.read_bytes_prefixed()?;
        anim_blobs.push((entity, blob));
    }

    let tween_entities = world.query_entities_sorted::<&TweenPlayer>();
    let tween_count = reader.read_count(16)?;
    if tween_count != tween_entities.len() {
        return Err(decode_err(
            NAME,
            format!(
                "tween entity count mismatch: snapshot has {tween_count}, world has {}",
                tween_entities.len()
            ),
        ));
    }
    let mut tween_blobs = Vec::with_capacity(tween_count);
    for &entity in &tween_entities {
        let bits = reader.read_u64()?;
        if bits != entity.to_bits().get() {
            return Err(decode_err(
                NAME,
                format!(
                    "tween entity id mismatch: snapshot has {bits}, world has {}",
                    entity.to_bits().get()
                ),
            ));
        }
        let blob = reader.read_bytes_prefixed()?;
        tween_blobs.push((entity, blob));
    }
    reader.ensure_eof()?;

    for (entity, blob) in anim_blobs {
        let mut anim = world.get_mut::<AnimatedSkeleton>(entity).map_err(|err| {
            decode_err(NAME, format!("missing AnimatedSkeleton component: {err}"))
        })?;
        anim.reset_pie_state();
        anim.decode_snapshot_blob(blob)?;
    }
    for (entity, blob) in tween_blobs {
        let mut tween_player = world
            .get_mut::<TweenPlayer>(entity)
            .map_err(|err| decode_err(NAME, format!("missing TweenPlayer component: {err}")))?;
        tween_player.reset_all();
        tween_player.decode_snapshot_blob(blob)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::time_machine::{
        TimeMachineError, TimeMachineParticipant, capture_keyframe_from_participants,
        restore_keyframe_to_participants,
    };
    use unbound_engine_core::{HashLayer, PieParticipant};

    use crate::event_track::{
        AnimEventPayload, AnimationEvent, AnimationEventTrack, AnimationNotifyState,
        EventTriggerCursor,
    };
    use crate::state_machine::{
        AnimStateId, AnimStateMachine, AnimStateNode, AnimTransitionRule, CompareOp,
        TransitionCondition,
    };

    #[test]
    fn event_cursor_time_machine_snapshot_roundtrip_preserves_active_notifies() {
        let mut track = AnimationEventTrack::new(1.0);
        track
            .add_event(AnimationEvent::new(0.1, "step").with_payload(AnimEventPayload::tag("left")))
            .add_notify_state(
                AnimationNotifyState::new(77, 0.15, 0.75, "hitbox")
                    .with_payload(AnimEventPayload::int(9)),
            );

        let mut cursor = EventTriggerCursor::new(true);
        let _ = cursor.advance(&track, 0.3);
        assert!(cursor.active_notifies().contains(&77));
        assert_eq!(cursor.hash_layer(), HashLayer::Animation);

        let expected_hash = cursor.state_hash();
        let kf = match capture_keyframe_from_participants(3, &mut [&mut cursor]) {
            Ok(kf) => kf,
            Err(err) => panic!("expected keyframe capture: {err}"),
        };

        let _ = cursor.advance(&track, 0.6);
        assert!(!cursor.active_notifies().contains(&77));
        assert_ne!(cursor.state_hash(), expected_hash);

        let restored = restore_keyframe_to_participants(&kf, &mut [&mut cursor]);
        assert!(restored.is_ok());
        assert_eq!(cursor.state_hash(), expected_hash);
        assert!(cursor.active_notifies().contains(&77));
    }

    #[test]
    fn state_machine_time_machine_snapshot_rejects_malformed_blobs() {
        let mut sm = AnimStateMachine::new().with_min_transition_interval(0.05);
        sm.add_state(AnimStateNode::new("idle", 0))
            .add_state(AnimStateNode::new("run", 1))
            .add_rule(
                AnimTransitionRule::new("idle", "run")
                    .with_crossfade(0.25)
                    .with_condition(TransitionCondition::float_compare(
                        "speed",
                        CompareOp::Greater,
                        0.5,
                    )),
            );
        sm.set_float("speed", 2.0);
        let _ = sm.step(0.1);
        assert_eq!(sm.current_state(), Some(&AnimStateId::from("run")));
        assert!(sm.active_transition().is_some());

        let blob = sm.encode_snapshot_blob();
        assert!(matches!(
            sm.decode_snapshot_blob(&blob[..3]),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));

        let mut bad_magic = blob.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            sm.decode_snapshot_blob(&bad_magic),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));

        let mut bad_version = blob.clone();
        bad_version[4] = 99;
        assert!(matches!(
            sm.decode_snapshot_blob(&bad_version),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));

        let mut trailing = blob.clone();
        trailing.push(0xAA);
        assert!(matches!(
            sm.decode_snapshot_blob(&trailing),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));

        assert!(sm.decode_snapshot_blob(&blob).is_ok());
    }
}
