use unbound_engine_core::{DeterministicHasher, TimeMachineError, Vec2};
use unbound_ui::gpu::{
    NineSlice, NineSliceFillMode, NineSliceInsets, UiShaderDesc, UiShaderError, UiShaderId,
    UiShaderRegistry, UiShaderSpirv, UiSpriteHandle, validate_spirv_bytes,
};

use crate::time_machine::{BinReader, BinWriter};

const MAX_SPRING_SUBSTEP: f64 = 0.004;
const MAX_HUD_ENTRIES: usize = 65_536;
const MAX_FLOATING_TEXT_BYTES: usize = 16_384;

pub(crate) struct HudFastPathDecoded {
    bars: Vec<HudBarEntry>,
    floating_texts: Vec<FloatingTextEntry>,
    cooldown_slots: Vec<CooldownSlotEntry>,
    pause_menu_spring: HudSpring,
    next_floating_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderTransform2D {
    pub translation: Vec2,
    pub scale: Vec2,
    pub rotation: f32,
    pub opacity: f32,
    pub anchor: Vec2,
}

impl Default for RenderTransform2D {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl RenderTransform2D {
    pub const IDENTITY: Self = Self {
        translation: Vec2::ZERO,
        scale: Vec2::ONE,
        rotation: 0.0,
        opacity: 1.0,
        anchor: Vec2::new(0.5, 0.5),
    };

    #[must_use]
    pub const fn from_translation(translation: Vec2) -> Self {
        Self {
            translation,
            ..Self::IDENTITY
        }
    }

    #[must_use]
    pub const fn with_translation(mut self, translation: Vec2) -> Self {
        self.translation = translation;
        self
    }

    #[must_use]
    pub const fn with_scale(mut self, scale: Vec2) -> Self {
        self.scale = scale;
        self
    }

    #[must_use]
    pub const fn with_rotation(mut self, rotation: f32) -> Self {
        self.rotation = rotation;
        self
    }

    #[must_use]
    pub fn with_opacity(mut self, opacity: f32) -> Self {
        self.opacity = if opacity.is_finite() {
            opacity.clamp(0.0, 1.0)
        } else {
            1.0
        };
        self
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct HudDirtyState {
    pub paint: bool,
    pub layout: bool,
    pub child: bool,
    pub volatile: bool,
}

impl HudDirtyState {
    #[must_use]
    pub const fn clean() -> Self {
        Self {
            paint: false,
            layout: false,
            child: false,
            volatile: false,
        }
    }

    #[must_use]
    pub const fn volatile_clean() -> Self {
        Self {
            paint: false,
            layout: false,
            child: false,
            volatile: true,
        }
    }

    pub fn mark_paint(&mut self) {
        self.paint = true;
    }

    pub fn mark_layout(&mut self) {
        self.paint = true;
        if !self.volatile {
            self.layout = true;
        }
    }

    pub fn clear(&mut self) {
        self.paint = false;
        self.layout = false;
        self.child = false;
    }

    #[must_use]
    pub const fn needs_layout(&self) -> bool {
        self.layout && !self.volatile
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum HudAnimClockKind {
    Scaled,
    #[default]
    Unscaled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HudTimeDelta {
    pub scaled_dt: f32,
    pub unscaled_dt: f32,
}

impl HudTimeDelta {
    #[must_use]
    pub fn new(scaled_dt: f32, unscaled_dt: f32) -> Self {
        Self {
            scaled_dt: if scaled_dt.is_finite() && scaled_dt > 0.0 {
                scaled_dt
            } else {
                0.0
            },
            unscaled_dt: if unscaled_dt.is_finite() && unscaled_dt > 0.0 {
                unscaled_dt
            } else {
                0.0
            },
        }
    }

    #[must_use]
    pub fn from_time_scale(unscaled_dt: f32, time_scale: f32) -> Self {
        let u = if unscaled_dt.is_finite() && unscaled_dt > 0.0 {
            unscaled_dt
        } else {
            0.0
        };
        let s = if time_scale.is_finite() && time_scale > 0.0 {
            time_scale
        } else {
            0.0
        };
        Self::new(u * s, u)
    }

    #[must_use]
    pub fn paused(unscaled_dt: f32) -> Self {
        Self::new(0.0, unscaled_dt)
    }

    #[must_use]
    pub const fn dt_for(self, clock: HudAnimClockKind) -> f32 {
        match clock {
            HudAnimClockKind::Scaled => self.scaled_dt,
            HudAnimClockKind::Unscaled => self.unscaled_dt,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HudSpring {
    pub stiffness: f32,
    pub damping: f32,
    pub value: f32,
    pub target: f32,
    pub velocity: f32,
    pub rest_threshold: f32,
    pub clock: HudAnimClockKind,
}

impl HudSpring {
    #[must_use]
    pub const fn snappy(initial: f32, clock: HudAnimClockKind) -> Self {
        Self {
            stiffness: 420.0,
            damping: 36.0,
            value: initial,
            target: initial,
            velocity: 0.0,
            rest_threshold: 0.001,
            clock,
        }
    }

    pub fn set_target(&mut self, target: f32) {
        if target.is_finite() {
            self.target = target;
        }
    }

    pub fn snap_to(&mut self, value: f32) {
        let clean = if value.is_finite() { value } else { 0.0 };
        self.value = clean;
        self.target = clean;
        self.velocity = 0.0;
    }

    #[must_use]
    pub fn is_settled(&self) -> bool {
        (self.target - self.value).abs() <= self.rest_threshold
            && self.velocity.abs() <= self.rest_threshold
    }

    pub fn step_delta(&mut self, delta: HudTimeDelta) -> bool {
        let dt = delta.dt_for(self.clock);
        if dt <= 0.0 {
            return false;
        }
        let mut val = f64::from(self.value);
        let mut vel = f64::from(self.velocity);
        let target = f64::from(self.target);
        let stiffness = f64::from(self.stiffness.max(1.0));
        let damping = f64::from(self.damping.max(0.0));
        let mut remaining = f64::from(dt.min(0.25));
        while remaining > 0.0 {
            let h = remaining.min(MAX_SPRING_SUBSTEP);
            let accel = -stiffness * (val - target) - damping * vel;
            vel += accel * h;
            val += vel * h;
            remaining -= h;
        }
        self.value = val as f32;
        self.velocity = vel as f32;
        if self.is_settled() {
            self.value = self.target;
            self.velocity = 0.0;
            false
        } else {
            true
        }
    }
}

#[derive(Debug, Clone)]
pub struct HudBarEntry {
    pub id: u64,
    pub active: bool,
    pub fill_spring: HudSpring,
    pub nine_slice: NineSlice,
    pub atlas_sprite: Option<UiSpriteHandle>,
    pub shader_id: Option<UiShaderId>,
    pub transform: RenderTransform2D,
    pub dirty: HudDirtyState,
}

impl HudBarEntry {
    #[must_use]
    pub fn new(id: u64, initial_ratio: f32, nine_slice: NineSlice) -> Self {
        let ratio = initial_ratio.clamp(0.0, 1.0);
        Self {
            id,
            active: true,
            fill_spring: HudSpring::snappy(ratio, HudAnimClockKind::Scaled),
            nine_slice,
            atlas_sprite: None,
            shader_id: None,
            transform: RenderTransform2D::IDENTITY,
            dirty: HudDirtyState::volatile_clean(),
        }
    }

    pub fn set_ratio(&mut self, ratio: f32) {
        let clamped = if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.fill_spring.set_target(clamped);
        self.dirty.mark_paint();
    }

    pub fn set_transform(&mut self, transform: RenderTransform2D) {
        self.transform = transform;
        self.dirty.mark_paint();
    }
}

#[derive(Debug, Clone)]
pub struct FloatingTextEntry {
    pub id: u64,
    pub active: bool,
    pub text: String,
    pub velocity: Vec2,
    pub elapsed_secs: f32,
    pub lifetime_secs: f32,
    pub clock: HudAnimClockKind,
    pub transform: RenderTransform2D,
    pub dirty: HudDirtyState,
}

impl FloatingTextEntry {
    fn reset_inactive() -> Self {
        Self {
            id: 0,
            active: false,
            text: String::new(),
            velocity: Vec2::ZERO,
            elapsed_secs: 0.0,
            lifetime_secs: 1.0,
            clock: HudAnimClockKind::Scaled,
            transform: RenderTransform2D::IDENTITY,
            dirty: HudDirtyState::volatile_clean(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CooldownSlotEntry {
    pub slot_id: u32,
    pub active: bool,
    pub duration_secs: f32,
    pub remaining_secs: f32,
    pub atlas_sprite: Option<UiSpriteHandle>,
    pub shader_id: Option<UiShaderId>,
    pub clock: HudAnimClockKind,
    pub transform: RenderTransform2D,
    pub dirty: HudDirtyState,
}

impl CooldownSlotEntry {
    #[must_use]
    pub fn new(slot_id: u32, atlas_sprite: Option<UiSpriteHandle>) -> Self {
        Self {
            slot_id,
            active: true,
            duration_secs: 0.0,
            remaining_secs: 0.0,
            atlas_sprite,
            shader_id: None,
            clock: HudAnimClockKind::Scaled,
            transform: RenderTransform2D::IDENTITY,
            dirty: HudDirtyState::volatile_clean(),
        }
    }

    pub fn trigger(&mut self, duration_secs: f32) {
        let d = if duration_secs.is_finite() && duration_secs > 0.0 {
            duration_secs
        } else {
            0.0
        };
        self.duration_secs = d;
        self.remaining_secs = d;
        self.dirty.mark_paint();
    }

    #[must_use]
    pub fn remaining_fraction(&self) -> f32 {
        if self.duration_secs <= 0.0 || self.remaining_secs <= 0.0 {
            0.0
        } else {
            (self.remaining_secs / self.duration_secs).clamp(0.0, 1.0)
        }
    }

    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.remaining_secs <= 0.0
    }
}

#[derive(Debug, Clone)]
pub struct HudFastPathSnapshot {
    bars: Vec<HudBarEntry>,
    floating_texts: Vec<FloatingTextEntry>,
    cooldown_slots: Vec<CooldownSlotEntry>,
    pause_menu_spring: HudSpring,
    next_floating_id: u64,
}

impl HudFastPathSnapshot {
    #[must_use]
    pub fn floating_capacity(&self) -> usize {
        self.floating_texts.len()
    }

    #[must_use]
    pub fn active_floating_text_count(&self) -> usize {
        self.floating_texts.iter().filter(|e| e.active).count()
    }
}

#[derive(Debug)]
pub struct HudFastPath {
    bars: Vec<HudBarEntry>,
    floating_texts: Vec<FloatingTextEntry>,
    cooldown_slots: Vec<CooldownSlotEntry>,
    pause_menu_spring: HudSpring,
    shader_registry: UiShaderRegistry,
    next_floating_id: u64,
}

impl Default for HudFastPath {
    fn default() -> Self {
        Self::with_floating_capacity(64)
    }
}

impl HudFastPath {
    #[must_use]
    pub fn with_floating_capacity(floating_capacity: usize) -> Self {
        let mut floating_texts = Vec::with_capacity(floating_capacity);
        for _ in 0..floating_capacity {
            floating_texts.push(FloatingTextEntry::reset_inactive());
        }
        Self {
            bars: Vec::new(),
            floating_texts,
            cooldown_slots: Vec::new(),
            pause_menu_spring: HudSpring::snappy(0.0, HudAnimClockKind::Unscaled),
            shader_registry: UiShaderRegistry::new(),
            next_floating_id: 1,
        }
    }

    pub fn upsert_bar(
        &mut self,
        id: u64,
        ratio: f32,
        source_size: [f32; 2],
        insets: NineSliceInsets,
    ) {
        if let Some(bar) = self.bars.iter_mut().find(|b| b.id == id) {
            bar.active = true;
            bar.set_ratio(ratio);
            return;
        }
        let nine_slice = NineSlice::new(source_size, insets);
        self.bars.push(HudBarEntry::new(id, ratio, nine_slice));
    }

    #[must_use]
    pub fn bars(&self) -> &[HudBarEntry] {
        &self.bars
    }

    pub fn bar_mut(&mut self, id: u64) -> Option<&mut HudBarEntry> {
        self.bars.iter_mut().find(|b| b.id == id)
    }

    pub fn spawn_floating_text(
        &mut self,
        text: impl Into<String>,
        origin: Vec2,
        velocity: Vec2,
        lifetime_secs: f32,
        clock: HudAnimClockKind,
    ) -> u64 {
        let id = self.next_floating_id;
        self.next_floating_id = self.next_floating_id.saturating_add(1);
        let safe_lifetime = if lifetime_secs.is_finite() && lifetime_secs > 0.01 {
            lifetime_secs
        } else {
            0.5
        };

        let slot_idx = self
            .floating_texts
            .iter()
            .position(|entry| !entry.active)
            .or_else(|| {
                self.floating_texts
                    .iter()
                    .enumerate()
                    .max_by(|(_, a), (_, b)| a.elapsed_secs.total_cmp(&b.elapsed_secs))
                    .map(|(idx, _)| idx)
            });

        if let Some(idx) = slot_idx {
            let entry = &mut self.floating_texts[idx];
            entry.id = id;
            entry.active = true;
            entry.text = text.into();
            entry.velocity = velocity;
            entry.elapsed_secs = 0.0;
            entry.lifetime_secs = safe_lifetime;
            entry.clock = clock;
            entry.transform = RenderTransform2D::from_translation(origin);
            entry.dirty = HudDirtyState::volatile_clean();
            entry.dirty.mark_paint();
        }
        id
    }

    pub fn spawn_floating_text_str(
        &mut self,
        text: &str,
        origin: Vec2,
        velocity: Vec2,
        lifetime_secs: f32,
        clock: HudAnimClockKind,
    ) -> u64 {
        let id = self.next_floating_id;
        self.next_floating_id = self.next_floating_id.saturating_add(1);
        let safe_lifetime = if lifetime_secs.is_finite() && lifetime_secs > 0.01 {
            lifetime_secs
        } else {
            0.5
        };

        let slot_idx = self
            .floating_texts
            .iter()
            .position(|entry| !entry.active)
            .or_else(|| {
                self.floating_texts
                    .iter()
                    .enumerate()
                    .max_by(|(_, a), (_, b)| a.elapsed_secs.total_cmp(&b.elapsed_secs))
                    .map(|(idx, _)| idx)
            });

        if let Some(idx) = slot_idx {
            let entry = &mut self.floating_texts[idx];
            entry.id = id;
            entry.active = true;
            entry.text.clear();
            entry.text.push_str(text);
            entry.velocity = velocity;
            entry.elapsed_secs = 0.0;
            entry.lifetime_secs = safe_lifetime;
            entry.clock = clock;
            entry.transform = RenderTransform2D::from_translation(origin);
            entry.dirty = HudDirtyState::volatile_clean();
            entry.dirty.mark_paint();
        }
        id
    }

    #[must_use]
    pub fn floating_capacity(&self) -> usize {
        self.floating_texts.len()
    }

    #[must_use]
    pub fn active_floating_text_count(&self) -> usize {
        self.floating_texts.iter().filter(|e| e.active).count()
    }

    #[must_use]
    pub fn floating_texts(&self) -> &[FloatingTextEntry] {
        &self.floating_texts
    }

    pub fn clear_floating_texts(&mut self) {
        for entry in &mut self.floating_texts {
            entry.id = 0;
            entry.active = false;
            entry.text.clear();
            entry.velocity = Vec2::ZERO;
            entry.elapsed_secs = 0.0;
            entry.lifetime_secs = 0.0;
            entry.clock = HudAnimClockKind::Scaled;
            entry.transform = RenderTransform2D::default();
            entry.dirty = HudDirtyState::volatile_clean();
        }
        self.next_floating_id = 1;
    }

    #[must_use]
    pub fn capture_pie_snapshot(&self) -> HudFastPathSnapshot {
        HudFastPathSnapshot {
            bars: self.bars.clone(),
            floating_texts: self.floating_texts.clone(),
            cooldown_slots: self.cooldown_slots.clone(),
            pause_menu_spring: self.pause_menu_spring,
            next_floating_id: self.next_floating_id,
        }
    }

    pub fn reset_pie_state(&mut self) {
        self.bars.clear();
        self.clear_floating_texts();
        self.cooldown_slots.clear();
        self.pause_menu_spring.snap_to(0.0);
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &HudFastPathSnapshot) {
        self.bars.clone_from(&snapshot.bars);
        self.floating_texts.clone_from(&snapshot.floating_texts);
        self.cooldown_slots.clone_from(&snapshot.cooldown_slots);
        self.pause_menu_spring = snapshot.pause_menu_spring;
        self.next_floating_id = snapshot.next_floating_id;
    }

    pub fn upsert_cooldown_slot(
        &mut self,
        slot_id: u32,
        atlas_sprite: Option<UiSpriteHandle>,
    ) -> &mut CooldownSlotEntry {
        if let Some(pos) = self
            .cooldown_slots
            .iter()
            .position(|s| s.slot_id == slot_id)
        {
            let slot = &mut self.cooldown_slots[pos];
            slot.active = true;
            if atlas_sprite.is_some() {
                slot.atlas_sprite = atlas_sprite;
            }
            return &mut self.cooldown_slots[pos];
        }
        self.cooldown_slots
            .push(CooldownSlotEntry::new(slot_id, atlas_sprite));
        self.cooldown_slots
            .last_mut()
            .expect("cooldown slot was just pushed")
    }

    #[must_use]
    pub fn cooldown_slots(&self) -> &[CooldownSlotEntry] {
        &self.cooldown_slots
    }

    pub fn pause_menu_spring_mut(&mut self) -> &mut HudSpring {
        &mut self.pause_menu_spring
    }

    #[must_use]
    pub const fn pause_menu_spring(&self) -> &HudSpring {
        &self.pause_menu_spring
    }

    pub fn register_spirv_shader(
        &mut self,
        name: impl Into<String>,
        fragment_spirv_bytes: &[u8],
    ) -> Result<UiShaderId, UiShaderError> {
        let _ = validate_spirv_bytes(fragment_spirv_bytes)?;
        let spirv = UiShaderSpirv::from_bytes(fragment_spirv_bytes)?;
        let desc = UiShaderDesc::new(name, spirv);
        self.shader_registry.register(desc)
    }

    #[must_use]
    pub const fn shader_registry(&self) -> &UiShaderRegistry {
        &self.shader_registry
    }

    pub fn step(&mut self, delta: HudTimeDelta) -> bool {
        let mut any_active = self.pause_menu_spring.step_delta(delta);

        for bar in &mut self.bars {
            if !bar.active {
                continue;
            }
            if bar.fill_spring.step_delta(delta) {
                bar.dirty.mark_paint();
                any_active = true;
            }
        }

        for entry in &mut self.floating_texts {
            if !entry.active {
                continue;
            }
            let dt = delta.dt_for(entry.clock);
            if dt > 0.0 {
                entry.elapsed_secs += dt;
                entry.transform.translation += entry.velocity * dt;
                let t = (entry.elapsed_secs / entry.lifetime_secs).clamp(0.0, 1.0);
                entry.transform.opacity = 1.0 - t;
                entry.dirty.mark_paint();
                if entry.elapsed_secs >= entry.lifetime_secs {
                    entry.active = false;
                } else {
                    any_active = true;
                }
            }
        }

        for slot in &mut self.cooldown_slots {
            if !slot.active || slot.remaining_secs <= 0.0 {
                continue;
            }
            let dt = delta.dt_for(slot.clock);
            if dt > 0.0 {
                slot.remaining_secs = (slot.remaining_secs - dt).max(0.0);
                slot.dirty.mark_paint();
                if slot.remaining_secs > 0.0 {
                    any_active = true;
                }
            }
        }

        any_active
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.bars.len() as u64);
        for bar in &self.bars {
            hasher.write_u64(bar.id);
            hasher.write_u64(u64::from(bar.active));
            hasher.write_u64(u64::from(canonical_f32_bits(bar.fill_spring.value)));
            hasher.write_u64(u64::from(canonical_f32_bits(bar.fill_spring.target)));
            hasher.write_u64(u64::from(canonical_f32_bits(bar.fill_spring.velocity)));
        }
        hasher.write_u64(self.floating_texts.len() as u64);
        hasher.write_u64(self.active_floating_text_count() as u64);
        for entry in &self.floating_texts {
            if !entry.active {
                continue;
            }
            hasher.write_u64(entry.id);
            hasher.write_bytes(entry.text.as_bytes());
            hasher.write_u64(u64::from(canonical_f32_bits(entry.elapsed_secs)));
            hasher.write_u64(u64::from(canonical_f32_bits(entry.transform.translation.x)));
            hasher.write_u64(u64::from(canonical_f32_bits(entry.transform.translation.y)));
        }
        hasher.write_u64(self.cooldown_slots.len() as u64);
        for slot in &self.cooldown_slots {
            hasher.write_u64(u64::from(slot.slot_id));
            hasher.write_u64(u64::from(slot.active));
            hasher.write_u64(u64::from(canonical_f32_bits(slot.duration_secs)));
            hasher.write_u64(u64::from(canonical_f32_bits(slot.remaining_secs)));
        }
        hasher.write_u64(u64::from(canonical_f32_bits(self.pause_menu_spring.value)));
        hasher.write_u64(u64::from(canonical_f32_bits(self.pause_menu_spring.target)));
        hasher.write_u64(u64::from(canonical_f32_bits(
            self.pause_menu_spring.velocity,
        )));
        hasher.write_u64(self.next_floating_id);
        hasher.finish()
    }

    pub(crate) fn encode_binary(&self, writer: &mut BinWriter) {
        writer.write_len(self.bars.len());
        for bar in &self.bars {
            writer.write_u64(bar.id);
            writer.write_bool(bar.active);
            encode_spring(writer, &bar.fill_spring);
            encode_nine_slice(writer, &bar.nine_slice);
            encode_transform(writer, &bar.transform);
            encode_dirty(writer, &bar.dirty);
        }

        writer.write_len(self.floating_texts.len());
        for entry in &self.floating_texts {
            writer.write_u64(entry.id);
            writer.write_bool(entry.active);
            writer.write_str(&entry.text);
            writer.write_vec2(entry.velocity);
            writer.write_f32(entry.elapsed_secs);
            writer.write_f32(entry.lifetime_secs);
            encode_clock(writer, entry.clock);
            encode_transform(writer, &entry.transform);
            encode_dirty(writer, &entry.dirty);
        }

        writer.write_len(self.cooldown_slots.len());
        for slot in &self.cooldown_slots {
            writer.write_u32(slot.slot_id);
            writer.write_bool(slot.active);
            writer.write_f32(slot.duration_secs);
            writer.write_f32(slot.remaining_secs);
            encode_clock(writer, slot.clock);
            encode_transform(writer, &slot.transform);
            encode_dirty(writer, &slot.dirty);
        }

        encode_spring(writer, &self.pause_menu_spring);
        writer.write_u64(self.next_floating_id);
    }

    pub(crate) fn decode_binary_staged(
        &self,
        reader: &mut BinReader<'_>,
    ) -> Result<HudFastPathDecoded, TimeMachineError> {
        let bar_count = reader.read_len(MAX_HUD_ENTRIES, "hud_bars")?;
        let mut bars = Vec::with_capacity(bar_count);
        for _ in 0..bar_count {
            bars.push(HudBarEntry {
                id: reader.read_u64()?,
                active: reader.read_bool()?,
                fill_spring: decode_spring(reader)?,
                nine_slice: decode_nine_slice(reader)?,
                atlas_sprite: None,
                shader_id: None,
                transform: decode_transform(reader)?,
                dirty: decode_dirty(reader)?,
            });
        }

        let floating_count = reader.read_len(MAX_HUD_ENTRIES, "hud_floating_texts")?;
        let mut floating_texts = Vec::with_capacity(floating_count);
        for _ in 0..floating_count {
            floating_texts.push(FloatingTextEntry {
                id: reader.read_u64()?,
                active: reader.read_bool()?,
                text: reader.read_string(MAX_FLOATING_TEXT_BYTES)?,
                velocity: reader.read_vec2()?,
                elapsed_secs: reader.read_f32()?,
                lifetime_secs: reader.read_f32()?,
                clock: decode_clock(reader)?,
                transform: decode_transform(reader)?,
                dirty: decode_dirty(reader)?,
            });
        }

        let cooldown_count = reader.read_len(MAX_HUD_ENTRIES, "hud_cooldown_slots")?;
        let mut cooldown_slots = Vec::with_capacity(cooldown_count);
        for _ in 0..cooldown_count {
            cooldown_slots.push(CooldownSlotEntry {
                slot_id: reader.read_u32()?,
                active: reader.read_bool()?,
                duration_secs: reader.read_f32()?,
                remaining_secs: reader.read_f32()?,
                atlas_sprite: None,
                shader_id: None,
                clock: decode_clock(reader)?,
                transform: decode_transform(reader)?,
                dirty: decode_dirty(reader)?,
            });
        }

        let pause_menu_spring = decode_spring(reader)?;
        let next_floating_id = reader.read_u64()?;
        Ok(HudFastPathDecoded {
            bars,
            floating_texts,
            cooldown_slots,
            pause_menu_spring,
            next_floating_id,
        })
    }

    pub(crate) fn apply_decoded_staged(&mut self, decoded: HudFastPathDecoded) {
        self.bars = decoded.bars;
        self.floating_texts = decoded.floating_texts;
        self.cooldown_slots = decoded.cooldown_slots;
        self.pause_menu_spring = decoded.pause_menu_spring;
        self.next_floating_id = decoded.next_floating_id;
    }
}

fn encode_clock(writer: &mut BinWriter, clock: HudAnimClockKind) {
    writer.write_u8(match clock {
        HudAnimClockKind::Scaled => 1,
        HudAnimClockKind::Unscaled => 2,
    });
}

fn decode_clock(reader: &mut BinReader<'_>) -> Result<HudAnimClockKind, TimeMachineError> {
    match reader.read_u8()? {
        1 => Ok(HudAnimClockKind::Scaled),
        2 => Ok(HudAnimClockKind::Unscaled),
        other => Err(reader.err(format!("invalid HudAnimClockKind tag: {other}"))),
    }
}

fn encode_spring(writer: &mut BinWriter, spring: &HudSpring) {
    writer.write_f32(spring.stiffness);
    writer.write_f32(spring.damping);
    writer.write_f32(spring.value);
    writer.write_f32(spring.target);
    writer.write_f32(spring.velocity);
    writer.write_f32(spring.rest_threshold);
    encode_clock(writer, spring.clock);
}

fn decode_spring(reader: &mut BinReader<'_>) -> Result<HudSpring, TimeMachineError> {
    Ok(HudSpring {
        stiffness: reader.read_f32()?,
        damping: reader.read_f32()?,
        value: reader.read_f32()?,
        target: reader.read_f32()?,
        velocity: reader.read_f32()?,
        rest_threshold: reader.read_f32()?,
        clock: decode_clock(reader)?,
    })
}

fn encode_transform(writer: &mut BinWriter, tf: &RenderTransform2D) {
    writer.write_vec2(tf.translation);
    writer.write_vec2(tf.scale);
    writer.write_f32(tf.rotation);
    writer.write_f32(tf.opacity);
    writer.write_vec2(tf.anchor);
}

fn decode_transform(reader: &mut BinReader<'_>) -> Result<RenderTransform2D, TimeMachineError> {
    Ok(RenderTransform2D {
        translation: reader.read_vec2()?,
        scale: reader.read_vec2()?,
        rotation: reader.read_f32()?,
        opacity: reader.read_f32()?,
        anchor: reader.read_vec2()?,
    })
}

fn encode_dirty(writer: &mut BinWriter, dirty: &HudDirtyState) {
    writer.write_bool(dirty.paint);
    writer.write_bool(dirty.layout);
    writer.write_bool(dirty.child);
    writer.write_bool(dirty.volatile);
}

fn decode_dirty(reader: &mut BinReader<'_>) -> Result<HudDirtyState, TimeMachineError> {
    Ok(HudDirtyState {
        paint: reader.read_bool()?,
        layout: reader.read_bool()?,
        child: reader.read_bool()?,
        volatile: reader.read_bool()?,
    })
}

fn encode_fill_mode(writer: &mut BinWriter, mode: NineSliceFillMode) {
    writer.write_u8(match mode {
        NineSliceFillMode::Stretch => 1,
        NineSliceFillMode::Tile => 2,
    });
}

fn decode_fill_mode(reader: &mut BinReader<'_>) -> Result<NineSliceFillMode, TimeMachineError> {
    match reader.read_u8()? {
        1 => Ok(NineSliceFillMode::Stretch),
        2 => Ok(NineSliceFillMode::Tile),
        other => Err(reader.err(format!("invalid NineSliceFillMode tag: {other}"))),
    }
}

fn encode_nine_slice(writer: &mut BinWriter, ns: &NineSlice) {
    writer.write_f32(ns.source_size[0]);
    writer.write_f32(ns.source_size[1]);
    writer.write_f32(ns.source_uv[0]);
    writer.write_f32(ns.source_uv[1]);
    writer.write_f32(ns.source_uv[2]);
    writer.write_f32(ns.source_uv[3]);
    writer.write_f32(ns.insets.left);
    writer.write_f32(ns.insets.top);
    writer.write_f32(ns.insets.right);
    writer.write_f32(ns.insets.bottom);
    encode_fill_mode(writer, ns.center_mode);
    encode_fill_mode(writer, ns.edge_x_mode);
    encode_fill_mode(writer, ns.edge_y_mode);
    writer.write_f32(ns.scale);
    writer.write_bool(ns.draw_center);
}

fn decode_nine_slice(reader: &mut BinReader<'_>) -> Result<NineSlice, TimeMachineError> {
    Ok(NineSlice {
        source_size: [reader.read_f32()?, reader.read_f32()?],
        source_uv: [
            reader.read_f32()?,
            reader.read_f32()?,
            reader.read_f32()?,
            reader.read_f32()?,
        ],
        insets: NineSliceInsets {
            left: reader.read_f32()?,
            top: reader.read_f32()?,
            right: reader.read_f32()?,
            bottom: reader.read_f32()?,
        },
        center_mode: decode_fill_mode(reader)?,
        edge_x_mode: decode_fill_mode(reader)?,
        edge_y_mode: decode_fill_mode(reader)?,
        scale: reader.read_f32()?,
        draw_center: reader.read_bool()?,
    })
}

fn canonical_f32_bits(v: f32) -> u32 {
    if v == 0.0 {
        0.0_f32.to_bits()
    } else if v.is_nan() {
        f32::NAN.to_bits()
    } else {
        v.to_bits()
    }
}

pub const FLOATING_HUD_LABEL_CAPACITY: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingHudSpawnDesc<'a> {
    pub tag: u32,
    pub value: f32,
    pub label: &'a str,
    pub origin: Vec2,
    pub velocity: Vec2,
    pub lifetime_secs: f32,
    pub clock: HudAnimClockKind,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingHudItem {
    pub id: u64,
    pub active: bool,
    pub tag: u32,
    pub value: f32,
    label_buf: [u8; FLOATING_HUD_LABEL_CAPACITY],
    label_len: u8,
    pub velocity: Vec2,
    pub elapsed_secs: f32,
    pub lifetime_secs: f32,
    pub clock: HudAnimClockKind,
    pub transform: RenderTransform2D,
    pub dirty: HudDirtyState,
}

impl FloatingHudItem {
    const fn inactive() -> Self {
        Self {
            id: 0,
            active: false,
            tag: 0,
            value: 0.0,
            label_buf: [0u8; FLOATING_HUD_LABEL_CAPACITY],
            label_len: 0,
            velocity: Vec2::ZERO,
            elapsed_secs: 0.0,
            lifetime_secs: 1.0,
            clock: HudAnimClockKind::Scaled,
            transform: RenderTransform2D::IDENTITY,
            dirty: HudDirtyState::volatile_clean(),
        }
    }

    #[must_use]
    pub fn label(&self) -> &str {
        let len = usize::from(self.label_len).min(FLOATING_HUD_LABEL_CAPACITY);
        core::str::from_utf8(&self.label_buf[..len]).unwrap_or("")
    }

    #[must_use]
    pub fn remaining_secs(&self) -> f32 {
        (self.lifetime_secs - self.elapsed_secs).max(0.0)
    }
}

#[derive(Debug, Clone)]
pub struct FloatingHudPoolSnapshot {
    slots: Vec<FloatingHudItem>,
    active_count: usize,
    next_id: u64,
}

impl FloatingHudPoolSnapshot {
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }
}

#[derive(Debug, Clone)]
pub struct FloatingHudPool {
    slots: Vec<FloatingHudItem>,
    active_count: usize,
    next_id: u64,
}

impl Default for FloatingHudPool {
    fn default() -> Self {
        Self::with_capacity(64)
    }
}

impl FloatingHudPool {
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            slots: vec![FloatingHudItem::inactive(); capacity],
            active_count: 0,
            next_id: 1,
        }
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        self.active_count >= self.slots.len()
    }

    pub fn spawn(&mut self, desc: FloatingHudSpawnDesc<'_>) -> Option<u64> {
        if self.slots.is_empty() {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let safe_lifetime = if desc.lifetime_secs.is_finite() && desc.lifetime_secs > 1e-4 {
            desc.lifetime_secs
        } else {
            0.5
        };
        let origin = sanitize_vec2(desc.origin);
        let velocity = sanitize_vec2(desc.velocity);
        let value = if desc.value.is_finite() {
            desc.value
        } else {
            0.0
        };

        let (slot_idx, was_inactive) =
            if let Some(idx) = self.slots.iter().position(|slot| !slot.active) {
                (idx, true)
            } else {
                let idx = self
                    .slots
                    .iter()
                    .enumerate()
                    .min_by(|(_, a), (_, b)| {
                        a.remaining_secs()
                            .total_cmp(&b.remaining_secs())
                            .then_with(|| a.id.cmp(&b.id))
                    })
                    .map(|(idx, _)| idx)?;
                (idx, false)
            };

        let slot = &mut self.slots[slot_idx];
        slot.id = id;
        slot.active = true;
        slot.tag = desc.tag;
        slot.value = value;
        slot.label_len = write_inline_label(&mut slot.label_buf, desc.label);
        slot.velocity = velocity;
        slot.elapsed_secs = 0.0;
        slot.lifetime_secs = safe_lifetime;
        slot.clock = desc.clock;
        slot.transform = RenderTransform2D::from_translation(origin);
        slot.dirty = HudDirtyState::volatile_clean();
        slot.dirty.mark_paint();

        if was_inactive {
            self.active_count += 1;
        }
        Some(id)
    }

    pub fn tick(&mut self, dt: f32) -> usize {
        if !dt.is_finite() || dt <= 0.0 {
            return self.active_count;
        }
        for slot in &mut self.slots {
            if !slot.active {
                continue;
            }
            slot.elapsed_secs += dt;
            slot.transform.translation += slot.velocity * dt;
            let progress = (slot.elapsed_secs / slot.lifetime_secs).clamp(0.0, 1.0);
            slot.transform.opacity = 1.0 - progress;
            slot.dirty.mark_paint();
            if slot.elapsed_secs >= slot.lifetime_secs {
                *slot = FloatingHudItem::inactive();
                self.active_count = self.active_count.saturating_sub(1);
            }
        }
        self.active_count
    }

    pub fn tick_delta(&mut self, delta: HudTimeDelta) -> usize {
        for slot in &mut self.slots {
            if !slot.active {
                continue;
            }
            let dt = delta.dt_for(slot.clock);
            if dt <= 0.0 {
                continue;
            }
            slot.elapsed_secs += dt;
            slot.transform.translation += slot.velocity * dt;
            let progress = (slot.elapsed_secs / slot.lifetime_secs).clamp(0.0, 1.0);
            slot.transform.opacity = 1.0 - progress;
            slot.dirty.mark_paint();
            if slot.elapsed_secs >= slot.lifetime_secs {
                *slot = FloatingHudItem::inactive();
                self.active_count = self.active_count.saturating_sub(1);
            }
        }
        self.active_count
    }

    pub fn active_items(&self) -> impl Iterator<Item = &FloatingHudItem> {
        self.slots.iter().filter(|slot| slot.active)
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<&FloatingHudItem> {
        self.slots.iter().find(|slot| slot.active && slot.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut FloatingHudItem> {
        self.slots
            .iter_mut()
            .find(|slot| slot.active && slot.id == id)
    }

    #[must_use]
    pub fn slot_index_of(&self, id: u64) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.active && slot.id == id)
    }

    pub fn despawn(&mut self, id: u64) -> bool {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.active && slot.id == id)
        {
            *slot = FloatingHudItem::inactive();
            self.active_count = self.active_count.saturating_sub(1);
            true
        } else {
            false
        }
    }

    pub fn active_items_sorted_by_id(&self, out: &mut Vec<FloatingHudItem>) {
        out.clear();
        out.reserve(self.active_count);
        for slot in self.active_items() {
            out.push(*slot);
        }
        out.sort_unstable_by_key(|item| item.id);
    }

    #[must_use]
    pub fn capture_pie_snapshot(&self) -> FloatingHudPoolSnapshot {
        FloatingHudPoolSnapshot {
            slots: self.slots.clone(),
            active_count: self.active_count,
            next_id: self.next_id,
        }
    }

    pub fn reset_for_pie(&mut self) {
        for slot in &mut self.slots {
            *slot = FloatingHudItem::inactive();
        }
        self.active_count = 0;
        self.next_id = 1;
    }

    pub fn restore_pie_snapshot(&mut self, snapshot: &FloatingHudPoolSnapshot) {
        self.slots.clone_from(&snapshot.slots);
        self.active_count = snapshot.active_count;
        self.next_id = snapshot.next_id;
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.slots.len() as u64);
        hasher.write_u64(self.active_count as u64);
        hasher.write_u64(self.next_id);
        for slot in self.active_items() {
            hasher.write_u64(slot.id);
            hasher.write_u64(u64::from(slot.tag));
            hasher.write_u64(u64::from(canonical_f32_bits(slot.value)));
            hasher.write_bytes(slot.label().as_bytes());
            hasher.write_u64(u64::from(canonical_f32_bits(slot.elapsed_secs)));
            hasher.write_u64(u64::from(canonical_f32_bits(slot.lifetime_secs)));
            hasher.write_u64(u64::from(canonical_f32_bits(slot.transform.translation.x)));
            hasher.write_u64(u64::from(canonical_f32_bits(slot.transform.translation.y)));
            hasher.write_u64(u64::from(canonical_f32_bits(slot.transform.opacity)));
        }
        hasher.finish()
    }
}

fn sanitize_vec2(v: Vec2) -> Vec2 {
    Vec2::new(
        if v.x.is_finite() { v.x } else { 0.0 },
        if v.y.is_finite() { v.y } else { 0.0 },
    )
}

fn write_inline_label(buf: &mut [u8; FLOATING_HUD_LABEL_CAPACITY], text: &str) -> u8 {
    let bytes = text.as_bytes();
    let mut len = bytes.len().min(FLOATING_HUD_LABEL_CAPACITY);
    while len > 0 && !text.is_char_boundary(len) {
        len -= 1;
    }
    buf[..len].copy_from_slice(&bytes[..len]);
    buf[len..].fill(0);
    len as u8
}
