//! High-frequency pooled HUD fast-path reusing `RenderTransform`, `Volatile` paint-only bypass,
//! `NineSlice`, atlas sprite handles, unscaled animation clocks, and pure Vulkan 1.3 SPIR-V
//! custom UI shader contracts (zero `wgpu`/`naga` dependency).

use unbound_engine_core::{DeterministicHasher, Vec2};
use unbound_ui::gpu::{
    NineSlice, NineSliceInsets, UiShaderDesc, UiShaderError, UiShaderId, UiShaderRegistry,
    UiShaderSpirv, UiSpriteHandle, validate_spirv_bytes,
};

/// Maximum spring integration substep (4 ms) ensuring semi-implicit Euler stability.
const MAX_SPRING_SUBSTEP: f64 = 0.004;

/// Pure visual 2D transform decoupled from Flexbox layout.
///
/// Mutating a [`RenderTransform2D`] only dirties the paint/transform channel and never triggers
/// layout recomputation across the UI tree.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderTransform2D {
    /// Visual translation offset in logical UI pixels.
    pub translation: Vec2,
    /// Visual X/Y scale factors (default `(1.0, 1.0)`).
    pub scale: Vec2,
    /// Visual rotation in radians around `anchor`.
    pub rotation: f32,
    /// Visual opacity multiplier clamped to `[0.0, 1.0]`.
    pub opacity: f32,
    /// Normalized anchor point inside the widget bounds (default `(0.5, 0.5)`).
    pub anchor: Vec2,
}

impl Default for RenderTransform2D {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl RenderTransform2D {
    /// Identity visual transform (no offset, unit scale, zero rotation, opaque, centered anchor).
    pub const IDENTITY: Self = Self {
        translation: Vec2::ZERO,
        scale: Vec2::ONE,
        rotation: 0.0,
        opacity: 1.0,
        anchor: Vec2::new(0.5, 0.5),
    };

    /// Creates a translation-only visual transform.
    #[must_use]
    pub const fn from_translation(translation: Vec2) -> Self {
        Self {
            translation,
            ..Self::IDENTITY
        }
    }

    /// Sets the visual translation offset.
    #[must_use]
    pub const fn with_translation(mut self, translation: Vec2) -> Self {
        self.translation = translation;
        self
    }

    /// Sets the visual scale factors.
    #[must_use]
    pub const fn with_scale(mut self, scale: Vec2) -> Self {
        self.scale = scale;
        self
    }

    /// Sets the visual rotation in radians.
    #[must_use]
    pub const fn with_rotation(mut self, rotation: f32) -> Self {
        self.rotation = rotation;
        self
    }

    /// Sets the visual opacity, clamped to `[0.0, 1.0]`.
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

/// Three-level HUD dirty state with a `Volatile` paint-only fast-path bypass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct HudDirtyState {
    /// Paint or visual transform changed (cheap GPU instance update, no relayout).
    pub paint: bool,
    /// Intrinsic layout geometry changed.
    pub layout: bool,
    /// A descendant node is dirty.
    pub child: bool,
    /// Marks a high-frequency widget whose visual updates bypass layout propagation.
    pub volatile: bool,
}

impl HudDirtyState {
    /// Creates a clean non-volatile dirty state.
    #[must_use]
    pub const fn clean() -> Self {
        Self {
            paint: false,
            layout: false,
            child: false,
            volatile: false,
        }
    }

    /// Creates a `Volatile` HUD state that routes high-frequency mutations strictly to `paint`.
    #[must_use]
    pub const fn volatile_clean() -> Self {
        Self {
            paint: false,
            layout: false,
            child: false,
            volatile: true,
        }
    }

    /// Marks a visual/transform mutation; never touches `layout` or ancestor invalidation.
    pub fn mark_paint(&mut self) {
        self.paint = true;
    }

    /// Marks a layout mutation unless `volatile` bypass is active.
    pub fn mark_layout(&mut self) {
        self.paint = true;
        if !self.volatile {
            self.layout = true;
        }
    }

    /// Clears all dirty flags after frame extraction.
    pub fn clear(&mut self) {
        self.paint = false;
        self.layout = false;
        self.child = false;
    }

    /// Returns `true` if a full layout pass is required.
    #[must_use]
    pub const fn needs_layout(&self) -> bool {
        self.layout && !self.volatile
    }
}

/// Selects whether a UI animation follows scaled game time or unscaled real/headless time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum HudAnimClockKind {
    /// Follows `scaled_dt` (freezes when gameplay is paused with `time_scale = 0.0`).
    Scaled,
    /// Follows `unscaled_dt` (continues smoothly during pause menus and slow motion).
    #[default]
    Unscaled,
}

/// Dual-clock per-frame delta passed to UI animations and HUD pools.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HudTimeDelta {
    /// Time delta scaled by simulation `time_scale` (`0.0` while paused).
    pub scaled_dt: f32,
    /// Unscaled frame delta (continues advancing while simulation is paused).
    pub unscaled_dt: f32,
}

impl HudTimeDelta {
    /// Constructs a sanitized dual-clock delta (non-finite or negative values clamp to `0.0`).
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

    /// Derives a dual-clock delta from `unscaled_dt` and simulation `time_scale`.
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

    /// Constructs a paused simulation delta (`scaled_dt = 0.0`, `unscaled_dt` active).
    #[must_use]
    pub fn paused(unscaled_dt: f32) -> Self {
        Self::new(0.0, unscaled_dt)
    }

    /// Returns the effective `dt` for the given [`HudAnimClockKind`].
    #[must_use]
    pub const fn dt_for(self, clock: HudAnimClockKind) -> f32 {
        match clock {
            HudAnimClockKind::Scaled => self.scaled_dt,
            HudAnimClockKind::Unscaled => self.unscaled_dt,
        }
    }
}

/// Deterministic 1D damped spring for smooth HUD bars, pause menus, and overlay transitions.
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
    /// Creates a snappy UI spring initialized at `initial`.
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

    /// Updates the spring target value.
    pub fn set_target(&mut self, target: f32) {
        if target.is_finite() {
            self.target = target;
        }
    }

    /// Immediately snaps the spring to `value` with zero velocity.
    pub fn snap_to(&mut self, value: f32) {
        let clean = if value.is_finite() { value } else { 0.0 };
        self.value = clean;
        self.target = clean;
        self.velocity = 0.0;
    }

    /// Returns `true` when the spring has converged within `rest_threshold`.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        (self.target - self.value).abs() <= self.rest_threshold
            && self.velocity.abs() <= self.rest_threshold
    }

    /// Advances the spring using the channel selected by `self.clock`.
    ///
    /// Returns `true` while actively moving, `false` once settled or frozen (`dt <= 0.0`).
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

/// High-frequency pooled progress/resource bar (e.g., health, shield, stamina).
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
    /// Creates a `Volatile` pooled HUD bar backed by a `NineSlice` frame.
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

    /// Sets the target normalized ratio in `[0.0, 1.0]` and marks paint-only dirty.
    pub fn set_ratio(&mut self, ratio: f32) {
        let clamped = if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.fill_spring.set_target(clamped);
        self.dirty.mark_paint();
    }

    /// Updates visual transform without triggering layout invalidation.
    pub fn set_transform(&mut self, transform: RenderTransform2D) {
        self.transform = transform;
        self.dirty.mark_paint();
    }
}

/// High-frequency pooled floating number/label popup (e.g., damage, healing, status).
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

/// High-frequency pooled generic cooldown icon slot (zero gameplay-coupled naming).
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
    /// Creates a `Volatile` generic cooldown slot.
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

    /// Triggers a cooldown countdown of `duration_secs`.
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

    /// Returns normalized remaining cooldown fraction in `[0.0, 1.0]` (`0.0` means ready).
    #[must_use]
    pub fn remaining_fraction(&self) -> f32 {
        if self.duration_secs <= 0.0 || self.remaining_secs <= 0.0 {
            0.0
        } else {
            (self.remaining_secs / self.duration_secs).clamp(0.0, 1.0)
        }
    }

    /// Returns `true` when the cooldown slot is ready (`remaining_secs <= 0.0`).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.remaining_secs <= 0.0
    }
}

/// Captured PIE snapshot of [`HudFastPath`] transient state (bars, floating text pool,
/// cooldown slots, pause-menu spring, and floating ID allocator).
///
/// Static registered SPIR-V shaders in `shader_registry` are shared engine resources and remain
/// intact across PIE enter/exit cycles.
#[derive(Debug, Clone)]
pub struct HudFastPathSnapshot {
    bars: Vec<HudBarEntry>,
    floating_texts: Vec<FloatingTextEntry>,
    cooldown_slots: Vec<CooldownSlotEntry>,
    pause_menu_spring: HudSpring,
    next_floating_id: u64,
}

impl HudFastPathSnapshot {
    /// Returns the floating text pool slot capacity captured in this snapshot.
    #[must_use]
    pub fn floating_capacity(&self) -> usize {
        self.floating_texts.len()
    }

    /// Returns the number of active floating text entries captured in this snapshot.
    #[must_use]
    pub fn active_floating_text_count(&self) -> usize {
        self.floating_texts.iter().filter(|e| e.active).count()
    }
}

/// High-frequency HUD fast-path pool manager and SPIR-V custom UI shader registry.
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
    /// Creates a [`HudFastPath`] with pre-allocated floating text pool slots.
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

    /// Registers or updates a pooled `Volatile` HUD bar.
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

    /// Returns a read-only slice of pooled HUD bars.
    #[must_use]
    pub fn bars(&self) -> &[HudBarEntry] {
        &self.bars
    }

    /// Returns a mutable reference to a HUD bar by `id`.
    pub fn bar_mut(&mut self, id: u64) -> Option<&mut HudBarEntry> {
        self.bars.iter_mut().find(|b| b.id == id)
    }

    /// Spawns a floating text entry by recycling an inactive pool slot (or oldest slot if full).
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

    /// Returns the total pre-allocated floating text pool capacity.
    #[must_use]
    pub fn floating_capacity(&self) -> usize {
        self.floating_texts.len()
    }

    /// Returns the count of currently active pooled floating text entries.
    #[must_use]
    pub fn active_floating_text_count(&self) -> usize {
        self.floating_texts.iter().filter(|e| e.active).count()
    }

    /// Returns all floating text pool slots (inspect `entry.active`).
    #[must_use]
    pub fn floating_texts(&self) -> &[FloatingTextEntry] {
        &self.floating_texts
    }

    /// Resets all floating text pool slots to inactive while preserving pool capacity.
    pub fn clear_floating_texts(&mut self) {
        for entry in &mut self.floating_texts {
            *entry = FloatingTextEntry::reset_inactive();
        }
        self.next_floating_id = 1;
    }

    /// Captures a deterministic PIE snapshot of transient HUD state.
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

    /// Zeroes all transient HUD state (bars, floating text pool, cooldown slots, and pause-menu
    /// spring) while preserving pre-allocated pool capacity and registered SPIR-V shaders.
    pub fn reset_pie_state(&mut self) {
        self.bars.clear();
        self.clear_floating_texts();
        self.cooldown_slots.clear();
        self.pause_menu_spring.snap_to(0.0);
    }

    /// Restores transient HUD state from a pre-PIE [`HudFastPathSnapshot`].
    pub fn restore_pie_snapshot(&mut self, snapshot: &HudFastPathSnapshot) {
        self.bars.clone_from(&snapshot.bars);
        self.floating_texts.clone_from(&snapshot.floating_texts);
        self.cooldown_slots.clone_from(&snapshot.cooldown_slots);
        self.pause_menu_spring = snapshot.pause_menu_spring;
        self.next_floating_id = snapshot.next_floating_id;
    }

    /// Registers or updates a generic cooldown slot.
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

    /// Returns a read-only slice of generic cooldown slots.
    #[must_use]
    pub fn cooldown_slots(&self) -> &[CooldownSlotEntry] {
        &self.cooldown_slots
    }

    /// Returns a mutable reference to the unscaled pause-menu transition spring (`[0.0, 1.0]`).
    pub fn pause_menu_spring_mut(&mut self) -> &mut HudSpring {
        &mut self.pause_menu_spring
    }

    /// Returns the current unscaled pause-menu transition spring state.
    #[must_use]
    pub const fn pause_menu_spring(&self) -> &HudSpring {
        &self.pause_menu_spring
    }

    /// Registers a pure Vulkan 1.3 SPIR-V custom UI shader after header/alignment validation.
    ///
    /// # Errors
    /// Returns [`UiShaderError`] if the SPIR-V bytes or descriptor layout are invalid.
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

    /// Provides read-only access to the Vulkan 1.3 SPIR-V [`UiShaderRegistry`].
    #[must_use]
    pub const fn shader_registry(&self) -> &UiShaderRegistry {
        &self.shader_registry
    }

    /// Advances all pooled HUD widgets and the unscaled pause-menu spring using dual-clock delta.
    ///
    /// Returns `true` if any animation or active HUD element is still in motion.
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
            } else {
                // Still active (frozen while paused under Scaled clock), does not count as moving.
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

    /// Computes a deterministic 64-bit hash over HUD state for headless regression and PIE checks.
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

/// Inline UTF-8 byte capacity for a zero-allocation [`FloatingHudItem`] label.
pub const FLOATING_HUD_LABEL_CAPACITY: usize = 32;

/// Descriptor passed to [`FloatingHudPool::spawn`] without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingHudSpawnDesc<'a> {
    /// Generic caller-defined style or category tag.
    pub tag: u32,
    /// Generic numeric payload (e.g., readout or signed delta).
    pub value: f32,
    /// Short UTF-8 label copied inline into a fixed buffer (truncated at UTF-8 boundary).
    pub label: &'a str,
    /// Initial logical UI position.
    pub origin: Vec2,
    /// Linear drift velocity in logical UI units per second.
    pub velocity: Vec2,
    /// Total lifetime in seconds before automatic slot reclamation.
    pub lifetime_secs: f32,
    /// Animation clock channel (`Scaled` or `Unscaled`).
    pub clock: HudAnimClockKind,
}

/// Pre-allocated zero-allocation floating HUD widget slot stored inside [`FloatingHudPool`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatingHudItem {
    /// Monotonically increasing deterministic identifier assigned at spawn time.
    pub id: u64,
    /// Whether this pool slot is currently active.
    pub active: bool,
    /// Generic caller-defined style or category tag.
    pub tag: u32,
    /// Generic numeric payload.
    pub value: f32,
    label_buf: [u8; FLOATING_HUD_LABEL_CAPACITY],
    label_len: u8,
    /// Linear drift velocity in logical UI units per second.
    pub velocity: Vec2,
    /// Elapsed age in seconds.
    pub elapsed_secs: f32,
    /// Total lifetime in seconds.
    pub lifetime_secs: f32,
    /// Animation clock channel (`Scaled` or `Unscaled`).
    pub clock: HudAnimClockKind,
    /// Pure visual transform (decoupled from layout).
    pub transform: RenderTransform2D,
    /// Volatile paint-only dirty state.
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

    /// Returns the inline UTF-8 label slice without allocating.
    #[must_use]
    pub fn label(&self) -> &str {
        let len = usize::from(self.label_len).min(FLOATING_HUD_LABEL_CAPACITY);
        core::str::from_utf8(&self.label_buf[..len]).unwrap_or("")
    }

    /// Returns the remaining lifetime in seconds, clamped to `>= 0.0`.
    #[must_use]
    pub fn remaining_secs(&self) -> f32 {
        (self.lifetime_secs - self.elapsed_secs).max(0.0)
    }
}

/// Captured PIE snapshot of [`FloatingHudPool`] enabling deterministic zero-leak rollback.
#[derive(Debug, Clone)]
pub struct FloatingHudPoolSnapshot {
    slots: Vec<FloatingHudItem>,
    active_count: usize,
    next_id: u64,
}

impl FloatingHudPoolSnapshot {
    /// Returns the fixed pool capacity captured in this snapshot.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Returns the active item count captured in this snapshot.
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }
}

/// Fixed-capacity, steady-state zero-allocation object pool for high-frequency floating HUD items.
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
    /// Allocates a fixed-capacity pool upfront; steady-state operations never allocate.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            slots: vec![FloatingHudItem::inactive(); capacity],
            active_count: 0,
            next_id: 1,
        }
    }

    /// Returns the fixed pre-allocated slot capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Returns the number of currently active items.
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Returns `true` when no pool slots are active.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    /// Returns `true` when all pre-allocated slots are active.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.active_count >= self.slots.len()
    }

    /// Spawns a floating HUD item into a pre-allocated slot with zero heap allocation.
    ///
    /// When the pool is full, deterministically recycles the active slot with the smallest
    /// remaining lifetime (breaking ties by oldest `id`). Returns `None` if capacity is zero.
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

    /// Advances all active items by `dt` seconds and reclaims expired slots in place.
    ///
    /// Returns the number of remaining active items.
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

    /// Advances active items using dual-clock [`HudTimeDelta`] and reclaims expired slots.
    ///
    /// Returns the number of remaining active items.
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

    /// Iterates over all currently active items in deterministic slot order with zero allocation.
    pub fn active_items(&self) -> impl Iterator<Item = &FloatingHudItem> {
        self.slots.iter().filter(|slot| slot.active)
    }

    /// 按确定性标识 `id` 查找活跃浮标项。
    #[must_use]
    pub fn get(&self, id: u64) -> Option<&FloatingHudItem> {
        self.slots.iter().find(|slot| slot.active && slot.id == id)
    }

    /// 按确定性标识 `id` 获取活跃浮标项的可变引用。
    pub fn get_mut(&mut self, id: u64) -> Option<&mut FloatingHudItem> {
        self.slots
            .iter_mut()
            .find(|slot| slot.active && slot.id == id)
    }

    /// 返回指定活跃 `id` 所占用的槽位索引，便于验证零残留槽位复用。
    #[must_use]
    pub fn slot_index_of(&self, id: u64) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.active && slot.id == id)
    }

    /// 主动回收指定 `id` 的活跃浮标项并彻底清零槽位状态，返回是否命中回收。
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

    /// 将当前全部活跃浮标项按稳定 `id` 升序收集至复用缓冲区 `out`。
    pub fn active_items_sorted_by_id(&self, out: &mut Vec<FloatingHudItem>) {
        out.clear();
        out.reserve(self.active_count);
        for slot in self.active_items() {
            out.push(*slot);
        }
        out.sort_by_key(|item| item.id);
    }

    /// Captures a deterministic PIE snapshot of all slots and counters.
    #[must_use]
    pub fn capture_pie_snapshot(&self) -> FloatingHudPoolSnapshot {
        FloatingHudPoolSnapshot {
            slots: self.slots.clone(),
            active_count: self.active_count,
            next_id: self.next_id,
        }
    }

    /// Zeroes all slots and counters for PIE teardown while preserving pre-allocated capacity.
    pub fn reset_for_pie(&mut self) {
        for slot in &mut self.slots {
            *slot = FloatingHudItem::inactive();
        }
        self.active_count = 0;
        self.next_id = 1;
    }

    /// Restores the floating HUD pool from a pre-PIE [`FloatingHudPoolSnapshot`].
    pub fn restore_pie_snapshot(&mut self, snapshot: &FloatingHudPoolSnapshot) {
        self.slots.clone_from(&snapshot.slots);
        self.active_count = snapshot.active_count;
        self.next_id = snapshot.next_id;
    }

    /// Computes a deterministic 64-bit hash over pool state for headless regression checks.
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
