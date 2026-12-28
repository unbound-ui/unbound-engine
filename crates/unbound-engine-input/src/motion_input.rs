use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, Vec2};

use crate::types::{ActionId, ActionSnapshot, ActionValue, canonical_f32};

pub const DEFAULT_MOTION_HISTORY_CAPACITY: usize = 64;

pub const DEFAULT_ANALOG_DIRECTION_THRESHOLD: f32 = 0.35;

const TAN_22_5_DEG: f32 = 0.414_213_57;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocdMode {
    #[default]
    Neutral,
    UpPriority,
    LastInputWins,
}

impl SocdMode {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Neutral => 0,
            Self::UpPriority => 1,
            Self::LastInputWins => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum NumpadDirection {
    DownBack = 1,
    Down = 2,
    DownForward = 3,
    Back = 4,
    #[default]
    Neutral = 5,
    Forward = 6,
    UpBack = 7,
    Up = 8,
    UpForward = 9,
}

impl NumpadDirection {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::DownBack),
            2 => Some(Self::Down),
            3 => Some(Self::DownForward),
            4 => Some(Self::Back),
            5 => Some(Self::Neutral),
            6 => Some(Self::Forward),
            7 => Some(Self::UpBack),
            8 => Some(Self::Up),
            9 => Some(Self::UpForward),
            _ => None,
        }
    }

    #[must_use]
    pub const fn from_axes(x: i8, y: i8) -> Self {
        match (x.signum(), y.signum()) {
            (-1, -1) => Self::DownBack,
            (0, -1) => Self::Down,
            (1, -1) => Self::DownForward,
            (-1, 0) => Self::Back,
            (0, 0) => Self::Neutral,
            (1, 0) => Self::Forward,
            (-1, 1) => Self::UpBack,
            (0, 1) => Self::Up,
            (1, 1) => Self::UpForward,
            _ => Self::Neutral,
        }
    }

    #[must_use]
    pub const fn to_axes(self) -> (i8, i8) {
        match self {
            Self::DownBack => (-1, -1),
            Self::Down => (0, -1),
            Self::DownForward => (1, -1),
            Self::Back => (-1, 0),
            Self::Neutral => (0, 0),
            Self::Forward => (1, 0),
            Self::UpBack => (-1, 1),
            Self::Up => (0, 1),
            Self::UpForward => (1, 1),
        }
    }

    #[must_use]
    pub const fn mirror_horizontal(self) -> Self {
        match self {
            Self::DownBack => Self::DownForward,
            Self::DownForward => Self::DownBack,
            Self::Back => Self::Forward,
            Self::Forward => Self::Back,
            Self::UpBack => Self::UpForward,
            Self::UpForward => Self::UpBack,
            Self::Down | Self::Neutral | Self::Up => self,
        }
    }

    #[must_use]
    pub const fn canonical_for_facing(self, facing_right: bool) -> Self {
        if facing_right {
            self
        } else {
            self.mirror_horizontal()
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FourWayInput {
    pub up: bool,
    pub down: bool,
    pub left: bool,
    pub right: bool,
}

impl FourWayInput {
    #[must_use]
    pub const fn neutral() -> Self {
        Self {
            up: false,
            down: false,
            left: false,
            right: false,
        }
    }

    #[must_use]
    pub const fn new(up: bool, down: bool, left: bool, right: bool) -> Self {
        Self {
            up,
            down,
            left,
            right,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SocdCleaner {
    mode: SocdMode,
    analog_threshold: f32,
    left_pressed_tick: Option<u64>,
    right_pressed_tick: Option<u64>,
    up_pressed_tick: Option<u64>,
    down_pressed_tick: Option<u64>,
    last_direction: NumpadDirection,
}

impl Default for SocdCleaner {
    fn default() -> Self {
        Self::new(SocdMode::Neutral)
    }
}

impl SocdCleaner {
    #[must_use]
    pub fn new(mode: SocdMode) -> Self {
        Self {
            mode,
            analog_threshold: DEFAULT_ANALOG_DIRECTION_THRESHOLD,
            left_pressed_tick: None,
            right_pressed_tick: None,
            up_pressed_tick: None,
            down_pressed_tick: None,
            last_direction: NumpadDirection::Neutral,
        }
    }

    #[must_use]
    pub fn with_analog_threshold(mut self, threshold: f32) -> Self {
        self.set_analog_threshold(threshold);
        self
    }

    #[must_use]
    pub const fn mode(&self) -> SocdMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: SocdMode) {
        self.mode = mode;
    }

    #[must_use]
    pub const fn analog_threshold(&self) -> f32 {
        self.analog_threshold
    }

    pub fn set_analog_threshold(&mut self, threshold: f32) {
        let sanitized = if threshold.is_finite() {
            canonical_f32(threshold.clamp(0.05, 0.95))
        } else {
            DEFAULT_ANALOG_DIRECTION_THRESHOLD
        };
        self.analog_threshold = sanitized;
    }

    #[must_use]
    pub const fn last_direction(&self) -> NumpadDirection {
        self.last_direction
    }

    #[must_use]
    pub fn quantize_analog_raw(stick: Vec2, threshold: f32) -> FourWayInput {
        if !stick.x.is_finite() || !stick.y.is_finite() {
            return FourWayInput::neutral();
        }
        let sanitized_threshold = if threshold.is_finite() {
            threshold.clamp(0.05, 0.95)
        } else {
            DEFAULT_ANALOG_DIRECTION_THRESHOLD
        };
        let x = canonical_f32(stick.x);
        let y = canonical_f32(stick.y);
        let mag_sq = x * x + y * y;
        if !mag_sq.is_finite() || mag_sq < sanitized_threshold * sanitized_threshold {
            return FourWayInput::neutral();
        }
        let abs_x = x.abs();
        let abs_y = y.abs();
        let right = x > 0.0 && abs_x > abs_y * TAN_22_5_DEG;
        let left = x < 0.0 && abs_x > abs_y * TAN_22_5_DEG;
        let up = y > 0.0 && abs_y > abs_x * TAN_22_5_DEG;
        let down = y < 0.0 && abs_y > abs_x * TAN_22_5_DEG;
        FourWayInput {
            up,
            down,
            left,
            right,
        }
    }

    pub fn clean_discrete(
        &mut self,
        input: FourWayInput,
        tick: u64,
        facing_right: bool,
    ) -> NumpadDirection {
        update_press_tick(&mut self.left_pressed_tick, input.left, tick);
        update_press_tick(&mut self.right_pressed_tick, input.right, tick);
        update_press_tick(&mut self.up_pressed_tick, input.up, tick);
        update_press_tick(&mut self.down_pressed_tick, input.down, tick);

        let x = match (input.left, input.right) {
            (false, false) => 0,
            (true, false) => -1,
            (false, true) => 1,
            (true, true) => match self.mode {
                SocdMode::Neutral | SocdMode::UpPriority => 0,
                SocdMode::LastInputWins => {
                    resolve_last_input_wins(self.left_pressed_tick, self.right_pressed_tick)
                }
            },
        };

        let y = match (input.down, input.up) {
            (false, false) => 0,
            (true, false) => -1,
            (false, true) => 1,
            (true, true) => match self.mode {
                SocdMode::Neutral => 0,
                SocdMode::UpPriority => 1,
                SocdMode::LastInputWins => {
                    resolve_last_input_wins(self.down_pressed_tick, self.up_pressed_tick)
                }
            },
        };

        let canonical = NumpadDirection::from_axes(x, y).canonical_for_facing(facing_right);
        self.last_direction = canonical;
        canonical
    }

    pub fn clean_discrete_code(
        &mut self,
        input: FourWayInput,
        tick: u64,
        facing_right: bool,
    ) -> u8 {
        self.clean_discrete(input, tick, facing_right).as_u8()
    }

    pub fn clean_analog(&mut self, stick: Vec2, tick: u64, facing_right: bool) -> NumpadDirection {
        let discrete = Self::quantize_analog_raw(stick, self.analog_threshold);
        self.clean_discrete(discrete, tick, facing_right)
    }

    pub fn clean_analog_code(&mut self, stick: Vec2, tick: u64, facing_right: bool) -> u8 {
        self.clean_analog(stick, tick, facing_right).as_u8()
    }

    pub fn reset_for_pie(&mut self) {
        self.left_pressed_tick = None;
        self.right_pressed_tick = None;
        self.up_pressed_tick = None;
        self.down_pressed_tick = None;
        self.last_direction = NumpadDirection::Neutral;
    }

    #[must_use]
    pub const fn is_pristine(&self) -> bool {
        self.left_pressed_tick.is_none()
            && self.right_pressed_tick.is_none()
            && self.up_pressed_tick.is_none()
            && self.down_pressed_tick.is_none()
            && matches!(self.last_direction, NumpadDirection::Neutral)
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.mode.to_u8(), self.last_direction.as_u8()]);
        hasher.write_f32(canonical_f32(self.analog_threshold));
        write_opt_u64_det(&mut hasher, self.left_pressed_tick);
        write_opt_u64_det(&mut hasher, self.right_pressed_tick);
        write_opt_u64_det(&mut hasher, self.up_pressed_tick);
        write_opt_u64_det(&mut hasher, self.down_pressed_tick);
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.mode.to_u8(), self.last_direction.as_u8()]);
        hasher.write_f32(canonical_f32(self.analog_threshold));
        write_opt_u64_b3(hasher, self.left_pressed_tick);
        write_opt_u64_b3(hasher, self.right_pressed_tick);
        write_opt_u64_b3(hasher, self.up_pressed_tick);
        write_opt_u64_b3(hasher, self.down_pressed_tick);
    }
}

fn update_press_tick(slot: &mut Option<u64>, pressed: bool, tick: u64) {
    if pressed {
        if slot.is_none() {
            *slot = Some(tick);
        }
    } else {
        *slot = None;
    }
}

const fn resolve_last_input_wins(neg_tick: Option<u64>, pos_tick: Option<u64>) -> i8 {
    match (neg_tick, pos_tick) {
        (Some(neg), Some(pos)) => {
            if pos > neg {
                1
            } else if neg > pos {
                -1
            } else {
                0
            }
        }
        (Some(_), None) => -1,
        (None, Some(_)) => 1,
        (None, None) => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MotionId(pub u32);

impl MotionId {
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(name.as_bytes());
        let h = hasher.finish();
        Self(((h >> 32) ^ h) as u32)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MotionTriggerKind {
    #[default]
    PressOnly,
    ReleaseOnly,
    PressOrRelease,
}

impl MotionTriggerKind {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::PressOnly => 0,
            Self::ReleaseOnly => 1,
            Self::PressOrRelease => 2,
        }
    }

    #[must_use]
    const fn allows_press(self) -> bool {
        matches!(self, Self::PressOnly | Self::PressOrRelease)
    }

    #[must_use]
    const fn allows_release(self) -> bool {
        matches!(self, Self::ReleaseOnly | Self::PressOrRelease)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MotionStep {
    Direction(NumpadDirection),
    Charge {
        directions: Vec<NumpadDirection>,
        min_hold_ticks: u64,
    },
}

impl MotionStep {
    #[must_use]
    pub const fn direction(direction: NumpadDirection) -> Self {
        Self::Direction(direction)
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match NumpadDirection::from_u8(code) {
            Some(dir) => Some(Self::Direction(dir)),
            None => None,
        }
    }

    #[must_use]
    pub fn charge(direction: NumpadDirection, min_hold_ticks: u64) -> Self {
        Self::Charge {
            directions: vec![direction],
            min_hold_ticks,
        }
    }

    #[must_use]
    pub fn charge_any(mut directions: Vec<NumpadDirection>, min_hold_ticks: u64) -> Self {
        directions.sort_unstable();
        directions.dedup();
        Self::Charge {
            directions,
            min_hold_ticks,
        }
    }

    #[must_use]
    pub fn matches_direction(&self, direction: NumpadDirection) -> bool {
        match self {
            Self::Direction(expected) => *expected == direction,
            Self::Charge { directions, .. } => directions.contains(&direction),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotionDefinition {
    pub id: MotionId,
    pub steps: Vec<MotionStep>,
    pub trigger_action: ActionId,
    pub trigger_kind: MotionTriggerKind,
    pub priority: i32,
    pub window_ticks: u64,
    pub max_gap_ticks: u64,
    pub allow_intermediate_directions: bool,
    pub consume_history_on_match: bool,
}

impl MotionDefinition {
    #[must_use]
    pub fn new(
        id: MotionId,
        steps: Vec<MotionStep>,
        trigger_action: ActionId,
        priority: i32,
        window_ticks: u64,
    ) -> Self {
        Self {
            id,
            steps,
            trigger_action,
            trigger_kind: MotionTriggerKind::PressOnly,
            priority,
            window_ticks,
            max_gap_ticks: window_ticks,
            allow_intermediate_directions: true,
            consume_history_on_match: false,
        }
    }

    #[must_use]
    pub fn quarter_circle_forward(
        id: MotionId,
        trigger_action: ActionId,
        priority: i32,
        window_ticks: u64,
    ) -> Self {
        Self::new(
            id,
            vec![
                MotionStep::Direction(NumpadDirection::Down),
                MotionStep::Direction(NumpadDirection::DownForward),
                MotionStep::Direction(NumpadDirection::Forward),
            ],
            trigger_action,
            priority,
            window_ticks,
        )
    }

    #[must_use]
    pub fn quarter_circle_back(
        id: MotionId,
        trigger_action: ActionId,
        priority: i32,
        window_ticks: u64,
    ) -> Self {
        Self::new(
            id,
            vec![
                MotionStep::Direction(NumpadDirection::Down),
                MotionStep::Direction(NumpadDirection::DownBack),
                MotionStep::Direction(NumpadDirection::Back),
            ],
            trigger_action,
            priority,
            window_ticks,
        )
    }

    #[must_use]
    pub fn dragon_punch(
        id: MotionId,
        trigger_action: ActionId,
        priority: i32,
        window_ticks: u64,
    ) -> Self {
        Self::new(
            id,
            vec![
                MotionStep::Direction(NumpadDirection::Forward),
                MotionStep::Direction(NumpadDirection::Down),
                MotionStep::Direction(NumpadDirection::DownForward),
            ],
            trigger_action,
            priority,
            window_ticks,
        )
    }

    #[must_use]
    pub fn half_circle_forward(
        id: MotionId,
        trigger_action: ActionId,
        priority: i32,
        window_ticks: u64,
    ) -> Self {
        Self::new(
            id,
            vec![
                MotionStep::Direction(NumpadDirection::Back),
                MotionStep::Direction(NumpadDirection::DownBack),
                MotionStep::Direction(NumpadDirection::Down),
                MotionStep::Direction(NumpadDirection::DownForward),
                MotionStep::Direction(NumpadDirection::Forward),
            ],
            trigger_action,
            priority,
            window_ticks,
        )
    }

    #[must_use]
    pub fn half_circle_back(
        id: MotionId,
        trigger_action: ActionId,
        priority: i32,
        window_ticks: u64,
    ) -> Self {
        Self::new(
            id,
            vec![
                MotionStep::Direction(NumpadDirection::Forward),
                MotionStep::Direction(NumpadDirection::DownForward),
                MotionStep::Direction(NumpadDirection::Down),
                MotionStep::Direction(NumpadDirection::DownBack),
                MotionStep::Direction(NumpadDirection::Back),
            ],
            trigger_action,
            priority,
            window_ticks,
        )
    }

    #[must_use]
    pub fn charge_back_forward(
        id: MotionId,
        trigger_action: ActionId,
        priority: i32,
        min_charge_ticks: u64,
        window_ticks: u64,
    ) -> Self {
        Self::new(
            id,
            vec![
                MotionStep::charge_any(
                    vec![
                        NumpadDirection::DownBack,
                        NumpadDirection::Back,
                        NumpadDirection::UpBack,
                    ],
                    min_charge_ticks,
                ),
                MotionStep::Direction(NumpadDirection::Forward),
            ],
            trigger_action,
            priority,
            window_ticks,
        )
    }

    #[must_use]
    pub fn charge_down_up(
        id: MotionId,
        trigger_action: ActionId,
        priority: i32,
        min_charge_ticks: u64,
        window_ticks: u64,
    ) -> Self {
        Self::new(
            id,
            vec![
                MotionStep::charge_any(
                    vec![
                        NumpadDirection::DownBack,
                        NumpadDirection::Down,
                        NumpadDirection::DownForward,
                    ],
                    min_charge_ticks,
                ),
                MotionStep::Direction(NumpadDirection::Up),
            ],
            trigger_action,
            priority,
            window_ticks,
        )
    }

    #[must_use]
    pub const fn with_trigger_kind(mut self, trigger_kind: MotionTriggerKind) -> Self {
        self.trigger_kind = trigger_kind;
        self
    }

    #[must_use]
    pub const fn with_max_gap_ticks(mut self, max_gap_ticks: u64) -> Self {
        self.max_gap_ticks = max_gap_ticks;
        self
    }

    #[must_use]
    pub const fn with_allow_intermediate_directions(mut self, allow: bool) -> Self {
        self.allow_intermediate_directions = allow;
        self
    }

    #[must_use]
    pub const fn with_consume_history_on_match(mut self, consume: bool) -> Self {
        self.consume_history_on_match = consume;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MotionActionEvent {
    pub action: ActionId,
    pub just_pressed: bool,
    pub just_released: bool,
}

impl MotionActionEvent {
    #[must_use]
    pub const fn pressed(action: ActionId) -> Self {
        Self {
            action,
            just_pressed: true,
            just_released: false,
        }
    }

    #[must_use]
    pub const fn released(action: ActionId) -> Self {
        Self {
            action,
            just_pressed: false,
            just_released: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirectionHistoryEntry {
    pub direction: NumpadDirection,
    pub start_tick: u64,
    pub end_tick: u64,
}

impl DirectionHistoryEntry {
    #[must_use]
    pub const fn duration_ticks(&self) -> u64 {
        self.end_tick
            .saturating_sub(self.start_tick)
            .saturating_add(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MotionMatch {
    pub motion_id: MotionId,
    pub trigger_action: ActionId,
    pub priority: i32,
    pub triggered_by_release: bool,
    pub start_tick: u64,
    pub triggered_tick: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MotionInputRecognizer {
    socd: SocdCleaner,
    definitions: BTreeMap<MotionId, MotionDefinition>,
    history: Vec<DirectionHistoryEntry>,
    max_history_len: usize,
    last_tick: Option<u64>,
}

impl Default for MotionInputRecognizer {
    fn default() -> Self {
        Self::new(SocdMode::Neutral)
    }
}

impl MotionInputRecognizer {
    #[must_use]
    pub fn new(socd_mode: SocdMode) -> Self {
        Self {
            socd: SocdCleaner::new(socd_mode),
            definitions: BTreeMap::new(),
            history: Vec::new(),
            max_history_len: DEFAULT_MOTION_HISTORY_CAPACITY,
            last_tick: None,
        }
    }

    #[must_use]
    pub fn with_history_capacity(mut self, capacity: usize) -> Self {
        self.max_history_len = capacity.max(1);
        if self.history.len() > self.max_history_len {
            let excess = self.history.len() - self.max_history_len;
            self.history.drain(0..excess);
        }
        self
    }

    #[must_use]
    pub const fn socd(&self) -> &SocdCleaner {
        &self.socd
    }

    pub fn socd_mut(&mut self) -> &mut SocdCleaner {
        &mut self.socd
    }

    pub fn register_motion(&mut self, definition: MotionDefinition) {
        if definition.steps.len() > self.max_history_len {
            self.max_history_len = definition.steps.len();
        }
        self.definitions.insert(definition.id, definition);
    }

    pub fn unregister_motion(&mut self, id: MotionId) -> bool {
        self.definitions.remove(&id).is_some()
    }

    #[must_use]
    pub fn motion_count(&self) -> usize {
        self.definitions.len()
    }

    #[must_use]
    pub fn history(&self) -> &[DirectionHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub const fn current_direction(&self) -> NumpadDirection {
        self.socd.last_direction()
    }

    pub fn reset_for_pie(&mut self) {
        self.socd.reset_for_pie();
        self.history.clear();
        self.last_tick = None;
    }

    #[must_use]
    pub fn is_pristine(&self) -> bool {
        self.socd.is_pristine() && self.history.is_empty() && self.last_tick.is_none()
    }

    pub fn feed_discrete(
        &mut self,
        tick: u64,
        input: FourWayInput,
        facing_right: bool,
        actions: &[MotionActionEvent],
    ) -> Option<MotionMatch> {
        let direction = self.socd.clean_discrete(input, tick, facing_right);
        self.record_direction(tick, direction);
        self.arbitrate_actions(tick, actions)
    }

    pub fn feed_discrete_all(
        &mut self,
        tick: u64,
        input: FourWayInput,
        facing_right: bool,
        actions: &[MotionActionEvent],
    ) -> Vec<MotionMatch> {
        let direction = self.socd.clean_discrete(input, tick, facing_right);
        self.record_direction(tick, direction);
        let matches = self.collect_sorted_matches(tick, actions);
        if let Some(winner) = matches.first()
            && self
                .definitions
                .get(&winner.motion_id)
                .is_some_and(|def| def.consume_history_on_match)
        {
            self.history.clear();
        }
        matches
    }

    pub fn feed_analog(
        &mut self,
        tick: u64,
        stick: Vec2,
        facing_right: bool,
        actions: &[MotionActionEvent],
    ) -> Option<MotionMatch> {
        let direction = self.socd.clean_analog(stick, tick, facing_right);
        self.record_direction(tick, direction);
        self.arbitrate_actions(tick, actions)
    }

    pub fn feed_snapshot_discrete(
        &mut self,
        tick: u64,
        input: FourWayInput,
        facing_right: bool,
        snapshot: &ActionSnapshot,
    ) -> Option<MotionMatch> {
        let actions = collect_snapshot_edges(snapshot);
        self.feed_discrete(tick, input, facing_right, &actions)
    }

    pub fn feed_snapshot_analog(
        &mut self,
        tick: u64,
        stick: Vec2,
        facing_right: bool,
        snapshot: &ActionSnapshot,
    ) -> Option<MotionMatch> {
        let actions = collect_snapshot_edges(snapshot);
        self.feed_analog(tick, stick, facing_right, &actions)
    }

    fn record_direction(&mut self, tick: u64, direction: NumpadDirection) {
        self.last_tick = Some(tick);
        if let Some(last) = self.history.last_mut()
            && last.direction == direction
            && tick >= last.end_tick
            && tick.saturating_sub(last.end_tick) <= 1
        {
            last.end_tick = tick;
            return;
        }
        self.history.push(DirectionHistoryEntry {
            direction,
            start_tick: tick,
            end_tick: tick,
        });
        if self.history.len() > self.max_history_len {
            let excess = self.history.len() - self.max_history_len;
            self.history.drain(0..excess);
        }
    }

    fn arbitrate_actions(
        &mut self,
        tick: u64,
        actions: &[MotionActionEvent],
    ) -> Option<MotionMatch> {
        let matches = self.collect_sorted_matches(tick, actions);
        let winner = matches.first().copied();
        if let Some(matched) = winner
            && self
                .definitions
                .get(&matched.motion_id)
                .is_some_and(|def| def.consume_history_on_match)
        {
            self.history.clear();
        }
        winner
    }

    fn collect_sorted_matches(&self, tick: u64, actions: &[MotionActionEvent]) -> Vec<MotionMatch> {
        if actions.is_empty() || self.history.is_empty() || self.definitions.is_empty() {
            return Vec::new();
        }

        let mut candidates: Vec<(MotionMatch, usize)> = Vec::new();

        for def in self.definitions.values() {
            if def.steps.is_empty() {
                continue;
            }
            let Some(triggered_by_release) = match_trigger_action(def, actions) else {
                continue;
            };
            if let Some(start_tick) = self.match_definition_steps(def, tick) {
                candidates.push((
                    MotionMatch {
                        motion_id: def.id,
                        trigger_action: def.trigger_action,
                        priority: def.priority,
                        triggered_by_release,
                        start_tick,
                        triggered_tick: tick,
                    },
                    def.steps.len(),
                ));
            }
        }

        candidates.sort_by(|(a, a_steps), (b, b_steps)| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.triggered_by_release.cmp(&b.triggered_by_release))
                .then_with(|| b_steps.cmp(a_steps))
                .then_with(|| a.motion_id.cmp(&b.motion_id))
        });

        candidates.into_iter().map(|(m, _)| m).collect()
    }

    fn match_definition_steps(&self, def: &MotionDefinition, trigger_tick: u64) -> Option<u64> {
        let step_count = def.steps.len();
        let history_len = self.history.len();
        if step_count == 0 || history_len == 0 {
            return None;
        }

        let last_step_idx = step_count - 1;
        let last_step = &def.steps[last_step_idx];
        let mut cursor = history_len;

        let (mut next_start_tick, mut first_start_tick) = if def.allow_intermediate_directions {
            let (span_start_idx, span_start_tick, span_end_tick) =
                self.find_step_backward(last_step, cursor, trigger_tick, def.max_gap_ticks)?;
            if trigger_tick.saturating_sub(span_end_tick) > def.window_ticks {
                return None;
            }
            cursor = span_start_idx;
            (span_start_tick, span_start_tick)
        } else {
            let (span_start_idx, span_start_tick, span_end_tick) =
                self.match_step_at_tail(last_step, cursor)?;
            if trigger_tick.saturating_sub(span_end_tick) > def.max_gap_ticks
                || trigger_tick.saturating_sub(span_end_tick) > def.window_ticks
            {
                return None;
            }
            cursor = span_start_idx;
            (span_start_tick, span_start_tick)
        };

        for step_idx in (0..last_step_idx).rev() {
            let step = &def.steps[step_idx];
            if cursor == 0 {
                return None;
            }
            let (span_start_idx, span_start_tick, span_end_tick) =
                if def.allow_intermediate_directions {
                    self.find_step_backward(step, cursor, next_start_tick, def.max_gap_ticks)?
                } else {
                    let matched = self.match_step_at_tail(step, cursor)?;
                    if next_start_tick.saturating_sub(matched.2) > def.max_gap_ticks {
                        return None;
                    }
                    matched
                };

            if trigger_tick.saturating_sub(span_end_tick) > def.window_ticks {
                return None;
            }

            cursor = span_start_idx;
            next_start_tick = span_start_tick;
            first_start_tick = span_start_tick;
        }

        Some(first_start_tick)
    }

    fn find_step_backward(
        &self,
        step: &MotionStep,
        upper_bound_exclusive: usize,
        deadline_tick: u64,
        max_gap_ticks: u64,
    ) -> Option<(usize, u64, u64)> {
        let mut idx = upper_bound_exclusive;
        while idx > 0 {
            idx -= 1;
            let entry = self.history[idx];
            if entry.end_tick > deadline_tick {
                continue;
            }
            if deadline_tick.saturating_sub(entry.end_tick) > max_gap_ticks {
                return None;
            }
            if !step.matches_direction(entry.direction) {
                continue;
            }
            if let Some(matched) = self.match_step_at_tail(step, idx + 1) {
                return Some(matched);
            }
        }
        None
    }

    fn match_step_at_tail(
        &self,
        step: &MotionStep,
        end_exclusive: usize,
    ) -> Option<(usize, u64, u64)> {
        if end_exclusive == 0 {
            return None;
        }
        let end_idx = end_exclusive - 1;
        let tail = self.history[end_idx];
        if !step.matches_direction(tail.direction) {
            return None;
        }

        match step {
            MotionStep::Direction(_) => Some((end_idx, tail.start_tick, tail.end_tick)),
            MotionStep::Charge { min_hold_ticks, .. } => {
                let mut start_idx = end_idx;
                let mut total_ticks = tail.duration_ticks();
                let mut earliest_tick = tail.start_tick;

                while start_idx > 0 {
                    let prev = self.history[start_idx - 1];
                    if step.matches_direction(prev.direction)
                        && earliest_tick.saturating_sub(prev.end_tick) <= 1
                    {
                        start_idx -= 1;
                        total_ticks = total_ticks.saturating_add(prev.duration_ticks());
                        earliest_tick = prev.start_tick;
                    } else {
                        break;
                    }
                }

                if total_ticks >= *min_hold_ticks {
                    Some((start_idx, earliest_tick, tail.end_tick))
                } else {
                    None
                }
            }
        }
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.socd.state_hash_u64());
        hasher.write_u64(self.max_history_len as u64);
        write_opt_u64_det(&mut hasher, self.last_tick);
        hasher.write_u64(self.definitions.len() as u64);
        for (id, def) in &self.definitions {
            hasher.write_u32(id.0);
            hasher.write_u32(def.trigger_action.0);
            hasher.write_bytes(&[
                def.trigger_kind.to_u8(),
                u8::from(def.allow_intermediate_directions),
                u8::from(def.consume_history_on_match),
            ]);
            hasher.write_bytes(&def.priority.to_le_bytes());
            hasher.write_u64(def.window_ticks);
            hasher.write_u64(def.max_gap_ticks);
            hasher.write_u64(def.steps.len() as u64);
            for step in &def.steps {
                match step {
                    MotionStep::Direction(dir) => {
                        hasher.write_bytes(&[0, dir.as_u8()]);
                    }
                    MotionStep::Charge {
                        directions,
                        min_hold_ticks,
                    } => {
                        hasher.write_bytes(&[1]);
                        hasher.write_u64(*min_hold_ticks);
                        hasher.write_u64(directions.len() as u64);
                        for dir in directions {
                            hasher.write_bytes(&[dir.as_u8()]);
                        }
                    }
                }
            }
        }
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hasher.write_bytes(&[entry.direction.as_u8()]);
            hasher.write_u64(entry.start_tick);
            hasher.write_u64(entry.end_tick);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.socd.write_blake3(hasher);
        hasher.write_u64(self.max_history_len as u64);
        write_opt_u64_b3(hasher, self.last_tick);
        hasher.write_u64(self.definitions.len() as u64);
        for (id, def) in &self.definitions {
            hasher.write_u32(id.0);
            hasher.write_u32(def.trigger_action.0);
            hasher.write_bytes(&[
                def.trigger_kind.to_u8(),
                u8::from(def.allow_intermediate_directions),
                u8::from(def.consume_history_on_match),
            ]);
            hasher.write_bytes(&def.priority.to_le_bytes());
            hasher.write_u64(def.window_ticks);
            hasher.write_u64(def.max_gap_ticks);
            hasher.write_u64(def.steps.len() as u64);
            for step in &def.steps {
                match step {
                    MotionStep::Direction(dir) => {
                        hasher.write_bytes(&[0, dir.as_u8()]);
                    }
                    MotionStep::Charge {
                        directions,
                        min_hold_ticks,
                    } => {
                        hasher.write_bytes(&[1]);
                        hasher.write_u64(*min_hold_ticks);
                        hasher.write_u64(directions.len() as u64);
                        for dir in directions {
                            hasher.write_bytes(&[dir.as_u8()]);
                        }
                    }
                }
            }
        }
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hasher.write_bytes(&[entry.direction.as_u8()]);
            hasher.write_u64(entry.start_tick);
            hasher.write_u64(entry.end_tick);
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

fn match_trigger_action(def: &MotionDefinition, actions: &[MotionActionEvent]) -> Option<bool> {
    let mut matched_press = false;
    let mut matched_release = false;

    for ev in actions {
        if ev.action != def.trigger_action {
            continue;
        }
        if ev.just_pressed && def.trigger_kind.allows_press() {
            matched_press = true;
        }
        if ev.just_released && def.trigger_kind.allows_release() {
            matched_release = true;
        }
    }

    if matched_press {
        Some(false)
    } else if matched_release {
        Some(true)
    } else {
        None
    }
}

fn collect_snapshot_edges(snapshot: &ActionSnapshot) -> Vec<MotionActionEvent> {
    let mut edges = Vec::new();
    for (&action, value) in &snapshot.actions {
        if let ActionValue::Digital(state) = value
            && (state.just_pressed || state.just_released)
        {
            edges.push(MotionActionEvent {
                action,
                just_pressed: state.just_pressed,
                just_released: state.just_released,
            });
        }
    }
    edges
}

fn write_opt_u64_det(hasher: &mut DeterministicHasher, val: Option<u64>) {
    match val {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hasher.write_u64(v);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn write_opt_u64_b3(hasher: &mut Blake3Hasher, val: Option<u64>) {
    match val {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hasher.write_u64(v);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}
