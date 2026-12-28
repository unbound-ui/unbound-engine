use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::action_map::{ActionMap, InputContextId, InputContextStack};
use crate::queue::{PendingInputQueue, RawInputEvent};
use crate::types::{ActionSnapshot, GamepadId, KeyCode};

pub const MIN_PLAYER_SLOTS: u8 = 1;
pub const MAX_PLAYER_SLOTS: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlayerSlot(u8);

impl PlayerSlot {
    pub fn new(index: u8) -> Result<Self, PlayerRouterError> {
        if (MIN_PLAYER_SLOTS..=MAX_PLAYER_SLOTS).contains(&index) {
            Ok(Self(index))
        } else {
            Err(PlayerRouterError::InvalidSlotIndex {
                index,
                max_slots: MAX_PLAYER_SLOTS,
            })
        }
    }

    #[must_use]
    pub const fn index(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn zero_based(self) -> usize {
        (self.0 - 1) as usize
    }

    #[must_use]
    pub const fn all() -> [Self; 8] {
        [
            Self(1),
            Self(2),
            Self(3),
            Self(4),
            Self(5),
            Self(6),
            Self(7),
            Self(8),
        ]
    }
}

impl fmt::Display for PlayerSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "P{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyboardZone {
    keys: BTreeSet<KeyCode>,
}

impl KeyboardZone {
    pub fn new(keys: impl IntoIterator<Item = KeyCode>) -> Result<Self, PlayerRouterError> {
        let collected: BTreeSet<KeyCode> = keys.into_iter().collect();
        if collected.is_empty() {
            return Err(PlayerRouterError::EmptyKeyboardZone);
        }
        Ok(Self { keys: collected })
    }

    #[must_use]
    pub fn wasd_cluster() -> Self {
        let keys = [
            KeyCode::KeyW,
            KeyCode::KeyA,
            KeyCode::KeyS,
            KeyCode::KeyD,
            KeyCode::KeyQ,
            KeyCode::KeyE,
            KeyCode::KeyR,
            KeyCode::KeyF,
            KeyCode::Space,
            KeyCode::ShiftLeft,
            KeyCode::ControlLeft,
            KeyCode::Tab,
            KeyCode::Digit1,
            KeyCode::Digit2,
            KeyCode::Digit3,
            KeyCode::Digit4,
        ];
        Self {
            keys: keys.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn arrow_cluster() -> Self {
        let keys = [
            KeyCode::ArrowUp,
            KeyCode::ArrowDown,
            KeyCode::ArrowLeft,
            KeyCode::ArrowRight,
            KeyCode::Enter,
            KeyCode::Backspace,
            KeyCode::ShiftRight,
            KeyCode::ControlRight,
            KeyCode::KeyI,
            KeyCode::KeyJ,
            KeyCode::KeyK,
            KeyCode::KeyL,
            KeyCode::KeyU,
            KeyCode::KeyO,
            KeyCode::KeyM,
        ];
        Self {
            keys: keys.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn contains(&self, key: KeyCode) -> bool {
        self.keys.contains(&key)
    }

    #[must_use]
    pub const fn keys(&self) -> &BTreeSet<KeyCode> {
        &self.keys
    }

    #[must_use]
    pub fn intersects(&self, other: &Self) -> bool {
        self.keys.iter().any(|key| other.keys.contains(key))
    }

    pub fn write_hash(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.keys.len() as u64);
        for &key in &self.keys {
            hasher.write_u32(key as u32);
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.keys.len() as u64);
        for &key in &self.keys {
            hasher.write_u32(key as u32);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceAssignment {
    KeyboardMouseExclusive,
    SplitKeyboard(KeyboardZone),
    Gamepad(GamepadId),
}

impl DeviceAssignment {
    #[must_use]
    pub fn matches_event(&self, event: &RawInputEvent) -> bool {
        match (self, *event) {
            (
                Self::KeyboardMouseExclusive,
                RawInputEvent::Key { .. }
                | RawInputEvent::MouseButton { .. }
                | RawInputEvent::MouseDelta { .. },
            ) => true,
            (Self::SplitKeyboard(zone), RawInputEvent::Key { code, .. }) => zone.contains(code),
            (
                Self::Gamepad(owner_id),
                RawInputEvent::GamepadConnected { id }
                | RawInputEvent::GamepadDisconnected { id }
                | RawInputEvent::GamepadButton { id, .. }
                | RawInputEvent::GamepadAxis { id, .. },
            ) => *owner_id == id,
            _ => false,
        }
    }

    #[must_use]
    pub const fn gamepad_id(&self) -> Option<GamepadId> {
        match self {
            Self::Gamepad(id) => Some(*id),
            Self::KeyboardMouseExclusive | Self::SplitKeyboard(_) => None,
        }
    }

    #[must_use]
    pub fn conflicts_with(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::KeyboardMouseExclusive,
                Self::KeyboardMouseExclusive | Self::SplitKeyboard(_),
            )
            | (Self::SplitKeyboard(_), Self::KeyboardMouseExclusive) => true,
            (Self::SplitKeyboard(a), Self::SplitKeyboard(b)) => a.intersects(b),
            (Self::Gamepad(a), Self::Gamepad(b)) => a == b,
            _ => false,
        }
    }

    pub fn write_hash(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::KeyboardMouseExclusive => {
                hasher.write_bytes(&[0]);
            }
            Self::SplitKeyboard(zone) => {
                hasher.write_bytes(&[1]);
                zone.write_hash(hasher);
            }
            Self::Gamepad(id) => {
                hasher.write_bytes(&[2]);
                hasher.write_u32(id.0);
            }
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::KeyboardMouseExclusive => {
                hasher.write_bytes(&[0]);
            }
            Self::SplitKeyboard(zone) => {
                hasher.write_bytes(&[1]);
                zone.write_blake3(hasher);
            }
            Self::Gamepad(id) => {
                hasher.write_bytes(&[2]);
                hasher.write_u32(id.0);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JoinOnPressPolicy {
    Disabled,
    GamepadOnly,
    AnyDevice,
}

impl JoinOnPressPolicy {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::GamepadOnly => 1,
            Self::AnyDevice => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DisconnectPolicy {
    RetainSlot,
    ReleaseSlot,
}

impl DisconnectPolicy {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::RetainSlot => 0,
            Self::ReleaseSlot => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayerRouterConfig {
    pub max_slots: u8,
    pub join_on_press: JoinOnPressPolicy,
    pub disconnect_policy: DisconnectPolicy,
}

impl PlayerRouterConfig {
    pub fn new(
        max_slots: u8,
        join_on_press: JoinOnPressPolicy,
        disconnect_policy: DisconnectPolicy,
    ) -> Result<Self, PlayerRouterError> {
        if !(MIN_PLAYER_SLOTS..=MAX_PLAYER_SLOTS).contains(&max_slots) {
            return Err(PlayerRouterError::InvalidMaxSlots {
                requested: max_slots,
            });
        }
        Ok(Self {
            max_slots,
            join_on_press,
            disconnect_policy,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlotConnectionState {
    Connected,
    Disconnected,
}

impl SlotConnectionState {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Connected => 0,
            Self::Disconnected => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerSlotInfo {
    pub slot: PlayerSlot,
    pub assignment: DeviceAssignment,
    pub connection_state: SlotConnectionState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayerRouterEvent {
    SlotAssigned {
        tick: u64,
        slot: PlayerSlot,
        assignment: DeviceAssignment,
        joined_on_press: bool,
    },
    SlotReleased {
        tick: u64,
        slot: PlayerSlot,
        assignment: DeviceAssignment,
    },
    DeviceDisconnected {
        tick: u64,
        slot: PlayerSlot,
        gamepad_id: GamepadId,
        slot_retained: bool,
    },
    DeviceReconnected {
        tick: u64,
        slot: PlayerSlot,
        gamepad_id: GamepadId,
    },
}

impl PlayerRouterEvent {
    fn write_hash(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::SlotAssigned {
                tick,
                slot,
                assignment,
                joined_on_press,
            } => {
                hasher.write_bytes(&[0, slot.index(), u8::from(*joined_on_press)]);
                hasher.write_u64(*tick);
                assignment.write_hash(hasher);
            }
            Self::SlotReleased {
                tick,
                slot,
                assignment,
            } => {
                hasher.write_bytes(&[1, slot.index()]);
                hasher.write_u64(*tick);
                assignment.write_hash(hasher);
            }
            Self::DeviceDisconnected {
                tick,
                slot,
                gamepad_id,
                slot_retained,
            } => {
                hasher.write_bytes(&[2, slot.index(), u8::from(*slot_retained)]);
                hasher.write_u64(*tick);
                hasher.write_u32(gamepad_id.0);
            }
            Self::DeviceReconnected {
                tick,
                slot,
                gamepad_id,
            } => {
                hasher.write_bytes(&[3, slot.index()]);
                hasher.write_u64(*tick);
                hasher.write_u32(gamepad_id.0);
            }
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::SlotAssigned {
                tick,
                slot,
                assignment,
                joined_on_press,
            } => {
                hasher.write_bytes(&[0, slot.index(), u8::from(*joined_on_press)]);
                hasher.write_u64(*tick);
                assignment.write_blake3(hasher);
            }
            Self::SlotReleased {
                tick,
                slot,
                assignment,
            } => {
                hasher.write_bytes(&[1, slot.index()]);
                hasher.write_u64(*tick);
                assignment.write_blake3(hasher);
            }
            Self::DeviceDisconnected {
                tick,
                slot,
                gamepad_id,
                slot_retained,
            } => {
                hasher.write_bytes(&[2, slot.index(), u8::from(*slot_retained)]);
                hasher.write_u64(*tick);
                hasher.write_u32(gamepad_id.0);
            }
            Self::DeviceReconnected {
                tick,
                slot,
                gamepad_id,
            } => {
                hasher.write_bytes(&[3, slot.index()]);
                hasher.write_u64(*tick);
                hasher.write_u32(gamepad_id.0);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayerRouterError {
    InvalidSlotIndex {
        index: u8,
        max_slots: u8,
    },
    InvalidMaxSlots {
        requested: u8,
    },
    EmptyKeyboardZone,
    SlotAlreadyOccupied {
        slot: PlayerSlot,
    },
    DeviceConflict {
        existing_slot: PlayerSlot,
        assignment: DeviceAssignment,
    },
    SlotNotFound {
        slot: PlayerSlot,
    },
}

impl fmt::Display for PlayerRouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlotIndex { index, max_slots } => {
                write!(
                    f,
                    "invalid player slot index {index} (expected {MIN_PLAYER_SLOTS}..={max_slots})"
                )
            }
            Self::InvalidMaxSlots { requested } => {
                write!(
                    f,
                    "invalid max player slots {requested} (expected {MIN_PLAYER_SLOTS}..={MAX_PLAYER_SLOTS})"
                )
            }
            Self::EmptyKeyboardZone => {
                write!(f, "split keyboard zone must contain at least one key")
            }
            Self::SlotAlreadyOccupied { slot } => {
                write!(f, "player slot {slot} is already occupied")
            }
            Self::DeviceConflict {
                existing_slot,
                assignment,
            } => {
                write!(
                    f,
                    "device assignment {assignment:?} conflicts with existing slot {existing_slot}"
                )
            }
            Self::SlotNotFound { slot } => {
                write!(f, "player slot {slot} is not assigned")
            }
        }
    }
}

impl std::error::Error for PlayerRouterError {}

#[derive(Debug, Clone)]
struct SlotRuntime {
    assignment: DeviceAssignment,
    connection_state: SlotConnectionState,
    action_map: ActionMap,
    context_stack: InputContextStack,
    queue: PendingInputQueue,
    current_snapshot: ActionSnapshot,
    pie_initial_context_ids: Vec<InputContextId>,
}

impl SlotRuntime {
    fn new(
        assignment: DeviceAssignment,
        action_map: ActionMap,
        context_stack: InputContextStack,
    ) -> Self {
        let pie_initial_context_ids = context_stack.active_ids().to_vec();
        Self {
            assignment,
            connection_state: SlotConnectionState::Connected,
            action_map,
            context_stack,
            queue: PendingInputQueue::new(),
            current_snapshot: ActionSnapshot::default(),
            pie_initial_context_ids,
        }
    }

    fn reset_pie_state(&mut self) {
        self.queue.reset_pie_state();
        self.context_stack.clear_swallowed();
        self.context_stack
            .replace_active_ids(&self.pie_initial_context_ids);
        self.current_snapshot = ActionSnapshot::default();
    }

    fn write_hash(&self, hasher: &mut DeterministicHasher) {
        self.assignment.write_hash(hasher);
        hasher.write_bytes(&[self.connection_state.to_u8()]);
        hasher.write_u64(self.queue.state_hash());
        hasher.write_u64(self.current_snapshot.canonical_hash());
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.assignment.write_blake3(hasher);
        hasher.write_bytes(&[self.connection_state.to_u8()]);
        self.action_map.write_blake3(hasher);
        self.context_stack.write_blake3(hasher);
        self.queue.write_blake3(hasher);
        self.current_snapshot.write_blake3(hasher);
    }
}

#[derive(Debug, Clone)]
struct SlotPieSnapshot {
    assignment: DeviceAssignment,
    connection_state: SlotConnectionState,
    action_map: ActionMap,
    active_context_ids: Vec<InputContextId>,
}

#[derive(Debug, Clone)]
struct PlayerRouterPieSnapshot {
    config: PlayerRouterConfig,
    default_action_map: ActionMap,
    default_context_ids: Vec<InputContextId>,
    slots: BTreeMap<PlayerSlot, SlotPieSnapshot>,
}

#[derive(Debug, Clone)]
pub struct PlayerInputRouter {
    config: PlayerRouterConfig,
    default_action_map: ActionMap,
    default_context_stack: InputContextStack,
    slots: BTreeMap<PlayerSlot, SlotRuntime>,
    pending_events: Vec<RawInputEvent>,
    scratch_pending: Vec<RawInputEvent>,
    router_events: Vec<PlayerRouterEvent>,
    pie_snapshot: Option<PlayerRouterPieSnapshot>,
}

impl PlayerInputRouter {
    #[must_use]
    pub fn new(
        config: PlayerRouterConfig,
        default_action_map: ActionMap,
        default_context_stack: InputContextStack,
    ) -> Self {
        Self {
            config,
            default_action_map,
            default_context_stack,
            slots: BTreeMap::new(),
            pending_events: Vec::new(),
            scratch_pending: Vec::new(),
            router_events: Vec::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> PlayerRouterConfig {
        self.config
    }

    pub fn set_join_on_press(&mut self, policy: JoinOnPressPolicy) {
        self.config.join_on_press = policy;
    }

    pub fn set_disconnect_policy(&mut self, policy: DisconnectPolicy) {
        self.config.disconnect_policy = policy;
    }

    pub fn assign_slot(
        &mut self,
        slot: PlayerSlot,
        assignment: DeviceAssignment,
    ) -> Result<(), PlayerRouterError> {
        let action_map = self.default_action_map.clone();
        let context_stack = self.default_context_stack.clone();
        self.assign_slot_with_bindings(slot, assignment, action_map, context_stack)
    }

    pub fn assign_slot_with_bindings(
        &mut self,
        slot: PlayerSlot,
        assignment: DeviceAssignment,
        action_map: ActionMap,
        context_stack: InputContextStack,
    ) -> Result<(), PlayerRouterError> {
        self.validate_slot_within_limit(slot)?;
        if self.slots.contains_key(&slot) {
            return Err(PlayerRouterError::SlotAlreadyOccupied { slot });
        }
        self.validate_no_device_conflict(&assignment)?;
        let runtime = SlotRuntime::new(assignment, action_map, context_stack);
        self.slots.insert(slot, runtime);
        Ok(())
    }

    pub fn release_slot(
        &mut self,
        slot: PlayerSlot,
    ) -> Result<DeviceAssignment, PlayerRouterError> {
        let removed = self
            .slots
            .remove(&slot)
            .ok_or(PlayerRouterError::SlotNotFound { slot })?;
        Ok(removed.assignment)
    }

    pub fn set_slot_bindings(
        &mut self,
        slot: PlayerSlot,
        action_map: ActionMap,
        context_stack: InputContextStack,
    ) -> Result<(), PlayerRouterError> {
        let slot_rt = self
            .slots
            .get_mut(&slot)
            .ok_or(PlayerRouterError::SlotNotFound { slot })?;
        slot_rt.pie_initial_context_ids = context_stack.active_ids().to_vec();
        slot_rt.action_map = action_map;
        slot_rt.context_stack = context_stack;
        Ok(())
    }

    #[must_use]
    pub fn slot_info(&self, slot: PlayerSlot) -> Option<PlayerSlotInfo> {
        self.slots.get(&slot).map(|rt| PlayerSlotInfo {
            slot,
            assignment: rt.assignment.clone(),
            connection_state: rt.connection_state,
        })
    }

    #[must_use]
    pub fn slot_infos(&self) -> BTreeMap<PlayerSlot, PlayerSlotInfo> {
        let mut infos = BTreeMap::new();
        for (&slot, rt) in &self.slots {
            infos.insert(
                slot,
                PlayerSlotInfo {
                    slot,
                    assignment: rt.assignment.clone(),
                    connection_state: rt.connection_state,
                },
            );
        }
        infos
    }

    #[must_use]
    pub fn slot_for_gamepad(&self, id: GamepadId) -> Option<PlayerSlot> {
        self.slots
            .iter()
            .find_map(|(&slot, rt)| (rt.assignment.gamepad_id() == Some(id)).then_some(slot))
    }

    #[must_use]
    pub fn occupied_slot_count(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn first_free_slot(&self) -> Option<PlayerSlot> {
        for idx in MIN_PLAYER_SLOTS..=self.config.max_slots {
            if let Ok(slot) = PlayerSlot::new(idx)
                && !self.slots.contains_key(&slot)
            {
                return Some(slot);
            }
        }
        None
    }

    pub fn push_raw(&mut self, event: RawInputEvent) {
        self.pending_events.push(event);
    }

    pub fn extend_raw<I: IntoIterator<Item = RawInputEvent>>(&mut self, events: I) {
        self.pending_events.extend(events);
    }

    pub fn on_focus_lost(&mut self) {
        self.pending_events
            .push(RawInputEvent::WindowFocusChanged { focused: false });
    }

    pub fn on_focus_gained(&mut self) {
        self.pending_events
            .push(RawInputEvent::WindowFocusChanged { focused: true });
    }

    #[must_use]
    pub fn router_events(&self) -> &[PlayerRouterEvent] {
        &self.router_events
    }

    pub fn drain_router_events(&mut self) -> Vec<PlayerRouterEvent> {
        std::mem::take(&mut self.router_events)
    }

    pub fn step_fixed_tick(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
    ) -> BTreeMap<PlayerSlot, ActionSnapshot> {
        let mut out = BTreeMap::new();
        self.step_fixed_tick_into(tick, is_first_fixed_tick_in_frame, &mut out);
        out
    }

    pub fn step_fixed_tick_into(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
        out: &mut BTreeMap<PlayerSlot, ActionSnapshot>,
    ) {
        self.router_events.clear();

        if is_first_fixed_tick_in_frame {
            self.scratch_pending.clear();
            std::mem::swap(&mut self.pending_events, &mut self.scratch_pending);
            for i in 0..self.scratch_pending.len() {
                let event = self.scratch_pending[i];
                self.dispatch_raw_event(tick, event);
            }
            self.scratch_pending.clear();
        }

        for slot_rt in self.slots.values_mut() {
            slot_rt.queue.consume_for_tick_into(
                tick,
                is_first_fixed_tick_in_frame,
                &slot_rt.action_map,
                &mut slot_rt.context_stack,
                &mut slot_rt.current_snapshot,
            );
        }

        out.clear();
        for (&slot, slot_rt) in &self.slots {
            out.insert(slot, slot_rt.current_snapshot.clone());
        }
    }

    #[must_use]
    pub fn latest_snapshots(&self) -> BTreeMap<PlayerSlot, ActionSnapshot> {
        let mut out = BTreeMap::new();
        for (&slot, slot_rt) in &self.slots {
            out.insert(slot, slot_rt.current_snapshot.clone());
        }
        out
    }

    #[must_use]
    pub fn snapshot_for_slot(&self, slot: PlayerSlot) -> Option<&ActionSnapshot> {
        self.slots.get(&slot).map(|rt| &rt.current_snapshot)
    }

    pub fn capture_pie_snapshot(&mut self) {
        let mut slots = BTreeMap::new();
        for (&slot, rt) in &self.slots {
            slots.insert(
                slot,
                SlotPieSnapshot {
                    assignment: rt.assignment.clone(),
                    connection_state: rt.connection_state,
                    action_map: rt.action_map.clone(),
                    active_context_ids: rt.context_stack.active_ids().to_vec(),
                },
            );
        }
        self.pie_snapshot = Some(PlayerRouterPieSnapshot {
            config: self.config,
            default_action_map: self.default_action_map.clone(),
            default_context_ids: self.default_context_stack.active_ids().to_vec(),
            slots,
        });
    }

    pub fn reset_pie_state(&mut self) {
        self.pending_events.clear();
        self.scratch_pending.clear();
        self.router_events.clear();
        for slot_rt in self.slots.values_mut() {
            slot_rt.reset_pie_state();
        }
    }

    pub fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.default_action_map = snapshot.default_action_map;
            self.default_context_stack
                .replace_active_ids(&snapshot.default_context_ids);
            self.default_context_stack.clear_swallowed();
            self.pending_events.clear();
            self.scratch_pending.clear();
            self.router_events.clear();
            self.slots.clear();
            for (slot, slot_snap) in snapshot.slots {
                let mut stack = InputContextStack::new();
                stack.replace_active_ids(&slot_snap.active_context_ids);
                let mut runtime =
                    SlotRuntime::new(slot_snap.assignment, slot_snap.action_map, stack);
                runtime.connection_state = slot_snap.connection_state;
                self.slots.insert(slot, runtime);
            }
        }
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[
            self.config.max_slots,
            self.config.join_on_press.to_u8(),
            self.config.disconnect_policy.to_u8(),
        ]);
        hasher.write_u64(self.slots.len() as u64);
        for (&slot, slot_rt) in &self.slots {
            hasher.write_bytes(&[slot.index()]);
            slot_rt.write_hash(&mut hasher);
        }
        hasher.write_u64(self.router_events.len() as u64);
        for ev in &self.router_events {
            ev.write_hash(&mut hasher);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[
            self.config.max_slots,
            self.config.join_on_press.to_u8(),
            self.config.disconnect_policy.to_u8(),
        ]);
        self.default_action_map.write_blake3(hasher);
        self.default_context_stack.write_blake3(hasher);
        hasher.write_u64(self.slots.len() as u64);
        for (&slot, slot_rt) in &self.slots {
            hasher.write_bytes(&[slot.index()]);
            slot_rt.write_blake3(hasher);
        }
        hasher.write_u64(self.router_events.len() as u64);
        for ev in &self.router_events {
            ev.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn validate_slot_within_limit(&self, slot: PlayerSlot) -> Result<(), PlayerRouterError> {
        if slot.index() > self.config.max_slots {
            return Err(PlayerRouterError::InvalidSlotIndex {
                index: slot.index(),
                max_slots: self.config.max_slots,
            });
        }
        Ok(())
    }

    fn validate_no_device_conflict(
        &self,
        assignment: &DeviceAssignment,
    ) -> Result<(), PlayerRouterError> {
        for (&existing_slot, rt) in &self.slots {
            if rt.assignment.conflicts_with(assignment) {
                return Err(PlayerRouterError::DeviceConflict {
                    existing_slot,
                    assignment: assignment.clone(),
                });
            }
        }
        Ok(())
    }

    fn find_matching_slot(&self, event: &RawInputEvent) -> Option<PlayerSlot> {
        self.slots
            .iter()
            .find_map(|(&slot, rt)| rt.assignment.matches_event(event).then_some(slot))
    }

    fn try_join_on_press(&mut self, tick: u64, assignment: DeviceAssignment) -> Option<PlayerSlot> {
        let slot = self.first_free_slot()?;
        if self.validate_no_device_conflict(&assignment).is_err() {
            return None;
        }
        let runtime = SlotRuntime::new(
            assignment.clone(),
            self.default_action_map.clone(),
            self.default_context_stack.clone(),
        );
        self.slots.insert(slot, runtime);
        self.router_events.push(PlayerRouterEvent::SlotAssigned {
            tick,
            slot,
            assignment,
            joined_on_press: true,
        });
        Some(slot)
    }

    fn dispatch_raw_event(&mut self, tick: u64, event: RawInputEvent) {
        match event {
            RawInputEvent::WindowFocusChanged { .. } => {
                for slot_rt in self.slots.values_mut() {
                    slot_rt.queue.push(event);
                }
            }
            RawInputEvent::GamepadConnected { id } => {
                if let Some(slot) = self.slot_for_gamepad(id)
                    && let Some(slot_rt) = self.slots.get_mut(&slot)
                {
                    if slot_rt.connection_state == SlotConnectionState::Disconnected {
                        slot_rt.connection_state = SlotConnectionState::Connected;
                        self.router_events
                            .push(PlayerRouterEvent::DeviceReconnected {
                                tick,
                                slot,
                                gamepad_id: id,
                            });
                    }
                    slot_rt.queue.push(event);
                }
            }
            RawInputEvent::GamepadDisconnected { id } => {
                if let Some(slot) = self.slot_for_gamepad(id) {
                    match self.config.disconnect_policy {
                        DisconnectPolicy::RetainSlot => {
                            if let Some(slot_rt) = self.slots.get_mut(&slot) {
                                slot_rt.connection_state = SlotConnectionState::Disconnected;
                                slot_rt.queue.push(event);
                            }
                            self.router_events
                                .push(PlayerRouterEvent::DeviceDisconnected {
                                    tick,
                                    slot,
                                    gamepad_id: id,
                                    slot_retained: true,
                                });
                        }
                        DisconnectPolicy::ReleaseSlot => {
                            if let Some(removed) = self.slots.remove(&slot) {
                                self.router_events
                                    .push(PlayerRouterEvent::DeviceDisconnected {
                                        tick,
                                        slot,
                                        gamepad_id: id,
                                        slot_retained: false,
                                    });
                                self.router_events.push(PlayerRouterEvent::SlotReleased {
                                    tick,
                                    slot,
                                    assignment: removed.assignment,
                                });
                            }
                        }
                    }
                }
            }
            RawInputEvent::GamepadButton { id, pressed, .. } => {
                if let Some(slot) = self.slot_for_gamepad(id) {
                    if let Some(slot_rt) = self.slots.get_mut(&slot) {
                        if slot_rt.connection_state == SlotConnectionState::Disconnected {
                            slot_rt.connection_state = SlotConnectionState::Connected;
                            self.router_events
                                .push(PlayerRouterEvent::DeviceReconnected {
                                    tick,
                                    slot,
                                    gamepad_id: id,
                                });
                        }
                        slot_rt.queue.push(event);
                    }
                } else if pressed
                    && matches!(
                        self.config.join_on_press,
                        JoinOnPressPolicy::GamepadOnly | JoinOnPressPolicy::AnyDevice
                    )
                    && let Some(slot) = self.try_join_on_press(tick, DeviceAssignment::Gamepad(id))
                    && let Some(slot_rt) = self.slots.get_mut(&slot)
                {
                    slot_rt.queue.push(event);
                }
            }
            RawInputEvent::GamepadAxis { id, .. } => {
                if let Some(slot) = self.slot_for_gamepad(id)
                    && let Some(slot_rt) = self.slots.get_mut(&slot)
                    && slot_rt.connection_state == SlotConnectionState::Connected
                {
                    slot_rt.queue.push(event);
                }
            }
            RawInputEvent::Key { pressed, .. } | RawInputEvent::MouseButton { pressed, .. } => {
                if let Some(slot) = self.find_matching_slot(&event) {
                    if let Some(slot_rt) = self.slots.get_mut(&slot) {
                        slot_rt.queue.push(event);
                    }
                } else if pressed
                    && self.config.join_on_press == JoinOnPressPolicy::AnyDevice
                    && let Some(slot) =
                        self.try_join_on_press(tick, DeviceAssignment::KeyboardMouseExclusive)
                    && let Some(slot_rt) = self.slots.get_mut(&slot)
                {
                    slot_rt.queue.push(event);
                }
            }
            RawInputEvent::MouseDelta { .. } => {
                if let Some(slot) = self.find_matching_slot(&event)
                    && let Some(slot_rt) = self.slots.get_mut(&slot)
                {
                    slot_rt.queue.push(event);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_map::{ActionBinding, InputContext};
    use crate::types::{ActionId, DeadzoneConfig, GamepadAxis, GamepadButton, MouseButton};

    fn make_standard_bindings() -> (ActionMap, InputContextStack, ActionId, ActionId, ActionId) {
        let jump = ActionId::from_name("jump");
        let fire = ActionId::from_name("fire");
        let move_x = ActionId::from_name("move_x");

        let ctx_id = InputContextId(1);
        let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
        ctx.add_binding(ActionBinding::key(jump, KeyCode::Space));
        ctx.add_binding(ActionBinding::key(jump, KeyCode::Enter));
        ctx.add_binding(ActionBinding::gamepad_button(jump, GamepadButton::South));
        ctx.add_binding(ActionBinding::mouse(fire, MouseButton::Left));
        ctx.add_binding(ActionBinding::gamepad_button(fire, GamepadButton::West));
        ctx.add_binding(ActionBinding::gamepad_axis(
            move_x,
            GamepadAxis::LeftStickX,
            false,
            DeadzoneConfig::default(),
        ));

        let mut map = ActionMap::new();
        map.insert_context(ctx);
        let mut stack = InputContextStack::new();
        stack.push(ctx_id);
        (map, stack, jump, fire, move_x)
    }

    #[test]
    fn slot_bounds_and_config_validation() {
        assert!(PlayerSlot::new(0).is_err());
        assert!(PlayerSlot::new(9).is_err());
        assert_eq!(PlayerSlot::new(1).map(PlayerSlot::index), Ok(1));
        assert_eq!(PlayerSlot::new(8).map(PlayerSlot::index), Ok(8));
        assert_eq!(PlayerSlot::new(8).map(PlayerSlot::zero_based), Ok(7));

        assert!(
            PlayerRouterConfig::new(0, JoinOnPressPolicy::Disabled, DisconnectPolicy::RetainSlot)
                .is_err()
        );
        assert!(
            PlayerRouterConfig::new(9, JoinOnPressPolicy::Disabled, DisconnectPolicy::RetainSlot)
                .is_err()
        );
        assert!(KeyboardZone::new([]).is_err());
    }

    #[test]
    fn multi_gamepad_and_kbm_concurrent_isolation() {
        let (map, stack, jump, fire, move_x) = make_standard_bindings();
        let cfg =
            PlayerRouterConfig::new(4, JoinOnPressPolicy::Disabled, DisconnectPolicy::RetainSlot)
                .expect("valid config");
        let mut router = PlayerInputRouter::new(cfg, map, stack);

        let p1 = PlayerSlot::new(1).expect("p1");
        let p2 = PlayerSlot::new(2).expect("p2");
        let p3 = PlayerSlot::new(3).expect("p3");

        router
            .assign_slot(p1, DeviceAssignment::KeyboardMouseExclusive)
            .expect("assign p1");
        router
            .assign_slot(p2, DeviceAssignment::Gamepad(GamepadId(10)))
            .expect("assign p2");
        router
            .assign_slot(p3, DeviceAssignment::Gamepad(GamepadId(20)))
            .expect("assign p3");

        assert!(matches!(
            router.assign_slot(
                PlayerSlot::new(4).expect("p4"),
                DeviceAssignment::Gamepad(GamepadId(10)),
            ),
            Err(PlayerRouterError::DeviceConflict { existing_slot, .. }) if existing_slot == p2
        ));

        router.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        router.push_raw(RawInputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        });
        router.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(10),
            button: GamepadButton::West,
            pressed: true,
        });
        router.push_raw(RawInputEvent::GamepadAxis {
            id: GamepadId(20),
            axis: GamepadAxis::LeftStickX,
            value: 0.85,
        });

        let snaps = router.step_fixed_tick(1, true);
        assert_eq!(snaps.len(), 3);

        let s1 = &snaps[&p1];
        assert!(s1.just_pressed(jump));
        assert!(s1.just_pressed(fire));
        assert_eq!(s1.axis_1d(move_x), 0.0);

        let s2 = &snaps[&p2];
        assert!(!s2.is_pressed(jump));
        assert!(s2.just_pressed(fire));
        assert_eq!(s2.axis_1d(move_x), 0.0);

        let s3 = &snaps[&p3];
        assert!(!s3.is_pressed(jump));
        assert!(!s3.is_pressed(fire));
        assert!(s3.axis_1d(move_x) > 0.7);
    }

    #[test]
    fn split_keyboard_zones_isolate_players_and_reject_overlap() {
        let (map, stack, jump, _, _) = make_standard_bindings();
        let cfg =
            PlayerRouterConfig::new(2, JoinOnPressPolicy::Disabled, DisconnectPolicy::RetainSlot)
                .expect("valid config");
        let mut router = PlayerInputRouter::new(cfg, map, stack);

        let p1 = PlayerSlot::new(1).expect("p1");
        let p2 = PlayerSlot::new(2).expect("p2");

        router
            .assign_slot(
                p1,
                DeviceAssignment::SplitKeyboard(KeyboardZone::wasd_cluster()),
            )
            .expect("assign p1");

        let overlapping = KeyboardZone::new([KeyCode::Space, KeyCode::Enter]).expect("zone");
        assert!(matches!(
            router.assign_slot(p2, DeviceAssignment::SplitKeyboard(overlapping)),
            Err(PlayerRouterError::DeviceConflict { existing_slot, .. }) if existing_slot == p1
        ));

        router
            .assign_slot(
                p2,
                DeviceAssignment::SplitKeyboard(KeyboardZone::arrow_cluster()),
            )
            .expect("assign p2");

        router.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        let snaps = router.step_fixed_tick(1, true);
        assert!(snaps[&p1].just_pressed(jump));
        assert!(!snaps[&p2].is_pressed(jump));

        router.push_raw(RawInputEvent::Key {
            code: KeyCode::Enter,
            pressed: true,
        });
        let snaps2 = router.step_fixed_tick(2, true);
        assert!(snaps2[&p1].is_pressed(jump));
        assert!(!snaps2[&p1].just_pressed(jump));
        assert!(snaps2[&p2].just_pressed(jump));
    }

    #[test]
    fn disconnect_clears_inputs_and_reconnect_restores_retained_slot() {
        let (map, stack, jump, _, move_x) = make_standard_bindings();
        let cfg =
            PlayerRouterConfig::new(4, JoinOnPressPolicy::Disabled, DisconnectPolicy::RetainSlot)
                .expect("valid config");
        let mut router = PlayerInputRouter::new(cfg, map, stack);

        let p1 = PlayerSlot::new(1).expect("p1");
        let gp = GamepadId(7);
        router
            .assign_slot(p1, DeviceAssignment::Gamepad(gp))
            .expect("assign p1");

        router.push_raw(RawInputEvent::GamepadButton {
            id: gp,
            button: GamepadButton::South,
            pressed: true,
        });
        router.push_raw(RawInputEvent::GamepadAxis {
            id: gp,
            axis: GamepadAxis::LeftStickX,
            value: 0.9,
        });
        let snaps1 = router.step_fixed_tick(1, true);
        assert!(snaps1[&p1].is_pressed(jump));
        assert!(snaps1[&p1].axis_1d(move_x) > 0.8);

        router.push_raw(RawInputEvent::GamepadDisconnected { id: gp });
        let snaps2 = router.step_fixed_tick(2, true);
        assert!(!snaps2[&p1].is_pressed(jump));
        assert!(snaps2[&p1].just_released(jump));
        assert_eq!(snaps2[&p1].axis_1d(move_x), 0.0);
        assert_eq!(
            router.slot_info(p1).map(|i| i.connection_state),
            Some(SlotConnectionState::Disconnected)
        );
        assert_eq!(
            router.router_events(),
            &[PlayerRouterEvent::DeviceDisconnected {
                tick: 2,
                slot: p1,
                gamepad_id: gp,
                slot_retained: true,
            }]
        );

        router.push_raw(RawInputEvent::GamepadAxis {
            id: gp,
            axis: GamepadAxis::LeftStickX,
            value: 0.75,
        });
        let snaps3 = router.step_fixed_tick(3, true);
        assert_eq!(snaps3[&p1].axis_1d(move_x), 0.0);

        router.push_raw(RawInputEvent::GamepadConnected { id: gp });
        router.push_raw(RawInputEvent::GamepadButton {
            id: gp,
            button: GamepadButton::South,
            pressed: true,
        });
        let snaps4 = router.step_fixed_tick(4, true);
        assert!(snaps4[&p1].just_pressed(jump));
        assert_eq!(
            router.slot_info(p1).map(|i| i.connection_state),
            Some(SlotConnectionState::Connected)
        );
        assert_eq!(
            router.router_events(),
            &[PlayerRouterEvent::DeviceReconnected {
                tick: 4,
                slot: p1,
                gamepad_id: gp,
            }]
        );
    }

    #[test]
    fn join_on_press_and_release_slot_on_disconnect() {
        let (map, stack, jump, _, _) = make_standard_bindings();
        let cfg = PlayerRouterConfig::new(
            2,
            JoinOnPressPolicy::AnyDevice,
            DisconnectPolicy::ReleaseSlot,
        )
        .expect("valid config");
        let mut router = PlayerInputRouter::new(cfg, map, stack);

        router.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(3),
            button: GamepadButton::South,
            pressed: true,
        });
        router.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        let snaps1 = router.step_fixed_tick(1, true);
        let p1 = PlayerSlot::new(1).expect("p1");
        let p2 = PlayerSlot::new(2).expect("p2");
        assert_eq!(router.occupied_slot_count(), 2);
        assert!(snaps1[&p1].just_pressed(jump));
        assert!(snaps1[&p2].just_pressed(jump));
        assert_eq!(
            router.slot_info(p1).map(|i| i.assignment),
            Some(DeviceAssignment::Gamepad(GamepadId(3)))
        );
        assert_eq!(
            router.slot_info(p2).map(|i| i.assignment),
            Some(DeviceAssignment::KeyboardMouseExclusive)
        );

        router.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(3) });
        let snaps2 = router.step_fixed_tick(2, true);
        assert!(!snaps2.contains_key(&p1));
        assert!(snaps2.contains_key(&p2));
        assert_eq!(router.first_free_slot(), Some(p1));

        router.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(9),
            button: GamepadButton::South,
            pressed: true,
        });
        let snaps3 = router.step_fixed_tick(3, true);
        assert!(snaps3[&p1].just_pressed(jump));
        assert_eq!(
            router.slot_info(p1).map(|i| i.assignment),
            Some(DeviceAssignment::Gamepad(GamepadId(9)))
        );
    }

    #[test]
    fn dual_run_deterministic_hash_and_pie_rollback() {
        fn run_scenario() -> (u64, [u8; 32], BTreeMap<PlayerSlot, ActionSnapshot>) {
            let (map, stack, _, _, _) = make_standard_bindings();
            let cfg = PlayerRouterConfig::new(
                8,
                JoinOnPressPolicy::AnyDevice,
                DisconnectPolicy::RetainSlot,
            )
            .expect("valid config");
            let mut router = PlayerInputRouter::new(cfg, map, stack);
            let p1 = PlayerSlot::new(1).expect("p1");
            router
                .assign_slot(p1, DeviceAssignment::KeyboardMouseExclusive)
                .expect("assign p1");

            router.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            });
            router.push_raw(RawInputEvent::GamepadButton {
                id: GamepadId(1),
                button: GamepadButton::South,
                pressed: true,
            });
            router.push_raw(RawInputEvent::GamepadButton {
                id: GamepadId(2),
                button: GamepadButton::West,
                pressed: true,
            });
            let _ = router.step_fixed_tick(1, true);

            router.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(1) });
            router.push_raw(RawInputEvent::GamepadAxis {
                id: GamepadId(2),
                axis: GamepadAxis::LeftStickX,
                value: -0.6,
            });
            let _ = router.step_fixed_tick(2, true);

            router.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(1) });
            let final_snaps = router.step_fixed_tick(3, true);
            (
                router.state_hash_u64(),
                router.state_hash_blake3(),
                final_snaps,
            )
        }

        let (h1, b1, s1) = run_scenario();
        let (h2, b2, s2) = run_scenario();
        assert_eq!(h1, h2);
        assert_eq!(b1, b2);
        assert_eq!(s1, s2);

        let (map, stack, jump, _, _) = make_standard_bindings();
        let cfg = PlayerRouterConfig::new(
            4,
            JoinOnPressPolicy::AnyDevice,
            DisconnectPolicy::RetainSlot,
        )
        .expect("valid config");
        let mut router = PlayerInputRouter::new(cfg, map, stack);
        let p1 = PlayerSlot::new(1).expect("p1");
        router
            .assign_slot(p1, DeviceAssignment::KeyboardMouseExclusive)
            .expect("assign p1");

        router.capture_pie_snapshot();
        let pre_pie_hash = router.state_hash_blake3();

        router.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        router.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(42),
            button: GamepadButton::South,
            pressed: true,
        });
        let active_snaps = router.step_fixed_tick(10, true);
        assert!(active_snaps[&p1].is_pressed(jump));
        assert_eq!(router.occupied_slot_count(), 2);

        router.reset_pie_state();
        assert!(!router.snapshot_for_slot(p1).expect("p1").is_pressed(jump));

        router.restore_pie_snapshot();
        assert_eq!(router.occupied_slot_count(), 1);
        assert_eq!(router.state_hash_blake3(), pre_pie_hash);
    }
}
