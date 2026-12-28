use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const MATCHMAKING_LOBBY_READINESS_FSM_HASH_DOMAIN: &[u8] =
    b"unbound.net.matchmaking_lobby_readiness_fsm.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LobbyPeerId(pub u64);

impl LobbyPeerId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for LobbyPeerId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for LobbyPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lobby_peer#{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LobbyPhase {
    WaitingForPlayers,
    Countdown { remaining_ms: u32 },
    Launching,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LobbyConfig {
    pub min_players: usize,
    pub max_players: usize,
    pub countdown_ms: u32,
    pub lock_threshold_ms: u32,
}

impl LobbyConfig {
    pub fn validate(&self) -> Result<(), LobbyError> {
        if self.min_players == 0 {
            return Err(LobbyError::InvalidConfig(
                "min_players must be greater than zero",
            ));
        }
        if self.min_players > self.max_players {
            return Err(LobbyError::InvalidConfig(
                "min_players must not exceed max_players",
            ));
        }
        if self.max_players > usize::from(u16::MAX) {
            return Err(LobbyError::InvalidConfig(
                "max_players must not exceed u16::MAX",
            ));
        }
        if self.countdown_ms == 0 {
            return Err(LobbyError::InvalidConfig(
                "countdown_ms must be greater than zero",
            ));
        }
        if self.lock_threshold_ms > self.countdown_ms {
            return Err(LobbyError::InvalidConfig(
                "lock_threshold_ms must not exceed countdown_ms",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LobbyMember {
    pub id: LobbyPeerId,
    pub seat_index: u16,
    pub ready: bool,
    pub is_host: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LobbyError {
    InvalidConfig(&'static str),
    LobbyFull,
    DuplicatePeer(LobbyPeerId),
    UnknownPeer(LobbyPeerId),
    CountdownLocked,
}

impl fmt::Display for LobbyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid lobby configuration: {reason}"),
            Self::LobbyFull => write!(f, "lobby has reached max_players capacity"),
            Self::DuplicatePeer(peer) => write!(f, "peer already in lobby: {peer}"),
            Self::UnknownPeer(peer) => write!(f, "unknown lobby peer: {peer}"),
            Self::CountdownLocked => {
                write!(f, "lobby countdown is locked and cannot be modified")
            }
        }
    }
}

impl Error for LobbyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatchmakingLobbyPieSnapshot {
    config: LobbyConfig,
    phase: LobbyPhase,
    host: Option<LobbyPeerId>,
    members: BTreeMap<LobbyPeerId, LobbyMember>,
    occupied_seats: BTreeSet<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchmakingLobbyReadinessFsm {
    config: LobbyConfig,
    phase: LobbyPhase,
    host: Option<LobbyPeerId>,
    members: BTreeMap<LobbyPeerId, LobbyMember>,
    occupied_seats: BTreeSet<u16>,
    pie_snapshot: Option<Box<MatchmakingLobbyPieSnapshot>>,
}

impl MatchmakingLobbyReadinessFsm {
    pub fn new(config: LobbyConfig) -> Result<Self, LobbyError> {
        config.validate()?;
        Ok(Self {
            config,
            phase: LobbyPhase::WaitingForPlayers,
            host: None,
            members: BTreeMap::new(),
            occupied_seats: BTreeSet::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> LobbyConfig {
        self.config
    }

    #[must_use]
    pub const fn phase(&self) -> LobbyPhase {
        self.phase
    }

    #[must_use]
    pub const fn host(&self) -> Option<LobbyPeerId> {
        self.host
    }

    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    #[must_use]
    pub fn ready_count(&self) -> usize {
        self.members.values().filter(|member| member.ready).count()
    }

    #[must_use]
    pub fn member(&self, peer: LobbyPeerId) -> Option<LobbyMember> {
        self.members.get(&peer).copied()
    }

    #[must_use]
    pub fn members_by_seat(&self) -> Vec<LobbyMember> {
        let mut list: Vec<LobbyMember> = self.members.values().copied().collect();
        list.sort_by_key(|member| (member.seat_index, member.id));
        list
    }

    #[must_use]
    pub const fn is_countdown_locked(&self) -> bool {
        match self.phase {
            LobbyPhase::WaitingForPlayers => false,
            LobbyPhase::Countdown { remaining_ms } => remaining_ms <= self.config.lock_threshold_ms,
            LobbyPhase::Launching => true,
        }
    }

    pub fn join(&mut self, peer: LobbyPeerId) -> Result<u16, LobbyError> {
        if self.members.contains_key(&peer) {
            return Err(LobbyError::DuplicatePeer(peer));
        }
        if self.members.len() >= self.config.max_players {
            return Err(LobbyError::LobbyFull);
        }
        if self.is_countdown_locked() {
            return Err(LobbyError::CountdownLocked);
        }

        let seat_index = self
            .allocate_lowest_free_seat()
            .ok_or(LobbyError::LobbyFull)?;
        let is_host = self.host.is_none();
        if is_host {
            self.host = Some(peer);
        }

        self.occupied_seats.insert(seat_index);
        self.members.insert(
            peer,
            LobbyMember {
                id: peer,
                seat_index,
                ready: false,
                is_host,
            },
        );

        if matches!(self.phase, LobbyPhase::Countdown { .. }) {
            self.phase = LobbyPhase::WaitingForPlayers;
        }

        Ok(seat_index)
    }

    pub fn leave(&mut self, peer: LobbyPeerId) -> Result<Option<LobbyPeerId>, LobbyError> {
        let removed = self
            .members
            .remove(&peer)
            .ok_or(LobbyError::UnknownPeer(peer))?;
        self.occupied_seats.remove(&removed.seat_index);

        let successor_host = if removed.is_host {
            let next_host = self
                .members
                .values()
                .min_by_key(|member| (member.seat_index, member.id))
                .map(|member| member.id);
            self.host = next_host;
            if let Some(next_host_id) = next_host
                && let Some(member) = self.members.get_mut(&next_host_id)
            {
                member.is_host = true;
            }
            next_host
        } else {
            None
        };

        self.refresh_phase_after_membership_change();
        Ok(successor_host)
    }

    pub fn set_ready(&mut self, peer: LobbyPeerId, ready: bool) -> Result<(), LobbyError> {
        if !self.members.contains_key(&peer) {
            return Err(LobbyError::UnknownPeer(peer));
        }

        if !ready && self.is_countdown_locked() {
            return Err(LobbyError::CountdownLocked);
        }

        if let Some(member) = self.members.get_mut(&peer) {
            member.ready = ready;
        }

        match self.phase {
            LobbyPhase::WaitingForPlayers => {
                if self.can_start_countdown() {
                    self.phase = LobbyPhase::Countdown {
                        remaining_ms: self.config.countdown_ms,
                    };
                }
            }
            LobbyPhase::Countdown { .. } => {
                if !self.can_start_countdown() {
                    self.phase = LobbyPhase::WaitingForPlayers;
                }
            }
            LobbyPhase::Launching => {}
        }

        Ok(())
    }

    pub fn step(&mut self, dt_ms: u32) -> LobbyPhase {
        match self.phase {
            LobbyPhase::WaitingForPlayers => LobbyPhase::WaitingForPlayers,
            LobbyPhase::Countdown { remaining_ms } => {
                if !self.can_start_countdown() {
                    self.phase = LobbyPhase::WaitingForPlayers;
                    return self.phase;
                }
                let next_remaining = remaining_ms.saturating_sub(dt_ms);
                self.phase = if next_remaining == 0 {
                    LobbyPhase::Launching
                } else {
                    LobbyPhase::Countdown {
                        remaining_ms: next_remaining,
                    }
                };
                self.phase
            }
            LobbyPhase::Launching => LobbyPhase::Launching,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MATCHMAKING_LOBBY_READINESS_FSM_HASH_DOMAIN);
        hasher.write_u64(self.config.min_players as u64);
        hasher.write_u64(self.config.max_players as u64);
        hasher.write_u32(self.config.countdown_ms);
        hasher.write_u32(self.config.lock_threshold_ms);

        let (phase_tag, remaining_ms) = match self.phase {
            LobbyPhase::WaitingForPlayers => (0_u8, 0_u32),
            LobbyPhase::Countdown { remaining_ms } => (1_u8, remaining_ms),
            LobbyPhase::Launching => (2_u8, 0_u32),
        };
        hasher.write_bytes(&[phase_tag]);
        hasher.write_u32(remaining_ms);

        hasher.write_bool(self.host.is_some());
        hasher.write_u64(self.host.map_or(0, LobbyPeerId::raw));

        hasher.write_u64(self.members.len() as u64);
        for member in self.members.values() {
            hasher.write_u64(member.id.0);
            hasher.write_bytes(&member.seat_index.to_le_bytes());
            hasher.write_bool(member.ready);
            hasher.write_bool(member.is_host);
        }

        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.phase = LobbyPhase::WaitingForPlayers;
        self.host = None;
        self.members.clear();
        self.occupied_seats.clear();
    }

    fn allocate_lowest_free_seat(&self) -> Option<u16> {
        for raw_seat in 0..self.config.max_players {
            let seat = u16::try_from(raw_seat).ok()?;
            if !self.occupied_seats.contains(&seat) {
                return Some(seat);
            }
        }
        None
    }

    fn can_start_countdown(&self) -> bool {
        self.members.len() >= self.config.min_players
            && self.members.values().all(|member| member.ready)
    }

    fn refresh_phase_after_membership_change(&mut self) {
        match self.phase {
            LobbyPhase::WaitingForPlayers => {
                if self.can_start_countdown() {
                    self.phase = LobbyPhase::Countdown {
                        remaining_ms: self.config.countdown_ms,
                    };
                }
            }
            LobbyPhase::Countdown { .. } => {
                if !self.can_start_countdown() {
                    self.phase = LobbyPhase::WaitingForPlayers;
                }
            }
            LobbyPhase::Launching => {}
        }
    }
}

impl PieParticipant for MatchmakingLobbyReadinessFsm {
    fn participant_name(&self) -> &'static str {
        "net_matchmaking_lobby_readiness_fsm"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(MatchmakingLobbyPieSnapshot {
            config: self.config,
            phase: self.phase,
            host: self.host,
            members: self.members.clone(),
            occupied_seats: self.occupied_seats.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.phase = snapshot.phase;
            self.host = snapshot.host;
            self.members = snapshot.members;
            self.occupied_seats = snapshot.occupied_seats;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_test_config() -> LobbyConfig {
        LobbyConfig {
            min_players: 2,
            max_players: 4,
            countdown_ms: 5_000,
            lock_threshold_ms: 1_000,
        }
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        let base = default_test_config();
        assert_eq!(base.validate(), Ok(()));

        assert!(matches!(
            MatchmakingLobbyReadinessFsm::new(LobbyConfig {
                min_players: 0,
                ..base
            }),
            Err(LobbyError::InvalidConfig(_))
        ));
        assert!(matches!(
            MatchmakingLobbyReadinessFsm::new(LobbyConfig {
                min_players: 5,
                max_players: 4,
                ..base
            }),
            Err(LobbyError::InvalidConfig(_))
        ));
        assert!(matches!(
            MatchmakingLobbyReadinessFsm::new(LobbyConfig {
                countdown_ms: 0,
                lock_threshold_ms: 0,
                ..base
            }),
            Err(LobbyError::InvalidConfig(_))
        ));
        assert!(matches!(
            MatchmakingLobbyReadinessFsm::new(LobbyConfig {
                countdown_ms: 2_000,
                lock_threshold_ms: 2_001,
                ..base
            }),
            Err(LobbyError::InvalidConfig(_))
        ));
    }

    #[test]
    fn join_leave_duplicate_unknown_and_capacity_guards() {
        let config = LobbyConfig {
            min_players: 2,
            max_players: 2,
            countdown_ms: 3_000,
            lock_threshold_ms: 500,
        };
        let mut fsm = MatchmakingLobbyReadinessFsm::new(config).expect("valid config");
        let p1 = LobbyPeerId::new(10);
        let p2 = LobbyPeerId::new(20);
        let p3 = LobbyPeerId::new(30);

        assert_eq!(fsm.join(p1), Ok(0));
        assert_eq!(fsm.host(), Some(p1));
        assert_eq!(fsm.join(p1), Err(LobbyError::DuplicatePeer(p1)));
        assert_eq!(fsm.join(p2), Ok(1));
        assert_eq!(fsm.join(p3), Err(LobbyError::LobbyFull));
        assert_eq!(fsm.leave(p3), Err(LobbyError::UnknownPeer(p3)));
        assert_eq!(fsm.set_ready(p3, true), Err(LobbyError::UnknownPeer(p3)));
    }

    #[test]
    fn countdown_starts_locks_aborts_and_launches_deterministically() {
        let mut fsm =
            MatchmakingLobbyReadinessFsm::new(default_test_config()).expect("valid config");
        let p1 = LobbyPeerId::new(1);
        let p2 = LobbyPeerId::new(2);

        assert_eq!(fsm.join(p1), Ok(0));
        assert_eq!(fsm.set_ready(p1, true), Ok(()));
        assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);

        assert_eq!(fsm.join(p2), Ok(1));
        assert_eq!(fsm.set_ready(p2, true), Ok(()));
        assert_eq!(
            fsm.phase(),
            LobbyPhase::Countdown {
                remaining_ms: 5_000
            }
        );

        assert_eq!(
            fsm.step(2_000),
            LobbyPhase::Countdown {
                remaining_ms: 3_000
            }
        );
        assert_eq!(fsm.set_ready(p2, false), Ok(()));
        assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);

        assert_eq!(fsm.set_ready(p2, true), Ok(()));
        assert_eq!(
            fsm.phase(),
            LobbyPhase::Countdown {
                remaining_ms: 5_000
            }
        );

        assert_eq!(
            fsm.step(4_000),
            LobbyPhase::Countdown {
                remaining_ms: 1_000
            }
        );
        assert!(fsm.is_countdown_locked());
        assert_eq!(fsm.set_ready(p1, false), Err(LobbyError::CountdownLocked));
        assert_eq!(
            fsm.phase(),
            LobbyPhase::Countdown {
                remaining_ms: 1_000
            }
        );

        assert_eq!(fsm.step(1_000), LobbyPhase::Launching);
        assert_eq!(fsm.step(500), LobbyPhase::Launching);
    }

    #[test]
    fn host_migration_follows_seat_index_order_and_clears_when_empty() {
        let mut fsm =
            MatchmakingLobbyReadinessFsm::new(default_test_config()).expect("valid config");
        let p_high = LobbyPeerId::new(900);
        let p_mid = LobbyPeerId::new(500);
        let p_low = LobbyPeerId::new(100);

        assert_eq!(fsm.join(p_high), Ok(0));
        assert_eq!(fsm.join(p_mid), Ok(1));
        assert_eq!(fsm.join(p_low), Ok(2));
        assert_eq!(fsm.host(), Some(p_high));

        assert_eq!(fsm.leave(p_high), Ok(Some(p_mid)));
        assert_eq!(fsm.host(), Some(p_mid));
        assert!(fsm.member(p_mid).expect("p_mid present").is_host);

        assert_eq!(fsm.leave(p_low), Ok(None));
        assert_eq!(fsm.host(), Some(p_mid));

        assert_eq!(fsm.leave(p_mid), Ok(None));
        assert_eq!(fsm.host(), None);
        assert_eq!(fsm.member_count(), 0);
    }

    #[test]
    fn step_handles_zero_and_u32_max_without_overflow() {
        let mut fsm =
            MatchmakingLobbyReadinessFsm::new(default_test_config()).expect("valid config");
        let p1 = LobbyPeerId::new(1);
        let p2 = LobbyPeerId::new(2);

        fsm.join(p1).expect("join p1");
        fsm.join(p2).expect("join p2");
        fsm.set_ready(p1, true).expect("ready p1");
        fsm.set_ready(p2, true).expect("ready p2");

        assert_eq!(
            fsm.step(0),
            LobbyPhase::Countdown {
                remaining_ms: 5_000
            }
        );
        assert_eq!(fsm.step(u32::MAX), LobbyPhase::Launching);
    }

    #[test]
    fn reset_for_pie_restores_initial_hash_and_empty_state() {
        let mut fsm =
            MatchmakingLobbyReadinessFsm::new(default_test_config()).expect("valid config");
        let initial_hash = fsm.state_hash();

        let p1 = LobbyPeerId::new(1);
        let p2 = LobbyPeerId::new(2);
        fsm.join(p1).expect("join p1");
        fsm.join(p2).expect("join p2");
        fsm.set_ready(p1, true).expect("ready p1");
        fsm.set_ready(p2, true).expect("ready p2");
        let _ = fsm.step(2_500);
        assert_ne!(fsm.state_hash(), initial_hash);

        fsm.reset_for_pie();
        assert_eq!(fsm.phase(), LobbyPhase::WaitingForPlayers);
        assert_eq!(fsm.host(), None);
        assert_eq!(fsm.member_count(), 0);
        assert_eq!(fsm.state_hash(), initial_hash);
    }
}
