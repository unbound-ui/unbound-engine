use unbound_engine_core::LayeredWorldHash;

use crate::types::{MAX_PLAYER_INPUT_BYTES, NetError, NetInputBytes, PlayerHandle};

const PACKET_MAGIC: [u8; 4] = *b"UBNT";
const PACKET_VERSION: u8 = 1;

const TAG_INPUT: u8 = 1;
const TAG_CHECKSUM_HEARTBEAT: u8 = 2;
const TAG_DESYNC_PROBE_REQUEST: u8 = 3;
const TAG_LAYERED_CHECKSUM: u8 = 4;

const HEADER_BYTES: usize = 6; // 4-byte magic + 1-byte version + 1-byte tag

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputAckEntry {
    pub tick: u64,
    pub input: NetInputBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedundantInputPacket {
    pub sender: PlayerHandle,
    pub ack_tick: Option<u64>,
    pub local_frame_advantage: i16,
    pub entries: Vec<InputAckEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChecksumHeartbeat {
    pub tick: u64,
    pub world_hash_u64: u64,
    pub world_hash_prefix: [u8; 8],
}

impl ChecksumHeartbeat {
    #[must_use]
    pub fn from_layered(tick: u64, layered: &LayeredWorldHash) -> Self {
        let mut prefix = [0_u8; 8];
        prefix.copy_from_slice(&layered.world_hash[0..8]);
        let world_hash_u64 = u64::from_le_bytes(prefix);
        Self {
            tick,
            world_hash_u64,
            world_hash_prefix: prefix,
        }
    }

    #[must_use]
    pub const fn matches(&self, other: &Self) -> bool {
        self.tick == other.tick
            && self.world_hash_u64 == other.world_hash_u64
            && self.world_hash_prefix[0] == other.world_hash_prefix[0]
            && self.world_hash_prefix[1] == other.world_hash_prefix[1]
            && self.world_hash_prefix[2] == other.world_hash_prefix[2]
            && self.world_hash_prefix[3] == other.world_hash_prefix[3]
            && self.world_hash_prefix[4] == other.world_hash_prefix[4]
            && self.world_hash_prefix[5] == other.world_hash_prefix[5]
            && self.world_hash_prefix[6] == other.world_hash_prefix[6]
            && self.world_hash_prefix[7] == other.world_hash_prefix[7]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayeredChecksumExchange {
    pub tick: u64,
    pub layered: LayeredWorldHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetPacket {
    Input(RedundantInputPacket),
    ChecksumHeartbeat(ChecksumHeartbeat),
    DesyncProbeRequest { tick: u64 },
    LayeredChecksum(LayeredChecksumExchange),
}

impl NetPacket {
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Input(packet) => {
                let ack_len = if packet.ack_tick.is_some() { 9 } else { 1 };
                let entries_len: usize = packet
                    .entries
                    .iter()
                    .map(|entry| 9 + entry.input.len())
                    .sum();
                HEADER_BYTES + 1 + ack_len + 2 + 2 + entries_len
            }
            Self::ChecksumHeartbeat(_) => HEADER_BYTES + 8 + 8 + 8,
            Self::DesyncProbeRequest { .. } => HEADER_BYTES + 8,
            Self::LayeredChecksum(_) => HEADER_BYTES + 8 + 32 * 7,
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.reserve(self.encoded_len());
        out.extend_from_slice(&PACKET_MAGIC);
        out.push(PACKET_VERSION);
        match self {
            Self::Input(packet) => {
                out.push(TAG_INPUT);
                out.push(packet.sender.0);
                match packet.ack_tick {
                    Some(tick) => {
                        out.push(1);
                        out.extend_from_slice(&tick.to_le_bytes());
                    }
                    None => {
                        out.push(0);
                    }
                }
                out.extend_from_slice(&packet.local_frame_advantage.to_le_bytes());
                out.extend_from_slice(&(packet.entries.len() as u16).to_le_bytes());
                for entry in &packet.entries {
                    out.extend_from_slice(&entry.tick.to_le_bytes());
                    out.push(entry.input.len() as u8);
                    out.extend_from_slice(entry.input.as_slice());
                }
            }
            Self::ChecksumHeartbeat(hb) => {
                out.push(TAG_CHECKSUM_HEARTBEAT);
                out.extend_from_slice(&hb.tick.to_le_bytes());
                out.extend_from_slice(&hb.world_hash_u64.to_le_bytes());
                out.extend_from_slice(&hb.world_hash_prefix);
            }
            Self::DesyncProbeRequest { tick } => {
                out.push(TAG_DESYNC_PROBE_REQUEST);
                out.extend_from_slice(&tick.to_le_bytes());
            }
            Self::LayeredChecksum(exchange) => {
                out.push(TAG_LAYERED_CHECKSUM);
                out.extend_from_slice(&exchange.tick.to_le_bytes());
                out.extend_from_slice(&exchange.layered.ecs_hash);
                out.extend_from_slice(&exchange.layered.physics_hash);
                out.extend_from_slice(&exchange.layered.nav_hash);
                out.extend_from_slice(&exchange.layered.input_hash);
                out.extend_from_slice(&exchange.layered.rng_clock_hash);
                out.extend_from_slice(&exchange.layered.animation_hash);
                out.extend_from_slice(&exchange.layered.world_hash);
            }
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NetError> {
        let mut target = Self::DesyncProbeRequest { tick: 0 };
        Self::decode_into(bytes, &mut target)?;
        Ok(target)
    }

    pub fn decode_into(bytes: &[u8], target: &mut Self) -> Result<(), NetError> {
        let mut cursor = ByteCursor::new(bytes);
        let magic = cursor.read_exact::<4>()?;
        if magic != PACKET_MAGIC {
            return Err(NetError::CodecError {
                reason: "invalid packet magic".to_string(),
            });
        }
        let version = cursor.read_u8()?;
        if version != PACKET_VERSION {
            return Err(NetError::CodecError {
                reason: format!("unsupported packet version {version}"),
            });
        }
        let tag = cursor.read_u8()?;
        match tag {
            TAG_INPUT => {
                let sender = PlayerHandle(cursor.read_u8()?);
                let has_ack = cursor.read_u8()?;
                let ack_tick = match has_ack {
                    0 => None,
                    1 => Some(cursor.read_u64()?),
                    _ => {
                        return Err(NetError::CodecError {
                            reason: format!("invalid ack flag {has_ack}"),
                        });
                    }
                };
                let local_frame_advantage = cursor.read_i16()?;
                let entry_count = usize::from(cursor.read_u16()?);

                // Validate all entries and EOF before mutating `target` so errors leave `target` intact.
                let entries_start_offset = cursor.offset;
                for _ in 0..entry_count {
                    let _tick = cursor.read_u64()?;
                    let len = usize::from(cursor.read_u8()?);
                    if len > MAX_PLAYER_INPUT_BYTES {
                        return Err(NetError::InputTooLarge {
                            len,
                            max: MAX_PLAYER_INPUT_BYTES,
                        });
                    }
                    let _ = cursor.read_slice(len)?;
                }
                if !cursor.is_eof() {
                    return Err(NetError::CodecError {
                        reason: "trailing bytes after packet payload".to_string(),
                    });
                }

                let mut read_cursor = ByteCursor {
                    bytes,
                    offset: entries_start_offset,
                };
                match target {
                    Self::Input(existing) => {
                        existing.sender = sender;
                        existing.ack_tick = ack_tick;
                        existing.local_frame_advantage = local_frame_advantage;
                        existing.entries.clear();
                        existing.entries.reserve(entry_count);
                        for _ in 0..entry_count {
                            let tick = read_cursor.read_u64()?;
                            let len = usize::from(read_cursor.read_u8()?);
                            let slice = read_cursor.read_slice(len)?;
                            let input = NetInputBytes::from_slice(slice)?;
                            existing.entries.push(InputAckEntry { tick, input });
                        }
                    }
                    _ => {
                        let mut entries = Vec::with_capacity(entry_count);
                        for _ in 0..entry_count {
                            let tick = read_cursor.read_u64()?;
                            let len = usize::from(read_cursor.read_u8()?);
                            let slice = read_cursor.read_slice(len)?;
                            let input = NetInputBytes::from_slice(slice)?;
                            entries.push(InputAckEntry { tick, input });
                        }
                        *target = Self::Input(RedundantInputPacket {
                            sender,
                            ack_tick,
                            local_frame_advantage,
                            entries,
                        });
                    }
                }
                Ok(())
            }
            TAG_CHECKSUM_HEARTBEAT => {
                let tick = cursor.read_u64()?;
                let world_hash_u64 = cursor.read_u64()?;
                let world_hash_prefix = cursor.read_exact::<8>()?;
                if !cursor.is_eof() {
                    return Err(NetError::CodecError {
                        reason: "trailing bytes after packet payload".to_string(),
                    });
                }
                *target = Self::ChecksumHeartbeat(ChecksumHeartbeat {
                    tick,
                    world_hash_u64,
                    world_hash_prefix,
                });
                Ok(())
            }
            TAG_DESYNC_PROBE_REQUEST => {
                let tick = cursor.read_u64()?;
                if !cursor.is_eof() {
                    return Err(NetError::CodecError {
                        reason: "trailing bytes after packet payload".to_string(),
                    });
                }
                *target = Self::DesyncProbeRequest { tick };
                Ok(())
            }
            TAG_LAYERED_CHECKSUM => {
                let tick = cursor.read_u64()?;
                let ecs_hash = cursor.read_exact::<32>()?;
                let physics_hash = cursor.read_exact::<32>()?;
                let nav_hash = cursor.read_exact::<32>()?;
                let input_hash = cursor.read_exact::<32>()?;
                let rng_clock_hash = cursor.read_exact::<32>()?;
                let animation_hash = cursor.read_exact::<32>()?;
                let world_hash = cursor.read_exact::<32>()?;
                if !cursor.is_eof() {
                    return Err(NetError::CodecError {
                        reason: "trailing bytes after packet payload".to_string(),
                    });
                }
                *target = Self::LayeredChecksum(LayeredChecksumExchange {
                    tick,
                    layered: LayeredWorldHash {
                        ecs_hash,
                        physics_hash,
                        nav_hash,
                        input_hash,
                        rng_clock_hash,
                        animation_hash,
                        world_hash,
                    },
                });
                Ok(())
            }
            _ => Err(NetError::CodecError {
                reason: format!("unknown packet tag {tag}"),
            }),
        }
    }
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], NetError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| NetError::CodecError {
                reason: "cursor length overflow".to_string(),
            })?;
        if end > self.bytes.len() {
            return Err(NetError::CodecError {
                reason: "unexpected end of packet buffer".to_string(),
            });
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], NetError> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, NetError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, NetError> {
        Ok(u16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_i16(&mut self) -> Result<i16, NetError> {
        Ok(i16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_u64(&mut self) -> Result<u64, NetError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::LayeredWorldHash;

    use super::{
        ChecksumHeartbeat, InputAckEntry, LayeredChecksumExchange, NetPacket, RedundantInputPacket,
    };
    use crate::types::{NetError, NetInputBytes, PlayerHandle};

    #[test]
    fn all_packet_variants_roundtrip_deterministically() {
        let layered =
            LayeredWorldHash::from_layers([1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]);
        let packets = vec![
            NetPacket::Input(RedundantInputPacket {
                sender: PlayerHandle(1),
                ack_tick: Some(42),
                local_frame_advantage: -3,
                entries: vec![
                    InputAckEntry {
                        tick: 43,
                        input: NetInputBytes::from_slice(&[0xAA, 0xBB]).unwrap(),
                    },
                    InputAckEntry {
                        tick: 44,
                        input: NetInputBytes::empty(),
                    },
                ],
            }),
            NetPacket::ChecksumHeartbeat(ChecksumHeartbeat::from_layered(60, &layered)),
            NetPacket::DesyncProbeRequest { tick: 60 },
            NetPacket::LayeredChecksum(LayeredChecksumExchange { tick: 60, layered }),
        ];

        let mut wire_buf = Vec::with_capacity(256);
        let mut decoded_target = NetPacket::Input(RedundantInputPacket {
            sender: PlayerHandle(0),
            ack_tick: None,
            local_frame_advantage: 0,
            entries: Vec::with_capacity(16),
        });

        for pkt in packets {
            let bytes = pkt.encode();
            pkt.encode_into(&mut wire_buf);
            assert_eq!(bytes, wire_buf);
            assert_eq!(bytes.len(), pkt.encoded_len());

            let decoded = NetPacket::decode(&bytes).unwrap();
            assert_eq!(pkt, decoded);

            NetPacket::decode_into(&wire_buf, &mut decoded_target).unwrap();
            assert_eq!(pkt, decoded_target);
        }
    }

    #[test]
    fn decode_rejects_corrupted_or_truncated_buffers() {
        assert!(matches!(
            NetPacket::decode(b"BAD!"),
            Err(NetError::CodecError { .. })
        ));
        let valid = NetPacket::DesyncProbeRequest { tick: 10 }.encode();
        assert!(matches!(
            NetPacket::decode(&valid[..valid.len() - 1]),
            Err(NetError::CodecError { .. })
        ));
    }
}
