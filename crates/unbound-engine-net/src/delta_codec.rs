use std::collections::BTreeMap;

use unbound_engine_core::{
    HashLayer, KeyframeSnapshot, LayerSnapshotBlob, LayeredWorldHash, blake3_hash,
};

use crate::types::{NetError, PPM_SCALE};

pub const DELTA_BYTES_MAGIC: [u8; 2] = *b"UD";
pub const DELTA_SNAPSHOT_MAGIC: [u8; 4] = *b"UBDS";
pub const DELTA_CODEC_VERSION: u8 = 1;
pub const SMALLEST_THREE_QUAT_BITS: u8 = 48;
pub const SMALLEST_THREE_QUAT_BYTES: usize = 6;
pub const DEFAULT_MAX_DECODED_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_SNAPSHOT_LAYERS: usize = 16;
pub const QUAT_FIXED_SCALE: i64 = 1_000_000_000;

const QUAT_FIXED_SCALE_I128: i128 = QUAT_FIXED_SCALE as i128;
const QUAT_FIXED_SCALE_SQ_U128: u128 = (QUAT_FIXED_SCALE as u128) * (QUAT_FIXED_SCALE as u128);
const INV_SQRT2_FIXED_I128: i128 = 707_106_781;
const QUAT_COMPONENT_BITS: u8 = 15;
const QUAT_COMPONENT_MAX: u16 = 32_766;
const QUAT_COMPONENT_MAX_I128: i128 = QUAT_COMPONENT_MAX as i128;
const MAX_VARINT_BYTES: usize = 10;
const CTRL_EXT_ZERO_RUN: u8 = 0x00;
const CTRL_SHORT_ZERO_MAX: u8 = 0x3F;
const CTRL_PAIR_ZERO_FLAG: u8 = 0x40;
const CTRL_PAIR_ZERO_MAX: usize = 0x3F;
const CTRL_EXT_LITERAL_RUN: u8 = 0x80;
const CTRL_SHORT_LITERAL_MAX: usize = 0x7F;
const HASH_PREFIX_BYTES: usize = 4;
const MAX_PARTICIPANT_NAME_BYTES: usize = 256;

fn codec_err(reason: impl Into<String>) -> NetError {
    NetError::CodecError {
        reason: reason.into(),
    }
}

fn bit_mask_u64(bit_count: u8) -> u64 {
    if bit_count == 64 {
        u64::MAX
    } else {
        (1_u64 << bit_count) - 1
    }
}

fn bit_mask_u32(bit_count: u8) -> u32 {
    if bit_count == 32 {
        u32::MAX
    } else {
        (1_u32 << bit_count) - 1
    }
}

fn div_round_nearest_i128(numerator: i128, denominator: i128) -> i128 {
    debug_assert!(denominator > 0);
    let half = denominator / 2;
    if numerator >= 0 {
        (numerator + half) / denominator
    } else {
        (numerator - half) / denominator
    }
}

fn f32_to_scaled_i64(value: f32, scale: f64, label: &str) -> Result<i64, NetError> {
    if !value.is_finite() {
        return Err(codec_err(format!("{label} must be finite, got {value}")));
    }
    let scaled = f64::from(value) * scale;
    let rounded = if scaled >= 0.0 {
        (scaled + 0.5).floor()
    } else {
        (scaled - 0.5).ceil()
    };
    if !rounded.is_finite() || rounded < (i64::MIN as f64) || rounded > (i64::MAX as f64) {
        return Err(codec_err(format!(
            "{label} overflows fixed-point i64 range"
        )));
    }
    Ok(rounded as i64)
}

fn hash_layer_to_u8(layer: HashLayer) -> u8 {
    match layer {
        HashLayer::Ecs => 0,
        HashLayer::Physics => 1,
        HashLayer::Nav => 2,
        HashLayer::Input => 3,
        HashLayer::RngClock => 4,
        HashLayer::Animation => 5,
    }
}

fn hash_layer_from_u8(tag: u8) -> Result<HashLayer, NetError> {
    match tag {
        0 => Ok(HashLayer::Ecs),
        1 => Ok(HashLayer::Physics),
        2 => Ok(HashLayer::Nav),
        3 => Ok(HashLayer::Input),
        4 => Ok(HashLayer::RngClock),
        5 => Ok(HashLayer::Animation),
        other => Err(codec_err(format!("unknown HashLayer tag {other}"))),
    }
}

#[derive(Debug, Clone, Default)]
pub struct BitWriter {
    buf: Vec<u8>,
    pending: u128,
    pending_bits: u32,
    total_bits: usize,
}

impl BitWriter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity_bytes(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            pending: 0,
            pending_bits: 0,
            total_bits: 0,
        }
    }

    #[must_use]
    pub fn bit_len(&self) -> usize {
        self.total_bits
    }

    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.total_bits.div_ceil(8)
    }

    pub fn write_bits(&mut self, value: u64, bit_count: u8) -> Result<(), NetError> {
        if bit_count > 64 {
            return Err(codec_err(format!(
                "bit_count {bit_count} exceeds maximum 64 bits"
            )));
        }
        if bit_count == 0 {
            return Ok(());
        }
        let masked = u128::from(value & bit_mask_u64(bit_count));
        self.pending |= masked << self.pending_bits;
        self.pending_bits += u32::from(bit_count);
        self.total_bits = self
            .total_bits
            .checked_add(usize::from(bit_count))
            .ok_or_else(|| codec_err("bit writer length overflowed usize"))?;

        while self.pending_bits >= 8 {
            self.buf.push((self.pending & 0xFF) as u8);
            self.pending >>= 8;
            self.pending_bits -= 8;
        }
        Ok(())
    }

    pub fn write_bool(&mut self, value: bool) -> Result<(), NetError> {
        self.write_bits(u64::from(value), 1)
    }

    pub fn write_u8(&mut self, value: u8) -> Result<(), NetError> {
        if self.pending_bits == 0 {
            self.buf.push(value);
            self.total_bits = self
                .total_bits
                .checked_add(8)
                .ok_or_else(|| codec_err("bit writer length overflowed usize"))?;
            Ok(())
        } else {
            self.write_bits(u64::from(value), 8)
        }
    }

    pub fn write_u16(&mut self, value: u16) -> Result<(), NetError> {
        self.write_bits(u64::from(value), 16)
    }

    pub fn write_u32(&mut self, value: u32) -> Result<(), NetError> {
        self.write_bits(u64::from(value), 32)
    }

    pub fn write_u64(&mut self, value: u64) -> Result<(), NetError> {
        self.write_bits(value, 64)
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        if self.pending_bits == 0 {
            let added_bits = bytes
                .len()
                .checked_mul(8)
                .ok_or_else(|| codec_err("bit writer length overflowed usize"))?;
            self.total_bits = self
                .total_bits
                .checked_add(added_bits)
                .ok_or_else(|| codec_err("bit writer length overflowed usize"))?;
            self.buf.extend_from_slice(bytes);
            return Ok(());
        }
        for &byte in bytes {
            self.write_bits(u64::from(byte), 8)?;
        }
        Ok(())
    }

    pub fn write_varint(&mut self, mut value: u64) -> Result<(), NetError> {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            self.write_u8(byte)?;
            if value == 0 {
                return Ok(());
            }
        }
    }

    pub fn align_to_byte(&mut self) {
        if self.pending_bits > 0 {
            let pad_bits = 8 - self.pending_bits;
            self.buf.push((self.pending & 0xFF) as u8);
            self.pending = 0;
            self.pending_bits = 0;
            self.total_bits = self.total_bits.saturating_add(pad_bits as usize);
        }
    }

    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        self.align_to_byte();
        self.buf
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
    total_bits: usize,
}

impl<'a> BitReader<'a> {
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            bit_pos: 0,
            total_bits: bytes.len().saturating_mul(8),
        }
    }

    #[must_use]
    pub const fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    #[must_use]
    pub const fn remaining_bits(&self) -> usize {
        self.total_bits.saturating_sub(self.bit_pos)
    }

    #[must_use]
    pub const fn remaining_bytes(&self) -> usize {
        self.remaining_bits() / 8
    }

    pub fn read_bits(&mut self, bit_count: u8) -> Result<u64, NetError> {
        if bit_count > 64 {
            return Err(codec_err(format!(
                "bit_count {bit_count} exceeds maximum 64 bits"
            )));
        }
        let needed = usize::from(bit_count);
        if needed == 0 {
            return Ok(0);
        }
        if needed > self.remaining_bits() {
            return Err(codec_err(format!(
                "unexpected EOF while reading {needed} bits (remaining {})",
                self.remaining_bits()
            )));
        }

        let mut acc: u64 = 0;
        let mut written: u32 = 0;
        let mut remaining = needed;

        while remaining > 0 {
            let byte_idx = self.bit_pos / 8;
            let bit_offset = (self.bit_pos % 8) as u32;
            let avail_in_byte = (8 - bit_offset) as usize;
            let take = remaining.min(avail_in_byte);
            let mask = ((1_u16 << take) - 1) as u8;
            let chunk = (self.bytes[byte_idx] >> bit_offset) & mask;
            acc |= u64::from(chunk) << written;
            written += take as u32;
            self.bit_pos += take;
            remaining -= take;
        }
        Ok(acc)
    }

    pub fn read_bool(&mut self) -> Result<bool, NetError> {
        Ok(self.read_bits(1)? != 0)
    }

    pub fn read_u8(&mut self) -> Result<u8, NetError> {
        if self.bit_pos.is_multiple_of(8) {
            if self.remaining_bits() < 8 {
                return Err(codec_err(format!(
                    "unexpected EOF while reading u8 (remaining {} bits)",
                    self.remaining_bits()
                )));
            }
            let byte = self.bytes[self.bit_pos / 8];
            self.bit_pos += 8;
            Ok(byte)
        } else {
            Ok(self.read_bits(8)? as u8)
        }
    }

    pub fn read_u16(&mut self) -> Result<u16, NetError> {
        Ok(self.read_bits(16)? as u16)
    }

    pub fn read_u32(&mut self) -> Result<u32, NetError> {
        Ok(self.read_bits(32)? as u32)
    }

    pub fn read_u64(&mut self) -> Result<u64, NetError> {
        self.read_bits(64)
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, NetError> {
        let needed_bits = len
            .checked_mul(8)
            .ok_or_else(|| codec_err(format!("byte length {len} overflowed bit count")))?;
        if needed_bits > self.remaining_bits() {
            return Err(codec_err(format!(
                "unexpected EOF while reading {len} bytes (remaining {} bytes)",
                self.remaining_bytes()
            )));
        }
        if self.bit_pos.is_multiple_of(8) {
            let start = self.bit_pos / 8;
            let end = start + len;
            self.bit_pos += needed_bits;
            return Ok(self.bytes[start..end].to_vec());
        }
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.read_u8()?);
        }
        Ok(out)
    }

    pub fn read_varint(&mut self) -> Result<u64, NetError> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        for byte_index in 0..MAX_VARINT_BYTES {
            let byte = self.read_u8()?;
            if byte_index == MAX_VARINT_BYTES - 1 && byte > 1 {
                return Err(codec_err("varint overflows u64"));
            }
            result |= u64::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(codec_err("unterminated varint exceeding 10 bytes"))
    }

    pub fn align_to_byte(&mut self) -> Result<(), NetError> {
        let rem = self.bit_pos % 8;
        if rem == 0 {
            return Ok(());
        }
        let pad_bits = (8 - rem) as u8;
        let padding = self.read_bits(pad_bits)?;
        if padding != 0 {
            return Err(codec_err(format!(
                "non-zero byte alignment padding bits: {padding:#x}"
            )));
        }
        Ok(())
    }

    pub fn ensure_eof(&mut self) -> Result<(), NetError> {
        self.align_to_byte()?;
        if self.remaining_bits() != 0 {
            return Err(codec_err(format!(
                "unexpected trailing {} bytes after payload",
                self.remaining_bytes()
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScalarRange {
    min_ppm: i64,
    max_ppm: i64,
    bits: u8,
}

impl ScalarRange {
    pub fn from_ppm(min_ppm: i64, max_ppm: i64, bits: u8) -> Result<Self, NetError> {
        if !(1..=32).contains(&bits) {
            return Err(codec_err(format!(
                "quantization bits must be in 1..=32, got {bits}"
            )));
        }
        if min_ppm >= max_ppm {
            return Err(codec_err(format!(
                "invalid scalar range: min_ppm ({min_ppm}) must be less than max_ppm ({max_ppm})"
            )));
        }
        Ok(Self {
            min_ppm,
            max_ppm,
            bits,
        })
    }

    pub fn from_f32(min: f32, max: f32, bits: u8) -> Result<Self, NetError> {
        let min_ppm = f32_to_scaled_i64(min, f64::from(PPM_SCALE), "scalar range min")?;
        let max_ppm = f32_to_scaled_i64(max, f64::from(PPM_SCALE), "scalar range max")?;
        Self::from_ppm(min_ppm, max_ppm, bits)
    }

    #[must_use]
    pub const fn min_ppm(self) -> i64 {
        self.min_ppm
    }

    #[must_use]
    pub const fn max_ppm(self) -> i64 {
        self.max_ppm
    }

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.bits
    }

    #[must_use]
    pub const fn max_raw(self) -> u32 {
        if self.bits == 32 {
            u32::MAX
        } else {
            (1_u32 << self.bits) - 1
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuantizedScalar {
    raw: u32,
    bits: u8,
}

impl QuantizedScalar {
    pub fn from_raw(raw: u32, bits: u8) -> Result<Self, NetError> {
        if !(1..=32).contains(&bits) {
            return Err(codec_err(format!(
                "quantized scalar bits must be in 1..=32, got {bits}"
            )));
        }
        let max_val = bit_mask_u32(bits);
        if raw > max_val {
            return Err(codec_err(format!(
                "quantized scalar raw {raw} exceeds {bits}-bit max {max_val}"
            )));
        }
        Ok(Self { raw, bits })
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.raw
    }

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.bits
    }

    #[must_use]
    pub fn quantize_ppm(value_ppm: i64, range: ScalarRange) -> Self {
        let clamped = value_ppm.clamp(range.min_ppm, range.max_ppm);
        let span = i128::from(range.max_ppm) - i128::from(range.min_ppm);
        let offset = i128::from(clamped) - i128::from(range.min_ppm);
        let max_raw = i128::from(range.max_raw());
        let quantized = div_round_nearest_i128(offset * max_raw, span).clamp(0, max_raw);
        Self {
            raw: quantized as u32,
            bits: range.bits,
        }
    }

    pub fn dequantize_ppm(self, range: ScalarRange) -> Result<i64, NetError> {
        if self.bits != range.bits {
            return Err(codec_err(format!(
                "quantized scalar bit width {} does not match range bit width {}",
                self.bits, range.bits
            )));
        }
        let span = i128::from(range.max_ppm) - i128::from(range.min_ppm);
        let max_raw = i128::from(range.max_raw());
        let offset = div_round_nearest_i128(i128::from(self.raw) * span, max_raw);
        let value = i128::from(range.min_ppm) + offset;
        i64::try_from(value).map_err(|_| codec_err("dequantized scalar overflowed i64"))
    }

    pub fn quantize_f32(value: f32, range: ScalarRange) -> Result<Self, NetError> {
        let value_ppm = f32_to_scaled_i64(value, f64::from(PPM_SCALE), "scalar value")?;
        Ok(Self::quantize_ppm(value_ppm, range))
    }

    pub fn dequantize_f32(self, range: ScalarRange) -> Result<f32, NetError> {
        let ppm = self.dequantize_ppm(range)?;
        Ok((ppm as f64 / f64::from(PPM_SCALE)) as f32)
    }

    pub fn write_to(self, writer: &mut BitWriter) -> Result<(), NetError> {
        writer.write_bits(u64::from(self.raw), self.bits)
    }

    pub fn read_from(reader: &mut BitReader<'_>, bits: u8) -> Result<Self, NetError> {
        if !(1..=32).contains(&bits) {
            return Err(codec_err(format!(
                "quantized scalar bits must be in 1..=32, got {bits}"
            )));
        }
        let raw = reader.read_bits(bits)? as u32;
        Ok(Self { raw, bits })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vec3Range {
    pub x: ScalarRange,
    pub y: ScalarRange,
    pub z: ScalarRange,
}

impl Vec3Range {
    #[must_use]
    pub const fn new(x: ScalarRange, y: ScalarRange, z: ScalarRange) -> Self {
        Self { x, y, z }
    }

    #[must_use]
    pub const fn uniform(range: ScalarRange) -> Self {
        Self {
            x: range,
            y: range,
            z: range,
        }
    }

    #[must_use]
    pub const fn total_bits(self) -> usize {
        self.x.bits as usize + self.y.bits as usize + self.z.bits as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuantizedVec3 {
    pub x: QuantizedScalar,
    pub y: QuantizedScalar,
    pub z: QuantizedScalar,
}

impl QuantizedVec3 {
    #[must_use]
    pub fn quantize_ppm(values_ppm: [i64; 3], range: Vec3Range) -> Self {
        Self {
            x: QuantizedScalar::quantize_ppm(values_ppm[0], range.x),
            y: QuantizedScalar::quantize_ppm(values_ppm[1], range.y),
            z: QuantizedScalar::quantize_ppm(values_ppm[2], range.z),
        }
    }

    pub fn dequantize_ppm(self, range: Vec3Range) -> Result<[i64; 3], NetError> {
        Ok([
            self.x.dequantize_ppm(range.x)?,
            self.y.dequantize_ppm(range.y)?,
            self.z.dequantize_ppm(range.z)?,
        ])
    }

    pub fn quantize_f32(values: [f32; 3], range: Vec3Range) -> Result<Self, NetError> {
        Ok(Self {
            x: QuantizedScalar::quantize_f32(values[0], range.x)?,
            y: QuantizedScalar::quantize_f32(values[1], range.y)?,
            z: QuantizedScalar::quantize_f32(values[2], range.z)?,
        })
    }

    pub fn dequantize_f32(self, range: Vec3Range) -> Result<[f32; 3], NetError> {
        Ok([
            self.x.dequantize_f32(range.x)?,
            self.y.dequantize_f32(range.y)?,
            self.z.dequantize_f32(range.z)?,
        ])
    }

    pub fn write_to(self, writer: &mut BitWriter) -> Result<(), NetError> {
        self.x.write_to(writer)?;
        self.y.write_to(writer)?;
        self.z.write_to(writer)?;
        Ok(())
    }

    pub fn read_from(reader: &mut BitReader<'_>, range: Vec3Range) -> Result<Self, NetError> {
        Ok(Self {
            x: QuantizedScalar::read_from(reader, range.x.bits)?,
            y: QuantizedScalar::read_from(reader, range.y.bits)?,
            z: QuantizedScalar::read_from(reader, range.z.bits)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SmallestThreeQuat {
    largest_index: u8,
    components: [u16; 3],
}

impl SmallestThreeQuat {
    #[must_use]
    pub const fn largest_index(self) -> u8 {
        self.largest_index
    }

    #[must_use]
    pub const fn quantized_components(self) -> [u16; 3] {
        self.components
    }

    pub fn from_fixed(xyzw: [i64; 4]) -> Result<Self, NetError> {
        let norm_sq: u128 = xyzw
            .iter()
            .try_fold(0_u128, |acc, &c| {
                let mag = c.unsigned_abs() as u128;
                mag.checked_mul(mag).and_then(|sq| acc.checked_add(sq))
            })
            .ok_or_else(|| codec_err("quaternion norm squared overflowed u128"))?;
        if norm_sq == 0 {
            return Err(codec_err("zero-length quaternion cannot be quantized"));
        }
        let norm = norm_sq.isqrt();
        if norm == 0 {
            return Err(codec_err("degenerate quaternion norm is zero"));
        }
        let norm_i128 =
            i128::try_from(norm).map_err(|_| codec_err("quaternion norm overflowed i128"))?;

        let mut normalized = [0_i128; 4];
        for (dst, &src) in normalized.iter_mut().zip(xyzw.iter()) {
            *dst = div_round_nearest_i128(i128::from(src) * QUAT_FIXED_SCALE_I128, norm_i128);
        }

        let mut largest_index = 0_usize;
        let mut largest_abs = normalized[0].abs();
        for (idx, &val) in normalized.iter().enumerate().skip(1) {
            let abs_val = val.abs();
            if abs_val > largest_abs {
                largest_abs = abs_val;
                largest_index = idx;
            }
        }

        if normalized[largest_index] < 0 {
            for val in &mut normalized {
                *val = -*val;
            }
        }

        let mut components = [0_u16; 3];
        let mut out_idx = 0_usize;
        for (idx, &val) in normalized.iter().enumerate() {
            if idx == largest_index {
                continue;
            }
            let clamped = val.clamp(-INV_SQRT2_FIXED_I128, INV_SQRT2_FIXED_I128);
            let shifted = clamped + INV_SQRT2_FIXED_I128;
            let span = 2 * INV_SQRT2_FIXED_I128;
            let q = div_round_nearest_i128(shifted * QUAT_COMPONENT_MAX_I128, span)
                .clamp(0, QUAT_COMPONENT_MAX_I128);
            components[out_idx] = q as u16;
            out_idx += 1;
        }

        Ok(Self {
            largest_index: largest_index as u8,
            components,
        })
    }

    pub fn from_xyzw_f32(xyzw: [f32; 4]) -> Result<Self, NetError> {
        let fixed = [
            f32_to_scaled_i64(xyzw[0], QUAT_FIXED_SCALE as f64, "quat.x")?,
            f32_to_scaled_i64(xyzw[1], QUAT_FIXED_SCALE as f64, "quat.y")?,
            f32_to_scaled_i64(xyzw[2], QUAT_FIXED_SCALE as f64, "quat.z")?,
            f32_to_scaled_i64(xyzw[3], QUAT_FIXED_SCALE as f64, "quat.w")?,
        ];
        Self::from_fixed(fixed)
    }

    pub fn to_fixed(self) -> Result<[i64; 4], NetError> {
        if self.largest_index >= 4 {
            return Err(codec_err(format!(
                "invalid quaternion largest_index {}",
                self.largest_index
            )));
        }
        let mut decoded_three = [0_i128; 3];
        let mut sum_sq: u128 = 0;
        let span = 2 * INV_SQRT2_FIXED_I128;

        for (slot, &q) in decoded_three.iter_mut().zip(self.components.iter()) {
            if q > QUAT_COMPONENT_MAX {
                return Err(codec_err(format!(
                    "quantized quaternion component {q} exceeds max {QUAT_COMPONENT_MAX}"
                )));
            }
            let offset = div_round_nearest_i128(i128::from(q) * span, QUAT_COMPONENT_MAX_I128);
            let val = offset - INV_SQRT2_FIXED_I128;
            *slot = val;
            let mag = val.unsigned_abs();
            sum_sq = sum_sq
                .checked_add(mag * mag)
                .ok_or_else(|| codec_err("quaternion component square sum overflowed u128"))?;
        }

        if sum_sq > QUAT_FIXED_SCALE_SQ_U128 {
            return Err(codec_err(
                "corrupted smallest-three quaternion: component squares exceed unit length",
            ));
        }

        let largest = (QUAT_FIXED_SCALE_SQ_U128 - sum_sq).isqrt();
        let largest_i64 = i64::try_from(largest)
            .map_err(|_| codec_err("reconstructed quaternion component overflowed i64"))?;

        let mut xyzw = [0_i64; 4];
        let mut comp_idx = 0_usize;
        for (idx, dst) in xyzw.iter_mut().enumerate() {
            if idx == usize::from(self.largest_index) {
                *dst = largest_i64;
            } else {
                *dst = i64::try_from(decoded_three[comp_idx])
                    .map_err(|_| codec_err("quaternion component overflowed i64"))?;
                comp_idx += 1;
            }
        }
        Ok(xyzw)
    }

    pub fn to_xyzw_f32(self) -> Result<[f32; 4], NetError> {
        let fixed = self.to_fixed()?;
        let inv_scale = QUAT_FIXED_SCALE as f64;
        Ok([
            (fixed[0] as f64 / inv_scale) as f32,
            (fixed[1] as f64 / inv_scale) as f32,
            (fixed[2] as f64 / inv_scale) as f32,
            (fixed[3] as f64 / inv_scale) as f32,
        ])
    }

    #[must_use]
    pub const fn to_packed_u64(self) -> u64 {
        (self.largest_index as u64)
            | ((self.components[0] as u64) << 3)
            | ((self.components[1] as u64) << 18)
            | ((self.components[2] as u64) << 33)
    }

    pub fn from_packed_u64(bits: u64) -> Result<Self, NetError> {
        if (bits >> SMALLEST_THREE_QUAT_BITS) != 0 {
            return Err(codec_err(
                "smallest-three quaternion has non-zero bits above 48-bit boundary",
            ));
        }
        if ((bits >> 2) & 1) != 0 {
            return Err(codec_err(
                "smallest-three quaternion reserved bit must be zero",
            ));
        }
        let largest_index = (bits & 0b11) as u8;
        let comp_mask = (1_u64 << QUAT_COMPONENT_BITS) - 1;
        let c0 = ((bits >> 3) & comp_mask) as u16;
        let c1 = ((bits >> 18) & comp_mask) as u16;
        let c2 = ((bits >> 33) & comp_mask) as u16;
        let candidate = Self {
            largest_index,
            components: [c0, c1, c2],
        };
        let _ = candidate.to_fixed()?;
        Ok(candidate)
    }

    pub fn write_to(self, writer: &mut BitWriter) -> Result<(), NetError> {
        writer.write_bits(self.to_packed_u64(), SMALLEST_THREE_QUAT_BITS)
    }

    pub fn read_from(reader: &mut BitReader<'_>) -> Result<Self, NetError> {
        let bits = reader.read_bits(SMALLEST_THREE_QUAT_BITS)?;
        Self::from_packed_u64(bits)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaCodecConfig {
    pub max_decoded_bytes: usize,
    pub max_layers: usize,
}

impl Default for DeltaCodecConfig {
    fn default() -> Self {
        Self {
            max_decoded_bytes: DEFAULT_MAX_DECODED_BYTES,
            max_layers: DEFAULT_MAX_SNAPSHOT_LAYERS,
        }
    }
}

impl DeltaCodecConfig {
    pub fn new(max_decoded_bytes: usize, max_layers: usize) -> Result<Self, NetError> {
        if max_decoded_bytes == 0 {
            return Err(NetError::InvalidConfig {
                field: "max_decoded_bytes",
                reason: "must be greater than 0".to_owned(),
            });
        }
        if max_layers == 0 {
            return Err(NetError::InvalidConfig {
                field: "max_layers",
                reason: "must be greater than 0".to_owned(),
            });
        }
        Ok(Self {
            max_decoded_bytes,
            max_layers,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeltaSnapshotCodec {
    config: DeltaCodecConfig,
}

impl DeltaSnapshotCodec {
    #[must_use]
    pub const fn new(config: DeltaCodecConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub const fn config(&self) -> DeltaCodecConfig {
        self.config
    }

    pub fn encode_bytes_delta(&self, baseline: &[u8], target: &[u8]) -> Result<Vec<u8>, NetError> {
        if target.len() > self.config.max_decoded_bytes {
            return Err(codec_err(format!(
                "target payload length {} exceeds max_decoded_bytes {}",
                target.len(),
                self.config.max_decoded_bytes
            )));
        }

        let mut writer = BitWriter::with_capacity_bytes(16 + target.len() / 4);
        writer.write_bytes(&DELTA_BYTES_MAGIC)?;
        writer.write_u8(DELTA_CODEC_VERSION)?;
        writer.write_varint(target.len() as u64)?;
        let hash = blake3_hash(target);
        writer.write_bytes(&hash[..HASH_PREFIX_BYTES])?;

        let mut diff = Vec::with_capacity(target.len());
        for (idx, &t_byte) in target.iter().enumerate() {
            let b_byte = baseline.get(idx).copied().unwrap_or(0);
            diff.push(t_byte ^ b_byte);
        }

        let mut cursor = 0_usize;
        let total = diff.len();
        while cursor < total {
            let zero_start = cursor;
            while cursor < total && diff[cursor] == 0 {
                cursor += 1;
            }
            let zero_len = cursor - zero_start;

            if cursor == total {
                write_zero_run(&mut writer, zero_len)?;
                break;
            }

            let lit_start = cursor;
            while cursor < total {
                if diff[cursor] != 0 {
                    cursor += 1;
                    continue;
                }
                let mut z_ahead = 0_usize;
                while cursor + z_ahead < total && diff[cursor + z_ahead] == 0 {
                    z_ahead += 1;
                }
                if cursor + z_ahead == total || z_ahead >= 2 {
                    break;
                }
                cursor += z_ahead;
            }
            let lit_len = cursor - lit_start;

            if lit_len == 1 && zero_len <= CTRL_PAIR_ZERO_MAX {
                let ctrl = CTRL_PAIR_ZERO_FLAG | (zero_len as u8);
                writer.write_u8(ctrl)?;
                writer.write_u8(diff[lit_start])?;
            } else {
                if zero_len > 0 {
                    write_zero_run(&mut writer, zero_len)?;
                }
                write_literal_run(&mut writer, &diff[lit_start..lit_start + lit_len])?;
            }
        }

        Ok(writer.finish())
    }

    pub fn decode_bytes_delta(&self, baseline: &[u8], delta: &[u8]) -> Result<Vec<u8>, NetError> {
        let mut reader = BitReader::new(delta);
        let magic = reader.read_bytes(DELTA_BYTES_MAGIC.len())?;
        if magic.as_slice() != DELTA_BYTES_MAGIC {
            return Err(codec_err("invalid delta bytes magic header"));
        }
        let version = reader.read_u8()?;
        if version != DELTA_CODEC_VERSION {
            return Err(codec_err(format!(
                "unsupported delta bytes version {version}, expected {DELTA_CODEC_VERSION}"
            )));
        }
        let target_len_u64 = reader.read_varint()?;
        let target_len = usize::try_from(target_len_u64)
            .map_err(|_| codec_err("delta target length overflows usize"))?;
        if target_len > self.config.max_decoded_bytes {
            return Err(codec_err(format!(
                "delta target length {target_len} exceeds max_decoded_bytes {}",
                self.config.max_decoded_bytes
            )));
        }
        let expected_hash_prefix = reader.read_bytes(HASH_PREFIX_BYTES)?;

        let mut output = Vec::with_capacity(target_len);
        while output.len() < target_len {
            let ctrl = reader.read_u8()?;
            if ctrl == CTRL_EXT_ZERO_RUN {
                let run_len_u64 = reader.read_varint()?;
                let run_len = usize::try_from(run_len_u64)
                    .map_err(|_| codec_err("zero-run length overflows usize"))?;
                if run_len == 0 {
                    return Err(codec_err("zero-run length must be greater than 0"));
                }
                append_zero_run(&mut output, baseline, run_len, target_len)?;
            } else if ctrl <= CTRL_SHORT_ZERO_MAX {
                append_zero_run(&mut output, baseline, usize::from(ctrl), target_len)?;
            } else if (ctrl & 0xC0) == CTRL_PAIR_ZERO_FLAG {
                let zero_len = usize::from(ctrl & 0x3F);
                append_zero_run(&mut output, baseline, zero_len, target_len)?;
                let diff_byte = reader.read_u8()?;
                if output.len() >= target_len {
                    return Err(codec_err(
                        "paired literal byte exceeds declared delta target length",
                    ));
                }
                let base_byte = baseline.get(output.len()).copied().unwrap_or(0);
                output.push(base_byte ^ diff_byte);
            } else if ctrl == CTRL_EXT_LITERAL_RUN {
                let lit_len_u64 = reader.read_varint()?;
                let lit_len = usize::try_from(lit_len_u64)
                    .map_err(|_| codec_err("literal-run length overflows usize"))?;
                if lit_len == 0 {
                    return Err(codec_err("literal-run length must be greater than 0"));
                }
                append_literal_run(&mut reader, &mut output, baseline, lit_len, target_len)?;
            } else {
                let lit_len = usize::from(ctrl & 0x7F);
                append_literal_run(&mut reader, &mut output, baseline, lit_len, target_len)?;
            }
        }

        reader.ensure_eof()?;

        let actual_hash = blake3_hash(&output);
        if actual_hash[..HASH_PREFIX_BYTES] != expected_hash_prefix[..] {
            return Err(codec_err(
                "decoded delta payload checksum mismatch (corrupted or wrong baseline)",
            ));
        }

        Ok(output)
    }

    pub fn encode_snapshot_delta(
        &self,
        baseline: Option<&KeyframeSnapshot>,
        target: &KeyframeSnapshot,
    ) -> Result<Vec<u8>, NetError> {
        if target.layers.len() > self.config.max_layers {
            return Err(codec_err(format!(
                "target snapshot layer count {} exceeds max_layers {}",
                target.layers.len(),
                self.config.max_layers
            )));
        }

        let mut writer = BitWriter::with_capacity_bytes(256);
        writer.write_bytes(&DELTA_SNAPSHOT_MAGIC)?;
        writer.write_u8(DELTA_CODEC_VERSION)?;
        writer.write_u64(target.tick)?;

        match baseline {
            Some(base) => {
                writer.write_u8(1)?;
                writer.write_u64(base.tick)?;
            }
            None => {
                writer.write_u8(0)?;
            }
        }

        write_layered_world_hash(&mut writer, &target.world_hash)?;
        writer.write_varint(target.layers.len() as u64)?;

        for (&layer, blob) in &target.layers {
            if blob.participant_name.len() > MAX_PARTICIPANT_NAME_BYTES {
                return Err(codec_err(format!(
                    "participant name length {} exceeds max {MAX_PARTICIPANT_NAME_BYTES}",
                    blob.participant_name.len()
                )));
            }
            writer.write_u8(hash_layer_to_u8(layer))?;
            writer.write_varint(blob.participant_name.len() as u64)?;
            writer.write_bytes(blob.participant_name.as_bytes())?;
            writer.write_bytes(&blob.state_hash)?;

            let base_payload = baseline
                .and_then(|base| base.layers.get(&layer))
                .map_or(&[][..], |base_blob| base_blob.payload.as_slice());
            let encoded_layer_delta = self.encode_bytes_delta(base_payload, &blob.payload)?;
            writer.write_varint(encoded_layer_delta.len() as u64)?;
            writer.write_bytes(&encoded_layer_delta)?;
        }

        writer.write_varint(target.participant_hashes.len() as u64)?;
        for (name, hash) in &target.participant_hashes {
            if name.len() > MAX_PARTICIPANT_NAME_BYTES {
                return Err(codec_err(format!(
                    "participant hash key length {} exceeds max {MAX_PARTICIPANT_NAME_BYTES}",
                    name.len()
                )));
            }
            writer.write_varint(name.len() as u64)?;
            writer.write_bytes(name.as_bytes())?;
            writer.write_bytes(hash)?;
        }

        Ok(writer.finish())
    }

    pub fn decode_snapshot_delta(
        &self,
        baseline: Option<&KeyframeSnapshot>,
        delta: &[u8],
    ) -> Result<KeyframeSnapshot, NetError> {
        let mut reader = BitReader::new(delta);
        let magic = reader.read_bytes(DELTA_SNAPSHOT_MAGIC.len())?;
        if magic.as_slice() != DELTA_SNAPSHOT_MAGIC {
            return Err(codec_err("invalid delta snapshot magic header"));
        }
        let version = reader.read_u8()?;
        if version != DELTA_CODEC_VERSION {
            return Err(codec_err(format!(
                "unsupported delta snapshot version {version}, expected {DELTA_CODEC_VERSION}"
            )));
        }
        let tick = reader.read_u64()?;

        let has_baseline = reader.read_u8()?;
        let expected_baseline_tick = match has_baseline {
            0 => None,
            1 => Some(reader.read_u64()?),
            other => {
                return Err(codec_err(format!("invalid baseline presence flag {other}")));
            }
        };

        match (expected_baseline_tick, baseline) {
            (Some(expected_tick), Some(base)) if base.tick == expected_tick => {}
            (Some(expected_tick), Some(base)) => {
                return Err(codec_err(format!(
                    "baseline tick mismatch: delta expects {expected_tick}, got {}",
                    base.tick
                )));
            }
            (Some(expected_tick), None) => {
                return Err(codec_err(format!(
                    "delta requires baseline snapshot at tick {expected_tick}, but none provided"
                )));
            }
            (None, Some(base)) => {
                return Err(codec_err(format!(
                    "keyframe delta expects no baseline, but baseline tick {} was provided",
                    base.tick
                )));
            }
            (None, None) => {}
        }

        let world_hash = read_layered_world_hash(&mut reader)?;

        let layer_count_u64 = reader.read_varint()?;
        let layer_count = usize::try_from(layer_count_u64)
            .map_err(|_| codec_err("snapshot layer count overflows usize"))?;
        if layer_count > self.config.max_layers {
            return Err(codec_err(format!(
                "snapshot layer count {layer_count} exceeds max_layers {}",
                self.config.max_layers
            )));
        }

        let mut layers = BTreeMap::new();
        for _ in 0..layer_count {
            let layer = hash_layer_from_u8(reader.read_u8()?)?;
            if layers.contains_key(&layer) {
                return Err(codec_err(format!(
                    "duplicate layer {layer:?} in snapshot delta"
                )));
            }
            let name_len =
                read_bounded_len(&mut reader, MAX_PARTICIPANT_NAME_BYTES, "participant")?;
            let name_bytes = reader.read_bytes(name_len)?;
            let participant_name = String::from_utf8(name_bytes)
                .map_err(|_| codec_err("invalid UTF-8 in snapshot participant name"))?;
            let state_hash = read_hash32(&mut reader)?;

            let encoded_len = read_bounded_len(
                &mut reader,
                self.config.max_decoded_bytes.saturating_add(1024),
                "layer delta",
            )?;
            let encoded_layer_delta = reader.read_bytes(encoded_len)?;

            let base_payload = baseline
                .and_then(|base| base.layers.get(&layer))
                .map_or(&[][..], |base_blob| base_blob.payload.as_slice());
            let payload = self.decode_bytes_delta(base_payload, &encoded_layer_delta)?;

            layers.insert(
                layer,
                LayerSnapshotBlob::with_explicit_hash(layer, participant_name, payload, state_hash),
            );
        }

        let participant_count = read_bounded_len(
            &mut reader,
            self.config.max_layers.saturating_mul(4),
            "participant hashes",
        )?;
        let mut participant_hashes = BTreeMap::new();
        for _ in 0..participant_count {
            let name_len = read_bounded_len(
                &mut reader,
                MAX_PARTICIPANT_NAME_BYTES,
                "participant hash key",
            )?;
            let name_bytes = reader.read_bytes(name_len)?;
            let name = String::from_utf8(name_bytes)
                .map_err(|_| codec_err("invalid UTF-8 in participant hash key"))?;
            let hash = read_hash32(&mut reader)?;
            if participant_hashes.insert(name, hash).is_some() {
                return Err(codec_err(
                    "duplicate participant hash key in snapshot delta",
                ));
            }
        }

        reader.ensure_eof()?;

        Ok(KeyframeSnapshot::new(
            tick,
            world_hash,
            layers,
            participant_hashes,
        ))
    }
}

fn write_zero_run(writer: &mut BitWriter, mut len: usize) -> Result<(), NetError> {
    if len == 0 {
        return Ok(());
    }
    if len <= usize::from(CTRL_SHORT_ZERO_MAX) {
        writer.write_u8(len as u8)?;
    } else {
        writer.write_u8(CTRL_EXT_ZERO_RUN)?;
        writer.write_varint(len as u64)?;
    }
    let _ = &mut len;
    Ok(())
}

fn write_literal_run(writer: &mut BitWriter, bytes: &[u8]) -> Result<(), NetError> {
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() <= CTRL_SHORT_LITERAL_MAX {
        writer.write_u8(CTRL_EXT_LITERAL_RUN | (bytes.len() as u8))?;
    } else {
        writer.write_u8(CTRL_EXT_LITERAL_RUN)?;
        writer.write_varint(bytes.len() as u64)?;
    }
    writer.write_bytes(bytes)
}

fn append_zero_run(
    output: &mut Vec<u8>,
    baseline: &[u8],
    run_len: usize,
    target_len: usize,
) -> Result<(), NetError> {
    let end = output
        .len()
        .checked_add(run_len)
        .ok_or_else(|| codec_err("decoded length overflowed usize"))?;
    if end > target_len {
        return Err(codec_err(format!(
            "zero-run of {run_len} bytes exceeds declared target length {target_len}"
        )));
    }
    let start = output.len();
    if start < baseline.len() {
        let copy_end = end.min(baseline.len());
        output.extend_from_slice(&baseline[start..copy_end]);
    }
    if output.len() < end {
        output.resize(end, 0);
    }
    Ok(())
}

fn append_literal_run(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    baseline: &[u8],
    lit_len: usize,
    target_len: usize,
) -> Result<(), NetError> {
    let end = output
        .len()
        .checked_add(lit_len)
        .ok_or_else(|| codec_err("decoded length overflowed usize"))?;
    if end > target_len {
        return Err(codec_err(format!(
            "literal-run of {lit_len} bytes exceeds declared target length {target_len}"
        )));
    }
    let diff_bytes = reader.read_bytes(lit_len)?;
    for diff_byte in diff_bytes {
        let base_byte = baseline.get(output.len()).copied().unwrap_or(0);
        output.push(base_byte ^ diff_byte);
    }
    Ok(())
}

fn read_bounded_len(
    reader: &mut BitReader<'_>,
    max_len: usize,
    label: &str,
) -> Result<usize, NetError> {
    let len_u64 = reader.read_varint()?;
    let len = usize::try_from(len_u64)
        .map_err(|_| codec_err(format!("{label} length overflows usize")))?;
    if len > max_len {
        return Err(codec_err(format!(
            "{label} length {len} exceeds maximum {max_len}"
        )));
    }
    Ok(len)
}

fn read_hash32(reader: &mut BitReader<'_>) -> Result<[u8; 32], NetError> {
    let bytes = reader.read_bytes(32)?;
    let mut out = [0_u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn write_layered_world_hash(
    writer: &mut BitWriter,
    hash: &LayeredWorldHash,
) -> Result<(), NetError> {
    writer.write_bytes(&hash.ecs_hash)?;
    writer.write_bytes(&hash.physics_hash)?;
    writer.write_bytes(&hash.nav_hash)?;
    writer.write_bytes(&hash.input_hash)?;
    writer.write_bytes(&hash.rng_clock_hash)?;
    writer.write_bytes(&hash.animation_hash)?;
    writer.write_bytes(&hash.world_hash)
}

fn read_layered_world_hash(reader: &mut BitReader<'_>) -> Result<LayeredWorldHash, NetError> {
    let ecs_hash = read_hash32(reader)?;
    let physics_hash = read_hash32(reader)?;
    let nav_hash = read_hash32(reader)?;
    let input_hash = read_hash32(reader)?;
    let rng_clock_hash = read_hash32(reader)?;
    let animation_hash = read_hash32(reader)?;
    let world_hash = read_hash32(reader)?;
    let reconstructed = LayeredWorldHash::from_layers(
        ecs_hash,
        physics_hash,
        nav_hash,
        input_hash,
        rng_clock_hash,
        animation_hash,
    );
    if reconstructed.world_hash != world_hash {
        return Err(codec_err(
            "layered world hash root does not match sub-layer hashes",
        ));
    }
    Ok(reconstructed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_core::{HashLayer, KeyframeSnapshot, LayerSnapshotBlob, LayeredWorldHash};

    use super::{
        BitReader, BitWriter, DeltaCodecConfig, DeltaSnapshotCodec, QuantizedScalar, QuantizedVec3,
        SMALLEST_THREE_QUAT_BITS, SMALLEST_THREE_QUAT_BYTES, ScalarRange, SmallestThreeQuat,
        Vec3Range,
    };

    fn quat_abs_dot(a: [f32; 4], b: [f32; 4]) -> f32 {
        (a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3]).abs()
    }

    fn normalize_f32_quat(q: [f32; 4]) -> [f32; 4] {
        let len = (q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]).sqrt();
        [q[0] / len, q[1] / len, q[2] / len, q[3] / len]
    }

    fn build_snapshot(
        tick: u64,
        ecs_payload: Vec<u8>,
        physics_payload: Vec<u8>,
    ) -> KeyframeSnapshot {
        let ecs_blob = LayerSnapshotBlob::new(HashLayer::Ecs, "ecs", ecs_payload);
        let physics_blob = LayerSnapshotBlob::new(HashLayer::Physics, "physics", physics_payload);
        KeyframeSnapshot::from_blobs(tick, vec![ecs_blob, physics_blob]).unwrap()
    }

    #[test]
    fn bit_writer_and_reader_lsb_roundtrip_and_bounds() {
        let mut writer = BitWriter::new();
        writer.write_bool(true).unwrap();
        writer.write_bits(0b101, 3).unwrap();
        writer.write_bits(0x0ABC, 12).unwrap();
        writer.write_bits(0x1234_5678_9ABC, 48).unwrap();
        writer.write_varint(0).unwrap();
        writer.write_varint(127).unwrap();
        writer.write_varint(128).unwrap();
        writer.write_varint(u64::MAX).unwrap();
        writer.write_bits(0b11010, 5).unwrap();
        assert_eq!(writer.bit_len(), 1 + 3 + 12 + 48 + 8 + 8 + 16 + 80 + 5);

        let bytes = writer.finish();
        let mut reader = BitReader::new(&bytes);
        assert!(reader.read_bool().unwrap());
        assert_eq!(reader.read_bits(3).unwrap(), 0b101);
        assert_eq!(reader.read_bits(12).unwrap(), 0x0ABC);
        assert_eq!(reader.read_bits(48).unwrap(), 0x1234_5678_9ABC);
        assert_eq!(reader.read_varint().unwrap(), 0);
        assert_eq!(reader.read_varint().unwrap(), 127);
        assert_eq!(reader.read_varint().unwrap(), 128);
        assert_eq!(reader.read_varint().unwrap(), u64::MAX);
        assert_eq!(reader.read_bits(5).unwrap(), 0b11010);
        reader.ensure_eof().unwrap();

        assert!(reader.read_bits(1).is_err());
        assert!(reader.read_bits(65).is_err());

        let mut writer_err = BitWriter::new();
        assert!(writer_err.write_bits(1, 65).is_err());

        let mut bad_padding = bytes.clone();
        if let Some(last) = bad_padding.last_mut() {
            *last |= 0x80;
        }
        let mut reader_pad = BitReader::new(&bad_padding);
        let _ = reader_pad.read_bits(64).unwrap();
        let _ = reader_pad.read_varint().unwrap();
        let _ = reader_pad.read_varint().unwrap();
        let _ = reader_pad.read_varint().unwrap();
        let _ = reader_pad.read_varint().unwrap();
        let _ = reader_pad.read_bits(5).unwrap();
        assert!(reader_pad.ensure_eof().is_err());
    }

    #[test]
    fn quantized_scalar_and_vec3_deterministic_roundtrip() {
        let range = ScalarRange::from_f32(-100.0, 100.0, 16).unwrap();
        let samples = [-100.0_f32, -42.125, 0.0, 12.3456, 99.99, 100.0];

        let mut writer = BitWriter::new();
        for &val in &samples {
            let q = QuantizedScalar::quantize_f32(val, range).unwrap();
            q.write_to(&mut writer).unwrap();
        }
        let vec_range = Vec3Range::uniform(ScalarRange::from_f32(-512.0, 512.0, 18).unwrap());
        let pos = [123.456_f32, -0.5, 511.75];
        let qv = QuantizedVec3::quantize_f32(pos, vec_range).unwrap();
        qv.write_to(&mut writer).unwrap();

        let bytes = writer.finish();
        let mut reader = BitReader::new(&bytes);
        for &expected in &samples {
            let decoded = QuantizedScalar::read_from(&mut reader, range.bits())
                .unwrap()
                .dequantize_f32(range)
                .unwrap();
            assert!((decoded - expected).abs() < 0.004);
        }
        let decoded_pos = QuantizedVec3::read_from(&mut reader, vec_range)
            .unwrap()
            .dequantize_f32(vec_range)
            .unwrap();
        for (a, b) in decoded_pos.iter().zip(pos.iter()) {
            assert!((a - b).abs() < 0.005);
        }
        reader.ensure_eof().unwrap();

        assert!(QuantizedScalar::quantize_f32(f32::NAN, range).is_err());
        assert!(QuantizedScalar::quantize_f32(f32::INFINITY, range).is_err());
        assert!(ScalarRange::from_ppm(10, 10, 8).is_err());
        assert!(ScalarRange::from_ppm(0, 10, 0).is_err());
        assert!(ScalarRange::from_ppm(0, 10, 33).is_err());
    }

    #[test]
    fn smallest_three_quat_is_48_bits_and_high_precision() {
        let test_quats = [
            [0.0_f32, 0.0, 0.0, 1.0],
            [0.0, 0.0, 0.0, -1.0],
            [1.0, 0.0, 0.0, 0.0],
            [0.0, -1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            normalize_f32_quat([0.5, 0.5, 0.5, 0.5]),
            normalize_f32_quat([-0.5, 0.5, -0.5, 0.5]),
            normalize_f32_quat([0.123, -0.456, 0.789, 0.321]),
            normalize_f32_quat([-0.707, 0.707, 0.001, -0.002]),
            normalize_f32_quat([0.001, -0.999, 0.02, 0.015]),
            normalize_f32_quat([0.31, 0.41, 0.59, -0.62]),
        ];

        for q in test_quats {
            let compressed = SmallestThreeQuat::from_xyzw_f32(q).unwrap();
            let mut writer = BitWriter::new();
            compressed.write_to(&mut writer).unwrap();
            assert_eq!(writer.bit_len(), usize::from(SMALLEST_THREE_QUAT_BITS));
            let bytes = writer.finish();
            assert_eq!(bytes.len(), SMALLEST_THREE_QUAT_BYTES);

            let mut reader = BitReader::new(&bytes);
            let decoded = SmallestThreeQuat::read_from(&mut reader).unwrap();
            reader.ensure_eof().unwrap();
            assert_eq!(decoded, compressed);

            let restored = decoded.to_xyzw_f32().unwrap();
            let dot = quat_abs_dot(q, restored);
            assert!(
                dot > 0.9999,
                "quaternion dot product {dot} too low for input {q:?} -> {restored:?}"
            );
        }

        assert!(SmallestThreeQuat::from_xyzw_f32([0.0, 0.0, 0.0, 0.0]).is_err());
        assert!(SmallestThreeQuat::from_xyzw_f32([f32::NAN, 0.0, 0.0, 1.0]).is_err());
        assert!(SmallestThreeQuat::from_packed_u64(1_u64 << 2).is_err());
        assert!(SmallestThreeQuat::from_packed_u64(1_u64 << 48).is_err());
        let max_invalid = (32_766_u64 << 3) | (32_766_u64 << 18) | (32_766_u64 << 33);
        assert!(SmallestThreeQuat::from_packed_u64(max_invalid).is_err());
    }

    #[test]
    fn delta_codec_8kb_snapshot_5_percent_change_ratio_under_15_percent_and_lossless() {
        let codec = DeltaSnapshotCodec::default();
        let total_len = 8192_usize;
        let baseline: Vec<u8> = (0..total_len)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 3)) & 0xFF) as u8)
            .collect();

        let mut target_scattered = baseline.clone();
        let changed_bytes = total_len * 5 / 100;
        let stride = total_len / changed_bytes;
        for k in 0..changed_bytes {
            let idx = k * stride;
            target_scattered[idx] ^= ((k * 37 + 19) & 0xFF).max(1) as u8;
        }

        let delta_scattered = codec
            .encode_bytes_delta(&baseline, &target_scattered)
            .unwrap();
        let ratio_scattered = (delta_scattered.len() as f64) / (total_len as f64);
        assert!(
            ratio_scattered < 0.15,
            "scattered 5% delta ratio {:.4} ({} / {}) must be < 0.15",
            ratio_scattered,
            delta_scattered.len(),
            total_len
        );
        let restored_scattered = codec
            .decode_bytes_delta(&baseline, &delta_scattered)
            .unwrap();
        assert_eq!(restored_scattered, target_scattered);

        let mut target_clustered = baseline.clone();
        for offset in 0..changed_bytes {
            let idx = 1024 + offset;
            target_clustered[idx] = target_clustered[idx].wrapping_add(17);
        }
        let delta_clustered = codec
            .encode_bytes_delta(&baseline, &target_clustered)
            .unwrap();
        let ratio_clustered = (delta_clustered.len() as f64) / (total_len as f64);
        assert!(
            ratio_clustered < 0.10,
            "clustered 5% delta ratio {:.4} ({} / {}) must be < 0.10",
            ratio_clustered,
            delta_clustered.len(),
            total_len
        );
        let restored_clustered = codec
            .decode_bytes_delta(&baseline, &delta_clustered)
            .unwrap();
        assert_eq!(restored_clustered, target_clustered);

        let delta_identical = codec.encode_bytes_delta(&baseline, &baseline).unwrap();
        assert!(delta_identical.len() <= 16);
        assert_eq!(
            codec
                .decode_bytes_delta(&baseline, &delta_identical)
                .unwrap(),
            baseline
        );
    }

    #[test]
    fn delta_snapshot_codec_roundtrip_resize_and_full_keyframe() {
        let codec = DeltaSnapshotCodec::default();
        let base_ecs: Vec<u8> = (0..4096).map(|i| (i & 0xFF) as u8).collect();
        let base_phys: Vec<u8> = (0..4096).map(|i| ((i * 7) & 0xFF) as u8).collect();
        let baseline = build_snapshot(10, base_ecs.clone(), base_phys.clone());

        let mut next_ecs = base_ecs;
        for idx in (0..4096).step_by(20) {
            next_ecs[idx] ^= 0x5A;
        }
        next_ecs.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);

        let mut next_phys = base_phys;
        next_phys.truncate(4000);
        for idx in (0..4000).step_by(25) {
            next_phys[idx] = next_phys[idx].wrapping_add(1);
        }

        let target = build_snapshot(11, next_ecs, next_phys);

        let delta = codec
            .encode_snapshot_delta(Some(&baseline), &target)
            .unwrap();
        let raw_total = target
            .layers
            .values()
            .map(|b| b.payload.len())
            .sum::<usize>();
        assert!(
            (delta.len() as f64) / (raw_total as f64) < 0.15,
            "snapshot delta ratio {:.4} ({} / {}) exceeded 15%",
            (delta.len() as f64) / (raw_total as f64),
            delta.len(),
            raw_total
        );
        let restored = codec
            .decode_snapshot_delta(Some(&baseline), &delta)
            .unwrap();
        assert_eq!(restored, target);

        let keyframe_bytes = codec.encode_snapshot_delta(None, &baseline).unwrap();
        let restored_keyframe = codec.decode_snapshot_delta(None, &keyframe_bytes).unwrap();
        assert_eq!(restored_keyframe, baseline);
    }

    #[test]
    fn truncated_and_tampered_streams_return_err_without_panic() {
        let codec = DeltaSnapshotCodec::new(DeltaCodecConfig::new(64 * 1024, 8).unwrap());
        let baseline: Vec<u8> = (0..512).map(|i| (i as u8).wrapping_mul(3)).collect();
        let mut target = baseline.clone();
        for idx in (0..512).step_by(16) {
            target[idx] ^= 0x3C;
        }

        let delta = codec.encode_bytes_delta(&baseline, &target).unwrap();
        for cut in 0..delta.len() {
            assert!(
                codec.decode_bytes_delta(&baseline, &delta[..cut]).is_err(),
                "truncated bytes delta at len {cut} should fail"
            );
        }

        for byte_idx in 0..delta.len() {
            let mut tampered = delta.clone();
            tampered[byte_idx] ^= 0x01;
            assert!(
                codec.decode_bytes_delta(&baseline, &tampered).is_err(),
                "tampered bytes delta at byte {byte_idx} should fail"
            );
        }

        let mut trailing = delta.clone();
        trailing.push(0x00);
        assert!(codec.decode_bytes_delta(&baseline, &trailing).is_err());

        let snap_base = build_snapshot(1, baseline, vec![0x11; 256]);
        let snap_next = build_snapshot(2, target, vec![0x11; 256]);
        let snap_delta = codec
            .encode_snapshot_delta(Some(&snap_base), &snap_next)
            .unwrap();

        for cut in 0..snap_delta.len() {
            assert!(
                codec
                    .decode_snapshot_delta(Some(&snap_base), &snap_delta[..cut])
                    .is_err(),
                "truncated snapshot delta at len {cut} should fail"
            );
        }

        assert!(codec.decode_snapshot_delta(None, &snap_delta).is_err());
        let wrong_tick_base = KeyframeSnapshot::new(
            99,
            LayeredWorldHash::default(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        assert!(
            codec
                .decode_snapshot_delta(Some(&wrong_tick_base), &snap_delta)
                .is_err()
        );
    }
}
