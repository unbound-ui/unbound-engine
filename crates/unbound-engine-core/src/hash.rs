//! 跨平台确定性状态哈希原语：FNV-1a 64 位轻量哈希器、零依赖标准 `BLAKE3` 哈希器
//! 与 6 子层 [`LayeredWorldHash`]（供 `.replay` 失步二分诊断与 PIE 零泄漏校验消费）。

use crate::math::{Quat, Transform, Vec2, Vec3};
use crate::rng::DeterministicRng;
use crate::time::FixedTimestepClock;

const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01B3;

const CANONICAL_F32_NAN_BITS: u32 = 0x7FC0_0000;
const CANONICAL_F64_NAN_BITS: u64 = 0x7FF8_0000_0000_0000;

/// 将 `f32` 规范化为确定性比特表示：`-0.0` 归约为 `+0.0`，所有 `NaN` 归约为固定静默 NaN。
#[must_use]
pub fn canonical_f32_bits(value: f32) -> u32 {
    if value.is_nan() {
        CANONICAL_F32_NAN_BITS
    } else if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

/// 将 `f64` 规范化为确定性比特表示：`-0.0` 归约为 `+0.0`，所有 `NaN` 归约为固定静默 NaN。
#[must_use]
pub fn canonical_f64_bits(value: f64) -> u64 {
    if value.is_nan() {
        CANONICAL_F64_NAN_BITS
    } else if value == 0.0 {
        0.0_f64.to_bits()
    } else {
        value.to_bits()
    }
}

/// 将 32 字节摘要编码为 64 字符小写十六进制字符串。
#[must_use]
pub fn hash_to_hex(hash: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in hash {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

/// 跨平台逐字节一致的 64 位确定性状态哈希器（FNV-1a）。
///
/// 不依赖 `std::collections::hash_map::RandomState`，适用于 600 Tick 无头确定性回归、
/// `.replay` 轻量校验点与快照摘要计算。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeterministicHasher {
    state: u64,
}

impl Default for DeterministicHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicHasher {
    /// 创建初始化为 FNV-1a 偏移基准的哈希器。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: FNV_OFFSET_BASIS,
        }
    }

    /// 写入任意字节切片。
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u64::from(byte);
            self.state = self.state.wrapping_mul(FNV_PRIME);
        }
    }

    /// 写入小端序 `u32`。
    pub fn write_u32(&mut self, value: u32) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入小端序 `u64`。
    pub fn write_u64(&mut self, value: u64) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入小端序 `i64`。
    pub fn write_i64(&mut self, value: i64) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入规范化后的 `f32`（将 `-0.0` 归一为 `+0.0`，NaN 归一为固定比特模式）。
    pub fn write_f32(&mut self, value: f32) {
        self.write_u32(canonical_f32_bits(value));
    }

    /// 写入二维向量。
    pub fn write_vec2(&mut self, value: Vec2) {
        self.write_f32(value.x);
        self.write_f32(value.y);
    }

    /// 写入三维向量。
    pub fn write_vec3(&mut self, value: Vec3) {
        self.write_f32(value.x);
        self.write_f32(value.y);
        self.write_f32(value.z);
    }

    /// 写入四元数。
    pub fn write_quat(&mut self, value: Quat) {
        self.write_f32(value.x);
        self.write_f32(value.y);
        self.write_f32(value.z);
        self.write_f32(value.w);
    }

    /// 写入三维仿射变换。
    pub fn write_transform(&mut self, transform: &Transform) {
        self.write_vec3(transform.translation);
        self.write_quat(transform.rotation);
        self.write_vec3(transform.scale);
    }

    /// 返回当前 64 位确定性摘要。
    #[must_use]
    pub const fn finish(&self) -> u64 {
        self.state
    }
}

// ============================================================================
// 零依赖标准 BLAKE3 实现（严格对齐官方 BLAKE3 规范，与 blake3 crate 逐字节一致）
// ============================================================================

const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn blake3_permute(m: &mut [u32; 16]) {
    let mut permuted = [0_u32; 16];
    for (i, &src) in MSG_PERMUTATION.iter().enumerate() {
        permuted[i] = m[src];
    }
    *m = permuted;
}

fn blake3_compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;

    blake3_round(&mut state, &block);
    blake3_permute(&mut block);
    blake3_round(&mut state, &block);
    blake3_permute(&mut block);
    blake3_round(&mut state, &block);
    blake3_permute(&mut block);
    blake3_round(&mut state, &block);
    blake3_permute(&mut block);
    blake3_round(&mut state, &block);
    blake3_permute(&mut block);
    blake3_round(&mut state, &block);
    blake3_permute(&mut block);
    blake3_round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

#[inline]
fn first_8_words(compression_output: [u32; 16]) -> [u32; 8] {
    [
        compression_output[0],
        compression_output[1],
        compression_output[2],
        compression_output[3],
        compression_output[4],
        compression_output[5],
        compression_output[6],
        compression_output[7],
    ]
}

fn words_from_le_bytes(bytes: &[u8], words: &mut [u32]) {
    for (&four_bytes, word) in bytes.as_chunks::<4>().0.iter().zip(words.iter_mut()) {
        *word = u32::from_le_bytes(four_bytes);
    }
}

#[derive(Debug, Clone, Copy)]
struct Blake3Output {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Blake3Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(blake3_compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_hash_32(&self) -> [u8; 32] {
        let words = blake3_compress(
            &self.input_chaining_value,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0_u8; 32];
        for (&word, slot) in words[..8].iter().zip(out.as_chunks_mut::<4>().0.iter_mut()) {
            *slot = word.to_le_bytes();
        }
        out
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkState {
    chaining_value: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLAKE3_BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    const fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            chaining_value: key_words,
            chunk_counter,
            block: [0; BLAKE3_BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    const fn len(&self) -> usize {
        BLAKE3_BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    const fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if usize::from(self.block_len) == BLAKE3_BLOCK_LEN {
                let mut block_words = [0_u32; 16];
                words_from_le_bytes(&self.block, &mut block_words);
                self.chaining_value = first_8_words(blake3_compress(
                    &self.chaining_value,
                    &block_words,
                    self.chunk_counter,
                    BLAKE3_BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0; BLAKE3_BLOCK_LEN];
                self.block_len = 0;
            }

            let want = BLAKE3_BLOCK_LEN - usize::from(self.block_len);
            let take = want.min(input.len());
            let start = usize::from(self.block_len);
            self.block[start..start + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Blake3Output {
        let mut block_words = [0_u32; 16];
        words_from_le_bytes(&self.block, &mut block_words);
        Blake3Output {
            input_chaining_value: self.chaining_value,
            block_words,
            counter: self.chunk_counter,
            block_len: u32::from(self.block_len),
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(
    left_child_cv: [u32; 8],
    right_child_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> Blake3Output {
    let mut block_words = [0_u32; 16];
    block_words[..8].copy_from_slice(&left_child_cv);
    block_words[8..].copy_from_slice(&right_child_cv);
    Blake3Output {
        input_chaining_value: key_words,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK_LEN as u32,
        flags: PARENT | flags,
    }
}

fn parent_cv(
    left_child_cv: [u32; 8],
    right_child_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> [u32; 8] {
    parent_output(left_child_cv, right_child_cv, key_words, flags).chaining_value()
}

/// 零依赖标准 `BLAKE3` 流式确定性哈希器（内置 `-0.0` / `NaN` 浮点规范化辅助方法）。
#[derive(Debug, Clone)]
pub struct Blake3Hasher {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Hasher {
    /// 创建标准 `BLAKE3` 哈希器。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            chunk_state: ChunkState::new(BLAKE3_IV, 0, 0),
            key_words: BLAKE3_IV,
            cv_stack: [[0; 8]; 54],
            cv_stack_len: 0,
            flags: 0,
        }
    }

    fn push_stack(&mut self, cv: [u32; 8]) {
        self.cv_stack[usize::from(self.cv_stack_len)] = cv;
        self.cv_stack_len += 1;
    }

    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[usize::from(self.cv_stack_len)]
    }

    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.pop_stack();
            new_cv = parent_cv(left, new_cv, self.key_words, self.flags);
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    /// 写入任意字节切片。
    pub fn write_bytes(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == BLAKE3_CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }

            let want = BLAKE3_CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    /// 写入布尔值（`0` / `1` 单字节）。
    pub fn write_bool(&mut self, value: bool) {
        self.write_bytes(&[u8::from(value)]);
    }

    /// 写入小端序 `u32`。
    pub fn write_u32(&mut self, value: u32) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入小端序 `u64`。
    pub fn write_u64(&mut self, value: u64) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入小端序 `i32`。
    pub fn write_i32(&mut self, value: i32) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入小端序 `i64`。
    pub fn write_i64(&mut self, value: i64) {
        self.write_bytes(&value.to_le_bytes());
    }

    /// 写入规范化后的 `f32`（`-0.0 -> +0.0`，所有 `NaN` 归一为固定比特模式）。
    pub fn write_f32(&mut self, value: f32) {
        self.write_u32(canonical_f32_bits(value));
    }

    /// 写入规范化后的 `f64`（`-0.0 -> +0.0`，所有 `NaN` 归一为固定比特模式）。
    pub fn write_f64(&mut self, value: f64) {
        self.write_u64(canonical_f64_bits(value));
    }

    /// 写入带长度前缀的 UTF-8 字符串，防止拼接边界歧义。
    pub fn write_str(&mut self, value: &str) {
        self.write_u64(value.len() as u64);
        self.write_bytes(value.as_bytes());
    }

    /// 写入规范化二维向量。
    pub fn write_vec2(&mut self, value: Vec2) {
        self.write_f32(value.x);
        self.write_f32(value.y);
    }

    /// 写入规范化三维向量。
    pub fn write_vec3(&mut self, value: Vec3) {
        self.write_f32(value.x);
        self.write_f32(value.y);
        self.write_f32(value.z);
    }

    /// 写入规范化四元数。
    pub fn write_quat(&mut self, value: Quat) {
        self.write_f32(value.x);
        self.write_f32(value.y);
        self.write_f32(value.z);
        self.write_f32(value.w);
    }

    /// 写入规范化三维仿射变换。
    pub fn write_transform(&mut self, transform: &Transform) {
        self.write_vec3(transform.translation);
        self.write_quat(transform.rotation);
        self.write_vec3(transform.scale);
    }

    /// 输出 32 字节标准 `BLAKE3` 摘要（不消耗哈希器，可重复读取检查点）。
    #[must_use]
    pub fn finalize(&self) -> [u8; 32] {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = usize::from(self.cv_stack_len);
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            output = parent_output(
                self.cv_stack[parent_nodes_remaining],
                output.chaining_value(),
                self.key_words,
                self.flags,
            );
        }
        output.root_hash_32()
    }

    /// 输出 64 字符小写十六进制 `BLAKE3` 摘要。
    #[must_use]
    pub fn finalize_hex(&self) -> String {
        hash_to_hex(&self.finalize())
    }
}

/// 一次性计算任意字节切片的 32 字节标准 `BLAKE3` 摘要。
#[must_use]
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(input);
    hasher.finalize()
}

/// 计算确定性 RNG 与固定步长时钟子层的标准 `BLAKE3` 摘要（`rng_clock_hash`）。
#[must_use]
pub fn hash_rng_clock(rng: &DeterministicRng, clock: &FixedTimestepClock) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(rng.state());
    hasher.write_u64(clock.step_count());
    hasher.write_f32(clock.fixed_dt());
    hasher.write_f32(clock.max_frame_dt());
    hasher.write_f32(clock.time_scale());
    hasher.write_f32(clock.accumulator());
    hasher.write_f64(clock.sim_elapsed());
    hasher.write_f64(clock.unscaled_elapsed());
    hasher.finalize()
}

// ============================================================================
// 6 子层分层世界状态哈希（LayeredWorldHash）
// ============================================================================

/// 分层世界状态哈希的 6 个固定子系统层。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashLayer {
    /// ECS 实体与组件状态层。
    Ecs,
    /// 物理世界刚体、碰撞体与 KCC 状态层。
    Physics,
    /// 导航网格、代理与流场状态层。
    Nav,
    /// 输入队列、动作缓冲与上下文栈状态层。
    Input,
    /// 确定性随机数生成器与固定步长时钟状态层。
    RngClock,
    /// 骨骼动画播放器、混合槽位与挂点状态层。
    Animation,
}

impl HashLayer {
    /// 按规范汇总顺序排列的全部 6 个子层。
    pub const ALL: [Self; 6] = [
        Self::Ecs,
        Self::Physics,
        Self::Nav,
        Self::Input,
        Self::RngClock,
        Self::Animation,
    ];

    /// 返回稳定英文子系统标识名（供 `.replay` 失步诊断报告消费）。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ecs => "ecs",
            Self::Physics => "physics",
            Self::Nav => "nav",
            Self::Input => "input",
            Self::RngClock => "rng_clock",
            Self::Animation => "animation",
        }
    }
}

/// 单个子层的哈希差异记录（用于 `.replay` 失步二分定位）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerHashDiff {
    /// 发生失步的子层标识。
    pub layer: HashLayer,
    /// 基准（期望）子层哈希。
    pub expected: [u8; 32],
    /// 实际（当前）子层哈希。
    pub actual: [u8; 32],
}

/// 基于 `BLAKE3` 的 6 子层确定性世界状态哈希。
///
/// 分别记录 `ecs`、`physics`、`nav`、`input`、`rng_clock`、`animation` 6 个子层摘要，
/// 并通过 `world_hash = BLAKE3(ecs || physics || nav || input || rng_clock || animation)` 汇总，
/// 让 `.replay` 失步诊断与 PIE 零泄漏校验可在第一跳精准归因到首个漂移子系统。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LayeredWorldHash {
    /// ECS 实体与组件子层哈希。
    pub ecs_hash: [u8; 32],
    /// 物理子层哈希。
    pub physics_hash: [u8; 32],
    /// 导航子层哈希。
    pub nav_hash: [u8; 32],
    /// 输入子层哈希。
    pub input_hash: [u8; 32],
    /// RNG 与固定步长时钟子层哈希。
    pub rng_clock_hash: [u8; 32],
    /// 骨骼动画子层哈希。
    pub animation_hash: [u8; 32],
    /// 6 子层按固定顺序汇总计算得到的世界总哈希。
    pub world_hash: [u8; 32],
}

impl Default for LayeredWorldHash {
    fn default() -> Self {
        Self::from_layers([0; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 32])
    }
}

impl LayeredWorldHash {
    /// 由 6 个子层哈希构造 [`LayeredWorldHash`] 并自动计算汇总 `world_hash`。
    #[must_use]
    pub fn from_layers(
        ecs_hash: [u8; 32],
        physics_hash: [u8; 32],
        nav_hash: [u8; 32],
        input_hash: [u8; 32],
        rng_clock_hash: [u8; 32],
        animation_hash: [u8; 32],
    ) -> Self {
        let mut combined = Self {
            ecs_hash,
            physics_hash,
            nav_hash,
            input_hash,
            rng_clock_hash,
            animation_hash,
            world_hash: [0; 32],
        };
        combined.world_hash = combined.compute_world_hash();
        combined
    }

    /// 按固定子层顺序重新计算汇总 `world_hash`。
    #[must_use]
    pub fn compute_world_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        for layer in HashLayer::ALL {
            hasher.write_bytes(&self.layer_hash(layer));
        }
        hasher.finalize()
    }

    /// 校验当前 `world_hash` 字段是否与 6 个子层哈希一致。
    #[must_use]
    pub fn verify_world_hash(&self) -> bool {
        self.world_hash == self.compute_world_hash()
    }

    /// 读取指定子层的 32 字节摘要。
    #[must_use]
    pub const fn layer_hash(&self, layer: HashLayer) -> [u8; 32] {
        match layer {
            HashLayer::Ecs => self.ecs_hash,
            HashLayer::Physics => self.physics_hash,
            HashLayer::Nav => self.nav_hash,
            HashLayer::Input => self.input_hash,
            HashLayer::RngClock => self.rng_clock_hash,
            HashLayer::Animation => self.animation_hash,
        }
    }

    /// 返回汇总 `world_hash` 的 64 字符小写十六进制表示。
    #[must_use]
    pub fn world_hash_hex(&self) -> String {
        hash_to_hex(&self.world_hash)
    }

    /// 按规范子层顺序逐层比对 `self`（基准）与 `other`（实际），返回所有不一致的子层差异。
    #[must_use]
    pub fn diff_layers(&self, other: &Self) -> Vec<LayerHashDiff> {
        let mut diffs = Vec::new();
        for layer in HashLayer::ALL {
            let expected = self.layer_hash(layer);
            let actual = other.layer_hash(layer);
            if expected != actual {
                diffs.push(LayerHashDiff {
                    layer,
                    expected,
                    actual,
                });
            }
        }
        diffs
    }

    /// 返回按规范子层顺序检测到的首个失步子层；全部一致时返回 `None`。
    #[must_use]
    pub fn first_divergent_layer(&self, other: &Self) -> Option<HashLayer> {
        HashLayer::ALL
            .into_iter()
            .find(|&layer| self.layer_hash(layer) != other.layer_hash(layer))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Blake3Hasher, DeterministicHasher, HashLayer, LayeredWorldHash, blake3_hash, hash_to_hex,
    };

    #[test]
    fn hasher_normalizes_negative_zero_and_is_repeatable() {
        let mut a = DeterministicHasher::new();
        a.write_f32(0.0);
        a.write_u64(12345);

        let mut b = DeterministicHasher::new();
        b.write_f32(-0.0);
        b.write_u64(12345);

        assert_eq!(a.finish(), b.finish());
    }

    #[test]
    fn blake3_matches_official_test_vectors() {
        assert_eq!(
            hash_to_hex(&blake3_hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hash_to_hex(&blake3_hash(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        // 验证跨越 1024 字节 Chunk 边界的流式分片写入与一次性输入完全一致。
        let payload: Vec<u8> = (0..2500_usize).map(|i| (i % 251) as u8).collect();
        let oneshot = blake3_hash(&payload);

        let mut streaming = Blake3Hasher::new();
        for chunk in payload.chunks(37) {
            streaming.write_bytes(chunk);
        }
        assert_eq!(streaming.finalize(), oneshot);
    }

    #[test]
    fn blake3_normalizes_negative_zero_and_nan_variants() {
        let mut a = Blake3Hasher::new();
        a.write_f32(0.0);
        a.write_f32(f32::from_bits(0x7FC0_0001));
        a.write_f64(0.0);
        a.write_f64(f64::from_bits(0x7FF8_0000_0000_0001));

        let mut b = Blake3Hasher::new();
        b.write_f32(-0.0);
        b.write_f32(f32::from_bits(0xFFC0_1234));
        b.write_f64(-0.0);
        b.write_f64(f64::from_bits(0xFFF8_0000_0000_9999));

        assert_eq!(a.finalize(), b.finalize());
    }

    #[test]
    fn layered_world_hash_pinpoints_divergent_sublayers() {
        let base = LayeredWorldHash::from_layers(
            blake3_hash(b"ecs:1"),
            blake3_hash(b"physics:1"),
            blake3_hash(b"nav:1"),
            blake3_hash(b"input:1"),
            blake3_hash(b"rng:1"),
            blake3_hash(b"anim:1"),
        );
        assert!(base.verify_world_hash());
        assert!(base.diff_layers(&base).is_empty());
        assert_eq!(base.first_divergent_layer(&base), None);

        let mut perturbed = LayeredWorldHash::from_layers(
            base.ecs_hash,
            blake3_hash(b"physics:drifted"),
            base.nav_hash,
            base.input_hash,
            base.rng_clock_hash,
            blake3_hash(b"anim:drifted"),
        );
        assert_ne!(base.world_hash, perturbed.world_hash);
        assert_eq!(
            base.first_divergent_layer(&perturbed),
            Some(HashLayer::Physics)
        );
        let diffs = base.diff_layers(&perturbed);
        assert_eq!(diffs.len(), 2);
        assert_eq!(diffs[0].layer, HashLayer::Physics);
        assert_eq!(diffs[0].layer.as_str(), "physics");
        assert_eq!(diffs[1].layer, HashLayer::Animation);

        perturbed.world_hash[0] ^= 0xFF;
        assert!(!perturbed.verify_world_hash());
    }
}
