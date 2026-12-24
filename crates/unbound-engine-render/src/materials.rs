//! 通用 PBR 色彩空间转换与线性色彩清洗工具。
//!
//! 上游 `pbr.frag.slang` 中 `base_color.rgb` 与顶点色 `v_color` 均按 sRGB 解码后相乘，
//! 本模块提供 IEC 61966-2-1 线性 RGB 到 sRGB 转换与非有限值清洗工具。

/// 将单个线性色彩通道转换为 sRGB（IEC 61966-2-1）。
#[must_use]
pub fn linear_channel_to_srgb(channel: f32) -> f32 {
    if !channel.is_finite() {
        return 0.0;
    }
    let c = channel.clamp(0.0, 1.0);
    if c <= 0.003_130_8 {
        c * 12.92
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

/// 将线性 RGB 颜色数组转换为 sRGB（适配 `pbr.frag.slang` 顶点色解码）。
#[must_use]
pub fn linear_to_srgb(linear: [f32; 3]) -> [f32; 3] {
    [
        linear_channel_to_srgb(linear[0]),
        linear_channel_to_srgb(linear[1]),
        linear_channel_to_srgb(linear[2]),
    ]
}

/// 清洗并钳制线性 RGB 颜色，避免 NaN/Inf 或越界负值进入顶点缓冲。
#[must_use]
pub fn sanitize_linear_color(color: [f32; 3]) -> [f32; 3] {
    [
        if color[0].is_finite() {
            color[0].clamp(0.0, 1.0)
        } else {
            0.0
        },
        if color[1].is_finite() {
            color[1].clamp(0.0, 1.0)
        } else {
            0.0
        },
        if color[2].is_finite() {
            color[2].clamp(0.0, 1.0)
        } else {
            0.0
        },
    ]
}
