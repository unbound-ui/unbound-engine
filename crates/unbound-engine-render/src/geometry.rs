//! 程序化 PBR 几何原语与复合角色/道具/特效造型生成器。
//!
//! 所有原语均输出严格归一化的法线与切线 `[tx, ty, tz, 1.0]`，
//! 并内置非有限值（NaN/Inf）与零尺度退化防御。

use std::f32::consts::TAU;

use unbound_3d_core::PbrVertex;
use unbound_engine_core::Vec3;

/// 判断常规敌人是否应按精英怪渲染（叠加金属肩甲与精英光环）。
#[must_use]
pub fn is_elite_radius(radius: f32, threshold: f32) -> bool {
    radius.is_finite() && radius >= threshold
}

/// 将三维向量安全归一化；零向量或非有限值时返回 `fallback`。
#[must_use]
pub fn safe_normalize(v: [f32; 3], fallback: [f32; 3]) -> [f32; 3] {
    let len_sq = v[0] * v[0] + v[1] * v[1] + v[2] * v[2];
    if !len_sq.is_finite() || len_sq <= 1e-10 {
        return fallback;
    }
    let inv = len_sq.sqrt().recip();
    [v[0] * inv, v[1] * inv, v[2] * inv]
}

/// 基于面法线计算与之正交的单位切线 `[tx, ty, tz, 1.0]`。
#[must_use]
pub fn compute_tangent(normal: [f32; 3]) -> [f32; 4] {
    let n = safe_normalize(normal, [0.0, 1.0, 0.0]);
    let ref_axis = if n[1].abs() > 0.92 {
        [1.0, 0.0, 0.0]
    } else {
        [0.0, 1.0, 0.0]
    };
    let raw = cross(ref_axis, n);
    let t = safe_normalize(raw, [1.0, 0.0, 0.0]);
    [t[0], t[1], t[2], 1.0]
}

/// 追加一个经绕 Y 轴 `yaw_rad` 旋转的硬法线立方体（24 顶点 / 36 索引）。
pub fn append_oriented_box(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    center: [f32; 3],
    half_extents: [f32; 3],
    yaw_rad: f32,
    color: [f32; 3],
) {
    let (sin_y, cos_y) = sanitize_angle(yaw_rad).sin_cos();
    let hx = sanitize_min(half_extents[0], 0.01);
    let hy = sanitize_min(half_extents[1], 0.01);
    let hz = sanitize_min(half_extents[2], 0.01);

    let local_faces: [([f32; 3], [[f32; 3]; 4]); 6] = [
        (
            [0.0, 1.0, 0.0],
            [[-hx, hy, -hz], [-hx, hy, hz], [hx, hy, hz], [hx, hy, -hz]],
        ),
        (
            [0.0, -1.0, 0.0],
            [
                [-hx, -hy, hz],
                [-hx, -hy, -hz],
                [hx, -hy, -hz],
                [hx, -hy, hz],
            ],
        ),
        (
            [0.0, 0.0, 1.0],
            [[-hx, -hy, hz], [hx, -hy, hz], [hx, hy, hz], [-hx, hy, hz]],
        ),
        (
            [0.0, 0.0, -1.0],
            [
                [hx, -hy, -hz],
                [-hx, -hy, -hz],
                [-hx, hy, -hz],
                [hx, hy, -hz],
            ],
        ),
        (
            [1.0, 0.0, 0.0],
            [[hx, -hy, hz], [hx, -hy, -hz], [hx, hy, -hz], [hx, hy, hz]],
        ),
        (
            [-1.0, 0.0, 0.0],
            [
                [-hx, -hy, -hz],
                [-hx, -hy, hz],
                [-hx, hy, hz],
                [-hx, hy, -hz],
            ],
        ),
    ];

    let uvs = [[0.0, 0.0], [1.0, 0.0], [1.0, 1.0], [0.0, 1.0]];
    for (local_n, local_corners) in local_faces {
        let base = vertices.len() as u32;
        let normal = safe_normalize(rotate_y(local_n, sin_y, cos_y), [0.0, 1.0, 0.0]);
        let tangent = compute_tangent(normal);
        for (i, corner) in local_corners.iter().enumerate() {
            let r = rotate_y(*corner, sin_y, cos_y);
            let pos = [center[0] + r[0], center[1] + r[1], center[2] + r[2]];
            vertices.push(
                PbrVertex::new(pos, normal)
                    .with_tangent(tangent)
                    .with_uv0(uvs[i])
                    .with_color(color),
            );
        }
        push_quad_indices(indices, base);
    }
}

/// 追加一个沿任意方向向量 `direction` 对齐的四角棱柱（常用于能量弹与穿刺长矛）。
pub fn append_aligned_prism(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    center: [f32; 3],
    direction: [f32; 3],
    radius: f32,
    half_length: f32,
    color: [f32; 3],
) {
    let fwd = safe_normalize(direction, [0.0, 0.0, 1.0]);
    let up_ref = if fwd[1].abs() > 0.92 {
        [1.0, 0.0, 0.0]
    } else {
        [0.0, 1.0, 0.0]
    };
    let right = safe_normalize(cross(up_ref, fwd), [1.0, 0.0, 0.0]);
    let up = safe_normalize(cross(fwd, right), [0.0, 1.0, 0.0]);

    let r = sanitize_min(radius, 0.02);
    let hl = sanitize_min(half_length, 0.04);

    let to_world = |x: f32, y: f32, z: f32| -> [f32; 3] {
        [
            center[0] + right[0] * x + up[0] * y + fwd[0] * z,
            center[1] + right[1] * x + up[1] * y + fwd[1] * z,
            center[2] + right[2] * x + up[2] * y + fwd[2] * z,
        ]
    };

    let n_world = |x: f32, y: f32, z: f32| -> [f32; 3] {
        safe_normalize(
            [
                right[0] * x + up[0] * y + fwd[0] * z,
                right[1] * x + up[1] * y + fwd[1] * z,
                right[2] * x + up[2] * y + fwd[2] * z,
            ],
            fwd,
        )
    };

    let front = [
        to_world(-r, r, hl),
        to_world(r, r, hl),
        to_world(r, -r, hl),
        to_world(-r, -r, hl),
    ];
    let back = [
        to_world(-r, r, -hl),
        to_world(r, r, -hl),
        to_world(r, -r, -hl),
        to_world(-r, -r, -hl),
    ];

    push_face(
        vertices,
        indices,
        [front[0], front[3], front[2], front[1]],
        fwd,
        color,
    );
    push_face(
        vertices,
        indices,
        [back[1], back[2], back[3], back[0]],
        [-fwd[0], -fwd[1], -fwd[2]],
        color,
    );
    push_face(
        vertices,
        indices,
        [back[0], front[0], front[1], back[1]],
        n_world(0.0, 1.0, 0.0),
        color,
    );
    push_face(
        vertices,
        indices,
        [back[2], front[2], front[3], back[3]],
        n_world(0.0, -1.0, 0.0),
        color,
    );
    push_face(
        vertices,
        indices,
        [back[1], front[1], front[2], back[2]],
        n_world(1.0, 0.0, 0.0),
        color,
    );
    push_face(
        vertices,
        indices,
        [back[3], front[3], front[0], back[0]],
        n_world(-1.0, 0.0, 0.0),
        color,
    );
}

/// 追加一个悬浮晶体八面体（常用于经验宝石、法球核心与敌方弹幕）。
pub fn append_octahedron(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    center: [f32; 3],
    radius: f32,
    height_scale: f32,
    yaw_rad: f32,
    color: [f32; 3],
) {
    let r = sanitize_min(radius, 0.03);
    let h = r * sanitize_min(height_scale, 0.2);
    let (sin_y, cos_y) = sanitize_angle(yaw_rad).sin_cos();

    let offset = |p: [f32; 3]| -> [f32; 3] {
        let rot = rotate_y(p, sin_y, cos_y);
        [center[0] + rot[0], center[1] + rot[1], center[2] + rot[2]]
    };

    let top = offset([0.0, h, 0.0]);
    let bot = offset([0.0, -h, 0.0]);
    let ring = [
        offset([r, 0.0, 0.0]),
        offset([0.0, 0.0, r]),
        offset([-r, 0.0, 0.0]),
        offset([0.0, 0.0, -r]),
    ];

    for i in 0..4 {
        let next = (i + 1) % 4;
        push_tri(vertices, indices, top, ring[next], ring[i], color);
        push_tri(vertices, indices, bot, ring[i], ring[next], color);
    }
}

/// 追加一个底面朝下的四棱锥（常用于尖刺、冲锋头锥与 Boss 王冠）。
pub fn append_pyramid(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    base_center: [f32; 3],
    radius: f32,
    height: f32,
    yaw_rad: f32,
    color: [f32; 3],
) {
    let r = sanitize_min(radius, 0.03);
    let h = sanitize_min(height, 0.05);
    let (sin_y, cos_y) = sanitize_angle(yaw_rad).sin_cos();

    let offset = |p: [f32; 3]| -> [f32; 3] {
        let rot = rotate_y(p, sin_y, cos_y);
        [
            base_center[0] + rot[0],
            base_center[1] + rot[1],
            base_center[2] + rot[2],
        ]
    };

    let apex = offset([0.0, h, 0.0]);
    let corners = [
        offset([-r, 0.0, -r]),
        offset([r, 0.0, -r]),
        offset([r, 0.0, r]),
        offset([-r, 0.0, r]),
    ];

    for i in 0..4 {
        let next = (i + 1) % 4;
        push_tri(vertices, indices, apex, corners[i], corners[next], color);
    }
    push_face(
        vertices,
        indices,
        [corners[3], corners[2], corners[1], corners[0]],
        [0.0, -1.0, 0.0],
        color,
    );
}

/// 追加一个竖直低面数圆柱体（含顶底盖，最少 6 段）。
pub fn append_cylinder(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    base_center: [f32; 3],
    radius: f32,
    height: f32,
    segments: usize,
    color: [f32; 3],
) {
    let r = sanitize_min(radius, 0.03);
    let h = sanitize_min(height, 0.04);
    let segs = segments.max(6);
    let [cx, cy, cz] = base_center;
    let top_y = cy + h;

    let step = TAU / (segs as f32);
    for i in 0..segs {
        let a0 = (i as f32) * step;
        let a1 = ((i + 1) as f32) * step;
        let (s0, c0) = a0.sin_cos();
        let (s1, c1) = a1.sin_cos();
        let mid_angle = a0 + step * 0.5;
        let (sm, cm) = mid_angle.sin_cos();

        let p00 = [cx + c0 * r, cy, cz + s0 * r];
        let p10 = [cx + c1 * r, cy, cz + s1 * r];
        let p11 = [cx + c1 * r, top_y, cz + s1 * r];
        let p01 = [cx + c0 * r, top_y, cz + s0 * r];
        let side_n = safe_normalize([cm, 0.0, sm], [1.0, 0.0, 0.0]);
        push_face(vertices, indices, [p00, p01, p11, p10], side_n, color);

        // 顶盖与底盖三角扇。
        push_tri(vertices, indices, [cx, top_y, cz], p11, p01, color);
        push_tri(vertices, indices, [cx, cy, cz], p00, p10, color);
    }
}

/// 追加一个水平面（XZ 平面）圆环带，法线严格朝向 `+Y`。
pub fn append_ring(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    center: [f32; 3],
    inner_radius: f32,
    outer_radius: f32,
    segments: usize,
    color: [f32; 3],
) {
    let inner = inner_radius.max(0.0);
    let outer = sanitize_min(outer_radius, inner + 0.04);
    if !inner.is_finite() || outer <= inner + 1e-4 {
        return;
    }
    let segs = segments.max(8);
    let [cx, cy, cz] = center;
    let normal = [0.0, 1.0, 0.0];
    let tangent = [1.0, 0.0, 0.0, 1.0];
    let step = TAU / (segs as f32);

    for i in 0..segs {
        let a0 = (i as f32) * step;
        let a1 = ((i + 1) as f32) * step;
        let (s0, c0) = a0.sin_cos();
        let (s1, c1) = a1.sin_cos();
        let u0 = (i as f32) / (segs as f32);
        let u1 = ((i + 1) as f32) / (segs as f32);

        let base = vertices.len() as u32;
        let corners = [
            ([cx + c0 * inner, cy, cz + s0 * inner], [u0, 0.0]),
            ([cx + c0 * outer, cy, cz + s0 * outer], [u0, 1.0]),
            ([cx + c1 * outer, cy, cz + s1 * outer], [u1, 1.0]),
            ([cx + c1 * inner, cy, cz + s1 * inner], [u1, 0.0]),
        ];
        for (pos, uv) in corners {
            vertices.push(
                PbrVertex::new(pos, normal)
                    .with_tangent(tangent)
                    .with_uv0(uv)
                    .with_color(color),
            );
        }
        push_quad_indices(indices, base);
    }
}

/// 追加一个水平面（XZ 平面）轴对齐矩形面片，法线朝向 `+Y`。
pub fn append_ground_quad(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    center: [f32; 3],
    half_x: f32,
    half_z: f32,
    color: [f32; 3],
) {
    let hx = sanitize_min(half_x, 0.05);
    let hz = sanitize_min(half_z, 0.05);
    let base = vertices.len() as u32;
    let [cx, cy, cz] = center;
    let normal = [0.0, 1.0, 0.0];
    let tangent = [1.0, 0.0, 0.0, 1.0];
    let corners = [
        ([cx - hx, cy, cz - hz], [0.0, 0.0]),
        ([cx - hx, cy, cz + hz], [0.0, 1.0]),
        ([cx + hx, cy, cz + hz], [1.0, 1.0]),
        ([cx + hx, cy, cz - hz], [1.0, 0.0]),
    ];
    for (pos, uv) in corners {
        vertices.push(
            PbrVertex::new(pos, normal)
                .with_tangent(tangent)
                .with_uv0(uv)
                .with_color(color),
        );
    }
    push_quad_indices(indices, base);
}

/// 构建竞技场战术棋盘地面、中心锚点环与四周边框灯塔柱。
pub fn append_arena_geometry(
    floor_verts: &mut Vec<PbrVertex>,
    floor_idx: &mut Vec<u32>,
    accent_verts: &mut Vec<PbrVertex>,
    accent_idx: &mut Vec<u32>,
    half_extent: f32,
) {
    let half = sanitize_min(half_extent, 8.0);
    let grid = 8usize;
    let tile_size = (half * 2.0) / (grid as f32);
    let tile_half = tile_size * 0.5;

    // 战术棋盘明暗分区（已处于 sRGB 观感区间）。
    let light_tile = [0.92, 0.94, 0.98];
    let dark_tile = [0.68, 0.72, 0.79];

    for gx in 0..grid {
        for gz in 0..grid {
            let cx = -half + ((gx as f32) + 0.5) * tile_size;
            let cz = -half + ((gz as f32) + 0.5) * tile_size;
            let color = if (gx + gz) % 2 == 0 {
                light_tile
            } else {
                dark_tile
            };
            append_ground_quad(
                floor_verts,
                floor_idx,
                [cx, 0.0, cz],
                tile_half,
                tile_half,
                color,
            );
        }
    }

    // 中心视觉定位圆环。
    let accent_color = [0.78, 0.92, 1.0];
    append_ring(
        accent_verts,
        accent_idx,
        [0.0, 0.015, 0.0],
        (half * 0.14).max(1.8),
        (half * 0.165).max(2.15),
        24,
        accent_color,
    );

    // 四周边框护栏带。
    let border_half_w = 0.28;
    let border_half_h = 0.32;
    append_oriented_box(
        accent_verts,
        accent_idx,
        [0.0, border_half_h, -half],
        [half + border_half_w, border_half_h, border_half_w],
        0.0,
        accent_color,
    );
    append_oriented_box(
        accent_verts,
        accent_idx,
        [0.0, border_half_h, half],
        [half + border_half_w, border_half_h, border_half_w],
        0.0,
        accent_color,
    );
    append_oriented_box(
        accent_verts,
        accent_idx,
        [-half, border_half_h, 0.0],
        [border_half_w, border_half_h, half],
        0.0,
        accent_color,
    );
    append_oriented_box(
        accent_verts,
        accent_idx,
        [half, border_half_h, 0.0],
        [border_half_w, border_half_h, half],
        0.0,
        accent_color,
    );

    // 四角与四边中点灯塔锚点柱。
    let beacons = [
        [-half, -half, 2.2],
        [half, -half, 2.2],
        [half, half, 2.2],
        [-half, half, 2.2],
        [0.0, -half, 1.4],
        [0.0, half, 1.4],
        [-half, 0.0, 1.4],
        [half, 0.0, 1.4],
    ];
    for [bx, bz, height] in beacons {
        append_cylinder(
            accent_verts,
            accent_idx,
            [bx, 0.0, bz],
            0.46,
            height,
            8,
            accent_color,
        );
        append_octahedron(
            accent_verts,
            accent_idx,
            [bx, height + 0.55, bz],
            0.34,
            1.4,
            0.0,
            [0.95, 1.0, 1.0],
        );
    }
}

/// 封装单个材质桶的顶点与索引缓冲可变引用，减少复合造型函数参数个数。
pub struct MeshSink<'a> {
    /// 目标顶点缓冲。
    pub vertices: &'a mut Vec<PbrVertex>,
    /// 目标索引缓冲。
    pub indices: &'a mut Vec<u32>,
}

impl<'a> MeshSink<'a> {
    /// 从顶点与索引缓冲可变引用构造 [`MeshSink`]。
    #[must_use]
    pub const fn new(vertices: &'a mut Vec<PbrVertex>, indices: &'a mut Vec<u32>) -> Self {
        Self { vertices, indices }
    }
}

/// 生成玩家复合角色（躯干、肩甲与前向发光面罩/能量核）。
pub fn append_player_model(
    body: &mut MeshSink<'_>,
    armor: &mut MeshSink<'_>,
    fx: &mut MeshSink<'_>,
    pos: Vec3,
    yaw_rad: f32,
    radius: f32,
    color: [f32; 3],
) {
    let r = sanitize_min(radius, 0.25);
    let h = r * 1.45;
    let (sin_y, cos_y) = sanitize_angle(yaw_rad).sin_cos();

    // 躯干主体。
    append_oriented_box(
        body.vertices,
        body.indices,
        [pos.x, pos.y + h, pos.z],
        [r * 0.72, h * 0.85, r * 0.55],
        yaw_rad,
        color,
    );
    // 头部。
    append_oriented_box(
        body.vertices,
        body.indices,
        [pos.x, pos.y + h * 2.05, pos.z],
        [r * 0.44, r * 0.42, r * 0.44],
        yaw_rad,
        color,
    );
    // 金属双肩甲。
    for side in [-1.0_f32, 1.0_f32] {
        let sh = rotate_y([side * r * 0.92, h * 1.42, 0.0], sin_y, cos_y);
        append_oriented_box(
            armor.vertices,
            armor.indices,
            [pos.x + sh[0], pos.y + sh[1], pos.z + sh[2]],
            [r * 0.34, r * 0.32, r * 0.46],
            yaw_rad,
            [0.82, 0.90, 0.98],
        );
    }
    // 前向发光面罩，清晰传达角色朝向。
    let visor = rotate_y([0.0, h * 2.06, r * 0.42], sin_y, cos_y);
    append_oriented_box(
        fx.vertices,
        fx.indices,
        [pos.x + visor[0], pos.y + visor[1], pos.z + visor[2]],
        [r * 0.36, r * 0.14, r * 0.14],
        yaw_rad,
        [0.88, 1.0, 1.0],
    );
    // 胸前能量核。
    let core = rotate_y([0.0, h * 1.15, r * 0.56], sin_y, cos_y);
    append_octahedron(
        fx.vertices,
        fx.indices,
        [pos.x + core[0], pos.y + core[1], pos.z + core[2]],
        r * 0.24,
        1.25,
        yaw_rad,
        [0.85, 0.98, 1.0],
    );
}

/// 生成精英怪叠加标识（金属肩甲与底部精英光环）。
pub fn append_elite_ornaments(
    armor_verts: &mut Vec<PbrVertex>,
    armor_idx: &mut Vec<u32>,
    accent_verts: &mut Vec<PbrVertex>,
    accent_idx: &mut Vec<u32>,
    pos: Vec3,
    yaw_rad: f32,
    radius: f32,
) {
    let r = sanitize_min(radius, 0.4);
    let (sin_y, cos_y) = sanitize_angle(yaw_rad).sin_cos();
    for side in [-1.0_f32, 1.0_f32] {
        let p = rotate_y([side * r * 0.98, r * 1.55, 0.0], sin_y, cos_y);
        append_oriented_box(
            armor_verts,
            armor_idx,
            [pos.x + p[0], pos.y + p[1], pos.z + p[2]],
            [r * 0.30, r * 0.34, r * 0.42],
            yaw_rad,
            [0.95, 0.80, 0.38],
        );
    }
    append_ring(
        accent_verts,
        accent_idx,
        [pos.x, pos.y + 0.04, pos.z],
        r * 1.08,
        r * 1.28,
        12,
        [1.0, 0.84, 0.36],
    );
}

/// 生成终局 Boss 多层装甲巨像造型（底座、胸甲、王冠尖刺与猩红核心）。
pub fn append_boss_model(
    body: &mut MeshSink<'_>,
    armor: &mut MeshSink<'_>,
    danger: &mut MeshSink<'_>,
    pos: Vec3,
    yaw_rad: f32,
    radius: f32,
    color: [f32; 3],
) {
    let r = sanitize_min(radius, 0.9);
    let (sin_y, cos_y) = sanitize_angle(yaw_rad).sin_cos();

    // 下盘重装底柱。
    append_cylinder(
        armor.vertices,
        armor.indices,
        [pos.x, pos.y, pos.z],
        r * 0.92,
        r * 1.1,
        10,
        [0.42, 0.36, 0.44],
    );
    // 巨像主体躯干。
    append_oriented_box(
        body.vertices,
        body.indices,
        [pos.x, pos.y + r * 1.95, pos.z],
        [r * 0.96, r * 1.05, r * 0.78],
        yaw_rad,
        color,
    );
    // 宽厚双肩塔甲。
    for side in [-1.0_f32, 1.0_f32] {
        let p = rotate_y([side * r * 1.22, r * 2.55, 0.0], sin_y, cos_y);
        append_oriented_box(
            armor.vertices,
            armor.indices,
            [pos.x + p[0], pos.y + p[1], pos.z + p[2]],
            [r * 0.42, r * 0.52, r * 0.62],
            yaw_rad,
            [0.72, 0.58, 0.66],
        );
    }
    // 王冠尖刺（中心高尖 + 四周副刺）。
    append_pyramid(
        armor.vertices,
        armor.indices,
        [pos.x, pos.y + r * 3.0, pos.z],
        r * 0.58,
        r * 1.15,
        yaw_rad,
        [0.95, 0.78, 0.32],
    );
    for angle_deg in [0.0_f32, 90.0, 180.0, 270.0] {
        let a = angle_deg.to_radians();
        let crown_off = rotate_y(
            [a.cos() * r * 0.62, r * 2.95, a.sin() * r * 0.62],
            sin_y,
            cos_y,
        );
        append_pyramid(
            armor.vertices,
            armor.indices,
            [
                pos.x + crown_off[0],
                pos.y + crown_off[1],
                pos.z + crown_off[2],
            ],
            r * 0.22,
            r * 0.68,
            yaw_rad + a,
            [0.95, 0.72, 0.28],
        );
    }
    // 胸腔猩红能量核。
    let core = rotate_y([0.0, r * 2.05, r * 0.85], sin_y, cos_y);
    append_octahedron(
        danger.vertices,
        danger.indices,
        [pos.x + core[0], pos.y + core[1], pos.z + core[2]],
        r * 0.42,
        1.25,
        yaw_rad,
        [1.0, 0.88, 0.90],
    );
}

/// 生成道具造型（按尺寸与色彩自动区分回复十字、金色宝箱与青蓝磁铁）。
pub fn append_pickup_model(
    glow: &mut MeshSink<'_>,
    armor: &mut MeshSink<'_>,
    pos: Vec3,
    yaw_rad: f32,
    radius: f32,
    linear_tint: [f32; 3],
    srgb_color: [f32; 3],
) {
    let r = sanitize_min(radius, 0.16);
    let [lr, lg, lb] = linear_tint;
    let is_chest = r >= 0.42 || (lr > 0.7 && lg > 0.55 && lb < 0.3);
    let is_magnet = !is_chest && lb > 0.65 && lb > lr * 1.4;

    if is_chest {
        // 金色宝箱底座与金属锁扣。
        append_oriented_box(
            armor.vertices,
            armor.indices,
            [pos.x, pos.y + r * 0.65, pos.z],
            [r * 0.95, r * 0.62, r * 0.68],
            yaw_rad,
            [0.96, 0.80, 0.32],
        );
        append_oriented_box(
            glow.vertices,
            glow.indices,
            [pos.x, pos.y + r * 1.32, pos.z],
            [r * 0.86, r * 0.18, r * 0.58],
            yaw_rad,
            [1.0, 0.94, 0.56],
        );
    } else if is_magnet {
        // 青蓝磁铁 U 型轮廓。
        let (sin_y, cos_y) = sanitize_angle(yaw_rad).sin_cos();
        append_oriented_box(
            glow.vertices,
            glow.indices,
            [pos.x, pos.y + r * 0.55, pos.z],
            [r * 0.78, r * 0.24, r * 0.26],
            yaw_rad,
            srgb_color,
        );
        for side in [-1.0_f32, 1.0_f32] {
            let arm = rotate_y([side * r * 0.56, r * 0.95, 0.0], sin_y, cos_y);
            append_oriented_box(
                armor.vertices,
                armor.indices,
                [pos.x + arm[0], pos.y + arm[1], pos.z + arm[2]],
                [r * 0.22, r * 0.56, r * 0.24],
                yaw_rad,
                [0.72, 0.94, 1.0],
            );
        }
    } else {
        // 生命回复悬浮立体十字。
        let cy = pos.y + r * 1.05;
        append_oriented_box(
            glow.vertices,
            glow.indices,
            [pos.x, cy, pos.z],
            [r * 0.82, r * 0.28, r * 0.28],
            yaw_rad,
            srgb_color,
        );
        append_oriented_box(
            glow.vertices,
            glow.indices,
            [pos.x, cy, pos.z],
            [r * 0.28, r * 0.82, r * 0.28],
            yaw_rad,
            srgb_color,
        );
    }
}

fn push_face(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    corners: [[f32; 3]; 4],
    normal: [f32; 3],
    color: [f32; 3],
) {
    let n = safe_normalize(normal, [0.0, 1.0, 0.0]);
    let t = compute_tangent(n);
    let base = vertices.len() as u32;
    let uvs = [[0.0, 0.0], [1.0, 0.0], [1.0, 1.0], [0.0, 1.0]];
    for (i, pos) in corners.iter().enumerate() {
        vertices.push(
            PbrVertex::new(*pos, n)
                .with_tangent(t)
                .with_uv0(uvs[i])
                .with_color(color),
        );
    }
    push_quad_indices(indices, base);
}

fn push_tri(
    vertices: &mut Vec<PbrVertex>,
    indices: &mut Vec<u32>,
    a: [f32; 3],
    b: [f32; 3],
    c: [f32; 3],
    color: [f32; 3],
) {
    let ab = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
    let ac = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
    let normal = safe_normalize(cross(ab, ac), [0.0, 1.0, 0.0]);
    let tangent = compute_tangent(normal);
    let base = vertices.len() as u32;
    vertices.push(
        PbrVertex::new(a, normal)
            .with_tangent(tangent)
            .with_uv0([0.5, 1.0])
            .with_color(color),
    );
    vertices.push(
        PbrVertex::new(b, normal)
            .with_tangent(tangent)
            .with_uv0([0.0, 0.0])
            .with_color(color),
    );
    vertices.push(
        PbrVertex::new(c, normal)
            .with_tangent(tangent)
            .with_uv0([1.0, 0.0])
            .with_color(color),
    );
    indices.extend_from_slice(&[base, base + 1, base + 2]);
}

fn push_quad_indices(indices: &mut Vec<u32>, base: u32) {
    indices.extend_from_slice(&[base, base + 1, base + 2, base, base + 2, base + 3]);
}

fn cross(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

fn rotate_y(p: [f32; 3], sin_y: f32, cos_y: f32) -> [f32; 3] {
    [
        p[0] * cos_y + p[2] * sin_y,
        p[1],
        -p[0] * sin_y + p[2] * cos_y,
    ]
}

fn sanitize_angle(angle: f32) -> f32 {
    if angle.is_finite() { angle } else { 0.0 }
}

fn sanitize_min(value: f32, min_val: f32) -> f32 {
    if value.is_finite() {
        value.max(min_val)
    } else {
        min_val
    }
}
