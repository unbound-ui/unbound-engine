//! 通用程序化 3D PBR 几何原语生成器。
//!
//! 所有原语均输出严格归一化的法线与切线 `[tx, ty, tz, 1.0]`，
//! 并内置非有限值（NaN/Inf）与零尺度退化防御。

use std::f32::consts::TAU;

use unbound_3d_core::PbrVertex;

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
