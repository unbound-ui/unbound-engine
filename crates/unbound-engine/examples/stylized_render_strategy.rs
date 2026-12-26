//! 最小自定义风格化 `RenderStrategy` 黄金范例（纯程序化几何体，零重型外部美术资产）。
//!
//! 完整演示 `unbound-engine` 与 `unbound-3d` 画风中立架构的标准接入方式：
//! - 编写零 PBR 依赖的自定义卡通/描边 [`RenderStrategy`]（`cel_base_pass -> cel_outline_pass -> cel_composite_pass`）；
//! - 使用 64 位 [`RenderLayerMask`]（含高位第 40 位描边层）过滤不同 Pass 的绘制实例；
//! - 使用自定义 `#[repr(C)]` 风格化材质载荷与 [`MaterialHandle`] 透传至全局材质 SSBO，并绑定程序化 4x1 Ramp 贴图；
//! - 在同一进程中让主游戏视口运行自定义风格化 `RenderStrategy`、让资产预览视口回落官方 [`DefaultPbrStrategy`]，
//!   两者共享同一份 [`SharedHostAssetPool`] 并均遵守 `SrgbEncodedUnorm8` 出口契约；
//! - 验证运行期热切换策略触发 `on_detach`、四阶段 ECS 主循环增量同步、双跑 [`LayeredWorldHash`] 逐比特一致与 `RetainedRenderWorld::reset_for_pie()` 退出零残留清理。

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::{
    DirtyDomain, Entity, LayeredWorldHash, PreviousTransform, Stage, SystemContext, Transform, Vec3,
};
use unbound_engine::prelude::{
    DEFAULT_PBR_STRATEGY_NAME, MaterialHandle, OutputColorContract, RenderLayerMask,
    RenderStrategy, SceneRenderer, SharedHostAssetPool, StrategyFrameInput, StrategyFramePlan,
    ViewportBridge, ViewportBridgeConfig, ViewportFrameCommit, ViewportId, assemble_headless_app,
    compute_layered_world_hash,
};
use unbound_engine::render::{
    BlendState, CameraState, CanvasDesc, CanvasDimension, CanvasExtent, CanvasFormat,
    CanvasLifetime, CanvasUsage, ColorAttachmentDesc, CullMode, DepthState,
    DepthStencilAttachmentDesc, DrawCommand, DrawPrimitive, FrontFace, GraphicsPipelineDesc,
    LightingConfig, LoadOp, MeshData, MeshId, PassCommand, PassDesc, PassKind, PassResourceAccess,
    PassResourceBinding, PbrMaterial, PolygonMode, PrimitiveTopology, RenderCamera, RenderMesh,
    RenderResult, RetainedRenderWorld, ShaderModuleDesc, ShaderPipelineDesc, ShaderReflectionDesc,
    ShaderStage, StencilState, StoreOp, Submesh, TextureRgba8, VertexInputLayout, geometry,
};

/// 默认确定性仿真种子。
const DEFAULT_SEED: u64 = 0x5354_594C_0002_2026;
/// 默认无头回归仿真 Tick 数量。
const DEFAULT_TICKS: u64 = 120;
/// 固定仿真步长（秒）。
const FIXED_DT: f32 = 1.0 / 60.0;
/// 周期性切换风格化材质与高位描边层的 Tick 间隔。
const STYLE_TOGGLE_INTERVAL: u64 = 30;

/// 自定义风格化渲染策略名称。
const STYLIZED_STRATEGY_NAME: &str = "minimal_stylized_cel";

/// 主游戏视口与资产预览视口 ID。
const MAIN_VIEWPORT_ID: u64 = 101;
const PREVIEW_VIEWPORT_ID: u64 = 102;

/// 程序化网格资源 ID。
const MESH_ARENA: MeshId = MeshId::new(10);
const MESH_CHARACTER: MeshId = MeshId::new(11);
const MESH_CRYSTAL: MeshId = MeshId::new(12);

/// 自定义风格化材质 SSBO 句柄。
const MAT_CEL_GROUND: MaterialHandle = MaterialHandle::new(100);
const MAT_CEL_HERO: MaterialHandle = MaterialHandle::new(101);
const MAT_CEL_HERO_EMPOWERED: MaterialHandle = MaterialHandle::new(102);
const MAT_CEL_OUTLINE: MaterialHandle = MaterialHandle::new(103);

/// 64 位 `RenderLayerMask` 业务分层语义（高位第 40 位用于演示无 8 位 Stencil 限制的描边分层）。
const LAYER_CEL_SURFACE: RenderLayerMask = RenderLayerMask::layer(0);
const LAYER_CEL_CHARACTER: RenderLayerMask = RenderLayerMask::layer(1);
const LAYER_CEL_OUTLINE: RenderLayerMask = RenderLayerMask::layer(40);

/// 程序化 4x1 卡通阶梯 Ramp 贴图逻辑 ID。
const RAMP_TEXTURE_ID: u32 = 10;
/// 仅用于纯 CPU 声明式 `StrategyFramePlan::validate()` 校验的占位 SPIR-V 魔数头（不可提交给真实 GPU 后端编译）。
const PLACEHOLDER_CPU_SPIRV_WORDS: [u32; 2] = [0x0723_0203, 0x0001_0500];

/// 命令行解析后的运行配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliOptions {
    headless: bool,
    ticks: u64,
}

/// 自定义 `#[repr(C)]` 风格化卡通材质载荷（零 PBR 字段依赖）。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct StylizedCelMaterial {
    base_color: [f32; 4],
    shadow_color: [f32; 4],
    outline_color: [f32; 4],
    cel_bands: f32,
    rim_power: f32,
    outline_width: f32,
    ramp_texture_id: u32,
}

impl StylizedCelMaterial {
    /// 显式序列化为 64 字节小端字节流，用于写入共享材质 SSBO。
    fn to_le_bytes(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(64);
        for channel in self
            .base_color
            .into_iter()
            .chain(self.shadow_color)
            .chain(self.outline_color)
        {
            bytes.extend_from_slice(&channel.to_le_bytes());
        }
        bytes.extend_from_slice(&self.cel_bands.to_le_bytes());
        bytes.extend_from_slice(&self.rim_power.to_le_bytes());
        bytes.extend_from_slice(&self.outline_width.to_le_bytes());
        bytes.extend_from_slice(&self.ramp_texture_id.to_le_bytes());
        bytes
    }
}

/// 最小自定义风格化卡通 + 反向法线描边 `RenderStrategy`（零 PBR 依赖、零 Vulkan 句柄）。
struct MinimalStylizedCelStrategy {
    last_extent: Option<(u32, u32)>,
    detach_counter: Arc<AtomicU64>,
}

impl MinimalStylizedCelStrategy {
    fn new(detach_counter: Arc<AtomicU64>) -> Self {
        Self {
            last_extent: None,
            detach_counter,
        }
    }

    /// 构造最小声明式 Graphics PSO 描述符（纯 CPU 校验占位 SPIR-V 魔数头）。
    fn make_graphics_pso(
        label: &str,
        cull_mode: CullMode,
        color_format: CanvasFormat,
        depth_format: Option<CanvasFormat>,
    ) -> ShaderPipelineDesc {
        ShaderPipelineDesc::graphics(GraphicsPipelineDesc {
            vertex_shader: ShaderModuleDesc {
                stage: ShaderStage::Vertex,
                entry_point: String::from("vs_main"),
                spirv_words: PLACEHOLDER_CPU_SPIRV_WORDS.to_vec(),
                source_label: format!("{label}.vert"),
                reflection: ShaderReflectionDesc::default(),
            },
            fragment_shader: Some(ShaderModuleDesc {
                stage: ShaderStage::Fragment,
                entry_point: String::from("fs_main"),
                spirv_words: PLACEHOLDER_CPU_SPIRV_WORDS.to_vec(),
                source_label: format!("{label}.frag"),
                reflection: ShaderReflectionDesc::default(),
            }),
            vertex_layout: VertexInputLayout::default(),
            topology: PrimitiveTopology::TriangleList,
            polygon_mode: PolygonMode::Fill,
            cull_mode,
            front_face: FrontFace::CounterClockwise,
            depth_state: DepthState::DISABLED,
            stencil_state: StencilState::default(),
            blend_states: vec![BlendState::OPAQUE],
            color_formats: vec![color_format],
            depth_stencil_format: depth_format,
            msaa_samples: 1,
            push_constant_size: 0,
        })
    }
}

impl RenderStrategy for MinimalStylizedCelStrategy {
    fn name(&self) -> &str {
        STYLIZED_STRATEGY_NAME
    }

    fn output_color_contract(&self) -> OutputColorContract {
        OutputColorContract::SrgbEncodedUnorm8
    }

    fn on_resize(&mut self, width: u32, height: u32) {
        self.last_extent = Some((width.max(1), height.max(1)));
    }

    fn on_detach(&mut self) {
        self.last_extent = None;
        self.detach_counter.fetch_add(1, Ordering::Relaxed);
    }

    fn build_frame_plan(&mut self, input: &StrategyFrameInput) -> RenderResult<StrategyFramePlan> {
        let mut plan = StrategyFramePlan::new(CanvasDesc {
            name: input.output_canvas_name.clone(),
            format: input.output_format,
            dimension: CanvasDimension::D2,
            extent: CanvasExtent::FULL_VIEWPORT,
            msaa_samples: 1,
            lifetime: CanvasLifetime::Transient,
            usage: CanvasUsage::COLOR_ATTACHMENT | CanvasUsage::SAMPLED,
        });
        let output_id = plan.output_canvas;

        let cel_hdr_id = plan.add_canvas(CanvasDesc {
            name: String::from("cel_hdr_color"),
            format: CanvasFormat::Rgba16Float,
            dimension: CanvasDimension::D2,
            extent: CanvasExtent::FULL_VIEWPORT,
            msaa_samples: 1,
            lifetime: CanvasLifetime::Transient,
            usage: CanvasUsage::COLOR_ATTACHMENT | CanvasUsage::SAMPLED,
        });
        let cel_depth_id = plan.add_canvas(CanvasDesc {
            name: String::from("cel_depth"),
            format: CanvasFormat::D32Float,
            dimension: CanvasDimension::D2,
            extent: CanvasExtent::FULL_VIEWPORT,
            msaa_samples: 1,
            lifetime: CanvasLifetime::Transient,
            usage: CanvasUsage::DEPTH_STENCIL_ATTACHMENT,
        });

        let cel_base_pso = plan.add_pipeline(Self::make_graphics_pso(
            "stylized_cel_base",
            CullMode::Back,
            CanvasFormat::Rgba16Float,
            Some(CanvasFormat::D32Float),
        ));
        let cel_outline_pso = plan.add_pipeline(Self::make_graphics_pso(
            "stylized_cel_outline",
            CullMode::Front,
            CanvasFormat::Rgba16Float,
            Some(CanvasFormat::D32Float),
        ));
        let cel_composite_pso = plan.add_pipeline(Self::make_graphics_pso(
            "stylized_cel_composite",
            CullMode::None,
            input.output_format,
            None,
        ));

        // Pass 1：卡通主着色，仅绘制携带 LAYER_CEL_SURFACE 的实例，各自使用其绑定 MaterialHandle。
        plan.add_pass(PassDesc {
            name: String::from("cel_base_pass"),
            kind: PassKind::Graphics,
            accesses: vec![
                PassResourceBinding {
                    canvas: cel_hdr_id,
                    access: PassResourceAccess::ColorAttachmentWrite,
                },
                PassResourceBinding {
                    canvas: cel_depth_id,
                    access: PassResourceAccess::DepthStencilWrite,
                },
            ],
            color_attachments: vec![ColorAttachmentDesc {
                canvas: cel_hdr_id,
                load_op: LoadOp::Clear([0.08, 0.11, 0.16, 1.0]),
                store_op: StoreOp::Store,
                resolve_target: None,
            }],
            depth_stencil_attachment: Some(DepthStencilAttachmentDesc {
                canvas: cel_depth_id,
                depth_load_op: LoadOp::Clear(0.0),
                depth_store_op: StoreOp::Store,
                stencil_load_op: LoadOp::DontCare,
                stencil_store_op: StoreOp::DontCare,
                read_only: false,
            }),
            side_effect: false,
            capture_output: false,
            commands: vec![PassCommand::Draw(DrawCommand {
                pipeline: cel_base_pso,
                push_constants: Vec::new(),
                primitive: DrawPrimitive::FilteredInstances {
                    layer_mask: LAYER_CEL_SURFACE,
                    material_override: None,
                },
            })],
        });

        // Pass 2：描边通道，按高位 64 位 LAYER_CEL_OUTLINE 过滤并统一覆盖为 MAT_CEL_OUTLINE。
        plan.add_pass(PassDesc {
            name: String::from("cel_outline_pass"),
            kind: PassKind::Graphics,
            accesses: vec![
                PassResourceBinding {
                    canvas: cel_hdr_id,
                    access: PassResourceAccess::ColorAttachmentWrite,
                },
                PassResourceBinding {
                    canvas: cel_depth_id,
                    access: PassResourceAccess::DepthStencilRead,
                },
            ],
            color_attachments: vec![ColorAttachmentDesc {
                canvas: cel_hdr_id,
                load_op: LoadOp::Load,
                store_op: StoreOp::Store,
                resolve_target: None,
            }],
            depth_stencil_attachment: Some(DepthStencilAttachmentDesc {
                canvas: cel_depth_id,
                depth_load_op: LoadOp::Load,
                depth_store_op: StoreOp::DontCare,
                stencil_load_op: LoadOp::DontCare,
                stencil_store_op: StoreOp::DontCare,
                read_only: true,
            }),
            side_effect: false,
            capture_output: false,
            commands: vec![PassCommand::Draw(DrawCommand {
                pipeline: cel_outline_pso,
                push_constants: Vec::new(),
                primitive: DrawPrimitive::FilteredInstances {
                    layer_mask: LAYER_CEL_OUTLINE,
                    material_override: Some(MAT_CEL_OUTLINE),
                },
            })],
        });

        // Pass 3：风格化合成出口，写入宿主 SrgbEncodedUnorm8 目标画布。
        plan.add_pass(PassDesc {
            name: String::from("cel_composite_pass"),
            kind: PassKind::Graphics,
            accesses: vec![
                PassResourceBinding {
                    canvas: cel_hdr_id,
                    access: PassResourceAccess::SampledRead,
                },
                PassResourceBinding {
                    canvas: output_id,
                    access: PassResourceAccess::ColorAttachmentWrite,
                },
            ],
            color_attachments: vec![ColorAttachmentDesc {
                canvas: output_id,
                load_op: LoadOp::Clear([0.0, 0.0, 0.0, 1.0]),
                store_op: StoreOp::Store,
                resolve_target: None,
            }],
            depth_stencil_attachment: None,
            side_effect: true,
            capture_output: true,
            commands: vec![PassCommand::Draw(DrawCommand {
                pipeline: cel_composite_pso,
                push_constants: Vec::new(),
                primitive: DrawPrimitive::FullscreenTriangle,
            })],
        });

        plan.validate()?;
        Ok(plan)
    }
}

/// 场景内受 `FixedUpdate` 驱动的风格化实体句柄集合。
#[derive(Debug, Clone, Copy)]
struct StylizedSceneEntities {
    character: Entity,
    crystal: Entity,
    phase_rad: f32,
}

/// 多视口路由渲染器：主视口挂载自定义风格化策略，预览视口回落官方 `DefaultPbrStrategy`。
struct MultiViewportStylizedRenderer {
    stylized_viewport_id: ViewportId,
    detach_counter: Arc<AtomicU64>,
    camera: CameraState,
    lighting: LightingConfig,
    stylized_commits: u64,
    preview_commits: u64,
    last_stylized_outline_hits: usize,
}

impl MultiViewportStylizedRenderer {
    fn new(stylized_viewport_id: ViewportId, detach_counter: Arc<AtomicU64>) -> Self {
        Self {
            stylized_viewport_id,
            detach_counter,
            camera: CameraState::default(),
            lighting: LightingConfig::default(),
            stylized_commits: 0,
            preview_commits: 0,
            last_stylized_outline_hits: 0,
        }
    }
}

impl SceneRenderer<CameraState> for MultiViewportStylizedRenderer {
    fn prepare_frame(&mut self, scene_camera: &CameraState, _delta_seconds: f32) {
        self.camera = *scene_camera;
    }

    fn build_mesh_data(&self, _scene: &CameraState) -> MeshData {
        build_procedural_arena_mesh()
    }

    fn camera_state(&self) -> CameraState {
        self.camera
    }

    fn lighting_config(&self) -> LightingConfig {
        self.lighting
    }

    fn create_viewport_strategy(&self, viewport_id: ViewportId) -> Option<Box<dyn RenderStrategy>> {
        if viewport_id == self.stylized_viewport_id {
            Some(Box::new(MinimalStylizedCelStrategy::new(Arc::clone(
                &self.detach_counter,
            ))))
        } else {
            None
        }
    }

    fn submit_viewport_frame(&mut self, commit: &ViewportFrameCommit<'_>) {
        if commit.viewport_id == self.stylized_viewport_id {
            self.stylized_commits = self.stylized_commits.saturating_add(1);
            if commit.instances_changed {
                self.last_stylized_outline_hits = commit
                    .instances
                    .iter()
                    .filter(|inst| inst.layer_mask.intersects(LAYER_CEL_OUTLINE))
                    .count();
            }
        } else {
            self.preview_commits = self.preview_commits.saturating_add(1);
        }
    }
}

/// 单次确定性无头运行结果摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
struct RunSummary {
    final_hash: LayeredWorldHash,
    retained_hash: [u8; 32],
    stylized_commits: u64,
    preview_commits: u64,
    outline_layer_hits: usize,
    stylized_pass_count: usize,
    detach_count: u64,
}

/// 生成程序化风格化舞台地面网格。
fn build_procedural_arena_mesh() -> MeshData {
    let mut vertices = Vec::new();
    let mut indices = Vec::new();
    geometry::append_ground_quad(
        &mut vertices,
        &mut indices,
        [0.0, 0.0, 0.0],
        10.0,
        10.0,
        [0.34, 0.44, 0.56],
    );
    geometry::append_ring(
        &mut vertices,
        &mut indices,
        [0.0, 0.04, 0.0],
        2.6,
        3.0,
        24,
        [0.95, 0.72, 0.25],
    );
    let index_count = u32::try_from(indices.len()).unwrap_or(0);
    MeshData::new(
        vertices,
        indices,
        vec![Submesh::new(0, index_count, 0)],
        vec![PbrMaterial::default()],
    )
}

/// 生成程序化角色占位网格（圆柱身躯 + 锥顶）。
fn build_procedural_character_mesh() -> MeshData {
    let mut vertices = Vec::new();
    let mut indices = Vec::new();
    geometry::append_cylinder(
        &mut vertices,
        &mut indices,
        [0.0, 0.0, 0.0],
        0.45,
        1.4,
        10,
        [0.92, 0.36, 0.42],
    );
    geometry::append_pyramid(
        &mut vertices,
        &mut indices,
        [0.0, 1.4, 0.0],
        0.55,
        0.6,
        0.0,
        [1.0, 0.85, 0.35],
    );
    let index_count = u32::try_from(indices.len()).unwrap_or(0);
    MeshData::new(
        vertices,
        indices,
        vec![Submesh::new(0, index_count, 0)],
        vec![PbrMaterial::default()],
    )
}

/// 生成程序化悬浮晶体网格。
fn build_procedural_crystal_mesh() -> MeshData {
    let mut vertices = Vec::new();
    let mut indices = Vec::new();
    geometry::append_octahedron(
        &mut vertices,
        &mut indices,
        [0.0, 1.0, 0.0],
        0.55,
        1.25,
        0.0,
        [0.28, 0.88, 0.96],
    );
    let index_count = u32::try_from(indices.len()).unwrap_or(0);
    MeshData::new(
        vertices,
        indices,
        vec![Submesh::new(0, index_count, 0)],
        vec![PbrMaterial::default()],
    )
}

/// 生成 4x1 程序化卡通阶梯明暗 Ramp 贴图（16 字节，零外部图片资产）。
fn build_procedural_cel_ramp_texture() -> Result<TextureRgba8, String> {
    TextureRgba8::new(
        4,
        1,
        vec![
            48, 56, 78, 255, 118, 130, 162, 255, 198, 206, 224, 255, 255, 255, 255, 255,
        ],
    )
    .map_err(|err| format!("failed to build 4x1 procedural cel ramp texture: {err}"))
}

/// `Stage::Init`：生成带高位 `RenderLayerMask` 与自定义 `MaterialHandle` 的风格化实体。
fn init_stylized_scene_system(ctx: &mut SystemContext<'_>) {
    let arena = ctx.world.spawn((
        Transform::IDENTITY,
        PreviousTransform(Transform::IDENTITY),
        RenderMesh::new(MESH_ARENA),
        LAYER_CEL_SURFACE,
        MAT_CEL_GROUND,
    ));

    let char_tf = Transform::from_xyz(0.0, 0.0, 0.0);
    let character = ctx.world.spawn((
        char_tf,
        PreviousTransform(char_tf),
        RenderMesh::new(MESH_CHARACTER),
        LAYER_CEL_SURFACE | LAYER_CEL_CHARACTER | LAYER_CEL_OUTLINE,
        MAT_CEL_HERO,
    ));

    let crystal_tf = Transform::from_xyz(2.0, 0.4, -1.2);
    let crystal = ctx.world.spawn((
        crystal_tf,
        PreviousTransform(crystal_tf),
        RenderMesh::new(MESH_CRYSTAL),
        LAYER_CEL_SURFACE | LAYER_CEL_OUTLINE,
        MAT_CEL_HERO_EMPOWERED,
    ));

    let _camera = ctx.world.spawn((
        Transform::from_xyz(0.0, 5.0, 9.0),
        PreviousTransform(Transform::from_xyz(0.0, 5.0, 9.0)),
        RenderCamera::primary(),
    ));

    for entity in [arena, character, crystal] {
        ctx.dirty.mark(DirtyDomain::Render, entity);
        ctx.dirty.mark(DirtyDomain::Transform, entity);
    }

    let _ = ctx.resources.insert(StylizedSceneEntities {
        character,
        crystal,
        phase_rad: 0.0,
    });
}

/// `Stage::FixedUpdate`：驱动角色与晶体运动，并周期性切换材质句柄与描边层掩码。
fn fixed_update_stylized_system(ctx: &mut SystemContext<'_>) {
    let tick = ctx.time.tick;
    let Some(state) = ctx.resources.get_mut::<StylizedSceneEntities>() else {
        return;
    };
    state.phase_rad += 0.05;
    let phase = state.phase_rad;
    let character = state.character;
    let crystal = state.crystal;

    let next_crystal_pos = Vec3::new(phase.cos() * 2.0, 0.4 + phase.sin() * 0.25, -1.2);
    if let Ok(tf) = ctx.world.get::<Transform>(crystal) {
        let prev = *tf;
        if let Ok(mut prev_comp) = ctx.world.get_mut::<PreviousTransform>(crystal) {
            prev_comp.0 = prev;
        }
    }
    if let Ok(mut tf) = ctx.world.get_mut::<Transform>(crystal) {
        tf.translation = next_crystal_pos;
    }
    ctx.dirty.mark(DirtyDomain::Transform, crystal);

    if tick > 0 && tick.is_multiple_of(STYLE_TOGGLE_INTERVAL) {
        let empowered = !(tick / STYLE_TOGGLE_INTERVAL).is_multiple_of(2);
        let next_mat = if empowered {
            MAT_CEL_HERO_EMPOWERED
        } else {
            MAT_CEL_HERO
        };
        let next_mask = if empowered {
            LAYER_CEL_SURFACE | LAYER_CEL_CHARACTER | LAYER_CEL_OUTLINE
        } else {
            LAYER_CEL_SURFACE | LAYER_CEL_CHARACTER
        };
        if let Ok(mut mat) = ctx.world.get_mut::<MaterialHandle>(character) {
            *mat = next_mat;
        }
        if let Ok(mut mask) = ctx.world.get_mut::<RenderLayerMask>(character) {
            *mask = next_mask;
        }
        ctx.dirty.mark(DirtyDomain::Render, character);
    }
}

/// `Stage::Update`：演示四阶段循环中的表现层轻状态推进。
fn update_stylized_system(ctx: &mut SystemContext<'_>) {
    let _alpha = ctx.time.alpha;
}

/// 运行单次完整无头多视口风格化仿真并返回确定性断言摘要。
fn run_headless_session(seed: u64, ticks: u64) -> Result<RunSummary, String> {
    let mut app = assemble_headless_app(seed);
    app.add_system(Stage::Init, "stylized_init", init_stylized_scene_system);
    app.add_system(
        Stage::FixedUpdate,
        "stylized_fixed_update",
        fixed_update_stylized_system,
    );
    app.add_system(Stage::Update, "stylized_update", update_stylized_system);

    let shared_pool = SharedHostAssetPool::new();
    let main_vp = ViewportBridge::with_shared_assets(
        ViewportBridgeConfig {
            viewport_id: MAIN_VIEWPORT_ID,
            debug_label: String::from("golden-stylized-main"),
            ..ViewportBridgeConfig::default()
        },
        shared_pool,
    );
    // 同进程资产预览视口复用同一 SharedHostAssetPool，默认保留 DefaultPbrStrategy。
    let preview_vp = main_vp.spawn_shared_viewport(ViewportBridgeConfig {
        viewport_id: PREVIEW_VIEWPORT_ID,
        debug_label: String::from("golden-stylized-preview"),
        ..ViewportBridgeConfig::default()
    });

    // 仅向共享池注册一次程序化网格、Ramp 贴图与自定义风格化材质，两个视口零重复上传。
    // 共享材质 SSBO 按 `MaterialHandle` 存储不透明字节载荷，主视口与预览视口各自按所属 `RenderStrategy` 解析而不互相耦合。
    main_vp.set_pool_mesh(MESH_ARENA, build_procedural_arena_mesh());
    main_vp.set_pool_mesh(MESH_CHARACTER, build_procedural_character_mesh());
    main_vp.set_pool_mesh(MESH_CRYSTAL, build_procedural_crystal_mesh());
    main_vp.upload_texture(RAMP_TEXTURE_ID, build_procedural_cel_ramp_texture()?);

    let ground_mat = StylizedCelMaterial {
        base_color: [0.34, 0.44, 0.56, 1.0],
        shadow_color: [0.16, 0.22, 0.34, 1.0],
        outline_color: [0.05, 0.06, 0.10, 1.0],
        cel_bands: 3.0,
        rim_power: 2.0,
        outline_width: 0.0,
        ramp_texture_id: RAMP_TEXTURE_ID,
    };
    let hero_mat = StylizedCelMaterial {
        base_color: [0.92, 0.36, 0.42, 1.0],
        shadow_color: [0.46, 0.14, 0.26, 1.0],
        outline_color: [0.08, 0.04, 0.08, 1.0],
        cel_bands: 4.0,
        rim_power: 3.5,
        outline_width: 0.03,
        ramp_texture_id: RAMP_TEXTURE_ID,
    };
    let empowered_mat = StylizedCelMaterial {
        base_color: [0.28, 0.88, 0.96, 1.0],
        shadow_color: [0.10, 0.38, 0.56, 1.0],
        outline_color: [0.98, 0.96, 0.65, 1.0],
        cel_bands: 4.0,
        rim_power: 5.0,
        outline_width: 0.045,
        ramp_texture_id: RAMP_TEXTURE_ID,
    };
    let outline_mat = StylizedCelMaterial {
        base_color: [0.06, 0.05, 0.09, 1.0],
        shadow_color: [0.06, 0.05, 0.09, 1.0],
        outline_color: [0.06, 0.05, 0.09, 1.0],
        cel_bands: 1.0,
        rim_power: 1.0,
        outline_width: 0.035,
        ramp_texture_id: RAMP_TEXTURE_ID,
    };
    main_vp.set_material_bytes(MAT_CEL_GROUND, ground_mat.to_le_bytes());
    main_vp.set_material_bytes(MAT_CEL_HERO, hero_mat.to_le_bytes());
    main_vp.set_material_bytes(MAT_CEL_HERO_EMPOWERED, empowered_mat.to_le_bytes());
    main_vp.set_material_bytes(MAT_CEL_OUTLINE, outline_mat.to_le_bytes());

    let detach_counter = Arc::new(AtomicU64::new(0));
    let mut renderer = MultiViewportStylizedRenderer::new(
        ViewportId::new(MAIN_VIEWPORT_ID),
        Arc::clone(&detach_counter),
    );

    // 按视口自动分发策略：主视口挂载自定义风格化策略，预览视口保持默认 DefaultPbrStrategy。
    if main_vp.apply_renderer_strategy(&renderer) != STYLIZED_STRATEGY_NAME {
        return Err(String::from(
            "main viewport failed to mount stylized strategy",
        ));
    }
    if preview_vp.apply_renderer_strategy(&renderer) != DEFAULT_PBR_STRATEGY_NAME {
        return Err(String::from(
            "preview viewport failed to keep DefaultPbrStrategy",
        ));
    }

    // 验证自定义风格化策略的声明式构图计划（cel_base_pass -> cel_outline_pass -> cel_composite_pass）。
    let mut direct_strategy = MinimalStylizedCelStrategy::new(Arc::clone(&detach_counter));
    direct_strategy.on_resize(640, 360);
    let plan = direct_strategy
        .build_frame_plan(&StrategyFrameInput::new(640, 360))
        .map_err(|err| format!("MinimalStylizedCelStrategy plan validation failed: {err}"))?;
    let stylized_pass_count = plan.passes.len();
    if stylized_pass_count != 3 || plan.pipelines.len() != 3 {
        return Err(format!(
            "expected 3 passes and 3 PSOs in stylized strategy, got passes={}, pipelines={}",
            stylized_pass_count,
            plan.pipelines.len()
        ));
    }

    // 演示运行期热切换与回切：重置主视口至默认 PBR 触发 on_detach，再切回自定义风格化策略。
    main_vp.reset_default_render_strategy();
    if detach_counter.load(Ordering::Relaxed) != 1 {
        return Err(String::from(
            "hot-swap away from stylized strategy must invoke on_detach",
        ));
    }
    if main_vp.apply_renderer_strategy(&renderer) != STYLIZED_STRATEGY_NAME {
        return Err(String::from(
            "failed to re-mount stylized strategy after hot-swap",
        ));
    }

    let camera = CameraState::default();
    for _ in 0..ticks {
        app.step_fixed_ticks(1);
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .ok_or_else(|| String::from("missing RetainedRenderWorld resource"))?;

        let rep_main =
            main_vp.sync_renderer_incremental(&mut renderer, &camera, retained, None, FIXED_DT);
        let rep_preview =
            preview_vp.sync_renderer_incremental(&mut renderer, &camera, retained, None, FIXED_DT);

        if rep_main.strategy_name != STYLIZED_STRATEGY_NAME
            || rep_preview.strategy_name != DEFAULT_PBR_STRATEGY_NAME
        {
            return Err(format!(
                "multi-viewport strategy routing mismatch: main={}, preview={}",
                rep_main.strategy_name, rep_preview.strategy_name
            ));
        }
        if rep_main.output_color_contract != OutputColorContract::SrgbEncodedUnorm8
            || rep_preview.output_color_contract != OutputColorContract::SrgbEncodedUnorm8
        {
            return Err(String::from(
                "all viewports must uphold SrgbEncodedUnorm8 output color contract",
            ));
        }
    }

    // 确认双视口共享同一资产池（预览视口可直接观测到主视口上传的 3 份网格与 4 份材质）。
    let preview_diag = preview_vp.shared_asset_diagnostics();
    if preview_diag.pool_mesh_count != 3 || preview_diag.material_count != 4 {
        return Err(format!(
            "preview viewport did not share asset pool: meshes={}, materials={}",
            preview_diag.pool_mesh_count, preview_diag.material_count
        ));
    }

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .ok_or_else(|| String::from("missing RetainedRenderWorld after simulation"))?;
    let outline_layer_hits = retained.visible_instances_in_layer(LAYER_CEL_OUTLINE).len();
    if outline_layer_hits == 0 || outline_layer_hits != renderer.last_stylized_outline_hits {
        return Err(format!(
            "outline layer mask filtering mismatch: retained={outline_layer_hits}, commit={}",
            renderer.last_stylized_outline_hits
        ));
    }

    // 校验 RetainedRenderWorld 的 PIE 退出零残留清理契约。
    let retained_hash_before_pie = retained.state_hash();
    {
        let retained_mut = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .ok_or_else(|| String::from("missing mutable RetainedRenderWorld for PIE check"))?;
        retained_mut.reset_for_pie();
        if !retained_mut.visible_instances().is_empty() {
            return Err(String::from(
                "RetainedRenderWorld reset_for_pie did not clear retained instances",
            ));
        }
    }

    let final_hash = compute_layered_world_hash(&app);
    Ok(RunSummary {
        final_hash,
        retained_hash: retained_hash_before_pie,
        stylized_commits: renderer.stylized_commits,
        preview_commits: renderer.preview_commits,
        outline_layer_hits,
        stylized_pass_count,
        detach_count: detach_counter.load(Ordering::Relaxed),
    })
}

/// 解析命令行参数（显式校验，拒绝未知参数）。
fn parse_cli() -> Result<CliOptions, String> {
    let mut headless = false;
    let mut ticks = DEFAULT_TICKS;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => headless = true,
            "--ticks" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("missing value for --ticks"))?;
                ticks = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --ticks value: {raw}"))?;
                if ticks == 0 {
                    return Err(String::from("--ticks must be >= 1"));
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: cargo run -p unbound-engine --example stylized_render_strategy -- --headless [--ticks N]"
                );
                std::process::exit(0);
            }
            unknown => {
                return Err(format!("unknown argument: {unknown}"));
            }
        }
    }
    Ok(CliOptions { headless, ticks })
}

fn main() -> Result<(), String> {
    let opts = parse_cli()?;
    if !opts.headless {
        println!(
            "stylized_render_strategy is a pure-CPU headless golden example; running with --headless semantics."
        );
    }

    let run_a = run_headless_session(DEFAULT_SEED, opts.ticks)?;
    let run_b = run_headless_session(DEFAULT_SEED, opts.ticks)?;

    if run_a.final_hash != run_b.final_hash || run_a.retained_hash != run_b.retained_hash {
        return Err(String::from(
            "determinism check failed: dual headless runs diverged",
        ));
    }

    let hash_prefix = format_hash_prefix(&run_a.final_hash.world_hash);
    println!(
        "stylized_render_strategy PASS | ticks={} | main_strategy={} | preview_strategy={} | passes={} | outline_hits={} | detach_count={} | commits={}/{} | world_hash={hash_prefix}",
        opts.ticks,
        STYLIZED_STRATEGY_NAME,
        DEFAULT_PBR_STRATEGY_NAME,
        run_a.stylized_pass_count,
        run_a.outline_layer_hits,
        run_a.detach_count,
        run_a.stylized_commits,
        run_a.preview_commits,
    );
    Ok(())
}

/// 将 32 字节世界哈希截断为前 8 字节十六进制前缀以便日志输出。
fn format_hash_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
