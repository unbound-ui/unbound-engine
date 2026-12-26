use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::{
    DirtyDomain, Entity, LayeredWorldHash, PreviousTransform, Stage, SystemContext, Transform, Vec3,
};
use unbound_engine::host_3d::{PassChannelRemap, PassInspectionTarget};
use unbound_engine::prelude::{
    DEFAULT_PBR_STRATEGY_NAME, MaterialHandle, OutputColorContract, RenderLayerMask,
    RenderStrategy, SceneRenderer, SharedHostAssetPool, StrategyFrameInput, StrategyFramePlan,
    ViewportBridge, ViewportBridgeConfig, ViewportFrameCommit, ViewportId, assemble_headless_app,
    compute_layered_world_hash,
};
use unbound_engine::render::{
    AntiAliasingSettingsComponent, BlendState, CameraState, CanvasDesc, CanvasDimension,
    CanvasExtent, CanvasFormat, CanvasLifetime, CanvasUsage, ColorAttachmentDesc, CullMode,
    DepthState, DepthStencilAttachmentDesc, DrawCommand, DrawPrimitive, FrontFace,
    GraphicsPipelineDesc, HiZPyramidSettingsComponent, LightingConfig, LoadOp, MeshData, MeshId,
    PassCommand, PassDesc, PassKind, PassResourceAccess, PassResourceBinding, PbrMaterial,
    PolygonMode, PrimitiveTopology, RenderCamera, RenderMesh, RenderResult, RetainedRenderWorld,
    SceneSnapshotSettingsComponent, ShaderModuleDesc, ShaderPipelineDesc, ShaderReflectionDesc,
    ShaderStage, SkyAtmosphereComponent, StencilState, StoreOp, Submesh, TaaJitterPeriod,
    TaaSettingsComponent, TextureRgba8, VertexInputLayout, geometry,
};

const DEFAULT_SEED: u64 = 0x5354_594C_0002_2026;
const DEFAULT_TICKS: u64 = 120;
const FIXED_DT: f32 = 1.0 / 60.0;
const STYLE_TOGGLE_INTERVAL: u64 = 30;

const STYLIZED_STRATEGY_NAME: &str = "minimal_stylized_cel";

const MAIN_VIEWPORT_ID: u64 = 101;
const PREVIEW_VIEWPORT_ID: u64 = 102;

const MESH_ARENA: MeshId = MeshId::new(10);
const MESH_CHARACTER: MeshId = MeshId::new(11);
const MESH_CRYSTAL: MeshId = MeshId::new(12);

const MAT_CEL_GROUND: MaterialHandle = MaterialHandle::new(100);
const MAT_CEL_HERO: MaterialHandle = MaterialHandle::new(101);
const MAT_CEL_HERO_EMPOWERED: MaterialHandle = MaterialHandle::new(102);
const MAT_CEL_OUTLINE: MaterialHandle = MaterialHandle::new(103);

const LAYER_CEL_SURFACE: RenderLayerMask = RenderLayerMask::layer(0);
const LAYER_CEL_CHARACTER: RenderLayerMask = RenderLayerMask::layer(1);
const LAYER_CEL_OUTLINE: RenderLayerMask = RenderLayerMask::layer(40);

const RAMP_TEXTURE_ID: u32 = 10;
const PLACEHOLDER_CPU_SPIRV_WORDS: [u32; 2] = [0x0723_0203, 0x0001_0500];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliOptions {
    headless: bool,
    ticks: u64,
}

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
            mip_levels: 1,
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
            mip_levels: 1,
            msaa_samples: 1,
            lifetime: CanvasLifetime::Transient,
            usage: CanvasUsage::COLOR_ATTACHMENT | CanvasUsage::SAMPLED,
        });
        let cel_depth_id = plan.add_canvas(CanvasDesc {
            name: String::from("cel_depth"),
            format: CanvasFormat::D32Float,
            dimension: CanvasDimension::D2,
            extent: CanvasExtent::FULL_VIEWPORT,
            mip_levels: 1,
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
            buffer_accesses: Vec::new(),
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
            buffer_accesses: Vec::new(),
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
            buffer_accesses: Vec::new(),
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

#[derive(Debug, Clone, Copy)]
struct StylizedSceneEntities {
    character: Entity,
    crystal: Entity,
    phase_rad: f32,
}

struct MultiViewportStylizedRenderer {
    stylized_viewport_id: ViewportId,
    detach_counter: Arc<AtomicU64>,
    camera: CameraState,
    lighting: LightingConfig,
    stylized_commits: u64,
    preview_commits: u64,
    last_stylized_outline_hits: usize,
    stylized_r4_synced: bool,
    preview_r4_synced: bool,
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
            stylized_r4_synced: false,
            preview_r4_synced: false,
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
            if commit.taa_changed
                && commit.hiz_changed
                && commit.scene_snapshot_changed
                && commit.sky_ibl_params.is_some()
            {
                self.stylized_r4_synced = true;
            }
        } else {
            self.preview_commits = self.preview_commits.saturating_add(1);
            if commit.taa_changed
                && commit.hiz_changed
                && commit.scene_snapshot_changed
                && commit.sky_ibl_params.is_some()
            {
                self.preview_r4_synced = true;
            }
        }
    }
}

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

    let stylized_r4 = ctx.world.spawn((
        AntiAliasingSettingsComponent::taa().with_priority(8),
        TaaSettingsComponent::default()
            .with_priority(8)
            .with_jitter_period(TaaJitterPeriod::Period16),
        HiZPyramidSettingsComponent::enabled()
            .with_priority(8)
            .with_mip_levels(4),
        SceneSnapshotSettingsComponent::half_resolution()
            .with_priority(8)
            .with_depth_snapshot(true),
        SkyAtmosphereComponent::sunset()
            .with_priority(8)
            .with_side_effect(true),
    ));

    for entity in [arena, character, crystal] {
        ctx.dirty.mark(DirtyDomain::Render, entity);
        ctx.dirty.mark(DirtyDomain::Transform, entity);
    }
    ctx.dirty.mark(DirtyDomain::Render, stylized_r4);

    let _ = ctx.resources.insert(StylizedSceneEntities {
        character,
        crystal,
        phase_rad: 0.0,
    });
}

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

fn update_stylized_system(ctx: &mut SystemContext<'_>) {
    let _alpha = ctx.time.alpha;
}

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
    let preview_vp = main_vp.spawn_shared_viewport(ViewportBridgeConfig {
        viewport_id: PREVIEW_VIEWPORT_ID,
        debug_label: String::from("golden-stylized-preview"),
        ..ViewportBridgeConfig::default()
    });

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

    let preview_diag = preview_vp.shared_asset_diagnostics();
    if preview_diag.pool_mesh_count != 3 || preview_diag.material_count != 4 {
        return Err(format!(
            "preview viewport did not share asset pool: meshes={}, materials={}",
            preview_diag.pool_mesh_count, preview_diag.material_count
        ));
    }
    if !renderer.stylized_r4_synced || !renderer.preview_r4_synced {
        return Err(String::from(
            "multi-viewport renderer did not receive R4 state on both viewports",
        ));
    }
    if main_vp.r4_state().taa.as_ref().map(|c| c.jitter_period) != Some(TaaJitterPeriod::Period16)
        || preview_vp.r4_state().hiz.as_ref().map(|c| c.mip_levels) != Some(4)
        || preview_vp.r4_state().sky_ibl_params.is_none()
    {
        return Err(String::from(
            "multi-viewport R4 retained state mismatch in stylized_render_strategy",
        ));
    }
    let preview_entries = preview_vp.list_inspectable_passes();
    if let Some(first_pass) = preview_entries.first() {
        let oct_target = PassInspectionTarget::primary_output(
            first_pass.pass_name.clone(),
            PassChannelRemap::OctahedralNormal,
        )
        .with_mip_level(1);
        preview_vp
            .set_pass_inspection(Some(oct_target))
            .map_err(|err| format!("preview viewport OctahedralNormal inspection failed: {err}"))?;
        let active = preview_vp
            .active_pass_inspection()
            .ok_or_else(|| String::from("preview viewport missing active inspection"))?;
        if active.remap != PassChannelRemap::OctahedralNormal || active.mip_level != 1 {
            return Err(String::from(
                "preview viewport OctahedralNormal mip inspection mismatch",
            ));
        }
        preview_vp
            .set_pass_inspection(None)
            .map_err(|err| format!("preview viewport clear inspection failed: {err}"))?;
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

fn format_hash_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
