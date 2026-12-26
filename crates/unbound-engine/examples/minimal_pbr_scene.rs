use std::env;

use unbound_engine::core::{
    DirtyDomain, EngineApp, Entity, LayeredWorldHash, PreviousTransform, Stage, SystemContext,
    Transform, Vec3,
};
use unbound_engine::host_3d::{PassChannelRemap, PassInspectionTarget};
use unbound_engine::prelude::{
    CameraTarget, DEFAULT_PBR_STRATEGY_NAME, DefaultPbrConfig, DefaultPbrStrategy,
    FollowCameraConfig, FollowCameraRig, MaterialHandle, OutputColorContract, RenderLayerMask,
    RenderStrategy, SceneRenderer, SharedHostAssetPool, StrategyFrameInput, ViewportBridge,
    ViewportBridgeConfig, ViewportFrameCommit, ViewportId, assemble_headless_app,
    compute_layered_world_hash,
};
use unbound_engine::render::{
    AntiAliasingSettingsComponent, CameraState, HiZPyramidSettingsComponent, LightingConfig,
    MeshData, MeshId, PbrMaterial, RenderCamera, RenderMaterialOverride, RenderMesh,
    RenderQualityTier, RetainedRenderWorld, SceneSnapshotSettingsComponent,
    Sh9IrradianceVolumeComponent, SkyAtmosphereComponent, SsrSettingsComponent, SsrTraceMode,
    Submesh, TaaJitterPeriod, TaaSettingsComponent, TextureRgba8, geometry,
};

const DEFAULT_SEED: u64 = 0x5042_5230_0001_2026;
const DEFAULT_TICKS: u64 = 120;
const FIXED_DT: f32 = 1.0 / 60.0;
const MATERIAL_SWAP_INTERVAL: u64 = 40;

const MESH_GROUND: MeshId = MeshId::new(1);
const MESH_TOTEM: MeshId = MeshId::new(2);
const MESH_PILLAR: MeshId = MeshId::new(3);

const MAT_GROUND: MaterialHandle = MaterialHandle::new(1);
const MAT_TOTEM_METAL: MaterialHandle = MaterialHandle::new(2);
const MAT_PILLAR_STONE: MaterialHandle = MaterialHandle::new(3);
const MAT_PILLAR_ACCENT: MaterialHandle = MaterialHandle::new(4);

const LAYER_WORLD: RenderLayerMask = RenderLayerMask::layer(0);
const LAYER_HERO: RenderLayerMask = RenderLayerMask::layer(1);
const LAYER_PROPS: RenderLayerMask = RenderLayerMask::layer(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliOptions {
    headless: bool,
    ticks: u64,
}

#[derive(Debug, Clone, Copy)]
struct PbrSceneEntities {
    hero_totem: Entity,
    accent_pillar: Entity,
    orbit_angle_rad: f32,
}

struct MinimalPbrSceneRenderer {
    camera: CameraState,
    lighting: LightingConfig,
    commit_count: u64,
    pushed_frames: u64,
    last_instance_count: usize,
    last_layer_masks: Vec<RenderLayerMask>,
    last_material_handles: Vec<MaterialHandle>,
    r4_taa_committed: bool,
    r4_hiz_committed: bool,
    r4_ssr_committed: bool,
    r4_sh9_volume_count: usize,
    r4_snapshot_committed: bool,
    r4_sky_ibl_committed: bool,
}

impl MinimalPbrSceneRenderer {
    fn new() -> Self {
        Self {
            camera: CameraState::default(),
            lighting: LightingConfig::default(),
            commit_count: 0,
            pushed_frames: 0,
            last_instance_count: 0,
            last_layer_masks: Vec::new(),
            last_material_handles: Vec::new(),
            r4_taa_committed: false,
            r4_hiz_committed: false,
            r4_ssr_committed: false,
            r4_sh9_volume_count: 0,
            r4_snapshot_committed: false,
            r4_sky_ibl_committed: false,
        }
    }
}

impl SceneRenderer<CameraState> for MinimalPbrSceneRenderer {
    fn prepare_frame(&mut self, scene_camera: &CameraState, _delta_seconds: f32) {
        self.camera = *scene_camera;
    }

    fn build_mesh_data(&self, _scene: &CameraState) -> MeshData {
        build_procedural_ground_mesh()
    }

    fn camera_state(&self) -> CameraState {
        self.camera
    }

    fn lighting_config(&self) -> LightingConfig {
        self.lighting
    }

    fn submit_viewport_frame(&mut self, commit: &ViewportFrameCommit<'_>) {
        self.commit_count = self.commit_count.saturating_add(1);
        if commit.instances_changed {
            self.pushed_frames = self.pushed_frames.saturating_add(1);
            self.last_instance_count = commit.instances.len();
            self.last_layer_masks = commit.instances.iter().map(|i| i.layer_mask).collect();
            self.last_material_handles =
                commit.instances.iter().map(|i| i.material_handle).collect();
        }
        if commit.taa_changed && commit.taa.is_some() {
            self.r4_taa_committed = true;
        }
        if commit.hiz_changed && commit.hiz.is_some() {
            self.r4_hiz_committed = true;
        }
        if commit.ssr_changed && commit.ssr.is_some() {
            self.r4_ssr_committed = true;
        }
        if commit.sh9_changed {
            self.r4_sh9_volume_count = commit.sh9_volumes.len();
        }
        if commit.scene_snapshot_changed && commit.scene_snapshot.is_some() {
            self.r4_snapshot_committed = true;
        }
        if commit.sky_ibl_params.is_some() {
            self.r4_sky_ibl_committed = true;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunSummary {
    final_hash: LayeredWorldHash,
    retained_hash: [u8; 32],
    commit_count: u64,
    pushed_frames: u64,
    visible_instances: usize,
    hero_layer_hits: usize,
    pbr_pass_count: usize,
}

fn build_procedural_ground_mesh() -> MeshData {
    let mut vertices = Vec::new();
    let mut indices = Vec::new();
    geometry::append_ground_quad(
        &mut vertices,
        &mut indices,
        [0.0, 0.0, 0.0],
        12.0,
        12.0,
        [0.22, 0.24, 0.28],
    );
    let index_count = u32::try_from(indices.len()).unwrap_or(0);
    MeshData::new(
        vertices,
        indices,
        vec![Submesh::new(0, index_count, 0)],
        vec![PbrMaterial::default()],
    )
}

fn build_procedural_totem_mesh() -> MeshData {
    let mut vertices = Vec::new();
    let mut indices = Vec::new();
    geometry::append_oriented_box(
        &mut vertices,
        &mut indices,
        [0.0, 0.35, 0.0],
        [0.45, 0.35, 0.45],
        0.0,
        [0.82, 0.68, 0.28],
    );
    geometry::append_octahedron(
        &mut vertices,
        &mut indices,
        [0.0, 1.25, 0.0],
        0.5,
        1.25,
        0.0,
        [0.95, 0.84, 0.42],
    );
    let index_count = u32::try_from(indices.len()).unwrap_or(0);
    MeshData::new(
        vertices,
        indices,
        vec![Submesh::new(0, index_count, 0)],
        vec![PbrMaterial::default()],
    )
}

fn build_procedural_pillar_mesh() -> MeshData {
    let mut vertices = Vec::new();
    let mut indices = Vec::new();
    geometry::append_cylinder(
        &mut vertices,
        &mut indices,
        [0.0, 0.0, 0.0],
        0.4,
        2.2,
        12,
        [0.55, 0.60, 0.68],
    );
    let index_count = u32::try_from(indices.len()).unwrap_or(0);
    MeshData::new(
        vertices,
        indices,
        vec![Submesh::new(0, index_count, 0)],
        vec![PbrMaterial::default()],
    )
}

fn build_procedural_checker_texture() -> Result<TextureRgba8, String> {
    TextureRgba8::new(
        2,
        2,
        vec![
            220, 224, 232, 255, 160, 168, 180, 255, 160, 168, 180, 255, 220, 224, 232, 255,
        ],
    )
    .map_err(|err| format!("failed to build 2x2 procedural checker texture: {err}"))
}

fn encode_pbr_material_payload(
    base_color: [f32; 4],
    roughness: f32,
    metallic: f32,
    emissive: f32,
    albedo_tex_id: u32,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(32);
    for channel in base_color {
        bytes.extend_from_slice(&channel.to_le_bytes());
    }
    bytes.extend_from_slice(&roughness.to_le_bytes());
    bytes.extend_from_slice(&metallic.to_le_bytes());
    bytes.extend_from_slice(&emissive.to_le_bytes());
    bytes.extend_from_slice(&albedo_tex_id.to_le_bytes());
    bytes
}

fn init_scene_system(ctx: &mut SystemContext<'_>) {
    let ground = ctx.world.spawn((
        Transform::IDENTITY,
        PreviousTransform(Transform::IDENTITY),
        RenderMesh::new(MESH_GROUND),
        LAYER_WORLD,
        MAT_GROUND,
        RenderMaterialOverride::default().with_params(0.85, 0.0, 0.0),
    ));

    let hero_tf = Transform::from_xyz(2.5, 0.0, 0.0);
    let hero_totem = ctx.world.spawn((
        hero_tf,
        PreviousTransform(hero_tf),
        RenderMesh::new(MESH_TOTEM),
        LAYER_WORLD | LAYER_HERO,
        MAT_TOTEM_METAL,
        RenderMaterialOverride::default()
            .with_tint([1.0, 0.92, 0.72, 1.0])
            .with_params(0.25, 0.9, 0.15),
    ));

    let pillar_tf = Transform::from_xyz(-2.5, 0.0, -1.5);
    let accent_pillar = ctx.world.spawn((
        pillar_tf,
        PreviousTransform(pillar_tf),
        RenderMesh::new(MESH_PILLAR),
        LAYER_WORLD | LAYER_PROPS,
        MAT_PILLAR_STONE,
        RenderMaterialOverride::default().with_params(0.65, 0.1, 0.0),
    ));

    let _camera = ctx.world.spawn((
        Transform::from_xyz(0.0, 6.0, 10.0),
        PreviousTransform(Transform::from_xyz(0.0, 6.0, 10.0)),
        RenderCamera::primary(),
    ));

    let r4_lookdev = ctx.world.spawn((
        AntiAliasingSettingsComponent::taa().with_priority(10),
        TaaSettingsComponent::default()
            .with_priority(10)
            .with_jitter_period(TaaJitterPeriod::Period8)
            .with_history_blend_max(0.9),
        HiZPyramidSettingsComponent::enabled()
            .with_priority(10)
            .with_is_history(true)
            .with_mip_levels(5),
        SsrSettingsComponent::enabled()
            .with_priority(10)
            .with_trace_mode(SsrTraceMode::HiZ)
            .with_max_steps(32),
        Sh9IrradianceVolumeComponent::default().with_priority(10),
        SceneSnapshotSettingsComponent::full_resolution()
            .with_priority(10)
            .with_depth_snapshot(true),
        SkyAtmosphereComponent::noon()
            .with_priority(10)
            .with_side_effect(true),
    ));

    for entity in [ground, hero_totem, accent_pillar] {
        ctx.dirty.mark(DirtyDomain::Render, entity);
        ctx.dirty.mark(DirtyDomain::Transform, entity);
    }
    ctx.dirty.mark(DirtyDomain::Render, r4_lookdev);

    let _ = ctx.resources.insert(PbrSceneEntities {
        hero_totem,
        accent_pillar,
        orbit_angle_rad: 0.0,
    });
    let _ = ctx
        .resources
        .insert(FollowCameraRig::with_config(FollowCameraConfig::default()));
}

fn fixed_update_scene_system(ctx: &mut SystemContext<'_>) {
    let tick = ctx.time.tick;
    let Some(state) = ctx.resources.get_mut::<PbrSceneEntities>() else {
        return;
    };
    state.orbit_angle_rad += 0.04;
    let angle = state.orbit_angle_rad;
    let hero_entity = state.hero_totem;
    let pillar_entity = state.accent_pillar;

    let next_pos = Vec3::new(angle.cos() * 2.5, 0.0, angle.sin() * 2.5);
    if let Ok(tf) = ctx.world.get::<Transform>(hero_entity) {
        let prev = *tf;
        if let Ok(mut prev_comp) = ctx.world.get_mut::<PreviousTransform>(hero_entity) {
            prev_comp.0 = prev;
        }
    }
    if let Ok(mut tf) = ctx.world.get_mut::<Transform>(hero_entity) {
        tf.translation = next_pos;
    }
    ctx.dirty.mark(DirtyDomain::Transform, hero_entity);

    if tick > 0 && tick.is_multiple_of(MATERIAL_SWAP_INTERVAL) {
        let next_mat = if (tick / MATERIAL_SWAP_INTERVAL).is_multiple_of(2) {
            MAT_PILLAR_STONE
        } else {
            MAT_PILLAR_ACCENT
        };
        if let Ok(mut mat) = ctx.world.get_mut::<MaterialHandle>(pillar_entity) {
            *mat = next_mat;
        }
        ctx.dirty.mark(DirtyDomain::Render, pillar_entity);
    }
}

fn update_camera_system(ctx: &mut SystemContext<'_>) {
    let focus = ctx
        .resources
        .get::<PbrSceneEntities>()
        .and_then(|s| {
            ctx.world
                .get::<Transform>(s.hero_totem)
                .ok()
                .map(|t| t.translation)
        })
        .unwrap_or(Vec3::ZERO);
    let dt = ctx.time.frame_dt.max(FIXED_DT);
    if let Some(rig) = ctx.resources.get_mut::<FollowCameraRig>() {
        rig.update(
            CameraTarget {
                focus,
                offset: Vec3::new(0.0, 6.0, 10.0),
                shake_intensity: 0.0,
            },
            dt,
        );
    }
}

fn build_app_and_bridge(seed: u64) -> Result<(EngineApp, ViewportBridge), String> {
    let mut app = assemble_headless_app(seed);
    app.add_system(Stage::Init, "pbr_init_scene", init_scene_system);
    app.add_system(
        Stage::FixedUpdate,
        "pbr_fixed_update_scene",
        fixed_update_scene_system,
    );
    app.add_system(Stage::Update, "pbr_update_camera", update_camera_system);

    let shared_pool = SharedHostAssetPool::new();
    let bridge = ViewportBridge::with_shared_assets(
        ViewportBridgeConfig {
            viewport_id: 1,
            debug_label: String::from("golden-minimal-pbr"),
            quality_tier: RenderQualityTier::Studio,
            shadows_enabled: true,
            clear_color: [0.03, 0.04, 0.06, 1.0],
        },
        shared_pool,
    );

    bridge.set_pool_mesh(MESH_GROUND, build_procedural_ground_mesh());
    bridge.set_pool_mesh(MESH_TOTEM, build_procedural_totem_mesh());
    bridge.set_pool_mesh(MESH_PILLAR, build_procedural_pillar_mesh());
    bridge.upload_texture(1, build_procedural_checker_texture()?);
    bridge.set_material_bytes(
        MAT_GROUND,
        encode_pbr_material_payload([0.22, 0.24, 0.28, 1.0], 0.85, 0.0, 0.0, 1),
    );
    bridge.set_material_bytes(
        MAT_TOTEM_METAL,
        encode_pbr_material_payload([0.95, 0.82, 0.36, 1.0], 0.25, 0.9, 0.15, 1),
    );
    bridge.set_material_bytes(
        MAT_PILLAR_STONE,
        encode_pbr_material_payload([0.55, 0.60, 0.68, 1.0], 0.65, 0.1, 0.0, 1),
    );
    bridge.set_material_bytes(
        MAT_PILLAR_ACCENT,
        encode_pbr_material_payload([0.32, 0.72, 0.92, 1.0], 0.35, 0.4, 0.2, 1),
    );

    Ok((app, bridge))
}

fn run_headless_session(seed: u64, ticks: u64) -> Result<RunSummary, String> {
    let (mut app, bridge) = build_app_and_bridge(seed)?;

    if bridge.viewport_id() != ViewportId::new(1) {
        return Err(String::from("unexpected primary viewport id"));
    }
    if bridge.active_strategy_name() != DEFAULT_PBR_STRATEGY_NAME {
        return Err(format!(
            "expected default strategy '{}', got '{}'",
            DEFAULT_PBR_STRATEGY_NAME,
            bridge.active_strategy_name()
        ));
    }
    if bridge.output_color_contract() != OutputColorContract::SrgbEncodedUnorm8 {
        return Err(String::from(
            "default PBR strategy must uphold SrgbEncodedUnorm8 output contract",
        ));
    }

    let mut pbr_strategy = DefaultPbrStrategy::with_config(DefaultPbrConfig {
        quality_tier: RenderQualityTier::Studio,
        shadows_enabled: true,
        ..DefaultPbrConfig::default()
    });
    pbr_strategy.on_resize(640, 360);
    let plan = pbr_strategy
        .build_frame_plan(&StrategyFrameInput::new(640, 360))
        .map_err(|err| format!("DefaultPbrStrategy frame plan validation failed: {err}"))?;
    let pbr_pass_count = plan.passes.len();
    if pbr_pass_count < 3 {
        return Err(format!(
            "expected at least 3 passes for Studio DefaultPbrStrategy, got {pbr_pass_count}"
        ));
    }

    let mut renderer = MinimalPbrSceneRenderer::new();
    let applied_name = bridge.apply_renderer_strategy(&renderer);
    if applied_name != DEFAULT_PBR_STRATEGY_NAME {
        return Err(format!(
            "SceneRenderer fallback should keep '{DEFAULT_PBR_STRATEGY_NAME}', got '{applied_name}'"
        ));
    }

    for _ in 0..ticks {
        app.step_fixed_ticks(1);
        let camera = app
            .resources()
            .get::<FollowCameraRig>()
            .map_or_else(CameraState::default, FollowCameraRig::camera_state);
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .ok_or_else(|| String::from("missing RetainedRenderWorld resource"))?;
        let report =
            bridge.sync_renderer_incremental(&mut renderer, &camera, retained, None, FIXED_DT);
        if report.strategy_name != DEFAULT_PBR_STRATEGY_NAME {
            return Err(format!(
                "viewport report strategy mismatch: {}",
                report.strategy_name
            ));
        }
        if report.output_color_contract != OutputColorContract::SrgbEncodedUnorm8 {
            return Err(String::from("viewport report color contract mismatch"));
        }
    }

    let retained = app
        .resources()
        .get::<RetainedRenderWorld>()
        .ok_or_else(|| String::from("missing RetainedRenderWorld after simulation"))?;
    let hero_layer_hits = retained.visible_instances_in_layer(LAYER_HERO).len();
    if hero_layer_hits != 1 {
        return Err(format!(
            "expected exactly 1 hero instance in LAYER_HERO, got {hero_layer_hits}"
        ));
    }
    let visible_instances = retained.visible_instances().len();
    if visible_instances != 3 {
        return Err(format!(
            "expected 3 visible procedural instances, got {visible_instances}"
        ));
    }
    if renderer.last_instance_count != 3
        || renderer.last_layer_masks.len() != 3
        || renderer.last_material_handles.len() != 3
    {
        return Err(String::from(
            "SceneRenderer did not observe complete RenderLayerMask / MaterialHandle commit",
        ));
    }
    if !renderer.r4_taa_committed
        || !renderer.r4_hiz_committed
        || !renderer.r4_ssr_committed
        || renderer.r4_sh9_volume_count != 1
        || !renderer.r4_snapshot_committed
        || !renderer.r4_sky_ibl_committed
    {
        return Err(String::from(
            "SceneRenderer did not observe complete R4 (TAA/Hi-Z/SSR/SH9/Snapshot/SkyIBL) commit",
        ));
    }

    let r4_state = bridge.r4_state();
    if r4_state.is_empty()
        || r4_state.taa.as_ref().map(|c| c.jitter_period) != Some(TaaJitterPeriod::Period8)
        || r4_state.hiz.as_ref().map(|c| c.mip_levels) != Some(5)
        || r4_state.ssr.as_ref().map(|c| c.trace_mode) != Some(SsrTraceMode::HiZ)
        || r4_state.validated_sh9_gpu_descs().len() != 1
        || r4_state
            .scene_snapshot
            .as_ref()
            .map(|c| c.depth_snapshot_enabled)
            != Some(true)
        || r4_state.sky_ibl_params.is_none()
    {
        return Err(String::from(
            "ViewportBridge R4 retained state mismatch in minimal_pbr_scene",
        ));
    }

    let inspectable = bridge.list_inspectable_passes();
    if let Some(first_pass) = inspectable.first() {
        let oct_target = PassInspectionTarget::primary_output(
            first_pass.pass_name.clone(),
            PassChannelRemap::OctahedralNormal,
        )
        .with_mip_level(2);
        bridge
            .set_pass_inspection(Some(oct_target))
            .map_err(|err| format!("failed to set OctahedralNormal inspection: {err}"))?;
        let active = bridge
            .active_pass_inspection()
            .ok_or_else(|| String::from("missing active OctahedralNormal inspection target"))?;
        if active.remap != PassChannelRemap::OctahedralNormal || active.mip_level != 2 {
            return Err(String::from(
                "OctahedralNormal mip inspection passthrough mismatch",
            ));
        }
        bridge
            .set_pass_inspection(None)
            .map_err(|err| format!("failed to clear pass inspection: {err}"))?;
    }

    let shared_diag = bridge.shared_asset_diagnostics();
    if shared_diag.pool_mesh_count != 3 || shared_diag.material_count != 4 {
        return Err(format!(
            "unexpected shared asset pool counts: meshes={}, materials={}",
            shared_diag.pool_mesh_count, shared_diag.material_count
        ));
    }

    let retained_hash_before_pie = retained.state_hash();
    {
        let retained_mut = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .ok_or_else(|| String::from("missing mutable RetainedRenderWorld for PIE check"))?;
        retained_mut.reset_for_pie();
        if !retained_mut.visible_instances().is_empty() || !retained_mut.is_r4_empty() {
            return Err(String::from(
                "RetainedRenderWorld reset_for_pie did not clear retained instances and R4 state",
            ));
        }
    }

    let final_hash = compute_layered_world_hash(&app);
    Ok(RunSummary {
        final_hash,
        retained_hash: retained_hash_before_pie,
        commit_count: renderer.commit_count,
        pushed_frames: renderer.pushed_frames,
        visible_instances,
        hero_layer_hits,
        pbr_pass_count,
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
                    "Usage: cargo run -p unbound-engine --example minimal_pbr_scene -- --headless [--ticks N]"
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
            "minimal_pbr_scene is a pure-CPU headless golden example; running with --headless semantics."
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
        "minimal_pbr_scene PASS | ticks={} | strategy={} | pbr_passes={} | instances={} | hero_hits={} | commits={} | pushed_frames={} | world_hash={hash_prefix}",
        opts.ticks,
        DEFAULT_PBR_STRATEGY_NAME,
        run_a.pbr_pass_count,
        run_a.visible_instances,
        run_a.hero_layer_hits,
        run_a.commit_count,
        run_a.pushed_frames,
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
