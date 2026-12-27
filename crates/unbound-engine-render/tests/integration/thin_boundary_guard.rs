use std::any::TypeId;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root directory must exist")
        .to_path_buf()
}

fn is_ignored_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "submodules" | "node_modules" | ".venv" | "__pycache__"
    )
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("directory must be readable")
        .map(|entry| entry.expect("directory entry must be readable").path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_ignored_dir);
            if !skip {
                collect_files_recursive(&path, out);
            }
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn extract_dependency_names_from_cargo_toml(manifest: &str) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    let mut in_dep_section = false;

    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = &line[1..line.len() - 1].trim();
            in_dep_section = *header == "dependencies"
                || *header == "dev-dependencies"
                || *header == "build-dependencies"
                || header.ends_with(".dependencies")
                || header.ends_with(".dev-dependencies")
                || header.ends_with(".build-dependencies");
            continue;
        }
        if !in_dep_section {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim();
            let dep_key = key
                .split('.')
                .next()
                .unwrap_or(key)
                .trim()
                .trim_matches('"');
            if !dep_key.is_empty() {
                deps.insert(dep_key.to_owned());
            }
            if let Some(after_pkg) = rhs.split("package").nth(1)
                && let Some((_, quoted)) = after_pkg.split_once('=')
            {
                let pkg = quoted
                    .trim()
                    .trim_start_matches('"')
                    .split('"')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !pkg.is_empty() {
                    deps.insert(pkg.to_owned());
                }
            }
        }
    }
    deps
}

fn extract_ident_after_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.split(keyword).nth(1)?;
    let ident: &str = rest
        .trim_start()
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
        .next()
        .unwrap_or("");
    if ident.is_empty() { None } else { Some(ident) }
}

#[test]
fn zero_shader_assets_across_unbound_engine_workspace() {
    let root = workspace_root();
    let forbidden_exts = ["slang", "glsl", "hlsl", "wgsl", "spv"];

    let mut all_files = Vec::new();
    collect_files_recursive(&root, &mut all_files);

    let mut found_shaders = Vec::new();
    for path in all_files {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let lower = ext.to_ascii_lowercase();
        if forbidden_exts.contains(&lower.as_str()) {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            found_shaders.push(rel);
        }
    }

    assert!(
        found_shaders.is_empty(),
        "unbound-engine workspace must contain zero shader assets (.slang, .glsl, .hlsl, .wgsl, .spv), found: {found_shaders:?}"
    );
}

#[test]
fn zero_low_level_graphics_or_shader_compiler_dependencies() {
    let root = workspace_root();
    let guarded_manifests = [
        "crates/unbound-engine-render/Cargo.toml",
        "crates/unbound-engine-inspector/Cargo.toml",
    ];
    let forbidden_deps = ["ash", "naga", "shaderc", "slang", "rspirv"];

    let mut violations = Vec::new();
    for rel_path in guarded_manifests {
        let manifest_text =
            fs::read_to_string(root.join(rel_path)).expect("crate Cargo.toml must be readable");
        let deps = extract_dependency_names_from_cargo_toml(&manifest_text);
        for forbidden in forbidden_deps {
            if deps.contains(forbidden) {
                violations.push(format!(
                    "{rel_path}: forbidden direct dependency `{forbidden}`"
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "unbound-engine-render and unbound-engine-inspector must not directly depend on low-level graphics/shader-compiler crates: {violations:?}"
    );
}

#[test]
fn zero_local_gpu_structs_or_generic_3d_algorithm_kernels_in_render_src() {
    let root = workspace_root();
    let render_src_dir = root.join("crates/unbound-engine-render/src");

    let mut rs_files = Vec::new();
    collect_files_recursive(&render_src_dir, &mut rs_files);
    rs_files.retain(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"));
    assert!(
        !rs_files.is_empty(),
        "crates/unbound-engine-render/src must contain Rust source files"
    );

    let forbidden_struct_prefixes = ["Gpu", "Bvh", "Ddgi", "Octahedral"];
    let forbidden_exact_structs = [
        "HiZPyramidConfig",
        "HiZPyramidPart",
        "TaaPassConfig",
        "TaaPart",
        "SsrConfig",
        "SsrPart",
        "GtaoConfig",
        "GtaoPart",
        "Sh9Probe",
        "Sh9VolumeDesc",
        "Sh9VolumeDescInput",
        "SkyAtmosphereConfig",
        "SkyAtmospherePart",
        "SceneSnapshotConfig",
    ];
    let forbidden_fn_substrings = [
        "downsample_hiz",
        "build_hiz",
        "compute_hiz",
        "halton_jitter",
        "halton_radical_inverse",
        "apply_ndc_jitter",
        "variance_clip",
        "taa_resolve",
        "trace_ssr",
        "ssr_raymarch",
        "composite_ssr",
        "eval_gtao",
        "compute_gtao",
        "gtao_horizon",
        "bake_sh9",
        "sample_sh9",
        "eval_sh9",
        "project_sh9",
        "encode_oct",
        "decode_oct",
        "octahedral_encode",
        "octahedral_decode",
        "build_bvh",
        "trace_bvh",
        "bvh_intersect",
        "sw_bvh",
        "ddgi_trace",
        "ddgi_shade",
        "eval_ddgi",
        "ddgi_irradiance",
    ];

    let mut violations = Vec::new();
    for path in rs_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(&path).expect("render src file must be readable");
        let mut pending_repr_c = false;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.contains("#[repr(C") {
                pending_repr_c = true;
                violations.push(format!(
                    "{rel}:{line_no}: forbidden #[repr(C)] layout in thin render crate"
                ));
            }

            if let Some(struct_name) = extract_ident_after_keyword(trimmed, "struct ") {
                if pending_repr_c && struct_name.starts_with("Gpu") {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden #[repr(C)] struct {struct_name}"
                    ));
                }
                if forbidden_struct_prefixes
                    .iter()
                    .any(|prefix| struct_name.starts_with(prefix))
                {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden local 3D/GPU struct definition `{struct_name}`"
                    ));
                }
                if forbidden_exact_structs.contains(&struct_name) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden local redefinition of upstream type `{struct_name}`"
                    ));
                }
                pending_repr_c = false;
            } else if trimmed.starts_with("enum ")
                || trimmed.starts_with("pub enum ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("impl ")
            {
                pending_repr_c = false;
            }

            if let Some(fn_name) = extract_ident_after_keyword(trimmed, "fn ") {
                let lower_fn = fn_name.to_ascii_lowercase();
                if !lower_fn.starts_with("with_") {
                    for pattern in forbidden_fn_substrings {
                        if lower_fn.contains(pattern) {
                            violations.push(format!(
                                "{rel}:{line_no}: forbidden local generic 3D algorithm fn `{fn_name}` (matched `{pattern}`)"
                            ));
                        }
                    }
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "crates/unbound-engine-render/src must remain a thin delegation layer with zero local GPU structs or generic 3D kernels: {violations:?}"
    );
}

#[test]
fn render_crate_reuses_exact_upstream_unbound_3d_r4_types() {
    assert_eq!(
        TypeId::of::<unbound_engine_render::TaaPassConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::TaaPassConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::HiZPyramidConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::HiZPyramidConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SsrConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::SsrConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SkyAtmosphereConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::SkyAtmosphereConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SceneSnapshotConfig>(),
        TypeId::of::<unbound_3d_pipelines::SceneSnapshotConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::GpuSh9Probe>(),
        TypeId::of::<unbound_3d_render::sh9::GpuSh9Probe>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::GpuSh9VolumeDesc>(),
        TypeId::of::<unbound_3d_render::sh9::GpuSh9VolumeDesc>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::Sh9VolumeDescInput>(),
        TypeId::of::<unbound_3d_render::sh9::Sh9VolumeDescInput>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PassChannelRemap>(),
        TypeId::of::<unbound_3d_host::PassChannelRemap>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PassInspectionTarget>(),
        TypeId::of::<unbound_3d_host::PassInspectionTarget>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PassCaptureTarget>(),
        TypeId::of::<unbound_3d_host::PassCaptureTarget>()
    );
}

#[test]
fn render_crate_reuses_exact_upstream_unbound_3d_r5_types() {
    assert_eq!(
        TypeId::of::<unbound_engine_render::R5AssemblyConfig>(),
        TypeId::of::<unbound_3d_pipelines::strategy::R5AssemblyConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::HiZOcclusionCullConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::HiZOcclusionCullConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::DecalClusterConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::DecalClusterConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::DecalBlendMode>(),
        TypeId::of::<unbound_3d_pipelines::passes::DecalBlendMode>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::GpuDecalData>(),
        TypeId::of::<unbound_3d_pipelines::passes::GpuDecalData>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::DdgiPassConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::DdgiPassConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::DdgiCascadeConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::DdgiCascadeConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SsgiConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::SsgiConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SsgiTraceMode>(),
        TypeId::of::<unbound_3d_pipelines::passes::SsgiTraceMode>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::GiBaseSource>(),
        TypeId::of::<unbound_3d_pipelines::passes::GiBaseSource>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VolumetricFogConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::VolumetricFogConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::FogMode>(),
        TypeId::of::<unbound_3d_pipelines::passes::FogMode>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VolumetricFogTier>(),
        TypeId::of::<unbound_3d_pipelines::passes::VolumetricFogTier>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VolumetricCloudConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::VolumetricCloudConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VolumetricCloudQuality>(),
        TypeId::of::<unbound_3d_pipelines::passes::VolumetricCloudQuality>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::ComputeVfxConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::ComputeVfxConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::ParticleBlendMode>(),
        TypeId::of::<unbound_3d_pipelines::passes::ParticleBlendMode>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::ViewportRole>(),
        TypeId::of::<unbound_3d_host::ViewportRole>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SharedWorldStatePool>(),
        TypeId::of::<unbound_3d_host::SharedWorldStatePool>()
    );
}

#[test]
fn render_crate_reuses_exact_upstream_unbound_3d_r6_types() {
    assert_eq!(
        TypeId::of::<unbound_engine_render::DdgiProbeRelocationConfig>(),
        TypeId::of::<unbound_3d_pipelines::DdgiProbeRelocationConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::DdgiProbeStateSummary>(),
        TypeId::of::<unbound_3d_pipelines::DdgiProbeStateSummary>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::DdgiIrradianceVolumeBinding>(),
        TypeId::of::<unbound_3d_pipelines::DdgiIrradianceVolumeBinding>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::GpuDdgiIrradianceBinding>(),
        TypeId::of::<unbound_3d_pipelines::GpuDdgiIrradianceBinding>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SkyAtmosphereCouplingParams>(),
        TypeId::of::<unbound_3d_pipelines::SkyAtmosphereCouplingParams>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VolumetricCloudShadowConfig>(),
        TypeId::of::<unbound_3d_pipelines::VolumetricCloudShadowConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VolumetricCloudShadowProjection>(),
        TypeId::of::<unbound_3d_pipelines::VolumetricCloudShadowProjection>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VolumetricFogDdgiCouplingUniform>(),
        TypeId::of::<unbound_3d_pipelines::VolumetricFogDdgiCouplingUniform>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::R6HiZMdiRuntime>(),
        TypeId::of::<unbound_3d_pipelines::R6HiZMdiRuntime>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::R6VolumetricCloudShadowRuntime>(),
        TypeId::of::<unbound_3d_pipelines::R6VolumetricCloudShadowRuntime>()
    );
}

#[test]
fn render_crate_reuses_exact_upstream_unbound_3d_r7_types() {
    assert_eq!(
        TypeId::of::<unbound_engine_render::PbrExecutionBackend>(),
        TypeId::of::<unbound_3d_pipelines::renderer::PbrExecutionBackend>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::MainPbrPassInjection>(),
        TypeId::of::<unbound_3d_pipelines::strategy::MainPbrPassInjection>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::MainPbrMdiPart>(),
        TypeId::of::<unbound_3d_pipelines::passes::MainPbrMdiPart>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::MainPbrMdiConfig>(),
        TypeId::of::<unbound_3d_pipelines::passes::MainPbrMdiConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::AsyncComputeDiagnostics>(),
        TypeId::of::<unbound_3d_render::vk_helpers::AsyncComputeDiagnostics>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::AsyncComputeMode>(),
        TypeId::of::<unbound_3d_render::vk_helpers::AsyncComputeMode>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::AsyncComputeFallbackReason>(),
        TypeId::of::<unbound_3d_render::vk_helpers::AsyncComputeFallbackReason>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PipelineCacheLoadOutcome>(),
        TypeId::of::<unbound_3d_render::cache_store::PipelineCacheLoadOutcome>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PipelineCacheInvalidateReason>(),
        TypeId::of::<unbound_3d_render::cache_store::PipelineCacheInvalidateReason>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PassQueueHint>(),
        TypeId::of::<unbound_3d_render::PassQueueHint>()
    );
}

#[test]
fn render_crate_reuses_exact_upstream_unbound_3d_r8_types() {
    assert_eq!(
        TypeId::of::<unbound_engine_render::PbrExecutionBackend>(),
        TypeId::of::<unbound_3d_host::PbrExecutionBackend>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PbrGeometryPath>(),
        TypeId::of::<unbound_3d_pipelines::PbrGeometryPath>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PbrShadowPath>(),
        TypeId::of::<unbound_3d_pipelines::PbrShadowPath>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VisibilityBufferConfig>(),
        TypeId::of::<unbound_3d_pipelines::VisibilityBufferConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VisibilityBufferPart>(),
        TypeId::of::<unbound_3d_pipelines::VisibilityBufferPart>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::ClusterCullPart>(),
        TypeId::of::<unbound_3d_pipelines::ClusterCullPart>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VsmPageTableConfig>(),
        TypeId::of::<unbound_3d_pipelines::VsmPageTableConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VsmPart>(),
        TypeId::of::<unbound_3d_pipelines::VsmPart>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VsmError>(),
        TypeId::of::<unbound_3d_pipelines::VsmError>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::VsmFrameStats>(),
        TypeId::of::<unbound_3d_pipelines::VsmFrameStats>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::FrameInFlightConfig>(),
        TypeId::of::<unbound_3d_render::FrameInFlightConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::FrameInFlightRing>(),
        TypeId::of::<unbound_3d_render::FrameInFlightRing>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::StagingRingAllocator>(),
        TypeId::of::<unbound_3d_render::StagingRingAllocator>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::DeferredResourceRetireQueue<u64>>(),
        TypeId::of::<unbound_3d_render::DeferredResourceRetireQueue<u64>>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::QueueDomain>(),
        TypeId::of::<unbound_3d_render::QueueDomain>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PlannedQfotBarrier>(),
        TypeId::of::<unbound_3d_render::PlannedQfotBarrier>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SegmentedSubmitConfig>(),
        TypeId::of::<unbound_3d_render::SegmentedSubmitConfig>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::SegmentedSubmitReport>(),
        TypeId::of::<unbound_3d_render::SegmentedSubmitReport>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::HistoryInitPlacement>(),
        TypeId::of::<unbound_3d_render::render_graph::HistoryInitPlacement>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::AsyncComputeDiagnostics>(),
        TypeId::of::<unbound_3d_host::AsyncComputeDiagnostics>()
    );
    assert_eq!(
        TypeId::of::<unbound_engine_render::PipelineCacheLoadOutcome>(),
        TypeId::of::<unbound_3d_host::PipelineCacheLoadOutcome>()
    );
}
