# unbound-engine

[简体中文](README.md) | [English](README.en.md)

A lightweight pure-Rust (Edition 2024) 3D action game engine framework built with strict unidirectional dependencies on [`unbound-3d`](https://github.com/unbound-ui/unbound-3d) (native Vulkan 1.3 PBR renderer) and [`unbound-ui`](https://github.com/unbound-ui/unbound-ui) (declarative desktop host & UI overlay framework).

> **This repository focuses strictly on engine core crates. It no longer hosts playable demo apps or publishes demo binary releases.**
>
> For playable examples, controls, showcase guides, and desktop release packages, please visit the dedicated repositories:
> - **Examples Repository**: [`unbound-ui/unbound-engine-demo-vampire-survivor`](https://github.com/unbound-ui/unbound-engine-demo-vampire-survivor) (3D Vampire Survivors-like playable demo and automated desktop releases)
> - **Unified Launcher**: [`unbound-ui/unbound-engine-hub`](https://github.com/unbound-ui/unbound-engine-hub) (Desktop hub for browsing, installing, and updating Unbound Engine demos)

## Examples & Ecosystem

| Repository | Role & Scope |
| :--- | :--- |
| **`unbound-ui/unbound-engine`** (this repo) | Core engine workspace (`core` / `render` / `ui` / `audio` and unified `prelude` facade) dedicated strictly to engine library development. |
| [`unbound-ui/unbound-engine-demo-vampire-survivor`](https://github.com/unbound-ui/unbound-engine-demo-vampire-survivor) | Dedicated playable showcase demo with gameplay documentation, controls, and automated desktop release packaging. |
| [`unbound-ui/unbound-engine-hub`](https://github.com/unbound-ui/unbound-engine-hub) | Unified desktop launcher for discovering, installing, and updating Unbound Engine demos. |

## Architecture & Dependency Layering

The workspace enforces a strictly acyclic, unidirectional dependency graph. The core simulation crate has zero GPU, windowing, or OS audio dependencies, enabling fast deterministic headless regression testing in CI:

```text
crates/unbound-engine               # Unified facade crate (re-exports & prelude)
   ├── crates/unbound-engine-render ──► unbound-3d-core, unbound-3d-host, unbound-gpu
   ├── crates/unbound-engine-ui     ──► unbound-app, unbound-ui, unbound-widgets, unbound-3d-ui
   └── crates/unbound-engine-audio  ──► Cross-platform real-time voice mixing (Windows WASAPI / macOS CoreAudio, headless silent fallback)
        │
        ▼
crates/unbound-engine-core          # Pure-CPU deterministic sim, ECS, spatial grid & frozen cross-crate contracts
```

See [ADR 0001](docs/adr/0001-engine-architecture-and-survivor-contracts.md) and [GLOSSARY.md](GLOSSARY.md) for architecture decisions and domain terms.

## Core Engine Capabilities

| Crate | Responsibilities & Capabilities |
| :--- | :--- |
| **`unbound-engine-core`** | Fixed-timestep clock (`FixedTimestepClock`, 60Hz substeps + interpolation `alpha`), deterministic RNG (`DeterministicRng`), lightweight slot ECS, uniform spatial hash grid (`SpatialHashGrid`), in-memory `EventBus`, and pure-CPU deterministic simulation & frozen cross-crate contracts. |
| **`unbound-engine-render`** | Cross-frame scratch-reusing CPU scene batcher (`ProceduralSceneBatcher`) targeting `unbound-3d`'s single-`MeshData` / multi-`Submesh` pipeline, 11-slot high-contrast PBR `MaterialPalette` (linear-to-sRGB vertex conversion, dedicated hit-flash & crimson danger slots), smooth oblique follow camera with harmonic screen shake (`FollowCameraRig`), and `unbound-3d-host` bridge (`ViewportBridge`). |
| **`unbound-engine-ui`** | Declarative `unbound-ui` / `unbound-app` overlay stack and state machine controller, keyboard/mouse `InputMapper` with cooldown tracking, and `HudSnapshot`-driven pure-CPU view models with headless UI regression support. |
| **`unbound-engine-audio`** | `AudioEvent` router (`AudioEventRouter`) across 5 logical SFX channels, pure-CPU procedural waveform synthesizer (Sine/Square/Triangle/Sawtooth/Noise + ADSR envelopes), and polyphonic software mixer with `tanh` soft clipping (`AudioMixEngine`), outputting real-time audio via `cpal` on Windows/macOS while silently degrading in headless CI or audio-less environments. |

## Build & Test

### Prerequisites

- Rust toolchain as pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (Rust Edition 2024).
- Vulkan 1.3 capable GPU driver for desktop rendering (headless CPU/integration tests in this workspace require no GPU).

### Quick Commands

```bash
# 1. Run workspace-wide Clippy lints with zero warnings allowed
cargo clippy --workspace --all-targets -- -D warnings

# 2. Run all unit and headless regression tests (cargo-nextest recommended)
cargo nextest run --workspace
# Or with standard cargo test if cargo-nextest is not installed:
cargo test --workspace

# 3. Check formatting and repository gates (requires pengj-templates-cli / just)
cargo fmt --all -- --check
just gate-check
```

## Known Limitations

1. **CPU-Side Dynamic Mesh Batching**: Upstream `unbound-3d-render` currently exposes a single `MeshData` + multi-`Submesh` model without built-in GPU instancing. CPU bucketed batching handles hundreds to low-thousands of entities comfortably; scaling to 10k+ units should evolve GPU instancing upstream in `unbound-3d`.
2. **Audio Hardware Playback**: `unbound-engine-audio` enables real-time polyphonic output via `cpal` on Windows (WASAPI) and macOS (CoreAudio), and silently degrades on headless Linux CI or systems without an audio device to avoid system C library dependencies.
3. **Headless Pixel Rendering**: CI headless regression validates deterministic simulation, full 3D mesh/material/camera invariants, and `HeadlessTestHarness` UI overlay stack invariants; live Vulkan frame presentation requires a Vulkan 1.3 GPU or software rasterizer (e.g., Mesa Lavapipe).
