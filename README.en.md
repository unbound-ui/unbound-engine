# unbound-engine

[简体中文](README.md) | [English](README.en.md)

A lightweight pure-Rust (Edition 2024) 3D action game engine prototype and third-person survivor demo (`survivor-demo`), built with strict unidirectional dependencies on [`unbound-3d`](https://github.com/unbound-ui/unbound-3d) (native Vulkan 1.3 PBR renderer) and [`unbound-ui`](https://github.com/unbound-ui/unbound-ui) (declarative desktop host & UI overlay framework).

## Architecture & Dependency Layering

The workspace enforces a strictly acyclic, unidirectional dependency graph. The core simulation crate has zero GPU, windowing, or OS audio dependencies, enabling fast deterministic headless regression testing in CI:

```text
apps/survivor-demo                  # 3D survivor demo app & end-to-end integration tests
        │
        ▼
crates/unbound-engine               # Unified facade crate (re-exports & prelude)
   ├── crates/unbound-engine-render ──► unbound-3d-core, unbound-3d-host, unbound-gpu
   ├── crates/unbound-engine-ui     ──► unbound-app, unbound-ui, unbound-widgets, unbound-3d-ui
   └── crates/unbound-engine-audio  ──► Zero OS audio dependencies (headless silent fallback)
        │
        ▼
crates/unbound-engine-core          # Pure-CPU deterministic sim, ECS, spatial grid & contracts
```

See [ADR 0001](docs/adr/0001-engine-architecture-and-survivor-contracts.md) and [GLOSSARY.md](GLOSSARY.md) for architecture decisions and domain terms.

## Core Engine Capabilities

| Crate | Responsibilities & Capabilities |
| :--- | :--- |
| **`unbound-engine-core`** | Fixed-timestep clock (`FixedTimestepClock`, 60Hz substeps + interpolation `alpha`), deterministic RNG (`DeterministicRng`), lightweight slot ECS, uniform spatial hash grid (`SpatialHashGrid`), in-memory `EventBus`, and the complete 5-minute survivor simulation (`SurvivorSimulation`). |
| **`unbound-engine-render`** | Cross-frame scratch-reusing CPU scene batcher (`ProceduralSceneBatcher`) targeting `unbound-3d`'s single-`MeshData` / multi-`Submesh` pipeline, 11-slot high-contrast PBR `MaterialPalette` (linear-to-sRGB vertex conversion, dedicated hit-flash & crimson danger slots), smooth oblique follow camera with harmonic screen shake (`FollowCameraRig`), and `unbound-3d-host` bridge (`ViewportBridge`). |
| **`unbound-engine-ui`** | Declarative `unbound-ui` / `unbound-app` overlays covering all 5 screen states (Title Menu, Active HUD, Level-Up 3-Card Modal, Pause Menu, Victory/Defeat Summary), keyboard/mouse `InputMapper` with dash cooldown tracking, and pure-CPU view models / state controller (`SurvivorUiController`). |
| **`unbound-engine-audio`** | `AudioEvent` router (`AudioEventRouter`) across 5 logical SFX channels, pure-CPU procedural waveform synthesizer (Sine/Square/Triangle/Sawtooth/Noise + ADSR envelopes), and `ProceduralAudioBackend` with headless silent degradation for zero-dependency CI. |

## `survivor-demo` Gameplay Highlights

- **Compact 5-Minute, 6-Wave Pacing**: Survive a 300-second run across 6 escalating waves. Periodic elites spawn at `75s`, `145s`, and `205s` (enhanced scale, armored ornaments, and guaranteed heal chest + global magnet drops), culminating in a final Boss at `240s` with a dedicated top HP bar and crimson ground telegraph rings.
- **4 Regular Enemy Archetypes + Elites + Boss**:
  - `Swarmer`: Fast-spawning melee swarmers tuned for early-game clearing satisfaction.
  - `Sprinter`: Forward-leaning high-speed flankers.
  - `Brute`: Heavy armored bruisers with metallic shoulder plates.
  - `Spitter`: Ranged casters topped with a glowing crimson orb firing enemy projectiles.
  - `Boss`: Oversized arena boss with ground-telegraphed area attacks; defeat the Boss or survive all 5 minutes to win.
- **5 Auto-Firing Weapons + 6 Passives + 3 Evolved Super-Weapons**:
  - **Weapons**: `ArcBolt`, `OrbitBlade`, `PulseNova`, `PiercingLance`, `MeteorOrb`.
  - **Passives**: `Haste` (cooldown), `Might` (damage & area), `Magnet` (pickup radius), `Swiftness` (move speed & dash cooldown), `Vitality` (max HP & heal), `Armor` (flat + percentage mitigation).
  - **Evolutions** (reach Lv 5 on base weapon + own its paired passive to unlock Lv 6 in the level-up pool):
    - `ArcBolt` + `Haste` → **Storm Tempest**
    - `OrbitBlade` + `Swiftness` → **Phantom Sawstorm**
    - `MeteorOrb` + `Might` → **Cataclysm Barrage**
- **Responsive Loop & State Safety**: Level-ups freeze simulation physics and camera shake while presenting 3 upgrade cards (selectable via mouse or `1/2/3`), focus loss / window minimization auto-pauses cleanly, and summary screens support one-click zero-residue restart.

## Build, Run & Test

### Prerequisites

- Rust toolchain as pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (Rust Edition 2024).
- Vulkan 1.3 capable GPU driver for desktop rendering (headless CPU/integration tests require no GPU).

### Quick Commands

```bash
# 1. Build and launch the 3D survivor demo in release mode
cargo run -p survivor-demo --release

# 2. Run workspace-wide Clippy lints with zero warnings allowed
cargo clippy --workspace --all-targets -- -D warnings

# 3. Run all unit and end-to-end headless integration tests
cargo nextest run --workspace
# Or with standard cargo test if cargo-nextest is not installed:
cargo test --workspace

# 4. Run the Wave 4 deterministic replay, render readability & 200+ entity perf suite (Release)
cargo test -p survivor-demo --test integration qa_wave4 --release -- --nocapture

# 5. Check formatting and repository gates (requires pengj-templates-cli / just)
cargo fmt --all -- --check
just gate-check
```

## Controls & Mechanics

| Input | Active Phase | Behavior |
| :--- | :--- | :--- |
| `W A S D` / Arrow Keys | Playing | 360° planar movement aligned with the oblique 3D camera (diagonal auto-normalized) |
| Mouse Move | Playing | Updates directional aiming vector relative to viewport center |
| `Space` | Playing / Title & Summary | Triggers dash burst with cooldown & brief invulnerability in combat; acts as confirm on Title/Summary |
| `Enter` | Title / Summary | Starts a new run or restarts immediately |
| `1` / `2` / `3` or Mouse Click | Level-Up Modal | Selects the corresponding upgrade / evolution card and resumes combat |
| `Esc` | Playing / Pause Menu | Toggles pause (freezes fixed-timestep physics, timer, and camera shake) |
| Focus Loss / Minimize | Playing | Automatically pauses and clears held movement keys to prevent unintended drift or damage |

## Performance Baseline & Known Limitations

### 200+ Concurrent Entities Baseline (Measured in `--release`)

Measured via `qa_wave4_200_plus_entities_batching_and_simulation_perf_baseline` on Linux x86_64 (`--release`, 240+ concurrent enemies/elites + 5 maxed/evolved weapons over 120 frames):

| Metric | Measured Result | Target / Budget |
| :--- | :--- | :--- |
| Peak concurrent entities | **260** (240+ enemies/elites, player, gems & props) | ≥ 200 |
| Peak active projectiles | **25** (all 5 weapons firing concurrently) | Stable, zero jitter |
| Batched mesh size | **22,792 vertices / 27,714 indices** | Zero `NaN` / out-of-bounds |
| Submesh draw calls | **11** (bucketed by 11 semantic material slots) | ≤ 11 |
| Avg simulation step (`sim.tick`) | **0.053 ms / frame** | < 2.0 ms |
| Avg CPU batching (`build_mesh_into`) | **0.485 ms / frame** (zero steady-state reallocation) | < 4.0 ms |
| Combined CPU frame time | **0.538 ms / frame** (~3.2% of 60 FPS `16.67 ms` budget) | < 16.67 ms |

### Known Limitations

1. **CPU-Side Dynamic Mesh Batching**: Upstream `unbound-3d-render` currently exposes a single `MeshData` + multi-`Submesh` model without built-in GPU instancing. CPU bucketed batching handles hundreds to low-thousands of entities comfortably; scaling to 10k+ units should evolve GPU instancing upstream in `unbound-3d`.
2. **Audio Hardware Playback**: `unbound-engine-audio` currently provides pure-CPU procedural PCM synthesis and a headless silent fallback with zero OS audio crate dependencies (ALSA/WASAPI/CoreAudio). Desktop PCM playback can be wired behind an optional feature flag without breaking headless CI.
3. **Headless Pixel Rendering**: CI headless regression validates deterministic simulation, full 3D mesh/material/camera invariants, and `HeadlessTestHarness` UI overlay stack invariants; live Vulkan frame presentation requires a Vulkan 1.3 GPU or software rasterizer (e.g., Mesa Lavapipe).
