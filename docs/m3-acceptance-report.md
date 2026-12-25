# M3 里程碑整体验收与 CI 硬门禁报告

> **里程碑**：Milestone `#4`（M3: AI-First 编辑器/PIE 与整体验收）
> **工单编号**：`[M3-9/9]`（`w3d-1-m3-ci-gate-and-qa-accept` / Issue `#122` / PR `#126`）
> **关联议题**：`#36`（寻路主地图）、`#69`（M2/M3 质量标杆与防回归门禁提案）

---

## 一、CI 硬门禁与工具链规范摘要

1. **对齐主干 Rust 工具链规范并保留 PR 增量加速**：
   - 保持与主干 PR `#188`（`1ebf5a2c`）及 `scripts/check_ci_workflows.py` 规范一致，`pr-incremental-test` 与 `m3-acceptance-gate` 统一采用 `dtolnay/rust-toolchain@master` + `with: toolchain: nightly`，确保无 `rust-toolchain.toml` 时稳定安装工具链并通过 CI 工作流静态合规检查（`violations: 0`）。
   - 完整保留 PR `#115` 引入的 `scripts/affected_crates.py` 增量受影响包计算、`Swatinem/rust-cache@v2`（仅默认分支写回）与 `sccache` 加速路径。
2. **升级 `m3-acceptance-gate` 跨子系统硬门禁**：
   - 原 `m2-dual-genre-slices` 升级为 `m3-acceptance-gate`，在 PR 触及 `.github/workflows/ci.yml`、`crates/unbound-engine/**`、`examples/**` 或发生 `push`（`main`）/ `workflow_dispatch` 时强制执行，并在 `pr-ci-summary` 中统一汇总拦截。
   - 覆盖 `#69` §四全部跨子系统硬门禁：编译裁剪与依赖红线、双品类黄金 `.replay` + P95 性能预算 + 关键帧回归、资产 Ship Cook 确定性与坏夹具阻断。

---

## 二、CI 运行实证记录（最新主干 `8831fa3` 全绿实测）

- **`gate.yml`（提交门禁）**：Run ID [`51726597037`](https://github.com/unbound-ui/unbound-engine/actions/runs/51726597037) — **PASS**（30s）。
- **`ci.yml`（Rust 工作区 CI）**：Run ID [`51726597506`](https://github.com/unbound-ui/unbound-engine/actions/runs/51726597506)（Job `159905630833` `M3 跨子系统硬门禁验收`：**PASS**；`PR 增量变更范围规划`：**PASS**；`PR 增量验证汇总`：**PASS**）。
- **前置主干阻塞解除记录**：本门禁上线验收期间成功拦截并推动闭环了 3 项真实主干漂移——`#117`（`unbound-engine-assets` 格式对齐）、`#133`（`FlowFieldGrid::state_hash` 全零 `extra_cost_field` 向后兼容）与 `#175`（`diorama_golden.replay` 同步刷新至最新主干 `8831fa3`）。

### 1. 编译裁剪与依赖红线静态检查输出

- **Feature 裁剪（`cargo tree -p unbound-engine --no-default-features --edges normal`）**：
  - `OK: unbound-engine --no-default-features 零 unbound-engine-inspector / gilrs / wgpu / naga 残留`
- **`glam` 工作区核心依赖单一版本守卫**：
  - `OK: workspace glam=0.33.12 | lockfile_transitive_glam=['0.29.3', '0.30.10', '0.31.1', '0.32.1', '0.33.12']`
  - 所有 `unbound-engine*` 与 `unbound-3d*` 工作区成员统一锁定单一 `glam 0.33.12`；`Cargo.lock` 保留 M0 锁定第三方依赖（`dodgy_2d`、`landmass`、`nalgebra`）私有传递白名单。
- **`rapier3d` 跨平台确定性特性守卫**：
  - `rapier3d v0.36.1 [alloc,default,dim3,enhanced-determinism,f32,serde-serialize,std]`
  - `OK: rapier3d 仅启用 enhanced-determinism + serde-serialize 且零 simd8`

### 2. 双品类黄金 `.replay`、P50/P95 性能水位线与关键帧实证

| 验收维度 | 品类 A：`swarm_slice`（大群割草） | 品类 B：`diorama_slice --features editor`（3D 箱庭 + PIE） |
|---|---|---|
| 运行命令 | `cargo run --release -p unbound-engine --example swarm_slice -- --headless --verify-golden --perf-check --keyframe-check` | `cargo run --release -p unbound-engine --features editor --example diorama_slice -- --headless --verify-golden --perf-check --keyframe-check` |
| 仿真 Tick / 场景规模 | `360` ticks / `1024` 活跃单位 / `128x128` FlowField | `360` ticks / `pie=editor_controller`（含 `catch_unwind` 回滚） |
| 黄金 `.replay` 夹具大小 | `2266 B`（`crates/unbound-engine/fixtures/swarm_golden.replay`） | `2244 B`（`crates/unbound-engine/fixtures/diorama_golden.replay`） |
| 黄金 `.replay` SHA-256 | `b0e8e442565ea0714e37c1ee55b083dd2dc20e4c293d2bbaf1726851e819a9ac` | `f76ab1d13c99ead79f344bc60a3f7b5e34e133772217d9f151891544f4495e10` |
| 终态 `world_hash` 前缀 | `7f79fbbead63db88..` | `e6fa02610d45cf8e..` |
| 玩法/解谜哈希前缀 | `gameplay_hash=83c7a572e0cadae4..` | `puzzle_hash=1c119b121f52b0cb..` |
| P50/P95 实测水位线 vs 预算 | `fixed_p95=2037us`（基线 `8000us` / 硬上限 `16000us`，`flow_p95=1622us`，`sep_p95=425us`） | `p50=71us` / `p95=218us`（基线 `2000us` / 硬上限 `16600us`） |
| 关键帧回归验证 | `2` 帧通过（`t120:7614b6b4bee38a89`、`t300:357755bd4eb6145c`） | `3` 帧通过（`keyframes=3`） |
| 核心专项指标 | `allocs=(sep=0, crowd=0)`，`kills=1063`，`audio_played=28 (ui=7, crit=3, cd_drop=150)`，`hud_popups=19` | `hero=(4.96,0.87,16.60)`，`stair_h=1.500m`，`push_dx=2.315m`，`carry_ticks=107`，`cam_occluded=149`，`nav_y=2.70`，`audio_cull=1`，`wf_lines=200` |

### 3. 资产 Ship Cook 与 Hub 集成测试硬门禁

- `cargo run --release -p unbound-engine-hub -- examples`：正常输出 `swarm_slice` 与 `diorama_slice` 示例清单。
- `cargo test --release -p unbound-engine-hub --test integration`：**`24 passed; 0 failed`**（`finished in 0.08s`），完整覆盖确定性 `.ubpk` Ship Cook、坏夹具阻断、`replay-inspect`、`doctor` 与 `visual-manifest.toml` 校验。

---

## 三、`/qa-accept` 四级验收分级结论

严格按照 `.agents/skills/qa-accept/SKILL.md` 四级验收金字塔与防假绿铁律，实事求是记录各层级实证状态：

| 验收层级 | 验收范围 | 结论 | 实证依据与说明 |
|---|---|---|---|
| **L1 / L2（确定性逻辑与跨子系统契约）** | 编译裁剪与依赖红线、资产 Ship Cook 确定性与坏夹具阻断、PIE 9 类零泄漏与 `catch_unwind` 回滚 | **PASS** | `ci.yml` Run `51726597506` 与 `gate.yml` Run `51726597037` 全项通过；无 `unbound-engine-inspector`/`gilrs`/`wgpu`/`naga` 残留；`rapier3d` 仅启用确定性特性；`unbound-engine-hub` 24/24 集成测试全绿。 |
| **L3（批处理无头黄金回放与离屏关键帧）** | 双品类黄金 `.replay` 确定性双跑、`FixedUpdate` P50/P95 性能预算、软件参考关键帧像素比对 | **PASS** | `swarm_slice`（`fixed_p95=2037us`、2 关键帧、0 热路径分配）与 `diorama_slice --features editor`（`p50=71us` / `p95=218us`、3 关键帧、PIE 回滚）均 100% 通过。 |
| **L3.5（云端桌面热机 / 软光栅实机）** | `.github/workflows/live-desktop.yml` 与 `.github/visual-manifest.toml` 声明的 `swarm_slice`、`diorama_slice`、`editor` 窗口级交互截图/录屏 | **未执行（受限跳过）** | 仓库已就绪 `live-desktop.yml` 与 `visual-manifest.toml`（历史运行记录 `0` 次）；本波次因远端热机与 Cloudflare 配额耗尽按硬红线禁止拉起云端桌面热机，故如实标记为待热机配额恢复后补采，不以无头测试冒充 L3.5 PASS。 |
| **L4（物理显卡实机边界）** | 物理 GPU 驱动特异行为、120Hz/VRR/HDR 呈现与真实桌面合成 | **留置硬件实机边界** | 属软光栅与无头 CI 不可观测的物理硬件边界，待物理显卡实机专项验证。 |

---

## 四、M3 里程碑交付清单收口核对

- `[M3-1/9]` `.replay` 复现窗口截断与输入事件窗口提取（PR `#105` 已合入）
- `[M3-2/9]` `EditorController`、`DebugVizToggles` 与失步实体差异报告（PR `#109` 已合入）
- `[M3-3/9]` 调试线框几何原语与离屏关键帧像素比对 QA 契约（PR `#107` 已合入）
- `[M3-4/9]` 确定性 `SimPerfRecorder` 与 P95 性能预算评估器（PR `#106` 已合入）
- `[M3-5/9]` L3 调试线框桥接与 M3 跨层联调集成测试（PR `#111` 已合入）
- `[M3-6/9]` 资产校验打包与回放检查 CLI 及视觉清单（PR `#110` 已合入）
- `[M3-7/9]` `swarm_slice` 升级至 1024 单位与 M3 黄金回放性能基线（PR `#113` 已合入）
- `[M3-8/9]` `diorama_slice` 箱庭切片（台阶推箱、黄金回放与 Editor PIE）（PR `#114` 已合入）
- `[M3-9/9]` M3 跨子系统 CI 硬门禁与本终验报告（Issue `#122` / PR `#126`）
