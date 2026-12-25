<!-- PENGJ_TEMPLATE_START -->
# unbound-engine 贡献指南

## 1. 克隆仓库

```sh
git clone https://github.com/unbound-ui/unbound-engine.git
```

## 2. 环境准备与自检

- 个人开发机（默认只读体检，不自动下载或修改工具）：
  ```sh
  # Linux / macOS
  sh .pengj-templates/scripts/doctor.sh
  # Windows
  .pengj-templates\scripts\doctor.cmd
  ```
- 新虚拟机 / CI / 自动化环境（一键装齐依赖并初始化，可先加 `--dry-run` 预览）：
  ```sh
  # Linux / macOS
  sh .pengj-templates/scripts/setup.sh
  # Windows
  .pengj-templates\scripts\setup.cmd
  ```
<!-- PENGJ_TEMPLATE_END -->

<!-- 项目专属贡献说明写在下方（块外，模板更新时 100% 保留）。 -->

## 3. 示例、独立 Demo 与共享资源的三层仓库边界

为保持 `unbound-engine` 主仓 CI 轻快、API 参考范例零漂移并避免大体积二进制资产污染代码历史，本仓库严格执行三层仓库边界（详见 `docs/guides/getting-started.md` 与 ADR-0002）：

1. **主仓黄金范例（`crates/unbound-engine/examples/`，目标 5–8 个，硬上限 8 个）**
   - 仅收纳覆盖核心引擎能力与标准接入方式的极轻量官方范例（使用程序化几何体或极轻占位数据），单文件上限 `256 KiB`。
   - **严禁提交重型二进制美术资产**（包括但不限于 `.png`/`.jpg`/`.webp`/`.dds`/`.ktx2`/`.hdr`/`.exr` 贴图、`.glb`/`.gltf`/`.fbx`/`.obj` 3D 模型、`.wav`/`.ogg`/`.mp3`/`.flac` 音频、`.ttf`/`.otf` 字体及离线 `.ubpk` 资源包）。
   - 所有主仓黄金范例必须同步纳入 `.github/workflows/ci.yml` 的全量编译检查（`cargo check --workspace --examples`）与无头冒烟回归（`--example <name> ... --headless`）。
2. **独立 Demo 仓库（一项目一仓）**
   - 凡需持续打磨完善的玩法 Demo、风格化渲染 Showcase 或完整游戏原型，一律建立独立仓库，保持独立的提交历史、Issue 追踪与引擎 `rev` 升级节奏，不直接并入主仓。
3. **独立共享资源仓库（按需拉取）**
   - 大体积模型、贴图、HDRI 环境光与音频等共享测试资产统一归口独立共享资源仓，通过 Git LFS 或 GitHub Releases 按需拉取缓存，保障主仓与 CI 热机秒级克隆。

### 提交前自检

```sh
python3 scripts/check_examples_gate.py --json
cargo check --workspace --examples
```

