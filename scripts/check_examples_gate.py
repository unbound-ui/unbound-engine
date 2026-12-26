#!/usr/bin/env python3
"""Static admission and CI coverage auditor for unbound-engine golden examples."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import re
import sys
from typing import Any

SCHEMA_VERSION = 1

# 主仓黄金范例目标区间与硬上限（遵循 ADR-0002 三层仓库边界治理）
TARGET_GOLDEN_EXAMPLES_MIN = 5
MAX_GOLDEN_EXAMPLES = 10

# 单个范例源码文件的最大体积上限（256 KiB），防止内嵌重型数据块
MAX_EXAMPLE_FILE_BYTES = 256 * 1024

# 扫描时跳过的目录名
IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "target",
        "submodules",
        "node_modules",
        "__pycache__",
        ".venv",
    }
)

# 禁止提交至主仓的重型二进制美术资产扩展名（统一归口独立共享资源仓）
FORBIDDEN_BINARY_ART_EXTENSIONS: frozenset[str] = frozenset(
    {
        # 贴图与位图图像
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".bmp",
        ".tga",
        ".dds",
        ".ktx",
        ".ktx2",
        ".hdr",
        ".exr",
        ".psd",
        ".tif",
        ".tiff",
        ".ico",
        # 3D 模型与场景文件
        ".glb",
        ".gltf",
        ".fbx",
        ".obj",
        ".blend",
        ".dae",
        ".stl",
        ".3ds",
        # 音频资产
        ".wav",
        ".ogg",
        ".mp3",
        ".flac",
        ".aac",
        ".m4a",
        # 字体与离线打包资产包
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".ubpk",
    }
)

# 主仓唯一允许存放黄金范例的门面 crate 目录
FACADE_EXAMPLES_REL = pathlib.PurePosixPath("crates/unbound-engine/examples")


@dataclasses.dataclass(frozen=True)
class Violation:
    """Single golden-example admission or CI coverage violation."""

    rule: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule": self.rule,
            "path": self.path,
            "message": self.message,
        }


def _posix_rel(path: pathlib.Path, root: pathlib.Path) -> str:
    return path.relative_to(root).as_posix()


def _discover_examples(repo_root: pathlib.Path) -> tuple[list[tuple[str, str]], list[Violation]]:
    """Discover all Rust examples across workspace crates and root examples/."""
    discovered: list[tuple[str, str]] = []
    violations: list[Violation] = []

    # 检查仓库根目录是否出现游离 examples/ 目录
    root_examples = repo_root / "examples"
    if root_examples.is_dir():
        for entry in sorted(root_examples.rglob("*")):
            if not entry.is_file():
                continue
            rel = _posix_rel(entry, repo_root)
            violations.append(
                Violation(
                    rule="example_outside_facade_crate",
                    path=rel,
                    message=(
                        "Root examples/ directory is forbidden; place lightweight golden "
                        "examples under crates/unbound-engine/examples/."
                    ),
                )
            )

    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for crate_dir in sorted(p for p in crates_dir.iterdir() if p.is_dir()):
            ex_dir = crate_dir / "examples"
            if not ex_dir.is_dir():
                continue
            is_facade = crate_dir.name == "unbound-engine"
            # 支持单文件 examples/<name>.rs 与目录式 examples/<name>/main.rs
            for rs_file in sorted(ex_dir.glob("*.rs")):
                if not rs_file.is_file():
                    continue
                rel = _posix_rel(rs_file, repo_root)
                stem = rs_file.stem
                discovered.append((stem, rel))
                if not is_facade:
                    violations.append(
                        Violation(
                            rule="example_outside_facade_crate",
                            path=rel,
                            message=(
                                "Golden examples must live under crates/unbound-engine/examples/ "
                                "to keep a single curated index."
                            ),
                        )
                    )
            for sub_dir in sorted(p for p in ex_dir.iterdir() if p.is_dir()):
                main_rs = sub_dir / "main.rs"
                if main_rs.is_file():
                    rel = _posix_rel(main_rs, repo_root)
                    stem = sub_dir.name
                    discovered.append((stem, rel))
                    if not is_facade:
                        violations.append(
                            Violation(
                                rule="example_outside_facade_crate",
                                path=rel,
                                message=(
                                    "Golden examples must live under crates/unbound-engine/examples/ "
                                    "to keep a single curated index."
                                ),
                            )
                        )

    discovered.sort(key=lambda item: (item[0], item[1]))
    return discovered, violations


def _check_binary_assets_and_sizes(repo_root: pathlib.Path) -> list[Violation]:
    """Scan repository for forbidden binary art assets and oversized example files."""
    violations: list[Violation] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        base = pathlib.Path(dirpath)
        for filename in sorted(filenames):
            full = base / filename
            if not full.is_file():
                continue
            rel = _posix_rel(full, repo_root)
            suffix = full.suffix.lower()
            if suffix in FORBIDDEN_BINARY_ART_EXTENSIONS:
                violations.append(
                    Violation(
                        rule="forbidden_binary_art_asset",
                        path=rel,
                        message=(
                            f"Heavy/binary art asset extension '{suffix}' is forbidden in the "
                            "main engine repository; store shared binary assets in the dedicated "
                            "shared asset repository."
                        ),
                    )
                )
            # 校验 examples 目录下的单文件体积上限
            parts = pathlib.PurePosixPath(rel).parts
            in_examples = "examples" in parts
            if in_examples:
                size_bytes = full.stat().st_size
                if size_bytes > MAX_EXAMPLE_FILE_BYTES:
                    violations.append(
                        Violation(
                            rule="oversized_example_file",
                            path=rel,
                            message=(
                                f"Example file size {size_bytes} bytes exceeds limit "
                                f"{MAX_EXAMPLE_FILE_BYTES} bytes; keep main-repo examples "
                                "lightweight and procedural."
                            ),
                        )
                    )
    return violations


def _check_ci_coverage(
    repo_root: pathlib.Path,
    discovered: list[tuple[str, str]],
) -> list[Violation]:
    """Verify .github/workflows/ci.yml compiles all examples and smoke-tests each one."""
    violations: list[Violation] = []
    ci_path = repo_root / ".github" / "workflows" / "ci.yml"
    ci_rel = ".github/workflows/ci.yml"
    if not ci_path.is_file():
        violations.append(
            Violation(
                rule="ci_workflow_missing",
                path=ci_rel,
                message="Missing .github/workflows/ci.yml required for golden example CI gates.",
            )
        )
        return violations

    ci_text = ci_path.read_text(encoding="utf-8")
    # 剔除 YAML 注释行，避免被注释掉的命令绕过门禁检查
    active_ci_text = "\n".join(
        line for line in ci_text.splitlines() if not line.lstrip().startswith("#")
    )

    # 1. 检查全工作区示例编译门禁
    if not re.search(r"cargo\s+check\s+--workspace\s+--examples\b", active_ci_text):
        violations.append(
            Violation(
                rule="ci_missing_examples_compile_gate",
                path=ci_rel,
                message=(
                    "CI workflow must run 'cargo check --workspace --examples' to guard "
                    "compilation of all golden examples."
                ),
            )
        )

    # 2. 检查静态门禁脚本接入
    if "scripts/check_examples_gate.py" not in active_ci_text:
        violations.append(
            Violation(
                rule="ci_missing_examples_gate_script",
                path=ci_rel,
                message=(
                    "CI workflow must invoke 'scripts/check_examples_gate.py' to enforce "
                    "golden example admission and zero-binary-asset boundaries."
                ),
            )
        )

    # 3. 检查每个已发现的黄金范例均接入无头冒烟命令
    for stem, rel in discovered:
        smoke_pattern = re.compile(
            rf"--example\s+{re.escape(stem)}\b[^\n]*--headless\b"
        )
        if not smoke_pattern.search(active_ci_text):
            violations.append(
                Violation(
                    rule="example_missing_ci_smoke",
                    path=rel,
                    message=(
                        f"Golden example '{stem}' is not covered by a '--example {stem} ... "
                        "--headless' smoke check in .github/workflows/ci.yml."
                    ),
                )
            )

    return violations


def check_examples_gate(repo_root: pathlib.Path) -> dict[str, Any]:
    """Run all golden-example admission, binary-asset, and CI coverage checks."""
    root = repo_root.resolve()
    discovered, violations = _discover_examples(root)

    if len(discovered) > MAX_GOLDEN_EXAMPLES:
        violations.append(
            Violation(
                rule="golden_examples_max_count",
                path=str(FACADE_EXAMPLES_REL),
                message=(
                    f"Discovered {len(discovered)} examples in main repository, exceeding "
                    f"hard cap of {MAX_GOLDEN_EXAMPLES} golden examples (target "
                    f"{TARGET_GOLDEN_EXAMPLES_MIN}-{MAX_GOLDEN_EXAMPLES}); move full demos "
                    "to dedicated per-project demo repositories."
                ),
            )
        )

    violations.extend(_check_binary_assets_and_sizes(root))
    violations.extend(_check_ci_coverage(root, discovered))

    violations.sort(key=lambda v: (v.rule, v.path, v.message))

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": len(violations) == 0,
        "target_golden_examples_range": [TARGET_GOLDEN_EXAMPLES_MIN, MAX_GOLDEN_EXAMPLES],
        "max_golden_examples": MAX_GOLDEN_EXAMPLES,
        "max_example_file_bytes": MAX_EXAMPLE_FILE_BYTES,
        "discovered_count": len(discovered),
        "discovered_examples": [
            {"name": name, "path": path} for name, path in discovered
        ],
        "violation_count": len(violations),
        "violations": [v.to_dict() for v in violations],
    }


def _format_text(report: dict[str, Any]) -> str:
    lines = [
        f"Golden examples gate: {'OK' if report['ok'] else 'FAILED'}",
        (
            f"Discovered examples: {report['discovered_count']} / "
            f"{report['max_golden_examples']} max "
            f"(target {report['target_golden_examples_range'][0]}-"
            f"{report['target_golden_examples_range'][1]})"
        ),
    ]
    for item in report["discovered_examples"]:
        lines.append(f"  - {item['name']} ({item['path']})")
    if report["violations"]:
        lines.append(f"Violations ({report['violation_count']}):")
        for item in report["violations"]:
            lines.append(f"  [{item['rule']}] {item['path']}: {item['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit unbound-engine golden examples admission, binary assets, and CI gates."
    )
    parser.add_argument(
        "--repo-root",
        "--root",
        dest="repo_root",
        default=".",
        help="Path to the repository root directory (default: current working directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable deterministic JSON output.",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional file path to write the rendered report.",
    )
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root)
    if not repo_root.is_dir():
        print(f"ERROR: repository root does not exist: {repo_root}", file=sys.stderr)
        return 2

    try:
        report = check_examples_gate(repo_root)
    except OSError as exc:
        print(f"ERROR: failed to scan repository: {exc}", file=sys.stderr)
        return 2

    rendered = (
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
        if args.json
        else _format_text(report)
    )
    if args.output:
        pathlib.Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
