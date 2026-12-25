#!/usr/bin/env python3
"""Static Cargo.toml boundary checker for unbound-engine workspace crates."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
import tomllib
from typing import Any

SCHEMA_VERSION = 1

# 引擎 4 层无环 Crate 拓扑定义（源自 Cargo.toml 与 docs/architecture-spec.md）
LAYER_RANK: dict[str, int] = {
    "L0": 0,
    "L1": 1,
    "L2": 2,
    "L3": 3,
}

CRATE_LAYERS: dict[str, str] = {
    # L0 基础层
    "unbound-engine-macros": "L0",
    "unbound-engine-core": "L0",
    # L1 平级独立子系统层（严禁 L1 间相互依赖）
    "unbound-engine-assets": "L1",
    "unbound-engine-render": "L1",
    "unbound-engine-physics": "L1",
    "unbound-engine-animation": "L1",
    "unbound-engine-audio": "L1",
    "unbound-engine-input": "L1",
    "unbound-engine-ui": "L1",
    "unbound-engine-nav": "L1",
    "unbound-engine-persist": "L1",
    # L2 调试与编辑层（按 Feature 裁剪）
    "unbound-engine-inspector": "L2",
    # L3 门面与独立工具
    "unbound-engine": "L3",
    "unbound-engine-hub": "L3",
}

# L0 内部允许的显式有向依赖边，防止 macros 反向依赖 core
L0_ALLOWED_DEPS: dict[str, frozenset[str]] = {
    "unbound-engine-macros": frozenset(),
    "unbound-engine-core": frozenset({"unbound-engine-macros"}),
}

# 依赖段名称列表，包含常规、开发、构建依赖
DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")

# 玩法与示例 crate 命名匹配模式（引擎库 crate 严禁依赖任何玩法实现）
GAMEPLAY_NAME_RE = re.compile(
    r"(?:^|[-_])(demo|survivor|diorama|gameplay|vampire)(?:$|[-_])",
    re.IGNORECASE,
)

# 解析 semver 主次版本前缀（例如 "^0.33.12" -> "0.33"）
SEMVER_MAJOR_MINOR_RE = re.compile(r"^[~^=<> ]*(\d+\.\d+)(?:\.\d+)?")


@dataclasses.dataclass(frozen=True)
class DepEntry:
    """Single dependency declaration parsed from a Cargo.toml table."""

    section: str
    dep_key: str
    package_name: str
    spec: Any


@dataclasses.dataclass(frozen=True)
class Violation:
    """Deterministic boundary violation record."""

    rule: str
    crate: str
    layer: str
    section: str
    dependency: str
    dependency_layer: str
    message: str

    def sort_key(self) -> tuple[str, str, str, str, str, str]:
        """Return a stable ordering key for deterministic reports."""
        return (
            self.crate,
            self.rule,
            self.section,
            self.dependency,
            self.layer,
            self.message,
        )

    def to_dict(self) -> dict[str, str]:
        """Serialize violation into a JSON-compatible dictionary."""
        return {
            "rule": self.rule,
            "crate": self.crate,
            "layer": self.layer,
            "section": self.section,
            "dependency": self.dependency,
            "dependency_layer": self.dependency_layer,
            "message": self.message,
        }


def normalize_major_minor(version_spec: str) -> str | None:
    """Extract canonical 'major.minor' string from a Cargo version requirement."""
    match = SEMVER_MAJOR_MINOR_RE.match(version_spec.strip())
    if not match:
        return None
    return match.group(1)


def extract_version_string(spec: Any) -> str | None:
    """Extract raw version requirement string from a Cargo dependency spec."""
    if isinstance(spec, str):
        return spec.strip()
    if isinstance(spec, dict) and isinstance(spec.get("version"), str):
        return spec["version"].strip()
    return None


def is_workspace_inherited(spec: Any) -> bool:
    """Return True when dependency spec uses `workspace = true`."""
    return isinstance(spec, dict) and spec.get("workspace") is True


def is_gameplay_package(name: str) -> bool:
    """Return True when a crate name matches gameplay/demo coupling patterns."""
    return bool(GAMEPLAY_NAME_RE.search(name))


def collect_dependencies(manifest_data: dict[str, Any]) -> list[DepEntry]:
    """Collect all dependency entries from top-level and target-specific tables."""
    entries: list[DepEntry] = []

    def add_table(section_label: str, table: Any) -> None:
        if not isinstance(table, dict):
            return
        for dep_key in sorted(table.keys()):
            dep_spec = table[dep_key]
            package_name = dep_key
            if isinstance(dep_spec, dict) and isinstance(dep_spec.get("package"), str):
                package_name = dep_spec["package"]
            entries.append(
                DepEntry(
                    section=section_label,
                    dep_key=dep_key,
                    package_name=package_name,
                    spec=dep_spec,
                )
            )

    for section in DEP_SECTIONS:
        add_table(section, manifest_data.get(section))

    targets = manifest_data.get("target")
    if isinstance(targets, dict):
        for target_cfg_key in sorted(targets.keys()):
            target_cfg = targets[target_cfg_key]
            if not isinstance(target_cfg, dict):
                continue
            for section in DEP_SECTIONS:
                add_table(f"target.{target_cfg_key}.{section}", target_cfg.get(section))

    return entries


def load_root_glam_version(repo_root: pathlib.Path) -> tuple[str | None, str | None]:
    """Read `workspace.dependencies.glam` version from root Cargo.toml."""
    root_manifest = repo_root / "Cargo.toml"
    if not root_manifest.is_file():
        return None, None
    with root_manifest.open("rb") as fh:
        data = tomllib.load(fh)
    ws_deps = data.get("workspace", {}).get("dependencies", {})
    if not isinstance(ws_deps, dict) or "glam" not in ws_deps:
        return None, None
    raw_version = extract_version_string(ws_deps["glam"])
    if raw_version is None:
        return None, None
    return raw_version, normalize_major_minor(raw_version)


def check_workspace_boundaries(
    repo_root: pathlib.Path,
    crate_layers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Scan crates/*/Cargo.toml and return a deterministic diagnostic report."""
    layer_map = dict(CRATE_LAYERS if crate_layers is None else crate_layers)
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        raise FileNotFoundError(f"crates directory not found: {crates_dir}")

    glam_raw_version, glam_expected_mm = load_root_glam_version(repo_root)
    violations: list[Violation] = []

    # 校验根 Cargo.toml 必须锁定 glam 版本
    if glam_raw_version is None or glam_expected_mm is None:
        violations.append(
            Violation(
                rule="glam_workspace_pin_missing",
                crate="<workspace>",
                layer="WORKSPACE",
                section="workspace.dependencies",
                dependency="glam",
                dependency_layer="EXTERNAL",
                message="Root Cargo.toml must declare a valid [workspace.dependencies] glam version.",
            )
        )

    # 加载全部工作区成员清单
    manifests: list[tuple[pathlib.Path, str, dict[str, Any]]] = []
    workspace_crates: set[str] = set()
    for manifest_path in sorted(crates_dir.glob("*/Cargo.toml")):
        with manifest_path.open("rb") as fh:
            data = tomllib.load(fh)
        pkg_name = data.get("package", {}).get("name")
        if not isinstance(pkg_name, str) or not pkg_name:
            continue
        manifests.append((manifest_path, pkg_name, data))
        workspace_crates.add(pkg_name)

    checked_crates = sorted(workspace_crates)
    direct_glam_versions: set[str] = set()
    if glam_expected_mm is not None:
        direct_glam_versions.add(glam_expected_mm)

    for _, pkg_name, data in manifests:
        src_layer = layer_map.get(pkg_name)
        if src_layer is None:
            violations.append(
                Violation(
                    rule="unclassified_crate",
                    crate=pkg_name,
                    layer="UNKNOWN",
                    section="package",
                    dependency=pkg_name,
                    dependency_layer="UNKNOWN",
                    message=(
                        f"Crate '{pkg_name}' is not assigned to L0/L1/L2/L3 in the "
                        "architecture layer topology."
                    ),
                )
            )
            src_layer = "UNKNOWN"

        entries = collect_dependencies(data)
        for entry in entries:
            dep_name = entry.package_name
            dep_layer = layer_map.get(dep_name, "EXTERNAL")

            # 规则 1：库 crate 零玩法依赖
            if is_gameplay_package(dep_name):
                violations.append(
                    Violation(
                        rule="gameplay_dependency",
                        crate=pkg_name,
                        layer=src_layer,
                        section=entry.section,
                        dependency=dep_name,
                        dependency_layer=dep_layer,
                        message=(
                            f"Engine crate '{pkg_name}' ({src_layer}) must not depend on "
                            f"gameplay/demo package '{dep_name}' in [{entry.section}]."
                        ),
                    )
                )

            # 规则 2：glam 单一版本约束（统一继承 workspace.dependencies.glam）
            if dep_name == "glam":
                if not is_workspace_inherited(entry.spec):
                    dep_ver = extract_version_string(entry.spec)
                    dep_mm = normalize_major_minor(dep_ver) if dep_ver else None
                    if dep_mm is not None:
                        direct_glam_versions.add(dep_mm)
                    if glam_expected_mm is not None and dep_mm != glam_expected_mm:
                        violations.append(
                            Violation(
                                rule="glam_version_mismatch",
                                crate=pkg_name,
                                layer=src_layer,
                                section=entry.section,
                                dependency="glam",
                                dependency_layer="EXTERNAL",
                                message=(
                                    f"Crate '{pkg_name}' declares glam '{dep_ver or '<unspecified>'}' "
                                    f"in [{entry.section}], diverging from workspace glam "
                                    f"'{glam_raw_version}'."
                                ),
                            )
                        )
                    else:
                        violations.append(
                            Violation(
                                rule="glam_not_workspace_inherited",
                                crate=pkg_name,
                                layer=src_layer,
                                section=entry.section,
                                dependency="glam",
                                dependency_layer="EXTERNAL",
                                message=(
                                    f"Crate '{pkg_name}' must inherit glam via `workspace = true` "
                                    f"in [{entry.section}] to enforce a single glam version."
                                ),
                            )
                        )

            # 规则 3：工作区内部引擎分层边界（L0/L1/L2/L3 严禁逆向依赖与 L1 横向依赖）
            if dep_name in workspace_crates and dep_name != pkg_name:
                if src_layer in LAYER_RANK and dep_layer in LAYER_RANK:
                    src_rank = LAYER_RANK[src_layer]
                    dep_rank = LAYER_RANK[dep_layer]

                    if dep_rank > src_rank:
                        violations.append(
                            Violation(
                                rule="reverse_layer_dependency",
                                crate=pkg_name,
                                layer=src_layer,
                                section=entry.section,
                                dependency=dep_name,
                                dependency_layer=dep_layer,
                                message=(
                                    f"Reverse layer dependency forbidden: '{pkg_name}' ({src_layer}) "
                                    f"cannot depend on '{dep_name}' ({dep_layer}) in [{entry.section}]."
                                ),
                            )
                        )
                    elif src_layer == "L1" and dep_layer == "L1":
                        violations.append(
                            Violation(
                                rule="l1_cross_dependency",
                                crate=pkg_name,
                                layer=src_layer,
                                section=entry.section,
                                dependency=dep_name,
                                dependency_layer=dep_layer,
                                message=(
                                    f"Peer L1 subsystem dependency forbidden: '{pkg_name}' (L1) "
                                    f"cannot depend on '{dep_name}' (L1) in [{entry.section}]."
                                ),
                            )
                        )
                    elif src_layer == "L2" and dep_layer == "L2":
                        violations.append(
                            Violation(
                                rule="l2_cross_dependency",
                                crate=pkg_name,
                                layer=src_layer,
                                section=entry.section,
                                dependency=dep_name,
                                dependency_layer=dep_layer,
                                message=(
                                    f"Peer L2 dependency forbidden: '{pkg_name}' (L2) "
                                    f"cannot depend on '{dep_name}' (L2) in [{entry.section}]."
                                ),
                            )
                        )
                    elif src_layer == "L0" and dep_layer == "L0":
                        allowed = L0_ALLOWED_DEPS.get(pkg_name, frozenset())
                        if dep_name not in allowed:
                            violations.append(
                                Violation(
                                    rule="l0_internal_dependency",
                                    crate=pkg_name,
                                    layer=src_layer,
                                    section=entry.section,
                                    dependency=dep_name,
                                    dependency_layer=dep_layer,
                                    message=(
                                        f"Disallowed L0 dependency: '{pkg_name}' (L0) "
                                        f"cannot depend on '{dep_name}' (L0) in [{entry.section}]."
                                    ),
                                )
                            )

    violations.sort(key=lambda item: item.sort_key())

    by_rule: dict[str, int] = {}
    for violation in violations:
        by_rule[violation.rule] = by_rule.get(violation.rule, 0) + 1

    status = "ok" if not violations else "failed"
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "checked_crates": checked_crates,
        "glam_workspace_version": glam_raw_version,
        "glam_minor_versions": sorted(direct_glam_versions),
        "summary": {
            "crate_count": len(checked_crates),
            "violation_count": len(violations),
            "by_rule": dict(sorted(by_rule.items())),
        },
        "violations": [item.to_dict() for item in violations],
    }


def format_text_report(report: dict[str, Any]) -> str:
    """Format boundary report into deterministic human-readable text."""
    lines = [
        f"Crate boundary check: {report['status'].upper()}",
        (
            f"Checked crates: {report['summary']['crate_count']}, "
            f"glam workspace version: {report['glam_workspace_version'] or '<missing>'}, "
            f"violations: {report['summary']['violation_count']}"
        ),
    ]
    for item in report["violations"]:
        lines.append(
            f"- [{item['rule']}] {item['crate']} ({item['layer']}) -> "
            f"{item['dependency']} ({item['dependency_layer']}) [{item['section']}]: "
            f"{item['message']}"
        )
    return "\n".join(lines) + "\n"


def format_json_report(report: dict[str, Any]) -> str:
    """Serialize report to canonical deterministic JSON."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Verify unbound-engine crate layer boundaries and glam version pin."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Repository root directory containing Cargo.toml and crates/.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit deterministic JSON report.",
    )
    parser.add_argument(
        "--output",
        help="Optional file path to write the rendered report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning 0 on clean pass, 1 on violations, 2 on usage/IO error."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = pathlib.Path(args.repo_root).resolve()

    try:
        report = check_workspace_boundaries(repo_root)
    except (FileNotFoundError, OSError, tomllib.TOMLDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    rendered = format_json_report(report) if args.json_output else format_text_report(report)
    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
