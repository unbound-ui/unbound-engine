#!/usr/bin/env python3
"""Static 4-layer architecture, zero L1 peer-dependency, and release zero-debug checker."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import sys
import tempfile
import tomllib
from typing import Any

SCHEMA_VERSION = 1

LAYER_RANK: dict[str, int] = {
    "L0": 0,
    "L1": 1,
    "L2": 2,
    "L3": 3,
}

CRATE_LAYERS: dict[str, str] = {
    "unbound-engine-macros": "L0",
    "unbound-engine-core": "L0",
    "unbound-engine-assets": "L1",
    "unbound-engine-render": "L1",
    "unbound-engine-physics": "L1",
    "unbound-engine-animation": "L1",
    "unbound-engine-audio": "L1",
    "unbound-engine-input": "L1",
    "unbound-engine-ui": "L1",
    "unbound-engine-nav": "L1",
    "unbound-engine-net": "L1",
    "unbound-engine-persist": "L1",
    "unbound-engine-inspector": "L2",
    "unbound-engine": "L3",
    "unbound-engine-hub": "L3",
}

L0_ALLOWED_DEPS: dict[str, frozenset[str]] = {
    "unbound-engine-macros": frozenset(),
    "unbound-engine-core": frozenset({"unbound-engine-macros"}),
}

DEP_SECTIONS: tuple[str, ...] = (
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
)

FACADE_CRATE = "unbound-engine"
INSPECTOR_CRATE = "unbound-engine-inspector"


@dataclasses.dataclass(frozen=True)
class DepEntry:
    section: str
    dep_key: str
    package_name: str
    spec: Any


@dataclasses.dataclass(frozen=True)
class Violation:
    rule: str
    crate: str
    layer: str
    section: str
    dependency: str
    dependency_layer: str
    message: str

    def sort_key(self) -> tuple[str, str, str, str, str, str]:
        return (
            self.crate,
            self.rule,
            self.section,
            self.dependency,
            self.layer,
            self.message,
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "rule": self.rule,
            "crate": self.crate,
            "layer": self.layer,
            "section": self.section,
            "dependency": self.dependency,
            "dependency_layer": self.dependency_layer,
            "message": self.message,
        }


def collect_dependencies(manifest_data: dict[str, Any]) -> list[DepEntry]:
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


def is_runtime_section(section: str) -> bool:
    return section == "dependencies" or section.endswith(".dependencies")


def is_optional_dependency(spec: Any) -> bool:
    return isinstance(spec, dict) and spec.get("optional") is True


def check_edge_violation(
    src_crate: str,
    src_layer: str,
    dep_crate: str,
    dep_layer: str,
) -> tuple[str, str] | None:
    if src_layer not in LAYER_RANK or dep_layer not in LAYER_RANK:
        return None
    src_rank = LAYER_RANK[src_layer]
    dep_rank = LAYER_RANK[dep_layer]
    if dep_rank > src_rank:
        return (
            "reverse_layer_dependency",
            f"Reverse layer dependency forbidden: '{src_crate}' ({src_layer}) "
            f"cannot depend on '{dep_crate}' ({dep_layer})",
        )
    if src_layer == "L1" and dep_layer == "L1":
        return (
            "l1_cross_dependency",
            f"Peer L1 subsystem dependency forbidden: '{src_crate}' (L1) "
            f"cannot depend on '{dep_crate}' (L1)",
        )
    if src_layer == "L2" and dep_layer == "L2":
        return (
            "l2_cross_dependency",
            f"Peer L2 dependency forbidden: '{src_crate}' (L2) "
            f"cannot depend on '{dep_crate}' (L2)",
        )
    if src_layer == "L0" and dep_layer == "L0":
        allowed = L0_ALLOWED_DEPS.get(src_crate, frozenset())
        if dep_crate not in allowed:
            return (
                "l0_internal_dependency",
                f"Disallowed L0 dependency: '{src_crate}' (L0) "
                f"cannot depend on '{dep_crate}' (L0)",
            )
    return None


def detect_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    state: dict[str, int] = {}
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, set())):
            nxt_state = state.get(nxt, 0)
            if nxt_state == 0:
                dfs(nxt)
            elif nxt_state == 1:
                idx = stack.index(nxt)
                raw_cycle = stack[idx:] + [nxt]
                canon = tuple(raw_cycle)
                if canon not in seen_cycles:
                    seen_cycles.add(canon)
                    cycles.append(raw_cycle)
        stack.pop()
        state[node] = 2

    for node in sorted(graph.keys()):
        if state.get(node, 0) == 0:
            dfs(node)
    return cycles


def check_facade_zero_debug(
    facade_data: dict[str, Any] | None,
    facade_entries: list[DepEntry],
) -> list[Violation]:
    violations: list[Violation] = []
    if facade_data is None:
        violations.append(
            Violation(
                rule="facade_manifest_missing",
                crate=FACADE_CRATE,
                layer="L3",
                section="package",
                dependency=FACADE_CRATE,
                dependency_layer="L3",
                message="Facade manifest crates/unbound-engine/Cargo.toml is missing.",
            )
        )
        return violations

    features = facade_data.get("features")
    if not isinstance(features, dict) or "default" not in features:
        violations.append(
            Violation(
                rule="facade_default_features_missing",
                crate=FACADE_CRATE,
                layer="L3",
                section="features",
                dependency="default",
                dependency_layer="FEATURE",
                message="crates/unbound-engine/Cargo.toml must explicitly declare `default = []`.",
            )
        )
    else:
        default_val = features.get("default")
        if not isinstance(default_val, list) or len(default_val) != 0:
            violations.append(
                Violation(
                    rule="facade_default_features_non_empty",
                    crate=FACADE_CRATE,
                    layer="L3",
                    section="features.default",
                    dependency="default",
                    dependency_layer="FEATURE",
                    message=(
                        "crates/unbound-engine/Cargo.toml must keep `default = []` "
                        f"to guarantee zero debug/editor leftovers, found: {default_val!r}."
                    ),
                )
            )

    for entry in facade_entries:
        if is_runtime_section(entry.section) and entry.package_name == INSPECTOR_CRATE:
            if not is_optional_dependency(entry.spec):
                violations.append(
                    Violation(
                        rule="facade_inspector_not_optional",
                        crate=FACADE_CRATE,
                        layer="L3",
                        section=entry.section,
                        dependency=INSPECTOR_CRATE,
                        dependency_layer="L2",
                        message=(
                            f"'{FACADE_CRATE}' runtime dependency '{INSPECTOR_CRATE}' in "
                            f"[{entry.section}] must set `optional = true`."
                        ),
                    )
                )

    return violations


def check_layer_boundaries(
    repo_root: pathlib.Path,
    crate_layers: dict[str, str] | None = None,
) -> dict[str, Any]:
    layer_map = dict(CRATE_LAYERS if crate_layers is None else crate_layers)
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        raise FileNotFoundError(f"crates directory not found: {crates_dir}")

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

    violations: list[Violation] = []
    dep_graph: dict[str, set[str]] = {name: set() for name in workspace_crates}
    facade_data: dict[str, Any] | None = None
    facade_entries: list[DepEntry] = []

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
                        f"Crate '{pkg_name}' is not assigned to L0/L1/L2/L3 in "
                        "the 4-layer architecture topology."
                    ),
                )
            )
            src_layer = "UNKNOWN"

        entries = collect_dependencies(data)
        if pkg_name == FACADE_CRATE:
            facade_data = data
            facade_entries = entries

        for entry in entries:
            dep_name = entry.package_name
            if dep_name not in workspace_crates or dep_name == pkg_name:
                continue
            if is_runtime_section(entry.section):
                dep_graph[pkg_name].add(dep_name)
            dep_layer = layer_map.get(dep_name, "UNKNOWN")
            edge_err = check_edge_violation(pkg_name, src_layer, dep_name, dep_layer)
            if edge_err is not None:
                rule_name, err_prefix = edge_err
                violations.append(
                    Violation(
                        rule=rule_name,
                        crate=pkg_name,
                        layer=src_layer,
                        section=entry.section,
                        dependency=dep_name,
                        dependency_layer=dep_layer,
                        message=f"{err_prefix} in [{entry.section}].",
                    )
                )

    for cycle in detect_cycles(dep_graph):
        chain = " -> ".join(cycle)
        head = cycle[0]
        violations.append(
            Violation(
                rule="dependency_cycle",
                crate=head,
                layer=layer_map.get(head, "UNKNOWN"),
                section="dependencies",
                dependency=cycle[1],
                dependency_layer=layer_map.get(cycle[1], "UNKNOWN"),
                message=f"Cyclic workspace dependency detected: {chain}.",
            )
        )

    violations.extend(check_facade_zero_debug(facade_data, facade_entries))
    violations.sort(key=lambda item: item.sort_key())

    by_rule: dict[str, int] = {}
    for item in violations:
        by_rule[item.rule] = by_rule.get(item.rule, 0) + 1

    checked_crates = sorted(workspace_crates)
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "ok" if not violations else "failed",
        "checked_crates": checked_crates,
        "summary": {
            "crate_count": len(checked_crates),
            "violation_count": len(violations),
            "by_rule": dict(sorted(by_rule.items())),
        },
        "violations": [item.to_dict() for item in violations],
    }


def format_text_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"Layer boundary check: {report['status'].upper()}",
        (
            f"Checked crates: {summary['crate_count']}, "
            f"violations: {summary['violation_count']}"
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
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def _write_fixture_workspace(root: pathlib.Path, crates: dict[str, str]) -> None:
    for crate_name, content in crates.items():
        crate_dir = root / "crates" / crate_name
        crate_dir.mkdir(parents=True, exist_ok=True)
        (crate_dir / "Cargo.toml").write_text(content, encoding="utf-8")


def _base_valid_crates() -> dict[str, str]:
    return {
        "unbound-engine-macros": (
            '[package]\nname = "unbound-engine-macros"\nversion = "0.1.0"\n'
        ),
        "unbound-engine-core": (
            '[package]\nname = "unbound-engine-core"\nversion = "0.1.0"\n\n'
            "[dependencies]\nunbound-engine-macros = { workspace = true }\n"
        ),
        "unbound-engine-assets": (
            '[package]\nname = "unbound-engine-assets"\nversion = "0.1.0"\n\n'
            "[dependencies]\nunbound-engine-core = { workspace = true }\n"
        ),
        "unbound-engine-physics": (
            '[package]\nname = "unbound-engine-physics"\nversion = "0.1.0"\n\n'
            "[dependencies]\nunbound-engine-core = { workspace = true }\n"
        ),
        "unbound-engine-render": (
            '[package]\nname = "unbound-engine-render"\nversion = "0.1.0"\n\n'
            "[dependencies]\nunbound-engine-core = { workspace = true }\n"
        ),
        "unbound-engine-inspector": (
            '[package]\nname = "unbound-engine-inspector"\nversion = "0.1.0"\n\n'
            "[dependencies]\nunbound-engine-core = { workspace = true }\n"
            "unbound-engine-assets = { workspace = true }\n"
        ),
        "unbound-engine": (
            '[package]\nname = "unbound-engine"\nversion = "0.1.0"\n\n'
            "[features]\ndefault = []\n"
            'debug-overlay = ["dep:unbound-engine-inspector"]\n\n'
            "[dependencies]\nunbound-engine-core = { workspace = true }\n"
            "unbound-engine-assets = { workspace = true }\n"
            "unbound-engine-physics = { workspace = true }\n"
            "unbound-engine-render = { workspace = true }\n"
            "unbound-engine-inspector = { workspace = true, optional = true }\n\n"
            "[dev-dependencies]\nunbound-engine-inspector = { workspace = true }\n"
        ),
        "unbound-engine-hub": (
            '[package]\nname = "unbound-engine-hub"\nversion = "0.1.0"\n\n'
            "[dependencies]\nunbound-engine-core = { workspace = true }\n"
            "unbound-engine-assets = { workspace = true }\n"
        ),
    }


def run_self_test() -> int:
    cases_passed = 0

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "valid"
        _write_fixture_workspace(root, _base_valid_crates())
        report = check_layer_boundaries(root)
        assert report["status"] == "ok", f"valid workspace failed: {report}"
        cases_passed += 1

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "l1_cross"
        crates = _base_valid_crates()
        crates["unbound-engine-physics"] += (
            'ren = { package = "unbound-engine-render", workspace = true }\n'
        )
        _write_fixture_workspace(root, crates)
        report = check_layer_boundaries(root)
        rules = {v["rule"] for v in report["violations"]}
        assert report["status"] == "failed" and "l1_cross_dependency" in rules, report
        cases_passed += 1

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "reverse_layer"
        crates = _base_valid_crates()
        crates["unbound-engine-core"] += "unbound-engine-assets = { workspace = true }\n"
        crates["unbound-engine-macros"] += (
            "[dependencies]\nunbound-engine-core = { workspace = true }\n"
        )
        _write_fixture_workspace(root, crates)
        report = check_layer_boundaries(root)
        rules = {v["rule"] for v in report["violations"]}
        assert "reverse_layer_dependency" in rules, report
        assert "l0_internal_dependency" in rules, report
        assert "dependency_cycle" in rules, report
        cases_passed += 1

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "non_empty_default"
        crates = _base_valid_crates()
        crates["unbound-engine"] = crates["unbound-engine"].replace(
            "default = []", 'default = ["debug-overlay"]'
        )
        _write_fixture_workspace(root, crates)
        report = check_layer_boundaries(root)
        rules = {v["rule"] for v in report["violations"]}
        assert "facade_default_features_non_empty" in rules, report
        cases_passed += 1

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "non_optional_inspector"
        crates = _base_valid_crates()
        crates["unbound-engine"] = crates["unbound-engine"].replace(
            "unbound-engine-inspector = { workspace = true, optional = true }",
            "unbound-engine-inspector = { workspace = true }",
        )
        _write_fixture_workspace(root, crates)
        report = check_layer_boundaries(root)
        rules = {v["rule"] for v in report["violations"]}
        assert "facade_inspector_not_optional" in rules, report
        cases_passed += 1

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "unclassified"
        crates = _base_valid_crates()
        crates["unbound-engine-mystery"] = (
            '[package]\nname = "unbound-engine-mystery"\nversion = "0.1.0"\n'
        )
        _write_fixture_workspace(root, crates)
        report = check_layer_boundaries(root)
        rules = {v["rule"] for v in report["violations"]}
        assert "unclassified_crate" in rules, report
        cases_passed += 1

    print(f"Layer boundary checker self-test: OK ({cases_passed} cases passed)")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify unbound-engine 4-layer unidirectional crate boundaries, "
            "zero L1 peer dependencies, and crates/unbound-engine default = []."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Repository root directory containing crates/.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit deterministic JSON report.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in unit self-tests against synthetic workspaces.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        try:
            return run_self_test()
        except AssertionError as exc:
            print(f"Self-test FAILED: {exc}", file=sys.stderr)
            return 1

    repo_root = pathlib.Path(args.repo_root).resolve()
    try:
        report = check_layer_boundaries(repo_root)
    except (FileNotFoundError, OSError, tomllib.TOMLDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    rendered = (
        format_json_report(report) if args.json_output else format_text_report(report)
    )
    sys.stdout.write(rendered)
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
