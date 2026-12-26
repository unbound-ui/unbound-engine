#!/usr/bin/env python3
"""Static Cargo.toml and Rust source boundary checker for unbound-engine crates."""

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

# Engine 4-layer acyclic crate topology (derived from Cargo.toml and docs/architecture-spec.md).
LAYER_RANK: dict[str, int] = {
    "L0": 0,
    "L1": 1,
    "L2": 2,
    "L3": 3,
}

CRATE_LAYERS: dict[str, str] = {
    # L0 foundation layer
    "unbound-engine-macros": "L0",
    "unbound-engine-core": "L0",
    # L1 peer independent subsystem layer (peer L1 cross-dependencies forbidden)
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
    # L2 debug and editor layer (feature-gated)
    "unbound-engine-inspector": "L2",
    # L3 facade and standalone tooling
    "unbound-engine": "L3",
    "unbound-engine-hub": "L3",
}

# Explicit directed edges allowed inside L0 (prevents macros -> core cycles).
L0_ALLOWED_DEPS: dict[str, frozenset[str]] = {
    "unbound-engine-macros": frozenset(),
    "unbound-engine-core": frozenset({"unbound-engine-macros"}),
}

# Dependency sections inspected in Cargo.toml (top-level and target-specific).
DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")

# Gameplay and example crate naming patterns forbidden in engine library crates.
GAMEPLAY_NAME_RE = re.compile(
    r"(?:^|[-_])(demo|survivor|diorama|gameplay|vampire|example|examples)(?:$|[-_])",
    re.IGNORECASE,
)

# Parse semver major.minor prefix (e.g. "^0.33.12" -> "0.33").
SEMVER_MAJOR_MINOR_RE = re.compile(r"^[~^=<> ]*(\d+\.\d+)(?:\.\d+)?")

# Core shared crates that must inherit `workspace = true` whenever pinned in root [workspace.dependencies].
CORE_WORKSPACE_SHARED_CRATES: frozenset[str] = frozenset(
    {
        "blake3",
        "bytemuck",
        "crc32fast",
        "directories",
        "gilrs",
        "glam",
        "gltf",
        "hecs",
        "kira",
        "landmass",
        "rapier3d",
        "rerecast",
        "rmp-serde",
        "ron",
        "tempfile",
        "unbound-3d-core",
        "unbound-3d-host",
        "unbound-3d-render",
        "unbound-3d-ui",
        "unbound-app",
        "unbound-gpu",
        "unbound-i18n",
        "unbound-text",
        "unbound-ui",
        "unbound-widgets",
    }
)

# Platform hardware crates that must be strictly feature-gated (optional = true) in library crates.
HARDWARE_GATED_CRATES: frozenset[str] = frozenset(
    {
        "alsa",
        "alsa-sys",
        "coreaudio-rs",
        "coreaudio-sys",
        "cpal",
        "gilrs",
        "hidapi",
        "kira",
        "libudev",
        "libudev-sys",
        "udev",
        "wayland-client",
        "wayland-sys",
        "winapi",
        "windows-sys",
        "x11",
        "x11-dl",
    }
)

# Crates allowed to declare optional `gilrs` or `kira` dependencies.
GILRS_OWNER_CRATE = "unbound-engine-input"
KIRA_OWNER_CRATE = "unbound-engine-audio"

# Source-level Rust patterns.
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
CFG_FEATURE_GAMEPAD_RE = re.compile(
    r'#\s*\[\s*cfg\s*\([^]]*feature\s*=\s*"gamepad"[^]]*\)\s*\]'
)
USE_CRATE_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?use\s+(?:::\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:::|;|\bas\b)"
)
EXTERN_CRATE_RE = re.compile(
    r"\bextern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
PATH_PREFIX_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*::")
SOURCE_GAMEPLAY_IDENT_RE = re.compile(
    r"(?:^|_)(demo|survivor|diorama|gameplay|vampire)(?:$|_)",
    re.IGNORECASE,
)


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


def is_optional_dependency(spec: Any) -> bool:
    """Return True when dependency spec explicitly sets `optional = true`."""
    return isinstance(spec, dict) and spec.get("optional") is True


def extract_features_list(spec: Any) -> list[str]:
    """Return declared feature names on a dependency spec."""
    if not isinstance(spec, dict):
        return []
    raw = spec.get("features")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str)]


def is_gameplay_package(name: str) -> bool:
    """Return True when a crate name matches gameplay/demo/example coupling patterns."""
    return bool(GAMEPLAY_NAME_RE.search(name))


def is_example_path(spec: Any) -> bool:
    """Return True when a dependency path points into an examples directory."""
    if not isinstance(spec, dict):
        return False
    raw_path = spec.get("path")
    if not isinstance(raw_path, str):
        return False
    parts = [part.lower() for part in pathlib.PurePosixPath(raw_path.replace("\\", "/")).parts]
    return "examples" in parts


def expand_default_features(features_table: Any) -> set[str]:
    """Compute transitive closure of tokens activated by `[features].default`."""
    if not isinstance(features_table, dict):
        return set()
    raw_default = features_table.get("default")
    if not isinstance(raw_default, list):
        return set()

    visited: set[str] = set()
    queue: list[str] = [item for item in raw_default if isinstance(item, str)]
    while queue:
        token = queue.pop(0)
        if token in visited:
            continue
        visited.add(token)
        nested = features_table.get(token)
        if isinstance(nested, list):
            for child in nested:
                if isinstance(child, str) and child not in visited:
                    queue.append(child)
    return visited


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


def load_root_workspace_dependencies(repo_root: pathlib.Path) -> dict[str, Any]:
    """Load `[workspace.dependencies]` table from root Cargo.toml."""
    root_manifest = repo_root / "Cargo.toml"
    if not root_manifest.is_file():
        return {}
    with root_manifest.open("rb") as fh:
        data = tomllib.load(fh)
    ws_deps = data.get("workspace", {}).get("dependencies", {})
    return ws_deps if isinstance(ws_deps, dict) else {}


def load_root_glam_version(repo_root: pathlib.Path) -> tuple[str | None, str | None]:
    """Read `workspace.dependencies.glam` version from root Cargo.toml."""
    ws_deps = load_root_workspace_dependencies(repo_root)
    if "glam" not in ws_deps:
        return None, None
    raw_version = extract_version_string(ws_deps["glam"])
    if raw_version is None:
        return None, None
    return raw_version, normalize_major_minor(raw_version)


def _match_raw_string_prefix(source: str, index: int) -> tuple[int, int] | None:
    """Match Rust raw string opener (r"...", br#"..."#, cr#"..."#) at index."""
    n = len(source)
    i = index
    if source[i] in ("b", "c") and i + 1 < n and source[i + 1] == "r":
        i += 2
    elif source[i] == "r":
        i += 1
    else:
        return None

    hashes = 0
    while i < n and source[i] == "#":
        hashes += 1
        i += 1
    if i < n and source[i] == '"':
        return (i - index + 1), hashes
    return None


def strip_rust_comments_and_strings(source: str) -> str:
    """Replace Rust comments and string literals with spaces while preserving line numbers."""
    out: list[str] = []
    n = len(source)
    i = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Line comment: // ...
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                c = source[i]
                c2 = source[i + 1] if i + 1 < n else ""
                if c == "/" and c2 == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif c == "*" and c2 == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif c == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        # Raw string literal: r#"..."#
        raw_match = _match_raw_string_prefix(source, i)
        if raw_match is not None:
            prefix_len, hashes = raw_match
            out.append(" " * prefix_len)
            i += prefix_len
            closing = '"' + ("#" * hashes)
            while i < n:
                if source.startswith(closing, i):
                    out.append(" " * len(closing))
                    i += len(closing)
                    break
                if source[i] == "\n":
                    out.append("\n")
                else:
                    out.append(" ")
                i += 1
            continue

        # Normal or byte string literal: "..."
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            if ch != '"':
                out.append(" ")
                i += 1
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        out.append("\n" if source[i] == "\n" else " ")
                        i += 1
                    continue
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _find_attr_block_ranges(
    raw_source: str,
    stripped_source: str,
    attr_pattern: re.Pattern[str],
) -> list[tuple[int, int]]:
    """Find character ranges of items guarded by an attribute like #[cfg(test)]."""
    ranges: list[tuple[int, int]] = []
    n = len(stripped_source)
    for match in attr_pattern.finditer(raw_source):
        pos = match.end()
        # Advance past additional stacked attributes (#[...]) and whitespace.
        while pos < n:
            while pos < n and stripped_source[pos].isspace():
                pos += 1
            if pos < n and stripped_source[pos] == "#":
                bracket = stripped_source.find("]", pos)
                if bracket == -1:
                    break
                pos = bracket + 1
                continue
            break

        # Find either a brace-delimited item `{ ... }` or a semicolon-terminated item `;`.
        brace_pos = -1
        semi_pos = -1
        scan = pos
        while scan < n:
            c = stripped_source[scan]
            if c == "{":
                brace_pos = scan
                break
            if c == ";":
                semi_pos = scan
                break
            scan += 1

        if semi_pos != -1:
            ranges.append((match.start(), semi_pos + 1))
            continue

        if brace_pos != -1:
            depth = 1
            scan = brace_pos + 1
            while scan < n and depth > 0:
                if stripped_source[scan] == "{":
                    depth += 1
                elif stripped_source[scan] == "}":
                    depth -= 1
                scan += 1
            ranges.append((match.start(), scan))
    return ranges


def _offset_in_ranges(offset: int, ranges: list[tuple[int, int]]) -> bool:
    """Return True when character offset falls inside any [start, end) range."""
    for start, end in ranges:
        if start <= offset < end:
            return True
    return False


def _line_number_at(source: str, offset: int) -> int:
    """Return 1-based line number for a character offset."""
    return source.count("\n", 0, offset) + 1


def _is_layer_edge_violation(
    src_crate: str,
    src_layer: str,
    dep_crate: str,
    dep_layer: str,
) -> tuple[str, str] | None:
    """Return (rule, message_prefix) if src_crate -> dep_crate violates layer topology."""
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


def scan_crate_sources(
    repo_root: pathlib.Path,
    crate_dir: pathlib.Path,
    pkg_name: str,
    src_layer: str,
    workspace_crates: set[str],
    layer_map: dict[str, str],
) -> tuple[int, list[Violation]]:
    """Scan crates/<pkg>/src/**/*.rs for forbidden imports, gameplay coupling, and ungated hardware."""
    src_dir = crate_dir / "src"
    if not src_dir.is_dir():
        return 0, []

    ident_to_crate = {name.replace("-", "_"): name for name in workspace_crates}
    scanned_files = 0
    violations: list[Violation] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for rs_path in sorted(src_dir.rglob("*.rs")):
        if not rs_path.is_file():
            continue
        scanned_files += 1
        rel_path = rs_path.relative_to(repo_root).as_posix()
        raw_text = rs_path.read_text(encoding="utf-8")
        stripped = strip_rust_comments_and_strings(raw_text)
        test_ranges = _find_attr_block_ranges(raw_text, stripped, CFG_TEST_RE)
        gamepad_ranges = _find_attr_block_ranges(raw_text, stripped, CFG_FEATURE_GAMEPAD_RE)

        # 1. Inspect `use <ident>` and `extern crate <ident>` statements.
        for pattern in (USE_CRATE_RE, EXTERN_CRATE_RE):
            for match in pattern.finditer(stripped):
                if _offset_in_ranges(match.start(), test_ranges):
                    continue
                ident = match.group(1)
                if ident in ("crate", "self", "super", "std", "core", "alloc"):
                    continue
                line_no = _line_number_at(stripped, match.start())
                section = f"src:{rel_path}:{line_no}"

                # 1a. Gameplay / demo crate import in library source.
                if SOURCE_GAMEPLAY_IDENT_RE.search(ident):
                    dedup = ("source_gameplay_coupling", section, ident)
                    if dedup not in seen_keys:
                        seen_keys.add(dedup)
                        violations.append(
                            Violation(
                                rule="source_gameplay_coupling",
                                crate=pkg_name,
                                layer=src_layer,
                                section=section,
                                dependency=ident,
                                dependency_layer="EXTERNAL",
                                message=(
                                    f"Library crate '{pkg_name}' source '{rel_path}:{line_no}' "
                                    f"imports gameplay/demo module '{ident}'."
                                ),
                            )
                        )

                # 1b. Forbidden workspace crate import in library source.
                target_crate = ident_to_crate.get(ident)
                if target_crate is not None and target_crate != pkg_name:
                    dep_layer = layer_map.get(target_crate, "EXTERNAL")
                    edge_err = _is_layer_edge_violation(pkg_name, src_layer, target_crate, dep_layer)
                    if edge_err is not None:
                        _, err_prefix = edge_err
                        dedup = ("source_forbidden_crate_import", section, target_crate)
                        if dedup not in seen_keys:
                            seen_keys.add(dedup)
                            violations.append(
                                Violation(
                                    rule="source_forbidden_crate_import",
                                    crate=pkg_name,
                                    layer=src_layer,
                                    section=section,
                                    dependency=target_crate,
                                    dependency_layer=dep_layer,
                                    message=f"{err_prefix} (imported at {rel_path}:{line_no}).",
                                )
                            )

                # 1c. Ungated `gilrs` import in source.
                if ident == "gilrs":
                    allowed_here = pkg_name == GILRS_OWNER_CRATE and _offset_in_ranges(
                        match.start(), gamepad_ranges
                    )
                    if not allowed_here:
                        dedup = ("source_ungated_hardware_usage", section, "gilrs")
                        if dedup not in seen_keys:
                            seen_keys.add(dedup)
                            violations.append(
                                Violation(
                                    rule="source_ungated_hardware_usage",
                                    crate=pkg_name,
                                    layer=src_layer,
                                    section=section,
                                    dependency="gilrs",
                                    dependency_layer="EXTERNAL",
                                    message=(
                                        f"Ungated `gilrs` import in '{rel_path}:{line_no}'; "
                                        f"`gilrs` is only permitted inside '{GILRS_OWNER_CRATE}' "
                                        'guarded by `#[cfg(feature = "gamepad")]`.'
                                    ),
                                )
                            )

        # 2. Inspect qualified path prefixes `<ident>::` for ungated `gilrs::` or gameplay crates.
        for match in PATH_PREFIX_RE.finditer(stripped):
            if _offset_in_ranges(match.start(), test_ranges):
                continue
            ident = match.group(1)
            line_no = _line_number_at(stripped, match.start())
            section = f"src:{rel_path}:{line_no}"

            if ident == "gilrs":
                allowed_here = pkg_name == GILRS_OWNER_CRATE and _offset_in_ranges(
                    match.start(), gamepad_ranges
                )
                if not allowed_here:
                    dedup = ("source_ungated_hardware_usage", section, "gilrs")
                    if dedup not in seen_keys:
                        seen_keys.add(dedup)
                        violations.append(
                            Violation(
                                rule="source_ungated_hardware_usage",
                                crate=pkg_name,
                                layer=src_layer,
                                section=section,
                                dependency="gilrs",
                                dependency_layer="EXTERNAL",
                                message=(
                                    f"Ungated `gilrs::` usage in '{rel_path}:{line_no}'; "
                                    f"`gilrs` is only permitted inside '{GILRS_OWNER_CRATE}' "
                                    'guarded by `#[cfg(feature = "gamepad")]`.'
                                ),
                            )
                        )
            elif SOURCE_GAMEPLAY_IDENT_RE.search(ident):
                dedup = ("source_gameplay_coupling", section, ident)
                if dedup not in seen_keys:
                    seen_keys.add(dedup)
                    violations.append(
                        Violation(
                            rule="source_gameplay_coupling",
                            crate=pkg_name,
                            layer=src_layer,
                            section=section,
                            dependency=ident,
                            dependency_layer="EXTERNAL",
                            message=(
                                f"Library crate '{pkg_name}' source '{rel_path}:{line_no}' "
                                f"references gameplay/demo path '{ident}::'."
                            ),
                        )
                    )

    return scanned_files, violations


def check_workspace_boundaries(
    repo_root: pathlib.Path,
    crate_layers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Scan crates/*/Cargo.toml and crates/*/src/**/*.rs and return a deterministic report."""
    layer_map = dict(CRATE_LAYERS if crate_layers is None else crate_layers)
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        raise FileNotFoundError(f"crates directory not found: {crates_dir}")

    ws_deps = load_root_workspace_dependencies(repo_root)
    glam_raw_version, glam_expected_mm = load_root_glam_version(repo_root)
    violations: list[Violation] = []

    # Root Cargo.toml must pin glam under [workspace.dependencies].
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

    # Load all workspace crate manifests.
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

    checked_source_files = 0

    for manifest_path, pkg_name, data in manifests:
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

        # Rule A: `gilrs` / `gamepad` must never be enabled by default features.
        default_feature_closure = expand_default_features(data.get("features"))
        for token in sorted(default_feature_closure):
            if (
                token in ("gilrs", "dep:gilrs", "gamepad")
                or token.startswith("gilrs/")
                or token == f"{GILRS_OWNER_CRATE}/gamepad"
            ):
                violations.append(
                    Violation(
                        rule="gilrs_default_enabled",
                        crate=pkg_name,
                        layer=src_layer,
                        section="features.default",
                        dependency="gilrs",
                        dependency_layer="EXTERNAL",
                        message=(
                            f"Crate '{pkg_name}' enables '{token}' through [features].default; "
                            "`gilrs` gamepad hardware support must remain opt-in."
                        ),
                    )
                )

        entries = collect_dependencies(data)
        for entry in entries:
            dep_name = entry.package_name
            dep_layer = layer_map.get(dep_name, "EXTERNAL")
            is_runtime_dep = entry.section == "dependencies" or entry.section.endswith(
                ".dependencies"
            )

            # Rule 1: Engine library crates must have zero gameplay/example dependencies.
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

            if is_example_path(entry.spec):
                violations.append(
                    Violation(
                        rule="example_path_dependency",
                        crate=pkg_name,
                        layer=src_layer,
                        section=entry.section,
                        dependency=dep_name,
                        dependency_layer=dep_layer,
                        message=(
                            f"Engine crate '{pkg_name}' ({src_layer}) must not depend on "
                            f"example path for '{dep_name}' in [{entry.section}]."
                        ),
                    )
                )

            # Rule 2: Single glam version via workspace inheritance.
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
            elif dep_name in CORE_WORKSPACE_SHARED_CRATES and dep_name in ws_deps:
                # Rule 2b: Core shared workspace crates must inherit `workspace = true`.
                if not is_workspace_inherited(entry.spec):
                    violations.append(
                        Violation(
                            rule="shared_crate_not_workspace_inherited",
                            crate=pkg_name,
                            layer=src_layer,
                            section=entry.section,
                            dependency=dep_name,
                            dependency_layer="EXTERNAL",
                            message=(
                                f"Crate '{pkg_name}' must inherit core shared dependency "
                                f"'{dep_name}' via `workspace = true` in [{entry.section}]."
                            ),
                        )
                    )

            # Rule 3: Platform hardware dependency gating & scope isolation.
            if is_runtime_dep and dep_name in HARDWARE_GATED_CRATES:
                if dep_name == "gilrs" and pkg_name != GILRS_OWNER_CRATE:
                    violations.append(
                        Violation(
                            rule="hardware_dependency_scope_leak",
                            crate=pkg_name,
                            layer=src_layer,
                            section=entry.section,
                            dependency="gilrs",
                            dependency_layer="EXTERNAL",
                            message=(
                                f"Crate '{pkg_name}' must not depend directly on 'gilrs'; "
                                f"hardware gamepad access belongs exclusively in '{GILRS_OWNER_CRATE}'."
                            ),
                        )
                    )
                if not is_optional_dependency(entry.spec):
                    violations.append(
                        Violation(
                            rule="ungated_hardware_dependency",
                            crate=pkg_name,
                            layer=src_layer,
                            section=entry.section,
                            dependency=dep_name,
                            dependency_layer="EXTERNAL",
                            message=(
                                f"Hardware dependency '{dep_name}' in '{pkg_name}' [{entry.section}] "
                                "must be feature-gated with `optional = true`."
                            ),
                        )
                    )
                if dep_name == "kira" and entry.section == "dependencies":
                    kira_features = extract_features_list(entry.spec)
                    default_features = (
                        entry.spec.get("default-features")
                        if isinstance(entry.spec, dict)
                        else True
                    )
                    if "cpal" in kira_features or default_features is not False:
                        violations.append(
                            Violation(
                                rule="ungated_hardware_feature",
                                crate=pkg_name,
                                layer=src_layer,
                                section=entry.section,
                                dependency="kira",
                                dependency_layer="EXTERNAL",
                                message=(
                                    f"Top-level 'kira' in '{pkg_name}' must set "
                                    "`default-features = false` and exclude `cpal` to prevent "
                                    "headless Linux hardware dependency leaks."
                                ),
                            )
                        )

            # Rule 3b: Downstream crates must not enable `gamepad` feature on unbound-engine-input by default.
            if is_runtime_dep and dep_name == GILRS_OWNER_CRATE:
                dep_features = extract_features_list(entry.spec)
                if "gamepad" in dep_features and not is_optional_dependency(entry.spec):
                    violations.append(
                        Violation(
                            rule="gilrs_default_enabled",
                            crate=pkg_name,
                            layer=src_layer,
                            section=entry.section,
                            dependency=GILRS_OWNER_CRATE,
                            dependency_layer=dep_layer,
                            message=(
                                f"Crate '{pkg_name}' enables '{GILRS_OWNER_CRATE}' feature "
                                "`gamepad` unconditionally in [{entry.section}], leaking `gilrs`."
                            ),
                        )
                    )

            # Rule 4: Workspace internal 4-layer acyclic boundaries.
            if dep_name in workspace_crates and dep_name != pkg_name:
                edge_err = _is_layer_edge_violation(pkg_name, src_layer, dep_name, dep_layer)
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

        # Rule 5: Static source scan under crates/<pkg>/src/**/*.rs.
        file_count, src_violations = scan_crate_sources(
            repo_root=repo_root,
            crate_dir=manifest_path.parent,
            pkg_name=pkg_name,
            src_layer=src_layer,
            workspace_crates=workspace_crates,
            layer_map=layer_map,
        )
        checked_source_files += file_count
        violations.extend(src_violations)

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
            "source_file_count": checked_source_files,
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
            f"source files: {report['summary']['source_file_count']}, "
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
        description=(
            "Verify unbound-engine crate layer boundaries, hardware feature gating, "
            "workspace shared crate inheritance, and source imports."
        )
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
