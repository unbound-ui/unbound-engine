#!/usr/bin/env python3
"""Deterministic Cargo.toml and Cargo.lock hygiene auditor for unbound-engine."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
import tomllib
from collections import defaultdict
from typing import Any

SCHEMA_VERSION = 1

# Dependency sections inspected in workspace member manifests (aligned with check_crate_boundaries.py).
DEP_SECTIONS: tuple[str, ...] = (
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
)

# Canonical major.minor extractor (aligned with check_crate_boundaries.py).
SEMVER_MAJOR_MINOR_RE = re.compile(r"^[~^=<> ]*(\d+\.\d+)(?:\.\d+)?")

# Allowed third-party transitive dependents that may pull legacy/compat glam versions in Cargo.lock.
# Any workspace crate or unwhitelisted dependency pulling a divergent glam version fails the audit.
ALLOWED_TRANSITIVE_GLAM_DEPENDENTS: dict[str, str] = {
    "dodgy_2d": "Transitive crowd avoidance dependency pulled by landmass.",
    "landmass": "Third-party navigation steering crate pinned to upstream glam 0.30.x.",
    "nalgebra": "Math compatibility features pulled by rapier3d/parry3d spanning glam 0.30..0.33.",
}

# Critical math and serialization packages that must converge to a single version in Cargo.lock.
CRITICAL_MATH_PACKAGES: tuple[str, ...] = (
    "bytemuck",
    "glamx",
    "nalgebra",
    "num-traits",
    "parry3d",
    "rapier3d",
    "simba",
)

CRITICAL_SERIALIZATION_PACKAGES: tuple[str, ...] = (
    "bincode",
    "blake3",
    "crc32fast",
    "rmp-serde",
    "ron",
    "serde",
    "serde_json",
    "toml",
)

CRITICAL_SINGLE_VERSION_PACKAGES: frozenset[str] = frozenset(
    CRITICAL_MATH_PACKAGES + CRITICAL_SERIALIZATION_PACKAGES
)


@dataclasses.dataclass(frozen=True)
class HygieneViolation:
    """Deterministic lockfile or workspace hygiene violation record."""

    rule: str
    severity: str
    subject: str
    details: str
    message: str

    def sort_key(self) -> tuple[str, str, str, str, str]:
        """Return a stable ordering key for byte-deterministic output."""
        return (self.rule, self.subject, self.severity, self.details, self.message)

    def to_dict(self) -> dict[str, str]:
        """Serialize violation into a JSON-compatible dictionary."""
        return {
            "details": self.details,
            "message": self.message,
            "rule": self.rule,
            "severity": self.severity,
            "subject": self.subject,
        }


def normalize_major_minor(version_spec: str) -> str | None:
    """Extract canonical 'major.minor' string from a Cargo version requirement or lockfile version."""
    match = SEMVER_MAJOR_MINOR_RE.match(version_spec.strip())
    if not match:
        return None
    return match.group(1)


def extract_version_string(spec: Any) -> str | None:
    """Extract raw version string from a Cargo dependency table or shorthand."""
    if isinstance(spec, str):
        return spec.strip()
    if isinstance(spec, dict) and isinstance(spec.get("version"), str):
        return spec["version"].strip()
    return None


def is_workspace_inherited(spec: Any) -> bool:
    """Return True when a dependency spec sets `workspace = true`."""
    return isinstance(spec, dict) and spec.get("workspace") is True


def parse_lockfile_dep_entry(entry: str) -> tuple[str, str | None]:
    """Parse a Cargo.lock dependency string into (package_name, optional_version)."""
    parts = entry.strip().split()
    if not parts:
        return "", None
    name = parts[0]
    version: str | None = None
    if len(parts) >= 2 and not parts[1].startswith("("):
        version = parts[1]
    return name, version


def _is_glob_pattern(pattern: str) -> bool:
    """Return True when a workspace member string contains glob metacharacters."""
    return any(ch in pattern for ch in ("*", "?", "["))


def resolve_workspace_members(
    repo_root: pathlib.Path,
    root_manifest: dict[str, Any],
) -> tuple[dict[str, pathlib.Path], set[str], list[HygieneViolation]]:
    """Resolve declared workspace members and detect missing or orphan crate directories."""
    violations: list[HygieneViolation] = []
    workspace_cfg = root_manifest.get("workspace", {})
    if not isinstance(workspace_cfg, dict):
        workspace_cfg = {}

    raw_members = workspace_cfg.get("members", [])
    raw_exclude = workspace_cfg.get("exclude", [])
    member_patterns = [m for m in raw_members if isinstance(m, str)]
    exclude_patterns = [e for e in raw_exclude if isinstance(e, str)]

    excluded_dirs: set[str] = set()
    for pattern in exclude_patterns:
        if _is_glob_pattern(pattern):
            for matched in sorted(repo_root.glob(pattern)):
                if matched.is_dir():
                    excluded_dirs.add(matched.relative_to(repo_root).as_posix())
        else:
            excluded_dirs.add(pathlib.PurePosixPath(pattern).as_posix().rstrip("/"))

    declared_dirs: set[str] = set()
    member_manifests: dict[str, pathlib.Path] = {}

    for pattern in member_patterns:
        if _is_glob_pattern(pattern):
            matched_paths = sorted(repo_root.glob(pattern))
            for candidate in matched_paths:
                manifest = candidate / "Cargo.toml"
                if not candidate.is_dir() or not manifest.is_file():
                    continue
                rel_dir = candidate.relative_to(repo_root).as_posix()
                if rel_dir in excluded_dirs:
                    continue
                declared_dirs.add(rel_dir)
                with manifest.open("rb") as fh:
                    pkg_data = tomllib.load(fh)
                pkg_name = pkg_data.get("package", {}).get("name")
                if isinstance(pkg_name, str) and pkg_name:
                    member_manifests[pkg_name] = manifest
        else:
            rel_dir = pathlib.PurePosixPath(pattern).as_posix().rstrip("/")
            if rel_dir in excluded_dirs:
                continue
            manifest = repo_root / rel_dir / "Cargo.toml"
            if not manifest.is_file():
                violations.append(
                    HygieneViolation(
                        rule="missing_workspace_member",
                        severity="error",
                        subject=rel_dir,
                        details=f"{rel_dir}/Cargo.toml",
                        message=(
                            f"Declared workspace member '{rel_dir}' is missing Cargo.toml on disk."
                        ),
                    )
                )
                continue
            declared_dirs.add(rel_dir)
            with manifest.open("rb") as fh:
                pkg_data = tomllib.load(fh)
            pkg_name = pkg_data.get("package", {}).get("name")
            if isinstance(pkg_name, str) and pkg_name:
                member_manifests[pkg_name] = manifest

    # Scan crates/*/Cargo.toml for undeclared orphan workspace members.
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for manifest in sorted(crates_dir.glob("*/Cargo.toml")):
            rel_dir = manifest.parent.relative_to(repo_root).as_posix()
            if rel_dir not in declared_dirs and rel_dir not in excluded_dirs:
                violations.append(
                    HygieneViolation(
                        rule="orphan_workspace_member",
                        severity="error",
                        subject=rel_dir,
                        details=manifest.relative_to(repo_root).as_posix(),
                        message=(
                            f"Crate directory '{rel_dir}' contains Cargo.toml but is not "
                            "declared in root [workspace].members."
                        ),
                    )
                )

    return member_manifests, declared_dirs, violations


def _collect_manifest_glam_entries(
    manifest_data: dict[str, Any],
) -> list[tuple[str, Any]]:
    """Collect all direct glam dependency declarations from a member Cargo.toml."""
    found: list[tuple[str, Any]] = []

    def inspect_table(section_name: str, table: Any) -> None:
        if not isinstance(table, dict):
            return
        for dep_key in sorted(table.keys()):
            spec = table[dep_key]
            pkg_name = dep_key
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                pkg_name = spec["package"]
            if pkg_name == "glam":
                found.append((section_name, spec))

    for section in DEP_SECTIONS:
        inspect_table(section, manifest_data.get(section))

    targets = manifest_data.get("target")
    if isinstance(targets, dict):
        for target_key in sorted(targets.keys()):
            target_cfg = targets[target_key]
            if not isinstance(target_cfg, dict):
                continue
            for section in DEP_SECTIONS:
                inspect_table(f"target.{target_key}.{section}", target_cfg.get(section))

    return found


def audit_lockfile_hygiene(
    repo_root: pathlib.Path,
    strict: bool = False,
    allowed_transitive_glam: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run deterministic Cargo.toml + Cargo.lock hygiene audit and return structured report."""
    root = repo_root.resolve()
    root_toml_path = root / "Cargo.toml"
    lockfile_path = root / "Cargo.lock"

    if not root_toml_path.is_file():
        raise FileNotFoundError(f"Root Cargo.toml not found: {root_toml_path}")
    if not lockfile_path.is_file():
        raise FileNotFoundError(f"Cargo.lock not found: {lockfile_path}")

    with root_toml_path.open("rb") as fh:
        root_manifest = tomllib.load(fh)
    with lockfile_path.open("rb") as fh:
        lockfile_data = tomllib.load(fh)

    whitelist = dict(
        ALLOWED_TRANSITIVE_GLAM_DEPENDENTS
        if allowed_transitive_glam is None
        else allowed_transitive_glam
    )

    violations: list[HygieneViolation] = []

    # 1. Resolve workspace members and check orphan/missing member directories.
    member_manifests, declared_dirs, member_violations = resolve_workspace_members(
        root, root_manifest
    )
    violations.extend(member_violations)
    workspace_member_names = sorted(member_manifests.keys())
    workspace_member_set = set(workspace_member_names)

    # 2. Validate root [workspace.dependencies].glam pin and member inheritance.
    ws_deps = root_manifest.get("workspace", {}).get("dependencies", {})
    glam_raw_spec: str | None = None
    glam_expected_mm: str | None = None
    if isinstance(ws_deps, dict) and "glam" in ws_deps:
        glam_raw_spec = extract_version_string(ws_deps["glam"])
        if glam_raw_spec is not None:
            glam_expected_mm = normalize_major_minor(glam_raw_spec)

    if glam_raw_spec is None or glam_expected_mm is None:
        violations.append(
            HygieneViolation(
                rule="glam_workspace_pin_missing",
                severity="error",
                subject="glam",
                details="Cargo.toml:[workspace.dependencies]",
                message="Root Cargo.toml must declare a valid [workspace.dependencies] glam version.",
            )
        )

    for pkg_name in workspace_member_names:
        manifest_path = member_manifests[pkg_name]
        with manifest_path.open("rb") as fh:
            manifest_data = tomllib.load(fh)
        for section, spec in _collect_manifest_glam_entries(manifest_data):
            if not is_workspace_inherited(spec):
                dep_ver = extract_version_string(spec)
                dep_mm = normalize_major_minor(dep_ver) if dep_ver else None
                rule = (
                    "glam_manifest_version_mismatch"
                    if glam_expected_mm is not None and dep_mm != glam_expected_mm
                    else "glam_not_workspace_inherited"
                )
                violations.append(
                    HygieneViolation(
                        rule=rule,
                        severity="error",
                        subject=pkg_name,
                        details=f"{section}:glam={dep_ver or '<unspecified>'}",
                        message=(
                            f"Workspace crate '{pkg_name}' must inherit glam via "
                            f"`workspace = true` in [{section}] (found '{dep_ver or '<unspecified>'}')."
                        ),
                    )
                )

    # 3. Parse Cargo.lock package graph.
    lock_packages = lockfile_data.get("package", [])
    if not isinstance(lock_packages, list):
        lock_packages = []

    versions_by_name: dict[str, list[str]] = defaultdict(list)
    local_lock_packages: set[str] = set()
    for pkg in lock_packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        versions_by_name[name].append(version)
        if "source" not in pkg:
            local_lock_packages.add(name)

    for name in versions_by_name:
        versions_by_name[name] = sorted(set(versions_by_name[name]))

    # 4. Verify workspace members match local packages in Cargo.lock.
    for member_name in workspace_member_names:
        if member_name not in local_lock_packages:
            violations.append(
                HygieneViolation(
                    rule="lockfile_missing_workspace_member",
                    severity="error",
                    subject=member_name,
                    details="Cargo.lock",
                    message=(
                        f"Declared workspace member '{member_name}' is missing from "
                        "local packages in Cargo.lock."
                    ),
                )
            )

    for local_name in sorted(local_lock_packages):
        if local_name not in workspace_member_set:
            violations.append(
                HygieneViolation(
                    rule="lockfile_orphan_local_package",
                    severity="error",
                    subject=local_name,
                    details="Cargo.lock",
                    message=(
                        f"Local package '{local_name}' exists in Cargo.lock without a "
                        "matching member in root [workspace].members."
                    ),
                )
            )

    # 5. Audit glam version convergence across workspace crates and transitive dependents.
    all_glam_versions = versions_by_name.get("glam", [])
    single_glam_version = all_glam_versions[0] if len(all_glam_versions) == 1 else None

    workspace_glam_versions: set[str] = set()
    workspace_glam_edges: list[dict[str, str]] = []
    whitelisted_edges: list[dict[str, str]] = []
    unwhitelisted_edges: list[dict[str, str]] = []

    # Determine expected primary glam lockfile version matching workspace.dependencies.glam.
    matching_primary_versions = [
        ver for ver in all_glam_versions if normalize_major_minor(ver) == glam_expected_mm
    ]
    primary_glam_version: str | None = None
    if len(matching_primary_versions) == 1:
        primary_glam_version = matching_primary_versions[0]
    elif len(matching_primary_versions) > 1:
        violations.append(
            HygieneViolation(
                rule="glam_multiple_primary_versions",
                severity="error",
                subject="glam",
                details=",".join(matching_primary_versions),
                message=(
                    f"Cargo.lock contains multiple glam versions matching workspace minor "
                    f"'{glam_expected_mm}': {matching_primary_versions}."
                ),
            )
        )

    for pkg in lock_packages:
        if not isinstance(pkg, dict):
            continue
        pkg_name = pkg.get("name")
        pkg_ver = pkg.get("version")
        deps = pkg.get("dependencies", [])
        if not isinstance(pkg_name, str) or not isinstance(pkg_ver, str) or not isinstance(deps, list):
            continue

        for raw_dep in deps:
            if not isinstance(raw_dep, str):
                continue
            dep_name, dep_ver = parse_lockfile_dep_entry(raw_dep)
            if dep_name != "glam":
                continue
            resolved_glam_ver = dep_ver or single_glam_version or "<unknown>"
            resolved_mm = normalize_major_minor(resolved_glam_ver)

            if pkg_name in workspace_member_set:
                workspace_glam_versions.add(resolved_glam_ver)
                workspace_glam_edges.append(
                    {
                        "crate": pkg_name,
                        "glam_version": resolved_glam_ver,
                    }
                )
                if glam_expected_mm is not None and resolved_mm != glam_expected_mm:
                    violations.append(
                        HygieneViolation(
                            rule="glam_workspace_version_conflict",
                            severity="error",
                            subject=pkg_name,
                            details=f"glam {resolved_glam_ver} (expected {glam_expected_mm}.x)",
                            message=(
                                f"Workspace crate '{pkg_name}' resolves to glam {resolved_glam_ver} "
                                f"in Cargo.lock, diverging from workspace pin '{glam_raw_spec}'."
                            ),
                        )
                    )
            else:
                is_primary = (
                    primary_glam_version is not None
                    and resolved_glam_ver == primary_glam_version
                ) or (
                    primary_glam_version is None
                    and glam_expected_mm is not None
                    and resolved_mm == glam_expected_mm
                )
                if not is_primary:
                    if pkg_name in whitelist:
                        whitelisted_edges.append(
                            {
                                "glam_version": resolved_glam_ver,
                                "package": pkg_name,
                                "package_version": pkg_ver,
                                "reason": whitelist[pkg_name],
                            }
                        )
                    else:
                        unwhitelisted_edges.append(
                            {
                                "glam_version": resolved_glam_ver,
                                "package": pkg_name,
                                "package_version": pkg_ver,
                            }
                        )
                        violations.append(
                            HygieneViolation(
                                rule="glam_unwhitelisted_transitive_version",
                                severity="error",
                                subject=pkg_name,
                                details=f"{pkg_name} {pkg_ver} -> glam {resolved_glam_ver}",
                                message=(
                                    f"Non-whitelisted dependency '{pkg_name} {pkg_ver}' pulls "
                                    f"divergent glam {resolved_glam_ver} (primary: "
                                    f"{primary_glam_version or glam_raw_spec})."
                                ),
                            )
                        )

    if len(workspace_glam_versions) > 1:
        violations.append(
            HygieneViolation(
                rule="glam_workspace_version_conflict",
                severity="error",
                subject="glam",
                details=",".join(sorted(workspace_glam_versions)),
                message=(
                    "Workspace crates resolve to multiple glam versions in Cargo.lock: "
                    f"{sorted(workspace_glam_versions)}."
                ),
            )
        )

    workspace_glam_edges.sort(key=lambda item: (item["crate"], item["glam_version"]))
    whitelisted_edges.sort(
        key=lambda item: (item["package"], item["package_version"], item["glam_version"])
    )
    unwhitelisted_edges.sort(
        key=lambda item: (item["package"], item["package_version"], item["glam_version"])
    )

    # 6. Audit duplicate critical math & serialization packages in Cargo.lock.
    duplicate_critical_packages: dict[str, list[str]] = {}
    for pkg_name in sorted(CRITICAL_SINGLE_VERSION_PACKAGES):
        vers = versions_by_name.get(pkg_name, [])
        if len(vers) > 1:
            duplicate_critical_packages[pkg_name] = vers
            violations.append(
                HygieneViolation(
                    rule="duplicate_critical_package",
                    severity="error",
                    subject=pkg_name,
                    details=",".join(vers),
                    message=(
                        f"Critical math/serialization package '{pkg_name}' has multiple "
                        f"versions in Cargo.lock: {vers}."
                    ),
                )
            )

    if strict and not workspace_member_names:
        violations.append(
            HygieneViolation(
                rule="empty_workspace_members",
                severity="error",
                subject="<workspace>",
                details="Cargo.toml",
                message="Strict mode requires at least one workspace member.",
            )
        )

    violations.sort(key=lambda item: item.sort_key())
    by_rule: dict[str, int] = {}
    for item in violations:
        by_rule[item.rule] = by_rule.get(item.rule, 0) + 1

    ok = len(violations) == 0
    return {
        "critical_packages": {
            "checked": sorted(CRITICAL_SINGLE_VERSION_PACKAGES),
            "duplicates": duplicate_critical_packages,
        },
        "glam": {
            "all_lockfile_versions": all_glam_versions,
            "allowed_transitive_whitelist": dict(sorted(whitelist.items())),
            "converged_version": primary_glam_version,
            "unwhitelisted_dependents": unwhitelisted_edges,
            "whitelisted_transitive_dependents": whitelisted_edges,
            "workspace_dependents": workspace_glam_edges,
            "workspace_glam_spec": glam_raw_spec,
            "workspace_glam_versions": sorted(workspace_glam_versions),
        },
        "lockfile_package_count": len(lock_packages),
        "ok": ok,
        "schema_version": SCHEMA_VERSION,
        "status": "ok" if ok else "failed",
        "strict": strict,
        "summary": {
            "by_rule": dict(sorted(by_rule.items())),
            "duplicate_critical_count": len(duplicate_critical_packages),
            "lockfile_package_count": len(lock_packages),
            "violation_count": len(violations),
            "workspace_member_count": len(workspace_member_names),
        },
        "violations": [item.to_dict() for item in violations],
        "workspace_members": {
            "declared_dirs": sorted(declared_dirs),
            "lockfile_local_packages": sorted(local_lock_packages),
            "package_names": workspace_member_names,
        },
    }


def format_json_report(report: dict[str, Any]) -> str:
    """Serialize report to canonical byte-deterministic JSON."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def format_text_report(report: dict[str, Any]) -> str:
    """Format hygiene audit report into deterministic human-readable text."""
    summary = report["summary"]
    glam = report["glam"]
    lines = [
        f"Lockfile hygiene audit: {report['status'].upper()} (strict={report['strict']})",
        (
            f"Workspace members: {summary['workspace_member_count']}, "
            f"lockfile packages: {summary['lockfile_package_count']}, "
            f"converged glam: {glam['converged_version'] or '<none>'}, "
            f"violations: {summary['violation_count']}"
        ),
    ]
    for item in report["violations"]:
        lines.append(
            f"- [{item['rule']}] {item['subject']} ({item['details']}): {item['message']}"
        )
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Audit Cargo.toml and Cargo.lock hygiene, glam convergence, and orphan members."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root directory containing Cargo.toml and Cargo.lock.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit byte-deterministic JSON report.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Enable strict workspace validation.",
    )
    parser.add_argument(
        "--output",
        help="Optional file path to write the rendered report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning 0 on pass, 1 on violations, 2 on usage/IO/TOML error."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = pathlib.Path(args.root).resolve()

    try:
        report = audit_lockfile_hygiene(repo_root, strict=args.strict)
    except (FileNotFoundError, OSError, tomllib.TOMLDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    rendered = format_json_report(report) if args.json_output else format_text_report(report)
    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
