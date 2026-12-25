#!/usr/bin/env python3
"""Compute affected Cargo workspace crates from git diff for incremental PR CI."""

from __future__ import annotations

import argparse
import collections
import pathlib
import subprocess
import sys
import tomllib

FULL_RUN_FILES = {
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
}

FULL_RUN_PREFIXES = (
    ".cargo/",
    ".config/nextest.toml",
    ".pengj-templates/test-partitions.toml",
)


def load_workspace_graph(repo_root: pathlib.Path) -> tuple[dict[str, str], dict[str, set[str]]]:
    """Return (dir_to_pkg, reverse_deps) for all crates under crates/*."""
    crates_dir = repo_root / "crates"
    dir_to_pkg: dict[str, str] = {}
    pkg_deps: dict[str, set[str]] = {}

    if not crates_dir.is_dir():
        return dir_to_pkg, {}

    manifests: list[tuple[pathlib.Path, dict]] = []
    for manifest_path in sorted(crates_dir.glob("*/Cargo.toml")):
        with manifest_path.open("rb") as fh:
            data = tomllib.load(fh)
        pkg_name = data.get("package", {}).get("name")
        if not pkg_name:
            continue
        rel_dir = manifest_path.parent.relative_to(repo_root).as_posix()
        dir_to_pkg[rel_dir] = pkg_name
        pkg_deps[pkg_name] = set()
        manifests.append((manifest_path, data))

    workspace_pkgs = set(pkg_deps.keys())

    def collect_dep_table(pkg_name: str, table: object) -> None:
        if not isinstance(table, dict):
            return
        for dep_key, dep_spec in table.items():
            target = dep_key
            if isinstance(dep_spec, dict) and isinstance(dep_spec.get("package"), str):
                target = dep_spec["package"]
            if target in workspace_pkgs and target != pkg_name:
                pkg_deps[pkg_name].add(target)

    for _, data in manifests:
        pkg_name = data["package"]["name"]
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            collect_dep_table(pkg_name, data.get(section))
        targets = data.get("target")
        if isinstance(targets, dict):
            for target_cfg in targets.values():
                if isinstance(target_cfg, dict):
                    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                        collect_dep_table(pkg_name, target_cfg.get(section))

    reverse_deps: dict[str, set[str]] = {pkg: set() for pkg in workspace_pkgs}
    for pkg, deps in pkg_deps.items():
        for dep in deps:
            reverse_deps[dep].add(pkg)

    return dir_to_pkg, reverse_deps


def expand_reverse_deps(seeds: set[str], reverse_deps: dict[str, set[str]]) -> list[str]:
    """Compute transitive closure of workspace crates affected by seed packages."""
    visited = set(seeds)
    queue: collections.deque[str] = collections.deque(seeds)
    while queue:
        current = queue.popleft()
        for dependent in reverse_deps.get(current, ()):
            if dependent not in visited:
                visited.add(dependent)
                queue.append(dependent)
    return sorted(visited)


def get_changed_files(repo_root: pathlib.Path, base: str, head: str) -> list[str]:
    """List changed paths between base and head via git diff."""
    cmd = ["git", "diff", "--name-only", f"{base}...{head}"]
    proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    if proc.returncode != 0:
        fallback_cmd = ["git", "diff", "--name-only", base, head]
        proc = subprocess.run(fallback_cmd, cwd=repo_root, capture_output=True, text=True, check=True)
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def classify_changes(
    changed_files: list[str],
    dir_to_pkg: dict[str, str],
    reverse_deps: dict[str, set[str]],
) -> tuple[str, list[str]]:
    """Classify diff into (mode, affected_packages) where mode is none|affected|full."""
    if not changed_files:
        return "none", []

    seed_pkgs: set[str] = set()
    for path in changed_files:
        norm = path.replace("\\", "/")
        if norm in FULL_RUN_FILES or any(norm.startswith(prefix) for prefix in FULL_RUN_PREFIXES):
            return "full", []
        parts = norm.split("/")
        if len(parts) >= 2 and parts[0] == "crates":
            crate_dir = f"crates/{parts[1]}"
            pkg = dir_to_pkg.get(crate_dir)
            if pkg:
                seed_pkgs.add(pkg)
            else:
                return "full", []

    if not seed_pkgs:
        return "none", []

    affected = expand_reverse_deps(seed_pkgs, reverse_deps)
    if len(affected) >= len(dir_to_pkg) and dir_to_pkg:
        return "full", affected
    return "affected", affected


def write_github_output(path: pathlib.Path, values: dict[str, str]) -> None:
    """Append key=value lines to GITHUB_OUTPUT."""
    with path.open("a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute affected workspace crates for PR CI.")
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument("--base", help="Base git ref or SHA")
    parser.add_argument("--head", default="HEAD", help="Head git ref or SHA")
    parser.add_argument(
        "--changed-file",
        action="append",
        dest="changed_files",
        help="Explicit changed file path (for offline testing)",
    )
    parser.add_argument("--github-output", help="Optional GITHUB_OUTPUT file path")
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    dir_to_pkg, reverse_deps = load_workspace_graph(repo_root)

    if args.changed_files is not None:
        changed_files = args.changed_files
    elif args.base:
        changed_files = get_changed_files(repo_root, args.base, args.head)
    else:
        print("Error: either --base or --changed-file must be provided.", file=sys.stderr)
        return 2

    mode, affected = classify_changes(changed_files, dir_to_pkg, reverse_deps)
    package_args = " ".join(f"-p {pkg}" for pkg in affected)
    package_names = ",".join(affected)

    print(f"changed_count={len(changed_files)}")
    print(f"mode={mode}")
    print(f"package_names={package_names}")
    print(f"package_args={package_args}")

    if args.github_output:
        write_github_output(
            pathlib.Path(args.github_output),
            {
                "changed_count": str(len(changed_files)),
                "mode": mode,
                "package_names": package_names,
                "package_args": package_args,
            },
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
