#!/usr/bin/env python3
"""Regression and negative fixture tests for scripts/check_examples_gate.py."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_examples_gate  # noqa: E402


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "check_examples_gate.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _create_minimal_repo(
    root: pathlib.Path,
    example_names: list[str],
    *,
    include_compile_gate: bool = True,
    include_script_gate: bool = True,
    smoke_examples: list[str] | None = None,
) -> None:
    examples_dir = root / "crates" / "unbound-engine" / "examples"
    examples_dir.mkdir(parents=True, exist_ok=True)
    for name in example_names:
        (examples_dir / f"{name}.rs").write_text("fn main() {}\n", encoding="utf-8")

    wf_dir = root / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    lines = ["name: CI", "jobs:", "  gate:", "    steps:"]
    if include_script_gate:
        lines.append("      - run: python3 scripts/check_examples_gate.py --json")
    if include_compile_gate:
        lines.append("      - run: cargo check --workspace --examples")
    covered = example_names if smoke_examples is None else smoke_examples
    for name in covered:
        lines.append(
            f"      - run: cargo run -p unbound-engine --example {name} -- --headless"
        )
    (wf_dir / "ci.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")


class ExamplesGateTests(unittest.TestCase):
    """Tests for golden examples admission, zero-binary-asset, and CI smoke checks."""

    def test_live_repo_passes_and_is_deterministic(self) -> None:
        run_1 = _run_cli(["--repo-root", str(REPO_ROOT), "--json"])
        run_2 = _run_cli(["--repo-root", str(REPO_ROOT), "--json"])
        self.assertEqual(run_1.returncode, 0, msg=run_1.stdout + run_1.stderr)
        self.assertEqual(run_1.stdout, run_2.stdout)
        payload = json.loads(run_1.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["violation_count"], 0)
        names = [item["name"] for item in payload["discovered_examples"]]
        self.assertIn("diorama_slice", names)
        self.assertIn("swarm_slice", names)
        self.assertIn("minimal_pbr_scene", names)
        self.assertIn("stylized_render_strategy", names)
        self.assertLessEqual(payload["discovered_count"], check_examples_gate.MAX_GOLDEN_EXAMPLES)

    def test_rejects_more_than_max_golden_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            names = [f"golden_{idx}" for idx in range(check_examples_gate.MAX_GOLDEN_EXAMPLES + 1)]
            _create_minimal_repo(root, names)
            report = check_examples_gate.check_examples_gate(root)
            self.assertFalse(report["ok"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertIn("golden_examples_max_count", rules)

    def test_accepts_exact_max_golden_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            names = [f"golden_{idx}" for idx in range(check_examples_gate.MAX_GOLDEN_EXAMPLES)]
            _create_minimal_repo(root, names)
            report = check_examples_gate.check_examples_gate(root)
            self.assertTrue(report["ok"], msg=report)

    def test_rejects_binary_art_assets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo(root, ["minimal_pbr"])
            asset = root / "assets" / "hero.glb"
            asset.parent.mkdir(parents=True, exist_ok=True)
            asset.write_bytes(b"glTF")
            tex = root / "crates" / "unbound-engine" / "examples" / "albedo.png"
            tex.write_bytes(b"\x89PNG")
            report = check_examples_gate.check_examples_gate(root)
            self.assertFalse(report["ok"])
            violated = {(v["rule"], v["path"]) for v in report["violations"]}
            self.assertIn(("forbidden_binary_art_asset", "assets/hero.glb"), violated)
            self.assertIn(
                ("forbidden_binary_art_asset", "crates/unbound-engine/examples/albedo.png"),
                violated,
            )

    def test_rejects_oversized_example_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo(root, ["heavy_example"])
            heavy = root / "crates" / "unbound-engine" / "examples" / "heavy_example.rs"
            heavy.write_text("a" * (check_examples_gate.MAX_EXAMPLE_FILE_BYTES + 1), encoding="utf-8")
            report = check_examples_gate.check_examples_gate(root)
            self.assertFalse(report["ok"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertIn("oversized_example_file", rules)

    def test_rejects_missing_ci_smoke_and_compile_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo(
                root,
                ["minimal_pbr", "stylized_toon"],
                include_compile_gate=False,
                include_script_gate=False,
                smoke_examples=["minimal_pbr"],
            )
            report = check_examples_gate.check_examples_gate(root)
            self.assertFalse(report["ok"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertIn("ci_missing_examples_compile_gate", rules)
            self.assertIn("ci_missing_examples_gate_script", rules)
            self.assertIn("example_missing_ci_smoke", rules)

    def test_rejects_example_outside_facade_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo(root, ["minimal_pbr"])
            stray = root / "examples" / "stray.rs"
            stray.parent.mkdir(parents=True, exist_ok=True)
            stray.write_text("fn main() {}\n", encoding="utf-8")
            report = check_examples_gate.check_examples_gate(root)
            self.assertFalse(report["ok"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertIn("example_outside_facade_crate", rules)

    def test_ignores_commented_out_ci_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo(root, ["minimal_pbr"])
            ci_path = root / ".github" / "workflows" / "ci.yml"
            commented = "\n".join(
                f"# {line}" if ("cargo " in line or "check_examples_gate.py" in line) else line
                for line in ci_path.read_text(encoding="utf-8").splitlines()
            )
            ci_path.write_text(commented + "\n", encoding="utf-8")
            report = check_examples_gate.check_examples_gate(root)
            self.assertFalse(report["ok"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertIn("ci_missing_examples_compile_gate", rules)
            self.assertIn("ci_missing_examples_gate_script", rules)
            self.assertIn("example_missing_ci_smoke", rules)

    def test_rejects_missing_ci_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "crates" / "unbound-engine" / "examples"
            ex_dir.mkdir(parents=True, exist_ok=True)
            (ex_dir / "minimal_pbr.rs").write_text("fn main() {}\n", encoding="utf-8")
            report = check_examples_gate.check_examples_gate(root)
            self.assertFalse(report["ok"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertIn("ci_workflow_missing", rules)

    def test_accepts_exact_max_example_file_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_minimal_repo(root, ["boundary_example"])
            target = root / "crates" / "unbound-engine" / "examples" / "boundary_example.rs"
            target.write_text("a" * check_examples_gate.MAX_EXAMPLE_FILE_BYTES, encoding="utf-8")
            report = check_examples_gate.check_examples_gate(root)
            self.assertTrue(report["ok"], msg=report)

    def test_cli_returns_exit_code_2_for_missing_repo_root(self) -> None:
        proc = _run_cli(["--repo-root", "/nonexistent/unbound-engine-path-for-test"])
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
