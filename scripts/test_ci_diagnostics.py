#!/usr/bin/env python3
"""Unit tests for Wave-5 CI diagnostic scripts."""

from __future__ import annotations

import contextlib
import io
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

import bench_diff  # noqa: E402
import check_crate_boundaries  # noqa: E402


def _write_file(path: pathlib.Path, content: str) -> None:
    """Create parent directories and write UTF-8 text."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_minimal_workspace(root: pathlib.Path, extra_deps: dict[str, str] | None = None) -> None:
    """Create a clean temporary workspace matching unbound-engine layer topology."""
    deps_map = extra_deps or {}
    _write_file(
        root / "Cargo.toml",
        (
            "[workspace]\n"
            'members = ["crates/*"]\n'
            "\n"
            "[workspace.dependencies]\n"
            'glam = { version = "0.33", features = ["bytemuck", "serde"] }\n'
            'unbound-engine-macros = { path = "crates/unbound-engine-macros" }\n'
            'unbound-engine-core = { path = "crates/unbound-engine-core" }\n'
            'unbound-engine-physics = { path = "crates/unbound-engine-physics" }\n'
            'unbound-engine-render = { path = "crates/unbound-engine-render" }\n'
            'unbound-engine-inspector = { path = "crates/unbound-engine-inspector" }\n'
        ),
    )

    crates = {
        "unbound-engine-macros": "",
        "unbound-engine-core": (
            "unbound-engine-macros = { workspace = true }\n"
            "glam = { workspace = true }\n"
        ),
        "unbound-engine-physics": (
            "unbound-engine-core = { workspace = true }\n"
            "glam = { workspace = true }\n"
        ),
        "unbound-engine-render": "unbound-engine-core = { workspace = true }\n",
        "unbound-engine-inspector": (
            "unbound-engine-core = { workspace = true }\n"
            "unbound-engine-render = { workspace = true }\n"
        ),
        "unbound-engine": (
            "unbound-engine-core = { workspace = true }\n"
            "unbound-engine-physics = { workspace = true }\n"
            "unbound-engine-render = { workspace = true }\n"
            "unbound-engine-inspector = { workspace = true, optional = true }\n"
        ),
    }

    for crate_name, base_deps in crates.items():
        extra = deps_map.get(crate_name, "")
        manifest = (
            "[package]\n"
            f'name = "{crate_name}"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[dependencies]\n"
            f"{base_deps}"
            f"{extra}"
        )
        _write_file(root / "crates" / crate_name / "Cargo.toml", manifest)


class TestCheckCrateBoundaries(unittest.TestCase):
    """Tests for scripts/check_crate_boundaries.py."""

    def test_real_repository_passes_and_is_deterministic(self) -> None:
        # 校验当前真实仓库全部边界规则通过且两次 JSON 输出字节级一致
        cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "check_crate_boundaries.py"),
            "--repo-root",
            str(REPO_ROOT),
            "--json",
        ]
        run_a = subprocess.run(cmd, capture_output=True, text=True, check=False)
        run_b = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(run_a.returncode, 0, msg=run_a.stdout + run_a.stderr)
        self.assertEqual(run_a.stdout, run_b.stdout)

        payload = json.loads(run_a.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["summary"]["violation_count"], 0)
        self.assertGreaterEqual(payload["summary"]["crate_count"], 14)
        self.assertEqual(payload["glam_workspace_version"], "0.33")

    def test_l1_cross_dependency_is_rejected(self) -> None:
        # 校验 L1 平级子系统相互依赖会触发非零退出码
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_workspace(
                root,
                extra_deps={
                    "unbound-engine-physics": "unbound-engine-render = { workspace = true }\n"
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("l1_cross_dependency", rules)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = check_crate_boundaries.main(["--repo-root", str(root), "--json"])
            self.assertEqual(rc, 1)

    def test_reverse_layer_dependencies_are_rejected(self) -> None:
        # 校验 L0->L1、L1->L2、L2->L3 逆向依赖全部被拦截
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_workspace(
                root,
                extra_deps={
                    "unbound-engine-core": "unbound-engine-physics = { workspace = true }\n",
                    "unbound-engine-render": "unbound-engine-inspector = { workspace = true }\n",
                    "unbound-engine-inspector": 'unbound-engine = { path = "../unbound-engine" }\n',
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            reverse = [
                (item["crate"], item["dependency"])
                for item in report["violations"]
                if item["rule"] == "reverse_layer_dependency"
            ]
            self.assertEqual(
                reverse,
                [
                    ("unbound-engine-core", "unbound-engine-physics"),
                    ("unbound-engine-inspector", "unbound-engine"),
                    ("unbound-engine-render", "unbound-engine-inspector"),
                ],
            )

    def test_gameplay_dependency_is_rejected(self) -> None:
        # 校验引擎库 crate 零玩法依赖守卫
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_workspace(
                root,
                extra_deps={
                    "unbound-engine-render": (
                        'survivor_game = { package = "unbound-engine-demo-vampire-survivor", '
                        'version = "0.1" }\n'
                    )
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("gameplay_dependency", rules)

    def test_glam_version_constraints_are_enforced(self) -> None:
        # 校验 glam 硬编码版本分裂与别名绕过均被拦截
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_workspace(
                root,
                extra_deps={
                    "unbound-engine-render": (
                        'glam_alias = { package = "glam", version = "0.32" }\n'
                    ),
                    "unbound-engine-inspector": 'glam = "0.33"\n',
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            by_crate = {item["crate"]: item["rule"] for item in report["violations"]}
            self.assertEqual(by_crate["unbound-engine-render"], "glam_version_mismatch")
            self.assertEqual(
                by_crate["unbound-engine-inspector"], "glam_not_workspace_inherited"
            )

    def test_unclassified_crate_is_reported(self) -> None:
        # 校验新增未分层 crate 会被静态扫描捕获
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_workspace(root)
            _write_file(
                root / "crates" / "unbound-engine-mystery" / "Cargo.toml",
                '[package]\nname = "unbound-engine-mystery"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("unclassified_crate", rules)


class TestBenchDiff(unittest.TestCase):
    """Tests for scripts/bench_diff.py."""

    def test_pass_warn_and_fail_thresholds(self) -> None:
        # 校验 P50/P95/P99 的通过、告警与失败阈值判定逻辑
        base = bench_diff.parse_benchmark_payload(
            {
                "benchmarks": {
                    "physics_step": {"p50_us": 100, "p95_us": 200, "p99_us": 300},
                    "nav_query": {"p50_us": 100, "p95_us": 200, "p99_us": 300},
                    "render_extract": {"p50_us": 100, "p95_us": 200, "p99_us": 300},
                }
            }
        )
        cand = bench_diff.parse_benchmark_payload(
            {
                "benchmarks": {
                    "physics_step": {"p50_us": 95, "p95_us": 210, "p99_us": 310},
                    "nav_query": {"p50_us": 105, "p95_us": 260, "p99_us": 330},
                    "render_extract": {"p50_us": 100, "p95_us": 220, "p99_us": 480},
                }
            }
        )
        report = bench_diff.compare_benchmarks(base, cand, warn_pct=25.0, fail_pct=50.0)
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["summary"]["pass_count"], 1)
        self.assertEqual(report["summary"]["warn_count"], 1)
        self.assertEqual(report["summary"]["fail_count"], 1)

        by_name = {row["name"]: row for row in report["benchmarks"]}
        self.assertEqual(by_name["physics_step"]["status"], "pass")
        self.assertEqual(by_name["nav_query"]["status"], "warn")
        self.assertEqual(by_name["render_extract"]["status"], "fail")

    def test_hard_max_and_zero_baseline_regression(self) -> None:
        # 校验 hard_max_p95_us 绝对硬上限与零基线退化
        base = bench_diff.parse_benchmark_payload(
            {
                "metrics": [
                    {
                        "metric_name": "swarm_1024",
                        "p50_us": 1000,
                        "p95_us": 4000,
                        "p99_us": 5000,
                        "hard_max_p95_us": 4500,
                    },
                    {"metric_name": "zero_path", "p50_us": 0, "p95_us": 0, "p99_us": 0},
                ]
            }
        )
        cand = bench_diff.parse_benchmark_payload(
            {
                "metrics": [
                    {"metric_name": "swarm_1024", "p50_us": 1050, "p95_us": 4600, "p99_us": 5100},
                    {"metric_name": "zero_path", "p50_us": 0, "p95_us": 5, "p99_us": 5},
                ]
            }
        )
        report = bench_diff.compare_benchmarks(base, cand)
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["summary"]["fail_count"], 2)
        by_name = {row["name"]: row for row in report["benchmarks"]}
        self.assertTrue(
            any("hard_max_p95_us" in reason for reason in by_name["swarm_1024"]["reasons"])
        )
        self.assertIsNone(by_name["zero_path"]["metrics"]["p95"]["delta_pct"])

    def test_deterministic_markdown_and_json_cli_output(self) -> None:
        # 校验输入键顺序打乱时 Markdown 与 JSON 报告输出完全确定
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            base_a = tmp_dir / "base_a.json"
            base_b = tmp_dir / "base_b.json"
            cand_a = tmp_dir / "cand_a.json"
            cand_b = tmp_dir / "cand_b.json"

            _write_file(
                base_a,
                json.dumps(
                    {
                        "b_bench": {"p50": 50, "p95": 100, "p99": 120},
                        "a_bench": {"p50": 40, "p95": 80, "p99": 90},
                    }
                ),
            )
            _write_file(
                base_b,
                json.dumps(
                    {
                        "a_bench": {"p99": 90, "p50": 40, "p95": 80},
                        "b_bench": {"p95": 100, "p99": 120, "p50": 50},
                    }
                ),
            )
            _write_file(
                cand_a,
                json.dumps(
                    {
                        "b_bench": {"p50": 55, "p95": 130, "p99": 140},
                        "a_bench": {"p50": 40, "p95": 82, "p99": 92},
                        "c_added": {"p50": 10, "p95": 20, "p99": 30},
                    }
                ),
            )
            _write_file(
                cand_b,
                json.dumps(
                    {
                        "c_added": {"p99": 30, "p50": 10, "p95": 20},
                        "a_bench": {"p95": 82, "p50": 40, "p99": 92},
                        "b_bench": {"p99": 140, "p50": 55, "p95": 130},
                    }
                ),
            )

            script = str(SCRIPTS_DIR / "bench_diff.py")
            md_1 = subprocess.run(
                [sys.executable, script, str(base_a), str(cand_a), "--format", "markdown"],
                capture_output=True,
                text=True,
                check=False,
            )
            md_2 = subprocess.run(
                [sys.executable, script, str(base_b), str(cand_b), "--format", "markdown"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(md_1.returncode, 0, msg=md_1.stderr)
            self.assertEqual(md_1.stdout, md_2.stdout)
            self.assertIn("| `a_bench` | PASS |", md_1.stdout)
            self.assertIn("| `b_bench` | WARN |", md_1.stdout)
            self.assertIn("## Added Benchmarks", md_1.stdout)

            # 验证 --fail-on-warn 在告警状态下返回退出码 1
            warn_fail = subprocess.run(
                [sys.executable, script, str(base_a), str(cand_a), "--json", "--fail-on-warn"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(warn_fail.returncode, 1)
            parsed = json.loads(warn_fail.stdout)
            self.assertEqual(parsed["status"], "warn")
            self.assertEqual(parsed["added"], ["c_added"])

    def test_fail_on_missing_benchmark(self) -> None:
        # 校验开启 --fail-on-missing 时缺失基准项触发失败
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            base_path = tmp_dir / "base.json"
            cand_path = tmp_dir / "cand.json"
            _write_file(
                base_path,
                json.dumps(
                    {
                        "benchmarks": {
                            "keep": {"p50_us": 10, "p95_us": 20, "p99_us": 30},
                            "drop": {"p50_us": 10, "p95_us": 20, "p99_us": 30},
                        }
                    }
                ),
            )
            _write_file(
                cand_path,
                json.dumps(
                    {
                        "benchmarks": {
                            "keep": {"p50_us": 10, "p95_us": 20, "p99_us": 30},
                        }
                    }
                ),
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc_default = bench_diff.main([str(base_path), str(cand_path), "--json"])
                rc_strict = bench_diff.main(
                    [str(base_path), str(cand_path), "--json", "--fail-on-missing"]
                )
            self.assertEqual(rc_default, 0)
            self.assertEqual(rc_strict, 1)


if __name__ == "__main__":
    unittest.main()
