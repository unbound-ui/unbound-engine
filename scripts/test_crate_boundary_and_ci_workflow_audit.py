#!/usr/bin/env python3
"""Unit tests for crate boundary and CI workflow hygiene audit scripts."""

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

import check_ci_workflows  # noqa: E402
import check_crate_boundaries  # noqa: E402


def _write_text(path: pathlib.Path, content: str) -> None:
    """Create parent directories and write UTF-8 text."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_cli(script_name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute a script under scripts/ with the active Python interpreter."""
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _build_synthetic_workspace(
    root: pathlib.Path,
    *,
    crate_manifests: dict[str, str] | None = None,
    crate_sources: dict[str, dict[str, str]] | None = None,
) -> None:
    """Create a clean minimal Cargo workspace for crate boundary testing."""
    _write_text(
        root / "Cargo.toml",
        (
            "[workspace]\n"
            'members = ["crates/*"]\n'
            "\n"
            "[workspace.dependencies]\n"
            'glam = { version = "0.33", features = ["bytemuck", "serde"] }\n'
            'hecs = "0.11"\n'
            'blake3 = "1.8"\n'
            'gilrs = "0.11.2"\n'
            'kira = "=0.12.5"\n'
            'unbound-3d-core = { git = "https://example.com/u3d.git", rev = "abc" }\n'
            'unbound-engine-macros = { path = "crates/unbound-engine-macros" }\n'
            'unbound-engine-core = { path = "crates/unbound-engine-core" }\n'
            'unbound-engine-input = { path = "crates/unbound-engine-input" }\n'
            'unbound-engine-audio = { path = "crates/unbound-engine-audio" }\n'
            'unbound-engine-render = { path = "crates/unbound-engine-render" }\n'
            'unbound-engine-ui = { path = "crates/unbound-engine-ui" }\n'
        ),
    )

    defaults: dict[str, str] = {
        "unbound-engine-macros": (
            "[package]\n"
            'name = "unbound-engine-macros"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
        ),
        "unbound-engine-core": (
            "[package]\n"
            'name = "unbound-engine-core"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[dependencies]\n"
            "glam = { workspace = true }\n"
            "hecs = { workspace = true }\n"
            "unbound-engine-macros = { workspace = true }\n"
        ),
        "unbound-engine-input": (
            "[package]\n"
            'name = "unbound-engine-input"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[features]\n"
            "default = []\n"
            'gamepad = ["dep:gilrs"]\n'
            "\n"
            "[dependencies]\n"
            "gilrs = { workspace = true, optional = true }\n"
            "unbound-engine-core = { workspace = true }\n"
        ),
        "unbound-engine-audio": (
            "[package]\n"
            'name = "unbound-engine-audio"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[features]\n"
            'default = ["audio-output"]\n'
            'audio-output = ["dep:kira"]\n'
            "\n"
            "[dependencies]\n"
            "unbound-engine-core = { workspace = true }\n"
            'kira = { workspace = true, default-features = false, features = ["wav"], optional = true }\n'
        ),
        "unbound-engine-render": (
            "[package]\n"
            'name = "unbound-engine-render"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[dependencies]\n"
            "unbound-engine-core = { workspace = true }\n"
            "unbound-3d-core = { workspace = true }\n"
        ),
        "unbound-engine-ui": (
            "[package]\n"
            'name = "unbound-engine-ui"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[dependencies]\n"
            "unbound-engine-core = { workspace = true }\n"
        ),
    }

    if crate_manifests:
        defaults.update(crate_manifests)

    for crate_name, manifest in defaults.items():
        _write_text(root / "crates" / crate_name / "Cargo.toml", manifest)

    if crate_sources:
        for crate_name, files in crate_sources.items():
            for rel_src, content in files.items():
                _write_text(root / "crates" / crate_name / "src" / rel_src, content)


class TestCrateBoundariesExtended(unittest.TestCase):
    """Extended regression and negative tests for scripts/check_crate_boundaries.py."""

    def test_real_repo_zero_violations_and_byte_identical_json(self) -> None:
        args = ["--repo-root", str(REPO_ROOT), "--json"]
        run_1 = _run_cli("check_crate_boundaries.py", args)
        run_2 = _run_cli("check_crate_boundaries.py", args)
        self.assertEqual(run_1.returncode, 0, msg=run_1.stdout + run_1.stderr)
        self.assertEqual(run_1.stdout, run_2.stdout)

        payload = json.loads(run_1.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["summary"]["violation_count"], 0)
        self.assertGreater(payload["summary"]["source_file_count"], 50)

    def test_gilrs_default_enabled_and_downstream_leak_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_synthetic_workspace(
                root,
                crate_manifests={
                    "unbound-engine-input": (
                        "[package]\n"
                        'name = "unbound-engine-input"\n'
                        'version = "0.1.0"\n'
                        'edition = "2024"\n'
                        "\n"
                        "[features]\n"
                        'default = ["gamepad"]\n'
                        'gamepad = ["dep:gilrs"]\n'
                        "\n"
                        "[dependencies]\n"
                        "gilrs = { workspace = true, optional = true }\n"
                        "unbound-engine-core = { workspace = true }\n"
                    ),
                    "unbound-engine": (
                        "[package]\n"
                        'name = "unbound-engine"\n'
                        'version = "0.1.0"\n'
                        'edition = "2024"\n'
                        "\n"
                        "[dependencies]\n"
                        'unbound-engine-input = { workspace = true, features = ["gamepad"] }\n'
                    ),
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            gilrs_crates = {
                item["crate"]
                for item in report["violations"]
                if item["rule"] == "gilrs_default_enabled"
            }
            self.assertEqual(gilrs_crates, {"unbound-engine-input", "unbound-engine"})

    def test_ungated_hardware_dependency_and_scope_leak_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_synthetic_workspace(
                root,
                crate_manifests={
                    "unbound-engine-ui": (
                        "[package]\n"
                        'name = "unbound-engine-ui"\n'
                        'version = "0.1.0"\n'
                        'edition = "2024"\n'
                        "\n"
                        "[dependencies]\n"
                        "unbound-engine-core = { workspace = true }\n"
                        "gilrs = { workspace = true }\n"
                        'cpal = "0.15"\n'
                    ),
                    "unbound-engine-audio": (
                        "[package]\n"
                        'name = "unbound-engine-audio"\n'
                        'version = "0.1.0"\n'
                        'edition = "2024"\n'
                        "\n"
                        "[dependencies]\n"
                        "unbound-engine-core = { workspace = true }\n"
                        'kira = { workspace = true, features = ["cpal"], optional = true }\n'
                    ),
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("hardware_dependency_scope_leak", rules)
            self.assertIn("ungated_hardware_dependency", rules)
            self.assertIn("ungated_hardware_feature", rules)

    def test_core_shared_crate_must_inherit_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_synthetic_workspace(
                root,
                crate_manifests={
                    "unbound-engine-core": (
                        "[package]\n"
                        'name = "unbound-engine-core"\n'
                        'version = "0.1.0"\n'
                        'edition = "2024"\n'
                        "\n"
                        "[dependencies]\n"
                        "glam = { workspace = true }\n"
                        'hecs = "0.11"\n'
                        'blake3 = "1.8"\n'
                        "unbound-engine-macros = { workspace = true }\n"
                    ),
                    "unbound-engine-render": (
                        "[package]\n"
                        'name = "unbound-engine-render"\n'
                        'version = "0.1.0"\n'
                        'edition = "2024"\n'
                        "\n"
                        "[dependencies]\n"
                        "unbound-engine-core = { workspace = true }\n"
                        'unbound-3d-core = { git = "https://example.com/u3d.git", rev = "abc" }\n'
                    ),
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            shared_deps = {
                (item["crate"], item["dependency"])
                for item in report["violations"]
                if item["rule"] == "shared_crate_not_workspace_inherited"
            }
            self.assertEqual(
                shared_deps,
                {
                    ("unbound-engine-core", "blake3"),
                    ("unbound-engine-core", "hecs"),
                    ("unbound-engine-render", "unbound-3d-core"),
                },
            )

    def test_source_scanning_catches_violations_and_ignores_comments_and_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_synthetic_workspace(
                root,
                crate_sources={
                    "unbound-engine-input": {
                        "lib.rs": (
                            "// Mention gilrs::Gilrs and unbound_engine_render::Renderer in comments.\n"
                            'pub const NOTE: &str = "gilrs::EventType survivor_demo::run";\n'
                            "\n"
                            '#[cfg(feature = "gamepad")]\n'
                            "pub fn ok_gated() { let _ = gilrs::GilrsBuilder::new(); }\n"
                            "\n"
                            "pub fn bad_ungated() { let _ = gilrs::GilrsBuilder::new(); }\n"
                            "\n"
                            "#[cfg(test)]\n"
                            "mod tests {\n"
                            "    use unbound_engine_render::Renderer;\n"
                            "    fn t() { let _ = gilrs::GilrsBuilder::new(); }\n"
                            "}\n"
                        ),
                    },
                    "unbound-engine-ui": {
                        "lib.rs": (
                            "use unbound_engine_render::Renderer;\n"
                            "use unbound_engine_demo_vampire_survivor::Game;\n"
                            "pub fn leak() { let _ = gilrs::GilrsBuilder::new(); }\n"
                        ),
                    },
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("source_ungated_hardware_usage", rules)
            self.assertIn("source_forbidden_crate_import", rules)
            self.assertIn("source_gameplay_coupling", rules)

            # Verify gated function and #[cfg(test)] block did not trigger.
            input_lines = [
                item["section"]
                for item in report["violations"]
                if item["crate"] == "unbound-engine-input"
            ]
            self.assertEqual(input_lines, ["src:crates/unbound-engine-input/src/lib.rs:7"])

            # Verify byte-identical JSON output across two runs on failing workspace.
            args = ["--repo-root", str(root), "--json"]
            run_1 = _run_cli("check_crate_boundaries.py", args)
            run_2 = _run_cli("check_crate_boundaries.py", args)
            self.assertEqual(run_1.returncode, 1)
            self.assertEqual(run_1.stdout, run_2.stdout)

    def test_example_path_dependency_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_synthetic_workspace(
                root,
                crate_manifests={
                    "unbound-engine-ui": (
                        "[package]\n"
                        'name = "unbound-engine-ui"\n'
                        'version = "0.1.0"\n'
                        'edition = "2024"\n'
                        "\n"
                        "[dependencies]\n"
                        "unbound-engine-core = { workspace = true }\n"
                        'helper = { path = "../unbound-engine/examples/helper" }\n'
                    ),
                },
            )
            report = check_crate_boundaries.check_workspace_boundaries(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("example_path_dependency", rules)


class TestCheckCiWorkflows(unittest.TestCase):
    """Tests for scripts/check_ci_workflows.py."""

    def test_real_repo_passes_and_is_byte_deterministic(self) -> None:
        args = ["--repo-root", str(REPO_ROOT), "--json"]
        run_1 = _run_cli("check_ci_workflows.py", args)
        run_2 = _run_cli("check_ci_workflows.py", args)
        self.assertEqual(run_1.returncode, 0, msg=run_1.stdout + run_1.stderr)
        self.assertEqual(run_1.stdout, run_2.stdout)

        payload = json.loads(run_1.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["summary"]["violation_count"], 0)
        self.assertGreaterEqual(payload["summary"]["workflow_count"], 7)
        self.assertIn("scripts/affected_crates.py", payload["referenced_scripts"])

    def test_missing_triggers_wildcard_push_and_bad_cron_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / ".github" / "workflows" / "bad-triggers.yml",
                (
                    "on:\n"
                    "  push:\n"
                    "  schedule:\n"
                    "    - cron: '*/30 * * *'\n"
                    "  bogus_event:\n"
                    "\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "\n"
                    "jobs:\n"
                    "  lint:\n"
                    "    runs-on: ubuntu-24.04\n"
                    "    timeout-minutes: 5\n"
                    "    steps:\n"
                    "      - run: echo ok\n"
                ),
            )
            report = check_ci_workflows.check_ci_workflows(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("workflow_missing_name", rules)
            self.assertIn("workflow_wildcard_push_trigger", rules)
            self.assertIn("workflow_invalid_cron", rules)
            self.assertIn("workflow_unknown_trigger", rules)

    def test_permissions_hygiene_violations_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / ".github" / "workflows" / "no-perms.yml",
                (
                    "name: No Perms\n"
                    "on:\n"
                    "  workflow_dispatch:\n"
                    "jobs:\n"
                    "  check:\n"
                    "    runs-on: ubuntu-24.04\n"
                    "    timeout-minutes: 5\n"
                    "    steps:\n"
                    "      - run: echo ok\n"
                ),
            )
            _write_text(
                root / ".github" / "workflows" / "overbroad.yml",
                (
                    "name: Overbroad PR\n"
                    "on:\n"
                    "  pull_request:\n"
                    "permissions:\n"
                    "  contents: write\n"
                    "jobs:\n"
                    "  check:\n"
                    "    permissions: write-all\n"
                    "    runs-on: ubuntu-24.04\n"
                    "    timeout-minutes: 5\n"
                    "    steps:\n"
                    "      - run: echo ok\n"
                ),
            )
            report = check_ci_workflows.check_ci_workflows(root)
            self.assertEqual(report["status"], "failed")
            by_wf = {item["workflow"]: set() for item in report["violations"]}
            for item in report["violations"]:
                by_wf[item["workflow"]].add(item["rule"])
            self.assertIn("workflow_missing_permissions", by_wf[".github/workflows/no-perms.yml"])
            self.assertIn("workflow_overbroad_permissions", by_wf[".github/workflows/overbroad.yml"])

    def test_rust_toolchain_cache_and_timeout_consistency_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / ".github" / "workflows" / "rust-bad.yml",
                (
                    "name: Rust Inconsistent\n"
                    "on:\n"
                    "  pull_request:\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  test-missing-cache:\n"
                    "    runs-on: ubuntu-24.04\n"
                    "    steps:\n"
                    "      - uses: actions-rs/toolchain@v1\n"
                    "      - run: cargo test --workspace\n"
                    "  test-bad-cache:\n"
                    "    runs-on: ubuntu-24.04\n"
                    "    timeout-minutes: 10\n"
                    "    steps:\n"
                    "      - uses: dtolnay/rust-toolchain@stable\n"
                    "      - uses: Swatinem/rust-cache@v2\n"
                    "        with:\n"
                    '          save-if: "true"\n'
                    "      - run: cargo clippy --workspace\n"
                ),
            )
            report = check_ci_workflows.check_ci_workflows(root)
            self.assertEqual(report["status"], "failed")
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("job_missing_timeout", rules)
            self.assertIn("rust_toolchain_action_inconsistent", rules)
            self.assertIn("rust_cache_action_inconsistent", rules)
            self.assertIn("rust_cache_missing_shared_key", rules)
            self.assertIn("rust_cache_unconditional_pr_save", rules)

    def test_plaintext_secret_detection_and_secret_expr_allow(self) -> None:
        fake_pat = "ghp_" + "AbCdEf0123456789GhIjKlMnOpQrStUv"
        fake_aws = "AKIA" + "0123456789ABCDEF"
        fake_pem = "-----BEGIN " + "PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / ".github" / "workflows" / "secrets.yml",
                (
                    "name: Secrets Check\n"
                    "on:\n"
                    "  workflow_dispatch:\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "env:\n"
                    "  GOOD_TOKEN: ${{ secrets.MY_TOKEN }}\n"
                    f"  BAD_PAT: {fake_pat}\n"
                    f"  BAD_AWS: {fake_aws}\n"
                    '  API_KEY: "super_secret_literal_value_12345"\n'
                    "jobs:\n"
                    "  run:\n"
                    "    runs-on: ubuntu-24.04\n"
                    "    timeout-minutes: 5\n"
                    "    steps:\n"
                    "      - run: |\n"
                    f"          echo '{fake_pem}'\n"
                ),
            )
            report = check_ci_workflows.check_ci_workflows(root)
            self.assertEqual(report["status"], "failed")
            secret_violations = [
                item for item in report["violations"] if item["rule"] == "plaintext_secret_detected"
            ]
            self.assertEqual(len(secret_violations), 4)

    def test_script_reference_existence_and_deterministic_failure_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(root / "scripts" / "real_check.py", "print('ok')\n")
            _write_text(
                root / ".github" / "workflows" / "scripts.yml",
                (
                    "name: Script Refs\n"
                    "on:\n"
                    "  workflow_dispatch:\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  audit:\n"
                    "    runs-on: ubuntu-24.04\n"
                    "    timeout-minutes: 5\n"
                    "    steps:\n"
                    "      - uses: ./.github/actions/missing-action\n"
                    "      - run: |\n"
                    "          python3 scripts/real_check.py --json\n"
                    "          python3 scripts/does_not_exist.py\n"
                    "          ./scripts/also_missing.sh\n"
                    '          python3 -c \'import os; os.path.isfile("scripts/optional_probe.py")\'\n'
                ),
            )
            args = ["--repo-root", str(root), "--json"]
            run_1 = _run_cli("check_ci_workflows.py", args)
            run_2 = _run_cli("check_ci_workflows.py", args)
            self.assertEqual(run_1.returncode, 1)
            self.assertEqual(run_1.stdout, run_2.stdout)

            payload = json.loads(run_1.stdout)
            missing = [
                item["message"]
                for item in payload["violations"]
                if item["rule"] == "missing_referenced_script"
            ]
            self.assertEqual(len(missing), 3)
            self.assertTrue(any("scripts/does_not_exist.py" in msg for msg in missing))
            self.assertTrue(any("scripts/also_missing.sh" in msg for msg in missing))
            self.assertTrue(any(".github/actions/missing-action" in msg for msg in missing))
            self.assertFalse(any("scripts/real_check.py" in msg for msg in missing))
            self.assertFalse(any("scripts/optional_probe.py" in msg for msg in missing))

    def test_missing_workflows_dir_returns_exit_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = _run_cli("check_ci_workflows.py", ["--repo-root", tmp, "--json"])
            self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
