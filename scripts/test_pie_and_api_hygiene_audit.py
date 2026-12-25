#!/usr/bin/env python3
"""Unit tests for PIE participant coverage and public API hygiene audit scripts."""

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

import check_pie_participant_coverage  # noqa: E402
import check_public_api_hygiene  # noqa: E402


def _write_text(path: pathlib.Path, content: str) -> None:
    """Create parent directories and write UTF-8 text."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_cli(script_name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run an audit script under scripts/ using the active Python interpreter."""
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _valid_pie_impl_source(type_name: str, participant_name: str) -> str:
    """Build a minimal valid Rust PieParticipant implementation."""
    return (
        "use unbound_engine_core::PieParticipant;\n"
        f"pub struct {type_name};\n"
        f"impl PieParticipant for {type_name} {{\n"
        f'    fn participant_name(&self) -> &\'static str {{ "{participant_name}" }}\n'
        "    fn capture_pie_snapshot(&mut self) {}\n"
        "    fn reset_pie_state(&mut self) {}\n"
        "    fn restore_pie_snapshot(&mut self) {}\n"
        "    fn state_hash(&self) -> [u8; 32] { [0u8; 32] }\n"
        "}\n"
    )


def _valid_pie_test_source(type_name: str) -> str:
    """Build a minimal valid PIE rollback integration test referencing type_name."""
    return (
        "use unbound_engine_core::PieParticipant;\n"
        "#[test]\n"
        "fn pie_rollback_roundtrip() {\n"
        f"    let mut p = {type_name};\n"
        "    let before = p.state_hash();\n"
        "    p.capture_pie_snapshot();\n"
        "    p.reset_pie_state();\n"
        "    p.restore_pie_snapshot();\n"
        "    assert_eq!(p.state_hash(), before);\n"
        "}\n"
    )


class TestPieParticipantCoverageAudit(unittest.TestCase):
    """Regression and synthetic negative tests for check_pie_participant_coverage.py."""

    def test_real_repo_zero_violations_and_byte_identical_json(self) -> None:
        args = ["--repo-root", str(REPO_ROOT), "--json"]
        run_1 = _run_cli("check_pie_participant_coverage.py", args)
        run_2 = _run_cli("check_pie_participant_coverage.py", args)
        self.assertEqual(run_1.returncode, 0, msg=run_1.stdout + run_1.stderr)
        self.assertEqual(run_1.stdout, run_2.stdout)

        payload = json.loads(run_1.stdout)
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["summary"]["violation_count"], 0)
        self.assertGreaterEqual(payload["summary"]["crate_count"], 10)
        self.assertGreaterEqual(payload["summary"]["participant_count"], 15)
        self.assertEqual(
            payload["summary"]["covered_participant_count"],
            payload["summary"]["participant_count"],
        )

    def test_cfg_test_mock_participant_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / "crates" / "unbound-engine-demo" / "src" / "lib.rs",
                (
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    + _valid_pie_impl_source("MockOnlyParticipant", "mock")
                    + "}\n"
                ),
            )
            report = check_pie_participant_coverage.run_audit(root)
            self.assertTrue(report["ok"])
            self.assertEqual(report["summary"]["participant_count"], 0)
            self.assertEqual(report["summary"]["violation_count"], 0)

    def test_detects_uncovered_participant_and_missing_integration_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / "crates" / "unbound-engine-sim" / "src" / "runtime.rs",
                _valid_pie_impl_source("SimRuntime", "sim_runtime"),
            )
            run = _run_cli(
                "check_pie_participant_coverage.py",
                ["--repo-root", str(root), "--json"],
            )
            self.assertEqual(run.returncode, 1)
            payload = json.loads(run.stdout)
            self.assertEqual(payload["status"], "failed")
            rules = {item["rule"] for item in payload["violations"]}
            self.assertIn("uncovered_pie_participant", rules)
            self.assertIn("missing_pie_integration_tests", rules)

    def test_detects_missing_pie_trait_method(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / "crates" / "unbound-engine-sim" / "src" / "runtime.rs",
                (
                    "pub struct BrokenRuntime;\n"
                    "impl PieParticipant for BrokenRuntime {\n"
                    '    fn participant_name(&self) -> &\'static str { "broken" }\n'
                    "    fn capture_pie_snapshot(&mut self) {}\n"
                    "    fn state_hash(&self) -> [u8; 32] { [0u8; 32] }\n"
                    "}\n"
                ),
            )
            _write_text(
                root / "crates" / "unbound-engine-sim" / "tests" / "integration" / "main.rs",
                _valid_pie_test_source("BrokenRuntime"),
            )
            report = check_pie_participant_coverage.run_audit(root)
            self.assertFalse(report["ok"])
            rules = [item["rule"] for item in report["violations"]]
            self.assertIn("missing_pie_trait_method", rules)
            self.assertNotIn("uncovered_pie_participant", rules)

    def test_detects_duplicate_pie_impl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / "crates" / "unbound-engine-sim" / "src" / "a.rs",
                _valid_pie_impl_source("DupRuntime", "dup_a"),
            )
            _write_text(
                root / "crates" / "unbound-engine-sim" / "src" / "b.rs",
                _valid_pie_impl_source("DupRuntime", "dup_b"),
            )
            _write_text(
                root / "crates" / "unbound-engine-sim" / "tests" / "integration" / "main.rs",
                _valid_pie_test_source("DupRuntime"),
            )
            report = check_pie_participant_coverage.run_audit(root)
            self.assertFalse(report["ok"])
            rules = [item["rule"] for item in report["violations"]]
            self.assertIn("duplicate_pie_participant_impl", rules)

    def test_workspace_level_integration_test_covers_participant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / "crates" / "unbound-engine-sim" / "src" / "runtime.rs",
                _valid_pie_impl_source("WorkspaceCoveredRuntime", "ws_cov"),
            )
            _write_text(
                root / "tests" / "integration" / "pie_roundtrip.rs",
                _valid_pie_test_source("WorkspaceCoveredRuntime"),
            )
            report = check_pie_participant_coverage.run_audit(root)
            self.assertTrue(report["ok"], msg=report)
            self.assertEqual(report["summary"]["covered_participant_count"], 1)


class TestPublicApiHygieneAudit(unittest.TestCase):
    """Regression and synthetic negative tests for check_public_api_hygiene.py."""

    def test_real_repo_zero_violations_and_byte_identical_json(self) -> None:
        args = ["--repo-root", str(REPO_ROOT), "--json"]
        run_1 = _run_cli("check_public_api_hygiene.py", args)
        run_2 = _run_cli("check_public_api_hygiene.py", args)
        self.assertEqual(run_1.returncode, 0, msg=run_1.stdout + run_1.stderr)
        self.assertEqual(run_1.stdout, run_2.stdout)

        payload = json.loads(run_1.stdout)
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["summary"]["violation_count"], 0)
        self.assertGreaterEqual(payload["summary"]["crate_count"], 10)
        self.assertGreater(payload["summary"]["pub_use_count"], 50)

    def test_detects_nondeterministic_hashmap_and_hashset_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / "crates" / "unbound-engine-alpha" / "src" / "lib.rs",
                (
                    "pub use std::collections::{BTreeMap, HashMap, HashSet as UnorderedSet};\n"
                    "pub type BadAlias = std::collections::HashMap<u32, u32>;\n"
                ),
            )
            run = _run_cli(
                "check_public_api_hygiene.py",
                ["--repo-root", str(root), "--json"],
            )
            self.assertEqual(run.returncode, 1)
            payload = json.loads(run.stdout)
            self.assertEqual(payload["status"], "failed")
            nondet = [
                item
                for item in payload["violations"]
                if item["rule"] == "nondeterministic_collection_export"
            ]
            symbols = {item["symbol"] for item in nondet}
            self.assertIn("HashMap", symbols)
            self.assertIn("UnorderedSet", symbols)
            self.assertIn("BadAlias", symbols)

    def test_detects_duplicate_pub_use_in_same_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(root / "crates" / "unbound-engine-alpha" / "src" / "a.rs", "pub struct Foo;\n")
            _write_text(root / "crates" / "unbound-engine-alpha" / "src" / "b.rs", "pub struct Foo;\n")
            _write_text(
                root / "crates" / "unbound-engine-alpha" / "src" / "lib.rs",
                (
                    "pub mod a;\n"
                    "pub mod b;\n"
                    "pub use a::Foo;\n"
                    "pub use b::Foo;\n"
                ),
            )
            report = check_public_api_hygiene.run_audit(root)
            self.assertFalse(report["ok"])
            rules = [item["rule"] for item in report["violations"]]
            self.assertIn("duplicate_pub_use", rules)

    def test_detects_missing_module_file_and_duplicate_mod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(root / "crates" / "unbound-engine-alpha" / "src" / "real_mod.rs", "")
            _write_text(
                root / "crates" / "unbound-engine-alpha" / "src" / "lib.rs",
                (
                    "pub mod real_mod;\n"
                    "pub mod real_mod;\n"
                    "pub mod ghost_mod;\n"
                ),
            )
            report = check_public_api_hygiene.run_audit(root)
            self.assertFalse(report["ok"])
            rules = {item["rule"] for item in report["violations"]}
            self.assertIn("missing_module_file", rules)
            self.assertIn("duplicate_mod_declaration", rules)

    def test_detects_wildcard_pub_use(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(root / "crates" / "unbound-engine-alpha" / "src" / "sub.rs", "pub struct X;\n")
            _write_text(
                root / "crates" / "unbound-engine-alpha" / "src" / "lib.rs",
                (
                    "pub mod sub;\n"
                    "pub use sub::*;\n"
                ),
            )
            report = check_public_api_hygiene.run_audit(root)
            self.assertFalse(report["ok"])
            rules = [item["rule"] for item in report["violations"]]
            self.assertIn("wildcard_pub_use", rules)

    def test_allows_distinct_scopes_and_cfg_test_hashmap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(root / "crates" / "unbound-engine-alpha" / "src" / "core_mod.rs", "pub struct Item;\n")
            _write_text(
                root / "crates" / "unbound-engine-alpha" / "src" / "lib.rs",
                (
                    "//! Comments mentioning std::collections::HashMap are fine.\n"
                    "pub mod core_mod;\n"
                    "pub use core_mod::Item;\n"
                    "pub mod prelude {\n"
                    "    pub use crate::core_mod::Item;\n"
                    "}\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    use std::collections::HashMap;\n"
                    "    pub use std::collections::HashSet;\n"
                    "}\n"
                ),
            )
            report = check_public_api_hygiene.run_audit(root)
            self.assertTrue(report["ok"], msg=report)
            self.assertEqual(report["summary"]["violation_count"], 0)


if __name__ == "__main__":
    unittest.main()
