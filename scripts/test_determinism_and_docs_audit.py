#!/usr/bin/env python3
"""Unit tests for Wave-5 determinism lints and docs link audit scripts."""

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

import check_determinism_lints  # noqa: E402
import check_docs_links  # noqa: E402


def _write_file(path: pathlib.Path, content: str) -> None:
    """Create parent directories and write UTF-8 text."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_cli(script_name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute a script in scripts/ with the current Python interpreter."""
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestDeterminismLints(unittest.TestCase):
    """Tests for scripts/check_determinism_lints.py."""

    def test_real_repo_passes_and_is_byte_deterministic(self) -> None:
        """Real repository scan must pass with 0 violations and identical JSON across runs."""
        first = _run_cli("check_determinism_lints.py", ["--root", str(REPO_ROOT), "--json"])
        second = _run_cli("check_determinism_lints.py", ["--root", str(REPO_ROOT), "--json"])

        self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)
        self.assertEqual(second.returncode, 0, msg=second.stdout + second.stderr)
        self.assertEqual(first.stdout, second.stdout)

        payload = json.loads(first.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["violation_count"], 0)
        self.assertGreater(payload["scanned_files"], 0)
        self.assertEqual(payload["violations"], [])

    def test_detects_all_forbidden_primitives(self) -> None:
        """Synthetic workspace must catch HashMap, HashSet, Instant::now, SystemTime::now, and rand."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root / "crates" / "demo-sim" / "src" / "lib.rs",
                (
                    "use std::collections::{\n"
                    "    BTreeMap,\n"
                    "    HashMap,\n"
                    "    HashSet,\n"
                    "};\n"
                    "use std::time::{Instant, SystemTime};\n"
                    "\n"
                    "pub fn bad_tick() {\n"
                    "    let _m: std::collections::HashMap<u32, u32> = HashMap::new();\n"
                    "    let _s: std::collections::HashSet<u32> = HashSet::new();\n"
                    "    let _t1 = std::time::Instant::now();\n"
                    "    let _t2 = Instant::now();\n"
                    "    let _t3 = SystemTime::now();\n"
                    "    let _rng = rand::thread_rng();\n"
                    "    let _val: u32 = rand::random::<u32>();\n"
                    "}\n"
                ),
            )

            proc = _run_cli("check_determinism_lints.py", ["--root", str(root), "--json"])
            self.assertEqual(proc.returncode, 1)

            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            rules = {item["rule"] for item in payload["violations"]}
            self.assertEqual(
                rules,
                {
                    "std_hashmap",
                    "std_hashset",
                    "instant_now",
                    "system_time_now",
                    "rand_thread_rng",
                    "rand_random",
                },
            )
            # 校验输出按 (path, line, rule) 稳定排序
            lines = [item["line"] for item in payload["violations"]]
            self.assertEqual(lines, sorted(lines))

    def test_ignores_comments_strings_and_test_code(self) -> None:
        """Comments, nested block comments, strings, raw strings, and #[cfg(test)] must not trigger."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root / "crates" / "demo-sim" / "src" / "lib.rs",
                (
                    "//! Doc comment mentioning std::collections::HashMap and Instant::now().\n"
                    "// Line comment: SystemTime::now() and rand::thread_rng()\n"
                    "/* Block comment /* nested comment */ std::collections::HashSet */\n"
                    "pub fn clean<'a>(label: &'a str) -> (&'a str, &'static str, &'static str) {\n"
                    '    let msg = "std::collections::HashMap Instant::now() SystemTime::now()";\n'
                    '    let raw = r#"rand::thread_rng() rand::random::<u64>()"#;\n'
                    "    let _quote = '\"';\n"
                    "    (label, msg, raw)\n"
                    "}\n"
                    "\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    use std::collections::{HashMap, HashSet};\n"
                    "    #[test]\n"
                    "    fn test_only() {\n"
                    "        let _m: HashMap<u32, u32> = HashMap::new();\n"
                    "        let _s: HashSet<u32> = HashSet::new();\n"
                    "        let _t = std::time::Instant::now();\n"
                    "        let _r = rand::thread_rng();\n"
                    "    }\n"
                    "}\n"
                ),
            )
            # 非生产目录（tests / examples / benches）应被跳过
            _write_file(
                root / "crates" / "demo-sim" / "tests" / "integration.rs",
                "fn t() { let _ = std::time::Instant::now(); }\n",
            )
            _write_file(
                root / "crates" / "demo-sim" / "src" / "tests" / "helper.rs",
                "fn h() { let _ = std::collections::HashMap::<u32, u32>::new(); }\n",
            )

            report = check_determinism_lints.run_audit(root)
            self.assertTrue(report["ok"])
            self.assertEqual(report["violation_count"], 0)
            self.assertEqual(report["scanned_files"], 1)

    def test_inline_and_path_allowlists(self) -> None:
        """Inline determinism-allow comments and host allowlist paths must exempt findings cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root / "crates" / "demo-sim" / "src" / "lib.rs",
                (
                    "pub fn allowed_cases() {\n"
                    "    let _t1 = std::time::Instant::now(); // determinism-allow: host metric\n"
                    "    // determinism-allow: one-off seedless host diagnostic\n"
                    "    let _t2 = std::time::SystemTime::now();\n"
                    "}\n"
                ),
            )
            _write_file(
                root / "crates" / "unbound-engine-hub" / "src" / "main.rs",
                "fn main() { let _ = std::time::Instant::now(); }\n",
            )
            _write_file(
                root / "crates" / "unbound-engine-assets" / "src" / "reload.rs",
                "pub fn poll() { let _ = std::time::Instant::now(); }\n",
            )

            report = check_determinism_lints.run_audit(root)
            self.assertTrue(report["ok"])
            self.assertEqual(report["violation_count"], 0)
            self.assertEqual(report["allowlisted_count"], 4)

            # 禁用默认白名单时，hub 与 reload.rs 应被检出，行内豁免仍生效
            strict_report = check_determinism_lints.run_audit(root, use_default_allowlist=False)
            self.assertFalse(strict_report["ok"])
            self.assertEqual(strict_report["violation_count"], 2)
            self.assertEqual(strict_report["allowlisted_count"], 2)

    def test_detects_new_audit_determinism_rules(self) -> None:
        """Synthetic workspace must catch TypeId hash iteration, PrettyConfig newline, raw to_bits, duplicate canonical_f32_bits, DefaultHasher, and RandomState."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root / "crates" / "demo-sim" / "src" / "lib.rs",
                (
                    "use std::any::TypeId;\n"
                    "use std::collections::BTreeMap;\n"
                    "use std::collections::hash_map::{DefaultHasher, RandomState};\n"
                    "use ron::ser::PrettyConfig;\n"
                    "\n"
                    "pub struct Registry {\n"
                    "    buses: BTreeMap<TypeId, u32>,\n"
                    "}\n"
                    "\n"
                    "impl Registry {\n"
                    "    pub fn state_hash(&self) -> u64 {\n"
                    "        let mut total = 0_u64;\n"
                    "        for v in self.buses.values() {\n"
                    "            total ^= u64::from(*v);\n"
                    "        }\n"
                    "        total\n"
                    "    }\n"
                    "}\n"
                    "\n"
                    "fn canonical_f32_bits(v: f32) -> u32 {\n"
                    "    v.to_bits()\n"
                    "}\n"
                    "\n"
                    "pub fn bad_helpers(x: f32) -> u32 {\n"
                    "    let _h = DefaultHasher::new();\n"
                    "    let _s = RandomState::new();\n"
                    "    let _cfg1 = PrettyConfig::new()\n"
                    "        .struct_names(true);\n"
                    '    let _cfg2 = PrettyConfig::new().new_line("\\r\\n".to_owned());\n'
                    "    x.to_bits()\n"
                    "}\n"
                ),
            )

            proc = _run_cli("check_determinism_lints.py", ["--root", str(root), "--json"])
            self.assertEqual(proc.returncode, 1)

            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            rules = {item["rule"] for item in payload["violations"]}
            self.assertEqual(
                rules,
                {
                    "typeid_hash_iteration",
                    "ron_pretty_missing_newline",
                    "raw_float_to_bits",
                    "duplicate_canonical_f32_bits",
                    "std_default_hasher",
                    "std_random_state",
                },
            )
            pretty_lines = [
                item["line"]
                for item in payload["violations"]
                if item["rule"] == "ron_pretty_missing_newline"
            ]
            self.assertEqual(len(pretty_lines), 2)

    def test_clean_patterns_for_new_rules_do_not_false_positive(self) -> None:
        """Canonical core hash.rs, LF PrettyConfig, entity.to_bits().get(), and non-hash TypeId loops must pass."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root / "crates" / "unbound-engine-core" / "src" / "hash.rs",
                (
                    "pub fn canonical_f32_bits(value: f32) -> u32 {\n"
                    "    if value.is_nan() {\n"
                    "        0x7FC0_0000\n"
                    "    } else if value == 0.0 {\n"
                    "        0.0_f32.to_bits()\n"
                    "    } else {\n"
                    "        value.to_bits()\n"
                    "    }\n"
                    "}\n"
                ),
            )
            _write_file(
                root / "crates" / "demo-sim" / "src" / "lib.rs",
                (
                    "use std::any::TypeId;\n"
                    "use std::collections::BTreeMap;\n"
                    "use ron::ser::PrettyConfig;\n"
                    "\n"
                    "pub struct Registry {\n"
                    "    buses: BTreeMap<TypeId, u32>,\n"
                    "}\n"
                    "\n"
                    "impl Registry {\n"
                    "    pub fn clear_all(&mut self) {\n"
                    "        for v in self.buses.values_mut() {\n"
                    "            *v = 0;\n"
                    "        }\n"
                    "    }\n"
                    "}\n"
                    "\n"
                    "pub fn clean_helpers(entity: Entity, v: f32) -> (u64, u32, u32) {\n"
                    "    let _cfg = PrettyConfig::new()\n"
                    "        .struct_names(true)\n"
                    '        .new_line("\\n".to_owned());\n'
                    "    let _cfg2 = PrettyConfig::default().new_line(String::from(LF));\n"
                    "    (entity.to_bits().get(), canonical_f32(v).to_bits(), 0.0_f32.to_bits())\n"
                    "}\n"
                ),
            )

            report = check_determinism_lints.run_audit(root)
            self.assertTrue(report["ok"], msg=json.dumps(report, indent=2))
            self.assertEqual(report["violation_count"], 0)


class TestDocsLinksAudit(unittest.TestCase):
    """Tests for scripts/check_docs_links.py."""

    def test_real_repo_passes_and_is_byte_deterministic(self) -> None:
        """Real repository docs link audit must pass and emit byte-identical JSON."""
        first = _run_cli("check_docs_links.py", ["--root", str(REPO_ROOT), "--json"])
        second = _run_cli("check_docs_links.py", ["--root", str(REPO_ROOT), "--json"])

        self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)
        self.assertEqual(second.returncode, 0, msg=second.stdout + second.stderr)
        self.assertEqual(first.stdout, second.stdout)

        payload = json.loads(first.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["error_count"], 0)
        self.assertGreater(payload["scanned_files"], 0)
        self.assertGreater(payload["checked_links"], 0)

    def test_valid_cross_dir_links_chinese_anchors_and_code_blocks(self) -> None:
        """Valid relative paths, Chinese/English anchors, and code blocks must pass with 0 errors."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root / "README.md",
                (
                    "# Unbound Engine\n\n"
                    "## Quick Start\n\n"
                    "See [Guide](docs/guides/intro.md#1-快速上手指南) and "  # lang-ok
                    "[Dup](docs/guides/intro.md#overview-1).\n"
                    "External [Site](https://example.com) and [Mail](mailto:dev@example.com).\n\n"
                    "Inline code `[broken](does-not-exist.md)` must be ignored.\n\n"
                    "```markdown\n"
                    "[fake link](missing/file.md#nope)\n"
                    "```\n\n"
                    "~~~markdown\n"
                    "[another fake](still-missing.md)\n"
                    "~~~\n"
                ),
            )
            _write_file(
                root / "docs" / "guides" / "intro.md",
                (
                    "# Intro\n\n"
                    "## 1. 快速上手指南\n\n"  # lang-ok
                    "Jump to [Overview](#overview) or [Back](../../README.md#quick-start).\n\n"
                    "## Overview\n\n"
                    "First section.\n\n"
                    "## Overview\n\n"
                    "Second section.\n"
                ),
            )

            first = _run_cli("check_docs_links.py", ["--root", str(root), "--json"])
            second = _run_cli("check_docs_links.py", ["--root", str(root), "--json"])
            self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)
            self.assertEqual(first.stdout, second.stdout)

            payload = json.loads(first.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["error_count"], 0)
            self.assertEqual(payload["checked_links"], 4)

    def test_detects_broken_paths_and_invalid_anchors(self) -> None:
        """Broken relative paths, missing files, and bad anchors must fail in strict mode."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root / "README.md",
                (
                    "# Root\n\n"
                    "- [Missing](docs/missing.md)\n"
                    "- [Bad Local](#non-existent)\n"
                    "- [Bad Cross](docs/target.md#wrong-heading)\n"
                ),
            )
            _write_file(
                root / "docs" / "target.md",
                "# Target\n\n## Valid Heading\n",
            )

            strict_proc = _run_cli("check_docs_links.py", ["--root", str(root), "--json"])
            self.assertEqual(strict_proc.returncode, 1)
            strict_payload = json.loads(strict_proc.stdout)
            self.assertFalse(strict_payload["ok"])
            self.assertEqual(strict_payload["error_count"], 3)
            kinds = [item["kind"] for item in strict_payload["errors"]]
            self.assertEqual(kinds.count("missing_target"), 1)
            self.assertEqual(kinds.count("missing_anchor"), 2)

            # 非严格锚点模式：锚点问题降级为 warning，但缺失文件仍报错
            relaxed_proc = _run_cli(
                "check_docs_links.py",
                ["--root", str(root), "--no-strict-anchors", "--json"],
            )
            self.assertEqual(relaxed_proc.returncode, 1)
            relaxed_payload = json.loads(relaxed_proc.stdout)
            self.assertFalse(relaxed_payload["ok"])
            self.assertEqual(relaxed_payload["error_count"], 1)
            self.assertEqual(relaxed_payload["warning_count"], 2)


if __name__ == "__main__":
    unittest.main()
