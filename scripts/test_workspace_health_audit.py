#!/usr/bin/env python3
"""Unit tests for Wave-5 workspace health and golden replay audit scripts."""

from __future__ import annotations

import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_golden_replays  # noqa: E402
import check_lockfile_hygiene  # noqa: E402


def _write_text(path: pathlib.Path, content: str) -> None:
    """Create parent directories and write UTF-8 text."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_bytes(path: pathlib.Path, data: bytes) -> None:
    """Create parent directories and write raw bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _run_cli(script_name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute a script under scripts/ with the active Python interpreter."""
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _build_synthetic_replay(
    *,
    format_version: int = 2,
    seed: int = 42,
    engine_version: str = "0.1.0",
    map_id: str = "synthetic_map",
    tick_hz: int = 60,
    final_tick: int = 120,
    corrupt_checksum: bool = False,
) -> bytes:
    """Encode a minimal valid (or checksum-corrupted) .replay binary buffer."""
    payload = bytearray()
    payload.extend(check_golden_replays.REPLAY_MAGIC)
    payload.extend(struct.pack("<HQ", format_version, seed))

    eng_bytes = engine_version.encode("utf-8")
    payload.extend(struct.pack("<I", len(eng_bytes)))
    payload.extend(eng_bytes)

    map_bytes = map_id.encode("utf-8")
    payload.extend(struct.pack("<I", len(map_bytes)))
    payload.extend(map_bytes)

    # tick_hz, initial_world_hash, checkpoint_interval_ticks, final_tick, final_world_hash
    payload.extend(struct.pack("<IQQQQ", tick_hz, 0x1111, 60, final_tick, 0x2222))

    if format_version >= 2:
        # initial_layered_hash = None (0), final_layered_hash = None (0)
        payload.extend(b"\x00\x00")

    # 0 delta frames, 0 checkpoints
    payload.extend(struct.pack("<II", 0, 0))

    checksum = check_golden_replays.fnv1a_64(bytes(payload))
    if corrupt_checksum:
        checksum ^= 0xFF
    payload.extend(struct.pack("<Q", checksum))
    return bytes(payload)


def _write_minimal_clean_workspace(root: pathlib.Path) -> None:
    """Create a minimal valid Cargo workspace with Cargo.toml and Cargo.lock."""
    _write_text(
        root / "Cargo.toml",
        (
            "[workspace]\n"
            'resolver = "3"\n'
            'members = ["crates/engine-core", "crates/engine-sim"]\n'
            "\n"
            "[workspace.dependencies]\n"
            'glam = { version = "0.33", features = ["serde"] }\n'
            'serde = { version = "1", features = ["derive"] }\n'
        ),
    )
    _write_text(
        root / "crates" / "engine-core" / "Cargo.toml",
        (
            "[package]\n"
            'name = "engine-core"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[dependencies]\n"
            "glam = { workspace = true }\n"
            "serde = { workspace = true }\n"
        ),
    )
    _write_text(
        root / "crates" / "engine-sim" / "Cargo.toml",
        (
            "[package]\n"
            'name = "engine-sim"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "\n"
            "[dependencies]\n"
            "glam = { workspace = true }\n"
        ),
    )
    _write_text(
        root / "Cargo.lock",
        (
            "version = 4\n"
            "\n"
            "[[package]]\n"
            'name = "engine-core"\n'
            'version = "0.1.0"\n'
            'dependencies = ["glam 0.33.12", "serde"]\n'
            "\n"
            "[[package]]\n"
            'name = "engine-sim"\n'
            'version = "0.1.0"\n'
            'dependencies = ["glam 0.33.12", "landmass"]\n'
            "\n"
            "[[package]]\n"
            'name = "glam"\n'
            'version = "0.30.10"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            "\n"
            "[[package]]\n"
            'name = "glam"\n'
            'version = "0.33.12"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            "\n"
            "[[package]]\n"
            'name = "landmass"\n'
            'version = "0.9.4"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'dependencies = ["glam 0.30.10"]\n'
            "\n"
            "[[package]]\n"
            'name = "serde"\n'
            'version = "1.0.230"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        ),
    )


class TestGoldenReplaysAudit(unittest.TestCase):
    """Tests for scripts/check_golden_replays.py."""

    def test_real_repo_passes_and_is_byte_deterministic(self) -> None:
        """Real repository scan must pass in default and strict modes with identical JSON."""
        first = _run_cli("check_golden_replays.py", ["--root", str(REPO_ROOT), "--json"])
        second = _run_cli("check_golden_replays.py", ["--root", str(REPO_ROOT), "--json"])
        strict = _run_cli(
            "check_golden_replays.py", ["--root", str(REPO_ROOT), "--json", "--strict"]
        )

        self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)
        self.assertEqual(second.returncode, 0, msg=second.stdout + second.stderr)
        self.assertEqual(strict.returncode, 0, msg=strict.stdout + strict.stderr)
        self.assertEqual(first.stdout, second.stdout)

        payload = json.loads(first.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "ok")
        self.assertGreaterEqual(payload["summary"]["replay_count"], 2)
        self.assertEqual(
            payload["summary"]["valid_replay_count"],
            payload["summary"]["replay_count"],
        )
        self.assertEqual(payload["summary"]["broken_reference_count"], 0)
        self.assertEqual(payload["violations"], [])

        for rec in payload["replays"]:
            self.assertTrue(rec["magic_valid"])
            self.assertTrue(rec["checksum_valid"])
            self.assertEqual(rec["format_version"], 2)
            self.assertEqual(len(rec["sha256"]), 64)
            self.assertGreater(rec["size_bytes"], 0)

    def test_detects_empty_and_corrupt_replays(self) -> None:
        """Empty, truncated, bad-magic, bad-version, and bad-checksum replays must fail."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_bytes(root / "examples" / "a" / "assets" / "empty.replay", b"")
            _write_bytes(root / "examples" / "a" / "assets" / "tiny.replay", b"UBRPLY01\x02")
            _write_bytes(
                root / "examples" / "a" / "assets" / "bad_magic.replay",
                b"BADMAGIC" + b"\x02\x00" + b"\x00" * 32,
            )
            _write_bytes(
                root / "examples" / "a" / "assets" / "bad_ver.replay",
                _build_synthetic_replay(format_version=99),
            )
            _write_bytes(
                root / "examples" / "a" / "assets" / "bad_crc.replay",
                _build_synthetic_replay(format_version=2, corrupt_checksum=True),
            )

            first = _run_cli("check_golden_replays.py", ["--root", str(root), "--json"])
            second = _run_cli("check_golden_replays.py", ["--root", str(root), "--json"])

            self.assertEqual(first.returncode, 1)
            self.assertEqual(first.stdout, second.stdout)

            payload = json.loads(first.stdout)
            self.assertFalse(payload["ok"])
            rules = {item["rule"] for item in payload["violations"]}
            self.assertEqual(
                rules,
                {
                    "empty_replay_file",
                    "truncated_replay_header",
                    "invalid_replay_magic",
                    "unsupported_replay_version",
                    "replay_checksum_mismatch",
                },
            )

    def test_v1_replay_allowed_by_default_and_rejected_in_strict_mode(self) -> None:
        """Valid v1 replay passes default mode but triggers legacy_replay_version under --strict."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_bytes(
                root / "examples" / "demo" / "assets" / "legacy_golden.replay",
                _build_synthetic_replay(format_version=1, map_id="legacy_demo"),
            )

            default_proc = _run_cli("check_golden_replays.py", ["--root", str(root), "--json"])
            strict_proc = _run_cli(
                "check_golden_replays.py", ["--root", str(root), "--json", "--strict"]
            )

            self.assertEqual(default_proc.returncode, 0, msg=default_proc.stdout + default_proc.stderr)
            self.assertEqual(strict_proc.returncode, 1)

            strict_payload = json.loads(strict_proc.stdout)
            self.assertEqual(
                [item["rule"] for item in strict_payload["violations"]],
                ["legacy_replay_version"],
            )

    def test_detects_broken_replay_references_in_docs_and_tests(self) -> None:
        """Missing .replay paths referenced in docs or tests must fail with broken_replay_reference."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_bytes(
                root / "examples" / "demo" / "assets" / "ok_golden.replay",
                _build_synthetic_replay(format_version=2),
            )
            _write_text(
                root / "docs" / "guide.md",
                (
                    "# Guide\n"
                    "- Valid: `examples/demo/assets/ok_golden.replay`\n"
                    "- Broken path: `examples/demo/assets/missing.replay`\n"
                    "- Broken basename: `ghost_golden.replay`\n"
                ),
            )
            _write_text(
                root / "crates" / "demo" / "tests" / "check.rs",
                'const PATH: &str = "fixtures/nonexistent.replay";\n',
            )

            proc = _run_cli("check_golden_replays.py", ["--root", str(root), "--json"])
            self.assertEqual(proc.returncode, 1)

            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["summary"]["broken_reference_count"], 3)
            broken_targets = {item["target"] for item in payload["violations"]}
            self.assertEqual(
                broken_targets,
                {
                    "examples/demo/assets/missing.replay",
                    "ghost_golden.replay",
                    "fixtures/nonexistent.replay",
                },
            )

    def test_strict_mode_fails_when_no_replays_exist(self) -> None:
        """Strict mode must fail when repository contains zero .replay files."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            default_proc = _run_cli("check_golden_replays.py", ["--root", str(root), "--json"])
            strict_proc = _run_cli(
                "check_golden_replays.py", ["--root", str(root), "--json", "--strict"]
            )
            self.assertEqual(default_proc.returncode, 0)
            self.assertEqual(strict_proc.returncode, 1)
            strict_payload = json.loads(strict_proc.stdout)
            self.assertEqual(
                [item["rule"] for item in strict_payload["violations"]],
                ["no_replay_files_found"],
            )


class TestLockfileHygieneAudit(unittest.TestCase):
    """Tests for scripts/check_lockfile_hygiene.py."""

    def test_real_repo_passes_and_is_byte_deterministic(self) -> None:
        """Real repository Cargo.toml + Cargo.lock must pass with byte-identical JSON."""
        first = _run_cli("check_lockfile_hygiene.py", ["--root", str(REPO_ROOT), "--json"])
        second = _run_cli("check_lockfile_hygiene.py", ["--root", str(REPO_ROOT), "--json"])
        strict = _run_cli(
            "check_lockfile_hygiene.py", ["--root", str(REPO_ROOT), "--json", "--strict"]
        )

        self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)
        self.assertEqual(second.returncode, 0, msg=second.stdout + second.stderr)
        self.assertEqual(strict.returncode, 0, msg=strict.stdout + strict.stderr)
        self.assertEqual(first.stdout, second.stdout)

        payload = json.loads(first.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["summary"]["violation_count"], 0)
        self.assertEqual(payload["summary"]["workspace_member_count"], 14)
        self.assertEqual(payload["glam"]["workspace_glam_spec"], "0.33")
        self.assertEqual(len(payload["glam"]["workspace_glam_versions"]), 1)
        self.assertTrue(payload["glam"]["converged_version"].startswith("0.33."))
        self.assertEqual(payload["glam"]["unwhitelisted_dependents"], [])
        self.assertEqual(payload["critical_packages"]["duplicates"], {})

    def test_clean_synthetic_workspace_with_whitelisted_transitive_glam(self) -> None:
        """Whitelisted transitive glam dependent (landmass) must be allowed cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_minimal_clean_workspace(root)

            proc = _run_cli("check_lockfile_hygiene.py", ["--root", str(root), "--json"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["glam"]["converged_version"], "0.33.12")
            self.assertEqual(len(payload["glam"]["whitelisted_transitive_dependents"]), 1)
            self.assertEqual(
                payload["glam"]["whitelisted_transitive_dependents"][0]["package"],
                "landmass",
            )

    def test_detects_glam_multi_version_conflict_and_unwhitelisted_dep(self) -> None:
        """Divergent workspace glam and unwhitelisted transitive glam must both fail."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_minimal_clean_workspace(root)

            # Override engine-sim manifest to pin glam 0.34 directly.
            _write_text(
                root / "crates" / "engine-sim" / "Cargo.toml",
                (
                    "[package]\n"
                    'name = "engine-sim"\n'
                    'version = "0.1.0"\n'
                    'edition = "2024"\n'
                    "\n"
                    "[dependencies]\n"
                    'glam = "0.34"\n'
                ),
            )
            # Update Cargo.lock so engine-sim and unwhitelisted kira pull glam 0.34.0.
            _write_text(
                root / "Cargo.lock",
                (
                    "version = 4\n"
                    "\n"
                    "[[package]]\n"
                    'name = "engine-core"\n'
                    'version = "0.1.0"\n'
                    'dependencies = ["glam 0.33.12", "serde"]\n'
                    "\n"
                    "[[package]]\n"
                    'name = "engine-sim"\n'
                    'version = "0.1.0"\n'
                    'dependencies = ["glam 0.34.0", "kira", "landmass"]\n'
                    "\n"
                    "[[package]]\n"
                    'name = "glam"\n'
                    'version = "0.30.10"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    "\n"
                    "[[package]]\n"
                    'name = "glam"\n'
                    'version = "0.33.12"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    "\n"
                    "[[package]]\n"
                    'name = "glam"\n'
                    'version = "0.34.0"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    "\n"
                    "[[package]]\n"
                    'name = "kira"\n'
                    'version = "0.12.6"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    'dependencies = ["glam 0.34.0"]\n'
                    "\n"
                    "[[package]]\n"
                    'name = "landmass"\n'
                    'version = "0.9.4"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    'dependencies = ["glam 0.30.10"]\n'
                    "\n"
                    "[[package]]\n"
                    'name = "serde"\n'
                    'version = "1.0.230"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                ),
            )

            first = _run_cli("check_lockfile_hygiene.py", ["--root", str(root), "--json"])
            second = _run_cli("check_lockfile_hygiene.py", ["--root", str(root), "--json"])
            self.assertEqual(first.returncode, 1)
            self.assertEqual(first.stdout, second.stdout)

            payload = json.loads(first.stdout)
            self.assertFalse(payload["ok"])
            rules = {item["rule"] for item in payload["violations"]}
            self.assertIn("glam_manifest_version_mismatch", rules)
            self.assertIn("glam_workspace_version_conflict", rules)
            self.assertIn("glam_unwhitelisted_transitive_version", rules)
            self.assertEqual(
                [item["package"] for item in payload["glam"]["unwhitelisted_dependents"]],
                ["kira"],
            )

    def test_detects_duplicate_critical_math_and_serialization_packages(self) -> None:
        """Duplicate serde or rapier3d versions in Cargo.lock must trigger violations."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_minimal_clean_workspace(root)
            lock_path = root / "Cargo.lock"
            lock_text = lock_path.read_text(encoding="utf-8") + (
                "\n"
                "[[package]]\n"
                'name = "serde"\n'
                'version = "1.0.210"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                "\n"
                "[[package]]\n"
                'name = "rapier3d"\n'
                'version = "0.35.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                "\n"
                "[[package]]\n"
                'name = "rapier3d"\n'
                'version = "0.36.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
            _write_text(lock_path, lock_text)

            proc = _run_cli("check_lockfile_hygiene.py", ["--root", str(root), "--json"])
            self.assertEqual(proc.returncode, 1)

            payload = json.loads(proc.stdout)
            self.assertEqual(
                sorted(payload["critical_packages"]["duplicates"].keys()),
                ["rapier3d", "serde"],
            )
            self.assertEqual(
                payload["summary"]["by_rule"].get("duplicate_critical_package"),
                2,
            )

    def test_detects_orphan_and_missing_workspace_members(self) -> None:
        """Orphan crate dirs, missing declared members, and stale local lockfile entries fail."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_minimal_clean_workspace(root)

            # Add missing member to root Cargo.toml.
            _write_text(
                root / "Cargo.toml",
                (
                    "[workspace]\n"
                    'resolver = "3"\n'
                    'members = ["crates/engine-core", "crates/engine-sim", "crates/ghost-crate"]\n'
                    "\n"
                    "[workspace.dependencies]\n"
                    'glam = { version = "0.33", features = ["serde"] }\n'
                    'serde = { version = "1", features = ["derive"] }\n'
                ),
            )
            # Create undeclared orphan crate on disk.
            _write_text(
                root / "crates" / "orphan-crate" / "Cargo.toml",
                (
                    "[package]\n"
                    'name = "orphan-crate"\n'
                    'version = "0.1.0"\n'
                    'edition = "2024"\n'
                ),
            )
            # Add stale local package to Cargo.lock.
            lock_path = root / "Cargo.lock"
            lock_text = lock_path.read_text(encoding="utf-8") + (
                "\n"
                "[[package]]\n"
                'name = "stale-local-crate"\n'
                'version = "0.1.0"\n'
            )
            _write_text(lock_path, lock_text)

            proc = _run_cli("check_lockfile_hygiene.py", ["--root", str(root), "--json"])
            self.assertEqual(proc.returncode, 1)

            payload = json.loads(proc.stdout)
            rules = {item["rule"] for item in payload["violations"]}
            self.assertEqual(
                rules,
                {
                    "missing_workspace_member",
                    "orphan_workspace_member",
                    "lockfile_orphan_local_package",
                },
            )


if __name__ == "__main__":
    unittest.main()
