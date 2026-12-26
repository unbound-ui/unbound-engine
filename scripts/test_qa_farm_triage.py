#!/usr/bin/env python3
"""Unit tests for scripts/qa_farm_triage.py."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qa_farm_triage as triage


class FakeGitHubClient:
    """In-memory GitHubClient mock recording all calls for side-effect assertions."""

    def __init__(self, open_issues: list[triage.ExistingIssue] | None = None) -> None:
        self.open_issues = list(open_issues or [])
        self.list_calls: list[tuple[str, tuple[str, ...]]] = []
        self.created: list[dict[str, object]] = []
        self.commented: list[dict[str, object]] = []
        self._next_number = 500

    def list_open_issues(
        self,
        repo: str,
        labels: tuple[str, ...],
    ) -> list[triage.ExistingIssue]:
        self.list_calls.append((repo, labels))
        return list(self.open_issues)

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str,
        labels: tuple[str, ...],
    ) -> dict[str, object]:
        num = self._next_number
        self._next_number += 1
        url = f"https://github.com/{repo}/issues/{num}"
        self.created.append(
            {
                "repo": repo,
                "title": title,
                "body": body,
                "labels": labels,
                "number": num,
                "url": url,
            }
        )
        return {"number": num, "url": url}

    def comment_issue(
        self,
        repo: str,
        issue_number: int,
        body: str,
    ) -> dict[str, object]:
        url = f"https://github.com/{repo}/issues/{issue_number}#issuecomment-1"
        self.commented.append(
            {
                "repo": repo,
                "issue_number": issue_number,
                "body": body,
                "url": url,
            }
        )
        return {"number": issue_number, "url": url}


def _make_clean_merged_report() -> dict[str, object]:
    return {
        "schema_version": 1,
        "command": "qa-farm merge",
        "status": "ok",
        "exit_code": 0,
        "farm_id": "nightly-core-matrix",
        "manifest_blake3": "a" * 64,
        "farm_matrix_hash": "b" * 64,
        "passed": True,
        "total_shards": 2,
        "total_scenarios": 1,
        "total_seeds": 4,
        "passed_seeds": 4,
        "failed_seeds": 0,
        "crashed_seeds": 0,
        "desynced_seeds": 0,
        "timed_out_seeds": 0,
        "assertion_failed_seeds": 0,
        "scenarios": {
            "synthetic_core": {
                "name": "synthetic_core",
                "passed": True,
                "crash_triage": [],
                "desync_triage": [],
                "seeds": [
                    {"seed": 1, "status": "ok"},
                    {"seed": 2, "status": "ok"},
                ],
            }
        },
    }


def _make_desync_and_crash_report(bisect_report_path: str | None = None) -> dict[str, object]:
    return {
        "schema_version": 1,
        "command": "qa-farm merge",
        "status": "failed",
        "exit_code": 20,
        "farm_id": "nightly-core-matrix",
        "manifest_blake3": "1" * 64,
        "farm_matrix_hash": "2" * 64,
        "passed": False,
        "total_shards": 2,
        "total_scenarios": 2,
        "total_seeds": 4,
        "passed_seeds": 1,
        "failed_seeds": 3,
        "crashed_seeds": 1,
        "desynced_seeds": 2,
        "timed_out_seeds": 0,
        "assertion_failed_seeds": 0,
        "scenarios": {
            "combat_wave": {
                "name": "combat_wave",
                "passed": False,
                "crash_triage": [],
                "desync_triage": [
                    {
                        "scenario": "combat_wave",
                        "seed": 11,
                        "expected_replay_path": "repro/expected_11.replay",
                        "actual_replay_path": "repro/actual_11.replay",
                        "matched": False,
                        "divergence_kind": "layered_checkpoint_mismatch",
                        "window_aligned": True,
                        "first_divergent_tick": 120,
                        "last_matched_tick": 60,
                        "first_divergent_layer": "physics",
                        "divergent_mask": 2,
                        "divergent_layers": ["physics"],
                        "error": None,
                        "bisect": {
                            "first_divergent_tick": 97,
                            "first_divergent_subsystem": "physics",
                            "divergent_layers": ["physics"],
                            "replay_evaluations": 7,
                            "slice_start_tick": 37,
                            "slice_end_tick": 107,
                            "slice_digest": "deadbeef" * 8,
                            "verified_repro": True,
                            "flaky_or_unverified": False,
                            "bisect_report_json_path": bisect_report_path or "bisect/bisect-report.json",
                            "bisect_report_md_path": "bisect/bisect-report.md",
                            "minimal_repro_slice_path": "bisect/minimal-repro-slice.json",
                        },
                    },
                    {
                        "scenario": "combat_wave",
                        "seed": 19,
                        "expected_replay_path": "repro/expected_19.replay",
                        "actual_replay_path": "repro/actual_19.replay",
                        "matched": False,
                        "divergence_kind": "layered_checkpoint_mismatch",
                        "window_aligned": True,
                        "first_divergent_tick": 120,
                        "last_matched_tick": 60,
                        "first_divergent_layer": "physics",
                        "divergent_mask": 2,
                        "divergent_layers": ["physics"],
                        "error": None,
                        "bisect": None,
                    },
                ],
                "seeds": [
                    {"seed": 11, "status": "desynced"},
                    {"seed": 19, "status": "desynced"},
                ],
            },
            "boss_arena": {
                "name": "boss_arena",
                "passed": False,
                "crash_triage": [
                    {
                        "scenario": "boss_arena",
                        "seed": 42,
                        "bundle_path": "crashes/001-tick-300",
                        "verified": True,
                        "symbol_bundle_verified": False,
                        "panic_summary": "index out of bounds at 0x7fffa120: len is 4",
                        "active_scene": "boss_phase_2",
                        "last_tick": 300,
                        "build_id": "build-abc",
                        "target_triple": "x86_64-unknown-linux-gnu",
                        "tail_replay_path": "crashes/001-tick-300/tail.replay",
                        "symbolization_commands": [
                            "llvm-symbolizer -e ./symbols/game 0x1234"
                        ],
                        "repro_commands": [
                            "unbound-engine-hub crash-inspect crashes/001-tick-300 --json"
                        ],
                        "error": None,
                    }
                ],
                "desync_triage": [],
                "seeds": [
                    {"seed": 42, "status": "crashed"},
                ],
            },
        },
    }


class TestQaFarmTriage(unittest.TestCase):
    def test_create_new_issues_with_bisect_and_symbolization_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = pathlib.Path(tmp_dir)
            bisect_json = tmp_root / "bisect-report.json"
            bisect_json.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "command": "qa-farm bisect",
                        "report": {
                            "first_divergent_tick": 97,
                            "first_divergent_subsystem": "physics",
                            "replay_evaluations": 7,
                            "input_window": [
                                "tick=95 move=(1.0, 0.0)",
                                "tick=96 jump=true",
                                "tick=97 fire=true",
                            ],
                        },
                        "entity_diff_summary": {
                            "total_diff_count": 1,
                            "affected_entity_count": 1,
                            "diff_counts_by_component": {"Transform": 1},
                            "top_diffs": [
                                {
                                    "entity_bits": 1001,
                                    "component": "Transform",
                                    "field": "position.x",
                                    "expected_value": "12.500",
                                    "actual_value": "12.504",
                                }
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )

            payload = _make_desync_and_crash_report(str(bisect_json))
            client = FakeGitHubClient()
            result = triage.run_triage(
                summary_payload=payload,
                repo="unbound-ui/unbound-engine",
                max_new_issues=3,
                dry_run=False,
                client=client,
                search_roots=(tmp_root,),
                commit_sha="abcdef123456",
                run_url="https://github.com/unbound-ui/unbound-engine/actions/runs/999",
                artifact_name="nightly-qa-farm-report",
            )

            self.assertEqual(result["status"], "triaged")
            self.assertEqual(result["summary"]["cluster_count"], 2)
            self.assertEqual(result["summary"]["created_count"], 2)
            self.assertEqual(result["summary"]["commented_count"], 0)
            self.assertEqual(result["summary"]["rate_limited_count"], 0)
            self.assertEqual(len(client.created), 2)
            self.assertEqual(len(client.commented), 0)

            desync_issue = next(item for item in client.created if "失步" in str(item["title"]))
            desync_body = str(desync_issue["body"])
            self.assertIn("<!-- qa-farm-fingerprint:", desync_body)
            self.assertIn("`97`", desync_body)
            self.assertIn("`physics`", desync_body)
            self.assertIn("`[37, 107]`", desync_body)
            self.assertIn("deadbeef" * 8, desync_body)
            self.assertIn("tick=97 fire=true", desync_body)
            self.assertIn("Transform", desync_body)
            self.assertIn("qa-farm bisect", desync_body)
            self.assertIn("`11`, `19`", desync_body)
            self.assertEqual(desync_issue["labels"], (triage.LABEL_DESYNC,))

            crash_issue = next(item for item in client.created if "崩溃" in str(item["title"]))
            crash_body = str(crash_issue["body"])
            self.assertIn("boss_phase_2", crash_body)
            self.assertIn("llvm-symbolizer -e ./symbols/game 0x1234", crash_body)
            self.assertIn("crash-inspect crashes/001-tick-300", crash_body)
            self.assertEqual(crash_issue["labels"], (triage.LABEL_CRASH,))

    def test_deduplicate_by_fingerprint_appends_comment_and_prefers_explicit_fingerprint(self) -> None:
        payload = _make_desync_and_crash_report()
        # Inject explicit fingerprint on crash triage entry.
        payload["scenarios"]["boss_arena"]["crash_triage"][0]["fingerprint"] = "explicit-fp-9999"

        desync_fp = triage.compute_fingerprint(
            kind="desync",
            scenario="combat_wave",
            first_divergent_subsystem="physics",
            divergent_mask=2,
            divergent_layers=("physics",),
        )
        client = FakeGitHubClient(
            open_issues=[
                triage.ExistingIssue(
                    number=77,
                    title="[QA Farm][失步] combat_wave",
                    body=f"<!-- qa-farm-fingerprint: {desync_fp} -->\nexisting body",
                    url="https://github.com/unbound-ui/unbound-engine/issues/77",
                    labels=(triage.LABEL_DESYNC,),
                ),
                triage.ExistingIssue(
                    number=88,
                    title="[QA Farm][崩溃] boss_arena",
                    body="<!-- qa-farm-fingerprint: explicit-fp-9999 -->\nexisting crash",
                    url="https://github.com/unbound-ui/unbound-engine/issues/88",
                    labels=(triage.LABEL_CRASH,),
                ),
            ]
        )

        result = triage.run_triage(
            summary_payload=payload,
            repo="unbound-ui/unbound-engine",
            max_new_issues=1,
            dry_run=False,
            client=client,
            commit_sha="1234567890ab",
        )

        self.assertEqual(result["summary"]["created_count"], 0)
        self.assertEqual(result["summary"]["commented_count"], 2)
        self.assertEqual(result["summary"]["rate_limited_count"], 0)
        self.assertEqual(len(client.created), 0)
        self.assertEqual(len(client.commented), 2)
        commented_numbers = sorted(int(item["issue_number"]) for item in client.commented)
        self.assertEqual(commented_numbers, [77, 88])
        for comment in client.commented:
            self.assertIn("1234567890ab", str(comment["body"]))

    def test_rate_limit_caps_new_issues_per_night(self) -> None:
        payload = {
            "schema_version": 1,
            "farm_id": "nightly-rate-limit",
            "passed": False,
            "scenarios": {
                f"scen_{idx}": {
                    "name": f"scen_{idx}",
                    "passed": False,
                    "crash_triage": [],
                    "desync_triage": [
                        {
                            "scenario": f"scen_{idx}",
                            "seed": idx + 1,
                            "expected_replay_path": f"exp_{idx}.replay",
                            "actual_replay_path": f"act_{idx}.replay",
                            "matched": False,
                            "divergence_kind": "layered_checkpoint_mismatch",
                            "window_aligned": True,
                            "first_divergent_tick": 60,
                            "first_divergent_layer": "ecs",
                            "divergent_mask": 1,
                            "divergent_layers": ["ecs"],
                            "bisect": None,
                        }
                    ],
                    "seeds": [{"seed": idx + 1, "status": "desynced"}],
                }
                for idx in range(5)
            },
        }
        client = FakeGitHubClient()
        result = triage.run_triage(
            summary_payload=payload,
            repo="unbound-ui/unbound-engine",
            max_new_issues=3,
            dry_run=False,
            client=client,
        )

        self.assertEqual(result["summary"]["cluster_count"], 5)
        self.assertEqual(result["summary"]["created_count"], 3)
        self.assertEqual(result["summary"]["rate_limited_count"], 2)
        self.assertEqual(len(client.created), 3)
        rate_limited = [a for a in result["actions"] if a["action"] == "rate_limited"]
        self.assertEqual(len(rate_limited), 2)

    def test_clean_report_exits_silently_with_zero_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = pathlib.Path(tmp_dir)
            summary_path = tmp_root / "clean.json"
            output_path = tmp_root / "triage-out.json"
            summary_path.write_text(
                json.dumps(_make_clean_merged_report()),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "qa_farm_triage.py"),
                    "--summary-json",
                    str(summary_path),
                    "--output-json",
                    str(output_path),
                    "--repo",
                    "unbound-ui/unbound-engine",
                    "--max-new-issues",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stdout, "")
            out_data = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(out_data["status"], "clean")
            self.assertEqual(out_data["actions"], [])

    def test_dry_run_has_zero_side_effects_and_writes_output_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = pathlib.Path(tmp_dir)
            summary_path = tmp_root / "failed.json"
            existing_path = tmp_root / "existing.json"
            output_path = tmp_root / "dry-run-out.json"

            payload = _make_desync_and_crash_report()
            summary_path.write_text(json.dumps(payload), encoding="utf-8")

            desync_fp = triage.compute_fingerprint(
                kind="desync",
                scenario="combat_wave",
                first_divergent_subsystem="physics",
                divergent_mask=2,
                divergent_layers=("physics",),
            )
            existing_path.write_text(
                json.dumps(
                    [
                        {
                            "number": 101,
                            "title": "[QA Farm][失步] combat_wave",
                            "body": f"<!-- qa-farm-fingerprint: {desync_fp} -->",
                            "url": "https://github.com/unbound-ui/unbound-engine/issues/101",
                            "labels": [{"name": triage.LABEL_DESYNC}],
                        }
                    ]
                ),
                encoding="utf-8",
            )

            # First verify via Python API with FakeGitHubClient that zero mutations occur.
            client = FakeGitHubClient(
                open_issues=[
                    triage.ExistingIssue(
                        number=101,
                        title="[QA Farm][失步] combat_wave",
                        body=f"<!-- qa-farm-fingerprint: {desync_fp} -->",
                        url="https://github.com/unbound-ui/unbound-engine/issues/101",
                        labels=(triage.LABEL_DESYNC,),
                    )
                ]
            )
            api_res = triage.run_triage(
                summary_payload=payload,
                repo="unbound-ui/unbound-engine",
                max_new_issues=3,
                dry_run=True,
                client=client,
            )
            self.assertEqual(len(client.created), 0)
            self.assertEqual(len(client.commented), 0)
            self.assertEqual(api_res["summary"]["created_count"], 1)
            self.assertEqual(api_res["summary"]["commented_count"], 1)

            # Then verify CLI --dry-run produces deterministic output JSON with zero side effects.
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "qa_farm_triage.py"),
                    "--summary-json",
                    str(summary_path),
                    "--existing-issues-json",
                    str(existing_path),
                    "--output-json",
                    str(output_path),
                    "--repo",
                    "unbound-ui/unbound-engine",
                    "--max-new-issues",
                    "3",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            out_data = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertTrue(out_data["dry_run"])
            self.assertEqual(out_data["summary"]["created_count"], 1)
            self.assertEqual(out_data["summary"]["commented_count"], 1)
            self.assertTrue(all(a["dry_run"] is True for a in out_data["actions"]))

    def test_normalized_crash_fingerprint_ignores_hex_addresses(self) -> None:
        fp1 = triage.compute_fingerprint(
            kind="crash",
            scenario="boss_arena",
            active_scene="phase_1",
            panic_or_detail="panic at 0x7fff1234abcd in src/lib.rs:42:9",
        )
        fp2 = triage.compute_fingerprint(
            kind="crash",
            scenario="boss_arena",
            active_scene="phase_1",
            panic_or_detail="panic at 0x7fff9999ef00 in src/lib.rs:88:12",
        )
        self.assertEqual(fp1, fp2)


if __name__ == "__main__":
    unittest.main()
