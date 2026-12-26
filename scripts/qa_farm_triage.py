#!/usr/bin/env python3
"""Deterministic fingerprint-based GitHub Issue triage bot for QA replay farm reports."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Any, Protocol

SCHEMA_VERSION = 1
DEFAULT_REPO = "unbound-ui/unbound-engine"
DEFAULT_MAX_NEW_ISSUES = 3
FINGERPRINT_MARKER_RE = re.compile(r"<!--\s*qa-farm-fingerprint:\s*([A-Za-z0-9_.:-]+)\s*-->")
HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{4,}")
LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
LINE_COL_RE = re.compile(r":\d+:\d+")
WHITESPACE_RE = re.compile(r"\s+")

LABEL_CRASH = "qa:nightly-crash"
LABEL_DESYNC = "qa:nightly-desync"


@dataclasses.dataclass(frozen=True)
class FailureSample:
    """Single normalized failure sample extracted from QA farm artifacts."""

    kind: str
    scenario: str
    seed: int
    fingerprint: str
    summary: str
    active_scene: str | None = None
    last_tick: int | None = None
    build_id: str | None = None
    target_triple: str | None = None
    bundle_path: str | None = None
    tail_replay_path: str | None = None
    expected_replay_path: str | None = None
    actual_replay_path: str | None = None
    first_divergent_tick: int | None = None
    last_matched_tick: int | None = None
    first_divergent_subsystem: str | None = None
    divergent_mask: int | None = None
    divergent_layers: tuple[str, ...] = ()
    replay_evaluations: int | None = None
    slice_start_tick: int | None = None
    slice_end_tick: int | None = None
    slice_digest: str | None = None
    verified_repro: bool | None = None
    flaky_or_unverified: bool | None = None
    minimal_repro_slice_path: str | None = None
    bisect_report_json_path: str | None = None
    bisect_report_md_path: str | None = None
    input_window: tuple[str, ...] = ()
    top_entity_diffs: tuple[dict[str, Any], ...] = ()
    repro_commands: tuple[str, ...] = ()
    symbolization_commands: tuple[str, ...] = ()
    exit_code: int | None = None
    signal: int | None = None


@dataclasses.dataclass(frozen=True)
class FailureCluster:
    """Deduplicated failure cluster sharing a single deterministic fingerprint."""

    fingerprint: str
    kind: str
    scenario: str
    seeds: tuple[int, ...]
    representative: FailureSample

    @property
    def label(self) -> str:
        if self.kind == "desync":
            return LABEL_DESYNC
        return LABEL_CRASH


@dataclasses.dataclass(frozen=True)
class ExistingIssue:
    """Minimal representation of an open GitHub Issue."""

    number: int
    title: str
    body: str
    url: str = ""
    labels: tuple[str, ...] = ()


class GitHubClient(Protocol):
    """Protocol abstracting GitHub Issue queries and mutations for testability."""

    def list_open_issues(self, repo: str, labels: tuple[str, ...]) -> list[ExistingIssue]:
        ...

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str,
        labels: tuple[str, ...],
    ) -> dict[str, Any]:
        ...

    def comment_issue(self, repo: str, issue_number: int, body: str) -> dict[str, Any]:
        ...


class GhCliGitHubClient:
    """GitHub client backed by the local `gh` CLI."""

    def list_open_issues(self, repo: str, labels: tuple[str, ...]) -> list[ExistingIssue]:
        seen: dict[int, ExistingIssue] = {}
        for label in labels:
            cmd = [
                "gh",
                "issue",
                "list",
                "--repo",
                repo,
                "--state",
                "open",
                "--label",
                label,
                "--limit",
                "200",
                "--json",
                "number,title,body,url,labels",
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                stderr = proc.stderr.strip() or proc.stdout.strip()
                raise RuntimeError(f"gh issue list failed (rc={proc.returncode}): {stderr}")
            payload = json.loads(proc.stdout or "[]")
            for item in payload:
                num = int(item["number"])
                if num in seen:
                    continue
                item_labels = tuple(
                    str(lbl.get("name", ""))
                    for lbl in item.get("labels", [])
                    if isinstance(lbl, dict) and lbl.get("name")
                )
                seen[num] = ExistingIssue(
                    number=num,
                    title=str(item.get("title", "")),
                    body=str(item.get("body", "")),
                    url=str(item.get("url", "")),
                    labels=item_labels,
                )
        return [seen[k] for k in sorted(seen)]

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str,
        labels: tuple[str, ...],
    ) -> dict[str, Any]:
        cmd = [
            "gh",
            "issue",
            "create",
            "--repo",
            repo,
            "--title",
            title,
            "--body",
            body,
        ]
        for label in labels:
            cmd.extend(["--label", label])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            # Retry once without labels if the repository has not created the label yet.
            fallback_cmd = [
                "gh",
                "issue",
                "create",
                "--repo",
                repo,
                "--title",
                title,
                "--body",
                body,
            ]
            proc = subprocess.run(fallback_cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                stderr = proc.stderr.strip() or proc.stdout.strip()
                raise RuntimeError(f"gh issue create failed (rc={proc.returncode}): {stderr}")
        url = proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""
        number = _extract_issue_number_from_url(url)
        return {"number": number, "url": url}

    def comment_issue(self, repo: str, issue_number: int, body: str) -> dict[str, Any]:
        cmd = [
            "gh",
            "issue",
            "comment",
            str(issue_number),
            "--repo",
            repo,
            "--body",
            body,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            stderr = proc.stderr.strip() or proc.stdout.strip()
            raise RuntimeError(f"gh issue comment failed (rc={proc.returncode}): {stderr}")
        url = proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""
        return {"number": issue_number, "url": url}


def _extract_issue_number_from_url(url: str) -> int | None:
    match = re.search(r"/issues/(\d+)\b", url)
    return int(match.group(1)) if match else None


def normalize_signature_text(raw: str | None) -> str:
    """Normalize dynamic addresses, hashes, and whitespace for stable fingerprinting."""
    if not raw:
        return "unknown"
    text = raw.strip().lower()
    text = HEX_ADDR_RE.sub("0x<addr>", text)
    text = LONG_HEX_RE.sub("<hex>", text)
    text = LINE_COL_RE.sub(":<line>:<col>", text)
    text = WHITESPACE_RE.sub(" ", text)
    return text[:200] if text else "unknown"


def compute_fingerprint(
    *,
    kind: str,
    scenario: str,
    explicit_fingerprint: str | None = None,
    first_divergent_subsystem: str | None = None,
    divergent_mask: int | None = None,
    divergent_layers: tuple[str, ...] = (),
    active_scene: str | None = None,
    panic_or_detail: str | None = None,
) -> str:
    """Return explicit qa_farm fingerprint when present, else deterministic SHA-256 hex16."""
    if explicit_fingerprint and explicit_fingerprint.strip():
        return explicit_fingerprint.strip()

    norm_kind = kind.strip().lower()
    norm_scenario = scenario.strip().lower()
    if norm_kind == "desync":
        subsystem = (first_divergent_subsystem or "unknown").strip().lower()
        if divergent_mask is not None:
            layer_sig = f"mask:{divergent_mask}"
        elif divergent_layers:
            layer_sig = "layers:" + ",".join(sorted(l.strip().lower() for l in divergent_layers))
        else:
            layer_sig = "layers:unknown"
        canonical = f"qa-farm-fp:v1:desync|{norm_scenario}|{subsystem}|{layer_sig}"
    elif norm_kind == "crash":
        scene = (active_scene or "unknown").strip().lower()
        sig = normalize_signature_text(panic_or_detail)
        canonical = f"qa-farm-fp:v1:crash|{norm_scenario}|{scene}|{sig}"
    else:
        sig = normalize_signature_text(panic_or_detail)
        canonical = f"qa-farm-fp:v1:{norm_kind}|{norm_scenario}|{sig}"

    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def extract_fingerprint_from_issue_body(body: str) -> str | None:
    """Extract the hidden qa-farm fingerprint marker from an Issue body."""
    match = FINGERPRINT_MARKER_RE.search(body or "")
    return match.group(1).strip() if match else None


def _opt_str(mapping: dict[str, Any], key: str) -> str | None:
    val = mapping.get(key)
    if val is None:
        return None
    text = str(val).strip()
    return text if text else None


def _opt_int(mapping: dict[str, Any], key: str) -> int | None:
    val = mapping.get(key)
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _opt_bool(mapping: dict[str, Any], key: str) -> bool | None:
    val = mapping.get(key)
    if isinstance(val, bool):
        return val
    return None


def _str_tuple(val: Any) -> tuple[str, ...]:
    if not isinstance(val, list):
        return ()
    return tuple(str(item) for item in val if item is not None and str(item).strip())


def _load_optional_bisect_report(
    bisect_json_path: str | None,
    search_roots: tuple[pathlib.Path, ...],
) -> dict[str, Any] | None:
    if not bisect_json_path:
        return None
    raw_path = pathlib.Path(bisect_json_path)
    candidates: list[pathlib.Path] = []
    if raw_path.is_absolute():
        candidates.append(raw_path)
    else:
        for root in search_roots:
            candidates.append(root / raw_path)
        candidates.append(raw_path)
    for candidate in candidates:
        if candidate.is_file():
            try:
                loaded = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    return loaded
            except (OSError, json.JSONDecodeError):
                return None
    return None


def _extract_bisect_details(
    bisect_summary: dict[str, Any] | None,
    search_roots: tuple[pathlib.Path, ...],
) -> dict[str, Any]:
    details: dict[str, Any] = {
        "first_divergent_tick": None,
        "first_divergent_subsystem": None,
        "divergent_layers": (),
        "replay_evaluations": None,
        "slice_start_tick": None,
        "slice_end_tick": None,
        "slice_digest": None,
        "verified_repro": None,
        "flaky_or_unverified": None,
        "minimal_repro_slice_path": None,
        "bisect_report_json_path": None,
        "bisect_report_md_path": None,
        "input_window": (),
        "top_entity_diffs": (),
        "fingerprint": None,
    }
    if not isinstance(bisect_summary, dict):
        return details

    details["first_divergent_tick"] = _opt_int(bisect_summary, "first_divergent_tick")
    details["first_divergent_subsystem"] = _opt_str(bisect_summary, "first_divergent_subsystem")
    details["divergent_layers"] = _str_tuple(bisect_summary.get("divergent_layers"))
    details["replay_evaluations"] = _opt_int(bisect_summary, "replay_evaluations")
    details["slice_start_tick"] = _opt_int(bisect_summary, "slice_start_tick")
    details["slice_end_tick"] = _opt_int(bisect_summary, "slice_end_tick")
    details["slice_digest"] = _opt_str(bisect_summary, "slice_digest")
    details["verified_repro"] = _opt_bool(bisect_summary, "verified_repro")
    details["flaky_or_unverified"] = _opt_bool(bisect_summary, "flaky_or_unverified")
    details["minimal_repro_slice_path"] = _opt_str(bisect_summary, "minimal_repro_slice_path")
    details["bisect_report_json_path"] = _opt_str(bisect_summary, "bisect_report_json_path")
    details["bisect_report_md_path"] = _opt_str(bisect_summary, "bisect_report_md_path")
    details["fingerprint"] = _opt_str(bisect_summary, "fingerprint")

    full_report = _load_optional_bisect_report(
        details["bisect_report_json_path"],
        search_roots,
    )
    if full_report is None:
        return details

    if details["fingerprint"] is None:
        details["fingerprint"] = _opt_str(full_report, "fingerprint")
    div_report = full_report.get("report")
    if isinstance(div_report, dict):
        if details["fingerprint"] is None:
            details["fingerprint"] = _opt_str(div_report, "fingerprint")
        if details["first_divergent_tick"] is None:
            details["first_divergent_tick"] = _opt_int(div_report, "first_divergent_tick")
        if details["first_divergent_subsystem"] is None:
            details["first_divergent_subsystem"] = _opt_str(
                div_report,
                "first_divergent_subsystem",
            )
        if details["replay_evaluations"] is None:
            details["replay_evaluations"] = _opt_int(div_report, "replay_evaluations")
        input_win = div_report.get("input_window")
        if isinstance(input_win, list):
            details["input_window"] = tuple(str(line) for line in input_win[:12])
        if not details["divergent_layers"]:
            raw_layers = div_report.get("divergent_layers")
            if isinstance(raw_layers, list):
                names: list[str] = []
                for entry in raw_layers:
                    if isinstance(entry, dict) and entry.get("layer"):
                        names.append(str(entry["layer"]))
                    elif isinstance(entry, str):
                        names.append(entry)
                details["divergent_layers"] = tuple(names)
    entity_summary = full_report.get("entity_diff_summary")
    if isinstance(entity_summary, dict):
        top_diffs = entity_summary.get("top_diffs")
        if isinstance(top_diffs, list):
            details["top_entity_diffs"] = tuple(
                item for item in top_diffs[:5] if isinstance(item, dict)
            )
    return details


def extract_failure_samples(
    payload: dict[str, Any],
    search_roots: tuple[pathlib.Path, ...] = (),
) -> list[FailureSample]:
    """Extract normalized failure samples from qa-farm merged/shard/bisect/divergence JSON."""
    samples: list[FailureSample] = []

    # Case 1: Standalone `qa-farm bisect` report.
    if payload.get("command") == "qa-farm bisect":
        if not payload.get("diverged", False):
            return []
        scenario = _opt_str(payload, "scenario_id") or "unknown"
        seed = _opt_int(payload, "seed") or 0
        div_report = payload.get("report") if isinstance(payload.get("report"), dict) else {}
        subsystem = _opt_str(div_report, "first_divergent_subsystem")
        raw_layers = div_report.get("divergent_layers") if isinstance(div_report, dict) else []
        layers: list[str] = []
        if isinstance(raw_layers, list):
            for entry in raw_layers:
                if isinstance(entry, dict) and entry.get("layer"):
                    layers.append(str(entry["layer"]))
                elif isinstance(entry, str):
                    layers.append(entry)
        explicit_fp = _opt_str(payload, "fingerprint") or (
            _opt_str(div_report, "fingerprint") if isinstance(div_report, dict) else None
        )
        fp = compute_fingerprint(
            kind="desync",
            scenario=scenario,
            explicit_fingerprint=explicit_fp,
            first_divergent_subsystem=subsystem,
            divergent_layers=tuple(layers),
        )
        entity_summary = (
            payload.get("entity_diff_summary")
            if isinstance(payload.get("entity_diff_summary"), dict)
            else {}
        )
        top_diffs = tuple(
            item
            for item in (entity_summary.get("top_diffs") or [])[:5]
            if isinstance(item, dict)
        )
        input_win = tuple(
            str(line)
            for line in (div_report.get("input_window") or [])[:12]
            if isinstance(div_report, dict)
        )
        samples.append(
            FailureSample(
                kind="desync",
                scenario=scenario,
                seed=seed,
                fingerprint=fp,
                summary=f"场景 `{scenario}` 在 tick {div_report.get('first_divergent_tick')} 发生失步（{subsystem or 'unknown'}）",
                expected_replay_path=_opt_str(payload, "expected_replay_path"),
                actual_replay_path=_opt_str(payload, "actual_replay_path"),
                first_divergent_tick=_opt_int(div_report, "first_divergent_tick"),
                first_divergent_subsystem=subsystem,
                divergent_layers=tuple(layers),
                replay_evaluations=_opt_int(div_report, "replay_evaluations"),
                slice_digest=_opt_str(payload, "slice_digest"),
                verified_repro=_opt_bool(payload, "verified_repro"),
                flaky_or_unverified=_opt_bool(payload, "flaky_or_unverified"),
                minimal_repro_slice_path=_opt_str(payload, "minimal_repro_slice_path"),
                bisect_report_json_path=_opt_str(payload, "bisect_report_json_path"),
                bisect_report_md_path=_opt_str(payload, "bisect_report_md_path"),
                input_window=input_win,
                top_entity_diffs=top_diffs,
            )
        )
        return samples

    # Case 2: Standalone DivergenceReport JSON.
    if (
        "scenarios" not in payload
        and "first_divergent_tick" in payload
        and "first_divergent_subsystem" in payload
    ):
        scenario = _opt_str(payload, "scenario") or _opt_str(payload, "scenario_id") or "unknown"
        seed = _opt_int(payload, "seed") or 0
        subsystem = _opt_str(payload, "first_divergent_subsystem")
        raw_layers = payload.get("divergent_layers") or []
        layers = [
            str(item["layer"]) if isinstance(item, dict) and item.get("layer") else str(item)
            for item in raw_layers
            if isinstance(raw_layers, list)
        ]
        fp = compute_fingerprint(
            kind="desync",
            scenario=scenario,
            explicit_fingerprint=_opt_str(payload, "fingerprint"),
            first_divergent_subsystem=subsystem,
            divergent_layers=tuple(layers),
        )
        samples.append(
            FailureSample(
                kind="desync",
                scenario=scenario,
                seed=seed,
                fingerprint=fp,
                summary=f"场景 `{scenario}` 在 tick {payload.get('first_divergent_tick')} 发生失步（{subsystem or 'unknown'}）",
                first_divergent_tick=_opt_int(payload, "first_divergent_tick"),
                first_divergent_subsystem=subsystem,
                divergent_layers=tuple(layers),
                replay_evaluations=_opt_int(payload, "replay_evaluations"),
                input_window=tuple(str(x) for x in (payload.get("input_window") or [])[:12]),
            )
        )
        return samples

    # Case 3: QaFarmMergedReport or QaFarmShardReport.
    scenarios = payload.get("scenarios")
    if not isinstance(scenarios, dict):
        return samples

    for scenario_name in sorted(scenarios.keys()):
        scen = scenarios[scenario_name]
        if not isinstance(scen, dict):
            continue

        covered_seeds: set[tuple[str, int]] = set()

        for crash in scen.get("crash_triage") or []:
            if not isinstance(crash, dict):
                continue
            seed = _opt_int(crash, "seed") or 0
            covered_seeds.add(("crash", seed))
            panic_summary = _opt_str(crash, "panic_summary") or _opt_str(crash, "error") or "process crash"
            active_scene = _opt_str(crash, "active_scene")
            fp = compute_fingerprint(
                kind="crash",
                scenario=scenario_name,
                explicit_fingerprint=_opt_str(crash, "fingerprint"),
                active_scene=active_scene,
                panic_or_detail=panic_summary,
            )
            samples.append(
                FailureSample(
                    kind="crash",
                    scenario=scenario_name,
                    seed=seed,
                    fingerprint=fp,
                    summary=panic_summary,
                    active_scene=active_scene,
                    last_tick=_opt_int(crash, "last_tick"),
                    build_id=_opt_str(crash, "build_id"),
                    target_triple=_opt_str(crash, "target_triple"),
                    bundle_path=_opt_str(crash, "bundle_path"),
                    tail_replay_path=_opt_str(crash, "tail_replay_path"),
                    repro_commands=_str_tuple(crash.get("repro_commands")),
                    symbolization_commands=_str_tuple(crash.get("symbolization_commands")),
                )
            )

        for desync in scen.get("desync_triage") or []:
            if not isinstance(desync, dict):
                continue
            if desync.get("matched") is True:
                continue
            seed = _opt_int(desync, "seed") or 0
            covered_seeds.add(("desync", seed))
            bisect_info = _extract_bisect_details(desync.get("bisect"), search_roots)
            subsystem = (
                bisect_info["first_divergent_subsystem"]
                or _opt_str(desync, "first_divergent_layer")
                or _opt_str(desync, "divergence_kind")
                or "unknown"
            )
            layers = bisect_info["divergent_layers"] or _str_tuple(desync.get("divergent_layers"))
            mask = _opt_int(desync, "divergent_mask")
            explicit_fp = _opt_str(desync, "fingerprint") or bisect_info["fingerprint"]
            fp = compute_fingerprint(
                kind="desync",
                scenario=scenario_name,
                explicit_fingerprint=explicit_fp,
                first_divergent_subsystem=subsystem,
                divergent_mask=mask,
                divergent_layers=layers,
            )
            first_tick = bisect_info["first_divergent_tick"]
            if first_tick is None:
                first_tick = _opt_int(desync, "first_divergent_tick")
            samples.append(
                FailureSample(
                    kind="desync",
                    scenario=scenario_name,
                    seed=seed,
                    fingerprint=fp,
                    summary=_opt_str(desync, "error")
                    or f"场景 `{scenario_name}` 确定性失步（{subsystem} @ tick {first_tick}）",
                    expected_replay_path=_opt_str(desync, "expected_replay_path"),
                    actual_replay_path=_opt_str(desync, "actual_replay_path"),
                    first_divergent_tick=first_tick,
                    last_matched_tick=_opt_int(desync, "last_matched_tick"),
                    first_divergent_subsystem=subsystem,
                    divergent_mask=mask,
                    divergent_layers=layers,
                    replay_evaluations=bisect_info["replay_evaluations"],
                    slice_start_tick=bisect_info["slice_start_tick"],
                    slice_end_tick=bisect_info["slice_end_tick"],
                    slice_digest=bisect_info["slice_digest"],
                    verified_repro=bisect_info["verified_repro"],
                    flaky_or_unverified=bisect_info["flaky_or_unverified"],
                    minimal_repro_slice_path=bisect_info["minimal_repro_slice_path"],
                    bisect_report_json_path=bisect_info["bisect_report_json_path"],
                    bisect_report_md_path=bisect_info["bisect_report_md_path"],
                    input_window=bisect_info["input_window"],
                    top_entity_diffs=bisect_info["top_entity_diffs"],
                )
            )

        for seed_rec in scen.get("seeds") or []:
            if not isinstance(seed_rec, dict):
                continue
            status = (_opt_str(seed_rec, "status") or "ok").lower()
            if status == "ok":
                continue
            seed = _opt_int(seed_rec, "seed") or 0
            kind_map = {
                "crashed": "crash",
                "desynced": "desync",
                "timed_out": "timeout",
                "assertion_failed": "assertion",
            }
            kind = kind_map.get(status, status)
            if (kind, seed) in covered_seeds:
                continue
            detail = (
                _opt_str(seed_rec, "assertion_failed")
                or _opt_str(seed_rec, "failure_detail")
                or f"seed status={status}"
            )
            fp = compute_fingerprint(
                kind=kind,
                scenario=scenario_name,
                explicit_fingerprint=_opt_str(seed_rec, "fingerprint"),
                panic_or_detail=detail,
            )
            crash_bundles = _str_tuple(seed_rec.get("crash_bundle_paths"))
            samples.append(
                FailureSample(
                    kind=kind,
                    scenario=scenario_name,
                    seed=seed,
                    fingerprint=fp,
                    summary=detail,
                    bundle_path=crash_bundles[0] if crash_bundles else None,
                    actual_replay_path=_opt_str(seed_rec, "replay_path"),
                    exit_code=_opt_int(seed_rec, "exit_code"),
                    signal=_opt_int(seed_rec, "signal"),
                )
            )

    return samples


def cluster_failures(samples: list[FailureSample]) -> list[FailureCluster]:
    """Group failure samples by deterministic fingerprint in stable sorted order."""
    grouped: dict[str, list[FailureSample]] = {}
    for sample in samples:
        grouped.setdefault(sample.fingerprint, []).append(sample)

    clusters: list[FailureCluster] = []
    for fp in sorted(grouped.keys()):
        group = sorted(grouped[fp], key=lambda s: (s.scenario, s.seed, s.kind))
        rep = _select_best_representative(group)
        seeds = tuple(sorted({item.seed for item in group}))
        clusters.append(
            FailureCluster(
                fingerprint=fp,
                kind=rep.kind,
                scenario=rep.scenario,
                seeds=seeds,
                representative=rep,
            )
        )
    return clusters


def _select_best_representative(group: list[FailureSample]) -> FailureSample:
    """Pick the richest sample in a fingerprint cluster (prefer verified bisect/crash data)."""
    def score(sample: FailureSample) -> tuple[int, int, int, int]:
        return (
            1 if sample.verified_repro else 0,
            1 if sample.slice_digest else 0,
            1 if sample.bundle_path or sample.actual_replay_path else 0,
            -sample.seed,
        )

    return max(group, key=score)


def _format_seeds_brief(seeds: tuple[int, ...], limit: int = 10) -> str:
    if len(seeds) <= limit:
        return ", ".join(f"`{s}`" for s in seeds)
    head = ", ".join(f"`{s}`" for s in seeds[:limit])
    return f"{head} 等共 {len(seeds)} 个种子"


def build_issue_title(cluster: FailureCluster) -> str:
    """Build concise, human-readable Chinese GitHub Issue title for a failure cluster."""
    rep = cluster.representative
    if cluster.kind == "desync":
        layer = rep.first_divergent_subsystem or "unknown"
        tick_part = f" @ tick {rep.first_divergent_tick}" if rep.first_divergent_tick is not None else ""
        return f"[QA Farm][失步] {cluster.scenario}: {layer}{tick_part} ({cluster.fingerprint})"
    if cluster.kind == "crash":
        scene_part = f" ({rep.active_scene})" if rep.active_scene else ""
        return f"[QA Farm][崩溃] {cluster.scenario}{scene_part} ({cluster.fingerprint})"
    if cluster.kind == "timeout":
        return f"[QA Farm][超时] {cluster.scenario} ({cluster.fingerprint})"
    return f"[QA Farm][断言失败] {cluster.scenario} ({cluster.fingerprint})"


def build_repro_commands(sample: FailureSample) -> list[str]:
    """Generate deterministic local reproduction commands for a failure sample."""
    cmds = list(sample.repro_commands)
    if sample.kind == "desync":
        if sample.expected_replay_path and sample.actual_replay_path:
            cmds.append(
                "cargo run -p unbound-engine-hub -- replay-diff "
                f"{sample.expected_replay_path} {sample.actual_replay_path} --window-overlap --json"
            )
            cmds.append(
                "cargo run -p unbound-engine-hub -- qa-farm bisect "
                f"--expected {sample.expected_replay_path} "
                f"--actual {sample.actual_replay_path} "
                f"--out-dir ./qa-bisect-repro --scenario {sample.scenario} --seed {sample.seed} --json"
            )
        elif sample.actual_replay_path:
            cmds.append(
                f"cargo run -p unbound-engine-hub -- replay-inspect {sample.actual_replay_path} --json"
            )
    elif sample.bundle_path and not cmds:
        cmds.append(
            f"cargo run -p unbound-engine-hub -- crash-inspect {sample.bundle_path} --json"
        )
    elif sample.actual_replay_path and not cmds:
        cmds.append(
            f"cargo run -p unbound-engine-hub -- replay-inspect {sample.actual_replay_path} --json"
        )
    if not cmds:
        cmds.append(
            f"cargo run -p unbound-engine-hub -- stress run --scenario {sample.scenario} "
            f"--seeds {sample.seed} --verify-determinism --json"
        )
    return list(dict.fromkeys(cmds))


def build_symbolization_commands(sample: FailureSample) -> list[str]:
    """Generate symbolization guidance commands for crash samples."""
    cmds = list(sample.symbolization_commands)
    if sample.kind == "crash" and sample.bundle_path and not cmds:
        cmds.append(
            f"cargo run -p unbound-engine-hub -- crash-inspect {sample.bundle_path} "
            "--symbols-dir <symbols_dir> --json"
        )
    return list(dict.fromkeys(cmds))


def build_issue_body(
    cluster: FailureCluster,
    *,
    commit_sha: str | None = None,
    run_url: str | None = None,
    artifact_name: str | None = None,
    farm_id: str | None = None,
    farm_matrix_hash: str | None = None,
) -> str:
    """Render structured Markdown Issue body with fingerprint marker and repro guidance."""
    rep = cluster.representative
    lines: list[str] = [
        f"<!-- qa-farm-fingerprint: {cluster.fingerprint} -->",
        "",
        "## 故障摘要",
        "",
        "| 字段 | 值 |",
        "| --- | --- |",
        f"| 故障指纹 | `{cluster.fingerprint}` |",
        f"| 故障类型 | `{cluster.kind}` |",
        f"| 场景 | `{cluster.scenario}` |",
        f"| 命中种子 | {_format_seeds_brief(cluster.seeds)} |",
    ]
    if farm_id:
        lines.append(f"| Farm ID | `{farm_id}` |")
    if farm_matrix_hash:
        lines.append(f"| Farm Matrix Hash | `{farm_matrix_hash}` |")
    if commit_sha:
        lines.append(f"| Commit SHA | `{commit_sha}` |")
    if run_url:
        lines.append(f"| CI 运行链接 | {run_url} |")
    if artifact_name:
        lines.append(f"| Artifact 名称 | `{artifact_name}`（保留 14 天） |")

    lines.extend(["", f"> {rep.summary}"])

    if cluster.kind == "desync":
        lines.extend(["", "## `DivergenceReport` 与自动二分定位", ""])
        lines.append(
            f"- **首失步帧 (`first_divergent_tick`)**：`{rep.first_divergent_tick}`"
            if rep.first_divergent_tick is not None
            else "- **首失步帧 (`first_divergent_tick`)**：`N/A`"
        )
        if rep.last_matched_tick is not None:
            lines.append(f"- **最后匹配帧 (`last_matched_tick`)**：`{rep.last_matched_tick}`")
        lines.append(
            f"- **根因子系统 (`first_divergent_subsystem`)**：`{rep.first_divergent_subsystem or 'unknown'}`"
        )
        if rep.divergent_layers:
            layers_fmt = ", ".join(f"`{layer}`" for layer in rep.divergent_layers)
            lines.append(f"- **失步分层 (`divergent_layers`)**：{layers_fmt}")
        if rep.divergent_mask is not None:
            lines.append(f"- **失步掩码 (`divergent_mask`)**：`0x{rep.divergent_mask:02x}`")
        if rep.replay_evaluations is not None:
            lines.append(f"- **二分探针次数 (`replay_evaluations`)**：`{rep.replay_evaluations}`")
        if rep.slice_start_tick is not None and rep.slice_end_tick is not None:
            lines.append(
                f"- **最小复现切片窗口**：`[{rep.slice_start_tick}, {rep.slice_end_tick}]`"
            )
        if rep.slice_digest:
            lines.append(f"- **切片摘要 (`slice_digest`)**：`{rep.slice_digest}`")
        if rep.verified_repro is not None:
            verdict = "已通过双重自检 (`verified_repro = true`)" if rep.verified_repro else "未验证或存在偶现波动 (`flaky_or_unverified = true`)"
            lines.append(f"- **复现自检结论**：{verdict}")
        if rep.minimal_repro_slice_path:
            lines.append(f"- **最小切片产物**：`{rep.minimal_repro_slice_path}`")
        if rep.bisect_report_md_path:
            lines.append(f"- **二分报告**：`{rep.bisect_report_md_path}`")

        if rep.input_window:
            lines.extend(["", "### `[T*-5, T*]` 输入窗口", "", "```text"])
            lines.extend(rep.input_window)
            lines.append("```")

        if rep.top_entity_diffs:
            lines.extend(
                [
                    "",
                    "### Top-5 实体组件差异",
                    "",
                    "| Entity Bits | Component | Field | Expected | Actual |",
                    "| --- | --- | --- | --- | --- |",
                ]
            )
            for diff in rep.top_entity_diffs:
                lines.append(
                    f"| `{diff.get('entity_bits', '')}` | `{diff.get('component', '')}` | "
                    f"`{diff.get('field', '')}` | `{diff.get('expected_value', '')}` | "
                    f"`{diff.get('actual_value', '')}` |"
                )

    if cluster.kind == "crash":
        lines.extend(["", "## 崩溃黑匣子诊断", ""])
        if rep.active_scene:
            lines.append(f"- **活跃场景 (`active_scene`)**：`{rep.active_scene}`")
        if rep.last_tick is not None:
            lines.append(f"- **崩溃前最后 Tick (`last_tick`)**：`{rep.last_tick}`")
        if rep.build_id:
            lines.append(f"- **Build ID**：`{rep.build_id}`")
        if rep.target_triple:
            lines.append(f"- **Target Triple**：`{rep.target_triple}`")
        if rep.bundle_path:
            lines.append(f"- **Crash Bundle 路径**：`{rep.bundle_path}`")
        if rep.tail_replay_path:
            lines.append(f"- **尾部回放 (`tail.replay`)**：`{rep.tail_replay_path}`")

    if cluster.kind in ("timeout", "assertion"):
        lines.extend(["", "## 异常执行详情", ""])
        if rep.exit_code is not None:
            lines.append(f"- **退出码**：`{rep.exit_code}`")
        if rep.signal is not None:
            lines.append(f"- **终止信号**：`{rep.signal}`")
        if rep.actual_replay_path:
            lines.append(f"- **回放产物**：`{rep.actual_replay_path}`")

    repro_cmds = build_repro_commands(rep)
    lines.extend(["", "## 最小 `.replay` 本地复现命令", "", "```bash"])
    lines.extend(repro_cmds)
    lines.append("```")

    sym_cmds = build_symbolization_commands(rep)
    if sym_cmds:
        lines.extend(
            [
                "",
                "## 符号化指引",
                "",
                "下载对应构建的符号包目录后，执行以下命令校验三元组 `(build_id, binary_blake3, target_triple)` 并生成 `llvm-symbolizer` / `addr2line` 符号化堆栈：",
                "",
                "```bash",
            ]
        )
        lines.extend(sym_cmds)
        lines.append("```")

    lines.append("")
    return "\n".join(lines)


def build_duplicate_comment_body(
    cluster: FailureCluster,
    *,
    commit_sha: str | None = None,
    run_url: str | None = None,
    artifact_name: str | None = None,
    farm_matrix_hash: str | None = None,
) -> str:
    """Render compact deduplication comment appended to an existing open Issue."""
    rep = cluster.representative
    lines = [
        f"### 夜间 QA 农场再次复现（指纹 `{cluster.fingerprint}`）",
        "",
        f"- **场景**：`{cluster.scenario}`（类型：`{cluster.kind}`）",
        f"- **本次命中种子**：{_format_seeds_brief(cluster.seeds)}",
    ]
    if commit_sha:
        lines.append(f"- **Commit SHA**：`{commit_sha}`")
    if farm_matrix_hash:
        lines.append(f"- **Farm Matrix Hash**：`{farm_matrix_hash}`")
    if rep.first_divergent_tick is not None:
        lines.append(
            f"- **首失步定位**：tick `{rep.first_divergent_tick}` / 子系统 `{rep.first_divergent_subsystem or 'unknown'}`"
        )
    if rep.slice_digest:
        lines.append(
            f"- **最小复现切片**：`{rep.minimal_repro_slice_path or 'minimal-repro-slice.json'}`（digest: `{rep.slice_digest}`）"
        )
    if run_url:
        lines.append(f"- **CI 运行链接**：{run_url}")
    if artifact_name:
        lines.append(f"- **Artifact**：`{artifact_name}`")
    lines.append("")
    return "\n".join(lines)


def run_triage(
    *,
    summary_payload: dict[str, Any],
    repo: str,
    max_new_issues: int,
    dry_run: bool,
    client: GitHubClient | None,
    search_roots: tuple[pathlib.Path, ...] = (),
    existing_issues: list[ExistingIssue] | None = None,
    commit_sha: str | None = None,
    run_url: str | None = None,
    artifact_name: str | None = None,
) -> dict[str, Any]:
    """Execute deterministic fingerprint triage and return structured action report."""
    if max_new_issues < 0:
        raise ValueError("max_new_issues must be >= 0")

    samples = extract_failure_samples(summary_payload, search_roots=search_roots)
    clusters = cluster_failures(samples)

    farm_id = _opt_str(summary_payload, "farm_id")
    farm_matrix_hash = _opt_str(summary_payload, "farm_matrix_hash")

    if not clusters:
        return {
            "schema_version": SCHEMA_VERSION,
            "status": "clean",
            "repo": repo,
            "dry_run": dry_run,
            "max_new_issues": max_new_issues,
            "farm_id": farm_id,
            "farm_matrix_hash": farm_matrix_hash,
            "summary": {
                "total_samples": 0,
                "cluster_count": 0,
                "created_count": 0,
                "commented_count": 0,
                "rate_limited_count": 0,
            },
            "actions": [],
        }

    open_issues: list[ExistingIssue]
    if existing_issues is not None:
        open_issues = list(existing_issues)
    elif client is not None:
        try:
            open_issues = client.list_open_issues(repo, (LABEL_CRASH, LABEL_DESYNC))
        except RuntimeError:
            if not dry_run:
                raise
            open_issues = []
    else:
        open_issues = []

    fp_to_issue: dict[str, ExistingIssue] = {}
    for issue in sorted(open_issues, key=lambda item: item.number):
        fp = extract_fingerprint_from_issue_body(issue.body)
        if fp and fp not in fp_to_issue:
            fp_to_issue[fp] = issue

    actions: list[dict[str, Any]] = []
    created_count = 0
    commented_count = 0
    rate_limited_count = 0

    for cluster in clusters:
        existing = fp_to_issue.get(cluster.fingerprint)
        if existing is not None:
            comment_body = build_duplicate_comment_body(
                cluster,
                commit_sha=commit_sha,
                run_url=run_url,
                artifact_name=artifact_name,
                farm_matrix_hash=farm_matrix_hash,
            )
            issue_url = existing.url
            if not dry_run and client is not None:
                resp = client.comment_issue(repo, existing.number, comment_body)
                issue_url = str(resp.get("url") or issue_url)
            commented_count += 1
            actions.append(
                {
                    "action": "comment_issue",
                    "dry_run": dry_run,
                    "fingerprint": cluster.fingerprint,
                    "kind": cluster.kind,
                    "scenario": cluster.scenario,
                    "seeds": list(cluster.seeds),
                    "issue_number": existing.number,
                    "issue_url": issue_url,
                    "body": comment_body,
                }
            )
        elif created_count < max_new_issues:
            title = build_issue_title(cluster)
            body = build_issue_body(
                cluster,
                commit_sha=commit_sha,
                run_url=run_url,
                artifact_name=artifact_name,
                farm_id=farm_id,
                farm_matrix_hash=farm_matrix_hash,
            )
            labels = (cluster.label,)
            issue_number: int | None = None
            issue_url = ""
            if not dry_run and client is not None:
                resp = client.create_issue(repo, title, body, labels)
                issue_number = resp.get("number")
                issue_url = str(resp.get("url") or "")
            created_count += 1
            actions.append(
                {
                    "action": "create_issue",
                    "dry_run": dry_run,
                    "fingerprint": cluster.fingerprint,
                    "kind": cluster.kind,
                    "scenario": cluster.scenario,
                    "seeds": list(cluster.seeds),
                    "labels": list(labels),
                    "title": title,
                    "issue_number": issue_number,
                    "issue_url": issue_url,
                    "body": body,
                }
            )
        else:
            rate_limited_count += 1
            actions.append(
                {
                    "action": "rate_limited",
                    "dry_run": dry_run,
                    "fingerprint": cluster.fingerprint,
                    "kind": cluster.kind,
                    "scenario": cluster.scenario,
                    "seeds": list(cluster.seeds),
                    "title": build_issue_title(cluster),
                    "reason": f"max_new_issues limit ({max_new_issues}) reached",
                }
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "status": "triaged",
        "repo": repo,
        "dry_run": dry_run,
        "max_new_issues": max_new_issues,
        "farm_id": farm_id,
        "farm_matrix_hash": farm_matrix_hash,
        "summary": {
            "total_samples": len(samples),
            "cluster_count": len(clusters),
            "created_count": created_count,
            "commented_count": commented_count,
            "rate_limited_count": rate_limited_count,
        },
        "actions": actions,
    }


def _load_existing_issues_file(path: pathlib.Path) -> list[ExistingIssue]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("existing issues JSON must be a list")
    issues: list[ExistingIssue] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        raw_labels = item.get("labels") or []
        labels: list[str] = []
        for lbl in raw_labels:
            if isinstance(lbl, dict) and lbl.get("name"):
                labels.append(str(lbl["name"]))
            elif isinstance(lbl, str):
                labels.append(lbl)
        issues.append(
            ExistingIssue(
                number=int(item["number"]),
                title=str(item.get("title", "")),
                body=str(item.get("body", "")),
                url=str(item.get("url", "")),
                labels=tuple(labels),
            )
        )
    return issues


def _default_run_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    if server and repo and run_id:
        return f"{server}/{repo}/actions/runs/{run_id}"
    return None


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Deduplicate QA replay farm failures by deterministic fingerprint and "
            "create or update GitHub Issues."
        )
    )
    parser.add_argument(
        "--summary-json",
        required=True,
        help="Path to qa-farm merge report JSON (or bisect/DivergenceReport JSON).",
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPO),
        help="Target GitHub repository in owner/repo format.",
    )
    parser.add_argument(
        "--max-new-issues",
        type=int,
        default=DEFAULT_MAX_NEW_ISSUES,
        help="Maximum number of new Issues to create per run (default: 3).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute triage decisions without creating or commenting on GitHub Issues.",
    )
    parser.add_argument(
        "--output-json",
        help="Optional path to write deterministic JSON triage report.",
    )
    parser.add_argument(
        "--artifact-root",
        help="Optional base directory to resolve relative bisect report paths.",
    )
    parser.add_argument(
        "--existing-issues-json",
        help="Optional JSON file of open issues for offline/dry-run deduplication.",
    )
    parser.add_argument(
        "--commit-sha",
        default=os.environ.get("GITHUB_SHA"),
        help="Commit SHA associated with this QA farm run.",
    )
    parser.add_argument(
        "--run-url",
        default=_default_run_url(),
        help="GitHub Actions run URL for linking in Issues and comments.",
    )
    parser.add_argument(
        "--artifact-name",
        default=os.environ.get("QA_FARM_ARTIFACT_NAME"),
        help="Artifact bundle name attached to the workflow run.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    summary_path = pathlib.Path(args.summary_json)
    if not summary_path.is_file():
        print(f"Error: summary JSON not found: {summary_path}", file=sys.stderr)
        return 2

    try:
        summary_payload = json.loads(summary_path.read_text(encoding="utf-8"))
        if not isinstance(summary_payload, dict):
            raise ValueError("summary JSON root must be a JSON object")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: failed to read summary JSON: {exc}", file=sys.stderr)
        return 2

    existing_issues: list[ExistingIssue] | None = None
    if args.existing_issues_json:
        try:
            existing_issues = _load_existing_issues_file(pathlib.Path(args.existing_issues_json))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Error: failed to read existing issues JSON: {exc}", file=sys.stderr)
            return 2

    roots: list[pathlib.Path] = [summary_path.resolve().parent]
    if args.artifact_root:
        roots.insert(0, pathlib.Path(args.artifact_root).resolve())

    client: GitHubClient | None = GhCliGitHubClient()
    try:
        report = run_triage(
            summary_payload=summary_payload,
            repo=args.repo,
            max_new_issues=args.max_new_issues,
            dry_run=args.dry_run,
            client=client,
            search_roots=tuple(roots),
            existing_issues=existing_issues,
            commit_sha=args.commit_sha,
            run_url=args.run_url,
            artifact_name=args.artifact_name,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"Error: triage failed: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output_json:
        out_path = pathlib.Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")

    if report["status"] == "clean":
        return 0

    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
