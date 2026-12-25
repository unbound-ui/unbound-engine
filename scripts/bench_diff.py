#!/usr/bin/env python3
"""Compare two headless benchmark JSON reports (P50/P95/P99) and detect regressions."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import sys
from typing import Any

SCHEMA_VERSION = 1

# 与 crates/unbound-engine-core/src/perf.rs 默认预算阈值保持一致
DEFAULT_WARN_PCT = 25.0
DEFAULT_FAIL_PCT = 50.0
DEFAULT_METRICS = ("p50", "p95", "p99")

METRIC_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "p50": ("p50_us", "p50"),
    "p95": ("p95_us", "p95"),
    "p99": ("p99_us", "p99"),
}

STATUS_SEVERITY: dict[str, int] = {
    "pass": 0,
    "warn": 1,
    "fail": 2,
}


@dataclasses.dataclass(frozen=True)
class BenchSample:
    """Normalized benchmark latency percentiles in microseconds."""

    name: str
    p50_us: float
    p95_us: float
    p99_us: float
    hard_max_p95_us: float | None = None
    warn_regression_pct: float | None = None
    fail_regression_pct: float | None = None

    def get_metric(self, metric: str) -> float:
        """Return value in microseconds for p50/p95/p99."""
        if metric == "p50":
            return self.p50_us
        if metric == "p95":
            return self.p95_us
        if metric == "p99":
            return self.p99_us
        raise ValueError(f"unsupported metric: {metric}")


def _extract_number(raw: dict[str, Any], aliases: tuple[str, ...], bench_name: str) -> float:
    """Extract a non-negative numeric latency value from candidate field aliases."""
    for key in aliases:
        if key in raw:
            value = raw[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"benchmark '{bench_name}' field '{key}' must be a number")
            if value < 0:
                raise ValueError(f"benchmark '{bench_name}' field '{key}' must be non-negative")
            return float(value)
    raise ValueError(
        f"benchmark '{bench_name}' missing required latency field ({'/'.join(aliases)})"
    )


def _extract_optional_number(raw: dict[str, Any], key: str, bench_name: str) -> float | None:
    """Extract an optional non-negative numeric threshold field."""
    if key not in raw or raw[key] is None:
        return None
    value = raw[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"benchmark '{bench_name}' field '{key}' must be a non-negative number")
    return float(value)


def parse_benchmark_payload(payload: Any) -> dict[str, BenchSample]:
    """Parse supported headless benchmark JSON payloads into a sorted name map."""
    if not isinstance(payload, dict):
        raise ValueError("benchmark JSON root must be an object")

    raw_items: dict[str, dict[str, Any]] = {}

    # 兼容三种结构：{"benchmarks": {...}}, {"metrics": [...]}, 或扁平字典 {"bench_a": {...}}
    if isinstance(payload.get("benchmarks"), dict):
        for name, entry in payload["benchmarks"].items():
            if not isinstance(entry, dict):
                raise ValueError(f"benchmark '{name}' entry must be an object")
            raw_items[str(name)] = entry
    elif isinstance(payload.get("benchmarks"), list):
        for idx, entry in enumerate(payload["benchmarks"]):
            if not isinstance(entry, dict):
                raise ValueError(f"benchmarks[{idx}] entry must be an object")
            name = entry.get("name") or entry.get("metric_name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"benchmarks[{idx}] missing string 'name' or 'metric_name'")
            raw_items[name] = entry
    elif isinstance(payload.get("metrics"), list):
        for idx, entry in enumerate(payload["metrics"]):
            if not isinstance(entry, dict):
                raise ValueError(f"metrics[{idx}] entry must be an object")
            name = entry.get("name") or entry.get("metric_name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"metrics[{idx}] missing string 'name' or 'metric_name'")
            raw_items[name] = entry
    else:
        for name, entry in payload.items():
            if isinstance(entry, dict) and any(
                alias in entry
                for aliases in METRIC_FIELD_ALIASES.values()
                for alias in aliases
            ):
                raw_items[str(name)] = entry

    parsed: dict[str, BenchSample] = {}
    for name in sorted(raw_items.keys()):
        entry = raw_items[name]
        parsed[name] = BenchSample(
            name=name,
            p50_us=_extract_number(entry, METRIC_FIELD_ALIASES["p50"], name),
            p95_us=_extract_number(entry, METRIC_FIELD_ALIASES["p95"], name),
            p99_us=_extract_number(entry, METRIC_FIELD_ALIASES["p99"], name),
            hard_max_p95_us=_extract_optional_number(entry, "hard_max_p95_us", name),
            warn_regression_pct=_extract_optional_number(entry, "warn_regression_pct", name),
            fail_regression_pct=_extract_optional_number(entry, "fail_regression_pct", name),
        )
    return parsed


def load_benchmark_file(path: pathlib.Path) -> dict[str, BenchSample]:
    """Load and parse a benchmark JSON file."""
    with path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    return parse_benchmark_payload(payload)


def _evaluate_metric(
    base_val: float,
    cand_val: float,
    warn_pct: float,
    fail_pct: float,
    min_delta_us: float,
) -> dict[str, Any]:
    """Compute delta, regression percentage, and status for a single percentile."""
    delta_us = round(cand_val - base_val, 3)

    if base_val == 0.0:
        if cand_val == 0.0:
            delta_pct: float | None = 0.0
            status = "pass"
        elif delta_us <= min_delta_us:
            delta_pct = None
            status = "pass"
        else:
            delta_pct = None
            status = "fail"
    else:
        raw_pct = (cand_val - base_val) * 100.0 / base_val
        delta_pct = round(raw_pct, 2)
        if cand_val <= base_val or delta_us <= min_delta_us:
            status = "pass"
        elif raw_pct > fail_pct:
            status = "fail"
        elif raw_pct > warn_pct:
            status = "warn"
        else:
            status = "pass"

    return {
        "baseline_us": round(base_val, 3),
        "candidate_us": round(cand_val, 3),
        "delta_us": delta_us,
        "delta_pct": delta_pct,
        "status": status,
    }


def compare_benchmarks(
    baseline: dict[str, BenchSample],
    candidate: dict[str, BenchSample],
    *,
    warn_pct: float = DEFAULT_WARN_PCT,
    fail_pct: float = DEFAULT_FAIL_PCT,
    min_delta_us: float = 0.0,
    checked_metrics: tuple[str, ...] = DEFAULT_METRICS,
    fail_on_missing: bool = False,
) -> dict[str, Any]:
    """Compare baseline and candidate benchmarks and produce a deterministic report."""
    if warn_pct < 0 or fail_pct < 0:
        raise ValueError("thresholds warn_pct and fail_pct must be non-negative")
    if warn_pct > fail_pct:
        raise ValueError("warn_pct must not exceed fail_pct")
    if min_delta_us < 0:
        raise ValueError("min_delta_us must be non-negative")

    checked_set = set(checked_metrics)
    for metric in checked_set:
        if metric not in METRIC_FIELD_ALIASES:
            raise ValueError(f"unsupported metric '{metric}'; expected one of p50, p95, p99")

    base_names = set(baseline.keys())
    cand_names = set(candidate.keys())
    common_names = sorted(base_names & cand_names)
    added_names = sorted(cand_names - base_names)
    removed_names = sorted(base_names - cand_names)

    results: list[dict[str, Any]] = []
    pass_count = 0
    warn_count = 0
    fail_count = 0

    for name in common_names:
        base = baseline[name]
        cand = candidate[name]
        eff_warn = base.warn_regression_pct if base.warn_regression_pct is not None else warn_pct
        eff_fail = base.fail_regression_pct if base.fail_regression_pct is not None else fail_pct

        metric_diffs: dict[str, dict[str, Any]] = {}
        reasons: list[str] = []
        worst_status = "pass"

        for metric in DEFAULT_METRICS:
            diff = _evaluate_metric(
                base.get_metric(metric),
                cand.get_metric(metric),
                eff_warn,
                eff_fail,
                min_delta_us,
            )
            diff["checked"] = metric in checked_set
            metric_diffs[metric] = diff
            if metric in checked_set and STATUS_SEVERITY[diff["status"]] > STATUS_SEVERITY[worst_status]:
                worst_status = diff["status"]
            if metric in checked_set and diff["status"] in ("warn", "fail"):
                pct_text = (
                    "inf%" if diff["delta_pct"] is None else f"{diff['delta_pct']:+.2f}%"
                )
                threshold = eff_fail if diff["status"] == "fail" else eff_warn
                reasons.append(
                    f"{metric} regressed {pct_text} ({diff['baseline_us']}us -> "
                    f"{diff['candidate_us']}us, threshold > {threshold}%)"
                )

        # 检查可选的绝对硬上限 hard_max_p95_us
        hard_max = base.hard_max_p95_us
        if hard_max is not None and cand.p95_us > hard_max:
            worst_status = "fail"
            reasons.append(
                f"p95 {round(cand.p95_us, 3)}us exceeded hard_max_p95_us {round(hard_max, 3)}us"
            )

        if worst_status == "fail":
            fail_count += 1
        elif worst_status == "warn":
            warn_count += 1
        else:
            pass_count += 1

        results.append(
            {
                "name": name,
                "status": worst_status,
                "metrics": metric_diffs,
                "reasons": reasons,
            }
        )

    overall_status = "pass"
    if fail_count > 0 or (fail_on_missing and removed_names):
        overall_status = "fail"
    elif warn_count > 0:
        overall_status = "warn"

    return {
        "schema_version": SCHEMA_VERSION,
        "status": overall_status,
        "thresholds": {
            "warn_pct": warn_pct,
            "fail_pct": fail_pct,
            "min_delta_us": min_delta_us,
            "checked_metrics": list(checked_metrics),
            "fail_on_missing": fail_on_missing,
        },
        "summary": {
            "compared_count": len(common_names),
            "pass_count": pass_count,
            "warn_count": warn_count,
            "fail_count": fail_count,
            "added_count": len(added_names),
            "removed_count": len(removed_names),
        },
        "benchmarks": results,
        "added": added_names,
        "removed": removed_names,
    }


def _fmt_us(value: float) -> str:
    """Format microsecond number cleanly without trailing .0 noise."""
    if float(value).is_integer():
        return f"{int(value)}us"
    return f"{value:.3f}".rstrip("0").rstrip(".") + "us"


def _fmt_metric_cell(metric_diff: dict[str, Any]) -> str:
    """Format a single Markdown table cell for a percentile comparison."""
    base_s = _fmt_us(metric_diff["baseline_us"])
    cand_s = _fmt_us(metric_diff["candidate_us"])
    pct = metric_diff["delta_pct"]
    pct_s = "+inf%" if pct is None else f"{pct:+.2f}%"
    return f"{base_s} -> {cand_s} ({pct_s})"


def format_markdown_report(report: dict[str, Any]) -> str:
    """Render benchmark diff report into deterministic Markdown."""
    summary = report["summary"]
    thresholds = report["thresholds"]
    checked_str = ", ".join(m.upper() for m in thresholds["checked_metrics"])

    lines = [
        f"# Benchmark Diff Report ({report['status'].upper()})",
        "",
        (
            f"- Thresholds: warn > `{thresholds['warn_pct']}%`, "
            f"fail > `{thresholds['fail_pct']}%`, "
            f"min_delta_us = `{thresholds['min_delta_us']}`, "
            f"checked = `{checked_str}`"
        ),
        (
            f"- Summary: `{summary['compared_count']}` compared "
            f"(`{summary['pass_count']}` pass, `{summary['warn_count']}` warn, "
            f"`{summary['fail_count']}` fail), "
            f"`{summary['added_count']}` added, `{summary['removed_count']}` removed"
        ),
        "",
        "| Benchmark | Status | P50 | P95 | P99 |",
        "| --- | --- | --- | --- | --- |",
    ]

    for row in report["benchmarks"]:
        metrics = row["metrics"]
        lines.append(
            f"| `{row['name']}` | {row['status'].upper()} | "
            f"{_fmt_metric_cell(metrics['p50'])} | "
            f"{_fmt_metric_cell(metrics['p95'])} | "
            f"{_fmt_metric_cell(metrics['p99'])} |"
        )

    flagged = [row for row in report["benchmarks"] if row["reasons"]]
    if flagged:
        lines.append("")
        lines.append("## Findings")
        lines.append("")
        for row in flagged:
            for reason in row["reasons"]:
                lines.append(f"- `{row['name']}` [{row['status'].upper()}]: {reason}")

    if report["added"]:
        lines.append("")
        lines.append(
            "## Added Benchmarks\n\n"
            + "\n".join(f"- `{name}`" for name in report["added"])
        )

    if report["removed"]:
        lines.append("")
        lines.append(
            "## Removed Benchmarks\n\n"
            + "\n".join(f"- `{name}`" for name in report["removed"])
        )

    return "\n".join(lines) + "\n"


def format_json_report(report: dict[str, Any]) -> str:
    """Serialize report into canonical deterministic JSON."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Compare two headless benchmark JSON files (P50/P95/P99) for regressions."
    )
    parser.add_argument("baseline", help="Path to baseline benchmark JSON file.")
    parser.add_argument("candidate", help="Path to candidate benchmark JSON file.")
    parser.add_argument(
        "--warn-pct",
        type=float,
        default=DEFAULT_WARN_PCT,
        help=f"Warning regression threshold in percent (default: {DEFAULT_WARN_PCT}).",
    )
    parser.add_argument(
        "--fail-pct",
        type=float,
        default=DEFAULT_FAIL_PCT,
        help=f"Failure regression threshold in percent (default: {DEFAULT_FAIL_PCT}).",
    )
    parser.add_argument(
        "--min-delta-us",
        type=float,
        default=0.0,
        help="Minimum absolute regression in microseconds before triggering warn/fail.",
    )
    parser.add_argument(
        "--metrics",
        default="p50,p95,p99",
        help="Comma-separated percentiles to evaluate for regressions (default: p50,p95,p99).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        dest="output_format",
        help="Report format (default: markdown).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_flag",
        help="Shortcut for --format json.",
    )
    parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Return non-zero exit code when overall status is warn.",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Return non-zero exit code if baseline benchmarks are missing from candidate.",
    )
    parser.add_argument(
        "--output",
        help="Optional file path to write the rendered report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning 0 on pass, 1 on regression, 2 on usage/input error."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    checked_metrics = tuple(
        part.strip().lower() for part in args.metrics.split(",") if part.strip()
    )
    if not checked_metrics:
        print("Error: --metrics must specify at least one percentile.", file=sys.stderr)
        return 2

    try:
        baseline = load_benchmark_file(pathlib.Path(args.baseline))
        candidate = load_benchmark_file(pathlib.Path(args.candidate))
        report = compare_benchmarks(
            baseline,
            candidate,
            warn_pct=args.warn_pct,
            fail_pct=args.fail_pct,
            min_delta_us=args.min_delta_us,
            checked_metrics=checked_metrics,
            fail_on_missing=args.fail_on_missing,
        )
    except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    use_json = args.json_flag or args.output_format == "json"
    rendered = format_json_report(report) if use_json else format_markdown_report(report)
    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)

    if report["status"] == "fail":
        return 1
    if report["status"] == "warn" and args.fail_on_warn:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
