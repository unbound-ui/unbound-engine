#!/usr/bin/env python3
"""Static PIE participant coverage and rollback test auditor for unbound-engine."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any

SCHEMA_VERSION = 1

REQUIRED_PIE_METHODS: tuple[str, ...] = (
    "participant_name",
    "capture_pie_snapshot",
    "reset_pie_state",
    "restore_pie_snapshot",
    "state_hash",
)

PIE_ROLLBACK_SIGNALS: tuple[str, ...] = (
    "capture_pie_snapshot",
    "reset_pie_state",
    "restore_pie_snapshot",
    "PieSession",
)

PIE_CONTEXT_SIGNALS: tuple[str, ...] = (
    "PieParticipant",
    "PieSession",
    "EnginePieParticipants",
    "capture_pie_snapshot",
    "reset_pie_state",
    "restore_pie_snapshot",
)

CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")

# Match production `impl<...> [path::]PieParticipant for TypeName<...> [where ...] {`
IMPL_PIE_RE = re.compile(
    r"\bimpl\b(?:\s*<[^>]*>)?\s+"
    r"(?:(?:[A-Za-z_][A-Za-z0-9_]*::)+)?PieParticipant\s+for\s+"
    r"(?P<target>[A-Za-z_][A-Za-z0-9_]*(?:\s*<[^>]*>)?)"
    r"[^{;]*\{",
    re.DOTALL,
)

PARTICIPANT_NAME_LITERAL_RE = re.compile(
    r"fn\s+participant_name\s*\([^)]*\)\s*->\s*&'static\s+str\s*\{\s*\"(?P<name>[^\"]+)\"\s*\}",
    re.DOTALL,
)


@dataclasses.dataclass(frozen=True)
class PieParticipantImpl:
    """Single production PieParticipant implementation discovered in a runtime crate."""

    crate: str
    type_name: str
    full_target: str
    path: str
    line: int
    participant_name: str | None
    implemented_methods: tuple[str, ...]
    missing_methods: tuple[str, ...]
    covering_test_files: tuple[str, ...]

    def sort_key(self) -> tuple[str, str, str, int]:
        return (self.crate, self.type_name, self.path, self.line)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "covered": len(self.covering_test_files) > 0,
            "covering_test_files": list(self.covering_test_files),
            "crate": self.crate,
            "full_target": self.full_target,
            "implemented_methods": list(self.implemented_methods),
            "line": self.line,
            "missing_methods": list(self.missing_methods),
            "path": self.path,
            "type_name": self.type_name,
        }
        if self.participant_name is not None:
            payload["participant_name"] = self.participant_name
        return payload


@dataclasses.dataclass(frozen=True)
class Violation:
    """Deterministic PIE coverage or contract violation record."""

    crate: str
    rule: str
    path: str
    line: int
    symbol: str
    message: str

    def sort_key(self) -> tuple[str, str, str, int, str, str]:
        return (self.crate, self.rule, self.path, self.line, self.symbol, self.message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "crate": self.crate,
            "line": self.line,
            "message": self.message,
            "path": self.path,
            "rule": self.rule,
            "symbol": self.symbol,
        }


def _match_raw_string_prefix(source: str, index: int) -> tuple[int, int] | None:
    """Return (prefix_len, hash_count) if a Rust raw string starts at index."""
    n = len(source)
    if index > 0 and (source[index - 1].isalnum() or source[index - 1] == "_"):
        return None
    j = index
    if source[j] in ("b", "c") and j + 1 < n and source[j + 1] == "r":
        j += 2
    elif source[j] == "r":
        j += 1
    else:
        return None
    hashes = 0
    while j < n and source[j] == "#":
        hashes += 1
        j += 1
    if j < n and source[j] == '"':
        return (j - index + 1, hashes)
    return None


def _match_char_literal_len(source: str, index: int) -> int | None:
    """Return length of a Rust char literal starting at index, or None for lifetimes."""
    n = len(source)
    if index + 2 >= n:
        return None
    if source[index + 1] == "\\":
        j = index + 2
        while j < n and source[j] != "\n" and (j - index) <= 12:
            if source[j] == "'":
                return j - index + 1
            j += 1
        return None
    if source[index + 1] not in ("'", "\n") and source[index + 2] == "'":
        return 3
    return None


def strip_rust_comments_and_strings(source: str) -> str:
    """Replace Rust comments, strings, and char literals with spaces while preserving newlines."""
    out: list[str] = []
    n = len(source)
    i = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                c = source[i]
                c2 = source[i + 1] if i + 1 < n else ""
                if c == "/" and c2 == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif c == "*" and c2 == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif c == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        raw_prefix = _match_raw_string_prefix(source, i)
        if raw_prefix is not None:
            prefix_len, hashes = raw_prefix
            out.append(" " * prefix_len)
            i += prefix_len
            closing = '"' + ("#" * hashes)
            while i < n:
                if source.startswith(closing, i):
                    out.append(" " * len(closing))
                    i += len(closing)
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue

        if ch == '"' or (
            ch in ("b", "c")
            and nxt == '"'
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            if ch != '"':
                out.append("  ")
                i += 2
            else:
                out.append(" ")
                i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        if ch == "'":
            char_len = _match_char_literal_len(source, i)
            if char_len is not None:
                for k in range(char_len):
                    out.append("\n" if source[i + k] == "\n" else " ")
                i += char_len
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def _find_matching_brace(text: str, open_brace_idx: int) -> int:
    """Return index of matching '}' for '{' at open_brace_idx, or len(text) - 1."""
    depth = 0
    n = len(text)
    for idx in range(open_brace_idx, n):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return n - 1


def mask_cfg_test_blocks(cleaned: str) -> str:
    """Replace #[cfg(test)] items/blocks with spaces while preserving line numbers."""
    chars = list(cleaned)
    n = len(cleaned)
    pos = 0

    while True:
        match = CFG_TEST_RE.search(cleaned, pos)
        if match is None:
            break
        start = match.start()
        i = match.end()

        # Skip whitespace and stacked outer attributes before the item.
        while i < n:
            while i < n and cleaned[i].isspace():
                i += 1
            if i < n and cleaned[i] == "#":
                bracket_depth = 0
                while i < n:
                    if cleaned[i] == "[":
                        bracket_depth += 1
                    elif cleaned[i] == "]":
                        bracket_depth -= 1
                        if bracket_depth <= 0:
                            i += 1
                            break
                    i += 1
                continue
            break

        # Advance to the item's terminating ';' or matching '}'.
        end = i
        while end < n and cleaned[end] not in ("{", ";"):
            end += 1
        if end < n and cleaned[end] == "{":
            end = _find_matching_brace(cleaned, end) + 1
        elif end < n and cleaned[end] == ";":
            end += 1

        for idx in range(start, min(end, n)):
            if chars[idx] != "\n":
                chars[idx] = " "
        pos = max(end, match.end())

    return "".join(chars)


def _canonical_type_name(raw_target: str) -> str:
    """Strip generic arguments and whitespace from a Rust impl target type."""
    base = raw_target.split("<", 1)[0].strip()
    return base


def extract_pie_impls_from_file(
    crate_name: str,
    rel_path: str,
    source: str,
) -> list[dict[str, Any]]:
    """Extract all production PieParticipant impl blocks from a single Rust file."""
    cleaned = strip_rust_comments_and_strings(source)
    prod_code = mask_cfg_test_blocks(cleaned)
    results: list[dict[str, Any]] = []

    for match in IMPL_PIE_RE.finditer(prod_code):
        open_brace_idx = match.end() - 1
        close_brace_idx = _find_matching_brace(prod_code, open_brace_idx)
        body_clean = prod_code[open_brace_idx : close_brace_idx + 1]
        body_raw = source[open_brace_idx : close_brace_idx + 1]

        line = prod_code[: match.start()].count("\n") + 1
        full_target = re.sub(r"\s+", " ", match.group("target").strip())
        type_name = _canonical_type_name(full_target)

        implemented: list[str] = []
        missing: list[str] = []
        for method in REQUIRED_PIE_METHODS:
            if re.search(rf"\bfn\s+{re.escape(method)}\s*\(", body_clean):
                implemented.append(method)
            else:
                missing.append(method)

        name_match = PARTICIPANT_NAME_LITERAL_RE.search(body_raw)
        participant_name = name_match.group("name") if name_match else None

        results.append(
            {
                "crate": crate_name,
                "full_target": full_target,
                "implemented_methods": tuple(implemented),
                "line": line,
                "missing_methods": tuple(missing),
                "participant_name": participant_name,
                "path": rel_path,
                "type_name": type_name,
            }
        )

    return results


def _collect_runtime_crate_dirs(root: pathlib.Path) -> list[pathlib.Path]:
    """Return sorted crates/unbound-engine-* directories."""
    crates_root = root / "crates"
    if not crates_root.is_dir():
        return []
    return sorted(
        entry
        for entry in crates_root.iterdir()
        if entry.is_dir() and entry.name.startswith("unbound-engine-")
    )


def _scan_integration_test_file(
    rel_path: str,
    source: str,
) -> dict[str, Any]:
    """Analyze an integration test file for PIE context and rollback signals."""
    cleaned = strip_rust_comments_and_strings(source)
    context_signals = sorted(
        sig for sig in PIE_CONTEXT_SIGNALS if re.search(rf"\b{re.escape(sig)}\b", cleaned)
    )
    rollback_signals = sorted(
        sig for sig in PIE_ROLLBACK_SIGNALS if re.search(rf"\b{re.escape(sig)}\b", cleaned)
    )
    return {
        "cleaned": cleaned,
        "context_signals": context_signals,
        "has_pie_context": len(context_signals) > 0,
        "has_rollback_signal": len(rollback_signals) > 0,
        "path": rel_path,
        "rollback_signals": rollback_signals,
    }


def _collect_integration_tests(
    root: pathlib.Path,
    crate_dirs: list[pathlib.Path],
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Collect integration test files per runtime crate and from workspace tests/integration."""
    per_crate: dict[str, list[dict[str, Any]]] = {}
    for crate_dir in crate_dirs:
        tests_int_dir = crate_dir / "tests" / "integration"
        files: list[dict[str, Any]] = []
        if tests_int_dir.is_dir():
            for rs_file in sorted(tests_int_dir.rglob("*.rs")):
                rel_path = rs_file.relative_to(root).as_posix()
                files.append(
                    _scan_integration_test_file(rel_path, rs_file.read_text(encoding="utf-8"))
                )
        per_crate[crate_dir.name] = files

    workspace_tests: list[dict[str, Any]] = []
    workspace_int_dir = root / "tests" / "integration"
    if workspace_int_dir.is_dir():
        for rs_file in sorted(workspace_int_dir.rglob("*.rs")):
            rel_path = rs_file.relative_to(root).as_posix()
            workspace_tests.append(
                _scan_integration_test_file(rel_path, rs_file.read_text(encoding="utf-8"))
            )

    return per_crate, workspace_tests


def run_audit(repo_root: pathlib.Path) -> dict[str, Any]:
    """Run full PIE participant coverage and rollback test audit."""
    resolved_root = repo_root.resolve()
    crate_dirs = _collect_runtime_crate_dirs(resolved_root)
    crate_tests_map, workspace_tests = _collect_integration_tests(resolved_root, crate_dirs)

    violations: list[Violation] = []
    participants: list[PieParticipantImpl] = []
    crate_summaries: list[dict[str, Any]] = []

    total_src_files = 0
    total_integration_files = len(workspace_tests)
    total_pie_integration_files = sum(1 for t in workspace_tests if t["has_pie_context"])

    for crate_dir in crate_dirs:
        crate_name = crate_dir.name
        src_dir = crate_dir / "src"
        raw_impls: list[dict[str, Any]] = []

        if src_dir.is_dir():
            for rs_file in sorted(src_dir.rglob("*.rs")):
                total_src_files += 1
                rel_path = rs_file.relative_to(resolved_root).as_posix()
                source = rs_file.read_text(encoding="utf-8")
                raw_impls.extend(extract_pie_impls_from_file(crate_name, rel_path, source))

        crate_tests = crate_tests_map.get(crate_name, [])
        total_integration_files += len(crate_tests)
        pie_crate_tests = [t for t in crate_tests if t["has_pie_context"]]
        rollback_crate_tests = [t for t in crate_tests if t["has_rollback_signal"]]
        total_pie_integration_files += len(pie_crate_tests)

        candidate_rollback_tests = rollback_crate_tests + [
            t for t in workspace_tests if t["has_rollback_signal"]
        ]

        # Check duplicate impls for the same (crate, type_name)
        seen_types: dict[str, list[dict[str, Any]]] = {}
        for item in raw_impls:
            seen_types.setdefault(item["type_name"], []).append(item)
        for type_name in sorted(seen_types):
            entries = seen_types[type_name]
            if len(entries) > 1:
                for dup in entries[1:]:
                    violations.append(
                        Violation(
                            crate=crate_name,
                            rule="duplicate_pie_participant_impl",
                            path=dup["path"],
                            line=dup["line"],
                            symbol=type_name,
                            message=(
                                f"Duplicate PieParticipant implementation for '{type_name}' "
                                f"in crate '{crate_name}' (first defined at {entries[0]['path']}:{entries[0]['line']})."
                            ),
                        )
                    )

        crate_participants: list[PieParticipantImpl] = []
        for item in sorted(raw_impls, key=lambda x: (x["type_name"], x["path"], x["line"])):
            type_name = item["type_name"]
            if item["missing_methods"]:
                violations.append(
                    Violation(
                        crate=crate_name,
                        rule="missing_pie_trait_method",
                        path=item["path"],
                        line=item["line"],
                        symbol=type_name,
                        message=(
                            f"PieParticipant impl for '{type_name}' is missing required methods: "
                            f"{', '.join(item['missing_methods'])}."
                        ),
                    )
                )

            covering_files = sorted(
                t["path"]
                for t in candidate_rollback_tests
                if re.search(rf"\b{re.escape(type_name)}\b", t["cleaned"])
            )

            record = PieParticipantImpl(
                crate=crate_name,
                type_name=type_name,
                full_target=item["full_target"],
                path=item["path"],
                line=item["line"],
                participant_name=item["participant_name"],
                implemented_methods=item["implemented_methods"],
                missing_methods=item["missing_methods"],
                covering_test_files=tuple(covering_files),
            )
            crate_participants.append(record)
            participants.append(record)

            if not covering_files:
                violations.append(
                    Violation(
                        crate=crate_name,
                        rule="uncovered_pie_participant",
                        path=item["path"],
                        line=item["line"],
                        symbol=type_name,
                        message=(
                            f"PieParticipant '{type_name}' in '{crate_name}' is not covered by any "
                            "PIE rollback integration test under tests/integration/**."
                        ),
                    )
                )

        if crate_participants and not candidate_rollback_tests:
            violations.append(
                Violation(
                    crate=crate_name,
                    rule="missing_pie_integration_tests",
                    path=f"crates/{crate_name}/tests/integration",
                    line=0,
                    symbol=crate_name,
                    message=(
                        f"Runtime crate '{crate_name}' implements {len(crate_participants)} "
                        "PieParticipant type(s) but has no PIE rollback integration tests."
                    ),
                )
            )
        elif pie_crate_tests and not rollback_crate_tests:
            violations.append(
                Violation(
                    crate=crate_name,
                    rule="missing_rollback_lifecycle_assertion",
                    path=pie_crate_tests[0]["path"],
                    line=0,
                    symbol=crate_name,
                    message=(
                        f"PIE integration tests in '{crate_name}' reference PieParticipant "
                        "but do not exercise capture_pie_snapshot/reset_pie_state/restore_pie_snapshot."
                    ),
                )
            )

        crate_summaries.append(
            {
                "covered_participant_count": sum(
                    1 for p in crate_participants if p.covering_test_files
                ),
                "crate": crate_name,
                "integration_test_files": [t["path"] for t in crate_tests],
                "participant_count": len(crate_participants),
                "participants": [p.type_name for p in crate_participants],
                "pie_integration_test_files": [t["path"] for t in pie_crate_tests],
                "rollback_integration_test_files": [t["path"] for t in rollback_crate_tests],
            }
        )

    participants.sort(key=lambda item: item.sort_key())
    violations.sort(key=lambda item: item.sort_key())
    crate_summaries.sort(key=lambda item: item["crate"])

    ok = len(violations) == 0
    return {
        "crates": crate_summaries,
        "ok": ok,
        "participants": [item.to_dict() for item in participants],
        "schema_version": SCHEMA_VERSION,
        "status": "ok" if ok else "failed",
        "summary": {
            "covered_participant_count": sum(
                1 for item in participants if item.covering_test_files
            ),
            "crate_count": len(crate_summaries),
            "crates_with_pie_count": sum(
                1 for item in crate_summaries if item["participant_count"] > 0
            ),
            "integration_test_file_count": total_integration_files,
            "participant_count": len(participants),
            "pie_integration_test_file_count": total_pie_integration_files,
            "source_file_count": total_src_files,
            "violation_count": len(violations),
        },
        "violations": [item.to_dict() for item in violations],
        "workspace_integration_test_files": [t["path"] for t in workspace_tests],
    }


def format_json_report(report: dict[str, Any]) -> str:
    """Format audit report as byte-deterministic JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def format_text_report(report: dict[str, Any]) -> str:
    """Format audit report as a human-readable diagnostic summary."""
    summary = report["summary"]
    lines = [
        (
            "PIE participant coverage audit: "
            f"{summary['crate_count']} runtime crates, "
            f"{summary['participant_count']} PieParticipant impls "
            f"({summary['covered_participant_count']} covered), "
            f"{summary['pie_integration_test_file_count']} PIE integration test files, "
            f"{summary['violation_count']} violations."
        )
    ]
    for item in report["violations"]:
        loc = f"{item['path']}:{item['line']}" if item["line"] > 0 else item["path"]
        lines.append(f"  [ERROR] {loc} ({item['rule']}): {item['message']}")
    if report["ok"]:
        lines.append("PASS: all runtime PieParticipant implementations have rollback integration coverage.")
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    default_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Static PIE participant coverage auditor for crates/unbound-engine-*/src/** "
            "and tests/integration/**."
        )
    )
    parser.add_argument(
        "--repo-root",
        "--root",
        dest="repo_root",
        type=pathlib.Path,
        default=default_root,
        help="Repository root directory to scan (default: repo root).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit byte-deterministic JSON report to stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on pass and 1 on violations."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = run_audit(args.repo_root)
    if args.json:
        sys.stdout.write(format_json_report(report))
    else:
        sys.stdout.write(format_text_report(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
