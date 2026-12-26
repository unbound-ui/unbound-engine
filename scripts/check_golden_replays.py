#!/usr/bin/env python3
"""Deterministic golden .replay file and reference integrity auditor."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import re
import struct
import sys
from typing import Any

SCHEMA_VERSION = 1

# Binary header constants matching crates/unbound-engine-input/src/replay.rs.
REPLAY_MAGIC = b"UBRPLY01"
SUPPORTED_VERSIONS: frozenset[int] = frozenset({1, 2})
PREFERRED_VERSION = 2
MIN_REPLAY_BYTES = len(REPLAY_MAGIC) + 2 + 8  # magic (8) + version (2) + checksum (8)

# 64-bit FNV-1a constants matching DeterministicHasher in unbound-engine-core.
FNV1A_OFFSET_BASIS = 0xCBF29CE484222325
FNV1A_PRIME = 0x0100000001B3
U64_MASK = (1 << 64) - 1

# Directories skipped during repository traversal.
SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "__pycache__",
        "node_modules",
        "target",
    }
)

# Concrete path-like .replay references (e.g. crates/.../foo.replay, examples/.../bar.replay).
PATH_REPLAY_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./:<>*?\\-])"
    r"([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.replay)"
    r"(?![A-Za-z0-9_.-])"
)

# Bare golden replay filename references (e.g. diorama_golden.replay, swarm_golden.replay).
GOLDEN_BASENAME_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./:<>*?\\-])"
    r"([A-Za-z0-9][A-Za-z0-9_.-]*_golden\.replay)"
    r"(?![A-Za-z0-9_.-])"
)

# Explicit inline/preceding comment opt-out for dynamic/temp-dir replay path literals in tests
# (requires a non-empty reason, e.g. `// replay-ref-allow: scaffolded temp project fixture`).
REPLAY_REF_ALLOW_RE = re.compile(r"//[^\n]*replay-ref-allow:\s*\S")


@dataclasses.dataclass(frozen=True)
class ReplayViolation:
    """Deterministic audit violation for a replay file or reference."""

    rule: str
    severity: str
    path: str
    line: int | None
    target: str
    message: str

    def sort_key(self) -> tuple[str, int, str, str, str, str]:
        """Return a stable ordering key for byte-deterministic output."""
        return (
            self.path,
            -1 if self.line is None else self.line,
            self.severity,
            self.rule,
            self.target,
            self.message,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize violation into a JSON-compatible dictionary."""
        return {
            "line": self.line,
            "message": self.message,
            "path": self.path,
            "rule": self.rule,
            "severity": self.severity,
            "target": self.target,
        }


def fnv1a_64(data: bytes) -> int:
    """Compute the 64-bit FNV-1a digest matching DeterministicHasher."""
    state = FNV1A_OFFSET_BASIS
    for byte in data:
        state ^= byte
        state = (state * FNV1A_PRIME) & U64_MASK
    return state


def _read_u32_string(payload: bytes, offset: int) -> tuple[str, int] | None:
    """Decode a little-endian u32 length-prefixed UTF-8 string."""
    if offset + 4 > len(payload):
        return None
    (str_len,) = struct.unpack_from("<I", payload, offset)
    offset += 4
    if offset + str_len > len(payload):
        return None
    try:
        text = payload[offset : offset + str_len].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text, offset + str_len


def inspect_replay_file(
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    strict: bool = False,
) -> tuple[dict[str, Any], list[ReplayViolation]]:
    """Inspect a single .replay binary file and return (record, violations)."""
    rel_path = file_path.relative_to(repo_root).as_posix()
    raw = file_path.read_bytes()
    size_bytes = len(raw)
    sha256_hex = hashlib.sha256(raw).hexdigest()
    violations: list[ReplayViolation] = []

    record: dict[str, Any] = {
        "checksum_valid": False,
        "engine_version": None,
        "final_tick": None,
        "format_version": None,
        "magic_valid": False,
        "map_id": None,
        "path": rel_path,
        "seed": None,
        "sha256": sha256_hex,
        "size_bytes": size_bytes,
        "status": "ok",
        "tick_hz": None,
    }

    if size_bytes == 0:
        record["status"] = "error"
        violations.append(
            ReplayViolation(
                rule="empty_replay_file",
                severity="error",
                path=rel_path,
                line=None,
                target=rel_path,
                message="Golden replay file is empty (0 bytes).",
            )
        )
        return record, violations

    if size_bytes < MIN_REPLAY_BYTES:
        record["status"] = "error"
        violations.append(
            ReplayViolation(
                rule="truncated_replay_header",
                severity="error",
                path=rel_path,
                line=None,
                target=rel_path,
                message=(
                    f"Replay file is too small ({size_bytes} bytes); "
                    f"minimum valid size is {MIN_REPLAY_BYTES} bytes."
                ),
            )
        )
        return record, violations

    magic = raw[: len(REPLAY_MAGIC)]
    if magic != REPLAY_MAGIC:
        record["status"] = "error"
        violations.append(
            ReplayViolation(
                rule="invalid_replay_magic",
                severity="error",
                path=rel_path,
                line=None,
                target=rel_path,
                message=(
                    f"Invalid replay magic header: expected {REPLAY_MAGIC!r}, "
                    f"got {magic!r}."
                ),
            )
        )
        return record, violations

    record["magic_valid"] = True
    (format_version,) = struct.unpack_from("<H", raw, len(REPLAY_MAGIC))
    record["format_version"] = format_version

    if format_version not in SUPPORTED_VERSIONS:
        record["status"] = "error"
        violations.append(
            ReplayViolation(
                rule="unsupported_replay_version",
                severity="error",
                path=rel_path,
                line=None,
                target=rel_path,
                message=(
                    f"Unsupported replay format version {format_version}; "
                    f"supported versions are {sorted(SUPPORTED_VERSIONS)}."
                ),
            )
        )
        return record, violations

    if strict and format_version != PREFERRED_VERSION:
        violations.append(
            ReplayViolation(
                rule="legacy_replay_version",
                severity="error",
                path=rel_path,
                line=None,
                target=rel_path,
                message=(
                    f"Strict mode requires replay format v{PREFERRED_VERSION}, "
                    f"found legacy v{format_version}."
                ),
            )
        )

    # Validate trailing 64-bit FNV-1a checksum over payload.
    payload = raw[:-8]
    (stored_checksum,) = struct.unpack_from("<Q", raw, size_bytes - 8)
    computed_checksum = fnv1a_64(payload)
    if stored_checksum != computed_checksum:
        record["status"] = "error"
        violations.append(
            ReplayViolation(
                rule="replay_checksum_mismatch",
                severity="error",
                path=rel_path,
                line=None,
                target=rel_path,
                message=(
                    f"FNV-1a checksum mismatch: stored 0x{stored_checksum:016x}, "
                    f"computed 0x{computed_checksum:016x}."
                ),
            )
        )
    else:
        record["checksum_valid"] = True

    # Decode core header metadata fields for deterministic reporting.
    offset = len(REPLAY_MAGIC) + 2
    header_ok = False
    if offset + 8 <= len(payload):
        (seed,) = struct.unpack_from("<Q", payload, offset)
        offset += 8
        eng_pair = _read_u32_string(payload, offset)
        if eng_pair is not None:
            engine_version, offset = eng_pair
            map_pair = _read_u32_string(payload, offset)
            if map_pair is not None:
                map_id, offset = map_pair
                if offset + 36 <= len(payload):
                    tick_hz, _init_hash, _cp_interval, final_tick, _final_hash = (
                        struct.unpack_from("<IQQQQ", payload, offset)
                    )
                    record["seed"] = seed
                    record["engine_version"] = engine_version
                    record["map_id"] = map_id
                    record["tick_hz"] = tick_hz
                    record["final_tick"] = final_tick
                    header_ok = True

    if not header_ok:
        record["status"] = "error"
        violations.append(
            ReplayViolation(
                rule="corrupt_replay_header",
                severity="error",
                path=rel_path,
                line=None,
                target=rel_path,
                message="Failed to decode replay header metadata fields before EOF.",
            )
        )

    if violations:
        record["status"] = "error"
    return record, violations


def discover_replay_files(repo_root: pathlib.Path) -> list[pathlib.Path]:
    """Recursively discover all .replay files in deterministic sorted order."""
    found: list[pathlib.Path] = []
    for path in repo_root.rglob("*.replay"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo_root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        found.append(path)
    found.sort(key=lambda item: item.relative_to(repo_root).as_posix())
    return found


def discover_reference_sources(repo_root: pathlib.Path) -> list[pathlib.Path]:
    """Collect documentation, test, and example files that may reference .replay files."""
    candidates: set[pathlib.Path] = set()

    readme = repo_root / "README.md"
    if readme.is_file():
        candidates.add(readme)

    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        for path in docs_dir.rglob("*.md"):
            if path.is_file():
                candidates.add(path)

    for top_dir_name in ("crates", "examples"):
        top_dir = repo_root / top_dir_name
        if not top_dir.is_dir():
            continue
        for path in top_dir.rglob("*.rs"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(repo_root).parts
            if any(part in SKIP_DIRS for part in rel_parts):
                continue
            if (
                top_dir_name == "examples"
                or "tests" in rel_parts
                or "examples" in rel_parts
            ):
                candidates.add(path)

    return sorted(candidates, key=lambda item: item.relative_to(repo_root).as_posix())


def _find_nearest_crate_root(
    source_path: pathlib.Path,
    repo_root: pathlib.Path,
) -> pathlib.Path | None:
    """Walk upward from source_path to find the enclosing crate directory with Cargo.toml."""
    current = source_path.parent
    while True:
        if (current / "Cargo.toml").is_file() and current != repo_root:
            return current
        if current == repo_root or current.parent == current:
            return None
        current = current.parent


def _resolve_path_reference(
    ref_target: str,
    source_path: pathlib.Path,
    repo_root: pathlib.Path,
) -> pathlib.Path | None:
    """Resolve a path-like .replay reference against repo root, source dir, or crate root."""
    candidates: list[pathlib.Path] = [
        repo_root / ref_target,
        source_path.parent / ref_target,
    ]
    crate_root = _find_nearest_crate_root(source_path, repo_root)
    if crate_root is not None:
        candidates.append(crate_root / ref_target)

    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(repo_root.resolve())
        except (OSError, ValueError):
            continue
        if resolved.is_file():
            return resolved
    return None


def _find_markdown_inline_code_spans(line: str) -> list[tuple[int, int]]:
    """Return (start, end) character index ranges of Markdown inline code spans."""
    spans: list[tuple[int, int]] = []
    idx = 0
    length = len(line)
    while idx < length:
        if line[idx] != "`":
            idx += 1
            continue
        tick_end = idx
        while tick_end < length and line[tick_end] == "`":
            tick_end += 1
        tick_count = tick_end - idx
        search_pos = tick_end
        closing_start = -1
        while search_pos < length:
            next_tick = line.find("`", search_pos)
            if next_tick == -1:
                break
            close_end = next_tick
            while close_end < length and line[close_end] == "`":
                close_end += 1
            if close_end - next_tick == tick_count:
                closing_start = next_tick
                break
            search_pos = close_end
        if closing_start != -1:
            spans.append((tick_end, closing_start))
            idx = closing_start + tick_count
        else:
            idx = tick_end
    return spans


def check_replay_references(
    repo_root: pathlib.Path,
    discovered_replays: list[pathlib.Path],
) -> tuple[list[dict[str, Any]], list[ReplayViolation]]:
    """Verify that golden replay paths referenced in docs, tests, and examples exist."""
    discovered_by_name: dict[str, list[str]] = {}
    for replay_path in discovered_replays:
        rel_posix = replay_path.relative_to(repo_root).as_posix()
        discovered_by_name.setdefault(replay_path.name, []).append(rel_posix)

    source_files = discover_reference_sources(repo_root)
    references: list[dict[str, Any]] = []
    violations: list[ReplayViolation] = []
    seen_entries: set[tuple[str, int, str]] = set()

    fence_re = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")

    for source_path in source_files:
        rel_source = source_path.relative_to(repo_root).as_posix()
        is_markdown = source_path.suffix.lower() == ".md"
        try:
            content = source_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        in_fence = False
        fence_char = ""
        fence_len = 0
        lines = content.splitlines()

        for line_no, line in enumerate(lines, start=1):
            if is_markdown:
                fence_match = fence_re.match(line)
                if fence_match:
                    marker = fence_match.group(1)
                    if not in_fence:
                        in_fence = True
                        fence_char = marker[0]
                        fence_len = len(marker)
                    elif marker[0] == fence_char and len(marker) >= fence_len:
                        in_fence = False
                        fence_char = ""
                        fence_len = 0
                    continue

            if not is_markdown:
                prev_line = lines[line_no - 2] if line_no >= 2 else ""
                if REPLAY_REF_ALLOW_RE.search(line) or (
                    prev_line.lstrip().startswith("//")
                    and REPLAY_REF_ALLOW_RE.search(prev_line)
                ):
                    continue

            inline_code_spans = (
                _find_markdown_inline_code_spans(line)
                if (is_markdown and not in_fence)
                else []
            )

            # Track spans already matched by path-like references on this line.
            matched_spans: list[tuple[int, int]] = []
            for match in PATH_REPLAY_REF_RE.finditer(line):
                target = match.group(1)
                if "://" in line[max(0, match.start() - 8) : match.start() + 3]:
                    continue
                matched_spans.append((match.start(1), match.end(1)))
                normalized_target = target.lstrip("./")
                # Skip ephemeral build output paths (e.g. target/ci/candidate.replay).
                if normalized_target.startswith("target/"):
                    continue
                # Skip illustrative project-relative './...' CLI examples inside Markdown
                # fenced code blocks or inline code spans, while still validating
                # workspace-rooted fixture paths (e.g. './crates/...', './examples/...').
                in_inline_code = any(
                    s <= match.start(1) and match.end(1) <= e
                    for s, e in inline_code_spans
                )
                if (
                    is_markdown
                    and (in_fence or in_inline_code)
                    and target.startswith("./")
                    and not normalized_target.startswith(("crates/", "examples/"))
                ):
                    continue
                key = (rel_source, line_no, target)
                if key in seen_entries:
                    continue
                seen_entries.add(key)

                resolved = _resolve_path_reference(target, source_path, repo_root)
                exists = resolved is not None
                resolved_rel = (
                    resolved.relative_to(repo_root.resolve()).as_posix()
                    if resolved is not None
                    else None
                )
                references.append(
                    {
                        "exists": exists,
                        "line": line_no,
                        "resolved_path": resolved_rel,
                        "source": rel_source,
                        "target": target,
                    }
                )
                if not exists:
                    violations.append(
                        ReplayViolation(
                            rule="broken_replay_reference",
                            severity="error",
                            path=rel_source,
                            line=line_no,
                            target=target,
                            message=(
                                f"Referenced replay path '{target}' does not exist in workspace."
                            ),
                        )
                    )

            for match in GOLDEN_BASENAME_REF_RE.finditer(line):
                start_idx, end_idx = match.start(1), match.end(1)
                if any(s <= start_idx and end_idx <= e for s, e in matched_spans):
                    continue
                target = match.group(1)
                key = (rel_source, line_no, target)
                if key in seen_entries:
                    continue
                seen_entries.add(key)

                matches = discovered_by_name.get(target, [])
                exists = bool(matches)
                references.append(
                    {
                        "exists": exists,
                        "line": line_no,
                        "resolved_path": matches[0] if matches else None,
                        "source": rel_source,
                        "target": target,
                    }
                )
                if not exists:
                    violations.append(
                        ReplayViolation(
                            rule="broken_replay_reference",
                            severity="error",
                            path=rel_source,
                            line=line_no,
                            target=target,
                            message=(
                                f"Referenced golden replay '{target}' was not found anywhere "
                                "in the repository."
                            ),
                        )
                    )

    references.sort(key=lambda item: (item["source"], item["line"], item["target"]))
    return references, violations


def audit_golden_replays(
    repo_root: pathlib.Path,
    strict: bool = False,
) -> dict[str, Any]:
    """Run full golden .replay audit and return a byte-deterministic report."""
    root = repo_root.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Repository root directory not found: {root}")

    replay_paths = discover_replay_files(root)
    replay_records: list[dict[str, Any]] = []
    violations: list[ReplayViolation] = []

    if strict and not replay_paths:
        violations.append(
            ReplayViolation(
                rule="no_replay_files_found",
                severity="error",
                path=".",
                line=None,
                target="*.replay",
                message="Strict mode requires at least one golden .replay file in the repository.",
            )
        )

    for replay_path in replay_paths:
        record, file_violations = inspect_replay_file(replay_path, root, strict=strict)
        replay_records.append(record)
        violations.extend(file_violations)

    references, ref_violations = check_replay_references(root, replay_paths)
    violations.extend(ref_violations)
    violations.sort(key=lambda item: item.sort_key())

    by_rule: dict[str, int] = {}
    for item in violations:
        by_rule[item.rule] = by_rule.get(item.rule, 0) + 1

    ok = len(violations) == 0
    return {
        "ok": ok,
        "references": references,
        "replays": replay_records,
        "schema_version": SCHEMA_VERSION,
        "status": "ok" if ok else "failed",
        "strict": strict,
        "summary": {
            "broken_reference_count": sum(1 for r in references if not r["exists"]),
            "by_rule": dict(sorted(by_rule.items())),
            "reference_count": len(references),
            "replay_count": len(replay_records),
            "valid_replay_count": sum(1 for r in replay_records if r["status"] == "ok"),
            "violation_count": len(violations),
        },
        "violations": [item.to_dict() for item in violations],
    }


def format_json_report(report: dict[str, Any]) -> str:
    """Serialize audit report to canonical byte-deterministic JSON."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def format_text_report(report: dict[str, Any]) -> str:
    """Format audit report as deterministic human-readable text."""
    summary = report["summary"]
    lines = [
        f"Golden replay audit: {report['status'].upper()} (strict={report['strict']})",
        (
            f"Replays: {summary['valid_replay_count']}/{summary['replay_count']} valid, "
            f"references: {summary['reference_count']} "
            f"(broken: {summary['broken_reference_count']}), "
            f"violations: {summary['violation_count']}"
        ),
    ]
    for rec in report["replays"]:
        lines.append(
            f"  [replay] {rec['path']} | status={rec['status']} | "
            f"v{rec['format_version']} | bytes={rec['size_bytes']} | "
            f"sha256={rec['sha256'][:16]}..."
        )
    for item in report["violations"]:
        loc = f"{item['path']}:{item['line']}" if item["line"] is not None else item["path"]
        lines.append(f"- [{item['rule']}] {loc} ({item['target']}): {item['message']}")
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Audit golden .replay binary integrity, SHA-256 digests, and path references."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit byte-deterministic JSON report.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Enable strict mode (require >=1 replay file and v2 format).",
    )
    parser.add_argument(
        "--output",
        help="Optional file path to write the rendered report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning 0 on pass, 1 on violations, 2 on usage/IO error."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = pathlib.Path(args.root).resolve()

    try:
        report = audit_golden_replays(repo_root, strict=args.strict)
    except (FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    rendered = format_json_report(report) if args.json_output else format_text_report(report)
    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
