#!/usr/bin/env python3
"""Static Markdown relative link and heading anchor auditor for unbound-engine docs."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
import unicodedata
import urllib.parse
from typing import Any

SCHEMA_VERSION = 1

# 外部链接协议前缀（跳过远程与非文件系统目标）
IGNORED_SCHEMES: tuple[str, ...] = (
    "http://",
    "https://",
    "mailto:",
    "tel:",
    "data:",
    "javascript:",
)

# 围栏代码块起始行（支持反引号与波浪线，至少 3 个）
FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")

# ATX 标题行（# 至 ######）
ATX_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")

# Markdown 行内链接与图片语法（跳过代码片段后匹配）
MD_LINK_RE = re.compile(r"(!?)\[([^\]]*)\]\(([^)\n]+)\)")

# 标题内链接/HTML 清理正则
INLINE_IMG_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
INLINE_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
HTML_TAG_RE = re.compile(r"<[^>]+>")


@dataclasses.dataclass(frozen=True)
class LinkIssue:
    """Single Markdown link or anchor audit diagnostic."""

    path: str
    line: int
    severity: str
    kind: str
    target: str
    message: str

    def sort_key(self) -> tuple[str, int, str, str, str]:
        """Return a stable ordering key for byte-deterministic output."""
        return (self.path, self.line, self.severity, self.kind, self.target)

    def to_dict(self) -> dict[str, Any]:
        """Serialize diagnostic into a JSON-compatible dictionary."""
        return {
            "kind": self.kind,
            "line": self.line,
            "message": self.message,
            "path": self.path,
            "severity": self.severity,
            "target": self.target,
        }


def strip_inline_code(line: str) -> str:
    """Replace inline Markdown code spans (`...`, ``...``) with spaces."""
    out: list[str] = []
    n = len(line)
    i = 0
    while i < n:
        if line[i] == "`":
            ticks = 0
            while i + ticks < n and line[i + ticks] == "`":
                ticks += 1
            delim = "`" * ticks
            close_idx = line.find(delim, i + ticks)
            if close_idx != -1:
                span_len = (close_idx + ticks) - i
                out.append(" " * span_len)
                i = close_idx + ticks
                continue
            out.append(delim)
            i += ticks
            continue
        out.append(line[i])
        i += 1
    return "".join(out)


def github_heading_slug(raw_heading: str) -> str:
    """Generate a GitHub-compatible anchor slug supporting both English and CJK headings."""
    text = raw_heading.strip()
    text = INLINE_IMG_RE.sub(r"\1", text)
    text = INLINE_LINK_RE.sub(r"\1", text)
    text = HTML_TAG_RE.sub("", text)
    text = text.replace("`", "")
    text = text.lower()

    kept: list[str] = []
    for ch in text:
        if ch in (" ", "-", "_"):
            kept.append(ch)
            continue
        category = unicodedata.category(ch)
        # 保留 Unicode 字母、数字与组合记号（兼容中文、英文、数字）
        if category and category[0] in ("L", "M", "N"):
            kept.append(ch)
    return "".join(kept).replace(" ", "-")


def extract_headings_and_links(
    content: str,
) -> tuple[set[str], list[tuple[int, str]]]:
    """Parse Markdown content, ignoring fenced/inline code, and return (slugs, [(line, target)])."""
    slugs: set[str] = set()
    slug_counts: dict[str, int] = {}
    links: list[tuple[int, str]] = []

    in_fence = False
    fence_char = ""
    fence_len = 0

    for line_no, line in enumerate(content.splitlines(), 1):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                if line[fence_match.end() :].strip() == "":
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    continue
        if in_fence:
            continue

        heading_match = ATX_HEADING_RE.match(line)
        if heading_match:
            base_slug = github_heading_slug(heading_match.group(2))
            if base_slug:
                count = slug_counts.get(base_slug, 0)
                slug = base_slug if count == 0 else f"{base_slug}-{count}"
                slug_counts[base_slug] = count + 1
                slugs.add(slug)

        cleaned = strip_inline_code(line)
        for match in MD_LINK_RE.finditer(cleaned):
            raw_target = _extract_link_destination(match.group(3))
            if raw_target:
                links.append((line_no, raw_target))

    return slugs, links


def _extract_link_destination(raw_inside: str) -> str:
    """Extract URL/path destination from Markdown link parentheses, stripping optional title."""
    text = raw_inside.strip()
    if not text:
        return ""
    if text.startswith("<"):
        end_angle = text.find(">")
        if end_angle != -1:
            return text[1:end_angle].strip()
    # 按空白切分以剥离可选标题，例如 (./guide.md "title")
    parts = text.split(None, 1)
    return parts[0].strip()


def _is_external_link(target: str) -> bool:
    """Return True if target uses an external or non-file URI scheme."""
    lowered = target.lower()
    if lowered.startswith(IGNORED_SCHEMES):
        return True
    if lowered.startswith("//"):
        return True
    return False


def collect_markdown_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Collect sorted root README.md and docs/**/*.md files."""
    files: list[pathlib.Path] = []
    readme = root / "README.md"
    if readme.is_file():
        files.append(readme)
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        for md_file in sorted(docs_dir.rglob("*.md")):
            if md_file.is_file():
                files.append(md_file)
    files.sort(key=lambda p: p.relative_to(root).as_posix())
    return files


def run_audit(
    root: pathlib.Path,
    strict_anchors: bool = True,
) -> dict[str, Any]:
    """Audit internal relative links and heading anchors across README.md and docs/**/*.md."""
    resolved_root = root.resolve()
    md_files = collect_markdown_files(resolved_root)

    # 缓存已解析文件的标题锚点集合，避免重复读取跨文件目标
    slug_cache: dict[pathlib.Path, set[str]] = {}
    links_by_file: dict[pathlib.Path, list[tuple[int, str]]] = {}

    for md_file in md_files:
        content = md_file.read_text(encoding="utf-8")
        slugs, links = extract_headings_and_links(content)
        slug_cache[md_file] = slugs
        links_by_file[md_file] = links

    def get_slugs_for_file(target_file: pathlib.Path) -> set[str]:
        if target_file not in slug_cache:
            content = target_file.read_text(encoding="utf-8")
            slugs, _ = extract_headings_and_links(content)
            slug_cache[target_file] = slugs
        return slug_cache[target_file]

    errors: list[LinkIssue] = []
    warnings: list[LinkIssue] = []
    checked_links = 0

    for md_file in md_files:
        rel_path = md_file.relative_to(resolved_root).as_posix()
        for line_no, raw_target in links_by_file[md_file]:
            if _is_external_link(raw_target):
                continue

            checked_links += 1
            path_part, has_hash, anchor_part = raw_target.partition("#")
            decoded_path = urllib.parse.unquote(path_part)
            decoded_anchor = urllib.parse.unquote(anchor_part).strip().lower()

            # 同文件锚点校验
            if not decoded_path and has_hash:
                if not decoded_anchor:
                    continue
                if decoded_anchor not in get_slugs_for_file(md_file):
                    severity = "error" if strict_anchors else "warning"
                    issue = LinkIssue(
                        path=rel_path,
                        line=line_no,
                        severity=severity,
                        kind="missing_anchor",
                        target=raw_target,
                        message=f"Heading anchor '#{decoded_anchor}' not found in {rel_path}",
                    )
                    (errors if strict_anchors else warnings).append(issue)
                continue

            # 相对路径解析（以当前文档所在目录为基准，或以 / 开头相对仓库根）
            if decoded_path.startswith("/"):
                candidate = (resolved_root / decoded_path.lstrip("/")).resolve()
            else:
                candidate = (md_file.parent / decoded_path).resolve()

            try:
                candidate.relative_to(resolved_root)
            except ValueError:
                errors.append(
                    LinkIssue(
                        path=rel_path,
                        line=line_no,
                        severity="error",
                        kind="path_outside_root",
                        target=raw_target,
                        message=f"Relative link escapes repository root: {raw_target}",
                    )
                )
                continue

            if not candidate.exists():
                errors.append(
                    LinkIssue(
                        path=rel_path,
                        line=line_no,
                        severity="error",
                        kind="missing_target",
                        target=raw_target,
                        message=f"Linked file or directory does not exist: {raw_target}",
                    )
                )
                continue

            # 跨文件 Markdown 锚点校验
            if has_hash and decoded_anchor and candidate.is_file() and candidate.suffix.lower() == ".md":
                target_slugs = get_slugs_for_file(candidate)
                if decoded_anchor not in target_slugs:
                    target_rel = candidate.relative_to(resolved_root).as_posix()
                    severity = "error" if strict_anchors else "warning"
                    issue = LinkIssue(
                        path=rel_path,
                        line=line_no,
                        severity=severity,
                        kind="missing_anchor",
                        target=raw_target,
                        message=(
                            f"Heading anchor '#{decoded_anchor}' not found in {target_rel}"
                        ),
                    )
                    (errors if strict_anchors else warnings).append(issue)

    errors.sort(key=lambda item: item.sort_key())
    warnings.sort(key=lambda item: item.sort_key())

    return {
        "checked_links": checked_links,
        "error_count": len(errors),
        "errors": [item.to_dict() for item in errors],
        "ok": len(errors) == 0,
        "scanned_files": len(md_files),
        "schema_version": SCHEMA_VERSION,
        "strict_anchors": strict_anchors,
        "warning_count": len(warnings),
        "warnings": [item.to_dict() for item in warnings],
    }


def format_json_report(report: dict[str, Any]) -> str:
    """Format report as byte-for-byte deterministic JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def format_text_report(report: dict[str, Any]) -> str:
    """Format report as human-readable diagnostic summary."""
    lines = [
        (
            f"Docs link audit: scanned {report['scanned_files']} files, "
            f"checked {report['checked_links']} internal links, "
            f"{report['error_count']} errors, {report['warning_count']} warnings "
            f"(strict_anchors={report['strict_anchors']})."
        )
    ]
    for item in report["errors"]:
        lines.append(
            f"  [ERROR] {item['path']}:{item['line']} ({item['kind']}): {item['message']}"
        )
    for item in report["warnings"]:
        lines.append(
            f"  [WARN]  {item['path']}:{item['line']} ({item['kind']}): {item['message']}"
        )
    if report["ok"]:
        lines.append("PASS: all internal documentation links are valid.")
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    default_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Static Markdown link and heading anchor auditor for README.md and docs/**/*.md."
        )
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=default_root,
        help="Repository root directory to audit (default: repo root).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit byte-deterministic JSON report to stdout.",
    )
    parser.add_argument(
        "--strict-anchors",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Fail with non-zero exit code on missing heading anchors (default: enabled).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on pass and 1 on errors."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = run_audit(
        root=args.root,
        strict_anchors=bool(args.strict_anchors),
    )
    if args.json:
        sys.stdout.write(format_json_report(report))
    else:
        sys.stdout.write(format_text_report(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
