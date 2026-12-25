#!/usr/bin/env python3
"""Static public API surface hygiene auditor for crates/unbound-engine-*/src/lib.rs."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any

SCHEMA_VERSION = 1

CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
ATTR_CFG_RE = re.compile(r"#\s*\[\s*cfg\s*\((?P<expr>.*?)\)\s*\]", re.DOTALL)
ATTR_PATH_RE = re.compile(r'#\s*\[\s*path\s*=\s*"(?P<path>[^"]+)"\s*\]')

NONDETERMINISTIC_COLLECTION_PATHS: frozenset[str] = frozenset(
    {
        "std::collections::HashMap",
        "std::collections::HashSet",
        "std::collections::hash_map::HashMap",
        "std::collections::hash_set::HashSet",
        "collections::HashMap",
        "collections::HashSet",
    }
)

STD_COLLECTION_DIRECT_RE = re.compile(
    r"\bstd::collections::(?:hash_map::|hash_set::)?(?:HashMap|HashSet)\b"
)
BARE_HASHMAP_SET_RE = re.compile(r"\b(?:HashMap|HashSet)\b")


@dataclasses.dataclass(frozen=True)
class Violation:
    """Deterministic public API hygiene violation record."""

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


def _find_matching_delimiter(text: str, start_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching close_ch for open_ch at start_idx, or len(text) - 1."""
    depth = 0
    n = len(text)
    for idx in range(start_idx, n):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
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

        while i < n:
            while i < n and cleaned[i].isspace():
                i += 1
            if i < n and cleaned[i] == "#":
                bracket_idx = cleaned.find("[", i)
                if bracket_idx == -1:
                    break
                i = _find_matching_delimiter(cleaned, bracket_idx, "[", "]") + 1
                continue
            break

        end = i
        while end < n and cleaned[end] not in ("{", ";"):
            end += 1
        if end < n and cleaned[end] == "{":
            end = _find_matching_delimiter(cleaned, end, "{", "}") + 1
        elif end < n and cleaned[end] == ";":
            end += 1

        for idx in range(start, min(end, n)):
            if chars[idx] != "\n":
                chars[idx] = " "
        pos = max(end, match.end())

    return "".join(chars)


def _split_top_level_commas(text: str) -> list[str]:
    """Split a Rust use-tree group by top-level commas."""
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            segment = text[start:idx].strip()
            if segment:
                parts.append(segment)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def expand_use_tree(tree: str, prefix: str = "") -> list[tuple[str, str, bool]]:
    """Expand a Rust use-tree into [(full_path, exported_name, is_wildcard), ...]."""
    cleaned = re.sub(r"\s+", " ", tree.strip())
    if not cleaned:
        return []

    if cleaned.startswith("::"):
        cleaned = cleaned[2:].strip()

    brace_idx = cleaned.find("{")
    if brace_idx != -1:
        close_idx = _find_matching_delimiter(cleaned, brace_idx, "{", "}")
        head = cleaned[:brace_idx].strip()
        if head.endswith("::"):
            head = head[:-2].strip()
        inner = cleaned[brace_idx + 1 : close_idx]
        if prefix and head:
            new_prefix = f"{prefix}::{head}"
        else:
            new_prefix = head or prefix
        items: list[tuple[str, str, bool]] = []
        for sub in _split_top_level_commas(inner):
            items.extend(expand_use_tree(sub, new_prefix))
        return items

    alias: str | None = None
    as_match = re.search(r"\s+as\s+([A-Za-z_][A-Za-z0-9_]*|_)$", cleaned)
    if as_match is not None:
        alias = as_match.group(1)
        path_part = cleaned[: as_match.start()].strip()
    else:
        path_part = cleaned

    if path_part == "self":
        full_path = prefix
        default_name = prefix.split("::")[-1] if prefix else "self"
    elif prefix:
        full_path = f"{prefix}::{path_part}"
        default_name = path_part.split("::")[-1]
    else:
        full_path = path_part
        default_name = path_part.split("::")[-1]

    is_wildcard = path_part == "*" or full_path.endswith("::*")
    exported_name = "*" if is_wildcard else (alias or default_name)
    return [(full_path, exported_name, is_wildcard)]


def _normalize_cfg_list(raw_attrs: list[str]) -> str:
    """Return deterministic canonical string representing attached #[cfg(...)] attributes."""
    cfgs: list[str] = []
    for attr in raw_attrs:
        m = ATTR_CFG_RE.search(attr)
        if m is not None:
            cfgs.append(re.sub(r"\s+", " ", m.group("expr").strip()))
    return " && ".join(sorted(cfgs))


def _extract_path_attr(raw_attrs: list[str]) -> str | None:
    """Extract #[path = "..."] attribute value if present."""
    for attr in raw_attrs:
        m = ATTR_PATH_RE.search(attr)
        if m is not None:
            return m.group("path")
    return None


def _is_nondeterministic_path(full_path: str, local_aliases: set[str]) -> bool:
    """Return True if a use path refers to std HashMap/HashSet directly or via local alias."""
    normalized = full_path.lstrip(":")
    if normalized in NONDETERMINISTIC_COLLECTION_PATHS:
        return True
    if normalized.endswith("::HashMap") or normalized.endswith("::HashSet"):
        if "collections::" in normalized or normalized.startswith("std::"):
            return True
    if normalized in local_aliases:
        return True
    return False


def _parse_top_level_items(
    raw_source: str,
    prod_code: str,
) -> list[dict[str, Any]]:
    """Parse module-level items (mod, use, pub items) recursively across inline mod blocks."""
    items: list[dict[str, Any]] = []

    def walk(start: int, end: int, scope: str) -> None:
        i = start
        pending_raw_attrs: list[str] = []

        while i < end:
            while i < end and prod_code[i].isspace():
                i += 1
            if i >= end:
                break

            if prod_code.startswith("#!", i):
                bracket = prod_code.find("[", i, end)
                if bracket == -1:
                    break
                i = _find_matching_delimiter(prod_code, bracket, "[", "]") + 1
                continue

            if prod_code[i] == "#":
                bracket = prod_code.find("[", i, end)
                if bracket == -1:
                    break
                close_b = _find_matching_delimiter(prod_code, bracket, "[", "]")
                pending_raw_attrs.append(raw_source[i : close_b + 1])
                i = close_b + 1
                continue

            item_start = i
            attrs = pending_raw_attrs
            pending_raw_attrs = []
            line = prod_code[:item_start].count("\n") + 1

            j = i
            brace_pos = -1
            semi_pos = -1
            paren_depth = 0
            bracket_depth = 0
            while j < end:
                ch = prod_code[j]
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth = max(0, paren_depth - 1)
                elif ch == "[":
                    bracket_depth += 1
                elif ch == "]":
                    bracket_depth = max(0, bracket_depth - 1)
                elif ch == "{" and paren_depth == 0 and bracket_depth == 0:
                    brace_pos = j
                    break
                elif ch == ";" and paren_depth == 0 and bracket_depth == 0:
                    semi_pos = j
                    break
                j += 1

            header_preview = prod_code[
                item_start : (brace_pos if brace_pos != -1 else (semi_pos if semi_pos != -1 else end))
            ]
            is_use_stmt = bool(
                re.match(r"^(?:pub(?:\s*\([^)]*\))?\s+)?use\b", header_preview.strip())
            )
            if is_use_stmt:
                k = item_start
                brace_depth = 0
                while k < end:
                    if prod_code[k] == "{":
                        brace_depth += 1
                    elif prod_code[k] == "}":
                        brace_depth = max(0, brace_depth - 1)
                    elif prod_code[k] == ";" and brace_depth == 0:
                        semi_pos = k
                        break
                    k += 1
                if semi_pos == -1:
                    break
                stmt_text = prod_code[item_start : semi_pos + 1].strip()
                items.append(
                    {
                        "attrs": attrs,
                        "kind": "use",
                        "line": line,
                        "scope": scope,
                        "text": stmt_text,
                    }
                )
                i = semi_pos + 1
                continue

            if semi_pos != -1 and (brace_pos == -1 or semi_pos < brace_pos):
                stmt_text = prod_code[item_start : semi_pos + 1].strip()
                items.append(
                    {
                        "attrs": attrs,
                        "kind": "stmt",
                        "line": line,
                        "scope": scope,
                        "text": stmt_text,
                    }
                )
                i = semi_pos + 1
                continue

            if brace_pos != -1:
                close_brace = _find_matching_delimiter(prod_code, brace_pos, "{", "}")
                header = prod_code[item_start:brace_pos].strip()
                full_item = prod_code[item_start : close_brace + 1].strip()
                inline_mod_match = re.match(
                    r"^(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*$",
                    header,
                )
                if inline_mod_match is not None:
                    mod_name = inline_mod_match.group(1)
                    items.append(
                        {
                            "attrs": attrs,
                            "kind": "inline_mod",
                            "line": line,
                            "mod_name": mod_name,
                            "scope": scope,
                            "text": header,
                        }
                    )
                    sub_scope = f"{scope}::{mod_name}" if scope else mod_name
                    walk(brace_pos + 1, close_brace, sub_scope)
                else:
                    items.append(
                        {
                            "attrs": attrs,
                            "kind": "block",
                            "line": line,
                            "scope": scope,
                            "header": header,
                            "text": full_item,
                        }
                    )
                i = close_brace + 1
                continue

            break

    walk(0, len(prod_code), "")
    return items


def audit_crate_lib(
    crate_name: str,
    lib_rs: pathlib.Path,
    repo_root: pathlib.Path,
) -> tuple[dict[str, Any], list[Violation]]:
    """Audit a single crate's src/lib.rs for public API hygiene."""
    rel_path = lib_rs.relative_to(repo_root).as_posix()
    raw_source = lib_rs.read_text(encoding="utf-8")
    cleaned = strip_rust_comments_and_strings(raw_source)
    prod_code = mask_cfg_test_blocks(cleaned)
    parsed_items = _parse_top_level_items(raw_source, prod_code)

    violations: list[Violation] = []
    local_nondet_aliases: set[str] = set()
    seen_pub_uses: dict[tuple[str, str, str, str], tuple[int, str]] = {}
    seen_mods: dict[tuple[str, str, str], int] = {}

    pub_use_symbols: list[dict[str, Any]] = []
    mod_declarations: list[dict[str, Any]] = []

    for item in parsed_items:
        if item["kind"] != "use":
            continue
        text = item["text"]
        if re.match(r"^pub(?:\s*\([^)]*\))?\s+use\b", text):
            continue
        m = re.match(r"^use\s+(?P<tree>.+);$", text, re.DOTALL)
        if m is None:
            continue
        for full_path, exported_name, is_wildcard in expand_use_tree(m.group("tree")):
            if not is_wildcard and _is_nondeterministic_path(full_path, set()):
                local_nondet_aliases.add(exported_name)

    for item in parsed_items:
        scope = item["scope"]
        line = item["line"]
        attrs = item["attrs"]
        cfg_key = _normalize_cfg_list(attrs)

        if item["kind"] == "use":
            text = item["text"]
            pub_match = re.match(
                r"^pub(?:\s*\((?P<vis>[^)]*)\))?\s+use\s+(?P<tree>.+);$",
                text,
                re.DOTALL,
            )
            if pub_match is None:
                continue
            vis = (pub_match.group("vis") or "").strip()
            if vis:
                continue

            expanded = expand_use_tree(pub_match.group("tree"))
            for full_path, exported_name, is_wildcard in expanded:
                pub_use_symbols.append(
                    {
                        "cfg": cfg_key,
                        "exported_name": exported_name,
                        "full_path": full_path,
                        "line": line,
                        "scope": scope,
                    }
                )

                if is_wildcard:
                    violations.append(
                        Violation(
                            crate=crate_name,
                            rule="wildcard_pub_use",
                            path=rel_path,
                            line=line,
                            symbol=full_path,
                            message=(
                                f"Wildcard public re-export `pub use {full_path};` pollutes "
                                f"the public API surface of '{crate_name}'."
                            ),
                        )
                    )
                    continue

                if _is_nondeterministic_path(full_path, local_nondet_aliases):
                    violations.append(
                        Violation(
                            crate=crate_name,
                            rule="nondeterministic_collection_export",
                            path=rel_path,
                            line=line,
                            symbol=exported_name,
                            message=(
                                f"Publicly re-exporting non-deterministic collection '{full_path}' "
                                f"(as '{exported_name}') is forbidden; export BTreeMap/BTreeSet instead."
                            ),
                        )
                    )

                if exported_name != "_":
                    root_seg = full_path.lstrip(":").split("::", 1)[0]
                    namespace = (
                        "macro"
                        if root_seg.endswith(("_macros", "_derive"))
                        else "type_or_value"
                    )
                    dedup_key = (scope, cfg_key, namespace, exported_name)
                    if dedup_key in seen_pub_uses:
                        prev_line, prev_path = seen_pub_uses[dedup_key]
                        violations.append(
                            Violation(
                                crate=crate_name,
                                rule="duplicate_pub_use",
                                path=rel_path,
                                line=line,
                                symbol=exported_name,
                                message=(
                                    f"Duplicate `pub use` export '{exported_name}' in scope "
                                    f"'{scope or '<root>'}' (first exported at line {prev_line} via '{prev_path}')."
                                ),
                            )
                        )
                    else:
                        seen_pub_uses[dedup_key] = (line, full_path)

        elif item["kind"] == "stmt":
            text = item["text"]
            mod_match = re.match(
                r"^(?P<pub>pub(?:\s*\([^)]*\))?\s+)?mod\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*;$",
                text,
            )
            if mod_match is not None:
                mod_name = mod_match.group("name")
                is_pub = bool(mod_match.group("pub"))
                path_attr = _extract_path_attr(attrs)

                base_dir = lib_rs.parent
                if scope:
                    for seg in scope.split("::"):
                        base_dir = base_dir / seg

                if path_attr is not None:
                    candidates = [base_dir / path_attr]
                else:
                    candidates = [
                        base_dir / f"{mod_name}.rs",
                        base_dir / mod_name / "mod.rs",
                    ]
                resolved_file = next((c for c in candidates if c.is_file()), None)

                mod_declarations.append(
                    {
                        "exists": resolved_file is not None,
                        "is_pub": is_pub,
                        "line": line,
                        "name": mod_name,
                        "resolved_path": (
                            resolved_file.relative_to(repo_root).as_posix()
                            if resolved_file is not None
                            else None
                        ),
                        "scope": scope,
                    }
                )

                mod_key = (scope, cfg_key, mod_name)
                if mod_key in seen_mods:
                    violations.append(
                        Violation(
                            crate=crate_name,
                            rule="duplicate_mod_declaration",
                            path=rel_path,
                            line=line,
                            symbol=mod_name,
                            message=(
                                f"Duplicate module declaration `mod {mod_name};` in scope "
                                f"'{scope or '<root>'}' (first declared at line {seen_mods[mod_key]})."
                            ),
                        )
                    )
                else:
                    seen_mods[mod_key] = line

                if resolved_file is None:
                    expected_str = " or ".join(
                        c.relative_to(repo_root).as_posix() for c in candidates
                    )
                    violations.append(
                        Violation(
                            crate=crate_name,
                            rule="missing_module_file",
                            path=rel_path,
                            line=line,
                            symbol=mod_name,
                            message=(
                                f"Module `mod {mod_name};` declared in {rel_path}:{line} has no "
                                f"backing file ({expected_str})."
                            ),
                        )
                    )
                continue

            if re.match(r"^pub\s+(?:type|const|static)\b", text):
                if STD_COLLECTION_DIRECT_RE.search(text) or (
                    local_nondet_aliases and BARE_HASHMAP_SET_RE.search(text)
                ):
                    sym_match = re.match(
                        r"^pub\s+(?:type|const|static)\s+([A-Za-z_][A-Za-z0-9_]*)", text
                    )
                    sym = sym_match.group(1) if sym_match else "public_item"
                    violations.append(
                        Violation(
                            crate=crate_name,
                            rule="nondeterministic_collection_export",
                            path=rel_path,
                            line=line,
                            symbol=sym,
                            message=(
                                f"Public item '{sym}' in {rel_path}:{line} exposes non-deterministic "
                                "std::collections::HashMap/HashSet in the public API surface."
                            ),
                        )
                    )

        elif item["kind"] == "block":
            header = item["header"]
            if re.match(r"^pub\s+(?:fn|struct|enum|trait)\b", header):
                check_text = (
                    item["text"] if re.match(r"^pub\s+(?:struct|enum)\b", header) else header
                )
                if STD_COLLECTION_DIRECT_RE.search(check_text) or (
                    local_nondet_aliases and BARE_HASHMAP_SET_RE.search(check_text)
                ):
                    sym_match = re.match(
                        r"^pub\s+(?:async\s+)?(?:unsafe\s+)?(?:fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)",
                        header,
                    )
                    sym = sym_match.group(1) if sym_match else "public_item"
                    violations.append(
                        Violation(
                            crate=crate_name,
                            rule="nondeterministic_collection_export",
                            path=rel_path,
                            line=line,
                            symbol=sym,
                            message=(
                                f"Public API item '{sym}' in {rel_path}:{line} exposes non-deterministic "
                                "std::collections::HashMap/HashSet."
                            ),
                        )
                    )

    pub_use_symbols.sort(
        key=lambda x: (x["scope"], x["exported_name"], x["full_path"], x["line"])
    )
    mod_declarations.sort(key=lambda x: (x["scope"], x["name"], x["line"]))

    crate_summary = {
        "crate": crate_name,
        "lib_path": rel_path,
        "mod_count": len(mod_declarations),
        "mods": mod_declarations,
        "pub_use_count": len(pub_use_symbols),
        "pub_uses": pub_use_symbols,
        "violation_count": len(violations),
    }
    return crate_summary, violations


def run_audit(repo_root: pathlib.Path) -> dict[str, Any]:
    """Run public API surface hygiene audit across crates/unbound-engine-*/src/lib.rs."""
    resolved_root = repo_root.resolve()
    crates_root = resolved_root / "crates"

    lib_files: list[tuple[str, pathlib.Path]] = []
    if crates_root.is_dir():
        for entry in sorted(crates_root.iterdir()):
            if entry.is_dir() and entry.name.startswith("unbound-engine-"):
                lib_rs = entry / "src" / "lib.rs"
                if lib_rs.is_file():
                    lib_files.append((entry.name, lib_rs))

    crate_reports: list[dict[str, Any]] = []
    all_violations: list[Violation] = []

    for crate_name, lib_rs in lib_files:
        summary, violations = audit_crate_lib(crate_name, lib_rs, resolved_root)
        crate_reports.append(summary)
        all_violations.extend(violations)

    crate_reports.sort(key=lambda item: item["crate"])
    all_violations.sort(key=lambda item: item.sort_key())

    ok = len(all_violations) == 0
    return {
        "crates": crate_reports,
        "ok": ok,
        "schema_version": SCHEMA_VERSION,
        "status": "ok" if ok else "failed",
        "summary": {
            "crate_count": len(crate_reports),
            "mod_count": sum(item["mod_count"] for item in crate_reports),
            "pub_use_count": sum(item["pub_use_count"] for item in crate_reports),
            "violation_count": len(all_violations),
        },
        "violations": [item.to_dict() for item in all_violations],
    }


def format_json_report(report: dict[str, Any]) -> str:
    """Format report as byte-deterministic JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def format_text_report(report: dict[str, Any]) -> str:
    """Format report as human-readable diagnostic summary."""
    summary = report["summary"]
    lines = [
        (
            "Public API hygiene audit: "
            f"{summary['crate_count']} crates, "
            f"{summary['mod_count']} module declarations, "
            f"{summary['pub_use_count']} pub use exports, "
            f"{summary['violation_count']} violations."
        )
    ]
    for item in report["violations"]:
        lines.append(
            f"  [ERROR] {item['path']}:{item['line']} ({item['rule']}): {item['message']}"
        )
    if report["ok"]:
        lines.append("PASS: zero public API hygiene violations detected.")
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    default_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Static public API surface hygiene auditor for crates/unbound-engine-*/src/lib.rs."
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
