#!/usr/bin/env python3
"""Static determinism lint scanner for unbound-engine Rust source files."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any

SCHEMA_VERSION = 1

# 默认跳过的非生产源码目录段（测试、示例与基准）
SKIPPED_DIR_NAMES: frozenset[str] = frozenset({"tests", "examples", "benches"})

# 单一真相源：允许定义 canonical_f32_bits / canonical_f64_bits 及底层 .to_bits() 的规范文件
CANONICAL_HASH_SOURCE_PATH = "crates/unbound-engine-core/src/hash.rs"

# 默认白名单路径前缀（宿主 CLI 工具与热重载文件监听模块）
DEFAULT_ALLOW_PATH_PREFIXES: tuple[str, ...] = (
    "crates/unbound-engine-hub/",
    "crates/unbound-engine-assets/src/reload.rs",
)

# 经审计确认的外部 API 签名适配及 Issue #228 追踪中的历史遗留白名单：(相对路径, 规则名, 行内容子串, 豁免原因)
DEFAULT_SCOPED_ALLOWLIST: tuple[tuple[str, str, str, str], ...] = (
    (
        "crates/unbound-engine-nav/src/navmesh.rs",
        "std_hashmap",
        "empty_overrides = std::collections::HashMap::new()",
        "landmass::Archipelago::find_path requires &HashMap; passed empty without iteration",
    ),
    # Issue #228 P0-1: EventRegistry::state_hash 迭代 BTreeMap<TypeId, _>
    (
        "crates/unbound-engine-core/src/events.rs",
        "typeid_hash_iteration",
        "for bus in self.buses.values()",
        "Issue #228 P0-1 tracked legacy TypeId-keyed BTreeMap iteration in EventRegistry::state_hash",
    ),
    # Issue #228 P0-3: 历史 PrettyConfig::new()/default() 遗漏 .new_line("\n")
    (
        "crates/unbound-engine-assets/src/diagnostics.rs",
        "ron_pretty_missing_newline",
        "PrettyConfig::new()",
        "Issue #228 P0-3 tracked legacy PrettyConfig without .new_line(\"\\n\")",
    ),
    (
        "crates/unbound-engine-assets/src/meta.rs",
        "ron_pretty_missing_newline",
        "PrettyConfig::new()",
        "Issue #228 P0-3 tracked legacy PrettyConfig without .new_line(\"\\n\")",
    ),
    (
        "crates/unbound-engine-assets/src/scene.rs",
        "ron_pretty_missing_newline",
        "PrettyConfig::new()",
        "Issue #228 P0-3 tracked legacy PrettyConfig without .new_line(\"\\n\")",
    ),
    (
        "crates/unbound-engine-assets/src/vfs.rs",
        "ron_pretty_missing_newline",
        "PrettyConfig::new()",
        "Issue #228 P0-3 tracked legacy PrettyConfig without .new_line(\"\\n\")",
    ),
    (
        "crates/unbound-engine-assets/src/virtual_mounts.rs",
        "ron_pretty_missing_newline",
        "PrettyConfig::default()",
        "Issue #228 P0-3 tracked legacy PrettyConfig without .new_line(\"\\n\")",
    ),
    (
        "crates/unbound-engine-inspector/src/editor.rs",
        "ron_pretty_missing_newline",
        "PrettyConfig::new()",
        "Issue #228 P0-3 tracked legacy PrettyConfig without .new_line(\"\\n\")",
    ),
    (
        "crates/unbound-engine-inspector/src/protocol.rs",
        "ron_pretty_missing_newline",
        "PrettyConfig::new()",
        "Issue #228 P0-3 tracked legacy PrettyConfig without .new_line(\"\\n\")",
    ),
    # Issue #228 P1-1 / P2-2: 历史重定义 canonical_f32_bits（待收敛至 unbound_engine_core::hash）
    (
        "crates/unbound-engine-animation/src/event_track.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 tracked legacy u32-bit helper; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-nav/src/avoidance.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-nav/src/flow_field.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-nav/src/formation.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 P1-1 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-nav/src/tiled_navmesh.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-physics/src/swept.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-physics/src/world.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 P0-2 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-ui/src/anchor_layout.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 P2-2 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-ui/src/hud.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 P2-2 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-ui/src/nav_bridge.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 P2-2 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-ui/src/runtime.rs",
        "duplicate_canonical_f32_bits",
        "fn canonical_f32_bits(",
        "Issue #228 P2-2 tracked legacy duplicate; converge to unbound_engine_core::hash::canonical_f32_bits",
    ),
    # Issue #228 P1-2 / P1-3 与已清洗局部变量的原始 .to_bits() 白名单
    (
        "crates/unbound-engine-animation/src/event_track.rs",
        "raw_float_to_bits",
        "clean_time.to_bits()",
        "pre-sanitized via sanitize_non_negative_f32 before .to_bits()",
    ),
    (
        "crates/unbound-engine-animation/src/event_track.rs",
        "raw_float_to_bits",
        "clean_start.to_bits()",
        "pre-sanitized via sanitize_non_negative_f32 before .to_bits()",
    ),
    (
        "crates/unbound-engine-animation/src/event_track.rs",
        "raw_float_to_bits",
        "clean_end.to_bits()",
        "pre-sanitized via sanitize_non_negative_f32 before .to_bits()",
    ),
    (
        "crates/unbound-engine-animation/src/snapshot.rs",
        "raw_float_to_bits",
        "clean.to_bits()",
        "pre-sanitized finite non-negative-zero f32 inside snapshot write_f32",
    ),
    (
        "crates/unbound-engine-audio/src/ducking.rs",
        "raw_float_to_bits",
        "value.to_bits()",
        "Issue #228 P1-2 tracked legacy audio float hash helper; converge to core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-audio/src/priority_group.rs",
        "raw_float_to_bits",
        "d.to_bits()",
        "pre-normalized finite non-negative-zero distance inside canonical distance helper",
    ),
    (
        "crates/unbound-engine-audio/src/service.rs",
        "raw_float_to_bits",
        "value.to_bits()",
        "Issue #228 P1-2 tracked legacy audio float hash helper; converge to core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-audio/src/snapshot.rs",
        "raw_float_to_bits",
        "value.to_bits()",
        "Issue #228 P1-2 tracked legacy audio float hash helper; converge to core::hash::canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-input/src/replay_codec.rs",
        "raw_float_to_bits",
        "d1.x.to_bits() == d2.x.to_bits()",
        "bitwise PartialEq comparison on replay input event (not hashing)",
    ),
    (
        "crates/unbound-engine-input/src/replay_codec.rs",
        "raw_float_to_bits",
        "v1.to_bits() == v2.to_bits()",
        "bitwise PartialEq comparison on replay input event (not hashing)",
    ),
    (
        "crates/unbound-engine-input/src/types.rs",
        "raw_float_to_bits",
        "a.to_bits() == b.to_bits()",
        "bitwise PartialEq comparison on input axis value (not hashing)",
    ),
    (
        "crates/unbound-engine-input/src/types.rs",
        "raw_float_to_bits",
        "a.x.to_bits() == b.x.to_bits()",
        "bitwise PartialEq comparison on input 2D axis value (not hashing)",
    ),
    (
        "crates/unbound-engine-inspector/src/live_ctl/time_machine.rs",
        "raw_float_to_bits",
        ".to_bits(),",
        "Issue #228 P1-3 tracked legacy raw .to_bits() in capture_app_keyframe; replace with canonical_f32_bits",
    ),
    (
        "crates/unbound-engine-nav/src/navmesh.rs",
        "raw_float_to_bits",
        "value.to_bits()",
        "internal f32 bit-normalization helper inside navmesh serialization",
    ),
    (
        "crates/unbound-engine/src/pie.rs",
        "raw_float_to_bits",
        ".to_bits().to_le_bytes()",
        "Issue #228 P1-3 tracked legacy raw .to_bits() in PIE snapshot; replace with canonical_f32_bits",
    ),
)

# 源码行内显式豁免注释标记
INLINE_ALLOW_RE = re.compile(r"//\s*determinism-allow:\s*(.+?)\s*$")

# 破坏纯 CPU 确定性的高危原语匹配模式
RULE_SPECS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "std_hashmap",
        re.compile(r"\bstd::collections::(?:hash_map::)?HashMap\b"),
        "Use BTreeMap instead of std::collections::HashMap for deterministic iteration",
    ),
    (
        "std_hashset",
        re.compile(r"\bstd::collections::(?:hash_set::)?HashSet\b"),
        "Use BTreeSet instead of std::collections::HashSet for deterministic iteration",
    ),
    (
        "instant_now",
        re.compile(r"(?:\bstd::time::)?\bInstant::now\s*\("),
        "Avoid wall-clock Instant::now() in deterministic simulation code",
    ),
    (
        "system_time_now",
        re.compile(r"(?:\bstd::time::)?\bSystemTime::now\s*\("),
        "Avoid wall-clock SystemTime::now() in deterministic simulation code",
    ),
    (
        "rand_thread_rng",
        re.compile(r"(?:\brand::)?\bthread_rng\s*\("),
        "Use seeded deterministic RNG instead of rand::thread_rng()",
    ),
    (
        "rand_random",
        re.compile(r"\brand::random\s*(?:::<|\()"),
        "Use seeded deterministic RNG instead of rand::random",
    ),
    (
        "std_default_hasher",
        re.compile(r"\b(?:std::collections::hash_map::|std::hash::)?DefaultHasher\b"),
        "Avoid std DefaultHasher; use Blake3Hasher or DeterministicHasher for cross-platform determinism",
    ),
    (
        "std_random_state",
        re.compile(r"\b(?:std::collections::hash_map::|std::hash::)?RandomState\b"),
        "Avoid std RandomState (randomized SipHash seed); use deterministic hashing",
    ),
)

# 匹配多行或分组形式的 use std::collections::{..., HashMap, HashSet, ...};
USE_COLLECTIONS_GROUP_RE = re.compile(
    r"\buse\s+(?:::\s*)?std::collections::\{(?P<body>[^;]*?)\}\s*;",
    re.DOTALL,
)
WORD_HASHMAP_RE = re.compile(r"\bHashMap\b")
WORD_HASHSET_RE = re.compile(r"\bHashSet\b")

# 匹配 #[cfg(test)] 属性（允许内部空白）
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")

# 新增静态检查正则：
# 1. 重定义 canonical_f32_bits / canonical_f64_bits
DUPLICATE_CANONICAL_FLOAT_BITS_RE = re.compile(r"\bfn\s+canonical_f(?:32|64)_bits\b")

# 2. RON PrettyConfig::new() / PrettyConfig::default()
PRETTY_CONFIG_INIT_RE = re.compile(r"\bPrettyConfig::(?:new|default)\s*\(\s*\)")
PRETTY_NEWLINE_CALL_RE = re.compile(r"\.\s*new_line\s*\(")

# 3. 原始浮点 .to_bits()（排除 Entity::to_bits().get()、常量与已清洗调用）
RAW_TO_BITS_RE = re.compile(r"\.to_bits\s*\(\s*\)")
ENTITY_TO_BITS_GET_RE = re.compile(r"^\s*\.\s*get\s*\(")
CONST_FLOAT_TO_BITS_RE = re.compile(
    r"(?:\b0\.0_f(?:32|64)|\bf(?:32|64)::(?:NAN|INFINITY|NEG_INFINITY|MIN|MAX|EPSILON))$"
)
SANITIZED_FLOAT_CALL_RE = re.compile(
    r"\b(?:canonical_f(?:32|64)|canonical_distance|sanitize_[a-zA-Z0-9_]*)\s*\([^;{}]*\)$"
)

# 4. state_hash / PieParticipant 中对 TypeId 键集合的迭代
TYPEID_FIELD_RE = re.compile(
    r"\b(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(?:Option\s*<\s*)?(?:std::collections::)?BTree(?:Map|Set)\s*<\s*(?:std::any::)?TypeId\b"
)
HASH_FN_RE = re.compile(r"\bfn\s+(?:state_hash|[a-zA-Z0-9_]*_hash)\s*\(")
PIE_PARTICIPANT_IMPL_RE = re.compile(r"\bimpl\b[^{;]*\bPieParticipant\b[^{;]*\{")
TYPEID_LOCAL_BTREE_RE = re.compile(r"\bBTree(?:Map|Set)\s*<\s*(?:std::any::)?TypeId\b")


@dataclasses.dataclass(frozen=True)
class Finding:
    """Single determinism lint finding (either violation or allowlisted entry)."""

    path: str
    line: int
    rule: str
    message: str
    snippet: str
    allow_reason: str | None = None

    def sort_key(self) -> tuple[str, int, str, str]:
        """Return a stable ordering key for byte-deterministic output."""
        return (self.path, self.line, self.rule, self.snippet)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "line": self.line,
            "message": self.message,
            "path": self.path,
            "rule": self.rule,
            "snippet": self.snippet,
        }
        if self.allow_reason is not None:
            payload["allow_reason"] = self.allow_reason
        return payload


def strip_rust_comments_and_strings(source: str) -> str:
    """Replace Rust comments, strings, and char literals with spaces while preserving newlines."""
    out: list[str] = []
    n = len(source)
    i = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # 行注释：// ... 到行尾
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # 嵌套块注释：/* ... */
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

        # 原始字符串字面量：r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix_len = _match_raw_string_prefix(source, i)
        if raw_prefix_len is not None:
            prefix_len, hashes = raw_prefix_len
            out.append(" " * prefix_len)
            i += prefix_len
            closing = '"' + ("#" * hashes)
            while i < n:
                if source.startswith(closing, i):
                    out.append(" " * len(closing))
                    i += len(closing)
                    break
                if source[i] == "\n":
                    out.append("\n")
                else:
                    out.append(" ")
                i += 1
            continue

        # 常规字符串与字节/C 字符串："...", b"...", c"..."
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

        # 字符字面量（排除生命周期标注如 'a / 'static）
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
    # 转义字符如 '\'', '\\', '\n', '\x7f', '\u{1234}'
    if source[index + 1] == "\\":
        j = index + 2
        while j < n and source[j] != "\n" and (j - index) <= 12:
            if source[j] == "'":
                return j - index + 1
            j += 1
        return None
    # 普通单字符如 'a'
    if source[index + 1] != "'" and source[index + 1] != "\n" and source[index + 2] == "'":
        return 3
    return None


def mask_cfg_test_sections(stripped_source: str) -> str:
    """Replace items annotated with #[cfg(test)] with spaces while preserving line numbers."""
    chars = list(stripped_source)
    n = len(chars)
    pos = 0

    while pos < n:
        match = CFG_TEST_RE.search(stripped_source, pos)
        if not match:
            break
        start = match.start()
        i = match.end()

        # 跳过同一项上的其他外层属性 #[...]
        while i < n:
            while i < n and stripped_source[i].isspace():
                i += 1
            if i < n and stripped_source[i] == "#":
                bracket_end = _skip_balanced_brackets(stripped_source, i)
                if bracket_end is None:
                    break
                i = bracket_end
                continue
            break

        # 定位该 #[cfg(test)] 项的语句分号或大括号体末尾
        end = _find_item_end(stripped_source, i)
        for idx in range(start, end):
            if chars[idx] != "\n":
                chars[idx] = " "
        pos = end

    return "".join(chars)


def _skip_balanced_brackets(text: str, start: int) -> int | None:
    """Skip an attribute #[...] starting at '#' and return index after ']'."""
    n = len(text)
    i = start + 1
    while i < n and text[i].isspace():
        i += 1
    if i >= n or text[i] != "[":
        return None
    depth = 0
    while i < n:
        if text[i] == "[":
            depth += 1
        elif text[i] == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _skip_balanced_parens(text: str, open_paren_index: int) -> int:
    """Return index immediately after matching ')' for '(' at open_paren_index."""
    n = len(text)
    depth = 0
    i = open_paren_index
    while i < n:
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _find_item_end(text: str, start: int) -> int:
    """Find the end index of a Rust item (either terminating ';' or matching '}')."""
    n = len(text)
    i = start
    brace_depth = 0
    seen_brace = False
    while i < n:
        c = text[i]
        if c == "{":
            brace_depth += 1
            seen_brace = True
        elif c == "}":
            brace_depth -= 1
            if seen_brace and brace_depth <= 0:
                return i + 1
        elif c == ";" and not seen_brace:
            return i + 1
        i += 1
    return n


def _line_number_at(text: str, offset: int) -> int:
    """Compute 1-based line number for a character offset."""
    return text.count("\n", 0, offset) + 1


def _find_inline_allow(raw_lines: list[str], line_no: int) -> str | None:
    """Check current line or immediately preceding comment line for determinism-allow."""
    idx = line_no - 1
    if 0 <= idx < len(raw_lines):
        match = INLINE_ALLOW_RE.search(raw_lines[idx])
        if match:
            return f"inline: {match.group(1).strip()}"
    prev_idx = idx - 1
    if 0 <= prev_idx < len(raw_lines):
        prev_stripped = raw_lines[prev_idx].strip()
        if prev_stripped.startswith("//"):
            match = INLINE_ALLOW_RE.search(prev_stripped)
            if match:
                return f"inline: {match.group(1).strip()}"
    return None


def _check_allowlist(
    rel_path: str,
    rule: str,
    raw_lines: list[str],
    line_no: int,
    allow_prefixes: tuple[str, ...],
    scoped_allowlist: tuple[tuple[str, str, str, str], ...],
) -> str | None:
    """Return allow reason if the finding is covered by path, scoped, or inline allowlist."""
    for prefix in allow_prefixes:
        normalized = prefix.rstrip("/")
        if rel_path == normalized or rel_path.startswith(normalized + "/"):
            return f"path-allowlist: {prefix}"

    raw_line = raw_lines[line_no - 1] if 1 <= line_no <= len(raw_lines) else ""
    for allow_path, allow_rule, needle, reason in scoped_allowlist:
        if rel_path == allow_path and rule == allow_rule and needle in raw_line:
            return f"scoped-allowlist: {reason}"

    return _find_inline_allow(raw_lines, line_no)


def _extract_method_chain_end(code_only: str, start: int) -> int:
    """Advance across chained `.method(...)` calls starting at `start` and return end offset."""
    n = len(code_only)
    i = start
    while i < n:
        j = i
        while j < n and code_only[j].isspace():
            j += 1
        if j >= n or code_only[j] != ".":
            break
        j += 1
        while j < n and code_only[j].isspace():
            j += 1
        ident_start = j
        while j < n and (code_only[j].isalnum() or code_only[j] == "_"):
            j += 1
        if j == ident_start:
            break
        while j < n and code_only[j].isspace():
            j += 1
        if j < n and code_only[j] == "(":
            j = _skip_balanced_parens(code_only, j)
        i = j
    return i


def _scan_pretty_config_newline(
    code_only: str,
    raw_source: str,
    detected: dict[tuple[int, str], str],
) -> None:
    """Detect ron::ser::PrettyConfig::new()/default() missing `.new_line(\"\\n\")`."""
    for match in PRETTY_CONFIG_INIT_RE.finditer(code_only):
        chain_end = _extract_method_chain_end(code_only, match.end())
        chain_code = code_only[match.end() : chain_end]
        nl_match = PRETTY_NEWLINE_CALL_RE.search(chain_code)
        if nl_match is None:
            line_no = _line_number_at(code_only, match.start())
            detected.setdefault(
                (line_no, "ron_pretty_missing_newline"),
                'Chain .new_line("\\n") on ron::ser::PrettyConfig to prevent Linux/Windows CRLF divergence',
            )
            continue

        # 校验 .new_line(...) 参数未显式传入 CRLF ("\r\n")
        open_paren = match.end() + nl_match.end() - 1
        close_after = _skip_balanced_parens(code_only, open_paren)
        raw_arg = raw_source[open_paren:close_after]
        if r"\r\n" in raw_arg or "\r\n" in raw_arg:
            line_no = _line_number_at(code_only, match.start())
            detected.setdefault(
                (line_no, "ron_pretty_missing_newline"),
                'Use LF ("\\n") instead of CRLF in ron::ser::PrettyConfig::new_line(...)',
            )


def _scan_duplicate_canonical_f32_bits(
    rel_path: str,
    code_only: str,
    detected: dict[tuple[int, str], str],
) -> list[tuple[int, int]]:
    """Detect redefined canonical_f32_bits/canonical_f64_bits outside core and return their spans."""
    spans: list[tuple[int, int]] = []
    if rel_path == CANONICAL_HASH_SOURCE_PATH:
        return spans
    for match in DUPLICATE_CANONICAL_FLOAT_BITS_RE.finditer(code_only):
        fn_end = _find_item_end(code_only, match.start())
        spans.append((match.start(), fn_end))
        line_no = _line_number_at(code_only, match.start())
        detected.setdefault(
            (line_no, "duplicate_canonical_f32_bits"),
            "Import unbound_engine_core::hash::canonical_f32_bits instead of redefining it locally",
        )
    return spans


def _scan_raw_float_to_bits(
    rel_path: str,
    code_only: str,
    excluded_spans: list[tuple[int, int]],
    detected: dict[tuple[int, str], str],
) -> None:
    """Detect raw float `.to_bits()` calls outside canonical_f32_bits/canonical_f64_bits."""
    if rel_path == CANONICAL_HASH_SOURCE_PATH:
        return
    for match in RAW_TO_BITS_RE.finditer(code_only):
        pos = match.start()
        if any(start <= pos < end for start, end in excluded_spans):
            continue
        after = code_only[match.end() : match.end() + 24]
        if ENTITY_TO_BITS_GET_RE.match(after):
            continue
        before = code_only[max(0, pos - 96) : pos].rstrip()
        if CONST_FLOAT_TO_BITS_RE.search(before):
            continue
        if SANITIZED_FLOAT_CALL_RE.search(before):
            continue
        line_no = _line_number_at(code_only, pos)
        detected.setdefault(
            (line_no, "raw_float_to_bits"),
            "Use unbound_engine_core::hash::canonical_f32_bits/canonical_f64_bits instead of raw .to_bits()",
        )


PIE_FN_RE = re.compile(r"\bfn\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(")
HASHER_REF_RE = re.compile(r"\b(?:Blake3Hasher|DeterministicHasher|blake3|hasher)\b")


def _scan_typeid_hash_iteration(
    code_only: str,
    detected: dict[tuple[int, str], str],
) -> None:
    """Detect iterating TypeId-keyed collections inside state_hash / *_hash / PieParticipant hashing."""
    typeid_fields = sorted({m.group("name") for m in TYPEID_FIELD_RE.finditer(code_only)})
    scopes: list[tuple[int, int]] = []

    for match in HASH_FN_RE.finditer(code_only):
        end = _find_item_end(code_only, match.start())
        scopes.append((match.start(), end))
    for impl_match in PIE_PARTICIPANT_IMPL_RE.finditer(code_only):
        impl_end = _find_item_end(code_only, impl_match.start())
        impl_text = code_only[impl_match.start() : impl_end]
        for fn_match in PIE_FN_RE.finditer(impl_text):
            fn_start = impl_match.start() + fn_match.start()
            fn_end = _find_item_end(code_only, fn_start)
            if HASHER_REF_RE.search(code_only[fn_start:fn_end]):
                scopes.append((fn_start, fn_end))

    if not scopes:
        return

    field_iter_patterns: list[re.Pattern[str]] = []
    for field_name in typeid_fields:
        escaped = re.escape(field_name)
        field_iter_patterns.append(
            re.compile(
                rf"\bself\s*\.\s*{escaped}\s*\.\s*(?:iter|iter_mut|keys|values|values_mut|into_iter)\s*\("
            )
        )
        field_iter_patterns.append(
            re.compile(rf"\bfor\b[^;{{}}]*\bin\b[^;{{}}]*\bself\s*\.\s*{escaped}\b")
        )

    for scope_start, scope_end in scopes:
        scope_text = code_only[scope_start:scope_end]
        for pattern in field_iter_patterns:
            for match in pattern.finditer(scope_text):
                line_no = _line_number_at(code_only, scope_start + match.start())
                detected.setdefault(
                    (line_no, "typeid_hash_iteration"),
                    "Avoid iterating TypeId-keyed collections in state_hash / PieParticipant; TypeId order is not deterministic across builds",
                )
        for match in TYPEID_LOCAL_BTREE_RE.finditer(scope_text):
            line_no = _line_number_at(code_only, scope_start + match.start())
            detected.setdefault(
                (line_no, "typeid_hash_iteration"),
                "Avoid TypeId-keyed collections inside state_hash / PieParticipant; TypeId order is not deterministic across builds",
            )


def scan_rust_file(
    rel_path: str,
    source: str,
    allow_prefixes: tuple[str, ...],
    scoped_allowlist: tuple[tuple[str, str, str, str], ...],
) -> tuple[list[Finding], list[Finding]]:
    """Scan a single Rust source file and return (violations, allowlisted)."""
    raw_lines = source.splitlines()
    stripped = strip_rust_comments_and_strings(source)
    code_only = mask_cfg_test_sections(stripped)

    # 使用 (line, rule) 去重，避免同一行被多条规则重复上报
    detected: dict[tuple[int, str], str] = {}

    for rule, pattern, message in RULE_SPECS:
        for match in pattern.finditer(code_only):
            line_no = _line_number_at(code_only, match.start())
            detected.setdefault((line_no, rule), message)

    # 检测多行或花括号分组导入：use std::collections::{..., HashMap, HashSet, ...};
    for group_match in USE_COLLECTIONS_GROUP_RE.finditer(code_only):
        body = group_match.group("body")
        body_start = group_match.start("body")
        for item_match in WORD_HASHMAP_RE.finditer(body):
            line_no = _line_number_at(code_only, body_start + item_match.start())
            detected.setdefault(
                (line_no, "std_hashmap"),
                "Use BTreeMap instead of std::collections::HashMap for deterministic iteration",
            )
        for item_match in WORD_HASHSET_RE.finditer(body):
            line_no = _line_number_at(code_only, body_start + item_match.start())
            detected.setdefault(
                (line_no, "std_hashset"),
                "Use BTreeSet instead of std::collections::HashSet for deterministic iteration",
            )

    # 新增专项确定性门禁扫描
    _scan_pretty_config_newline(code_only, source, detected)
    dup_fn_spans = _scan_duplicate_canonical_f32_bits(rel_path, code_only, detected)
    _scan_raw_float_to_bits(rel_path, code_only, dup_fn_spans, detected)
    _scan_typeid_hash_iteration(code_only, detected)

    violations: list[Finding] = []
    allowlisted: list[Finding] = []

    for (line_no, rule), message in sorted(detected.items()):
        snippet = raw_lines[line_no - 1].strip() if 1 <= line_no <= len(raw_lines) else ""
        reason = _check_allowlist(
            rel_path=rel_path,
            rule=rule,
            raw_lines=raw_lines,
            line_no=line_no,
            allow_prefixes=allow_prefixes,
            scoped_allowlist=scoped_allowlist,
        )
        finding = Finding(
            path=rel_path,
            line=line_no,
            rule=rule,
            message=message,
            snippet=snippet,
            allow_reason=reason,
        )
        if reason is not None:
            allowlisted.append(finding)
        else:
            violations.append(finding)

    return violations, allowlisted


def collect_target_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Collect sorted Rust source files under crates/*/src/**/*.rs excluding test/example/bench dirs."""
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return []
    files: list[pathlib.Path] = []
    for crate_dir in sorted(crates_dir.iterdir()):
        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in sorted(src_dir.rglob("*.rs")):
            rel_parts = rs_file.relative_to(src_dir).parts
            if any(part in SKIPPED_DIR_NAMES for part in rel_parts[:-1]):
                continue
            files.append(rs_file)
    files.sort(key=lambda p: p.relative_to(root).as_posix())
    return files


def run_audit(
    root: pathlib.Path,
    extra_allow_paths: tuple[str, ...] = (),
    use_default_allowlist: bool = True,
) -> dict[str, Any]:
    """Execute determinism lint scan across the repository and return a deterministic report."""
    resolved_root = root.resolve()
    allow_prefixes = (
        DEFAULT_ALLOW_PATH_PREFIXES + extra_allow_paths
        if use_default_allowlist
        else extra_allow_paths
    )
    scoped_allowlist = DEFAULT_SCOPED_ALLOWLIST if use_default_allowlist else ()

    target_files = collect_target_files(resolved_root)
    all_violations: list[Finding] = []
    all_allowlisted: list[Finding] = []

    for rs_file in target_files:
        rel_path = rs_file.relative_to(resolved_root).as_posix()
        source = rs_file.read_text(encoding="utf-8")
        violations, allowlisted = scan_rust_file(
            rel_path=rel_path,
            source=source,
            allow_prefixes=allow_prefixes,
            scoped_allowlist=scoped_allowlist,
        )
        all_violations.extend(violations)
        all_allowlisted.extend(allowlisted)

    all_violations.sort(key=lambda item: item.sort_key())
    all_allowlisted.sort(key=lambda item: item.sort_key())

    return {
        "allowlisted": [item.to_dict() for item in all_allowlisted],
        "allowlisted_count": len(all_allowlisted),
        "ok": len(all_violations) == 0,
        "scanned_files": len(target_files),
        "schema_version": SCHEMA_VERSION,
        "violation_count": len(all_violations),
        "violations": [item.to_dict() for item in all_violations],
    }


def format_json_report(report: dict[str, Any]) -> str:
    """Format report as byte-for-byte deterministic JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def format_text_report(report: dict[str, Any]) -> str:
    """Format report as human-readable diagnostic summary."""
    lines = [
        (
            f"Determinism lint scan: scanned {report['scanned_files']} files, "
            f"{report['violation_count']} violations, {report['allowlisted_count']} allowlisted."
        )
    ]
    for item in report["violations"]:
        lines.append(
            f"  [ERROR] {item['path']}:{item['line']} ({item['rule']}): {item['message']}"
        )
        if item["snippet"]:
            lines.append(f"          {item['snippet']}")
    if report["ok"]:
        lines.append("PASS: zero determinism violations detected.")
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    default_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Static determinism lint scanner for crates/*/src/**/*.rs. "
            "Detects HashMap/HashSet, Instant::now, SystemTime::now, rand::thread_rng/random, "
            "DefaultHasher/RandomState, TypeId hash iteration, PrettyConfig without .new_line(\"\\n\"), "
            "raw float .to_bits(), and duplicate canonical_f32_bits."
        )
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=default_root,
        help="Repository root directory to scan (default: repo root).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit byte-deterministic JSON report to stdout.",
    )
    parser.add_argument(
        "--allow-path",
        action="append",
        default=[],
        help="Additional relative path prefix to allowlist (repeatable).",
    )
    parser.add_argument(
        "--no-default-allowlist",
        action="store_true",
        help="Disable built-in crate/module allowlist entries.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on pass and 1 on violations."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = run_audit(
        root=args.root,
        extra_allow_paths=tuple(args.allow_path),
        use_default_allowlist=not args.no_default_allowlist,
    )
    if args.json:
        sys.stdout.write(format_json_report(report))
    else:
        sys.stdout.write(format_text_report(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
