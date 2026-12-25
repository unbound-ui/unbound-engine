#!/usr/bin/env python3
"""Static hygiene auditor for GitHub Actions workflows under .github/workflows/."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any

SCHEMA_VERSION = 1

KNOWN_TRIGGERS: frozenset[str] = frozenset(
    {
        "branch_protection_rule",
        "check_run",
        "check_suite",
        "create",
        "delete",
        "deployment",
        "deployment_status",
        "discussion",
        "discussion_comment",
        "fork",
        "gollum",
        "issue_comment",
        "issues",
        "label",
        "merge_group",
        "milestone",
        "page_build",
        "public",
        "pull_request",
        "pull_request_comment",
        "pull_request_review",
        "pull_request_review_comment",
        "pull_request_target",
        "push",
        "registry_package",
        "release",
        "repository_dispatch",
        "schedule",
        "status",
        "watch",
        "workflow_call",
        "workflow_dispatch",
        "workflow_run",
    }
)

VALID_PERMISSION_LEVELS: frozenset[str] = frozenset({"read", "write", "none"})
OVERBROAD_PERMISSION_SCALARS: frozenset[str] = frozenset({"write-all", "read-all"})
PR_FORBIDDEN_WRITE_SCOPES: frozenset[str] = frozenset(
    {
        "actions",
        "contents",
        "id-token",
        "packages",
        "security-events",
    }
)

# Canonical Rust toolchain and cache actions expected across repository workflows.
CANONICAL_RUST_TOOLCHAIN_ACTION = "dtolnay/rust-toolchain@master"
CANONICAL_RUST_CACHE_ACTION = "Swatinem/rust-cache@v2"
LEGACY_RUST_ACTIONS: tuple[str, ...] = (
    "actions-rs/toolchain",
    "actions-rs/cargo",
    "actions-rs/clippy-check",
)

# Cargo subcommands that perform compilation/testing and should use Rust caching.
CARGO_BUILD_CMD_RE = re.compile(
    r"\bcargo\s+(?:nextest|test|clippy|build|run|bench|check)\b"
)

# Cron field validation (standard 5-field POSIX cron expression).
CRON_FIELD_RE = re.compile(r"^[0-9*,/\-]+$")

# Plaintext secret patterns (never match ${{ secrets.* }} or $ENV_VAR references).
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
)

HARDCODED_CREDENTIAL_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b
    (?:[A-Z0-9_]*?(?:API_KEY|SECRET_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_TOKEN|GH_TOKEN|GITHUB_TOKEN|PASSWORD))
    \s*[:=]\s*
    (?P<quote>["']?)
    (?P<value>[A-Za-z0-9_/+=-]{16,})
    (?P=quote)
    (?:\s|$|\#)
    """
)

# Script invocation patterns inside workflow `run:` blocks.
INTERPRETER_SCRIPT_RE = re.compile(
    r"""(?x)
    \b(?:python3?|bash|sh)\s+
    (?:-[A-Za-z0-9]+\s+)*
    ["']?(?P<path>(?:\./)?scripts/[A-Za-z0-9_./\-]+\.(?:py|sh))["']?
    """
)
DIRECT_SCRIPT_EXEC_RE = re.compile(
    r"""(?x)
    (?:^|[;&|(\s])
    (?P<path>\./scripts/[A-Za-z0-9_./\-]+\.(?:py|sh))
    (?=$|[;&|)\s])
    """
)


@dataclasses.dataclass(frozen=True)
class Violation:
    """Deterministic workflow hygiene violation record."""

    workflow: str
    line: int
    rule: str
    message: str

    def sort_key(self) -> tuple[str, int, str, str]:
        """Return a stable ordering key for byte-deterministic output."""
        return (self.workflow, self.line, self.rule, self.message)

    def to_dict(self) -> dict[str, Any]:
        """Serialize violation into a JSON-compatible dictionary."""
        return {
            "line": self.line,
            "message": self.message,
            "rule": self.rule,
            "workflow": self.workflow,
        }


@dataclasses.dataclass
class StepInfo:
    """Parsed metadata for a single job step."""

    line: int
    name: str | None = None
    uses: str | None = None
    with_map: dict[str, tuple[str, int]] = dataclasses.field(default_factory=dict)
    run_lines: list[tuple[int, str]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class JobInfo:
    """Parsed metadata for a single workflow job."""

    job_id: str
    line: int
    uses: str | None = None
    runs_on: str | None = None
    timeout_minutes: str | None = None
    has_permissions: bool = False
    permissions_scalar: str | None = None
    permissions_map: dict[str, tuple[str, int]] = dataclasses.field(default_factory=dict)
    steps: list[StepInfo] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class WorkflowInfo:
    """Parsed static structure of a GitHub Actions workflow YAML file."""

    rel_path: str
    name: str | None = None
    name_line: int = 1
    has_on: bool = False
    on_line: int = 1
    triggers: dict[str, int] = dataclasses.field(default_factory=dict)
    trigger_subkeys: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    crons: list[tuple[int, str]] = dataclasses.field(default_factory=list)
    has_permissions: bool = False
    permissions_line: int = 1
    permissions_scalar: str | None = None
    permissions_map: dict[str, tuple[str, int]] = dataclasses.field(default_factory=dict)
    jobs: list[JobInfo] = dataclasses.field(default_factory=list)


def _strip_inline_comment(value: str) -> str:
    """Strip an unquoted trailing YAML `# comment`."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].rstrip()
    return value.strip()


def _unquote(value: str) -> str:
    """Remove matching surrounding single or double quotes."""
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    return text


def _parse_inline_list(value: str) -> list[str]:
    """Parse a simple inline YAML list `[a, b, c]` into stripped items."""
    inner = value.strip()[1:-1].strip()
    if not inner:
        return []
    return [_unquote(part.strip()) for part in inner.split(",") if part.strip()]


def _split_kv(stripped_line: str) -> tuple[str, str] | None:
    """Split a YAML `key: value` line while respecting quoted keys and values."""
    if ":" not in stripped_line:
        return None
    # Reject lines starting with list dash unless caller stripped `- `.
    colon_idx = -1
    in_single = False
    in_double = False
    for idx, ch in enumerate(stripped_line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(stripped_line) or stripped_line[idx + 1].isspace():
                colon_idx = idx
                break
    if colon_idx <= 0:
        return None
    key = _unquote(stripped_line[:colon_idx].strip())
    raw_val = _strip_inline_comment(stripped_line[colon_idx + 1 :].strip())
    return key, raw_val


def _is_block_scalar(raw_val: str) -> bool:
    """Return True when a YAML value starts a literal/folded block scalar."""
    return raw_val in ("|", "|-", "|+", ">", ">-", ">+")


def parse_workflow_yaml(rel_path: str, text: str) -> WorkflowInfo:
    """Parse key GitHub Actions structures from a workflow YAML file without PyYAML."""
    info = WorkflowInfo(rel_path=rel_path)
    lines = text.splitlines()
    n = len(lines)
    i = 0

    top_section: str | None = None
    on_indent: int | None = None
    current_trigger: str | None = None
    current_trigger_indent: int | None = None
    jobs_indent: int | None = None
    current_job: JobInfo | None = None
    current_job_indent: int | None = None
    job_subsection: str | None = None
    job_subsection_indent: int | None = None
    current_step: StepInfo | None = None
    step_indent: int | None = None
    step_subsection: str | None = None
    step_subsection_indent: int | None = None

    while i < n:
        raw_line = lines[i]
        line_no = i + 1
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))

        # Top-level keys (indent == 0).
        if indent == 0:
            kv = _split_kv(stripped)
            top_section = None
            current_trigger = None
            current_job = None
            job_subsection = None
            current_step = None
            step_subsection = None
            if kv is None:
                i += 1
                continue
            key, val = kv
            if key == "name":
                info.name = _unquote(val) if val else ""
                info.name_line = line_no
            elif key == "on":
                info.has_on = True
                info.on_line = line_no
                top_section = "on"
                on_indent = None
                if val:
                    if val.startswith("[") and val.endswith("]"):
                        for ev in _parse_inline_list(val):
                            info.triggers[ev] = line_no
                            info.trigger_subkeys.setdefault(ev, set())
                    else:
                        ev = _unquote(val)
                        info.triggers[ev] = line_no
                        info.trigger_subkeys.setdefault(ev, set())
            elif key == "permissions":
                info.has_permissions = True
                info.permissions_line = line_no
                top_section = "permissions"
                if val:
                    info.permissions_scalar = _unquote(val)
            elif key == "jobs":
                top_section = "jobs"
                jobs_indent = None
            else:
                top_section = key
            i += 1
            continue

        # Inside top-level `on:` section.
        if top_section == "on":
            if on_indent is None:
                on_indent = indent
            if indent == on_indent:
                current_trigger = None
                current_trigger_indent = None
                if stripped.startswith("- "):
                    ev = _unquote(_strip_inline_comment(stripped[2:].strip()))
                    if ev:
                        info.triggers[ev] = line_no
                        info.trigger_subkeys.setdefault(ev, set())
                else:
                    kv = _split_kv(stripped)
                    if kv is not None:
                        ev, ev_val = kv
                        info.triggers[ev] = line_no
                        info.trigger_subkeys.setdefault(ev, set())
                        current_trigger = ev
                        current_trigger_indent = indent
                        if ev_val and ev_val not in ("{}", "[]"):
                            info.trigger_subkeys[ev].add("<inline>")
            elif current_trigger is not None and current_trigger_indent is not None:
                if current_trigger == "schedule":
                    cron_text = stripped[2:].strip() if stripped.startswith("- ") else stripped
                    kv = _split_kv(cron_text)
                    if kv is not None and kv[0] == "cron":
                        info.crons.append((line_no, _unquote(kv[1])))
                else:
                    sub_text = stripped[2:].strip() if stripped.startswith("- ") else stripped
                    kv = _split_kv(sub_text)
                    if kv is not None and indent > current_trigger_indent:
                        info.trigger_subkeys[current_trigger].add(kv[0])
            i += 1
            continue

        # Inside top-level `permissions:` section.
        if top_section == "permissions":
            kv = _split_kv(stripped)
            if kv is not None:
                scope, level = kv
                info.permissions_map[scope] = (_unquote(level), line_no)
            i += 1
            continue

        # Inside top-level `jobs:` section.
        if top_section == "jobs":
            if jobs_indent is None:
                jobs_indent = indent
            if indent == jobs_indent:
                kv = _split_kv(stripped)
                current_job = None
                current_job_indent = None
                job_subsection = None
                job_subsection_indent = None
                current_step = None
                step_indent = None
                step_subsection = None
                step_subsection_indent = None
                if kv is not None:
                    current_job = JobInfo(job_id=kv[0], line=line_no)
                    info.jobs.append(current_job)
                    current_job_indent = indent
                i += 1
                continue

            if current_job is None or current_job_indent is None:
                i += 1
                continue

            # Job-level keys (direct children of current_job).
            if job_subsection_indent is None or indent <= job_subsection_indent:
                # Check whether this is a direct job property.
                if indent > current_job_indent and (
                    job_subsection_indent is None or indent == job_subsection_indent
                ):
                    kv = _split_kv(stripped)
                    if kv is not None:
                        jkey, jval = kv
                        job_subsection = jkey
                        job_subsection_indent = indent
                        current_step = None
                        step_indent = None
                        step_subsection = None
                        step_subsection_indent = None
                        if jkey == "uses":
                            current_job.uses = _unquote(jval)
                        elif jkey == "runs-on":
                            current_job.runs_on = _unquote(jval)
                        elif jkey == "timeout-minutes":
                            current_job.timeout_minutes = _unquote(jval)
                        elif jkey == "permissions":
                            current_job.has_permissions = True
                            if jval:
                                current_job.permissions_scalar = _unquote(jval)
                        i += 1
                        continue

            # Inside job-level `permissions:`.
            if job_subsection == "permissions" and job_subsection_indent is not None:
                if indent > job_subsection_indent:
                    kv = _split_kv(stripped)
                    if kv is not None:
                        current_job.permissions_map[kv[0]] = (_unquote(kv[1]), line_no)
                    i += 1
                    continue

            # Inside job-level `steps:`.
            if job_subsection == "steps" and job_subsection_indent is not None:
                if indent > job_subsection_indent:
                    if stripped.startswith("- "):
                        if step_indent is None or indent <= step_indent:
                            step_indent = indent
                            current_step = StepInfo(line=line_no)
                            current_job.steps.append(current_step)
                            step_subsection = None
                            step_subsection_indent = None
                            rest = stripped[2:].strip()
                            kv = _split_kv(rest)
                            if kv is not None:
                                skey, sval = kv
                                step_subsection = skey
                                step_subsection_indent = indent + 2
                                if skey == "name":
                                    current_step.name = _unquote(sval)
                                elif skey == "uses":
                                    current_step.uses = _unquote(sval)
                                elif skey == "run":
                                    if _is_block_scalar(sval):
                                        i += 1
                                        block_indent: int | None = None
                                        while i < n:
                                            bline = lines[i]
                                            if not bline.strip():
                                                current_step.run_lines.append((i + 1, ""))
                                                i += 1
                                                continue
                                            bindent = len(bline) - len(bline.lstrip(" "))
                                            if bindent <= indent:
                                                break
                                            if block_indent is None:
                                                block_indent = bindent
                                            current_step.run_lines.append(
                                                (i + 1, bline[min(bindent, block_indent) :])
                                            )
                                            i += 1
                                        continue
                                    elif sval:
                                        current_step.run_lines.append((line_no, _unquote(sval)))
                            i += 1
                            continue

                    if current_step is not None and step_indent is not None:
                        # Step-level keys (e.g. `uses:`, `with:`, `run:`).
                        if step_subsection == "with" and step_subsection_indent is not None:
                            if indent > step_subsection_indent:
                                kv = _split_kv(stripped)
                                if kv is not None:
                                    current_step.with_map[kv[0]] = (_unquote(kv[1]), line_no)
                                i += 1
                                continue

                        kv = _split_kv(stripped)
                        if kv is not None:
                            skey, sval = kv
                            step_subsection = skey
                            step_subsection_indent = indent
                            if skey == "name":
                                current_step.name = _unquote(sval)
                            elif skey == "uses":
                                current_step.uses = _unquote(sval)
                            elif skey == "run":
                                if _is_block_scalar(sval):
                                    i += 1
                                    block_indent = None
                                    while i < n:
                                        bline = lines[i]
                                        if not bline.strip():
                                            current_step.run_lines.append((i + 1, ""))
                                            i += 1
                                            continue
                                        bindent = len(bline) - len(bline.lstrip(" "))
                                        if bindent <= indent:
                                            break
                                        if block_indent is None:
                                            block_indent = bindent
                                        current_step.run_lines.append(
                                            (i + 1, bline[min(bindent, block_indent) :])
                                        )
                                        i += 1
                                    continue
                                elif sval:
                                    current_step.run_lines.append((line_no, _unquote(sval)))
                    i += 1
                    continue

        i += 1

    return info


def _validate_cron_expression(expr: str) -> bool:
    """Return True when a cron string has 5 syntactically plausible fields."""
    fields = expr.strip().split()
    if len(fields) != 5:
        return False
    return all(bool(CRON_FIELD_RE.match(field)) for field in fields)


def _scan_plaintext_secrets(rel_path: str, text: str) -> list[Violation]:
    """Scan raw workflow text for hardcoded plaintext secret/token literals."""
    violations: list[Violation] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Check high-confidence token formats first.
        matched_specific = False
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(raw_line):
                matched_specific = True
                violations.append(
                    Violation(
                        workflow=rel_path,
                        line=line_no,
                        rule="plaintext_secret_detected",
                        message=(
                            f"Potential plaintext secret ({label}) detected at line {line_no}; "
                            "store credentials in GitHub Secrets (${{ secrets.* }})."
                        ),
                    )
                )
        if matched_specific:
            continue

        # Check hardcoded secret-like key assignments without expression interpolation.
        if "${{" in raw_line:
            continue
        match = HARDCODED_CREDENTIAL_ASSIGN_RE.search(raw_line)
        if match:
            val = match.group("value")
            if val.startswith("$") or val.lower() in {"changeme", "placeholder", "example"}:
                continue
            violations.append(
                Violation(
                    workflow=rel_path,
                    line=line_no,
                    rule="plaintext_secret_detected",
                    message=(
                        f"Hardcoded credential literal detected at line {line_no}; "
                        "reference GitHub Secrets (${{ secrets.* }}) instead."
                    ),
                )
            )
    return violations


def _extract_referenced_scripts(
    workflow: WorkflowInfo,
) -> list[tuple[int, str, str]]:
    """Extract (line_no, normalized_rel_path, kind) for local scripts and local actions."""
    refs: list[tuple[int, str, str]] = []
    seen: set[tuple[int, str]] = set()

    for job in workflow.jobs:
        if job.uses and job.uses.startswith("./"):
            rel = job.uses[2:].split("@", 1)[0].rstrip("/")
            if (job.line, rel) not in seen:
                seen.add((job.line, rel))
                refs.append((job.line, rel, "local_workflow"))

        for step in job.steps:
            if step.uses and step.uses.startswith("./"):
                rel = step.uses[2:].split("@", 1)[0].rstrip("/")
                if (step.line, rel) not in seen:
                    seen.add((step.line, rel))
                    refs.append((step.line, rel, "local_action"))

            for run_line_no, run_line in step.run_lines:
                stripped = run_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for pattern in (INTERPRETER_SCRIPT_RE, DIRECT_SCRIPT_EXEC_RE):
                    for match in pattern.finditer(run_line):
                        raw_path = match.group("path")
                        norm = raw_path[2:] if raw_path.startswith("./") else raw_path
                        if (run_line_no, norm) not in seen:
                            seen.add((run_line_no, norm))
                            refs.append((run_line_no, norm, "script"))

    return refs


def _audit_single_workflow(
    repo_root: pathlib.Path,
    workflow_path: pathlib.Path,
) -> tuple[WorkflowInfo, list[str], list[Violation]]:
    """Audit a single workflow YAML file and return (info, referenced_scripts, violations)."""
    rel_path = workflow_path.relative_to(repo_root).as_posix()
    text = workflow_path.read_text(encoding="utf-8")
    wf = parse_workflow_yaml(rel_path, text)
    violations: list[Violation] = []

    # 1. Name and triggers hygiene.
    if not wf.name:
        violations.append(
            Violation(
                workflow=rel_path,
                line=wf.name_line,
                rule="workflow_missing_name",
                message="Workflow must declare a non-empty top-level `name:`.",
            )
        )

    if not wf.has_on or not wf.triggers:
        violations.append(
            Violation(
                workflow=rel_path,
                line=wf.on_line,
                rule="workflow_missing_triggers",
                message="Workflow must declare explicit triggers under top-level `on:`.",
            )
        )
    else:
        for ev_name, ev_line in sorted(wf.triggers.items()):
            if ev_name not in KNOWN_TRIGGERS:
                violations.append(
                    Violation(
                        workflow=rel_path,
                        line=ev_line,
                        rule="workflow_unknown_trigger",
                        message=f"Unknown or misspelled GitHub Actions trigger '{ev_name}'.",
                    )
                )
        if "push" in wf.triggers:
            push_subkeys = wf.trigger_subkeys.get("push", set())
            if not push_subkeys.intersection({"branches", "branches-ignore", "tags", "paths", "<inline>"}):
                violations.append(
                    Violation(
                        workflow=rel_path,
                        line=wf.triggers["push"],
                        rule="workflow_wildcard_push_trigger",
                        message=(
                            "`on.push` must scope `branches`, `tags`, or `paths` "
                            "instead of firing on every branch push."
                        ),
                    )
                )
        for cron_line, cron_expr in wf.crons:
            if not _validate_cron_expression(cron_expr):
                violations.append(
                    Violation(
                        workflow=rel_path,
                        line=cron_line,
                        rule="workflow_invalid_cron",
                        message=f"Invalid 5-field cron expression '{cron_expr}' in `on.schedule`.",
                    )
                )

    if not wf.jobs:
        violations.append(
            Violation(
                workflow=rel_path,
                line=1,
                rule="workflow_missing_jobs",
                message="Workflow must define at least one job under `jobs:`.",
            )
        )

    # 2. Explicit & least-privilege permissions hygiene.
    is_pr_workflow = "pull_request" in wf.triggers or "pull_request_target" in wf.triggers
    all_jobs_have_perms = bool(wf.jobs) and all(job.has_permissions for job in wf.jobs)
    if not wf.has_permissions and not all_jobs_have_perms:
        violations.append(
            Violation(
                workflow=rel_path,
                line=wf.permissions_line,
                rule="workflow_missing_permissions",
                message=(
                    "Workflow must explicitly declare top-level `permissions:` "
                    "(or declare `permissions:` on every job)."
                ),
            )
        )

    def _check_permissions_block(
        scalar: str | None,
        perm_map: dict[str, tuple[str, int]],
        default_line: int,
        owner_label: str,
    ) -> None:
        if scalar is not None and scalar in OVERBROAD_PERMISSION_SCALARS:
            violations.append(
                Violation(
                    workflow=rel_path,
                    line=default_line,
                    rule="workflow_overbroad_permissions",
                    message=(
                        f"{owner_label} uses overbroad `permissions: {scalar}`; "
                        "enumerate minimal explicit scopes instead."
                    ),
                )
            )
        for scope, (level, p_line) in sorted(perm_map.items()):
            if level not in VALID_PERMISSION_LEVELS:
                violations.append(
                    Violation(
                        workflow=rel_path,
                        line=p_line,
                        rule="workflow_invalid_permission_level",
                        message=(
                            f"{owner_label} sets invalid permission level "
                            f"`{scope}: {level}` (expected read/write/none)."
                        ),
                    )
                )
            if is_pr_workflow and level == "write" and scope in PR_FORBIDDEN_WRITE_SCOPES:
                violations.append(
                    Violation(
                        workflow=rel_path,
                        line=p_line,
                        rule="workflow_overbroad_permissions",
                        message=(
                            f"Pull-request workflow {owner_label} must not grant "
                            f"write permission on `{scope}`."
                        ),
                    )
                )

    if wf.has_permissions:
        _check_permissions_block(
            wf.permissions_scalar,
            wf.permissions_map,
            wf.permissions_line,
            "top-level workflow",
        )
    for job in wf.jobs:
        if job.has_permissions:
            _check_permissions_block(
                job.permissions_scalar,
                job.permissions_map,
                job.line,
                f"job '{job.job_id}'",
            )

    # 3. Job timeouts, Rust toolchain, and Rust cache consistency.
    for job in wf.jobs:
        if job.runs_on and not job.uses and not job.timeout_minutes:
            violations.append(
                Violation(
                    workflow=rel_path,
                    line=job.line,
                    rule="job_missing_timeout",
                    message=(
                        f"Job '{job.job_id}' declares `runs-on` without `timeout-minutes`."
                    ),
                )
            )

        uses_cargo_build = False
        has_rust_cache = False
        for step in job.steps:
            if step.uses:
                # Check legacy Rust actions.
                for legacy in LEGACY_RUST_ACTIONS:
                    if step.uses.startswith(legacy):
                        violations.append(
                            Violation(
                                workflow=rel_path,
                                line=step.line,
                                rule="rust_toolchain_action_inconsistent",
                                message=(
                                    f"Job '{job.job_id}' uses deprecated Rust action "
                                    f"'{step.uses}'; standardize on '{CANONICAL_RUST_TOOLCHAIN_ACTION}'."
                                ),
                            )
                        )
                # Check dtolnay/rust-toolchain pin consistency.
                if step.uses.startswith("dtolnay/rust-toolchain"):
                    if step.uses != CANONICAL_RUST_TOOLCHAIN_ACTION:
                        violations.append(
                            Violation(
                                workflow=rel_path,
                                line=step.line,
                                rule="rust_toolchain_action_inconsistent",
                                message=(
                                    f"Job '{job.job_id}' uses '{step.uses}'; standardize on "
                                    f"'{CANONICAL_RUST_TOOLCHAIN_ACTION}'."
                                ),
                            )
                        )
                # Check Swatinem/rust-cache consistency.
                if step.uses.startswith("Swatinem/rust-cache"):
                    has_rust_cache = True
                    if step.uses != CANONICAL_RUST_CACHE_ACTION:
                        violations.append(
                            Violation(
                                workflow=rel_path,
                                line=step.line,
                                rule="rust_cache_action_inconsistent",
                                message=(
                                    f"Job '{job.job_id}' uses '{step.uses}'; standardize on "
                                    f"'{CANONICAL_RUST_CACHE_ACTION}'."
                                ),
                            )
                        )
                    shared_key = step.with_map.get("shared-key")
                    if not shared_key or not shared_key[0].strip():
                        violations.append(
                            Violation(
                                workflow=rel_path,
                                line=step.line,
                                rule="rust_cache_missing_shared_key",
                                message=(
                                    f"Job '{job.job_id}' using `{CANONICAL_RUST_CACHE_ACTION}` "
                                    "must specify a non-empty `with.shared-key`."
                                ),
                            )
                        )
                    save_if = step.with_map.get("save-if")
                    if is_pr_workflow and save_if is not None and save_if[0].strip().lower() == "true":
                        violations.append(
                            Violation(
                                workflow=rel_path,
                                line=save_if[1],
                                rule="rust_cache_unconditional_pr_save",
                                message=(
                                    f"PR workflow job '{job.job_id}' must not set "
                                    "`save-if: true` on rust-cache; restrict writes to default branch."
                                ),
                            )
                        )

            for _, run_line in step.run_lines:
                if CARGO_BUILD_CMD_RE.search(run_line):
                    uses_cargo_build = True

        if uses_cargo_build and not has_rust_cache and not job.uses:
            violations.append(
                Violation(
                    workflow=rel_path,
                    line=job.line,
                    rule="rust_cache_action_inconsistent",
                    message=(
                        f"Job '{job.job_id}' runs Cargo build/test commands without "
                        f"`{CANONICAL_RUST_CACHE_ACTION}`."
                    ),
                )
            )

    # 4. Plaintext secret scan.
    violations.extend(_scan_plaintext_secrets(rel_path, text))

    # 5. Referenced local scripts and actions must exist in repository.
    referenced_scripts: list[str] = []
    for ref_line, ref_rel_path, ref_kind in _extract_referenced_scripts(wf):
        referenced_scripts.append(ref_rel_path)
        target = repo_root / ref_rel_path
        if not target.exists():
            violations.append(
                Violation(
                    workflow=rel_path,
                    line=ref_line,
                    rule="missing_referenced_script",
                    message=(
                        f"Referenced {ref_kind} path '{ref_rel_path}' does not exist "
                        "in the repository."
                    ),
                )
            )

    return wf, sorted(set(referenced_scripts)), violations


def check_ci_workflows(repo_root: pathlib.Path) -> dict[str, Any]:
    """Audit all .github/workflows/*.yml and *.yaml files and return a deterministic report."""
    workflows_dir = repo_root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        raise FileNotFoundError(f"workflows directory not found: {workflows_dir}")

    workflow_files = sorted(
        list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml")),
        key=lambda path: path.relative_to(repo_root).as_posix(),
    )

    checked_workflows: list[str] = []
    all_referenced_scripts: set[str] = set()
    all_violations: list[Violation] = []
    total_jobs = 0

    for wf_path in workflow_files:
        if not wf_path.is_file():
            continue
        wf_info, refs, violations = _audit_single_workflow(repo_root, wf_path)
        checked_workflows.append(wf_info.rel_path)
        total_jobs += len(wf_info.jobs)
        all_referenced_scripts.update(refs)
        all_violations.extend(violations)

    all_violations.sort(key=lambda item: item.sort_key())

    by_rule: dict[str, int] = {}
    for violation in all_violations:
        by_rule[violation.rule] = by_rule.get(violation.rule, 0) + 1

    status = "ok" if not all_violations else "failed"
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "checked_workflows": checked_workflows,
        "referenced_scripts": sorted(all_referenced_scripts),
        "summary": {
            "workflow_count": len(checked_workflows),
            "job_count": total_jobs,
            "referenced_script_count": len(all_referenced_scripts),
            "violation_count": len(all_violations),
            "by_rule": dict(sorted(by_rule.items())),
        },
        "violations": [item.to_dict() for item in all_violations],
    }


def format_text_report(report: dict[str, Any]) -> str:
    """Format CI workflow audit report into deterministic human-readable text."""
    summary = report["summary"]
    lines = [
        f"CI workflow hygiene check: {report['status'].upper()}",
        (
            f"Checked workflows: {summary['workflow_count']}, "
            f"jobs: {summary['job_count']}, "
            f"referenced scripts: {summary['referenced_script_count']}, "
            f"violations: {summary['violation_count']}"
        ),
    ]
    for item in report["violations"]:
        lines.append(
            f"- [{item['rule']}] {item['workflow']}:{item['line']}: {item['message']}"
        )
    return "\n".join(lines) + "\n"


def format_json_report(report: dict[str, Any]) -> str:
    """Serialize report to canonical deterministic JSON."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Audit .github/workflows/*.yml for trigger clarity, least-privilege permissions, "
            "Rust toolchain/cache consistency, secret hygiene, and script path existence."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Repository root directory containing .github/workflows/.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit deterministic JSON report.",
    )
    parser.add_argument(
        "--output",
        help="Optional file path to write the rendered report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning 0 on clean pass, 1 on violations, 2 on usage/IO error."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = pathlib.Path(args.repo_root).resolve()

    try:
        report = check_ci_workflows(repo_root)
    except (FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    rendered = format_json_report(report) if args.json_output else format_text_report(report)
    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
