"""Discover checkout-owned AI instructions without injecting their text into MCP."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterable
from pathlib import Path

from gitlab_security_mcp.util import log_unexpected, read_bounded, resolve_inside

_ANCESTOR_RULES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md")
_ROOT_RULES = (
    ".github/copilot-instructions.md",
    ".gitlab/duo/chat-rules.md",
    ".cursorrules",
    ".windsurfrules",
)
_RULE_DIRS = {
    ".github/instructions": (".instructions.md",),
    ".cursor/rules": (".mdc", ".md"),
    ".claude/rules": (".md",),
    ".windsurf/rules": (".md",),
}
_SKILL_DIRS = (
    ".github/skills",
    ".cursor/skills",
    ".claude/skills",
    ".agents/skills",
    ".windsurf/skills",
    "skills",
)
_AGENT_DIRS = (".github/agents", ".cursor/agents", ".claude/agents")
_AGENT_SUFFIX = ".md"
_SKILL_FILENAME = "SKILL.md"
_MAX_RULE_BYTES = 256 * 1024
_MAX_RULE_FILES = 512
_MAX_RULE_INVENTORY_BYTES = 8 * 1024 * 1024
_MAX_RULE_DIRECTORY_ENTRIES = 4096
_SOURCE_LOCATION_SUFFIX = re.compile(r":\d+(?::\d+|-\d+)?\s*$")
_AUDIT_LOCATION = re.compile(r"^\[([^\]]+)\]\([^)\s]+#L\d+\)$")
_DISCOVERY_OPERATION = "discovering project AI guardrails"
_TOO_MANY_RULE_ENTRIES = "Project AI guardrail directories exceed {} entries."
_TOO_MANY_RULES = "Project AI guardrail inventory exceeds {} files."
_RULE_INVENTORY_TOO_LARGE = "Project AI guardrail inventory exceeds {} bytes."
_UNSAFE_RULE = "Project AI guardrail is not a regular file inside the checkout: {}"
_OVERSIZED_RULE = "Project AI guardrail exceeds the size limit: {}"
_REVIEW_INSTRUCTIONS = (
    "- Before any edit, read applicable checkout rules and relevant skills and agent "
    "files. Check nested rules for any additional edit paths; reuse only unchanged files.\n"
    "- Tool safety, evidence and human approval take precedence. If a rule conflicts "
    "with the edit or automated checks, stop that edit and report it."
)
REVIEW_REQUIRED = "PROJECT_GUARDRAILS_REQUIRED"
_DISCOVERY_FAILED = "PROJECT_GUARDRAILS_UNAVAILABLE"
_ACK_INSTRUCTIONS = (
    "Follow project_guardrails.instructions for the listed files. Only then retry "
    "select_security_fixes with the current receipt as project_guardrails_receipt. "
    "If blocked, stop; a receipt is not approval."
)
_TEST_ACK_INSTRUCTIONS = (
    "Read the applicable guardrails for the generated test path, then retry "
    "generate_aaa_test with this project_guardrails_receipt. A receipt is not approval."
)
_STALE_REVIEW = (
    "Project AI guardrails were not reviewed for this selection or have changed. "
    "Do not edit. Return to fix selection for a fresh review and human approval."
)


def candidate_targets(candidates: Iterable[dict]) -> tuple[str, ...]:
    """Collect both planned edit paths and source locations from candidate rows."""
    targets = set()
    for candidate in candidates:
        plan = candidate.get("proposed_fix") or {}
        location = candidate.get("location")
        if isinstance(location, dict):
            location = location.get("file") or location.get("path")
        elif isinstance(location, str) and (
            linked := _AUDIT_LOCATION.fullmatch(location)
        ):
            location = linked[1]
        for target in (*(plan.get("files") or ()), plan.get("file"), location):
            if isinstance(target, str) and target:
                targets.add(_SOURCE_LOCATION_SUFFIX.sub("", target))
    return tuple(sorted(targets))


def _rule_inventory(root: Path, targets: tuple[str, ...]) -> dict:
    """Hash relevant rules so an acknowledgment cannot outlive a policy edit."""
    dirs = {root}
    for target in targets:
        if path := resolve_inside(root, target):
            for parent in path.parents:
                if parent == root:
                    break
                if parent.is_relative_to(root):
                    dirs.add(parent)
    candidates = {parent / name for parent in dirs for name in _ANCESTOR_RULES}
    candidates.update(root / name for name in _ROOT_RULES)
    skills = set()
    agents = set()
    entries = 0
    for directory in (*_RULE_DIRS, *_SKILL_DIRS, *_AGENT_DIRS):
        base = root / directory
        try:
            base.lstat()
        except FileNotFoundError:
            continue
        if resolve_inside(root, base) is None or not base.is_dir():
            raise ValueError(_UNSAFE_RULE.format(directory))
        for folder, subdirs, names in os.walk(base, onerror=_raise_walk_error):
            entries += len(subdirs) + len(names)
            if entries > _MAX_RULE_DIRECTORY_ENTRIES:
                raise ValueError(
                    _TOO_MANY_RULE_ENTRIES.format(_MAX_RULE_DIRECTORY_ENTRIES)
                )
            for name in subdirs:
                child = Path(folder) / name
                if child.is_symlink():
                    raise ValueError(_UNSAFE_RULE.format(child.relative_to(root)))
            for name in names:
                path = Path(folder) / name
                if directory in _SKILL_DIRS and name == _SKILL_FILENAME:
                    skills.add(path)
                elif directory in _AGENT_DIRS and name.endswith(_AGENT_SUFFIX):
                    agents.add(path)
                elif directory in _RULE_DIRS and name.endswith(_RULE_DIRS[directory]):
                    candidates.add(path)
    found = {}
    total_bytes = 0
    for path in sorted(candidates | skills | agents):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        name = path.relative_to(root).as_posix()
        resolved = resolve_inside(root, path)
        if resolved is None or not resolved.is_file():
            raise ValueError(_UNSAFE_RULE.format(name))
        if len(found) >= _MAX_RULE_FILES:
            raise ValueError(_TOO_MANY_RULES.format(_MAX_RULE_FILES))
        raw = read_bounded(resolved, _MAX_RULE_BYTES)
        if raw is None:
            raise ValueError(_OVERSIZED_RULE.format(name))
        total_bytes += len(raw)
        if total_bytes > _MAX_RULE_INVENTORY_BYTES:
            raise ValueError(
                _RULE_INVENTORY_TOO_LARGE.format(_MAX_RULE_INVENTORY_BYTES)
            )
        found[name] = hashlib.sha256(raw).hexdigest()
    if not found:
        return {}
    return {
        "rules": [name for name in found if root / name in candidates],
        "skills": [name for name in found if root / name in skills],
        **(
            {"agents": [name for name in found if root / name in agents]}
            if agents
            else {}
        ),
        "receipt": hashlib.sha256(
            json.dumps([str(root), found], sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "instructions": _REVIEW_INSTRUCTIONS,
    }


def _raise_walk_error(error: OSError) -> None:
    """Never report a complete inventory after an unreadable rule directory."""
    raise error


def discover_project_guardrails(root: Path, targets: tuple[str, ...]) -> dict:
    """Return the path-only inventory or an explicit blocker on discovery failure."""
    try:
        return _rule_inventory(root, targets)
    except (OSError, ValueError, RuntimeError) as exc:
        log_unexpected(exc, _DISCOVERY_OPERATION)
        return {"status": _DISCOVERY_FAILED, "reason": str(exc)}


def require_project_guardrails(
    inventory: dict, receipt: str | None, *, for_generated_test: bool = False
) -> dict | None:
    """Block the operation until the host acknowledges the current guardrails."""
    if "status" in inventory:
        return inventory
    if inventory and inventory["receipt"] != receipt:
        return {
            "status": REVIEW_REQUIRED,
            "project_guardrails": inventory,
            "message": _TEST_ACK_INSTRUCTIONS
            if for_generated_test
            else _ACK_INSTRUCTIONS,
        }
    return None


def stale_project_guardrails(inventory: dict, receipt: str | None) -> dict | None:
    """Block a server edit when approval-time rules have changed."""
    if "status" in inventory:
        return inventory
    if inventory.get("receipt") != receipt:
        return {"status": REVIEW_REQUIRED, "reason": _STALE_REVIEW}
    return None
