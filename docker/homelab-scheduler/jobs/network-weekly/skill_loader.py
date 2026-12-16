#!/usr/bin/env python3
"""
Loads concise, token-budgeted context directly from:
  1. AGENTS.md (mounted from synced Git repo /app/context/AGENTS.md)
  2. network_map.md (local-only private topology /app/context/network_map.md)
  3. .agents/skills/* (mounted from synced Git repo /app/skills)

Keeps total prompt context comfortably inside Gemma 4 E4B's 8,192-token window.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


def _extract_compact_rules(md_text: str, max_chars: int = 1600) -> str:
    """Keep headings and concise guidance bullets while skipping code/mermaid blocks."""
    lines: list[str] = []
    in_frontmatter = False
    in_code_block = False

    for idx, raw in enumerate(md_text.splitlines()):
        s = raw.strip()
        if idx == 0 and s == "---":
            in_frontmatter = True
            continue
        if in_frontmatter:
            if s == "---":
                in_frontmatter = False
            continue
        if s.startswith("```"):
            in_code_block = not in_code_block
            continue
        if in_code_block or not s:
            continue

        if s.startswith("#") or s.startswith(("-", "*", ">")) or re.match(r"^\d+\.", s):
            clean = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
            lines.append(clean)

    out: list[str] = []
    total = 0
    for ln in lines:
        if total + len(ln) + 1 > max_chars:
            break
        out.append(ln)
        total += len(ln) + 1
    return "\n".join(out)


def load_skill_context(
    skills_dir: Path | None,
    report_type: str,
    context_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Read AGENTS.md, network_map.md, and the matching SKILL.md (plus references).
    Returns {"loaded_files": [...], "rubric": "..."}.
    """
    loaded: list[str] = []
    chunks: list[str] = []

    # 1. Core repo rules (AGENTS.md) & local topology background (network_map.md)
    if context_dir and context_dir.exists():
        context_candidates = [
            (context_dir / "AGENTS.md", "AGENTS.md", 1300),
            (context_dir / "network_map.md", "network_map.md", 1600),
        ]
        for path, label, budget in context_candidates:
            if path.is_file():
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                    compact = _extract_compact_rules(text, max_chars=budget)
                    if compact:
                        loaded.append(label)
                        chunks.append(f"=== CONTEXT: {label} ===\n{compact}")
                except OSError:
                    continue

    # 2. Active skill rules from synced .agents/skills/
    if skills_dir and skills_dir.exists():
        if report_type == "audit":
            skill_candidates = [
                (skills_dir / "network-audit-and-firmware" / "SKILL.md", 1600),
            ]
        else:
            skill_candidates = [
                (skills_dir / "network-security-check" / "SKILL.md", 1300),
                (skills_dir / "network-security-check" / "references" / "port_risk_reference.md", 750),
            ]

        for path, budget in skill_candidates:
            if path.is_file():
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                    compact = _extract_compact_rules(text, max_chars=budget)
                    if compact:
                        rel = str(path.relative_to(skills_dir))
                        loaded.append(rel)
                        chunks.append(f"=== SKILL: {rel} ===\n{compact}")
                except OSError:
                    continue

    return {
        "loaded_files": loaded,
        "rubric": "\n\n".join(chunks),
    }
