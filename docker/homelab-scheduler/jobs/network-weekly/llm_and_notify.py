#!/usr/bin/env python3
"""
Skill-guided local llama.cpp AI analyst (Gemma 4 E4B) + strictly sanitized
outbound-only Telegram Bot reminder notifier (LAN-only report links).
Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path
from typing import Any

from skill_loader import load_skill_context


def parse_env_file(env_path: Path | None) -> dict[str, str]:
    env: dict[str, str] = {}
    if not env_path or not env_path.exists():
        return env
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
            v = v[1:-1]
        env[k] = v
    return env


def _discover_llama_model(base_url: str, timeout: int = 5) -> str | None:
    url = f"{base_url.rstrip('/')}/v1/models"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        data = payload.get("data") or payload.get("models") or []
        if data and isinstance(data, list):
            first = data[0]
            return first.get("id") or first.get("model") or first.get("name")
    except Exception:
        return None
    return None


def _extract_json_block(text: str) -> dict[str, Any] | None:
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.I)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            obj = json.loads(cleaned[start : end + 1])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    return None


def build_deterministic_fallback(
    report_type: str,
    compact_facts: dict[str, Any],
    skills_used: list[str],
) -> dict[str, Any]:
    counts = compact_facts.get("counts", {})
    sec = compact_facts.get("security_counts", {})
    diff = compact_facts.get("week_diff", {})

    crit = int(sec.get("CRITICAL", 0))
    warn = int(sec.get("WARNING", 0))
    unk = int(counts.get("unknown", 0))
    active = int(counts.get("active_total", 0))

    if report_type == "audit":
        if counts.get("offline_critical", 0) > 0:
            headline = f"Action needed: {counts['offline_critical']} critical device(s) offline"
        elif unk > 0:
            headline = f"{active} active LAN devices — {unk} unregistered device(s) to review"
        else:
            headline = f"Healthy LAN inventory — {active} active devices, all accounted for"
        summary = (
            f"Weekly discovery observed {active} active host(s) on the LAN "
            f"({counts.get('matched', 0)} matched, {counts.get('changed', 0)} changed, "
            f"{unk} unregistered, {counts.get('offline_critical', 0)} critical offline). "
            f"{diff.get('summary_line', '')}"
        ).strip()
        tip = "Keep device_inventory.yaml current after adding new devices and check router stable firmware monthly."
    else:
        if crit > 0:
            headline = f"Immediate action needed: {crit} confirmed critical security finding(s)"
        elif warn > 0:
            headline = f"Perimeter clean; {warn} LAN/host hardening warning(s) to review"
        else:
            headline = "Strong security posture — zero confirmed critical or warning findings"
        summary = (
            f"Read-only weekly security check found {crit} critical, {warn} warning, "
            f"{sec.get('MANUAL CHECK', 0)} manual check(s), and {sec.get('INFO', 0)} healthy baseline check(s). "
            f"{diff.get('summary_line', '')}"
        ).strip()
        tip = "Verify router WAN perimeter toggles after any firmware update and keep your reports viewer LAN-only."

    actions = []
    for f in compact_facts.get("top_findings", [])[:3]:
        actions.append(
            {
                "title": f.get("title", "Review finding"),
                "severity": f.get("severity", "INFO"),
                "summary": f"{f.get('what', '')} Next step: {f.get('next_step', '')}".strip(),
            }
        )

    return {
        "source": "Deterministic Fallback",
        "model": "rule-based",
        "skills_used": skills_used,
        "headline": headline,
        "executive_summary": summary,
        "key_changes": [diff.get("summary_line", "Baseline weekly snapshot.")],
        "priority_actions": actions,
        "hygiene_tip": tip,
    }


def generate_local_ai_analysis(
    report_type: str,
    compact_facts: dict[str, Any],
    skills_dir: Path | None = None,
    context_dir: Path | None = None,
    llm_base_url: str = "http://127.0.0.1:8080",
    enabled: bool = True,
    timeout: int = 120,
) -> dict[str, Any]:
    """
    Loads mounted AGENTS.md, network_map.md, and workspace SKILL.md rules and
    sends them with verified JSON facts to the Steam Deck's local llama.cpp server.
    """
    skill_ctx = load_skill_context(skills_dir, report_type, context_dir=context_dir)
    skills_used = skill_ctx["loaded_files"]
    fallback = build_deterministic_fallback(report_type, compact_facts, skills_used)

    if not enabled or not llm_base_url:
        return fallback

    model_id = _discover_llama_model(llm_base_url, timeout=5)
    if not model_id:
        fallback["fallback_reason"] = f"Local LLM endpoint {llm_base_url} unreachable"
        return fallback

    role_focus = (
        "weekly Network Discovery, Device Inventory Reconciliation, Pi-hole DNS Health & Firmware Audit"
        if report_type == "audit"
        else "weekly Home Network Security Check, Open Port Audit & Perimeter Review"
    )

    skill_section = (
        f"\nWORKSPACE SKILL RULES TO FOLLOW:\n{skill_ctx['rubric']}\n"
        if skill_ctx["rubric"]
        else ""
    )

    system_prompt = (
        f"You are a concise Home Network Administrator Assistant performing a {role_focus}.\n"
        f"{skill_section}\n"
        "OUTPUT RULES:\n"
        "1. Rely ONLY on the verified JSON facts provided. Never invent IPs, MACs, ports, or CVEs.\n"
        "2. Reserve CRITICAL strictly for confirmed active exposures or offline critical infrastructure; "
        "never exaggerate MANUAL CHECK items as critical.\n"
        "3. Use plain, clear English and direct Debian CLI advice (no desktop GUI steps for headless Debian).\n"
        "4. Respond with a SINGLE valid JSON object ONLY (no markdown prose outside JSON) with keys:\n"
        '   - "headline": string (max 110 chars)\n'
        '   - "executive_summary": string (2-3 crisp sentences)\n'
        '   - "key_changes": array of 1-3 short bullet strings\n'
        '   - "priority_actions": array of up to 3 objects {"title", "severity", "summary"}\n'
        '   - "hygiene_tip": string (1 practical sentence)'
    )

    user_prompt = (
        "Apply the skill rules above to this verified weekly snapshot and return ONLY the JSON brief:\n"
        + json.dumps(compact_facts, indent=2)
    )

    body = json.dumps(
        {
            "model": model_id,
            "temperature": 0.2,
            "max_tokens": 700,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    ).encode("utf-8")

    try:
        req = urllib.request.Request(
            f"{llm_base_url.rstrip('/')}/v1/chat/completions",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_data = json.loads(resp.read().decode("utf-8", errors="replace"))
        content = (
            ((resp_data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        )
        parsed = _extract_json_block(content)
        if not parsed or not parsed.get("executive_summary"):
            fallback["fallback_reason"] = "Local LLM returned non-JSON or incomplete output"
            return fallback

        return {
            "source": "Local AI (Steam Deck llama.cpp)",
            "model": model_id,
            "skills_used": skills_used,
            "headline": str(parsed.get("headline") or fallback["headline"])[:140],
            "executive_summary": str(parsed.get("executive_summary") or fallback["executive_summary"]),
            "key_changes": [
                str(x) for x in (parsed.get("key_changes") or fallback["key_changes"])[:4]
            ],
            "priority_actions": [
                {
                    "title": str(a.get("title", "Action")),
                    "severity": str(a.get("severity", "INFO")).upper(),
                    "summary": str(a.get("summary", "")),
                }
                for a in (parsed.get("priority_actions") or fallback["priority_actions"])[:4]
                if isinstance(a, dict)
            ],
            "hygiene_tip": str(parsed.get("hygiene_tip") or fallback["hygiene_tip"]),
        }
    except Exception as exc:
        fallback["fallback_reason"] = f"Local LLM error: {exc}"
        return fallback


def build_telegram_reminder(
    report_timestamp: str,
    audit_counts: dict[str, int] | None,
    security_counts: dict[str, int] | None,
    week_diff: dict[str, Any],
    report_files: dict[str, str],
    env_cfg: dict[str, str],
) -> str:
    """
    Build a strictly private, LAN-only Telegram personal reminder.
    ZERO MACs, ZERO hostnames, ZERO device names, ZERO DNS domains ever leave the LAN.
    Modes:
      - reminder (default): Short reminder + overall status + LAN-only report links
      - counts: Adds numeric summary counts + LAN-only report links
    """
    crit = (security_counts or {}).get("CRITICAL", 0) + (audit_counts or {}).get("offline_critical", 0)
    warn = (security_counts or {}).get("WARNING", 0) + (audit_counts or {}).get("unknown", 0)

    if crit > 0:
        status_label = "🔴 Action Required"
    elif warn > 0:
        status_label = "🟡 Attention Needed"
    else:
        status_label = "🟢 Network Healthy"

    mode = env_cfg.get("TELEGRAM_REPORT_MODE", "reminder").strip().lower()

    lines = [
        f"{status_label} — Weekly Home Network Reports Ready",
        f"Generated: {report_timestamp}",
    ]

    if mode == "counts":
        if audit_counts is not None:
            lines.append(
                f"• Audit: {audit_counts.get('active_total', 0)} active | "
                f"{audit_counts.get('unknown', 0)} unknown | "
                f"{audit_counts.get('offline_critical', 0)} critical offline"
            )
        if security_counts is not None:
            lines.append(
                f"• Security: {security_counts.get('CRITICAL', 0)} critical | "
                f"{security_counts.get('WARNING', 0)} warnings | "
                f"{security_counts.get('MANUAL CHECK', 0)} manual checks"
            )
        if week_diff.get("has_previous"):
            lines.append(
                f"• Weekly Delta: {week_diff.get('active_delta', 0):+d} active | "
                f"{week_diff.get('unknown_delta', 0):+d} unknown | "
                f"{week_diff.get('critical_delta', 0):+d} critical"
            )
    else:
        # Strict reminder-only mode
        lines.append("Your weekly Audit and Security Check reports are ready to review.")

    include_url = env_cfg.get("INCLUDE_LAN_URL", "true").lower() not in {"false", "0", "no"}
    base_url = env_cfg.get("REPORT_BASE_URL", "").rstrip("/")
    if include_url and base_url:
        lines.append("")
        lines.append("Open on home Wi-Fi only (LAN-only, unreachable from internet):")
        lines.append(f"• All Reports: {base_url}/")
        if "audit" in report_files:
            lines.append(f"• Audit Report: {base_url}/{report_files['audit']}")
        if "security" in report_files:
            lines.append(f"• Security Report: {base_url}/{report_files['security']}")
    else:
        lines.append("")
        lines.append("Open your local home-server reports portal on home Wi-Fi to read them.")

    return "\n".join(lines)


def send_telegram_reminder(
    message: str,
    env_cfg: dict[str, str],
    dry_run: bool = False,
) -> dict[str, Any]:
    """Send reminder via outbound HTTPS to Telegram Bot API (zero open inbound ports)."""
    tg_token = env_cfg.get("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = env_cfg.get("TELEGRAM_CHAT_ID", "").strip()

    if not (tg_token and tg_chat):
        return {
            "channel": "telegram",
            "status": "skipped",
            "detail": "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured in notify.env.",
        }

    if dry_run:
        return {
            "channel": "telegram",
            "status": "dry-run",
            "detail": "Reminder suppressed (--dry-run).",
        }

    url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
    payload = json.dumps(
        {
            "chat_id": tg_chat,
            "text": message,
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")
    try:
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            ok = 200 <= resp.status < 300
        return {"channel": "telegram", "status": "sent" if ok else f"http-{resp.status}"}
    except Exception as exc:
        return {"channel": "telegram", "status": "error", "detail": str(exc)}
