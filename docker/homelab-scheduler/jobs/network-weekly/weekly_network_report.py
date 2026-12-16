#!/usr/bin/env python3
"""
Weekly Home Network Audit & Security Check Job for homelab-scheduler.
Reads mounted workspace skills (.agents/skills/), gathers verified read-only LAN
& Pi-hole facts, asks the Steam Deck's local Gemma 4 E4B llama.cpp model to apply
the skills, renders separate offline Audit & Security Check HTML reports, and
sends a strictly LAN-only reminder link to your personal Telegram chat.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from collectors import (
    collect_host_sockets,
    collect_pihole_stats,
    compute_week_diff,
    discover_lan_hosts,
    evaluate_security_findings,
    get_local_host_network,
    inspect_router_upnp,
    parse_inventory_yaml,
    reconcile_inventory,
    scan_host_ports,
)
from html_renderer import (
    render_audit_report_html,
    render_dashboard_index_html,
    render_security_report_html,
)
from llm_and_notify import (
    build_telegram_reminder,
    generate_local_ai_analysis,
    parse_env_file,
    send_telegram_reminder,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate separate weekly Network Audit and Security Check HTML reports."
    )
    parser.add_argument(
        "--mode",
        choices=["all", "audit", "security"],
        default="all",
    )
    parser.add_argument(
        "--inventory",
        type=Path,
        default=Path(os.environ.get("INVENTORY_PATH", "/app/config/device_inventory.yaml")),
    )
    parser.add_argument(
        "--pihole-db",
        type=Path,
        default=Path(os.environ.get("PIHOLE_DB_PATH", "/pihole/pihole-FTL.db")),
    )
    parser.add_argument(
        "--skills-dir",
        type=Path,
        default=Path(os.environ.get("SKILLS_DIR", "/app/skills")),
    )
    parser.add_argument(
        "--context-dir",
        type=Path,
        default=Path(os.environ.get("CONTEXT_DIR", "/app/context")),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(os.environ.get("REPORTS_DIR", "/data/reports")),
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path(os.environ.get("STATE_DIR", "/data/state")),
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(os.environ.get("NOTIFY_ENV_PATH", "/app/config/notify.env")),
    )
    parser.add_argument(
        "--llm-url",
        default=os.environ.get("LLM_BASE_URL", "http://127.0.0.1:8080"),
    )
    parser.add_argument("--llm-timeout", type=int, default=120)
    parser.add_argument("--keep-reports", type=int, default=52)
    parser.add_argument("--no-llm", action="store_true")
    parser.add_argument("--skip-port-scan", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _prune_old_reports(output_dir: Path, prefix: str, keep: int) -> None:
    files = sorted(output_dir.glob(f"{prefix}-*.html"))
    for old in files[:-keep] if keep > 0 and len(files) > keep else []:
        try:
            old.unlink()
        except OSError:
            pass


def main() -> int:
    args = parse_args()
    now = datetime.now().astimezone()
    ts_human = now.strftime("%Y-%m-%d %H:%M %Z")
    ts_slug = now.strftime("%Y-%m-%d-%H%M")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    args.state_dir.mkdir(parents=True, exist_ok=True)

    inventory = parse_inventory_yaml(args.inventory)
    net_cfg = inventory.get("network", {})
    subnet = str(net_cfg.get("subnet") or "192.168.1.0/24")
    gateway_ip = str(net_cfg.get("gateway") or "192.168.1.1")

    print(f"[1/6] Scanning {subnet} (read-only)...")
    local_info = get_local_host_network(gateway_hint=gateway_ip)
    discovered_hosts = discover_lan_hosts(subnet, local_info)
    print(f"      Found {len(discovered_hosts)} active host(s).")

    print("[2/6] Reading Pi-hole stats, router UPnP rootDesc.xml, and host listening sockets...")
    pihole = collect_pihole_stats(args.pihole_db, gateway_ip=gateway_ip)
    upnp = inspect_router_upnp(gateway_ip)
    host_sockets = collect_host_sockets()

    host_ports: dict[str, list[int]] = {}
    if not args.skip_port_scan:
        print("[3/6] Probing common LAN TCP ports across discovered hosts...")
        ips_to_scan = [h["ip"] for h in discovered_hosts]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(scan_host_ports, ip): ip for ip in ips_to_scan}
            for fut in concurrent.futures.as_completed(futs):
                ports = fut.result()
                if ports:
                    host_ports[futs[fut]] = ports
    else:
        print("[3/6] Skipping active TCP port scan (--skip-port-scan).")

    print("[4/6] Reconciling inventory, evaluating security posture, and computing weekly diff...")
    reconciliation = reconcile_inventory(inventory, discovered_hosts, pihole, host_ports)
    findings, port_matrix = evaluate_security_findings(
        inventory, reconciliation, host_ports, upnp, local_info, host_sockets, pihole
    )

    sec_counts = {"CRITICAL": 0, "WARNING": 0, "MANUAL CHECK": 0, "INFO": 0}
    for f in findings:
        sec_counts[f["severity"]] = sec_counts.get(f["severity"], 0) + 1

    last_snapshot_path = args.state_dir / "last_snapshot.json"
    prev_snapshot = _load_json(last_snapshot_path, None)
    current_snapshot = {
        "timestamp": ts_human,
        "counts": reconciliation["counts"],
        "security_counts": sec_counts,
        "active_macs": sorted({h["mac"] for h in discovered_hosts if h.get("mac")}),
    }
    week_diff = compute_week_diff(current_snapshot, prev_snapshot)

    audit_compact_facts = {
        "timestamp": ts_human,
        "subnet": subnet,
        "counts": reconciliation["counts"],
        "week_diff": week_diff,
        "pihole": {
            "available": pihole["available"],
            "queries_7d": pihole["queries_7d"],
            "block_pct_7d": pihole["block_pct_7d"],
            "gravity_domains": pihole["gravity_domains"],
            "anomalies_count": len(pihole["anomalies"]),
        },
        "unknown_devices": [
            {
                "display_name": u["display_name"],
                "ip": u["ip"],
                "randomized_mac": u["randomized_mac"],
                "open_ports": u["open_ports"],
            }
            for u in reconciliation["unknown"][:10]
        ],
        "changed_devices": [
            {"name": c["name"], "ip": c["ip"], "reason": c.get("change_reason", "")}
            for c in reconciliation["changed"][:10]
        ],
        "offline_critical": [o["name"] for o in reconciliation["offline_critical"]],
        "top_findings": [f for f in findings if f["severity"] in {"CRITICAL", "WARNING"}][:5],
    }

    security_compact_facts = {
        "timestamp": ts_human,
        "counts": reconciliation["counts"],
        "security_counts": sec_counts,
        "week_diff": week_diff,
        "upnp_wan_exposed": upnp["wan_port_mapping_exposed"],
        "global_ipv6_present": bool(local_info.get("global_ipv6")),
        "open_lan_ports_count": len(port_matrix),
        "top_findings": [
            {
                "severity": f["severity"],
                "title": f["title"],
                "what": f["what"],
                "next_step": f["next_step"],
            }
            for f in findings
            if f["severity"] in {"CRITICAL", "WARNING", "MANUAL CHECK"}
        ][:8],
    }

    print("[5/6] Loading mounted skills, running local AI analysis & rendering HTML reports...")
    report_files: dict[str, str] = {}

    if args.mode in {"all", "audit"}:
        audit_ai = generate_local_ai_analysis(
            "audit",
            audit_compact_facts,
            skills_dir=args.skills_dir,
            context_dir=args.context_dir,
            llm_base_url=args.llm_url,
            enabled=not args.no_llm,
            timeout=args.llm_timeout,
        )
        audit_filename = f"network-audit-{ts_slug}.html"
        audit_html = render_audit_report_html(
            ts_human, inventory, reconciliation, pihole, week_diff, audit_ai
        )
        (args.output_dir / audit_filename).write_text(audit_html, encoding="utf-8")
        report_files["audit"] = audit_filename
        print(
            f"      Wrote {args.output_dir / audit_filename} "
            f"(AI: {audit_ai['source']} | model={audit_ai['model']} | skills={audit_ai['skills_used']})"
        )

    if args.mode in {"all", "security"}:
        sec_ai = generate_local_ai_analysis(
            "security",
            security_compact_facts,
            skills_dir=args.skills_dir,
            context_dir=args.context_dir,
            llm_base_url=args.llm_url,
            enabled=not args.no_llm,
            timeout=args.llm_timeout,
        )
        sec_filename = f"security-check-{ts_slug}.html"
        sec_html = render_security_report_html(
            ts_human, inventory, findings, port_matrix, upnp, local_info, week_diff, sec_ai
        )
        (args.output_dir / sec_filename).write_text(sec_html, encoding="utf-8")
        report_files["security"] = sec_filename
        print(
            f"      Wrote {args.output_dir / sec_filename} "
            f"(AI: {sec_ai['source']} | model={sec_ai['model']} | skills={sec_ai['skills_used']})"
        )

    history_path = args.state_dir / "history.json"
    history: list[dict[str, Any]] = _load_json(history_path, [])
    history_entry = {
        "timestamp": ts_human,
        "audit_file": report_files.get("audit", ""),
        "security_file": report_files.get("security", ""),
        "active_total": reconciliation["counts"]["active_total"],
        "unknown": reconciliation["counts"]["unknown"],
        "critical": sec_counts["CRITICAL"],
        "warning": sec_counts["WARNING"],
    }
    updated_history = history + [history_entry]
    index_html = render_dashboard_index_html(args.output_dir, updated_history)
    (args.output_dir / "index.html").write_text(index_html, encoding="utf-8")

    if not args.dry_run:
        last_snapshot_path.write_text(json.dumps(current_snapshot, indent=2), encoding="utf-8")
        history_path.write_text(json.dumps(updated_history[-104:], indent=2), encoding="utf-8")
        _prune_old_reports(args.output_dir, "network-audit", args.keep_reports)
        _prune_old_reports(args.output_dir, "security-check", args.keep_reports)

    print("[6/6] Preparing LAN-only Telegram reminder...")
    env_cfg = parse_env_file(args.env_file)
    msg = build_telegram_reminder(
        ts_human,
        reconciliation["counts"] if "audit" in report_files else None,
        sec_counts if "security" in report_files else None,
        week_diff,
        report_files,
        env_cfg,
    )
    notify_result = send_telegram_reminder(msg, env_cfg, dry_run=args.dry_run)
    print("\n--- Telegram Reminder Preview ---")
    print(msg)
    print("---------------------------------")
    print("Notification status:", json.dumps(notify_result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
