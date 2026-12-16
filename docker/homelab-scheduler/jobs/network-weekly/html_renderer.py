#!/usr/bin/env python3
"""
Offline-first self-contained HTML report renderers (zero external CDNs/fonts/scripts):
  - network-audit-YYYY-MM-DD-HHMM.html
  - security-check-YYYY-MM-DD-HHMM.html
  - index.html (LAN-only report archive dashboard)
"""

from __future__ import annotations

import html
import math
from pathlib import Path
from typing import Any


BASE_CSS = """
:root {
  --bg: #0f172a;
  --surface: #1e293b;
  --surface-alt: #162033;
  --border: #334155;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --critical: #ef4444;
  --critical-bg: rgba(239, 68, 68, 0.14);
  --warning: #f59e0b;
  --warning-bg: rgba(245, 158, 11, 0.14);
  --info: #38bdf8;
  --info-bg: rgba(56, 189, 248, 0.14);
  --ok: #22c55e;
  --ok-bg: rgba(34, 197, 94, 0.14);
  --manual: #a78bfa;
  --manual-bg: rgba(167, 139, 250, 0.15);
  --accent: #6366f1;
  --radius: 12px;
  --shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
}
body.light {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --critical-bg: rgba(239, 68, 68, 0.1);
  --warning-bg: rgba(245, 158, 11, 0.12);
  --info-bg: rgba(14, 165, 233, 0.12);
  --ok-bg: rgba(34, 197, 94, 0.12);
  --manual: #6d28d9;
  --manual-bg: rgba(109, 40, 217, 0.1);
  --shadow: 0 4px 16px rgba(15, 23, 42, 0.08);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
.container { max-width: 1220px; margin: 0 auto; padding: 28px 20px 60px; }
header {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
  gap: 16px; margin-bottom: 24px; padding-bottom: 18px; border-bottom: 1px solid var(--border);
}
h1 { margin: 0 0 6px; font-size: 1.65rem; letter-spacing: -0.02em; }
h2 { margin: 0 0 12px; font-size: 1.1rem; }
h3 { margin: 0 0 8px; font-size: 0.98rem; }
a { color: var(--info); text-decoration: none; }
a:hover { text-decoration: underline; }
.meta { font-size: 0.88rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 14px; }
.header-actions { display: flex; gap: 10px; flex-wrap: wrap; }
button, .btn-link {
  background: var(--surface); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 14px; font-size: 0.85rem; font-weight: 600;
  cursor: pointer; text-decoration: none; display: inline-flex; align-items: center; gap: 6px;
}
button:hover, .btn-link:hover { border-color: var(--accent); text-decoration: none; }
button.active { background: var(--accent); border-color: var(--accent); color: #fff; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 22px; }
.kpi { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px 18px; box-shadow: var(--shadow); }
.kpi-label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 6px; }
.kpi-value { font-size: 1.55rem; font-weight: 700; }
.kpi-sub { font-size: 0.82rem; color: var(--muted); margin-top: 4px; }
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 18px 20px; box-shadow: var(--shadow); margin-bottom: 20px;
}
.ai-card { border-left: 4px solid var(--accent); }
.ai-meta { font-size: 0.8rem; color: var(--muted); margin-bottom: 10px; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.visuals-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 22px; }
.visual-card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px 20px; box-shadow: var(--shadow); }
.visual-card svg { width: 100%; height: auto; display: block; }
.badge {
  display: inline-flex; align-items: center; padding: 3px 9px; border-radius: 999px;
  font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; white-space: nowrap;
}
.badge-critical { color: var(--critical); background: var(--critical-bg); border: 1px solid rgba(239,68,68,0.35); }
.badge-warning { color: var(--warning); background: var(--warning-bg); border: 1px solid rgba(245,158,11,0.35); }
.badge-info { color: var(--info); background: var(--info-bg); border: 1px solid rgba(56,189,248,0.35); }
.badge-ok { color: var(--ok); background: var(--ok-bg); border: 1px solid rgba(34,197,94,0.35); }
.badge-manual { color: var(--manual); background: var(--manual-bg); border: 1px solid rgba(167,139,250,0.4); }
.toolbar {
  display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 14px; margin-bottom: 16px;
}
.filter-group { display: flex; flex-wrap: wrap; gap: 8px; }
.search-input {
  background: var(--surface-alt); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 12px; font-size: 0.88rem; min-width: 240px;
}
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: var(--surface-alt); }
tr:hover td { background: rgba(99, 102, 241, 0.05); }
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.83rem;
}
code { background: var(--surface-alt); padding: 2px 6px; border-radius: 5px; }
pre {
  background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px;
  padding: 12px 14px; overflow-x: auto; margin: 8px 0 0; line-height: 1.45;
}
.finding-card {
  background: var(--surface-alt); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 16px; margin-bottom: 12px;
}
.finding-header { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px; }
.finding-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; font-size: 0.87rem; }
.finding-grid strong { display: block; font-size: 0.76rem; text-transform: uppercase; color: var(--muted); margin-bottom: 2px; }
.pill { background: var(--surface-alt); border: 1px solid var(--border); padding: 2px 8px; border-radius: 6px; font-size: 0.78rem; }
.action-form {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 8px; margin: 10px 0; align-items: end;
}
.action-form label { display: flex; flex-direction: column; gap: 4px; font-size: 0.74rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.action-form input, .action-form select {
  background: var(--surface); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 6px 9px; font-size: 0.85rem;
}
.btn-primary { background: var(--ok-bg); color: var(--ok); border-color: rgba(34,197,94,0.45); }
.btn-primary:hover { background: var(--ok); color: #052e16; border-color: var(--ok); }
.btn-warn { background: var(--warning-bg); color: var(--warning); border-color: rgba(245,158,11,0.45); }
.btn-warn:hover { background: var(--warning); color: #451a03; border-color: var(--warning); }
.action-status { font-size: 0.82rem; margin-top: 8px; font-weight: 600; }
.action-status.ok { color: var(--ok); }
.action-status.err { color: var(--critical); }
.muted { color: var(--muted); }
.hidden { display: none !important; }
footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 0.82rem; color: var(--muted); }
@media print {
  body { background: #fff; color: #000; }
  .header-actions, .toolbar { display: none !important; }
  .card, .kpi, .visual-card { box-shadow: none; break-inside: avoid; }
}
"""

COMMON_JS = """
<script>
(function() {
  const themeBtn = document.getElementById('themeToggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      document.body.classList.toggle('light');
      themeBtn.textContent = document.body.classList.contains('light') ? 'Dark Mode' : 'Light Mode';
    });
  }
  const buttons = document.querySelectorAll('[data-filter]');
  const search = document.getElementById('searchInput');
  let activeFilter = 'all';

  function applyFilters() {
    const q = (search ? search.value : '').trim().toLowerCase();
    document.querySelectorAll('[data-filter-item]').forEach(el => {
      const cat = (el.getAttribute('data-category') || '').toLowerCase();
      const text = el.textContent.toLowerCase();
      const okCat = activeFilter === 'all' || cat === activeFilter;
      const okSearch = !q || text.includes(q);
      el.classList.toggle('hidden', !(okCat && okSearch));
    });
  }

  buttons.forEach(btn => {
    btn.addEventListener('click', () => {
      buttons.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeFilter = btn.getAttribute('data-filter');
      applyFilters();
    });
  });
  if (search) search.addEventListener('input', applyFilters);

  document.querySelectorAll('[data-copy-target]').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.getAttribute('data-copy-target'));
      if (!target) return;
      navigator.clipboard.writeText(target.textContent).then(() => {
        const prev = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = prev; }, 1500);
      });
    });
  });

  // --- LAN-only interactive inventory buttons (active over http(s)://, graceful no-op over file://) ---
  function getPin(forcePrompt) {
    let pin = forcePrompt ? '' : (sessionStorage.getItem('homenet_action_pin') || '');
    if (!pin) {
      pin = window.prompt('Enter your local Home Server Action PIN (stored for this browser tab only):') || '';
      if (pin) sessionStorage.setItem('homenet_action_pin', pin.trim());
    }
    return pin.trim();
  }

  async function postInventoryAction(endpoint, payload, statusEl) {
    if (window.location.protocol === 'file:') {
      if (statusEl) {
        statusEl.textContent = 'Open this report via your LAN report viewer URL on home Wi-Fi to use one-click buttons.';
        statusEl.className = 'action-status err';
      }
      return null;
    }
    let pin = getPin(false);
    if (!pin) return null;

    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const resp = await fetch(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-HomeNet-Action': '1',
            'X-HomeNet-Pin': pin,
          },
          body: JSON.stringify(payload),
        });
        const data = await resp.json().catch(() => ({}));
        if (resp.status === 401 && attempt === 0) {
          sessionStorage.removeItem('homenet_action_pin');
          pin = getPin(true);
          if (!pin) return null;
          continue;
        }
        if (!resp.ok) {
          if (statusEl) {
            statusEl.textContent = data.error || ('Request failed (HTTP ' + resp.status + ')');
            statusEl.className = 'action-status err';
          }
          return null;
        }
        return data;
      } catch (e) {
        if (statusEl) {
          statusEl.textContent = 'Could not reach LAN report viewer API.';
          statusEl.className = 'action-status err';
        }
        return null;
      }
    }
    return null;
  }

  document.querySelectorAll('[data-device-action]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const action = btn.getAttribute('data-device-action');
      const card = btn.closest('[data-device-card]');
      if (!card) return;
      const statusEl = card.querySelector('.action-status');
      const mac = card.getAttribute('data-mac') || '';
      const ip = card.getAttribute('data-ip') || '';
      const vendor = card.getAttribute('data-vendor') || 'Unknown';
      const randomized = card.getAttribute('data-randomized') === 'true';

      if (action === 'add') {
        const name = (card.querySelector('[data-field="name"]')?.value || '').trim();
        const model = (card.querySelector('[data-field="model"]')?.value || '').trim();
        const segment = (card.querySelector('[data-field="segment"]')?.value || 'trusted').trim();
        const role = (card.querySelector('[data-field="role"]')?.value || 'device').trim();
        const notes = (card.querySelector('[data-field="notes"]')?.value || '').trim();
        const res = await postInventoryAction('/api/devices/add', {
          name, model, mac, expected_ip: ip, segment, role, vendor, notes, randomized_mac: randomized
        }, statusEl);
        if (res) {
          if (statusEl) {
            statusEl.textContent = 'Added to server inventory (' + res.file + ') ✓ — will match automatically on next scan.';
            statusEl.className = 'action-status ok';
          }
          card.querySelectorAll('button[data-device-action], input, select').forEach(el => { el.disabled = true; });
        }
      } else if (action === 'ignore') {
        const displayName = (card.querySelector('[data-field="model"]')?.value || card.getAttribute('data-display') || 'Ignored Device').trim();
        const reason = (card.querySelector('[data-field="notes"]')?.value || 'Ignored via LAN portal').trim();
        const res = await postInventoryAction('/api/devices/ignore', {
          mac, ip, display_name: displayName, reason
        }, statusEl);
        if (res) {
          if (statusEl) {
            statusEl.textContent = 'Ignored (' + res.file + ') ✓ — future weekly scans will not flag this MAC.';
            statusEl.className = 'action-status ok';
          }
          card.querySelectorAll('button[data-device-action], input, select').forEach(el => { el.disabled = true; });
        }
      }
    });
  });

  // --- Live Inventory & Ignored Manager on index.html ---
  const invRoot = document.getElementById('liveInventoryPanel');
  if (invRoot && window.location.protocol !== 'file:') {
    async function loadLiveInventory() {
      try {
        const resp = await fetch('/api/inventory', { cache: 'no-store' });
        if (!resp.ok) return;
        const data = await resp.json();
        invRoot.classList.remove('hidden');
        const devBody = document.getElementById('liveDevicesBody');
        const igBody = document.getElementById('liveIgnoredBody');
        const pinBanner = document.getElementById('pinConfigBanner');
        if (pinBanner) {
          pinBanner.classList.toggle('hidden', !!data.write_enabled);
        }
        if (devBody) {
          devBody.innerHTML = (data.devices || []).map(d =>
            '<tr>' +
            '<td><strong>' + escapeHtml(d.model || d.name) + '</strong><br><span class="muted"><code>' + escapeHtml(d._file || '') + '</code></span></td>' +
            '<td><code>' + escapeHtml(d.expected_ip || '') + '</code></td>' +
            '<td><code>' + escapeHtml(d.mac || '') + '</code></td>' +
            '<td>' + escapeHtml(d.segment || '') + '</td>' +
            '<td>' + escapeHtml(d.notes || '') + '</td>' +
            '</tr>'
          ).join('') || '<tr><td colspan="5" class="muted">No device files found.</td></tr>';
        }
        if (igBody) {
          igBody.innerHTML = (data.ignored || []).map(ig =>
            '<tr>' +
            '<td><strong>' + escapeHtml(ig.display_name || 'Ignored') + '</strong></td>' +
            '<td><code>' + escapeHtml(ig.mac || '') + '</code></td>' +
            '<td><code>' + escapeHtml(ig.last_ip || '') + '</code></td>' +
            '<td>' + escapeHtml(ig.reason || '') + '</td>' +
            '<td><button type="button" class="btn-warn" data-unignore-mac="' + escapeHtml(ig.mac || '') + '">Un-ignore</button></td>' +
            '</tr>'
          ).join('') || '<tr><td colspan="5" class="muted">No ignored devices.</td></tr>';

          igBody.querySelectorAll('[data-unignore-mac]').forEach(btn => {
            btn.addEventListener('click', async () => {
              const mac = btn.getAttribute('data-unignore-mac');
              const st = document.getElementById('liveInventoryStatus');
              const res = await postInventoryAction('/api/devices/unignore', { mac }, st);
              if (res) {
                if (st) { st.textContent = 'Un-ignored ' + mac + ' ✓'; st.className = 'action-status ok'; }
                loadLiveInventory();
              }
            });
          });
        }
      } catch (e) {}
    }
    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    loadLiveInventory();
  }
})();
</script>
"""


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _badge(label: str) -> str:
    low = label.lower()
    if "critical" in low or "offline_critical" in low:
        cls = "badge-critical"
    elif "warning" in low or "unknown" in low or "changed" in low:
        cls = "badge-warning"
    elif "manual" in low:
        cls = "badge-manual"
    elif "ok" in low or "matched" in low or "healthy" in low:
        cls = "badge-ok"
    else:
        cls = "badge-info"
    return f'<span class="badge {cls}">{_esc(label)}</span>'


def _svg_donut_chart(title: str, slices: list[tuple[str, int, str]]) -> str:
    total = sum(v for _, v, _ in slices)
    radius = 62
    circumference = 2 * math.pi * radius
    cx, cy = 95, 95
    offset = 0.0
    arcs: list[str] = []

    if total == 0:
        arcs.append(
            f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="#334155" stroke-width="22" />'
        )
    else:
        for _lbl, val, color in slices:
            if val <= 0:
                continue
            seg_len = (val / total) * circumference
            arcs.append(
                f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{color}" '
                f'stroke-width="22" stroke-dasharray="{seg_len:.2f} {circumference:.2f}" '
                f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {cx} {cy})" />'
            )
            offset += seg_len

    legend_rows: list[str] = []
    ly = 38
    for lbl, val, color in slices:
        pct = f"{(val / total * 100):.0f}%" if total else "0%"
        legend_rows.append(
            f'<rect x="200" y="{ly - 10}" width="12" height="12" rx="3" fill="{color}" />'
            f'<text x="220" y="{ly}" fill="currentColor" font-size="13" font-weight="600">{_esc(lbl)}</text>'
            f'<text x="385" y="{ly}" text-anchor="end" fill="#94a3b8" font-size="13">{val} ({pct})</text>'
        )
        ly += 30

    return (
        f'<svg viewBox="0 0 400 190" role="img" aria-label="{_esc(title)}">'
        + "".join(arcs)
        + f'<text x="{cx}" y="{cy - 4}" text-anchor="middle" fill="currentColor" font-size="24" font-weight="700">{total}</text>'
        + f'<text x="{cx}" y="{cy + 16}" text-anchor="middle" fill="#94a3b8" font-size="11">TOTAL</text>'
        + "".join(legend_rows)
        + "</svg>"
    )


def _svg_horizontal_bars(title: str, bars: list[tuple[str, int, str]]) -> str:
    max_val = max((v for _, v, _ in bars), default=1) or 1
    height = max(130, 24 + len(bars) * 34)
    rows: list[str] = []
    y = 24
    for lbl, val, color in bars:
        width = max(4, int((val / max_val) * 200)) if val > 0 else 4
        rows.append(
            f'<text x="6" y="{y + 13}" fill="currentColor" font-size="12" font-weight="600">{_esc(lbl)}</text>'
            f'<rect x="150" y="{y}" width="200" height="18" rx="5" fill="rgba(148,163,184,0.16)" />'
            f'<rect x="150" y="{y}" width="{width}" height="18" rx="5" fill="{color}" />'
            f'<text x="360" y="{y + 13}" fill="#94a3b8" font-size="12" font-weight="700">{val}</text>'
        )
        y += 34
    return (
        f'<svg viewBox="0 0 400 {height}" role="img" aria-label="{_esc(title)}">'
        + "".join(rows)
        + "</svg>"
    )


def _render_ai_card(ai: dict[str, Any]) -> str:
    changes = "".join(f"<li>{_esc(c)}</li>" for c in ai.get("key_changes", []))
    actions_html = ""
    if ai.get("priority_actions"):
        items = []
        for a in ai["priority_actions"]:
            items.append(
                f"<li>{_badge(a.get('severity', 'INFO'))} <strong>{_esc(a.get('title', ''))}</strong>: "
                f"{_esc(a.get('summary', ''))}</li>"
            )
        actions_html = f"<h3>Priority Actions</h3><ul>{''.join(items)}</ul>"

    skills_used = ai.get("skills_used") or []
    skills_html = (
        "<span>Context &amp; Skills: " + " ".join(f"<code>{_esc(s)}</code>" for s in skills_used) + "</span>"
        if skills_used
        else ""
    )
    fallback_note = (
        f' <span class="muted">({_esc(ai["fallback_reason"])})</span>'
        if ai.get("fallback_reason")
        else ""
    )

    return f"""
    <section class="card ai-card">
      <h2>Local AI Executive Brief</h2>
      <div class="ai-meta">
        {_badge(ai.get("source", "Local AI"))}
        <span>Model: <code>{_esc(ai.get("model", "unknown"))}</code></span>
        {skills_html}
        {fallback_note}
      </div>
      <h3>{_esc(ai.get("headline", ""))}</h3>
      <p>{_esc(ai.get("executive_summary", ""))}</p>
      <h3>Week-over-Week Changes</h3>
      <ul>{changes}</ul>
      {actions_html}
      <p class="muted"><strong>Hygiene Tip:</strong> {_esc(ai.get("hygiene_tip", ""))}</p>
    </section>
    """


def render_audit_report_html(
    report_timestamp: str,
    inventory: dict[str, Any],
    reconciliation: dict[str, Any],
    pihole: dict[str, Any],
    week_diff: dict[str, Any],
    ai_analysis: dict[str, Any],
) -> str:
    counts = reconciliation["counts"]
    net_cfg = inventory.get("network", {})
    subnet = net_cfg.get("subnet", "192.168.1.0/24")
    gateway = net_cfg.get("gateway", "192.168.1.1")
    local_dns = net_cfg.get("local_dns", "192.168.1.10")

    donut = _svg_donut_chart(
        "Device Reconciliation Breakdown",
        [
            ("Matched", counts["matched"], "#22c55e"),
            ("Changed", counts["changed"], "#f59e0b"),
            ("Unknown", counts["unknown"], "#ef4444"),
            ("Critical Offline", counts["offline_critical"], "#a855f7"),
        ],
    )

    seg_counts: dict[str, int] = {"trusted": 0, "iot": 0, "guest": 0, "unknown": 0}
    for bucket in ("matched", "changed", "unknown"):
        for d in reconciliation[bucket]:
            s = str(d.get("segment") or "unknown").lower()
            seg_counts[s] = seg_counts.get(s, 0) + 1
    seg_bars = _svg_horizontal_bars(
        "Active Devices by Segment",
        [
            ("Trusted", seg_counts.get("trusted", 0), "#38bdf8"),
            ("IoT / Media", seg_counts.get("iot", 0), "#f59e0b"),
            ("Guest", seg_counts.get("guest", 0), "#a78bfa"),
            ("Unclassified", seg_counts.get("unknown", 0), "#ef4444"),
        ],
    )

    topology_svg = f"""
    <svg viewBox="0 0 860 190" role="img" aria-label="Home Network Inventory Overview">
      <rect x="20" y="55" width="170" height="80" rx="10" fill="rgba(56,189,248,0.14)" stroke="#38bdf8" stroke-width="1.5"/>
      <text x="105" y="84" text-anchor="middle" fill="currentColor" font-size="13" font-weight="700">Gateway Router</text>
      <text x="105" y="104" text-anchor="middle" fill="#94a3b8" font-size="11">{_esc(gateway)}</text>
      <text x="105" y="122" text-anchor="middle" fill="#22c55e" font-size="11">Subnet {_esc(subnet)}</text>

      <line x1="190" y1="95" x2="250" y2="95" stroke="#64748b" stroke-width="2"/>

      <rect x="250" y="55" width="185" height="80" rx="10" fill="rgba(34,197,94,0.14)" stroke="#22c55e" stroke-width="1.5"/>
      <text x="342" y="84" text-anchor="middle" fill="currentColor" font-size="13" font-weight="700">DNS &amp; Home Server</text>
      <text x="342" y="104" text-anchor="middle" fill="#94a3b8" font-size="11">{_esc(local_dns)} (Pi-hole v6)</text>
      <text x="342" y="122" text-anchor="middle" fill="#38bdf8" font-size="11">{pihole.get('gravity_domains', 0):,} blocked domains</text>

      <line x1="435" y1="95" x2="495" y2="50" stroke="#64748b" stroke-width="1.8"/>
      <line x1="435" y1="95" x2="495" y2="140" stroke="#64748b" stroke-width="1.8"/>

      <rect x="495" y="18" width="340" height="62" rx="10" fill="rgba(99,102,241,0.14)" stroke="#6366f1" stroke-width="1.5"/>
      <text x="665" y="45" text-anchor="middle" fill="currentColor" font-size="13" font-weight="700">Registered Active Hosts: {counts['matched'] + counts['changed']}</text>
      <text x="665" y="65" text-anchor="middle" fill="#94a3b8" font-size="11">{counts['matched']} matched • {counts['changed']} changed • {counts['offline_critical']} critical offline</text>

      <rect x="495" y="108" width="340" height="62" rx="10" fill="rgba(245,158,11,0.14)" stroke="#f59e0b" stroke-width="1.5"/>
      <text x="665" y="135" text-anchor="middle" fill="currentColor" font-size="13" font-weight="700">Unregistered / New Devices: {counts['unknown']}</text>
      <text x="665" y="155" text-anchor="middle" fill="#94a3b8" font-size="11">Correlated via ARP + Pi-hole DNS logs (read-only)</text>
    </svg>
    """

    rows: list[str] = []
    for bucket, badge_label in (
        ("unknown", "UNKNOWN"),
        ("changed", "CHANGED"),
        ("matched", "MATCHED"),
        ("ignored", "IGNORED"),
        ("offline_critical", "OFFLINE CRITICAL"),
    ):
        for d in reconciliation.get(bucket, []):
            ports = ", ".join(str(p) for p in d.get("open_ports", [])) or "None"
            mac_str = _esc(d.get("mac", "—"))
            if d.get("randomized_mac"):
                mac_str += ' <span class="pill">Randomized</span>'
            detail = d.get("change_reason") or d.get("notes") or ""
            if d.get("sample_domains"):
                detail = f"DNS clues: {', '.join(d['sample_domains'][:4])}"
            rows.append(
                f'<tr data-filter-item data-category="{_esc(bucket)}">'
                f"<td>{_badge(badge_label)}</td>"
                f"<td><strong>{_esc(d.get('display_name', d.get('name')))}</strong><br><span class='muted'>{_esc(d.get('hostname') or d.get('name'))}</span></td>"
                f"<td><code>{_esc(d.get('ip') or d.get('expected_ip'))}</code></td>"
                f"<td><code>{mac_str}</code><br><span class='muted'>{_esc(d.get('vendor', ''))}</span></td>"
                f"<td>{_esc(d.get('segment', 'unknown'))}</td>"
                f"<td><code>{_esc(ports)}</code></td>"
                f"<td>{_esc(detail)}</td>"
                f"</tr>"
            )

    yaml_cards: list[str] = []
    for idx, u in enumerate(reconciliation["unknown"], start=1):
        mac_type_line = "\nmac_type: randomized" if u.get("randomized_mac") else ""
        domains_note = ", ".join(u.get("sample_domains", [])[:3]) or "none observed"
        default_seg = u["segment"] if u["segment"] in {"trusted", "iot", "guest"} else "trusted"
        snippet = (
            f"name: {u['name']}\n"
            f'mac: "{u["mac"]}"{mac_type_line}\n'
            f'expected_ip: "{u["ip"]}"\n'
            f"segment: {default_seg}\n"
            f"role: device\n"
            f'vendor: "{u["vendor"]}"\n'
            f'model: "{u["display_name"]}"\n'
            f"critical: false\n"
            f"firmware_tracking: disabled\n"
            f'current_firmware: "unknown"\n'
            f'notes: "Auto-discovered; DNS clues: {domains_note}"'
        )
        seg_opts = "".join(
            f'<option value="{s}"{" selected" if s == default_seg else ""}>{s}</option>'
            for s in ("trusted", "iot", "guest")
        )
        role_opts = "".join(
            f'<option value="{r}">{r}</option>'
            for r in ("device", "mobile", "workstation", "smart-tv", "iot", "gaming", "media", "printer")
        )
        yaml_cards.append(
            f'<div class="finding-card" data-device-card data-mac="{_esc(u["mac"])}" '
            f'data-ip="{_esc(u["ip"])}" data-vendor="{_esc(u["vendor"])}" '
            f'data-display="{_esc(u["display_name"])}" '
            f'data-randomized="{"true" if u.get("randomized_mac") else "false"}">'
            f'<div class="finding-header"><strong>{_esc(u["display_name"])}</strong> '
            f'<code>{_esc(u["ip"])}</code> <code>{_esc(u["mac"])}</code> '
            f'<button type="button" class="btn-primary" data-device-action="add">+ Add to Inventory</button> '
            f'<button type="button" class="btn-warn" data-device-action="ignore">Ignore</button> '
            f'<button type="button" data-copy-target="yaml-{idx}">Copy YAML</button></div>'
            f'<div class="action-form">'
            f'<label>File Slug<input data-field="name" value="{_esc(u["name"])}" /></label>'
            f'<label>Friendly Name<input data-field="model" value="{_esc(u["display_name"])}" /></label>'
            f'<label>Segment<select data-field="segment">{seg_opts}</select></label>'
            f'<label>Role<select data-field="role">{role_opts}</select></label>'
            f'<label>Notes<input data-field="notes" value="DNS clues: {_esc(domains_note)}" /></label>'
            f'</div>'
            f'<div class="action-status"></div>'
            f'<details><summary class="muted" style="cursor:pointer;font-size:0.82rem;">Preview per-device YAML file</summary>'
            f'<pre id="yaml-{idx}">{_esc(snippet)}</pre></details>'
            f"</div>"
        )

    onboarding_section = (
        f'<section class="card"><h2>Unregistered Device Actions (1-File-Per-Device Inventory)</h2>'
        f'<p class="muted">Confirm ownership and click <strong>+ Add to Inventory</strong> or <strong>Ignore</strong> to save a dedicated YAML file directly on your home server (requires your local Action PIN).</p>'
        f'{"".join(yaml_cards)}</section>'
        if yaml_cards
        else '<section class="card"><h2>Unregistered Device Actions</h2><p class="muted">All active LAN devices are accounted for in your home server inventory.</p></section>'
    )

    fw_rows = "".join(
        f"<tr><td><strong>{_esc(f['name'])}</strong></td>"
        f"<td>{_esc(f['vendor'])} {_esc(f['model'])}</td>"
        f"<td><code>{_esc(f['current_firmware'])}</code></td>"
        f"<td>{_badge('MANUAL CHECK')}</td>"
        f"<td>{_esc(f['notes'])}</td></tr>"
        for f in reconciliation.get("firmware_tracked", [])
    )

    pihole_sub = (
        f"{pihole['queries_7d']:,} queries / {pihole['block_pct_7d']}% blocked (7d)"
        if pihole.get("available")
        else "Pi-hole DB not mounted on this host"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Weekly Network Audit &amp; Inventory Report — {_esc(report_timestamp)}</title>
  <style>{BASE_CSS}</style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Weekly Network Discovery &amp; Inventory Audit</h1>
        <div class="meta">
          <span>Generated: <strong>{_esc(report_timestamp)}</strong></span>
          <span>Subnet: <code>{_esc(subnet)}</code></span>
          <span>Delta: {_esc(week_diff.get('summary_line', ''))}</span>
        </div>
      </div>
      <div class="header-actions">
        <a class="btn-link" href="./">All Reports</a>
        <button id="themeToggle" type="button">Light Mode</button>
        <button type="button" onclick="window.print()">Print / PDF</button>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Active LAN Hosts</div><div class="kpi-value">{counts['active_total']}</div><div class="kpi-sub">Inventory total: {counts['inventory_total']}</div></div>
      <div class="kpi"><div class="kpi-label">Matched / Changed</div><div class="kpi-value" style="color:var(--ok)">{counts['matched']} <span style="color:var(--warning);font-size:1.1rem">/ {counts['changed']}</span></div><div class="kpi-sub">Verified registered MACs</div></div>
      <div class="kpi"><div class="kpi-label">Unregistered Devices</div><div class="kpi-value" style="color:{'var(--warning)' if counts['unknown'] else 'var(--ok)'}">{counts['unknown']}</div><div class="kpi-sub">Review YAML proposals below</div></div>
      <div class="kpi"><div class="kpi-label">Critical Offline</div><div class="kpi-value" style="color:{'var(--critical)' if counts['offline_critical'] else 'var(--ok)'}">{counts['offline_critical']}</div><div class="kpi-sub">Router &amp; DNS availability</div></div>
      <div class="kpi"><div class="kpi-label">Pi-hole 7-Day Health</div><div class="kpi-value" style="color:var(--info)">{pihole.get('block_pct_7d', 0.0)}%</div><div class="kpi-sub">{_esc(pihole_sub)}</div></div>
    </section>

    {_render_ai_card(ai_analysis)}

    <section class="visuals-grid">
      <div class="visual-card"><h2>Device Reconciliation Breakdown</h2>{donut}</div>
      <div class="visual-card"><h2>Active Hosts by Segment</h2>{seg_bars}</div>
    </section>

    <section class="card">
      <h2>Network &amp; Inventory Overview Diagram</h2>
      {topology_svg}
    </section>

    <section class="card">
      <h2>Discovered &amp; Reconciled Devices</h2>
      <div class="toolbar">
        <div class="filter-group">
          <button type="button" class="active" data-filter="all">All</button>
          <button type="button" data-filter="unknown">Unknown ({counts['unknown']})</button>
          <button type="button" data-filter="changed">Changed ({counts['changed']})</button>
          <button type="button" data-filter="matched">Matched ({counts['matched']})</button>
          <button type="button" data-filter="ignored">Ignored ({counts.get('ignored', 0)})</button>
          <button type="button" data-filter="offline_critical">Critical Offline ({counts['offline_critical']})</button>
        </div>
        <input id="searchInput" class="search-input" type="search" placeholder="Search IP, MAC, name, port..." />
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Status</th><th>Device</th><th>IP</th><th>MAC / Vendor</th><th>Segment</th><th>Open LAN Ports</th><th>Notes / Clues</th></tr></thead>
          <tbody>{"".join(rows)}</tbody>
        </table>
      </div>
    </section>

    {onboarding_section}

    <section class="card">
      <h2>Firmware Tracking Inventory</h2>
      <p class="muted">Compare current builds against official stable vendor release notes during off-hours maintenance windows.</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Device</th><th>Model</th><th>Current Firmware / OS</th><th>Status</th><th>Notes</th></tr></thead>
          <tbody>{fw_rows or '<tr><td colspan="5" class="muted">No firmware-tracked devices configured.</td></tr>'}</tbody>
        </table>
      </div>
    </section>

    <footer>Offline-first report generated by homelab-scheduler (LAN-only, zero external CDNs).</footer>
  </div>
  {COMMON_JS}
</body>
</html>
"""


def render_security_report_html(
    report_timestamp: str,
    inventory: dict[str, Any],
    findings: list[dict[str, Any]],
    port_matrix: list[dict[str, Any]],
    upnp: dict[str, Any],
    local_info: dict[str, Any],
    week_diff: dict[str, Any],
    ai_analysis: dict[str, Any],
) -> str:
    sev_counts = {"CRITICAL": 0, "WARNING": 0, "MANUAL CHECK": 0, "INFO": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    donut = _svg_donut_chart(
        "Security Findings by Severity",
        [
            ("Critical", sev_counts["CRITICAL"], "#ef4444"),
            ("Warning", sev_counts["WARNING"], "#f59e0b"),
            ("Manual Check", sev_counts["MANUAL CHECK"], "#a78bfa"),
            ("Healthy / Info", sev_counts["INFO"], "#22c55e"),
        ],
    )

    port_sev_counts = {"CRITICAL": 0, "WARNING": 0, "INFO": 0}
    for row in port_matrix:
        port_sev_counts[row["severity"]] = port_sev_counts.get(row["severity"], 0) + 1
    port_bars = _svg_horizontal_bars(
        "Open LAN Ports by Risk Level",
        [
            ("Critical Ports", port_sev_counts["CRITICAL"], "#ef4444"),
            ("Warning Ports", port_sev_counts["WARNING"], "#f59e0b"),
            ("Expected LAN Info", port_sev_counts["INFO"], "#38bdf8"),
        ],
    )

    net_cfg = inventory.get("network", {})
    gateway = net_cfg.get("gateway", "192.168.1.1")
    local_dns = net_cfg.get("local_dns", "192.168.1.10")
    upnp_state = "EXPOSED (CRITICAL)" if upnp.get("wan_port_mapping_exposed") else "WAN Mapping OFF"
    ipv6_state = "Global IPv6 Present" if local_info.get("global_ipv6") else "Link-Local Only (fe80::)"

    perimeter_svg = f"""
    <svg viewBox="0 0 860 185" role="img" aria-label="Perimeter and DNS Security Flow">
      <rect x="20" y="52" width="160" height="78" rx="10" fill="rgba(239,68,68,0.12)" stroke="#ef4444" stroke-width="1.5"/>
      <text x="100" y="82" text-anchor="middle" fill="currentColor" font-size="13" font-weight="700">Public Internet</text>
      <text x="100" y="102" text-anchor="middle" fill="#94a3b8" font-size="11">Zero Inbound Policy</text>
      <text x="100" y="118" text-anchor="middle" fill="#22c55e" font-size="11">Outbound Reminder Only</text>

      <line x1="180" y1="91" x2="245" y2="91" stroke="#ef4444" stroke-width="2" stroke-dasharray="5,4"/>

      <rect x="245" y="42" width="230" height="98" rx="10" fill="rgba(56,189,248,0.14)" stroke="#38bdf8" stroke-width="1.5"/>
      <text x="360" y="70" text-anchor="middle" fill="currentColor" font-size="13" font-weight="700">Router Perimeter ({_esc(gateway)})</text>
      <text x="360" y="92" text-anchor="middle" fill="#94a3b8" font-size="11">UPnP: {_esc(upnp_state)}</text>
      <text x="360" y="110" text-anchor="middle" fill="#94a3b8" font-size="11">IPv6: {_esc(ipv6_state)}</text>
      <text x="360" y="128" text-anchor="middle" fill="#a78bfa" font-size="11">WAN Toggles: Manual Verify</text>

      <line x1="475" y1="91" x2="540" y2="91" stroke="#22c55e" stroke-width="2"/>

      <rect x="540" y="42" width="300" height="98" rx="10" fill="rgba(34,197,94,0.14)" stroke="#22c55e" stroke-width="1.5"/>
      <text x="690" y="70" text-anchor="middle" fill="currentColor" font-size="13" font-weight="700">Trusted LAN &amp; Server ({_esc(local_dns)})</text>
      <text x="690" y="92" text-anchor="middle" fill="#94a3b8" font-size="11">Open LAN Ports Scanned: {len(port_matrix)}</text>
      <text x="690" y="110" text-anchor="middle" fill="#94a3b8" font-size="11">Reports Viewer: LAN-Only (:8090)</text>
      <text x="690" y="128" text-anchor="middle" fill="#38bdf8" font-size="11">Local AI: 127.0.0.1:8080 (Loopback)</text>
    </svg>
    """

    finding_cards = []
    for f in findings:
        cat_key = f["severity"].lower().replace(" ", "_")
        finding_cards.append(
            f'<div class="finding-card" data-filter-item data-category="{_esc(cat_key)}">'
            f'<div class="finding-header">{_badge(f["severity"])} '
            f'<span class="pill">{_esc(f["category"])}</span> '
            f'<strong>{_esc(f["title"])}</strong></div>'
            f'<div class="finding-grid">'
            f'<div><strong>What Was Found</strong>{_esc(f["what"])}</div>'
            f'<div><strong>Why It Matters</strong>{_esc(f["why"])}</div>'
            f'<div><strong>Recommended Next Step</strong>{_esc(f["next_step"])}</div>'
            f"</div></div>"
        )

    port_rows = "".join(
        f"<tr><td><strong>{_esc(r['host'])}</strong><br><span class='muted'><code>{_esc(r['ip'])}</code></span></td>"
        f"<td><code>{r['port']}/{_esc(r['proto'])}</code></td>"
        f"<td>{_esc(r['service'])}</td>"
        f"<td>{_esc(r['scope'])}</td>"
        f"<td>{_badge(r['severity'])}</td>"
        f"<td>{_esc(r['purpose'])}</td></tr>"
        for r in port_matrix
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Weekly Network Security Check Report — {_esc(report_timestamp)}</title>
  <style>{BASE_CSS}</style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Weekly Network Security Check &amp; Port Audit</h1>
        <div class="meta">
          <span>Generated: <strong>{_esc(report_timestamp)}</strong></span>
          <span>Scanner Host: <code>{_esc(local_info.get('hostname', 'unknown'))}</code></span>
          <span>Delta: {_esc(week_diff.get('summary_line', ''))}</span>
        </div>
      </div>
      <div class="header-actions">
        <a class="btn-link" href="./">All Reports</a>
        <button id="themeToggle" type="button">Light Mode</button>
        <button type="button" onclick="window.print()">Print / PDF</button>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Confirmed Critical</div><div class="kpi-value" style="color:{'var(--critical)' if sev_counts['CRITICAL'] else 'var(--ok)'}">{sev_counts['CRITICAL']}</div><div class="kpi-sub">Active exposure or offline core</div></div>
      <div class="kpi"><div class="kpi-label">Warnings</div><div class="kpi-value" style="color:{'var(--warning)' if sev_counts['WARNING'] else 'var(--ok)'}">{sev_counts['WARNING']}</div><div class="kpi-sub">Hardening gaps or drift</div></div>
      <div class="kpi"><div class="kpi-label">Manual Checks</div><div class="kpi-value" style="color:var(--manual)">{sev_counts['MANUAL CHECK']}</div><div class="kpi-sub">Router dashboard &amp; host checks</div></div>
      <div class="kpi"><div class="kpi-label">Open LAN Ports</div><div class="kpi-value" style="color:var(--info)">{len(port_matrix)}</div><div class="kpi-sub">Verified across active hosts</div></div>
      <div class="kpi"><div class="kpi-label">UPnP WAN Control</div><div class="kpi-value" style="color:{'var(--critical)' if upnp.get('wan_port_mapping_exposed') else 'var(--ok)'}">{'OPEN' if upnp.get('wan_port_mapping_exposed') else 'OFF'}</div><div class="kpi-sub">Verified via rootDesc.xml</div></div>
    </section>

    {_render_ai_card(ai_analysis)}

    <section class="visuals-grid">
      <div class="visual-card"><h2>Findings by Severity</h2>{donut}</div>
      <div class="visual-card"><h2>Open LAN Ports Risk Distribution</h2>{port_bars}</div>
    </section>

    <section class="card">
      <h2>Perimeter &amp; Exposure Architecture</h2>
      {perimeter_svg}
    </section>

    <section class="card">
      <h2>Prioritized Security Findings</h2>
      <div class="toolbar">
        <div class="filter-group">
          <button type="button" class="active" data-filter="all">All ({len(findings)})</button>
          <button type="button" data-filter="critical">Critical ({sev_counts['CRITICAL']})</button>
          <button type="button" data-filter="warning">Warning ({sev_counts['WARNING']})</button>
          <button type="button" data-filter="manual_check">Manual Check ({sev_counts['MANUAL CHECK']})</button>
          <button type="button" data-filter="info">Info ({sev_counts['INFO']})</button>
        </div>
        <input id="searchInput" class="search-input" type="search" placeholder="Search findings, ports, steps..." />
      </div>
      {"".join(finding_cards)}
    </section>

    <section class="card">
      <h2>Open Port &amp; Exposure Matrix (LAN Scan)</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Scope</th><th>Risk</th><th>Purpose</th></tr></thead>
          <tbody>{port_rows or '<tr><td colspan="6" class="muted">No open TCP ports detected in scanned set.</td></tr>'}</tbody>
        </table>
      </div>
    </section>

    <footer>Offline-first security report generated by homelab-scheduler (LAN-only, zero external CDNs).</footer>
  </div>
  {COMMON_JS}
</body>
</html>
"""


def render_dashboard_index_html(output_dir: Path, history: list[dict[str, Any]]) -> str:
    rows: list[str] = []
    for entry in reversed(history[-52:]):
        ts = entry.get("timestamp", "")
        audit_file = entry.get("audit_file", "")
        sec_file = entry.get("security_file", "")
        crit = entry.get("critical", 0)
        warn = entry.get("warning", 0)
        unk = entry.get("unknown", 0)
        status = "CRITICAL" if crit else ("WARNING" if (warn or unk) else "HEALTHY")

        links = []
        if audit_file and (output_dir / audit_file).exists():
            links.append(f'<a class="btn-link" href="{_esc(audit_file)}">Audit Report</a>')
        if sec_file and (output_dir / sec_file).exists():
            links.append(f'<a class="btn-link" href="{_esc(sec_file)}">Security Report</a>')

        rows.append(
            f"<tr>"
            f"<td><strong>{_esc(ts)}</strong></td>"
            f"<td>{_badge(status)}</td>"
            f"<td>{entry.get('active_total', 0)} active • {unk} unknown</td>"
            f"<td>{crit} critical • {warn} warnings</td>"
            f"<td><div class='header-actions'>{''.join(links)}</div></td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Home Network Weekly Reports Dashboard</title>
  <style>{BASE_CSS}</style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Home Network Weekly Reports</h1>
        <div class="meta"><span>LAN-only self-hosted archive • Reachable only on home Wi-Fi</span></div>
      </div>
      <div class="header-actions">
        <button id="themeToggle" type="button">Light Mode</button>
      </div>
    </header>
    <section class="card">
      <h2>Recent Weekly Runs</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Run Timestamp</th><th>Status</th><th>Inventory</th><th>Security</th><th>Open Reports</th></tr></thead>
          <tbody>{"".join(rows) or '<tr><td colspan="5" class="muted">No reports generated yet.</td></tr>'}</tbody>
        </table>
      </div>
    </section>
    <section id="liveInventoryPanel" class="card hidden">
      <h2>Home Server Inventory (Source of Truth — 1 File Per Device)</h2>
      <p id="pinConfigBanner" class="muted hidden">Tip: Set <code>VIEWER_ACTION_PIN</code> in <code>config/viewer_auth.env</code> on your home server to enable one-click Add / Ignore / Un-ignore buttons.</p>
      <div id="liveInventoryStatus" class="action-status"></div>
      <h3>Registered Devices (<code>inventory/devices/*.yaml</code>)</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Device / File</th><th>Expected IP</th><th>MAC</th><th>Segment</th><th>Notes</th></tr></thead>
          <tbody id="liveDevicesBody"></tbody>
        </table>
      </div>
      <h3 style="margin-top:20px;">Ignored Devices (<code>inventory/ignored/*.yaml</code>)</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Device</th><th>MAC</th><th>Last IP</th><th>Reason</th><th>Action</th></tr></thead>
          <tbody id="liveIgnoredBody"></tbody>
        </table>
      </div>
    </section>
    <footer>Served locally on your home LAN only. Zero cloud report storage, zero open WAN ports.</footer>
  </div>
  {COMMON_JS}
</body>
</html>
"""
