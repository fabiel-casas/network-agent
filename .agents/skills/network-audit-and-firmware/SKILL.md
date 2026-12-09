---
name: network-audit-and-firmware
description: >-
  Scans the local network, reconciles active hosts against device_inventory.yaml,
  identifies unknown or changed devices (including randomized MACs), checks for
  stable firmware updates and CVE advisories, and performs a security posture
  quick-check. Use when the user asks to audit the network, check connected
  devices, reconcile the inventory, check router/device firmware updates, or run
  a scheduled weekly network health check.
---

# Network Discovery, Inventory Audit & Firmware Check

## Purpose

Periodically scan the local network, reconcile active devices against the registered device inventory, flag unauthorized or unrecognized hardware, check for pending firmware/security updates, and verify baseline security posture—strictly following the read-only-by-default and human-in-the-loop rules in `AGENTS.md`.

## Trigger

- Invoked on demand (e.g., "run a network audit", "check for unknown devices", "check firmware versions").
- Scheduled periodically (e.g., weekly via `/schedule`).

## Required Context / Inputs

1. **`device_inventory.yaml`** (or `.md`) at the workspace root: Source of truth for known devices, expected IPs, MAC addresses, segments, models, criticality, and current firmware versions.
   - If `device_inventory.yaml` does not yet exist, inform the user and offer to bootstrap it from the discovered devices using the schema in [device_inventory.example.yaml](./examples/device_inventory.example.yaml) (requiring explicit confirmation before writing).
2. **Local network scan output**: ARP table (`arp -a`), DHCP lease table, `nmap -sn <subnet>`, or router client list provided by the user or collected via read-only commands.

## Execution Workflow

### Step 1: Device Discovery & Reconciliation

1. Collect or parse the current list of active hosts (`IP`, `MAC address`, `hostname`, and `vendor OUI`).
2. Normalize MAC addresses (lowercase, colon-separated `aa:bb:cc:dd:ee:ff`) before matching.
3. Cross-reference every discovered device against `device_inventory.yaml` using the **MAC address** as the primary key.
4. Categorize all devices into:
   - **Matched:** Known MAC at its expected IP and network segment.
   - **Changed:** Known MAC, but IP address, hostname, or network segment changed.
   - **Unknown / Unregistered:** MAC address not present in the inventory.
   - **Offline (Critical Only):** Infrastructure devices (router, APs, DNS server, NAS) marked `critical: true` that did not respond.

### Step 2: New Device Identification & Onboarding Proposal

For every **Unknown / Unregistered** device:
1. **Resolve a Clear, Common Human-Readable Name (Avoid Cryptic Chipmaker Names):**
   - Identify hardware vendor via MAC OUI lookup and check whether the MAC is **locally administered** (randomized MAC commonly used by iOS, Android, macOS, or Windows: second hex digit of first octet is `2`, `6`, `a`, or `e`).
   - Whenever the MAC OUI points to a generic OEM Wi-Fi chipmaker (e.g., *Hunan FN-Link*, *Espressif*, *Realtek*, *AzureWave*, *Tuya*, *Murata*) or a randomized MAC, **correlate read-only clues before naming the device**:
     - Check **Pi-hole / local DNS query logs** for that IP (e.g., `*.ecouser.net` → **Ecovacs Deebot Robot Vacuum**, `*.roborock.*` → **Roborock Vacuum**, `*.samsungcloud.*` → **Samsung Smart TV**).
     - Check **DHCP / reverse DNS hostnames** (`dig @<gateway> -x <ip>`) and **service banners/ports** (e.g., `AirTunes` + Samsung OUI → **Samsung Smart TV**).
   - Always label devices using their **most common, recognizable consumer product name** (e.g., `Ecovacs Deebot Robot Vacuum`, `Samsung Smart TV`, `iPhone`) as the primary label, keeping raw OEM Wi-Fi chipmaker names only as secondary technical metadata.
2. **Do not auto-register or block the device.** Draft a ready-to-paste YAML entry matching [device_inventory.example.yaml](./examples/device_inventory.example.yaml) using the common product name and ask the user to confirm whether to **register** it in `device_inventory.yaml` or **quarantine/block** it (with a change plan if blocking).

### Step 3: Firmware & Security Patch Check

1. For each registered device with `firmware_tracking: enabled`:
   - Compare `current_firmware` against the latest **stable** vendor release and known CVE advisories.
   - Ignore beta, nightly, or release-candidate builds unless the user explicitly requests them.
2. Classify each update by priority:
   - `[CRITICAL]`: Patches active security vulnerabilities / CVEs.
   - `[WARNING]`: Stability or bugfix release more than 1 minor version behind.
   - `[INFO]`: Up to date, or minor non-urgent update available.
3. Never initiate a firmware update or device reboot autonomously; present a change plan for an off-hours maintenance window and verify a configuration backup exists first.

### Step 4: Security Posture Quick-Check

1. Verify no unexpected open ports exist on the gateway/router or local server interfaces (confirming zero inbound WAN exposure, no UPnP/WPS/remote WAN management).
2. Confirm designated local DNS/ad-blocker (e.g., Pi-hole) and firewall services are reachable and healthy, and note any encrypted upstream DNS (DoH/DoT) anomalies.

## Output Format

Produce **both** an interactive, visual HTML report **and** a concise Markdown summary in chat:

### 1. Visual Interactive HTML Report (Required Artifact)
- Save a single, **offline-first, self-contained HTML file** (zero external CDNs, fonts, or network calls) to gitignored `reports/network-audit-YYYY-MM-DD-HHMM.html`.
- Include rich visual elements for easy understanding:
  - **KPI Summary Cards** (Total active devices, matched/changed/unknown counts, offline critical count, critical firmware updates count).
  - **Inline SVG Charts & Graphs:** Device Reconciliation breakdown chart (Matched vs. Changed vs. Unknown vs. Offline Critical) and Firmware Health chart (Up to Date vs. Warning vs. Critical CVE), plus segment distribution.
  - **Visual Network & Inventory Diagram:** Inline SVG summary diagram grouping critical infrastructure vs. workstations/IoT/unknown devices.
  - **Interactive Controls:** Severity/category filter buttons, live search, Dark/Light theme toggle, copy-friendly YAML onboarding cards for new devices, and Print/PDF layout.
- Provide a clickable `file://` link to the HTML report in chat.

### 2. Concise Chat Summary (Markdown)
1. **Executive Summary** (Total active devices, unknown count, critical updates count, and clickable link to `reports/network-audit-YYYY-MM-DD-HHMM.html`).
2. **Action Required** (`[CRITICAL]` & `[WARNING]` items first, each with **What was found**, **Why it matters**, and **Recommended next step**).
3. **New Devices to Register** (Pre-formatted YAML snippets noting vendor OUI and whether the MAC is locally administered/randomized).
4. **Firmware Status Table** (`Device | Current | Latest Stable | Priority | Release Notes Link`).

## Validation Checklist

Before finalizing the report, verify:
- Every discovered MAC was normalized and checked against the inventory.
- Every `[CRITICAL]` and `[WARNING]` finding includes **What was found**, **Why it matters**, and **Recommended next step**.
- The interactive HTML report was generated in gitignored `reports/` with inline SVG charts/diagrams and **zero external CDN/network dependencies**.
- No state-changing actions (inventory edits, MAC blocks, firewall edits, reboots, or firmware updates) were performed without explicit user approval.
- No sensitive data (usernames, passwords, tokens, keys, or secrets) was written into the HTML report, repository files, or YAML snippets.
