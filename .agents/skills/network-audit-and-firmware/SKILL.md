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

### Step 2: New Device Onboarding Proposal

For every **Unknown / Unregistered** device:
1. Identify the hardware vendor via MAC OUI lookup.
2. Check whether the MAC is **locally administered** (randomized MAC commonly used by iOS, Android, macOS, or Windows): inspect the second hex digit of the first octet—if it is `2`, `6`, `a`, or `e` (bit 1 set), flag it as a randomized/private MAC.
3. **Do not auto-register or block the device.** Draft a ready-to-paste YAML entry matching [device_inventory.example.yaml](./examples/device_inventory.example.yaml) and ask the user whether to **register** it in `device_inventory.yaml` or **quarantine/block** it (with a change plan if blocking).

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

Produce a concise, structured report with the following four sections:

1. **Executive Summary**
   - Total active devices, matched/changed/unknown counts, offline critical infrastructure count, and critical firmware update count.
2. **Action Required**
   - List all `[CRITICAL]` items first, followed by `[WARNING]` items.
   - For every issue, explicitly include:
     - **What was found**
     - **Why it matters**
     - **Recommended next step**
3. **New Devices to Register**
   - Pre-formatted YAML snippets ready to paste into `device_inventory.yaml`, noting vendor OUI and whether the MAC is locally administered (randomized).
4. **Firmware Status Table**
   - Markdown table with columns:
     `Device | Current | Latest Stable | Priority | Release Notes Link`

## Validation Checklist

Before finalizing the report, verify:
- Every discovered MAC was normalized and checked against the inventory.
- Every `[CRITICAL]` and `[WARNING]` finding includes **What was found**, **Why it matters**, and **Recommended next step**.
- No state-changing actions (inventory edits, MAC blocks, firewall edits, reboots, or firmware updates) were performed without explicit user approval.
- No sensitive data (usernames, passwords, tokens, keys, or secrets) was written into any repository file or YAML snippet.
