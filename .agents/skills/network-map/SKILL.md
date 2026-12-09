---
name: network-map
description: >-
  Discovers and documents the local home network topology (ISP/WAN uplink,
  upstream and primary routers, subnets/Double-NAT/VLANs, DHCP/DNS/Pi-hole flow,
  Docker bridge networks, and active LAN hosts) into a private, gitignored
  local context file (network_map.md with Mermaid diagram) and an optional
  offline interactive HTML topology view in reports/. Use when the user asks to
  map their network, visualize how devices and routers are connected, refresh
  local topology context after changing routers/IPs/DNS, or onboard a new
  network layout.
---

# Network Topology Map & Local Context Generator

## Purpose

Build and maintain an accurate, **strictly local-only (gitignored)** map of the home network (`network_map.md`, plus an optional offline HTML visual map in `reports/`) that serves two roles:
1. **Persistent Local Agent Context:** Lets future agent sessions immediately understand your exact routing, Double-NAT/VLAN layout, DHCP reservations, DNS flow, Docker networks, and host constraints (such as headless CLI-only Linux servers) without re-scanning or re-asking.
2. **Human-Friendly Visual Reference:** Gives you a clear Mermaid diagram and structured tables showing how every router, server, container, and workstation connects.

> **Privacy Policy (Non-Negotiable):** Real network maps reveal internal IPs, MAC addresses, device models, subnets, and topology. Never commit `network_map.md`, `network_map.*`, `maps/`, or `reports/` to Git, and never include passwords, Wi-Fi PSKs, API tokens, SSH private keys, or router serial numbers in the generated map.

## Trigger

- Invoked on demand (e.g., "create a network map", "update the network topology", "map how my routers, Pi-hole, and devices are connected").
- Recommended after any topology change (router swap/reset, moving a server between subnets, adding VLANs/APs, changing DNS/DHCP architecture).

## Required Context / Inputs

Collect read-only inputs from existing local context and live discovery:
1. **Existing local files (if present):** `device_inventory.yaml`, previous `network_map.md`, and recent reports in `reports/`.
2. **Live read-only network inspection:**
   - Local interface, subnet, IPv4/IPv6 posture, and default gateway (`ifconfig`, `route -n get default`, `ipconfig getpacket <iface>` on macOS or `ip -4 -brief addr && ip route` on Linux).
   - Active DNS resolvers and live resolution path (`scutil --dns`, `dig` tests).
   - Active LAN hosts and MAC addresses (`arp -a`, read-only ping/TCP discovery on local RFC1918 subnets).
   - Upstream hop / Double-NAT check (`traceroute -n -m 3 1.1.1.1` or checking reachability of upstream private gateway).
   - Self-hosted Linux/Docker topology via read-only non-interactive SSH (if key auth is configured): host interfaces, Docker networks/bridges (`docker network ls`, `docker ps`), and listening services (`ss -tulpn`).

## Execution Workflow

### Step 1: Discover Topology Layers (Read-Only)

Map the network from the outside in, verifying every link directly rather than guessing:
1. **WAN / Upstream Layer:** Identify whether the primary router connects directly to an ISP modem/ONT or sits behind an upstream ISP router (**Double NAT**), and note whether global IPv6 is delegated onto the LAN.
2. **Routing & Switching Layer:** Identify router vendor/model/firmware (from `device_inventory.yaml`, hostname, MAC OUI, or banners), LAN subnet (`CIDR`), gateway IP, DHCP pool/reservations, and Wi-Fi/VLAN/Guest segmentation.
3. **DNS & Core Services Layer:** Trace the exact DNS resolution path (Clients → Primary DNS e.g. Pi-hole → Upstream resolvers, plus any fallback DNS such as the router IP) and note container networks (e.g., Docker bridge subnets like `172.18.0.0/16`).
4. **Endpoints & Host Layer (Friendly Consumer Naming Required):** Reconcile every active host against `device_inventory.yaml` (flagging unregistered hosts or randomized MACs). Before labeling any device in `network_map.md` or the HTML diagram, **always resolve its most common, recognizable product name**—if a MAC OUI only reveals an OEM Wi-Fi chipmaker (e.g., *Hunan FN-Link*, *Espressif*, *Realtek*) or a randomized MAC, correlate **Pi-hole/local DNS query logs**, **router reverse DNS/DHCP hostnames**, and **open service banners** first (e.g., `*.ecouser.net` → `Ecovacs Deebot Robot Vacuum`, `AirTunes` + Samsung → `Samsung Smart TV`). Keep raw chipmaker OUIs as secondary technical details only so the map stays immediately clear and confusion-free. Record wired vs. Wi-Fi, OS, headless CLI-only, critical flag, and key LAN ports.

### Step 2: Generate Local Context File (`network_map.md`)

Write **`network_map.md`** at the workspace root (explicitly gitignored in `.gitignore`) with these structured sections:
1. **Metadata Header** — Last updated timestamp, primary subnet, gateway, DNS servers, IPv6 status, and a privacy reminder (`Local-only context — gitignored, do not commit`).
2. **Visual Topology Diagram (Mermaid `flowchart TD`)** — Clean, properly quoted Mermaid diagram showing:
   - `Internet / ISP` → Upstream Router (if Double NAT) → Primary Router (with WAN/LAN IPs & hardened perimeter badge)
   - LAN Subnets / VLANs / Guest segments
   - Critical Servers (e.g. `deck-server`) + internal Docker bridge / containers (e.g. `pihole`)
   - Workstations & peer devices
   - Dashed arrows (`-. DNS .->`) illustrating the DNS & fallback DNS path!
3. **Subnets, Routing & DNS Flow Table** — Subnet CIDR, Gateway, IPv6 Status, DHCP Server, Primary/Fallback DNS, Upstream DNS.
4. **Host & Service Topology Table** — `Device | IP (Reservation/DHCP) | MAC (Type) | Connection | OS / Role | Key LAN Ports | Critical`.
5. **Operational Notes & Constraints** — Concise facts future agent turns should remember (e.g., headless CLI-only hosts, Double-NAT behavior, sleep/suspend masked, auto-update schedules, known safe LAN services).

### Step 3: Interactive Visual HTML Topology Report (`reports/network-map-YYYY-MM-DD.html` — Required)

Always pair `network_map.md` with a single, **offline-first, self-contained HTML report** saved to gitignored `reports/network-map-YYYY-MM-DD.html` (zero external CDNs, scripts, or fonts) featuring:
- **Interactive Inline SVG Network Topology Diagram** showing ISP/WAN → Upstream Router (Double NAT) → Primary Router → LAN Subnets, Critical Infrastructure, Docker Bridges/Containers, Workstations, and dashed DNS/fallback paths.
- **Inline SVG Summary Graphs** (Hosts by Segment/Connection Type, Open Ports per Host, Hardening/Verification Coverage).
- **Click-to-Inspect Node Details Panel** (click any router, server, container, or workstation in the diagram to inspect its IP, MAC, firmware/OS, ports, DNS path, and security posture).
- **Dark/Light Theme Toggle** and **Print/PDF** support, plus a clickable `file://` link in chat.

### Step 4: Verify Git Hygiene (Mandatory)

Before concluding, always run:
```bash
git check-ignore -v network_map.md
```
(and verify any generated HTML map in `reports/` is also ignored and `git status --short` shows **zero** untracked private map/report/inventory files).

## Validation Checklist

Before finalizing, verify:
- `network_map.md` and `reports/network-map-YYYY-MM-DD.html` are both confirmed gitignored via `git check-ignore`.
- The HTML report uses inline SVG diagrams/charts with **zero external CDN or network dependencies**.
- All Mermaid node labels with special characters (parentheses, brackets, colons, slashes) are properly double-quoted so diagrams render without syntax errors.
- Topology reflects live verified data (not stale assumptions); any offline or unverified segments are clearly labeled.
- Zero credentials, passwords, Wi-Fi PSKs, API keys, SSH private keys, or router serial numbers appear anywhere in the map.
- No state-changing network modifications were made.
