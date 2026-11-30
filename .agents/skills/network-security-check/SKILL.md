---
name: network-security-check
description: >-
  Audits the home network and local hosts (including Docker/Pi-hole servers and
  routers) for open ports, WAN vs. LAN exposure, risky or suspicious services,
  Docker firewall bypasses, UPnP/IPv6 leaks, and DNS/traffic anomalies. Produces
  a prioritized port-and-risk matrix with clear remediation steps. Use when the
  user asks for a security check, wants to list open ports and their risks,
  suspects an accidentally exposed port or suspicious service, or wants to verify
  their router, Pi-hole, or Docker host is safe from external attackers.
---

# Network Security Check, Open Port Audit & Suspicious Service Detection

## Purpose

Perform a read-only security posture assessment of the local network, router perimeter, and self-hosted services (such as Docker containers and Pi-hole) to identify open ports, explain their purpose and potential risk, detect suspicious services or anomalies, and verify zero unintended exposure to the public internet—strictly enforcing `AGENTS.md` policies.

## Trigger

- Invoked on demand (e.g., "run a security check", "list open ports and their risks", "check if my Pi-hole or Docker container is exposed", "look for suspicious services").
- Periodically after deploying a new service, resetting a router, or changing firewall/Docker configs.

## Required Context / Inputs

Gather as many of the following read-only inputs as available (run autonomously on the local machine when permitted, or ask the user for outputs from remote hosts like a Steam Deck/NAS/router):

1. **Host listening sockets, services & firewall (Debian / Linux / macOS):**
   - Debian / Linux server: `sudo ss -tulpn`, active connections `sudo ss -tunap`, running services `systemctl list-units --type=service --state=running`, firewall state `sudo ufw status verbose` (or `sudo nft list ruleset`), and SSH hardening `sudo sshd -T | grep -E "^(port|permitrootlogin|passwordauthentication|pubkeyauthentication)"`
   - macOS: `lsof -i -P -n | grep LISTEN`
2. **Container & Docker exposure (if Docker is running):**
   - `docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}"`
   - Inspect privileged / host-network flags: `docker inspect --format '{{.Name}} | NetMode={{.HostConfig.NetworkMode}} | Privileged={{.HostConfig.Privileged}}' $(docker ps -q)`
   - Check Docker `iptables` chains: `sudo iptables -L DOCKER -n -v` and `sudo iptables -L DOCKER-USER -n -v`
3. **LAN port scan (read-only, targeting local RFC1918 hosts only):**
   - `nmap -sT -sV --top-ports 1000 <target_ip_or_subnet>` (or `nc -zv` targeted probes if `nmap` is unavailable)
4. **Router perimeter & NAT/IPv6 state (user-provided or read-only inspection):**
   - Port Forwarding / Virtual Server / DMZ tables
   - UPnP / NAT-PMP active pinholes (e.g., `upnpc -l` if installed, or router UPnP status)
   - Remote WAN management, WPS, and IPv6 firewall status
5. **Inventory & DNS context:**
   - `device_inventory.yaml` (if present) for expected hosts/services
   - Pi-hole interface/listening mode and recent anomalous DNS query summaries (if applicable)

Consult [port_risk_reference.md](./references/port_risk_reference.md) when classifying ports, services, and risk levels.

## Execution Workflow

### Step 1: Perimeter & WAN Exposure Check (Highest Priority)

Determine whether any internal service is reachable from the **public internet** (WAN), distinguishing this clearly from LAN-only listeners:

1. **IPv4 Inbound Exposure:**
   - Verify router **Port Forwarding / Virtual Server** and **DMZ** are completely empty/disabled.
   - Verify **UPnP** and **NAT-PMP/PCP** are disabled (so no app or container can silently open WAN ports).
   - Verify **Remote WAN Management** (HTTP/HTTPS/SSH/Telnet on WAN), **AiCloud**, and unauthenticated **DDNS** exposures are off.
   - Check whether the ISP uses **CGNAT** vs. a public routable IPv4 address (note: never rely on CGNAT as a security control).
2. **IPv6 Inbound Exposure (Often Missed!):**
   - Check if LAN hosts (e.g., Steam Deck, Pi-hole, NAS) have global routable IPv6 addresses (`2000::/3`).
   - Verify the router's **IPv6 Firewall** blocks unsolicited inbound connections by default—unlike IPv4 NAT, an open IPv6 firewall directly exposes host listening ports to the internet.

### Step 2: Open Port Discovery & Risk Classification

For every discovered listening port across the router, local machine, and self-hosted servers (such as a Steam Deck running Pi-hole):

1. Record **Host / Container**, **Port & Protocol**, **Bind Address** (`127.0.0.1` loopback vs. specific LAN IP vs. `0.0.0.0`/`::` all interfaces), and **Owning Process / Service**.
2. Explain **what the port is used for** in plain language.
3. Assess **Exposure Scope**:
   - **Localhost-only** (`127.0.0.1` / `::1`) — lowest risk.
   - **LAN-only** (bound to LAN or `0.0.0.0`, no WAN forwarding/IPv6 pinhole) — reachable by devices on your Wi-Fi/Ethernet (including potentially compromised IoT devices if unsegmented).
   - **WAN-exposed** (forwarded, DMZ, UPnP pinhole, or IPv6 firewall allow) — `[CRITICAL]` immediate risk.
4. Classify severity using [port_risk_reference.md](./references/port_risk_reference.md):
   - `[CRITICAL]`: Any unintended WAN-exposed port (especially DNS `53` open resolver, SSH `22`, admin UI `80`/`443`/`8080`, SMB `445`, RDP `3389`, Telnet `23`, unauthenticated Docker daemon `2375`).
   - `[WARNING]`: Unnecessary LAN-exposed ports, `0.0.0.0` bindings that should be `127.0.0.1`, unencrypted admin UIs (`http` instead of `https`), or services reachable from untrusted IoT/guest devices.
   - `[INFO]`: Expected, properly scoped LAN or loopback services (e.g., Pi-hole DNS `53` on LAN only, HTTPS admin UI restricted to trusted LAN).

### Step 3: Docker & Self-Hosted Service Audit (e.g., Pi-hole on Steam Deck)

When containers or local servers are present, check for these common misconfigurations:

1. **Docker `iptables` Firewall Bypass:** Remind and verify that publishing ports with `-p 80:80` binds to `0.0.0.0` and inserts Docker `iptables` rules that can bypass host firewalls (`ufw`/`firewalld`). Recommend binding to a specific LAN IP (`-p <LAN_IP>:53:53`) or loopback (`-p 127.0.0.1:8080:80`) where appropriate.
2. **Container Privileges:** Flag containers running with `--privileged`, `--network host`, or mounted `/var/run/docker.sock` unless strictly justified.
3. **Pi-hole Specific Checks:**
   - **Open Resolver Check:** Confirm TCP/UDP port `53` is **never** forwarded from WAN. Verify Pi-hole's DNS Interface Setting is scoped to local/single-hop (`Allow only local requests`), not `Permit all origins` unless strictly required across local VLANs behind a closed WAN firewall.
   - **Admin UI Protection:** Confirm Pi-hole web UI has a strong password (not default/empty) and uses HTTPS if supported.
   - **Encrypted Upstream DNS:** Verify Pi-hole uses DoH/DoT or a local recursive resolver (e.g., Unbound) with DNSSEC enabled where applicable.
4. **Linux / Debian Server Baseline Checks (when auditing a dedicated Linux host):**
   - **SSH Hardening:** Verify `PermitRootLogin no`, `PasswordAuthentication no` (SSH keys only), and that SSH is LAN-only (never WAN-forwarded).
   - **Host Firewall:** Verify `ufw` or `nftables` is active with default-deny inbound policy, keeping in mind Docker published ports bypass `ufw` unless restricted via bind IP or `DOCKER-USER`.
   - **Security Patching:** Verify Debian security updates and `unattended-upgrades` are enabled so kernel/Docker/OpenSSH CVEs are patched promptly.

### Step 4: Suspicious Services, Processes & Network Risk Detection

Scan for indicators of compromise, unwanted background software, or risky network drift:

1. **Suspicious Listeners & Processes:**
   - Listening ports with **no recognized service**, generic/obfuscated binary names, or binaries running from temporary/unusual paths (`/tmp`, `/var/tmp`, `/dev/shm`, hidden home directories).
   - Unexpected remote-access daemons (SSH, VNC `5900`, RDP `3389`, Telnet `23`, TeamViewer/AnyDesk/RustDesk, reverse tunnels, or unknown proxy ports like `1080`/`3128`/`8888`).
   - Legacy or insecure protocols active on the LAN (Telnet, FTP `21`, SMBv1, unauthenticated Redis `6379` / MongoDB `27017` / Docker API `2375`).
2. **Suspicious Outbound Traffic & DNS Anomalies:**
   - Persistent established outbound connections (`ss -tunap` / `lsof -i`) to unfamiliar foreign IPs or non-standard ports (potential C2/beaconing, reverse shells, or unauthorized tunnels).
   - Pi-hole DNS anomalies: sudden spikes in query volume from one host, high NXDOMAIN rates (DGA malware), queries to known crypto-mining pools, or devices bypassing Pi-hole via hardcoded DNS (`8.8.8.8`/`1.1.1.1`) or DoH.
3. **Network-Wide Hygiene & Risk Checks:**
   - **Rogue DHCP / DNS Servers:** Ensure only the designated router (or Pi-hole) serves DHCP and no unauthorized DNS server is advertising on the LAN.
   - **Wi-Fi & Segmentation:** Flag WEP, WPA/TKIP, or open networks (require WPA3 or WPA2-AES). Flag flat networks where untrusted IoT/guest devices can reach admin ports on routers, NAS, or Pi-hole.
   - **Unrecognized Devices & Outdated Firmware:** Cross-reference active hosts against `device_inventory.yaml` and recommend running `network-audit-and-firmware` if unknown MACs or unpatched router/server firmware are suspected.

### Step 5: Safe Remediation Plan (Human-in-the-Loop)

- **Never** kill processes, edit Docker Compose files, modify firewall/iptables rules, reboot routers, or block devices autonomously.
- Present a prioritized, step-by-step **Change Plan** (clearly stating impact, backup requirement, and maintenance window for any disruptive step) and wait for explicit user approval.

## Output Format

Produce **both** a concise Markdown summary in chat **and** an interactive, self-contained HTML report:

### 1. Interactive HTML Report (Required Artifact)
- Build a single, **offline-first, self-contained HTML file** (embedded CSS + vanilla JS only—**no external CDNs, fonts, or network calls**) based on [report_template.html](./resources/report_template.html).
- Save it inside the gitignored `reports/` directory at the workspace root using the naming convention:
  `reports/security-check-YYYY-MM-DD-HHMM.html`
- The HTML report must organize and categorize all findings for clear UX, including:
  - **Executive KPI Summary Cards** (Overall Posture badge, WAN Exposure Verdict, Open Ports count, Critical/Warning/Suspicious counts).
  - **Interactive Filter Bar & Live Search** (filter by `Critical`, `Warning`, `Info`, `WAN Only`, `LAN Only`, or search by port/host/service/risk) plus Dark/Light mode toggle and Print/PDF layout.
  - **Categorized Findings Cards** (`[CRITICAL]` & `[WARNING]` first, each showing *What was found*, *Why it matters*, and *Recommended next step*).
  - **Open Ports & Risk Matrix Table** with color-coded Exposure (`WAN`, `LAN`, `Local`) and Severity badges.
  - **Suspicious Services & Network Anomalies Panel** (or an explicit all-clear banner noting any unscanned blind spots).
  - **Categorized Hardening Checklists** split into *Router & WAN Perimeter*, *Docker & Pi-hole Security*, and *Linux / Host Baseline*.
  - **Human-in-the-Loop Remediation Change Plan** listing ordered steps, backup checks, and maintenance windows.
- Provide a clickable `file://` link to the generated HTML report in your reply so the user can open it directly in their browser.

### 2. Concise Chat Summary (Markdown)
Alongside the HTML report link, present a brief structured summary in chat containing:
1. **Executive Security Summary** — Overall posture, WAN exposure verdict, open port count, and suspicious service count.
2. **Action Required (`[CRITICAL]` & `[WARNING]` First)** — Each with **What was found**, **Why it matters**, and **Recommended next step**.
3. **Open Ports & Risk Table** — `Host / Container | Port / Proto | Bind | Service & Use | Exposure | Potential Risk | Severity`
4. **Link to Full Interactive HTML Report** — `reports/security-check-YYYY-MM-DD-HHMM.html`

## Validation Checklist

Before finalizing the report, verify:
- WAN exposure was clearly distinguished from LAN-only and localhost-only bindings.
- Every listed open port includes its **purpose/use**, **potential risk**, and **severity**.
- Every `[CRITICAL]` and `[WARNING]` finding includes **What was found**, **Why it matters**, and **Recommended next step**.
- The interactive HTML report was generated in gitignored `reports/` with **zero external CDN/network dependencies** and clean, properly escaped HTML.
- No state-changing actions (firewall edits, port blocks, container stops, router reboots) were executed without explicit user confirmation.
- No sensitive data (usernames, passwords, Wi-Fi PSKs, API tokens, private keys, or raw unredacted router backups) was written into the HTML report, repository files, or chat output.
