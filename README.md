# Home Network Administrator Agent

A security-first, read-only-by-default AI agent setup for auditing, inventorying, and hardening a home network. It enforces strict human-in-the-loop guardrails so no destructive or state-changing network actions happen without your explicit approval.

## Repository Structure

```text
.
├── AGENTS.md                                                    # Core agent role, security policies, and boundaries
├── README.md                                                    # Usage guide across AI tools and models
├── .gitignore                                                   # Blocks secrets, keys, real inventories, scans, and backups
└── .agents/
    └── skills/
        ├── network-audit-and-firmware/
        │   ├── SKILL.md                                         # 4-step network audit & firmware check workflow
        │   └── examples/
        │       └── device_inventory.example.yaml                # Schema template for your local device inventory
        ├── network-map/
        │   └── SKILL.md                                         # Local-only network topology map & Mermaid context generator (gitignored)
        └── network-security-check/
            ├── SKILL.md                                         # Open ports, WAN/LAN exposure, Docker/Pi-hole & suspicious service audit
            ├── references/
            │   └── port_risk_reference.md                       # Common ports, risk levels, and compromise indicators
            └── resources/
                └── report_template.html                         # Offline-first interactive HTML report template (outputs saved to gitignored reports/)
```

## Quick Start

1. **Clone the repository:**
   ```bash
   git clone https://github.com/fabiel-casas/network-agent.git
   cd network-agent
   ```
2. **Create your local device inventory (gitignored by default):**
   ```bash
   cp .agents/skills/network-audit-and-firmware/examples/device_inventory.example.yaml device_inventory.yaml
   ```
   Edit `device_inventory.yaml` with your real devices, MAC addresses, expected IPs, segments, criticality flags, and firmware versions. **Never put usernames, passwords, Wi-Fi PSKs, or keys in this file.**
3. **Open the repository in your preferred AI coding/agent tool** (see below) and run a read-only audit.

---

## Using This Agent Across Different AI Tools & Models

This repository follows the open **`AGENTS.md`** + **`.agents/skills/*/SKILL.md`** convention, making it portable across CLI agents, IDE assistants, and web/local chat interfaces.

### 1. Antigravity, OpenAI Codex, Cursor, Windsurf, Gemini CLI, OpenCode
These tools natively discover `AGENTS.md` at the workspace root (and most automatically discover `.agents/skills/*/SKILL.md`).
- **Setup:** Open this repository folder in the tool—no extra configuration needed.
- **Usage:** Ask naturally:
  - *"Run a network audit and reconcile active hosts against `device_inventory.yaml`."*
  - *"Check firmware updates and CVEs for all devices with firmware tracking enabled."*
  - *"Review my router settings for UPnP, WPS, or exposed ports."*
- **Tip (Gemini CLI):** If your version checks `GEMINI.md`, create a symlink: `ln -s AGENTS.md GEMINI.md`.

### 2. Claude Code & Claude (Anthropic)
- **Claude Code (CLI / IDE):**
  Claude Code looks for `CLAUDE.md` at the repo root and skills in `.claude/skills/`. To reuse this repo without duplicating files, add a lightweight `CLAUDE.md` or symlink locally:
  ```bash
  # Option A: Symlink AGENTS.md -> CLAUDE.md
  ln -s AGENTS.md CLAUDE.md

  # Option B: Symlink the skill for Claude Code discovery
  mkdir -p .claude
  ln -s ../.agents/skills .claude/skills
  ```
  *(Alternatively, create a `CLAUDE.md` containing `@AGENTS.md` so Claude Code imports it automatically.)*
- **Claude.ai / Claude Desktop (Projects):**
  1. Create a new **Project**.
  2. Paste the contents of `AGENTS.md` into **Project Instructions**.
  3. Upload `.agents/skills/network-audit-and-firmware/SKILL.md` to **Project Knowledge**.
  4. Paste your local scan output (`arp -a`, `nmap -sn`, or router client list) into a chat to run the audit.

### 3. GitHub Copilot (VS Code, JetBrains, GitHub.com)
- **Automatic Discovery:** GitHub Copilot supports `AGENTS.md` in VS Code and the Copilot coding agent.
- **For older Copilot setups (`.github/copilot-instructions.md`):**
  If your IDE version only reads `.github/copilot-instructions.md`, copy or symlink `AGENTS.md`:
  ```bash
  mkdir -p .github
  ln -s ../AGENTS.md .github/copilot-instructions.md
  ```
- **Invoking the Audit Skill in Copilot Chat:**
  Reference the skill file directly in chat:
  > `Using #file:.agents/skills/network-audit-and-firmware/SKILL.md, reconcile this ARP scan against #file:device_inventory.yaml.`

### 4. ChatGPT (Custom GPTs) & Gemini Web (Gems)
- **System / Custom Instructions:** Copy the contents of `AGENTS.md` into your **Custom GPT Instructions** or **Gemini Gem Instructions**.
- **Knowledge / Attached Files:** Upload `.agents/skills/network-audit-and-firmware/SKILL.md` as a reference document.
- **Usage:** Start a chat and provide your local network scan output along with the relevant portion of your device list.

### 5. Local / Self-Hosted Models (Ollama, LM Studio, Open WebUI)
Ideal if you prefer keeping your internal LAN topology completely offline:
1. Create a custom Modelfile / preset with `AGENTS.md` as the **System Prompt**.
2. Paste or attach `.agents/skills/network-audit-and-firmware/SKILL.md` when running an inventory audit or security review.
3. Note: Firmware and CVE lookups require web access, so for offline local models you can paste vendor release notes or use a web-enabled tool for Step 3 only.

---

## Example Prompts

- **Full Network Audit:**
  > *"Run the `network-audit-and-firmware` workflow using `arp -a` output and reconcile against `device_inventory.yaml`."*
- **Unknown Device Check:**
  > *"I see MAC `de:ad:be:ef:00:11` at `192.168.1.47`. Check if it's a randomized MAC or known vendor and draft an inventory entry—do not edit the file yet."*
- **Firmware & CVE Audit:**
  > *"Check the latest stable firmware and any active CVEs for every device in `device_inventory.yaml` with `firmware_tracking: enabled`."*
- **Open Ports, Docker/Pi-hole & Suspicious Services Check:**
  > *"Run the `network-security-check` skill on these `ss -tulpn` and `docker ps` outputs from my server, list every open port with its use and potential risk, and generate an interactive HTML report."*
- **Network Topology Map (Local Context):**
  > *"Run the `network-map` skill to build my local gitignored `network_map.md` topology diagram and visual map."*
- **Security Hardening Review:**
  > *"Review this router configuration summary against our security policies and list `[CRITICAL]` and `[WARNING]` findings."*

---

## Security & Git Hygiene

- **Zero Secrets Policy:** Never store usernames, passwords, Wi-Fi PSKs, API keys, SSH/VPN private keys, or router config backups in this repository. Use an external password manager or local secret store outside Git.
- **Local-Only Private Artifacts:** `device_inventory.yaml`, local topology maps (`network_map.*`, `maps/`), generated HTML/scan reports (`reports/`, `scans/`, `*.nmap`, `*.pcap*`), `.env*`, keys, and router backups are gitignored in `.gitignore` so real LAN details are never pushed to GitHub.
- **Human-in-the-Loop:** The agent operates read-only by default and will ask for explicit approval (plus a verified config backup and off-hours maintenance window) before any disruptive or state-changing action.
- **Cloud LLM Privacy Tip:** When using hosted models (Claude, ChatGPT, Copilot, Gemini), avoid pasting credentials, private keys, or raw router backups into chat sessions.
