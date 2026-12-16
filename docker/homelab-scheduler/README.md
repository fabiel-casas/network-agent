# Homelab Scheduler (`homelab-scheduler` + LAN-Only `report-viewer`)

A reusable, unprivileged Docker stack for running recurring scheduled tasks on your home server (`restart: unless-stopped`, zero `docker.sock`, zero open WAN ports).

Its primary job runs **every Saturday at 08:00 AM**:
1. Performs read-only LAN discovery, inventory reconciliation, Pi-hole 7-day DNS correlation, UPnP `rootDesc.xml` verification, IPv6 leak checks, and LAN port probing.
2. Loads the mounted workspace skills (`.agents/skills/`) and sends compact verified JSON facts to your local `llama.cpp` server (`http://127.0.0.1:8080`).
3. Saves separate offline interactive HTML reports (`network-audit-*.html` and `security-check-*.html`) plus an archive `index.html` to `data/reports/`.
4. Sends **only a short personal Telegram reminder + LAN-only links** (works ONLY when connected to your home Wi-Fi — zero private MACs, hostnames, or device names ever leave your LAN).

---

## Setting Up Your Telegram Bot (Free, Outbound HTTPS Only)

1. Open Telegram and message **`@BotFather`** → send `/newbot` → choose a name & username → copy the **Bot Token**.
2. Open a chat with your new bot and send `hi`.
3. Run this command on your server or laptop (replace `<TOKEN>`) to find your numeric **Chat ID**:
   ```bash
   curl -s "https://api.telegram.org/bot<TOKEN>/getUpdates" | python3 -m json.tool
   ```
   Copy the `"chat": {"id": 123456789}` value.
4. On your server, edit `~/homelab-scheduler/config/notify.env` (`chmod 600`) and paste `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.
5. Test live delivery:
   ```bash
   docker exec homelab-scheduler /app/jobs/network-weekly/run.sh
   ```

---

## Useful CLI Commands (Headless Debian)

```bash
# View container status
cd ~/homelab-scheduler && docker compose ps

# View scheduler logs
docker logs -f homelab-scheduler

# Trigger an on-demand dry-run (generates reports, previews Telegram message without sending)
docker exec homelab-scheduler /app/jobs/network-weekly/run.sh --dry-run

# Validate crontab syntax
docker exec homelab-scheduler supercronic -test /app/config/crontab
```

---

## Auto-Syncing From Git `main` (Read-Only HTTPS)

To keep `AGENTS.md`, `.agents/skills/`, `jobs/`, and `viewer/` automatically up to date from your public GitHub repository with zero SSH keys on the server:

1. Clone the repository over read-only HTTPS on your home server:
   ```bash
   git clone https://github.com/<OWNER>/<REPO>.git ~/network-agent
   ```
2. Add a host cron entry (`crontab -e`) to fast-forward `main` 5 minutes before Saturday's run:
   ```cron
   55 7 * * 6 git -C $HOME/network-agent pull --ff-only origin main >> $HOME/homelab-scheduler/data/git-sync.log 2>&1
   ```
3. Whenever you update your strictly local, gitignored files (`device_inventory.yaml` or `network_map.md`) on your laptop, copy them over LAN:
   ```bash
   scp device_inventory.yaml network_map.md <USER>@<SERVER_LAN_IP>:~/homelab-scheduler/config/
   ```

---

## 1-File-Per-Device Inventory & One-Click Web Actions

Your home server stores the authoritative device inventory under `config/inventory/` with **one YAML file per device** (zero write conflicts, zero container restarts needed when adding devices):

```text
config/inventory/
├── network.yaml         # Subnet, gateway, local DNS
├── devices/*.yaml       # 1 file per registered device
└── ignored/*.yaml       # 1 file per ignored MAC
```

To enable the **`+ Add to Inventory`**, **`Ignore`**, and **`Un-ignore`** buttons in the LAN portal:
1. Copy `config/viewer_auth.example.env` to `config/viewer_auth.env` (`chmod 600`) and set a local `VIEWER_ACTION_PIN=...`.
2. Restart `report-viewer` once if creating the file for the first time (`docker compose restart report-viewer`).
3. Click **`+ Add to Inventory`** or **`Ignore`** on any unregistered device card while on home Wi-Fi — `homelab-scheduler` automatically picks up the new file on the next scan.

---

## Adding Future Recurring Tasks

1. Copy `jobs/_template/` to `jobs/<your-task>/` and add your script in `run.sh` (`chmod +x`).
2. Add a schedule line to `config/crontab` (standard 5-field cron format).
3. Restart the scheduler (no image rebuild required):
   ```bash
   docker compose restart homelab-scheduler
   ```
