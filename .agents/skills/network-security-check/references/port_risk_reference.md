# Open Port, Service & Risk Reference Guide

Use this reference during `network-security-check` audits to explain what common ports do, evaluate LAN vs. WAN risk, and spot suspicious services.

## Common Ports & Risk Matrix

| Port / Proto | Typical Service / Use | Risk if LAN-Only | Risk if WAN-Exposed | Notes & Hardening |
| :--- | :--- | :--- | :--- | :--- |
| `21/tcp` | FTP (file transfer) | `[WARNING]` Cleartext credentials | `[CRITICAL]` Credential theft / brute force | Replace with SFTP/SSH. Disable if unused. |
| `22/tcp` | SSH (remote shell) | `[INFO]` Safe with key-only auth; `[WARNING]` if password auth | `[CRITICAL]` Constant brute-force target | Use SSH keys only, disable root login; never expose to WAN (use WireGuard/Tailscale). |
| `23/tcp` | Telnet (legacy remote shell) | `[CRITICAL]` Unencrypted credentials & commands | `[CRITICAL]` Immediate compromise risk | Disable permanently everywhere. |
| `53/tcp,udp` | DNS (Pi-hole, router resolver) | `[INFO]` Expected on designated local DNS server (e.g., Pi-hole) | `[CRITICAL]` **Open DNS Resolver** (abused for DDoS amplification & cache poisoning) | **Never** forward port `53` on the router. Restrict Pi-hole to local origins. |
| `67-68/udp` | DHCP (IP assignment) | `[INFO]` Expected only on router or Pi-hole | `[CRITICAL]` Misconfigured perimeter | Flag `[WARNING]` if more than one DHCP server exists on the same subnet (rogue DHCP). |
| `80/tcp` | HTTP (web UI, Pi-hole admin) | `[WARNING]` Unencrypted local admin login | `[CRITICAL]` Exposed unauthenticated/cleartext web admin | Prefer HTTPS (`443`), bind to trusted LAN only, never forward to WAN. |
| `137-139, 445/tcp,udp` | NetBIOS / SMB (file sharing) | `[INFO]` Expected on NAS (SMBv2/v3 only); `[WARNING]` if SMBv1 or open to IoT | `[CRITICAL]` Ransomware / worm vector (EternalBlue-class) | Never expose to WAN. Disable SMBv1; isolate from IoT/Guest VLANs. |
| `443/tcp` | HTTPS (encrypted web UI / Pi-hole) | `[INFO]` Expected on router/Pi-hole/NAS | `[CRITICAL]` Unintended WAN admin exposure | Keep LAN-only unless behind VPN (WireGuard/Tailscale). |
| `1900/udp` | SSDP / UPnP discovery | `[WARNING]` Allows LAN devices to open router ports if UPnP IGD is enabled | `[CRITICAL]` DDoS amplification & unauthorized port mapping | Disable UPnP on router immediately. |
| `2375/tcp` | Docker Daemon API (unencrypted) | `[CRITICAL]` **Root-equivalent host compromise** by any LAN device | `[CRITICAL]` Instant full host takeover | Never expose TCP `2375`; use local Unix socket only. |
| `2376/tcp` | Docker Daemon API (TLS) | `[WARNING]` High-privilege surface | `[CRITICAL]` Remote host control | Keep disabled unless mutual TLS is strictly needed. |
| `3389/tcp` | RDP (Remote Desktop) | `[WARNING]` Lateral movement target if weak password | `[CRITICAL]` Prime ransomware entry point | Never expose to WAN; require VPN + strong auth. |
| `5351/udp` | NAT-PMP / PCP | `[WARNING]` Lets LAN clients request WAN port mappings | `[CRITICAL]` Unauthorized WAN pinholes | Disable on router alongside UPnP. |
| `5353/udp` | mDNS / Bonjour (local discovery) | `[INFO]` Normal LAN device discovery (Apple, Steam, printers) | `[WARNING]` Leaks hostnames/services | Keep strictly LAN-local (multicast). |
| `5900/tcp` | VNC (remote screen sharing) | `[WARNING]` Often weak/unencrypted auth | `[CRITICAL]` Direct desktop takeover | Disable if unused; tunnel over SSH or VPN. |
| `631/tcp,udp` | CUPS (Linux/Debian printing daemon) | `[WARNING]` Unnecessary attack surface on a headless server (recent CUPS CVEs) | `[CRITICAL]` Remote code execution vector | Disable `cups`/`cups-browsed` on headless Debian servers if not printing. |
| `6379/tcp`, `27017/tcp` | Redis / MongoDB | `[WARNING]` Often unauthenticated by default | `[CRITICAL]` Instant data theft / ransomware | Bind strictly to `127.0.0.1` or private Docker bridge network. |
| `8080/tcp`, `8443/tcp`, `9000/tcp` | Alternate Web UIs / Portainer / proxies | `[INFO]`–`[WARNING]` Check authentication & necessity | `[CRITICAL]` Frequently scanned by bots | Verify owning app, require strong auth, keep LAN-only. |
| `27036/udp,tcp` | Steam Remote Play / In-Home Streaming | `[INFO]` Normal on Steam Deck on trusted LAN | `[WARNING]` Unnecessary WAN exposure | Keep LAN-only; isolate from guest/IoT networks. |
| `51820/udp` | WireGuard VPN | `[INFO]` Standard VPN port | `[INFO]`–`[WARNING]` Only acceptable if explicitly configured & approved | Verify strong keys and confirm user intentionally configured it. |

## Suspicious Service & Compromise Indicators

Flag as `[CRITICAL]` or `[WARNING]` for immediate investigation if observed:

- **Unknown Listeners on High/Unusual Ports:** e.g., `4444`, `5555`, `6667` (IRC), `1337`, `31337`, or random high ports owned by unrecognized processes or missing process metadata.
- **Suspicious Binary Paths:** Listening or outbound processes running out of `/tmp/`, `/var/tmp/`, `/dev/shm/`, or hidden user directories (e.g., `~/.cache/.something`).
- **Unexpected Proxies / Tunnels:** Listening SOCKS/HTTP proxies (`1080`, `3128`, `8888`, `9050`) or unauthorized reverse tunnels (`ngrok`, `frpc`, `cloudflared`, `ssh -R`, `socat`, `nc`/`ncat`) not documented in `device_inventory.yaml`.
- **Docker Red Flags:**
  - Containers with `0.0.0.0:<port>` bindings exposing internal databases or admin panels to the LAN unnecessarily.
  - Unexpected containers (`docker ps -a`) or images pulled from unknown registries.
  - Containers running `--privileged` or mounting `/` or `/var/run/docker.sock` without a documented reason.
- **DNS / Pi-hole Red Flags:**
  - Sudden burst of queries to random-looking domains (DGA) or known crypto-mining pools (`*.minexmr.*`, `*.pool.*`).
  - Devices bypassing Pi-hole via external `53/udp` or DoH to evade filtering/logging.
  - Pi-hole showing DNS queries arriving from **public external IPs** (proof of an exposed port `53` / open resolver!).
