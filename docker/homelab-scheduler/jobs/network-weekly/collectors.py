#!/usr/bin/env python3
"""
Read-only network, Pi-hole, router perimeter, and host collectors for
homelab-scheduler (runs unprivileged inside Docker with zero docker.sock mount).
Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import platform
import re
import socket
import sqlite3
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


COMMON_LAN_PORTS: list[int] = [
    21, 22, 23, 53, 80, 139, 443, 445, 548, 1080, 2375, 3128,
    3389, 5000, 5900, 6379, 7000, 8000, 8008, 8009, 8080, 8085,
    8090, 8443, 9000, 27017, 49152, 62078,
]

PORT_CATALOG: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "Cleartext file transfer protocol", "WARNING"),
    22: ("SSH", "Secure Shell remote administration", "INFO"),
    23: ("Telnet", "Unencrypted legacy remote shell", "CRITICAL"),
    53: ("DNS", "Domain Name System resolver", "INFO"),
    80: ("HTTP", "Unencrypted web interface", "WARNING"),
    139: ("NetBIOS", "Legacy SMB / NetBIOS file sharing", "WARNING"),
    443: ("HTTPS", "Encrypted web interface", "INFO"),
    445: ("SMB", "Windows / Samba file sharing", "WARNING"),
    548: ("AFP", "Apple Filing Protocol", "WARNING"),
    1080: ("SOCKS", "SOCKS proxy server (verify legitimacy)", "WARNING"),
    2375: ("Docker API", "Unauthenticated Docker daemon socket (critical!)", "CRITICAL"),
    3128: ("HTTP Proxy", "HTTP proxy server (verify legitimacy)", "WARNING"),
    3389: ("RDP", "Remote Desktop Protocol", "WARNING"),
    5000: ("AirPlay / HTTP", "macOS AirPlay Receiver or local web app", "INFO"),
    5900: ("VNC", "Remote desktop / screen sharing", "WARNING"),
    6379: ("Redis", "In-memory database (often unauthenticated)", "CRITICAL"),
    7000: ("AirPlay", "Apple AirPlay / AirTunes receiver", "INFO"),
    8000: ("HTTP App", "Local web application / backend", "INFO"),
    8008: ("Google Cast", "Chromecast / Smart TV Cast control", "INFO"),
    8009: ("Google Cast TLS", "Chromecast / Smart TV Cast TLS", "INFO"),
    8080: ("HTTP Alt", "Alternate HTTP web / smart TV / local service", "INFO"),
    8085: ("Local HTTP", "Local HTTP helper / certificate redirect", "INFO"),
    8090: ("Report Viewer", "LAN-only read-only weekly report viewer", "INFO"),
    8443: ("HTTPS Admin", "Alternate HTTPS admin / proxy interface", "INFO"),
    9000: ("Smart TV / App", "Smart TV media control or local web app", "INFO"),
    27017: ("MongoDB", "MongoDB database listener", "CRITICAL"),
    49152: ("UPnP / Media", "UPnP / DLNA / media discovery endpoint", "INFO"),
    62078: ("iOS lockdownd", "Apple iPhone / iPad Wi-Fi sync daemon", "INFO"),
}

DNS_PRODUCT_PATTERNS: list[tuple[str, str, str]] = [
    ("ecouser.net", "Ecovacs Deebot Robot Vacuum", "iot"),
    ("roborock", "Roborock Robot Vacuum", "iot"),
    ("playstation.net", "Sony PlayStation", "iot"),
    ("nintendo.net", "Nintendo Switch / Console", "iot"),
    ("xboxlive.com", "Microsoft Xbox Console", "iot"),
    ("samsungcloudsolution", "Samsung Smart TV", "iot"),
    ("samsungqbe.com", "Samsung Smart TV / Soundbar", "iot"),
    ("tizen", "Samsung Smart TV", "iot"),
    ("lgsmartad", "LG Smart TV", "iot"),
    ("roku.com", "Roku Streaming Device", "iot"),
    ("firetv", "Amazon Fire TV", "iot"),
    ("meethue.com", "Philips Hue Bridge", "iot"),
    ("tuyaeu.com", "Tuya Smart Home Device", "iot"),
    ("tuyaus.com", "Tuya Smart Home Device", "iot"),
    ("icloud.com", "Apple Device (iPhone / iPad / Mac)", "trusted"),
    ("aaplimg.com", "Apple Device", "trusted"),
    ("samsungapps.com", "Samsung Phone / Tablet", "trusted"),
]

OUI_VENDORS: dict[str, str] = {
    "7c:10:c9": "ASUS",
    "00:e0:4c": "Realtek (USB Ethernet)",
    "e0:03:6b": "Samsung Electronics",
    "1c:86:9a": "Samsung Electronics",
    "20:57:9e": "Hunan FN-Link (IoT Wi-Fi module)",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "00:17:88": "Philips Hue",
    "3c:22:fb": "Apple",
    "a4:83:e7": "Apple",
    "f0:18:98": "Apple",
    "28:cf:e9": "Apple",
    "c8:2a:14": "Apple",
    "fc:db:b3": "Apple",
    "b0:be:76": "TP-Link",
    "50:c7:bf": "TP-Link",
    "18:e8:29": "Ubiquiti",
    "74:83:c2": "Ubiquiti",
    "04:d9:f5": "ASUS",
    "2c:fd:a1": "ASUS",
    "bc:ee:7b": "ASUS",
    "f8:32:e4": "ASUS",
    "10:c3:7b": "ASUS",
    "cc:2d:e0": "Sony Interactive",
    "78:c8:81": "Sony Interactive",
    "bc:60:a7": "Sony Interactive",
    "44:07:0b": "Google",
    "54:60:09": "Google",
    "f4:f5:d8": "Google",
}


def run_cmd(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except Exception as exc:
        return 1, "", str(exc)


def normalize_mac(mac: str) -> str:
    if not mac:
        return ""
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return ""
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return ""


def is_randomized_mac(mac: str) -> bool:
    norm = normalize_mac(mac)
    return len(norm) >= 2 and norm[1] in {"2", "6", "a", "e"}


def lookup_oui_vendor(mac: str) -> str:
    norm = normalize_mac(mac)
    if not norm:
        return "Unknown"
    if is_randomized_mac(norm):
        return "Randomized / Private MAC"
    return OUI_VENDORS.get(norm[:8], "Unknown OUI")


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "none", "~"}:
        return None
    if re.fullmatch(r"-?\d+", val):
        try:
            return int(val)
        except ValueError:
            pass
    return val


def _parse_flat_yaml_file(path: Path) -> dict[str, Any]:
    """Parse a flat single-record YAML file (1 file per device or ignored MAC)."""
    rec: dict[str, Any] = {}
    if not path.is_file():
        return rec
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        k, v = stripped.split(":", 1)
        rec[k.strip()] = _parse_scalar(v)
    if rec.get("mac"):
        rec["mac"] = normalize_mac(str(rec["mac"]))
    return rec


def parse_inventory_yaml(path: Path) -> dict[str, Any]:
    """
    Dependency-free inventory loader supporting BOTH:
      1. Directory mode (source of truth on server):
         - <dir>/network.yaml
         - <dir>/devices/*.yaml   (1 file per registered device)
         - <dir>/ignored/*.yaml   (1 file per ignored MAC)
      2. Legacy single-file mode:
         - device_inventory.yaml
    """
    result: dict[str, Any] = {"network": {}, "devices": [], "ignored": []}
    if not path.exists():
        return result

    if path.is_dir():
        net_file = path / "network.yaml"
        if net_file.is_file():
            in_segments = False
            for raw_line in net_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped == "network:":
                    continue
                if stripped.startswith("segments:"):
                    result["network"]["segments"] = []
                    in_segments = True
                    continue
                if in_segments and stripped.startswith("- "):
                    result["network"].setdefault("segments", []).append(_parse_scalar(stripped[2:]))
                    continue
                if ":" in stripped:
                    in_segments = False
                    k, v = stripped.split(":", 1)
                    result["network"][k.strip()] = _parse_scalar(v)

        devices_dir = path / "devices"
        if devices_dir.is_dir():
            for df in sorted(devices_dir.glob("*.yaml")):
                rec = _parse_flat_yaml_file(df)
                if rec:
                    rec.setdefault("name", df.stem)
                    result["devices"].append(rec)

        ignored_dir = path / "ignored"
        if ignored_dir.is_dir():
            for igf in sorted(ignored_dir.glob("*.yaml")):
                rec = _parse_flat_yaml_file(igf)
                if rec and rec.get("mac"):
                    result["ignored"].append(rec)
        return result

    section: str | None = None
    in_segments = False
    current_device: dict[str, Any] | None = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0 and stripped.endswith(":"):
            section = stripped[:-1].strip()
            in_segments = False
            current_device = None
            continue

        if section == "network":
            if indent == 2 and stripped.startswith("segments:"):
                result["network"]["segments"] = []
                in_segments = True
                continue
            if in_segments and stripped.startswith("- "):
                result["network"].setdefault("segments", []).append(_parse_scalar(stripped[2:]))
                continue
            if indent == 2 and ":" in stripped:
                in_segments = False
                k, v = stripped.split(":", 1)
                result["network"][k.strip()] = _parse_scalar(v)

        elif section == "devices":
            if stripped.startswith("- "):
                if current_device is not None:
                    result["devices"].append(current_device)
                current_device = {}
                rest = stripped[2:].strip()
                if ":" in rest:
                    k, v = rest.split(":", 1)
                    current_device[k.strip()] = _parse_scalar(v)
            elif current_device is not None and ":" in stripped:
                k, v = stripped.split(":", 1)
                current_device[k.strip()] = _parse_scalar(v)

    if current_device is not None:
        result["devices"].append(current_device)

    for dev in result["devices"]:
        if dev.get("mac"):
            dev["mac"] = normalize_mac(str(dev["mac"]))

    return result


def get_local_host_network(gateway_hint: str = "1.1.1.1") -> dict[str, Any]:
    """Detect local host IP, MAC, interface, and global IPv6 addresses."""
    info: dict[str, Any] = {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "in_container": Path("/.dockerenv").exists(),
        "local_ip": "",
        "local_mac": "",
        "global_ipv6": [],
        "link_local_ipv6": [],
    }
    for target in (gateway_hint, "1.1.1.1"):
        if not target:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 80))
                info["local_ip"] = s.getsockname()[0]
                break
        except Exception:
            continue

    if platform.system() == "Linux":
        rc, out, _ = run_cmd(["ip", "-j", "addr"])
        if rc == 0 and out:
            try:
                for iface in json.loads(out):
                    ifname = iface.get("ifname", "")
                    if ifname == "lo" or ifname.startswith(("docker", "br-", "veth")):
                        continue
                    mac = normalize_mac(iface.get("address", ""))
                    for addr in iface.get("addr_info", []):
                        fam = addr.get("family")
                        local = addr.get("local", "")
                        if fam == "inet" and local == info["local_ip"] and mac:
                            info["local_mac"] = mac
                        elif fam == "inet6" and local:
                            if local.startswith("fe80"):
                                info["link_local_ipv6"].append(f"{local} ({ifname})")
                            elif local != "::1" and not local.startswith(("fc", "fd")):
                                info["global_ipv6"].append(f"{local} ({ifname})")
            except json.JSONDecodeError:
                pass
    else:
        rc, out, _ = run_cmd(["ifconfig"])
        if rc == 0:
            for line in out.splitlines():
                m6 = re.search(r"inet6\s+([0-9a-f:]+)", line)
                if m6:
                    addr = m6.group(1)
                    if addr.startswith("fe80"):
                        info["link_local_ipv6"].append(addr)
                    elif addr != "::1" and not addr.startswith(("fc", "fd")):
                        info["global_ipv6"].append(addr)
            if info["local_ip"]:
                for blk in re.split(r"\n(?=\S+: flags=)", out):
                    if f"inet {info['local_ip']} " in blk:
                        mm = re.search(r"ether\s+([0-9a-f:]{17})", blk)
                        if mm:
                            info["local_mac"] = normalize_mac(mm.group(1))
    return info


def _ping_one(ip: str) -> bool:
    flag = "-W" if platform.system() == "Linux" else "-t"
    rc, _, _ = run_cmd(["ping", "-c", "1", flag, "1", ip], timeout=3)
    return rc == 0


def discover_lan_hosts(subnet_cidr: str, local_info: dict[str, Any]) -> list[dict[str, Any]]:
    """Ping-sweep RFC1918 subnet concurrently and read kernel ARP/neighbor table."""
    net = ipaddress.ip_network(subnet_cidr, strict=False)
    if not net.is_private:
        raise ValueError(f"Refusing to scan non-RFC1918 subnet: {subnet_cidr}")

    hosts = [str(ip) for ip in net.hosts()][:254]
    alive_ips: set[str] = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
        futs = {pool.submit(_ping_one, ip): ip for ip in hosts}
        for fut in concurrent.futures.as_completed(futs):
            if fut.result():
                alive_ips.add(futs[fut])

    discovered: dict[str, dict[str, Any]] = {}
    if platform.system() == "Linux":
        rc, out, _ = run_cmd(["ip", "-4", "neigh", "show"])
        if rc == 0:
            for line in out.splitlines():
                parts = line.split()
                if not parts or "FAILED" in parts or "INCOMPLETE" in parts:
                    continue
                ip = parts[0]
                mac = ""
                if "lladdr" in parts:
                    idx = parts.index("lladdr")
                    if idx + 1 < len(parts):
                        mac = normalize_mac(parts[idx + 1])
                if mac or ip in alive_ips:
                    discovered[ip] = {
                        "ip": ip,
                        "mac": mac,
                        "neighbor_state": parts[-1],
                        "ping_alive": ip in alive_ips,
                    }
    else:
        rc, out, _ = run_cmd(["arp", "-a"])
        if rc == 0:
            for line in out.splitlines():
                m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]+)", line, re.I)
                if not m:
                    continue
                ip, mac = m.group(1), normalize_mac(m.group(2))
                try:
                    if ipaddress.ip_address(ip) not in net:
                        continue
                except ValueError:
                    continue
                if mac and mac != "ff:ff:ff:ff:ff:ff":
                    discovered[ip] = {
                        "ip": ip,
                        "mac": mac,
                        "neighbor_state": "REACHABLE" if ip in alive_ips else "STALE",
                        "ping_alive": ip in alive_ips,
                    }

    local_ip = local_info.get("local_ip", "")
    if local_ip:
        try:
            if ipaddress.ip_address(local_ip) in net:
                entry = discovered.setdefault(
                    local_ip,
                    {
                        "ip": local_ip,
                        "mac": local_info.get("local_mac", ""),
                        "neighbor_state": "LOCAL",
                        "ping_alive": True,
                    },
                )
                if not entry.get("mac") and local_info.get("local_mac"):
                    entry["mac"] = local_info["local_mac"]
                entry["ping_alive"] = True
        except ValueError:
            pass

    for ip in alive_ips:
        discovered.setdefault(
            ip, {"ip": ip, "mac": "", "neighbor_state": "ALIVE", "ping_alive": True}
        )

    clean_hosts: list[dict[str, Any]] = []
    for ip, rec in sorted(discovered.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj not in net or ip_obj in {net.broadcast_address, net.network_address}:
                continue
        except ValueError:
            continue

        hostname = ""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass

        mac = rec.get("mac", "")
        rec["hostname"] = hostname
        rec["vendor"] = lookup_oui_vendor(mac)
        rec["randomized_mac"] = is_randomized_mac(mac)
        clean_hosts.append(rec)

    return clean_hosts


def collect_pihole_stats(pihole_db_path: Path, gateway_ip: str = "") -> dict[str, Any]:
    """Read-only Pi-hole v6 FTL SQLite inspection (last 7 days)."""
    data: dict[str, Any] = {
        "available": False,
        "db_path": str(pihole_db_path),
        "queries_7d": 0,
        "blocked_7d": 0,
        "block_pct_7d": 0.0,
        "gravity_domains": 0,
        "client_domains": {},
        "client_stats": {},
        "recent_clients": [],
        "anomalies": [],
    }

    gravity_db = pihole_db_path.parent / "gravity.db"
    if gravity_db.exists():
        try:
            conn = sqlite3.connect(f"file:{gravity_db}?mode=ro&immutable=1", uri=True, timeout=5)
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM gravity")
            row = cur.fetchone()
            if row:
                data["gravity_domains"] = int(row[0])
            conn.close()
        except Exception:
            pass

    if not pihole_db_path.exists():
        return data

    since_ts = int(time.time()) - 7 * 86400
    # Use read-only URI (fallback to immutable if parent dir is mounted :ro without WAL write access)
    conn = None
    for uri in (
        f"file:{pihole_db_path}?mode=ro",
        f"file:{pihole_db_path}?mode=ro&immutable=1",
    ):
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=10)
            conn.execute("SELECT 1 FROM queries LIMIT 1")
            break
        except Exception:
            if conn:
                conn.close()
                conn = None

    if conn is None:
        data["error"] = "Unable to open pihole-FTL.db read-only"
        return data

    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                COUNT(*),
                SUM(CASE WHEN status IN (1,4,5,6,7,8,9,10,11,15,16) THEN 1 ELSE 0 END)
            FROM queries
            WHERE timestamp >= ?
            """,
            (since_ts,),
        )
        row = cur.fetchone()
        if row and row[0]:
            total = int(row[0])
            blocked = int(row[1] or 0)
            data["queries_7d"] = total
            data["blocked_7d"] = blocked
            data["block_pct_7d"] = round((blocked / total) * 100.0, 1) if total else 0.0

        cur.execute(
            """
            SELECT
                client,
                COUNT(*) AS cnt,
                SUM(CASE WHEN status IN (1,4,5,6,7,8,9,10,11,15,16) THEN 1 ELSE 0 END) AS blk,
                SUM(CASE WHEN reply_type = 3 THEN 1 ELSE 0 END) AS nxd,
                MAX(timestamp) AS last_seen
            FROM queries
            WHERE timestamp >= ?
            GROUP BY client
            ORDER BY cnt DESC
            """,
            (since_ts,),
        )
        for client_ip, cnt, blk, nxd, last_seen in cur.fetchall():
            cnt, blk, nxd = int(cnt or 0), int(blk or 0), int(nxd or 0)
            nxd_pct = round((nxd / cnt) * 100.0, 1) if cnt else 0.0
            data["client_stats"][client_ip] = {
                "queries": cnt,
                "blocked": blk,
                "nxdomain": nxd,
                "nxdomain_pct": nxd_pct,
                "last_seen": datetime.fromtimestamp(last_seen, tz=timezone.utc).isoformat()
                if last_seen
                else "",
            }
            data["recent_clients"].append(client_ip)
            if cnt >= 500 and nxd_pct >= 35.0 and client_ip != gateway_ip:
                data["anomalies"].append(
                    {
                        "client": client_ip,
                        "type": "high_nxdomain",
                        "detail": f"{nxd}/{cnt} queries ({nxd_pct}%) returned NXDOMAIN in last 7d",
                    }
                )

        cur.execute(
            """
            SELECT client, domain, COUNT(*) AS cnt
            FROM queries
            WHERE timestamp >= ?
            GROUP BY client, domain
            ORDER BY client, cnt DESC
            """,
            (since_ts,),
        )
        per_client: dict[str, list[str]] = {}
        for client_ip, domain, _cnt in cur.fetchall():
            lst = per_client.setdefault(client_ip, [])
            if len(lst) < 15 and domain:
                lst.append(domain.lower())
        data["client_domains"] = per_client

        cur.execute(
            """
            SELECT client, domain, COUNT(*)
            FROM queries
            WHERE timestamp >= ?
              AND (domain LIKE '%coinhive%' OR domain LIKE '%minexmr%' OR domain LIKE '%xmrig%'
                   OR domain LIKE '%nanopool%' OR domain LIKE '%2miners%' OR domain LIKE '%nicehash%')
            GROUP BY client, domain
            """,
            (since_ts,),
        )
        for client_ip, domain, cnt in cur.fetchall():
            data["anomalies"].append(
                {
                    "client": client_ip,
                    "type": "crypto_mining_dns",
                    "detail": f"{cnt} queries to {domain}",
                }
            )

        data["available"] = True
    except Exception as exc:
        data["error"] = str(exc)
    finally:
        conn.close()

    return data


def infer_friendly_name(
    host: dict[str, Any],
    client_domains: list[str],
    open_ports: list[int],
) -> tuple[str, str]:
    joined_domains = " ".join(client_domains)
    for pattern, label, seg in DNS_PRODUCT_PATTERNS:
        if pattern in joined_domains:
            return label, seg

    hn = (host.get("hostname") or "").lower()
    if "iphone" in hn:
        return "Apple iPhone", "trusted"
    if "ipad" in hn:
        return "Apple iPad", "trusted"
    if "macbook" in hn or "imac" in hn:
        return "Apple Mac", "trusted"
    if "galaxy" in hn or "flip" in hn or "pixel" in hn:
        return f"Android Phone ({host.get('hostname')})", "trusted"
    if "samsung" in hn and (8008 in open_ports or 7000 in open_ports):
        return "Samsung Smart TV / Soundbar", "iot"
    if 62078 in open_ports:
        return "Apple iPhone / iPad", "trusted"
    if 8008 in open_ports or 8009 in open_ports:
        return "Smart TV / Cast Device", "iot"
    if 7000 in open_ports and "samsung" in (host.get("vendor") or "").lower():
        return "Samsung Smart TV", "iot"
    if host.get("hostname"):
        return host["hostname"], "unknown"
    if host.get("randomized_mac"):
        return "Unidentified Mobile / Laptop (Private MAC)", "unknown"
    vendor = host.get("vendor") or "Unknown Device"
    return f"Unidentified {vendor} Device", "unknown"


def _probe_port(ip: str, port: int, timeout: float = 0.5) -> int | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return port
    except Exception:
        pass
    return None


def scan_host_ports(ip: str, ports: list[int] | None = None) -> list[int]:
    try:
        if not ipaddress.ip_address(ip).is_private:
            return []
    except ValueError:
        return []

    target_ports = ports or COMMON_LAN_PORTS
    found: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        futs = [pool.submit(_probe_port, ip, p) for p in target_ports]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res is not None:
                found.append(res)
    return sorted(found)


def inspect_router_upnp(gateway_ip: str) -> dict[str, Any]:
    """Verify UPnP rootDesc.xml <serviceList> strictly before classifying severity."""
    result: dict[str, Any] = {
        "gateway_ip": gateway_ip,
        "upnp_port_open": False,
        "root_desc_fetched": False,
        "friendly_name": "",
        "model_name": "",
        "services": [],
        "wan_port_mapping_exposed": False,
        "severity": "INFO",
        "summary": "UPnP port 49152 closed or unreachable on gateway.",
    }
    if not gateway_ip or _probe_port(gateway_ip, 49152, timeout=1.0) is None:
        return result

    result["upnp_port_open"] = True
    for path in ("/rootDesc.xml", "/gatedesc.xml", "/igd.xml"):
        url = f"http://{gateway_ip}:49152{path}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "HomeNetAudit/1.0"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                xml_bytes = resp.read(65536)
            root = ET.fromstring(xml_bytes)
            result["root_desc_fetched"] = True
            for elem in root.iter():
                tag = elem.tag.split("}")[-1]
                if tag == "friendlyName" and elem.text and not result["friendly_name"]:
                    result["friendly_name"] = elem.text.strip()
                elif tag == "modelName" and elem.text and not result["model_name"]:
                    result["model_name"] = elem.text.strip()
                elif tag == "serviceType" and elem.text:
                    svc = elem.text.strip()
                    if svc not in result["services"]:
                        result["services"].append(svc)
            break
        except Exception:
            continue

    wan_services = [
        s for s in result["services"]
        if "WANIPConnection" in s or "WANPPPConnection" in s
    ]
    if wan_services:
        result["wan_port_mapping_exposed"] = True
        result["severity"] = "CRITICAL"
        result["summary"] = (
            f"Router UPnP advertises WAN port-mapping control ({', '.join(wan_services)})."
        )
    elif result["root_desc_fetched"]:
        svc_list = ", ".join(result["services"]) if result["services"] else "none"
        result["severity"] = "INFO"
        result["summary"] = (
            f"UPnP port 49152 is LAN-only (no WANIPConnection/WANPPPConnection). "
            f"Advertised services: {svc_list}."
        )
    else:
        result["severity"] = "INFO"
        result["summary"] = "Port 49152 responded, but no UPnP rootDesc.xml was advertised."

    return result


def collect_host_sockets() -> dict[str, Any]:
    """Read-only listening sockets visible from host network namespace (no docker.sock)."""
    audit: dict[str, Any] = {
        "in_container": Path("/.dockerenv").exists(),
        "listening_sockets": [],
    }
    if platform.system() != "Linux":
        return audit

    rc, out, _ = run_cmd(["ss", "-tuln"])
    if rc == 0:
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5 or ":" not in parts[4]:
                continue
            proto = parts[0]
            host_part, port_str = parts[4].rsplit(":", 1)
            host_part = host_part.strip("[]")
            try:
                port = int(port_str)
            except ValueError:
                continue
            if host_part in {"127.0.0.1", "::1"} or host_part.startswith("127."):
                scope = "Localhost-only"
            elif host_part in {"0.0.0.0", "*", "::"}:
                scope = "All Interfaces (0.0.0.0/::)"
            else:
                scope = f"LAN-scoped ({host_part})"
            audit["listening_sockets"].append(
                {"proto": proto, "bind": host_part, "port": port, "scope": scope}
            )
    return audit


def reconcile_inventory(
    inventory: dict[str, Any],
    discovered_hosts: list[dict[str, Any]],
    pihole: dict[str, Any],
    host_ports: dict[str, list[int]],
) -> dict[str, Any]:
    inv_devices = inventory.get("devices", [])
    ignored_by_mac: dict[str, dict[str, Any]] = {}
    for ig in inventory.get("ignored", []):
        ig_mac = normalize_mac(str(ig.get("mac", "")))
        if ig_mac:
            ignored_by_mac[ig_mac] = ig

    by_mac: dict[str, dict[str, Any]] = {}
    by_ip: dict[str, dict[str, Any]] = {}
    for dev in inv_devices:
        mac = normalize_mac(str(dev.get("mac", "")))
        ip = str(dev.get("expected_ip", "") or "")
        if mac:
            by_mac[mac] = dev
        if ip:
            by_ip[ip] = dev

    matched: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    ignored: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    seen_inv_names: set[str] = set()

    for host in discovered_hosts:
        ip = host["ip"]
        mac = host.get("mac", "")
        ports = host_ports.get(ip, [])
        domains = pihole.get("client_domains", {}).get(ip, [])
        inv_match = by_mac.get(mac) if mac else None

        mac_rotated = False
        if inv_match is None and ip in by_ip and by_ip[ip].get("mac_type") == "randomized":
            inv_match = by_ip[ip]
            mac_rotated = True

        if inv_match is not None:
            seen_inv_names.add(str(inv_match.get("name", ip)))
            expected_ip = str(inv_match.get("expected_ip", "") or "")
            rec = {
                "name": inv_match.get("name", ip),
                "display_name": inv_match.get("model") or inv_match.get("name", ip),
                "ip": ip,
                "expected_ip": expected_ip,
                "mac": mac or inv_match.get("mac", ""),
                "vendor": inv_match.get("vendor") or host.get("vendor", ""),
                "segment": inv_match.get("segment", "trusted"),
                "role": inv_match.get("role", "device"),
                "critical": bool(inv_match.get("critical", False)),
                "randomized_mac": host.get("randomized_mac", False),
                "open_ports": ports,
                "hostname": host.get("hostname", ""),
                "notes": inv_match.get("notes", ""),
            }
            if (expected_ip and expected_ip != ip) or mac_rotated:
                reasons = []
                if expected_ip and expected_ip != ip:
                    reasons.append(f"IP changed ({expected_ip} -> {ip})")
                if mac_rotated:
                    reasons.append("Private/randomized MAC rotated")
                rec["change_reason"] = "; ".join(reasons)
                rec["status"] = "changed"
                changed.append(rec)
            else:
                rec["status"] = "matched"
                matched.append(rec)
        elif mac and mac in ignored_by_mac:
            ig = ignored_by_mac[mac]
            ignored.append(
                {
                    "name": ig.get("name") or f"ignored-{ip.split('.')[-1]}",
                    "display_name": ig.get("display_name") or ig.get("model") or "Ignored Device",
                    "ip": ip,
                    "mac": mac,
                    "vendor": host.get("vendor", "Unknown"),
                    "segment": "guest",
                    "randomized_mac": host.get("randomized_mac", False),
                    "open_ports": ports,
                    "hostname": host.get("hostname", ""),
                    "notes": ig.get("reason") or "Ignored by user",
                    "status": "ignored",
                }
            )
        else:
            friendly, seg = infer_friendly_name(host, domains, ports)
            slug = re.sub(r"[^a-z0-9]+", "-", friendly.lower()).strip("-")[:28] or f"device-{ip.split('.')[-1]}"
            unknown.append(
                {
                    "name": slug,
                    "display_name": friendly,
                    "ip": ip,
                    "mac": mac or "unknown",
                    "vendor": host.get("vendor", "Unknown"),
                    "segment": seg,
                    "randomized_mac": host.get("randomized_mac", False),
                    "open_ports": ports,
                    "hostname": host.get("hostname", ""),
                    "sample_domains": domains[:5],
                    "status": "unknown",
                }
            )

    offline_critical: list[dict[str, Any]] = []
    offline_non_critical: list[dict[str, Any]] = []
    for dev in inv_devices:
        name = str(dev.get("name", ""))
        if name in seen_inv_names:
            continue
        item = {
            "name": name,
            "display_name": dev.get("model") or name,
            "expected_ip": dev.get("expected_ip", ""),
            "mac": dev.get("mac", ""),
            "segment": dev.get("segment", ""),
            "role": dev.get("role", ""),
            "critical": bool(dev.get("critical", False)),
            "status": "offline_critical" if dev.get("critical") else "offline",
        }
        if dev.get("critical"):
            offline_critical.append(item)
        else:
            offline_non_critical.append(item)

    firmware_tracked = [
        {
            "name": d.get("name", ""),
            "vendor": d.get("vendor", ""),
            "model": d.get("model", ""),
            "current_firmware": d.get("current_firmware", "unknown"),
            "notes": d.get("notes", ""),
        }
        for d in inv_devices
        if str(d.get("firmware_tracking", "")).lower() == "enabled"
    ]

    return {
        "matched": matched,
        "changed": changed,
        "ignored": ignored,
        "unknown": unknown,
        "offline_critical": offline_critical,
        "offline_non_critical": offline_non_critical,
        "firmware_tracked": firmware_tracked,
        "counts": {
            "active_total": len(discovered_hosts),
            "matched": len(matched),
            "changed": len(changed),
            "ignored": len(ignored),
            "unknown": len(unknown),
            "offline_critical": len(offline_critical),
            "inventory_total": len(inv_devices),
            "ignored_total": len(ignored_by_mac),
        },
    }


def evaluate_security_findings(
    inventory: dict[str, Any],
    reconciliation: dict[str, Any],
    host_ports: dict[str, list[int]],
    upnp: dict[str, Any],
    local_info: dict[str, Any],
    host_sockets: dict[str, Any],
    pihole: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    port_matrix: list[dict[str, Any]] = []

    gateway_ip = str(inventory.get("network", {}).get("gateway", "192.168.1.1"))
    local_ip = local_info.get("local_ip", "")

    # 1. UPnP verified check
    if upnp.get("wan_port_mapping_exposed"):
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "Perimeter / UPnP",
                "title": "Router UPnP WAN Port-Mapping Active",
                "what": upnp["summary"],
                "why": "Any LAN or IoT device can silently open inbound WAN ports through your router.",
                "next_step": "Disable UPnP on your router: WAN → Internet Connection → Basic Config → Enable UPnP = No → Apply.",
            }
        )
    else:
        findings.append(
            {
                "severity": "INFO",
                "category": "Perimeter / UPnP",
                "title": "UPnP WAN Port-Mapping Verified Off",
                "what": upnp["summary"],
                "why": "No automated WANIPConnection/WANPPPConnection port forwarding is advertised.",
                "next_step": "No action required.",
            }
        )

    # 2. Global IPv6 leak check
    if local_info.get("global_ipv6"):
        findings.append(
            {
                "severity": "WARNING",
                "category": "Perimeter / IPv6",
                "title": "Global Routable IPv6 Address Detected on Server",
                "what": f"Server holds global IPv6 address(es): {', '.join(local_info['global_ipv6'])}.",
                "why": "Unlike IPv4 NAT, global IPv6 addresses can be directly reachable from the internet if the router IPv6 firewall allows inbound traffic.",
                "next_step": "Verify router IPv6 Firewall is enabled (default-deny inbound) or keep LAN IPv4 + link-local only.",
            }
        )
    else:
        findings.append(
            {
                "severity": "INFO",
                "category": "Perimeter / IPv6",
                "title": "Zero Global IPv6 Exposure on Server",
                "what": "Server holds link-local IPv6 (fe80::) only; no global routable 2000::/3 address.",
                "why": "Eliminates accidental IPv6 bypass of IPv4 NAT.",
                "next_step": "No action required.",
            }
        )

    # 3. Offline critical infrastructure
    for off in reconciliation.get("offline_critical", []):
        findings.append(
            {
                "severity": "CRITICAL",
                "category": "Availability",
                "title": f"Critical Infrastructure Offline: {off['display_name']}",
                "what": f"Registered critical device {off['name']} ({off['expected_ip']}) did not respond during the scan.",
                "why": "Core router or DNS outages disrupt connectivity and ad/malware filtering.",
                "next_step": "Verify power, Ethernet link, and container/service health immediately.",
            }
        )

    # 4. Unknown devices
    if reconciliation.get("unknown"):
        names = ", ".join(f"{u['display_name']} ({u['ip']})" for u in reconciliation["unknown"][:5])
        findings.append(
            {
                "severity": "WARNING",
                "category": "Inventory Hygiene",
                "title": f"{len(reconciliation['unknown'])} Unregistered Device(s) on LAN",
                "what": f"Discovered unregistered host(s): {names}.",
                "why": "Unrecognized devices could be new household gadgets, rotated private MACs, or unauthorized Wi-Fi clients.",
                "next_step": "Review the Audit report YAML snippets to register known devices or investigate unfamiliar ones.",
            }
        )

    # 5. Pi-hole anomalies
    if pihole.get("available"):
        if pihole.get("gravity_domains", 0) == 0:
            findings.append(
                {
                    "severity": "WARNING",
                    "category": "DNS Hygiene",
                    "title": "Pi-hole Blocklist (Gravity) Appears Empty",
                    "what": "Pi-hole gravity.db returned 0 blocked domains.",
                    "why": "Ad and malware domain blocking is inactive when gravity is empty.",
                    "next_step": "On your home server, run `docker exec pihole pihole -g` to rebuild gravity.",
                }
            )
        else:
            findings.append(
                {
                    "severity": "INFO",
                    "category": "DNS Hygiene",
                    "title": f"Pi-hole Active ({pihole['gravity_domains']:,} Blocked Domains)",
                    "what": f"{pihole['queries_7d']:,} queries processed over 7 days ({pihole['block_pct_7d']}% blocked).",
                    "why": "Local DNS ad and malware filtering is healthy.",
                    "next_step": "No action required.",
                }
            )
        for anom in pihole.get("anomalies", []):
            findings.append(
                {
                    "severity": "WARNING",
                    "category": "DNS Anomaly",
                    "title": f"DNS Anomaly on {anom['client']} ({anom['type']})",
                    "what": anom["detail"],
                    "why": "Elevated NXDOMAIN or mining pool lookups can indicate misconfigured IoT apps or malware.",
                    "next_step": f"Inspect recent queries for {anom['client']} in the Pi-hole web UI.",
                }
            )

    # 6. Open Port Matrix & Risky Port Findings
    all_known_by_ip: dict[str, str] = {}
    for bucket in ("matched", "changed", "unknown"):
        for d in reconciliation.get(bucket, []):
            all_known_by_ip[d["ip"]] = d["display_name"]

    for ip, ports in sorted(host_ports.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
        label = all_known_by_ip.get(ip, ip)
        for p in ports:
            svc, desc, default_sev = PORT_CATALOG.get(
                p, (f"TCP/{p}", "Unrecognized LAN TCP listener", "WARNING")
            )
            sev = default_sev
            if ip == local_ip and p == 80:
                sev = "INFO"
                desc = "Pi-hole HTTP (redirects to HTTPS/443 on LAN)"
            elif ip == gateway_ip and p == 80:
                sev = "WARNING"
                desc = "Router cleartext HTTP admin UI (prefer HTTPS-only 8443)"
            elif ip == gateway_ip and p == 8443:
                sev = "INFO"
                desc = "Router HTTPS-only admin UI (LAN)"

            port_matrix.append(
                {
                    "host": label,
                    "ip": ip,
                    "port": p,
                    "proto": "TCP",
                    "service": svc,
                    "scope": "LAN-only",
                    "severity": sev,
                    "purpose": desc,
                }
            )

            if sev == "CRITICAL":
                findings.append(
                    {
                        "severity": "CRITICAL",
                        "category": "Open Ports",
                        "title": f"High-Risk Service Open on {label} ({ip}:{p} — {svc})",
                        "what": f"Port {p}/tcp ({svc}: {desc}) is reachable on the LAN.",
                        "why": "Unauthenticated or cleartext high-risk daemons allow trivial lateral compromise.",
                        "next_step": f"Disable {svc} or restrict it strictly to 127.0.0.1 immediately.",
                    }
                )
            elif sev == "WARNING" and ip in {gateway_ip, local_ip}:
                findings.append(
                    {
                        "severity": "WARNING",
                        "category": "Open Ports",
                        "title": f"Review Open Port on Core Host: {label} ({ip}:{p} — {svc})",
                        "what": f"Port {p}/tcp ({svc}: {desc}) responded on {ip}.",
                        "why": "Core routers and servers should minimize unnecessary or cleartext services.",
                        "next_step": f"Confirm whether {svc} on {ip}:{p} is required; disable or switch to HTTPS if not.",
                    }
                )

    # 7. Verify local AI (llama.cpp) remains loopback-only via ss -tuln
    llama_exposed = [
        s for s in host_sockets.get("listening_sockets", [])
        if s["port"] == 8080 and s["scope"] != "Localhost-only"
    ]
    if llama_exposed:
        findings.append(
            {
                "severity": "WARNING",
                "category": "Local AI Isolation",
                "title": "Local LLM Port 8080 Bound Beyond Loopback",
                "what": f"Port 8080 listener found with scope {llama_exposed[0]['scope']}.",
                "why": "Unauthenticated llama.cpp inference endpoints should remain loopback-only (127.0.0.1:8080).",
                "next_step": "Verify assistant-llama publishes strictly 127.0.0.1:8080:8080.",
            }
        )

    # 8. Calm purple MANUAL CHECK reminders (router dashboard + host OS/Docker outside container)
    findings.append(
        {
            "severity": "MANUAL CHECK",
            "category": "Router Perimeter (Dashboard)",
            "title": "Confirm Router WAN Perimeter & Firewall Toggles",
            "what": "WAN Port Forwarding, DMZ, Remote WAN Management, WPS, and Router Firmware build cannot be read via unauthenticated LAN probes.",
            "why": "Automated containers never store router credentials.",
            "next_step": (
                f"Verify in your router admin UI (https://{gateway_ip}:8443): "
                "(1) WAN → Virtual Server / Port Forwarding = Off (DO NOT disable main 'Enable WAN' under Internet Connection); "
                "(2) WAN → DMZ = Disabled; "
                "(3) Administration → System → Remote Access Config → Enable Web Access from WAN = No; "
                "(4) Wireless → WPS = Off; "
                "(5) Administration → Firmware Upgrade → Check for latest stable build."
            ),
        }
    )

    findings.append(
        {
            "severity": "MANUAL CHECK",
            "category": "Host OS & Docker Hardening",
            "title": "Periodic Debian Patch, SSH, UFW & Container Check (Isolated by Design)",
            "what": "homelab-scheduler intentionally runs unprivileged without /var/run/docker.sock or host root access.",
            "why": "Zero host-root exposure inside the scheduler container protects your server even if a script misbehaves.",
            "next_step": "Monthly on your home server via SSH: run `sudo apt update && apt list --upgradable`, `sudo ufw status verbose`, and `docker ps`.",
        }
    )

    order = {"CRITICAL": 0, "WARNING": 1, "MANUAL CHECK": 2, "INFO": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["category"], f["title"]))
    return findings, port_matrix


def compute_week_diff(current_snapshot: dict[str, Any], prev_snapshot: dict[str, Any] | None) -> dict[str, Any]:
    if not prev_snapshot:
        return {
            "has_previous": False,
            "previous_timestamp": None,
            "new_macs": [],
            "departed_macs": [],
            "active_delta": 0,
            "unknown_delta": 0,
            "critical_delta": 0,
            "warning_delta": 0,
            "summary_line": "Baseline weekly run (no prior snapshot to compare).",
        }

    prev_macs = set(prev_snapshot.get("active_macs", []))
    curr_macs = set(current_snapshot.get("active_macs", []))
    new_macs = sorted(curr_macs - prev_macs)
    departed_macs = sorted(prev_macs - curr_macs)

    active_delta = current_snapshot["counts"]["active_total"] - prev_snapshot["counts"]["active_total"]
    unknown_delta = current_snapshot["counts"]["unknown"] - prev_snapshot["counts"]["unknown"]
    crit_delta = current_snapshot["security_counts"]["CRITICAL"] - prev_snapshot["security_counts"]["CRITICAL"]
    warn_delta = current_snapshot["security_counts"]["WARNING"] - prev_snapshot["security_counts"]["WARNING"]

    parts = []
    if new_macs:
        parts.append(f"+{len(new_macs)} newly seen MAC(s)")
    if departed_macs:
        parts.append(f"-{len(departed_macs)} absent MAC(s)")
    if crit_delta:
        parts.append(f"{crit_delta:+d} critical")
    if warn_delta:
        parts.append(f"{warn_delta:+d} warning")
    summary_line = ", ".join(parts) if parts else "No significant changes since last weekly report."

    return {
        "has_previous": True,
        "previous_timestamp": prev_snapshot.get("timestamp"),
        "new_macs": new_macs,
        "departed_macs": departed_macs,
        "active_delta": active_delta,
        "unknown_delta": unknown_delta,
        "critical_delta": crit_delta,
        "warning_delta": warn_delta,
        "summary_line": summary_line,
    }
