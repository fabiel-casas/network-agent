#!/usr/bin/env python3
"""
Hardened, LAN-only HTML Report Viewer + 1-File-Per-Device Inventory Micro-API.
- Serves ONLY single-level .html files from --directory (read-only).
- Manages 1-file-per-device YAML records strictly inside --inventory-dir:
    <inventory-dir>/devices/<slug>.yaml
    <inventory-dir>/ignored/<mac-slug>.yaml
- Never reads notify.env or Telegram credentials.
- Fail-closed write security: requires same-origin Origin, X-HomeNet-Action: 1,
  and constant-time X-HomeNet-Pin matching VIEWER_ACTION_PIN in --auth-env.
Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse


MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
ALLOWED_SEGMENTS = {"trusted", "iot", "guest"}
ALLOWED_ROLES = {
    "device", "mobile", "workstation", "smart-tv", "robot-vacuum",
    "iot", "gaming", "printer", "router", "dns-server", "server", "media",
}
MAX_BODY_BYTES = 8192


def _read_pin(auth_env_path: Path | None) -> str:
    """Read VIEWER_ACTION_PIN fresh from chmod-600 viewer_auth.env (no restart needed)."""
    if not auth_env_path or not auth_env_path.is_file():
        return ""
    try:
        for raw in auth_env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "VIEWER_ACTION_PIN":
                v = v.strip()
                if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
                    v = v[1:-1]
                return v.strip()
    except OSError:
        return ""
    return ""


def _normalize_mac(mac: str) -> str:
    cleaned = (mac or "").strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return ""
    try:
        norm = ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return ""
    return norm if MAC_RE.match(norm) else ""


def _sanitize_text(val: str, max_len: int = 160) -> str:
    cleaned = re.sub(r"[\r\n\t]+", " ", (val or "").strip())
    cleaned = cleaned.replace('"', "'")
    return cleaned[:max_len]


def _slugify(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (raw or "").lower()).strip("-")[:40]
    return slug if SLUG_RE.match(slug) else ""


def _parse_flat_yaml(path: Path) -> dict[str, Any]:
    rec: dict[str, Any] = {}
    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            val = v.strip()
            if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                val = val[1:-1]
            elif val.lower() == "true":
                rec[k.strip()] = True
                continue
            elif val.lower() == "false":
                rec[k.strip()] = False
                continue
            rec[k.strip()] = val
    except OSError:
        return {}
    rec["_file"] = path.name
    return rec


def _atomic_write_text(dest: Path, content: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}"
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, dest)


def _list_inventory(inventory_dir: Path) -> dict[str, Any]:
    devices: list[dict[str, Any]] = []
    ignored: list[dict[str, Any]] = []

    devices_dir = inventory_dir / "devices"
    if devices_dir.is_dir():
        for p in sorted(devices_dir.glob("*.yaml")):
            rec = _parse_flat_yaml(p)
            if rec:
                rec.setdefault("name", p.stem)
                devices.append(rec)

    ignored_dir = inventory_dir / "ignored"
    if ignored_dir.is_dir():
        for p in sorted(ignored_dir.glob("*.yaml")):
            rec = _parse_flat_yaml(p)
            if rec:
                ignored.append(rec)

    return {"devices": devices, "ignored": ignored}


def make_handler(root_dir: Path, inventory_dir: Path | None, auth_env_path: Path | None):
    resolved_root = root_dir.resolve()
    resolved_inv = inventory_dir.resolve() if inventory_dir else None

    class ReportHandler(BaseHTTPRequestHandler):
        server_version = "HomeNetReports/2.0"
        sys_version = ""

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self';",
            )

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _verify_write_auth(self) -> tuple[bool, int, str]:
            if not resolved_inv:
                return False, 503, "Inventory directory not configured."

            expected_pin = _read_pin(auth_env_path)
            if not expected_pin:
                return (
                    False,
                    503,
                    "Write actions are disabled until VIEWER_ACTION_PIN is set in config/viewer_auth.env.",
                )

            # Strict CSRF guard: require custom header + same-origin Origin matching Host
            if self.headers.get("X-HomeNet-Action") != "1":
                return False, 403, "Missing X-HomeNet-Action header."

            host_hdr = (self.headers.get("Host") or "").strip().lower()
            origin_hdr = (self.headers.get("Origin") or "").strip().lower()
            if origin_hdr:
                parsed_orig = urlparse(origin_hdr)
                if parsed_orig.netloc.lower() != host_hdr:
                    return False, 403, "Cross-origin write request rejected."
            else:
                return False, 403, "Missing Origin header."

            provided_pin = (self.headers.get("X-HomeNet-Pin") or "").strip()
            if not provided_pin or not hmac.compare_digest(provided_pin, expected_pin):
                return False, 401, "Invalid Action PIN."

            return True, 200, "ok"

        def _read_json_body(self) -> tuple[dict[str, Any] | None, str]:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return None, "Invalid Content-Length."
            if length <= 0 or length > MAX_BODY_BYTES:
                return None, f"Payload size must be 1..{MAX_BODY_BYTES} bytes."
            raw = self.rfile.read(length)
            try:
                obj = json.loads(raw.decode("utf-8"))
                if not isinstance(obj, dict):
                    return None, "JSON body must be an object."
                return obj, ""
            except Exception:
                return None, "Malformed JSON payload."

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path_only = parsed.path

            if path_only == "/api/inventory":
                if not resolved_inv:
                    self._send_json(200, {"devices": [], "ignored": [], "write_enabled": False})
                    return
                data = _list_inventory(resolved_inv)
                data["write_enabled"] = bool(_read_pin(auth_env_path))
                self._send_json(200, data)
                return

            raw_path = unquote(path_only).lstrip("/")
            if raw_path == "" or raw_path == "/":
                raw_path = "index.html"

            if "/" in raw_path or "\\" in raw_path or raw_path.startswith(".") or not raw_path.endswith(".html"):
                self.send_error(404, "Not Found")
                return

            candidate = (resolved_root / raw_path).resolve()
            if candidate.parent != resolved_root or not candidate.is_file():
                self.send_error(404, "Not Found")
                return

            try:
                body = candidate.read_bytes()
            except OSError:
                self.send_error(500, "Read Error")
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            route = parsed.path

            if route not in {"/api/devices/add", "/api/devices/ignore", "/api/devices/unignore"}:
                self._send_json(404, {"error": "Unknown API endpoint."})
                return

            ok, code, reason = self._verify_write_auth()
            if not ok:
                self._send_json(code, {"error": reason})
                return

            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err})
                return

            assert resolved_inv is not None
            devices_dir = resolved_inv / "devices"
            ignored_dir = resolved_inv / "ignored"
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            if route == "/api/devices/add":
                mac = _normalize_mac(str(payload.get("mac", "")))
                if not mac:
                    self._send_json(400, {"error": "Valid MAC address (aa:bb:cc:dd:ee:ff) is required."})
                    return

                ip_str = str(payload.get("expected_ip", "")).strip()
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                    if not ip_obj.is_private:
                        self._send_json(400, {"error": "expected_ip must be a private RFC1918 IP."})
                        return
                except ValueError:
                    self._send_json(400, {"error": "Valid expected_ip is required."})
                    return

                slug = _slugify(str(payload.get("name", "")))
                if not slug:
                    self._send_json(400, {"error": "Valid device slug name (a-z, 0-9, -) is required."})
                    return

                segment = str(payload.get("segment", "trusted")).strip().lower()
                if segment not in ALLOWED_SEGMENTS:
                    self._send_json(400, {"error": f"segment must be one of {sorted(ALLOWED_SEGMENTS)}."})
                    return

                role = str(payload.get("role", "device")).strip().lower()
                if role not in ALLOWED_ROLES:
                    role = "device"

                model = _sanitize_text(str(payload.get("model") or slug), 120)
                vendor = _sanitize_text(str(payload.get("vendor") or "Unknown"), 80)
                notes = _sanitize_text(str(payload.get("notes") or f"Added via LAN portal on {now_iso}"), 220)
                is_rand = bool(payload.get("randomized_mac", False)) or (mac[1] in {"2", "6", "a", "e"})

                # Prevent duplicate MAC across existing device files
                existing = _list_inventory(resolved_inv)["devices"]
                for ex in existing:
                    if _normalize_mac(str(ex.get("mac", ""))) == mac:
                        self._send_json(
                            409,
                            {"error": f"MAC {mac} is already registered in {ex.get('_file', 'inventory')}."},
                        )
                        return

                dest = (devices_dir / f"{slug}.yaml").resolve()
                if dest.parent != devices_dir.resolve():
                    self._send_json(400, {"error": "Invalid filename."})
                    return
                if dest.exists():
                    # Disambiguate cleanly with last 2 MAC octets
                    suffix = mac.replace(":", "")[-4:]
                    slug = f"{slug[:34]}-{suffix}"
                    dest = (devices_dir / f"{slug}.yaml").resolve()

                lines = [
                    f"# Registered via LAN Report Portal ({now_iso})",
                    f"name: {slug}",
                    f'mac: "{mac}"',
                ]
                if is_rand:
                    lines.append("mac_type: randomized")
                lines.extend(
                    [
                        f'expected_ip: "{ip_str}"',
                        f"segment: {segment}",
                        f"role: {role}",
                        f'vendor: "{vendor}"',
                        f'model: "{model}"',
                        "critical: false",
                        "firmware_tracking: disabled",
                        'current_firmware: "unknown"',
                        f'notes: "{notes}"',
                    ]
                )
                _atomic_write_text(dest, "\n".join(lines) + "\n")

                # If this MAC was previously ignored, remove its ignored file automatically
                ig_file = (ignored_dir / f"{mac.replace(':', '-')}.yaml").resolve()
                if ig_file.parent == ignored_dir.resolve() and ig_file.is_file():
                    try:
                        ig_file.unlink()
                    except OSError:
                        pass

                self._send_json(200, {"status": "added", "file": f"devices/{dest.name}", "name": slug})
                return

            if route == "/api/devices/ignore":
                mac = _normalize_mac(str(payload.get("mac", "")))
                if not mac:
                    self._send_json(400, {"error": "Valid MAC address is required."})
                    return

                display_name = _sanitize_text(str(payload.get("display_name") or "Ignored Device"), 120)
                ip_str = _sanitize_text(str(payload.get("ip") or ""), 45)
                reason = _sanitize_text(str(payload.get("reason") or "Ignored via LAN portal"), 180)
                mac_slug = mac.replace(":", "-")

                dest = (ignored_dir / f"{mac_slug}.yaml").resolve()
                if dest.parent != ignored_dir.resolve():
                    self._send_json(400, {"error": "Invalid filename."})
                    return

                content = "\n".join(
                    [
                        f"# Ignored via LAN Report Portal ({now_iso})",
                        f'mac: "{mac}"',
                        f'display_name: "{display_name}"',
                        f'last_ip: "{ip_str}"',
                        f'reason: "{reason}"',
                        f'ignored_at: "{now_iso}"',
                    ]
                ) + "\n"
                _atomic_write_text(dest, content)
                self._send_json(200, {"status": "ignored", "file": f"ignored/{dest.name}"})
                return

            if route == "/api/devices/unignore":
                mac = _normalize_mac(str(payload.get("mac", "")))
                if not mac:
                    self._send_json(400, {"error": "Valid MAC address is required."})
                    return
                mac_slug = mac.replace(":", "-")
                target = (ignored_dir / f"{mac_slug}.yaml").resolve()
                if target.parent != ignored_dir.resolve() or not target.is_file():
                    self._send_json(404, {"error": "Ignored device record not found."})
                    return
                target.unlink()
                self._send_json(200, {"status": "unignored", "mac": mac})
                return

        def log_message(self, fmt: str, *args) -> None:
            sys.stdout.write(f"[report-viewer] {self.address_string()} - {fmt % args}\n")
            sys.stdout.flush()

    return ReportHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="LAN-only HTML report viewer & inventory action API.")
    parser.add_argument("--bind", required=True, help="Bind IP address.")
    parser.add_argument(
        "--allow-container-bind",
        action="store_true",
        help="Allow 0.0.0.0 ONLY inside an isolated container whose host port is bound to a LAN IP.",
    )
    parser.add_argument("--port", type=int, default=8090, help="TCP port (default: 8090).")
    parser.add_argument("--directory", type=Path, required=True, help="Read-only reports directory.")
    parser.add_argument("--inventory-dir", type=Path, default=None, help="Writable 1-file-per-device inventory directory.")
    parser.add_argument("--auth-env", type=Path, default=None, help="Read-only viewer_auth.env containing VIEWER_ACTION_PIN.")
    args = parser.parse_args()

    try:
        ip_obj = ipaddress.ip_address(args.bind)
        if ip_obj.is_unspecified:
            if not args.allow_container_bind:
                print(f"Refusing to bind to wildcard address without --allow-container-bind: {args.bind}", file=sys.stderr)
                return 2
        elif not (ip_obj.is_private or ip_obj.is_loopback):
            print(f"Refusing to bind to non-LAN address: {args.bind}", file=sys.stderr)
            return 2
    except ValueError:
        print(f"Invalid bind IP address: {args.bind}", file=sys.stderr)
        return 2

    server = ThreadingHTTPServer(
        (args.bind, args.port),
        make_handler(args.directory, args.inventory_dir, args.auth_env),
    )
    print(f"Serving LAN reports from {args.directory} (inventory={args.inventory_dir}) on {args.bind}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
