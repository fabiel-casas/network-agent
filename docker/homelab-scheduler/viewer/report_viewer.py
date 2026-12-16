#!/usr/bin/env python3
"""
Hardened, read-only LAN static report viewer for offline HTML reports.
Serves ONLY single-level .html files inside --directory, blocks dotfiles & path
traversal, and enforces strict security headers. Zero external dependencies.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse


def make_handler(root_dir: Path):
    resolved_root = root_dir.resolve()

    class ReportHandler(BaseHTTPRequestHandler):
        server_version = "HomeNetReports/1.0"
        sys_version = ""

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:;",
            )

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            raw_path = unquote(parsed.path).lstrip("/")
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

        def log_message(self, fmt: str, *args) -> None:
            sys.stdout.write(f"[report-viewer] {self.address_string()} - {fmt % args}\n")
            sys.stdout.flush()

    return ReportHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="LAN-only read-only HTML report viewer.")
    parser.add_argument("--bind", required=True, help="Bind IP address.")
    parser.add_argument(
        "--allow-container-bind",
        action="store_true",
        help="Allow 0.0.0.0 ONLY inside an isolated container whose host port is bound to a LAN IP.",
    )
    parser.add_argument("--port", type=int, default=8090, help="TCP port (default: 8090).")
    parser.add_argument("--directory", type=Path, required=True, help="Read-only reports directory.")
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

    server = ThreadingHTTPServer((args.bind, args.port), make_handler(args.directory))
    print(f"Serving read-only HTML reports from {args.directory} on {args.bind}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
