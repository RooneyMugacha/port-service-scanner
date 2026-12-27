#!/usr/bin/env python3
"""TCP port, raw banner, and basic HTTP/HTTPS header scanner."""

import argparse
import concurrent.futures
import socket
import ssl
import sys
from urllib.parse import urlparse

WEB_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8888}


def normalize_target(raw: str) -> str:
    """Accept either a hostname/IP or a URL and return the host."""
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.hostname:
            return parsed.hostname
    return raw.strip().rstrip("/")


def parse_ports(port_expr: str) -> list[int]:
    """Parse comma-separated ports and ranges like '80,443,8000-8010'."""
    ports: set[int] = set()
    for part in port_expr.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port: {port}")
            ports.add(port)
    return sorted(ports)


def grab_http_banner(host: str, port: int, timeout: float) -> str:
    """Fetch status line and Server/X-Powered-By headers for HTTP/HTTPS ports."""
    use_tls = port in {443, 8443}
    request = (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: BannerCheck/1.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            sock = raw_sock
            if use_tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            sock.sendall(request)
            data = sock.recv(2048)
    except (OSError, ssl.SSLError):
        return ""

    text = data.decode("latin-1", errors="replace")
    lines = [line.strip() for line in text.split("\r\n") if line.strip()]
    if not lines:
        return ""

    status = lines[0]
    interesting = [
        line for line in lines[1:]
        if line.lower().startswith(("server:", "x-powered-by:", "via:", "location:"))
    ]
    return " | ".join([status, *interesting[:3]])


def grab_raw_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str:
    """Read an initial service banner; send a harmless probe if silent."""
    sock.settimeout(timeout)
    try:
        data = sock.recv(1024)
        if not data and port not in WEB_PORTS:
            sock.sendall(b"\r\n")
            data = sock.recv(1024)
        cleaned = " ".join(data.decode("latin-1", errors="replace").split())
        return cleaned[:160]
    except (OSError, TimeoutError):
        return ""


def scan_port(ip: str, host: str, port: int, timeout: float) -> tuple[int, bool, str]:
    """Check if a single TCP port is open and collect a banner."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = grab_raw_banner(sock, host, port, timeout)
            if not banner and port in WEB_PORTS:
                banner = grab_http_banner(host, port, timeout)
            return port, True, banner
    except OSError:
        return port, False, ""


def main() -> int:
    parser = argparse.ArgumentParser(description="TCP Port and Service Banner Scanner")
    parser.add_argument("target", help="Domain, IP, or URL (e.g. example.com)")
    parser.add_argument(
        "-p", "--ports",
        default="21,22,25,53,80,110,143,443,587,3306,8080,8443",
        help="Ports/ranges to scan (default: common TCP/web ports)",
    )
    parser.add_argument("-t", "--timeout", type=float, default=1.5, help="Socket timeout (s)")
    parser.add_argument("-w", "--workers", type=int, default=50, help="Max concurrent threads")
    args = parser.parse_args()

    host = normalize_target(args.target)
    ports = parse_ports(args.ports)

    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = list(dict.fromkeys(info[4][0] for info in infos))
    except socket.gaierror as exc:
        print(f"Failed to resolve {host}: {exc}", file=sys.stderr)
        return 1

    print(f"Target: {host} -> {', '.join(ips)}")
    print(f"Scanning {len(ports)} TCP ports with {args.workers} workers...\n")

    primary_ip = ips[0]
    open_results: list[tuple[int, str]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [
            pool.submit(scan_port, primary_ip, host, port, args.timeout)
            for port in ports
        ]
        for fut in concurrent.futures.as_completed(futures):
            port, is_open, banner = fut.result()
            if is_open:
                open_results.append((port, banner))

    open_results.sort(key=lambda item: item[0])
    if not open_results:
        print("No open TCP ports detected (or filtered by firewall/WAF).")
        return 0

    print(f"{'PORT':<8} {'STATE':<8} BANNER")
    print("-" * 72)
    for port, banner in open_results:
        print(f"{port:<8} {'open':<8} {banner or '(no banner)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())