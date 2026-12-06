#!/usr/bin/env python3
"""Real tunnel verification for the Mike VPN feed.

Every candidate goes through two stages:

1. A very fast TCP connect filter (hundreds in parallel) that throws away dead hosts.
2. A *real* check: a private Xray-core process is started with exactly the same VLESS outbound the
   Android app builds, and two different HTTPS endpoints are fetched through it over a local SOCKS
   inbound. Only links that carried both requests are marked ``verified``.

Nothing here logs URIs, UUIDs or addresses; only counters are printed.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

TCP_WORKERS = 300
TCP_TIMEOUT = 3.0
XRAY_WORKERS = int(os.environ.get("VERIFY_WORKERS", "40"))
BASE_PORT = 21000
START_TIMEOUT = 4.0
CURL_TIMEOUT = 9
SUPPORTED_NETWORKS = {"tcp", "raw", "ws", "grpc", "xhttp"}
SUPPORTED_SECURITY = {"tls", "reality"}
PROBE_URLS = (
    ("https://www.gstatic.com/generate_204", {204}),
    ("https://cp.cloudflare.com/generate_204", {204}),
)


def _first(query: dict[str, list[str]], key: str, default: str = "") -> str:
    values = query.get(key)
    return values[0] if values else default


def build_config(uri: str, socks_port: int) -> dict[str, Any] | None:
    """Return an Xray config equivalent to the Android app's probe config, or None if unsupported."""
    try:
        parts = urlsplit(uri)
        host, port, uid = parts.hostname, parts.port, unquote(parts.username or "")
        if not host or not port or not uid:
            return None
        query = {k.lower(): v for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        encryption = _first(query, "encryption", "none")
        if encryption not in ("", "none"):
            return None
        network = _first(query, "type", "tcp").lower() or "tcp"
        if network == "raw":
            network = "tcp"
        security = _first(query, "security", "none").lower() or "none"
        if network not in SUPPORTED_NETWORKS or security not in SUPPORTED_SECURITY:
            return None
        sni = _first(query, "sni").strip() or None
        fp = _first(query, "fp").strip() or None
        flow = _first(query, "flow").strip() or None

        user: dict[str, Any] = {"id": uid, "encryption": "none"}
        if flow:
            user["flow"] = flow
        stream: dict[str, Any] = {"network": network, "security": security}
        if security == "reality":
            pbk = _first(query, "pbk").strip()
            if not sni or not pbk:
                return None
            reality = {
                "show": False,
                "serverName": sni,
                "fingerprint": fp or "chrome",
                "publicKey": pbk,
                "spiderX": "/",
            }
            sid = _first(query, "sid").strip()
            if sid:
                reality["shortId"] = sid
            stream["realitySettings"] = reality
        else:
            tls: dict[str, Any] = {"allowInsecure": False}
            if sni:
                tls["serverName"] = sni
            if fp:
                tls["fingerprint"] = fp
            alpn = [a.strip() for a in _first(query, "alpn").split(",") if a.strip()]
            if alpn:
                tls["alpn"] = alpn
            stream["tlsSettings"] = tls

        path = _first(query, "path") or None
        host_header = _first(query, "host") or None
        mode = _first(query, "mode") or None
        if network == "ws":
            ws: dict[str, Any] = {}
            if path:
                ws["path"] = path
            if host_header:
                ws["headers"] = {"Host": host_header}
            stream["wsSettings"] = ws
        elif network == "grpc":
            grpc: dict[str, Any] = {"multiMode": (mode or "").lower() == "multi"}
            service = _first(query, "servicename") or None
            if service:
                grpc["serviceName"] = service
            stream["grpcSettings"] = grpc
        elif network == "xhttp":
            xhttp: dict[str, Any] = {}
            if host_header:
                xhttp["host"] = host_header
            if path:
                xhttp["path"] = path
            if mode:
                xhttp["mode"] = mode
            stream["xhttpSettings"] = xhttp

        return {
            "log": {"loglevel": "none"},
            "inbounds": [{
                "tag": "in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False, "auth": "noauth"},
            }],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                "streamSettings": stream,
            }],
        }
    except (ValueError, UnicodeError):
        return None


def is_supported(node: dict[str, Any]) -> bool:
    return build_config(node["uri"], 1) is not None


def tcp_alive(node: dict[str, Any]) -> bool:
    try:
        with socket.create_connection((node["server"], int(node["port"])), timeout=TCP_TIMEOUT):
            return True
    except Exception:
        return False


def _wait_port(port: int, process: subprocess.Popen, timeout: float) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _curl(port: int, url: str, accepted: set[int]) -> float | None:
    """Fetch ``url`` through the SOCKS port; return elapsed seconds or None."""
    started = time.monotonic()
    try:
        result = subprocess.run(
            [
                "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5-hostname", f"127.0.0.1:{port}",
                "--connect-timeout", "6", "-m", str(CURL_TIMEOUT), url,
            ],
            capture_output=True, text=True, timeout=CURL_TIMEOUT + 3,
        )
    except Exception:
        return None
    code = result.stdout.strip()
    if code.isdigit() and int(code) in accepted:
        return time.monotonic() - started
    return None


def check_node(xray: str, node: dict[str, Any], port: int, workdir: Path) -> int | None:
    """Return the latency in ms if the link really carries HTTPS traffic."""
    config = build_config(node["uri"], port)
    if config is None:
        return None
    config_path = workdir / f"{port}.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    process = subprocess.Popen(
        [xray, "run", "-c", str(config_path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_port(port, process, START_TIMEOUT):
            return None
        timings: list[float] = []
        for url, accepted in PROBE_URLS:
            elapsed = _curl(port, url, accepted)
            if elapsed is None:
                return None
            timings.append(elapsed)
        return int(max(timings) * 1000)
    finally:
        process.kill()
        try:
            process.wait(timeout=3)
        except Exception:
            pass
        config_path.unlink(missing_ok=True)


def find_xray() -> str | None:
    explicit = os.environ.get("XRAY_BIN", "").strip()
    if explicit and Path(explicit).is_file():
        return explicit
    return shutil.which("xray")


def verify_nodes(
    nodes: list[dict[str, Any]],
    deadline_seconds: float = 600.0,
    xray: str | None = None,
) -> tuple[dict[str, int], set[str], dict[str, int]]:
    """Return ({node id: latency ms} for verified nodes, ids that answered TCP, stats)."""
    xray = xray or find_xray()
    stats = {"input": len(nodes), "supported": 0, "tcp_alive": 0, "tested": 0, "verified": 0}
    if not xray:
        return {}, set(), stats
    deadline = time.monotonic() + deadline_seconds

    supported = [n for n in nodes if is_supported(n)]
    stats["supported"] = len(supported)

    with ThreadPoolExecutor(max_workers=TCP_WORKERS) as pool:
        alive_flags = list(pool.map(tcp_alive, supported))
    alive = [n for n, ok in zip(supported, alive_flags) if ok]
    stats["tcp_alive"] = len(alive)

    verified: dict[str, int] = {}
    lock = threading.Lock()
    queue = list(alive)
    queue_lock = threading.Lock()
    workdir = Path(tempfile.mkdtemp(prefix="vless-verify-"))

    def worker(slot: int) -> None:
        port = BASE_PORT + slot
        while time.monotonic() < deadline:
            with queue_lock:
                if not queue:
                    return
                node = queue.pop(0)
            latency = check_node(xray, node, port, workdir)
            with lock:
                stats["tested"] += 1
                if latency is not None:
                    verified[node["id"]] = latency
                    stats["verified"] += 1

    try:
        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(XRAY_WORKERS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return verified, {n["id"] for n in alive}, stats
