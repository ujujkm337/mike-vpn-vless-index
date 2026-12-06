#!/usr/bin/env python3
"""Real tunnel verification for the Mike VPN feed.

Every candidate goes through two stages:

1. A fast TCP connect filter (hundreds in parallel) that throws away dead hosts.
2. A *real* check: a private Xray-core process is started with the exact same VLESS outbound the
   Android app builds, and diverse HTTPS connectivity-check endpoints are fetched through it over
   a local SOCKS inbound. Links that carry at least ``REQUIRED_SUCCESSES`` distinct HTTPS endpoints
   are marked ``verified``.

Priority is given to Russia-whitelist / RU-SNI / Tier 0 candidates so slower multi-hop relays are
always tested before the job deadline.

Nothing here logs URIs, UUIDs or addresses; only counters are printed.
"""
from __future__ import annotations

import json
import os
import re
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
TCP_TIMEOUT = 4.0
XRAY_WORKERS = int(os.environ.get("VERIFY_WORKERS", "52"))
BASE_PORT = 21000
START_TIMEOUT = 4.5
CONNECT_TIMEOUT = 8
CURL_TIMEOUT = 12
REQUIRED_SUCCESSES = 2
SUPPORTED_NETWORKS = {"tcp", "raw", "ws", "grpc", "xhttp"}
SUPPORTED_SECURITY = {"tls", "reality"}
HOST_HEADER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")

# Diverse independent providers whose HTTPS endpoints return valid TLS certs and tiny 200/204 bodies.
PROBE_URLS = (
    ("https://www.gstatic.com/generate_204", {204}),
    ("https://cp.cloudflare.com/generate_204", {204}),
    ("https://captive.apple.com/hotspot-detect.html", {200}),
    ("https://detectportal.firefox.com/success.txt", {200}),
)


def _first(query: dict[str, list[str]], key: str, default: str = "") -> str:
    values = query.get(key)
    return values[0] if values else default


def _clean_host_header(raw: str) -> str | None:
    value = raw.strip()
    if not value:
        return None
    # Strip obvious Telegram-channel spam injected into some public feeds' host= query parameter.
    if not HOST_HEADER_RE.match(value) or "---" in value:
        return None
    return value


def _parse_xhttp_extra(raw: str) -> dict[str, Any] | None:
    value = raw.strip()
    if not value or value == "null":
        return None
    try:
        parsed = json.loads(value)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) and parsed else None


def build_config(uri: str, socks_port: int) -> dict[str, Any] | None:
    """Return an Xray config equivalent to the Android app's probe config, or None if unsupported."""
    try:
        core_uri = uri.split("#", 1)[0].strip()
        parts = urlsplit(core_uri)
        host, port, uid = parts.hostname, parts.port, unquote(parts.username or "")
        if not host or not port or not uid:
            return None
        query = {k.lower(): v for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        encryption = _first(query, "encryption", "none").strip()
        if encryption not in ("", "none"):
            return None
        network = _first(query, "type", "tcp").lower().strip() or "tcp"
        if network == "raw":
            network = "tcp"
        security = _first(query, "security", "none").lower().strip() or "none"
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
            spider_x = _first(query, "spx").strip() or "/"
            reality: dict[str, Any] = {
                "show": False,
                "serverName": sni,
                "fingerprint": fp or "chrome",
                "publicKey": pbk,
                "spiderX": spider_x,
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
        host_header = _clean_host_header(_first(query, "host"))
        mode = _first(query, "mode").strip() or None
        if network == "ws":
            ws: dict[str, Any] = {}
            if path:
                ws["path"] = path
            if host_header:
                ws["headers"] = {"Host": host_header}
            stream["wsSettings"] = ws
        elif network == "grpc":
            grpc: dict[str, Any] = {"multiMode": (mode or "").lower() == "multi"}
            service = _first(query, "servicename").strip() or None
            if service:
                grpc["serviceName"] = service
            authority = _clean_host_header(_first(query, "authority"))
            if authority:
                grpc["authority"] = authority
            stream["grpcSettings"] = grpc
        elif network == "xhttp":
            xhttp: dict[str, Any] = {}
            if host_header:
                xhttp["host"] = host_header
            if path:
                xhttp["path"] = path
            if mode:
                xhttp["mode"] = mode
            extra = _parse_xhttp_extra(_first(query, "extra"))
            if extra is not None:
                xhttp["extra"] = extra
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
                "--connect-timeout", str(CONNECT_TIMEOUT), "-m", str(CURL_TIMEOUT), url,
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
    """Return the latency in ms if at least REQUIRED_SUCCESSES HTTPS endpoints succeed."""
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
        failures = 0
        max_failures = len(PROBE_URLS) - REQUIRED_SUCCESSES
        for url, accepted in PROBE_URLS:
            elapsed = _curl(port, url, accepted)
            if elapsed is not None:
                timings.append(elapsed)
                if len(timings) >= REQUIRED_SUCCESSES:
                    return int(min(timings) * 1000)
            else:
                failures += 1
                if failures > max_failures:
                    return None
        return None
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


def _queue_priority(node: dict[str, Any]) -> tuple[int, int, int, int]:
    """Verify Russia whitelist / RU-SNI / Tier 0 non-Cloudflare nodes first before any deadline."""
    return (
        0 if (node.get("whitelist") or node.get("ru_sni")) else 1,
        int(node.get("tier", 1)),
        1 if node.get("cf_sni") else 0,
        0 if node.get("security") == "reality" else 1,
    )


def verify_nodes(
    nodes: list[dict[str, Any]],
    deadline_seconds: float = 900.0,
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
    alive.sort(key=_queue_priority)
    stats["tcp_alive"] = len(alive)

    verified: dict[str, int] = {}
    lock = threading.Lock()
    next_index = 0
    workdir = Path(tempfile.mkdtemp(prefix="vless-verify-"))

    def worker(slot: int) -> None:
        nonlocal next_index
        port = BASE_PORT + slot
        while time.monotonic() < deadline:
            with lock:
                if next_index >= len(alive):
                    return
                node = alive[next_index]
                next_index += 1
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
