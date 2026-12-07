#!/usr/bin/env python3
"""Discover public VLESS feeds, verify candidates via real Xray-core, and publish a diversified index.

GitHub Actions runners sit outside Russia (Azure US), so sorting verified links purely by runner
latency pushes Cloudflare/US endpoints to the top and drops slower double-hop Russian whitelist
relays. ``finalize_nodes`` therefore reserves explicit quotas across RU-SNI / whitelist relays,
non-Cloudflare Reality/TLS servers, Tier 1 community servers, a capped Cloudflare share, and a
source-diversified tail of TCP-alive unverified links (including RU-only relays that geo-block US
runners). Final verification always runs locally on the user's phone and network.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

try:  # works both as ``python vless_feed/scanner.py`` and as ``vless_feed.scanner``
    from vless_feed import verify
except ImportError:  # pragma: no cover
    import verify  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parent
SOURCES_FILE = ROOT / "sources.txt"
OUTPUT_FILE = ROOT / "public" / "nodes.json"

GITHUB_SEARCH_QUERIES = ("vless russia", "vless reality whitelist", "белые списки vless")
GITHUB_RESULTS_PER_QUERY = 20
MAX_DYNAMIC_REPOSITORIES = 8
MAX_DYNAMIC_FEEDS_PER_REPOSITORY = 3
MAX_REPOSITORY_AGE = timedelta(days=5)
MAX_REPOSITORY_SIZE_KB = 300_000
MIN_CANDIDATE_FILE_BYTES = 500
MAX_CANDIDATE_FILE_BYTES = 6_291_456
MAX_TREE_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_GITHUB_JSON_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 6 * 1024 * 1024
MAX_URIS_PER_SOURCE = 1_000
MAX_CANDIDATES = 9_500
MAX_MANIFEST_NODES = 1_100
MAX_VERIFIED_NODES = 700
MAX_VERIFIED_CF_NODES = 40
CURATED_RU_UNVERIFIED_RESERVE = 260
VERIFY_DEADLINE_SECONDS = float(os.environ.get("VERIFY_DEADLINE_SECONDS", "1100"))
MANIFEST_BUCKET_LIMITS = ((0, "static", 180), (1, "static", 60), (1, "github-search", 60))
FETCH_CONCURRENCY = 8
FETCH_TIMEOUT_SECONDS = 20
API_TIMEOUT_SECONDS = 20
USER_AGENT = "MikeVPN-FeedIndexer/1.1 (bounded public-feed discovery; no traffic relay)"
STATIC_SOURCE_HOSTS = {"raw.githubusercontent.com"}
FEED_HOSTS = {"raw.githubusercontent.com", "cdn.jsdelivr.net"}
GITHUB_API_HOST = "api.github.com"
FILE_EXTENSIONS = {"", ".txt", ".sub", ".list", ".conf"}
EXCLUDED_PATH_WORDS = ("readme", "license", "requirements", "example")
FILE_SCORE_WORDS = ("vless", "white", "black", "ru", "sub", "config", "mirror", "proxy", "all", "list", "key", "node")
URI_RE = re.compile(r"(?i)vless://[^\s\"'<>`\\]+")
TRAILING_PUNCTUATION = ".,;:!?)]}" + "'\""
HOST_HEADER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")

WHITELIST_SOURCE_MARKERS = (
    "white-cidr",
    "white-sni",
    "white-lists",
    "white%20vless",
    "white_vless",
    "whitelist",
    "/ru-sni/",
    "/ru-sni-local/",
    "zieng2/wl/",
    "/ru_configs.txt",
    "goida-vpn-configs/main/githubmirror/26.txt",
    "bypass-whitelist-vpn/",
)

# High-signal Russia-checked files preserved beyond the tiny round-robin slice even when a relay
# geo-blocks Azure US runners (so local on-phone probing inside Russia sees the full list).
CURATED_RU_PRESERVE_MARKERS = (
    "white-cidr-ru-checked.txt",
    "white-cidr-ru-all.txt",
    "white-sni-ru-all.txt",
    "vless-reality-white-lists-rus-mobile.txt",
    "black_vless_rus_mobile.txt",
    "zieng2/wl/main/vless_universal.txt",
    "zieng2/wl/main/vless_lite.txt",
    "tiagorrg/vless-checker/main/docs/keys.json",
    "bypass-whitelist-vpn/main/sub.txt",
    "goida-vpn-configs/main/githubmirror/26.txt",
)

CF_IPV4_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
    )
)

RU_SNI_SUFFIXES = (
    ".ru",
    ".su",
    ".xn--p1ai",
    ".рф",
    "vk.com",
    "vk.me",
    "vk.cc",
    "vk-portal.net",
    "userapi.com",
    "vkuservideo.net",
    "vkuseraudio.net",
    "ok.ru",
    "okcdn.ru",
    "mycdn.me",
    "my.com",
    "mradx.net",
    "yandex.com",
    "yandex.net",
    "yandex.by",
    "yandex.kz",
    "yastatic.net",
    "yandexcloud.net",
    "wildberries.by",
    "wbbasket.ru",
    "wbstatic.net",
    "ozonusercontent.com",
    "ozon.travel",
    "sberbank.com",
    "avito.st",
    "dzeninfra.ru",
    "max.im",
    "2gis.com",
    "ngenix.net",
)

CF_SNI_EXACT = {"cloudflare.com", "www.cloudflare.com", "speed.cloudflare.com", "one.one.one.one"}
CF_SNI_SUFFIXES = (".pages.dev", ".workers.dev", ".trycloudflare.com", ".cloudflare.net")


class FeedRedirectHandler(HTTPRedirectHandler):
    """Follow HTTPS redirects only when the destination is a feed host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(urljoin(req.full_url, newurl))
        if target.scheme != "https" or target.hostname not in FEED_HOSTS:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoRedirectHandler(HTTPRedirectHandler):
    """GitHub API calls use fixed api.github.com URLs; refuse redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


FEED_OPENER = build_opener(FeedRedirectHandler())
API_OPENER = build_opener(NoRedirectHandler())


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_time(value: datetime | None = None) -> str:
    value = value or utc_now()
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def is_ru_sni(sni: str) -> bool:
    host = sni.strip().rstrip(".").lower()
    if not host:
        return False
    for suffix in RU_SNI_SUFFIXES:
        if suffix.startswith("."):
            if host.endswith(suffix):
                return True
        elif host == suffix or host.endswith(f".{suffix}"):
            return True
    return False


def is_whitelist_source(source_url: str) -> bool:
    lowered = source_url.lower()
    return any(marker in lowered for marker in WHITELIST_SOURCE_MARKERS)


def is_cf_sni(sni: str) -> bool:
    host = sni.strip().rstrip(".").lower()
    if not host:
        return False
    return host in CF_SNI_EXACT or any(host.endswith(suffix) for suffix in CF_SNI_SUFFIXES)


def is_cf_ip(host: str) -> bool:
    cleaned = host.strip().strip("[]").split("%", 1)[0]
    if not cleaned or ":" in cleaned:
        return False
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return any(addr in net for net in CF_IPV4_NETS)


def is_curated_ru_source(source_url: str) -> bool:
    lowered = source_url.lower()
    return any(marker in lowered for marker in CURATED_RU_PRESERVE_MARKERS)


def _variant_quality(security: str, sni: str, host_header: str, whitelist: bool) -> tuple[int, int, int, int]:
    """Rank duplicate (host, port, uuid) variants so cleaner, complete configs win."""
    sec_score = 2 if security == "reality" else (1 if security == "tls" else 0)
    sni_score = 2 if is_ru_sni(sni) else (1 if sni else 0)
    clean_host = 1 if (not host_header or (HOST_HEADER_RE.match(host_header) and "---" not in host_header)) else 0
    wl_score = 1 if whitelist else 0
    return (sec_score, sni_score, clean_host, wl_score)


def configured_sources() -> list[dict[str, Any]]:
    """Read fixed HTTPS sources, preserving source tiers (0 and 1)."""
    if not SOURCES_FILE.exists():
        raise ValueError("sources.txt is missing")
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    tier = 0
    for raw in SOURCES_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            match = re.search(r"\btier\s*([01])\b", line, re.IGNORECASE)
            if match:
                tier = int(match.group(1))
            continue
        parsed = urlsplit(line)
        if parsed.scheme != "https" or parsed.hostname not in STATIC_SOURCE_HOSTS or parsed.username or parsed.password:
            raise ValueError(f"Source is not on the HTTPS allowlist: {parsed.hostname or '(no host)'}")
        if parsed.query or parsed.fragment:
            raise ValueError("Static source URLs must not include a query or fragment")
        if line not in seen:
            seen.add(line)
            result.append({"url": line, "tier": tier, "kind": "static"})
    if not result:
        raise ValueError("sources.txt has no enabled HTTPS sources; add at least one reviewed URL")
    return result


def source_urls() -> list[str]:
    """Backward-compatible helper used by tests and local inspection."""
    return [source["url"] for source in configured_sources()]


def _repo_key_from_raw_url(url: str) -> str | None:
    parsed = urlsplit(url)
    if parsed.hostname not in STATIC_SOURCE_HOSTS:
        return None
    parts = parsed.path.strip("/").split("/")
    if len(parts) < 2:
        return None
    return f"{parts[0]}/{parts[1]}".lower()


def _github_api_json(path: str, max_bytes: int) -> tuple[dict[str, Any] | None, str | None]:
    """Request JSON from the fixed GitHub API host without following redirects."""
    url = urljoin(f"https://{GITHUB_API_HOST}/", path.lstrip("/"))
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != GITHUB_API_HOST:
        return None, "invalid_api_host"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        request = Request(url, headers=headers)
        with API_OPENER.open(request, timeout=API_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                return None, f"http_{response.status}"
            blob = response.read(max_bytes + 1)
        if len(blob) > max_bytes:
            return None, "response_too_large"
        parsed_json = json.loads(blob.decode("utf-8"))
        if not isinstance(parsed_json, dict):
            return None, "invalid_json_shape"
        return parsed_json, None
    except Exception as exc:
        status = getattr(exc, "code", None)
        return None, f"http_{status}" if status else type(exc).__name__


def _parse_github_time(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _candidate_file_score(path: str, size: int) -> int:
    """Tree filter: text/subscription files, exclude docs/examples, score names."""
    normalized = path.lower()
    if not path or normalized.startswith("."):
        return 0
    if size < MIN_CANDIDATE_FILE_BYTES or size > MAX_CANDIDATE_FILE_BYTES:
        return 0
    suffix = PurePosixPath(normalized).suffix
    if suffix not in FILE_EXTENSIONS:
        return 0
    if any(word in normalized for word in EXCLUDED_PATH_WORDS):
        return 0
    return sum(20 - index for index, word in enumerate(FILE_SCORE_WORDS) if word in normalized)


def _raw_url_for_file(owner: str, repository: str, branch: str, path: str) -> str:
    owner = quote(owner, safe="")
    repository = quote(repository, safe="")
    branch = quote(branch, safe="/")
    path = quote(path, safe="/")
    return f"https://raw.githubusercontent.com/{owner}/{repository}/{branch}/{path}"


def discover_dynamic_sources(static_sources: list[dict[str, Any]], now: datetime | None = None) -> dict[str, Any]:
    """Search GitHub for recently updated public VLESS repos and pick top subscription files."""
    now = now or utc_now()
    if not os.environ.get("GITHUB_TOKEN", "").strip():
        return {"sources": [], "queries": 0, "repositories": 0, "errors": 0, "enabled": False}

    static_repo_keys = {
        key for source in static_sources if (key := _repo_key_from_raw_url(source["url"])) is not None
    }
    repositories: dict[str, dict[str, Any]] = {}
    errors = 0
    for query in GITHUB_SEARCH_QUERIES:
        search_path = "/search/repositories?" + urlencode({
            "sort": "updated",
            "order": "desc",
            "per_page": GITHUB_RESULTS_PER_QUERY,
            "q": query,
        })
        data, error = _github_api_json(search_path, MAX_GITHUB_JSON_BYTES)
        if error or not data:
            errors += 1
            continue
        items = data.get("items", [])
        if not isinstance(items, list):
            errors += 1
            continue
        for repo in items:
            if not isinstance(repo, dict):
                continue
            full_name = str(repo.get("full_name", "")).strip()
            key = full_name.lower()
            parts = full_name.split("/", 1)
            if len(parts) != 2 or not all(parts) or not key or key in repositories or key in static_repo_keys:
                continue
            if repo.get("archived") is True:
                continue
            try:
                size_kb = int(repo.get("size", -1))
            except (TypeError, ValueError):
                continue
            pushed_at = _parse_github_time(str(repo.get("pushed_at", "")))
            if size_kb < 0 or size_kb > MAX_REPOSITORY_SIZE_KB or pushed_at is None:
                continue
            if now - MAX_REPOSITORY_AGE > pushed_at or pushed_at > now + timedelta(days=1):
                continue
            branch = str(repo.get("default_branch", "main")).strip() or "main"
            repositories[key] = {
                "owner": parts[0],
                "repository": parts[1],
                "full_name": full_name,
                "branch": branch,
            }

    dynamic_sources: list[dict[str, Any]] = []
    scanned = 0
    seen_urls: set[str] = set()
    for repo in list(repositories.values())[:MAX_DYNAMIC_REPOSITORIES]:
        scanned += 1
        owner = repo["owner"]
        repository = repo["repository"]
        branch = repo["branch"]
        tree_path = f"/repos/{quote(owner, safe='')}/{quote(repository, safe='')}/git/trees/{quote(branch, safe='')}?recursive=1"
        tree_data, error = _github_api_json(tree_path, MAX_TREE_RESPONSE_BYTES)
        if error or not tree_data:
            errors += 1
            continue
        tree = tree_data.get("tree", [])
        if not isinstance(tree, list):
            errors += 1
            continue

        candidates: list[tuple[int, int, str]] = []
        for index, entry in enumerate(tree):
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            path = str(entry.get("path", ""))
            try:
                size = int(entry.get("size", -1))
            except (TypeError, ValueError):
                continue
            score = _candidate_file_score(path, size)
            if score > 0:
                candidates.append((score, index, path))
        candidates.sort(key=lambda row: (-row[0], row[1]))
        for _score, _index, path in candidates[:MAX_DYNAMIC_FEEDS_PER_REPOSITORY]:
            url = _raw_url_for_file(owner, repository, branch, path)
            if url not in seen_urls:
                seen_urls.add(url)
                dynamic_sources.append({"url": url, "tier": 1, "kind": "github-search"})

    return {
        "sources": dynamic_sources,
        "queries": len(GITHUB_SEARCH_QUERIES),
        "repositories": scanned,
        "errors": errors,
        "enabled": True,
    }


JSON_WHITELIST_TAG = "#MIKEVPN_WL "


def _iter_json_strings(obj: Any, in_whitelist_bucket: bool = False) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        if "vless://" in obj.lower():
            found.append(f"{JSON_WHITELIST_TAG}{obj}" if in_whitelist_bucket else obj)
    elif isinstance(obj, dict):
        for key, val in obj.items():
            k = str(key).strip().lower()
            wl = in_whitelist_bucket or k == "russia" or k.startswith("w_") or "whitelist" in k
            found.extend(_iter_json_strings(val, wl))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_iter_json_strings(item, in_whitelist_bucket))
    return found


def _decode_text(blob: bytes) -> str:
    text = blob.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            strings = _iter_json_strings(parsed)
            if strings:
                return "\n".join(strings)
        except Exception:
            pass
    if URI_RE.search(text):
        return text
    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 16 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        padded = compact + "=" * ((4 - len(compact) % 4) % 4)
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = decoder(padded.encode("ascii"))
                candidate = decoded.decode("utf-8", errors="replace")
                if URI_RE.search(candidate):
                    return candidate
            except Exception:
                pass
    return text


def extract_uris(text: str, source: str, tier: int = 1, source_kind: str = "static") -> list[dict[str, Any]]:
    nodes_by_id: dict[str, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}
    wl_source = is_whitelist_source(source)
    for match in URI_RE.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_wl = text.startswith(JSON_WHITELIST_TAG, line_start)
        uri = match.group(0).rstrip(TRAILING_PUNCTUATION)
        try:
            core_uri, _, raw_frag = uri.partition("#")
            parsed = urlsplit(core_uri)
            host = parsed.hostname
            port = parsed.port
            user_id = parsed.username
            if parsed.scheme.lower() != "vless" or not host or not port or not user_id:
                continue
            identity = f"{host.casefold()}:{port}:{unquote(user_id).casefold()}"
            digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]
            query = {k.lower(): v for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
            network = (query.get("type", ["tcp"])[0].lower().strip() or "tcp")[:24]
            security = (query.get("security", ["none"])[0].lower().strip() or "none")[:24]
            flow = query.get("flow", [""])[0].strip()[:48]
            sni = query.get("sni", [""])[0].strip()
            host_header = query.get("host", [""])[0].strip()
            ru_flag = is_ru_sni(sni)
            cf_flag = is_cf_sni(sni) or is_cf_ip(host)
            wl_flag = (wl_source or line_wl or ru_flag) and not cf_flag
            quality = _variant_quality(security, sni, host_header, wl_flag)
            existing = nodes_by_id.get(digest)
            if existing is not None and quality <= existing[0]:
                continue
            tag = unquote(raw_frag).strip()
            node = {
                "id": digest,
                "name": tag[:120] if tag else f"{host}:{port}",
                "server": host,
                "port": port,
                "network": network,
                "security": security,
                "flow": flow,
                "ru_sni": ru_flag,
                "whitelist": wl_flag,
                "cf_sni": cf_flag,
                "source": source,
                "tier": int(tier),
                "source_kind": source_kind,
                "uri": uri,
            }
            nodes_by_id[digest] = (quality, node)
        except (ValueError, UnicodeError):
            continue
        if len(nodes_by_id) >= MAX_URIS_PER_SOURCE:
            break
    return [entry[1] for entry in nodes_by_id.values()]


def _source_alternates(url: str) -> list[str]:
    result = [url]
    parsed = urlsplit(url)
    if parsed.scheme == "https" and parsed.hostname == "raw.githubusercontent.com":
        parts = parsed.path.strip("/").split("/", 3)
        if len(parts) == 4 and all(parts):
            owner, repository, branch, path = parts
            mirror = f"https://cdn.jsdelivr.net/gh/{owner}/{repository}@{branch}/{path}"
            result.append(mirror)
    return result


def _read_source(source: dict[str, Any]) -> tuple[str, list[dict[str, Any]], str | None]:
    url = source["url"]
    last_error: str | None = None
    for candidate_url in _source_alternates(url):
        try:
            parsed = urlsplit(candidate_url)
            if parsed.scheme != "https" or parsed.hostname not in FEED_HOSTS:
                return url, [], "feed_host_not_allowed"
            request = Request(candidate_url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain,*/*;q=0.5"})
            with FEED_OPENER.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
                final = urlsplit(response.geturl())
                if final.scheme != "https" or final.hostname not in FEED_HOSTS:
                    return url, [], "redirect_outside_feed_allowlist"
                blob = response.read(MAX_SOURCE_BYTES + 1)
            if len(blob) > MAX_SOURCE_BYTES:
                return url, [], "feed_too_large"
            text = _decode_text(blob)
            nodes = extract_uris(text, url, source["tier"], source["kind"])
            return url, nodes, None
        except Exception as exc:
            last_error = type(exc).__name__
    return url, [], last_error or "feed_unavailable"


def select_manifest_nodes(nodes: list[dict[str, Any]], limit: int = MAX_MANIFEST_NODES) -> list[dict[str, Any]]:
    """Reserve space for both tiers and dynamically discovered backup feeds."""
    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()
    for tier, source_kind, quota in MANIFEST_BUCKET_LIMITS:
        count = 0
        for node in nodes:
            if node.get("tier") == tier and node.get("source_kind") == source_kind:
                if node["id"] not in selected_ids:
                    selected.append(node)
                    selected_ids.add(node["id"])
                    count += 1
                    if count >= quota:
                        break
    if len(selected) < limit:
        for node in nodes:
            if node["id"] in selected_ids:
                continue
            selected.append(node)
            selected_ids.add(node["id"])
            if len(selected) >= limit:
                break
    return selected[:limit]


def _round_robin_by_source(nodes: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Pick up to ``limit`` nodes spread evenly across sources, whitelist/RU-SNI sources first."""
    if limit <= 0 or not nodes:
        return []
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in nodes:
        buckets[node.get("source", "")].append(node)
    # Order sources so whitelist & RU-SNI feeds go first, and inside each source put RU-SNI first.
    for key in buckets:
        buckets[key].sort(key=lambda n: (0 if n.get("ru_sni") else 1, 0 if n.get("security") == "reality" else 1, 1 if n.get("cf_sni") else 0))
    ordered_keys = sorted(
        buckets.keys(),
        key=lambda src: (
            0 if any(n.get("whitelist") or n.get("ru_sni") for n in buckets[src]) else 1,
            min(int(n.get("tier", 1)) for n in buckets[src]),
            src,
        ),
    )
    picked: list[dict[str, Any]] = []
    while len(picked) < limit and ordered_keys:
        next_keys: list[str] = []
        for src in ordered_keys:
            if len(picked) >= limit:
                break
            items = buckets[src]
            if items:
                picked.append(items.pop(0))
            if items:
                next_keys.append(src)
        ordered_keys = next_keys
    return picked


def finalize_nodes(
    nodes: list[dict[str, Any]],
    verified: dict[str, int],
    alive: set[str],
    checked_at: str,
    limit: int = MAX_MANIFEST_NODES,
    verified_limit: int = MAX_VERIFIED_NODES,
    cf_limit: int = MAX_VERIFIED_CF_NODES,
) -> list[dict[str, Any]]:
    """Build a diversified manifest of verified links first, followed by TCP-alive RU-diverse backups.

    Verified nodes are preserved across categories instead of cutting strictly by Azure US latency,
    so slower multi-hop Russian whitelist relays are never evicted by low-latency US/Cloudflare
    endpoints. When all verified nodes fit under ``verified_limit``, simple non-CF/non-whitelist
    lists preserve latency order.
    """
    by_id = {node["id"]: node for node in nodes}
    verified_ids = [i for i in verified if i in by_id]
    by_latency = lambda i: (verified[i], int(by_id[i].get("tier", 1)))

    # Partition verified candidates into balanced groups; keep CF-flagged nodes out of WL quota.
    def is_cf_node(nid: str) -> bool:
        n = by_id[nid]
        return bool(n.get("cf_sni") or is_cf_ip(str(n.get("server", ""))))

    def is_clean_wl(nid: str) -> bool:
        n = by_id[nid]
        return bool(n.get("ru_sni") or (n.get("whitelist") and not is_cf_node(nid)))

    wl_ids = sorted((i for i in verified_ids if is_clean_wl(i)), key=by_latency)
    t0_real_ids = sorted(
        (i for i in verified_ids if not is_clean_wl(i)
         and not is_cf_node(i) and int(by_id[i].get("tier", 1)) == 0 and by_id[i].get("security") == "reality"),
        key=by_latency,
    )
    t0_tls_ids = sorted(
        (i for i in verified_ids if not is_clean_wl(i)
         and not is_cf_node(i) and int(by_id[i].get("tier", 1)) == 0 and by_id[i].get("security") != "reality"),
        key=by_latency,
    )
    t1_other_ids = sorted(
        (i for i in verified_ids if not is_clean_wl(i)
         and not is_cf_node(i) and int(by_id[i].get("tier", 1)) != 0),
        key=by_latency,
    )
    cf_ids = sorted(
        (i for i in verified_ids if is_cf_node(i) and not is_clean_wl(i)),
        key=by_latency,
    )

    chosen_verified: list[str] = []
    chosen_set: set[str] = set()

    def take_from(pool: list[str], quota: int) -> None:
        taken_here = 0
        for nid in pool:
            if len(chosen_verified) >= verified_limit or taken_here >= quota:
                break
            if nid not in chosen_set:
                chosen_verified.append(nid)
                chosen_set.add(nid)
                taken_here += 1

    # When total verified fits inside verified_limit and none are flagged cf/whitelist, keep pure latency order.
    has_category_flags = bool(wl_ids or cf_ids)
    if len(verified_ids) <= verified_limit and not has_category_flags:
        chosen_verified = sorted(verified_ids, key=by_latency)
        chosen_set = set(chosen_verified)
    else:
        # Guaranteed quotas: keep verified clean whitelist/RU-SNI relays regardless of US ping!
        take_from(wl_ids, 280)
        take_from(t0_real_ids, 240)
        take_from(t0_tls_ids, 90)
        take_from(t1_other_ids, 90)
        # Fill remaining non-CF slots from any overflow before adding Cloudflare nodes.
        overflow_non_cf = sorted(
            (i for i in verified_ids if i not in chosen_set and not is_cf_node(i)),
            key=by_latency,
        )
        take_from(overflow_non_cf, max(0, verified_limit - len(chosen_verified) - min(cf_limit, len(cf_ids))))
        take_from(cf_ids, cf_limit)
        # If still room left, top up from remaining overflow.
        take_from(overflow_non_cf, verified_limit - len(chosen_verified))

    result: list[dict[str, Any]] = []
    for node_id in chosen_verified[:verified_limit]:
        item = dict(by_id[node_id])
        item.update({"verified": True, "latency_ms": verified[node_id], "checked_at": checked_at})
        result.append(item)

    taken = {node["id"] for node in result}
    tail_budget = max(0, limit - len(result))
    tail_pool = [n for n in nodes if n["id"] in alive and n["id"] not in taken]
    # Preserve curated Russia-checked files first (no tiny 5-item cap for RU-only relays that
    # geo-block Azure US runners), then diversify the remaining budget across all other sources.
    curated_pool = [
        n for n in tail_pool
        if is_curated_ru_source(str(n.get("source", ""))) and not (n.get("cf_sni") or is_cf_ip(str(n.get("server", ""))))
    ]
    curated_quota = min(tail_budget, CURATED_RU_UNVERIFIED_RESERVE)
    curated_picked = _round_robin_by_source(curated_pool, curated_quota)
    curated_ids = {n["id"] for n in curated_picked}
    rest_pool = [n for n in tail_pool if n["id"] not in curated_ids]
    tail_nodes = curated_picked + _round_robin_by_source(rest_pool, tail_budget - len(curated_picked))
    for item in tail_nodes:
        tail = dict(item)
        tail["verified"] = False
        result.append(tail)
    return result


def _merge_quality(node: dict[str, Any]) -> tuple[int, int, int, int]:
    return (
        1 if node.get("ru_sni") else 0,
        1 if node.get("whitelist") else 0,
        2 if node.get("security") == "reality" else (1 if node.get("security") == "tls" else 0),
        -int(node.get("tier", 1)),
    )


async def build_manifest() -> dict[str, Any]:
    now = utc_now()
    static_sources = configured_sources()
    discovery = discover_dynamic_sources(static_sources, now)
    all_sources = static_sources + discovery["sources"]
    all_sources.sort(key=lambda source: (source["tier"], source["kind"] != "static"))

    fetch_sem = asyncio.Semaphore(FETCH_CONCURRENCY)

    async def fetch_limited(source: dict[str, Any]):
        async with fetch_sem:
            return await asyncio.to_thread(_read_source, source)

    fetched = await asyncio.gather(*(fetch_limited(source) for source in all_sources))
    merged: dict[str, dict[str, Any]] = {}
    source_errors = 0
    for _url, nodes, error in fetched:
        if error:
            source_errors += 1
        for node in nodes:
            existing = merged.get(node["id"])
            if existing is None:
                if len(merged) < MAX_CANDIDATES:
                    merged[node["id"]] = node
            elif _merge_quality(node) > _merge_quality(existing):
                # Preserve the better-tagged / whitelist / cleaner variant while keeping best tier.
                upgraded = dict(node)
                upgraded["tier"] = min(int(existing["tier"]), int(node["tier"]))
                upgraded["whitelist"] = bool(existing.get("whitelist") or node.get("whitelist"))
                merged[node["id"]] = upgraded

    verify_stats: dict[str, int] = {}
    xray = verify.find_xray()
    if xray:
        verified, alive, verify_stats = await asyncio.to_thread(
            verify.verify_nodes, list(merged.values()), VERIFY_DEADLINE_SECONDS, xray,
        )
        candidates = finalize_nodes(list(merged.values()), verified, alive, iso_time(now))
    else:
        candidates = select_manifest_nodes(list(merged.values()))
        for node in candidates:
            node["verified"] = False

    published_tiers = {
        "tier0_static": sum(1 for node in candidates if node.get("tier") == 0 and node.get("source_kind") == "static"),
        "tier1_static": sum(1 for node in candidates if node.get("tier") == 1 and node.get("source_kind") == "static"),
        "tier1_dynamic": sum(1 for node in candidates if node.get("tier") == 1 and node.get("source_kind") == "github-search"),
    }
    published_categories = {
        "verified_whitelist_or_ru_sni": sum(1 for n in candidates if n.get("verified") and (n.get("whitelist") or n.get("ru_sni"))),
        "verified_ru_sni": sum(1 for n in candidates if n.get("verified") and n.get("ru_sni")),
        "verified_reality_non_cf": sum(1 for n in candidates if n.get("verified") and n.get("security") == "reality" and not n.get("cf_sni")),
        "verified_tls_non_cf": sum(1 for n in candidates if n.get("verified") and n.get("security") == "tls" and not n.get("cf_sni")),
        "verified_cf_sni": sum(1 for n in candidates if n.get("verified") and n.get("cf_sni")),
        "unverified_whitelist_or_ru_sni": sum(1 for n in candidates if not n.get("verified") and (n.get("whitelist") or n.get("ru_sni"))),
        "unverified_total": sum(1 for n in candidates if not n.get("verified")),
        "distinct_sources": len({n.get("source", "") for n in candidates}),
    }
    return {
        "schema_version": 3,
        "generated_at": iso_time(now),
        "static_source_count": len(static_sources),
        "dynamic_source_count": len(discovery["sources"]),
        "dynamic_search_enabled": discovery["enabled"],
        "dynamic_queries": discovery["queries"],
        "dynamic_repositories_scanned": discovery["repositories"],
        "discovery_errors": discovery["errors"],
        "source_errors": source_errors,
        "candidate_count_capped": len(merged),
        "published_by_group": published_tiers,
        "published_by_category": published_categories,
        "verification": verify_stats,
        "verified_count": sum(1 for node in candidates if node.get("verified")),
        "note": "Nodes with verified=true carried real HTTPS traffic (2+ independent endpoints) through Xray-core from GitHub's network at checked_at, with quotas protecting RU-SNI/whitelist relays from US-latency cutoff. Unverified TCP-alive backups are diversified across sources for RU-only relays. The Android client always re-verifies locally.",
        "nodes": candidates,
    }


def main() -> int:
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    manifest = asyncio.run(build_manifest())
    temp_file = OUTPUT_FILE.with_suffix(".json.tmp")
    temp_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp_file.replace(OUTPUT_FILE)
    keys = (
        "generated_at", "static_source_count", "dynamic_source_count",
        "dynamic_search_enabled", "dynamic_queries", "dynamic_repositories_scanned",
        "discovery_errors", "source_errors", "candidate_count_capped",
        "published_by_group", "published_by_category", "verified_count", "verification",
    )
    print(json.dumps({key: manifest[key] for key in keys}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
