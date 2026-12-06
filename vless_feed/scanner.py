#!/usr/bin/env python3
"""Mirror Mike VPN's feed-discovery pattern in a bounded GitHub Actions job.

The job discovers candidate feeds and parses/deduplicates VLESS links. It is not
a VLESS relay and does not try to validate tunnel availability from GitHub's
network. Final checks and fallback choice belong in the Android client on the
user's network.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from pathlib import Path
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

# Discovery flow and hard caps, adapted from the old APK's N1/M + N1/y logic.
GITHUB_SEARCH_QUERIES = ("vless russia", "vless reality subscription", "белые списки vless")
GITHUB_RESULTS_PER_QUERY = 20
MAX_DYNAMIC_REPOSITORIES = 8
MAX_DYNAMIC_FEEDS_PER_REPOSITORY = 3
MAX_REPOSITORY_AGE = timedelta(days=5)
MAX_REPOSITORY_SIZE_KB = 300_000
MIN_CANDIDATE_FILE_BYTES = 500
MAX_CANDIDATE_FILE_BYTES = 6_291_456
MAX_TREE_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_GITHUB_JSON_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 3 * 1024 * 1024
MAX_URIS_PER_SOURCE = 1_000
MAX_CANDIDATES = 6_000
MAX_MANIFEST_NODES = 400
MAX_VERIFIED_NODES = 250
VERIFY_DEADLINE_SECONDS = float(os.environ.get("VERIFY_DEADLINE_SECONDS", "720"))
MANIFEST_BUCKET_LIMITS = ((0, "static", 180), (1, "static", 60), (1, "github-search", 60))
FETCH_CONCURRENCY = 6
FETCH_TIMEOUT_SECONDS = 20
API_TIMEOUT_SECONDS = 20
USER_AGENT = "MikeVPN-FeedIndexer/1.0 (bounded public-feed discovery; no traffic relay)"
STATIC_SOURCE_HOSTS = {"raw.githubusercontent.com"}
FEED_HOSTS = {"raw.githubusercontent.com", "cdn.jsdelivr.net"}
GITHUB_API_HOST = "api.github.com"
FILE_EXTENSIONS = {"", ".txt", ".sub", ".list", ".conf"}
EXCLUDED_PATH_WORDS = ("readme", "license", "requirements", "example")
FILE_SCORE_WORDS = ("vless", "white", "black", "ru", "sub", "config", "mirror", "proxy", "all", "list", "key", "node")
URI_RE = re.compile(r"(?i)vless://[^\s\"'<>`\\]+")
TRAILING_PUNCTUATION = ".,;:!?)]}" + "'\""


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


def configured_sources() -> list[dict[str, Any]]:
    """Read the APK's fixed sources, preserving its two source tiers."""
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
        # GitHub Actions supplies this short-lived token; never log or persist it.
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
    """APK-like tree filter: text/subscription files, exclude docs/examples, score names."""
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
    # Keep separators between branch/path segments, but encode spaces and other
    # reserved characters so the URL cannot change its host or path structure.
    owner = quote(owner, safe="")
    repository = quote(repository, safe="")
    branch = quote(branch, safe="/")
    path = quote(path, safe="/")
    return f"https://raw.githubusercontent.com/{owner}/{repository}/{branch}/{path}"


def discover_dynamic_sources(static_sources: list[dict[str, Any]], now: datetime | None = None) -> dict[str, Any]:
    """Mirror old APK GitHub Search -> recent repos -> recursive tree -> top files."""
    now = now or utc_now()
    if not os.environ.get("GITHUB_TOKEN", "").strip():
        # Local runs remain usable without asking for a personal access token.
        # The Actions workflow passes its built-in GITHUB_TOKEN.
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
        # Stable score order reproduces the old filename keyword ranking.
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


def _decode_text(blob: bytes) -> str:
    text = blob.decode("utf-8", errors="replace")
    if URI_RE.search(text):
        return text
    # Subscription lists may be base64-wrapped. Decode as data only; never execute it.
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
    nodes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in URI_RE.finditer(text):
        uri = match.group(0).rstrip(TRAILING_PUNCTUATION)
        try:
            parsed = urlsplit(uri)
            host = parsed.hostname
            port = parsed.port
            user_id = parsed.username
            if parsed.scheme.lower() != "vless" or not host or not port or not user_id:
                continue
            # Match the APK's dedupe key: normalized UUID + endpoint + port.
            identity = f"{host.casefold()}:{port}:{unquote(user_id).casefold()}"
            digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]
            if digest in seen:
                continue
            seen.add(digest)
            query = parse_qs(parsed.query, keep_blank_values=True)
            tag = unquote(parsed.fragment).strip()
            nodes.append({
                "id": digest,
                "name": tag[:120] if tag else f"{host}:{port}",
                "server": host,
                "port": port,
                "network": query.get("type", ["tcp"])[0][:24],
                "security": query.get("security", ["none"])[0][:24],
                "flow": query.get("flow", [""])[0][:48],
                "source": source,
                "tier": int(tier),
                "source_kind": source_kind,
                # Public URI includes credential material (UUID and transport settings).
                "uri": uri,
            })
        except (ValueError, UnicodeError):
            continue
        if len(nodes) >= MAX_URIS_PER_SOURCE:
            break
    return nodes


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
            # Do not include response bodies, full URLs or VLESS URIs in logs.
            last_error = type(exc).__name__
    return url, [], last_error or "feed_unavailable"


def select_manifest_nodes(nodes: list[dict[str, Any]], limit: int = MAX_MANIFEST_NODES) -> list[dict[str, Any]]:
    """Reserve space for both APK tiers and the dynamically discovered backup feeds."""
    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()
    for tier, source_kind, quota in MANIFEST_BUCKET_LIMITS:
        for node in nodes:
            if node.get("tier") == tier and node.get("source_kind") == source_kind:
                if node["id"] not in selected_ids:
                    selected.append(node)
                    selected_ids.add(node["id"])
                    if sum(1 for item in selected if item.get("tier") == tier and item.get("source_kind") == source_kind) >= quota:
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


def finalize_nodes(
    nodes: list[dict[str, Any]],
    verified: dict[str, int],
    alive: set[str],
    checked_at: str,
    limit: int = MAX_MANIFEST_NODES,
    verified_limit: int = MAX_VERIFIED_NODES,
) -> list[dict[str, Any]]:
    """Verified links first (fastest first), then reachable-but-unproven links as a backup tail.

    Unproven links are kept on purpose: some servers only work from inside Russian networks, which
    GitHub's runners cannot prove. The phone will still test them locally.
    """
    by_id = {node["id"]: node for node in nodes}
    proven = sorted((i for i in verified if i in by_id), key=lambda i: (verified[i], by_id[i]["tier"]))
    result: list[dict[str, Any]] = []
    for node_id in proven[:verified_limit]:
        item = dict(by_id[node_id])
        item.update({"verified": True, "latency_ms": verified[node_id], "checked_at": checked_at})
        result.append(item)
    taken = {node["id"] for node in result}
    tail_pool = [n for n in nodes if n["id"] in alive and n["id"] not in taken]
    for item in select_manifest_nodes(tail_pool, max(0, limit - len(result))):
        tail = dict(item)
        tail["verified"] = False
        result.append(tail)
    return result


async def build_manifest() -> dict[str, Any]:
    now = utc_now()
    static_sources = configured_sources()
    discovery = discover_dynamic_sources(static_sources, now)
    all_sources = static_sources + discovery["sources"]
    # Preserve tier ordering, with the APK's tier 0 first; dynamic discoveries
    # enter as tier 1 just like the old application's secondary source group.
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
            # The APK dedupes by UUID + host + port; keep the first occurrence
            # so source-tier ordering remains meaningful.
            if node["id"] not in merged:
                merged[node["id"]] = node
            if len(merged) >= MAX_CANDIDATES:
                break
        if len(merged) >= MAX_CANDIDATES:
            break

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
        "verification": verify_stats,
        "verified_count": sum(1 for node in candidates if node.get("verified")),
        "note": "Nodes with verified=true carried real HTTPS traffic through Xray-core from GitHub's network at checked_at; the rest only answered TCP. The Android client still re-verifies everything on the user's network.",
        "nodes": candidates,
    }


def main() -> int:
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    manifest = asyncio.run(build_manifest())
    temp_file = OUTPUT_FILE.with_suffix(".json.tmp")
    temp_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp_file.replace(OUTPUT_FILE)
    # Keep logs to counts only; never print source URLs, response bodies or UUIDs.
    keys = (
        "generated_at", "static_source_count", "dynamic_source_count",
        "dynamic_search_enabled", "dynamic_queries", "dynamic_repositories_scanned",
        "discovery_errors", "source_errors", "candidate_count_capped",
        "published_by_group", "verified_count", "verification",
    )
    print(json.dumps({key: manifest[key] for key in keys}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
