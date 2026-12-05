# Mike VPN VLESS feed-search workflow

Repository: https://github.com/ujujkm337/mike-vpn-vless-index

This public repository moves the old APK's source-discovery logic into GitHub Actions. The manifest URL for the Android client is:

`https://raw.githubusercontent.com/ujujkm337/mike-vpn-vless-index/main/vless_feed/public/nodes.json`

## Project layout

- `.github/workflows/refresh.yml` — hourly/manual search workflow; uses GitHub's temporary `GITHUB_TOKEN`, no PAT.
- `vless_feed/sources.txt` — 38 static source URLs extracted from the APK, grouped by tier.
- `vless_feed/scanner.py` — static feed collection plus capped dynamic GitHub Search → repository tree → candidate file discovery, parsing, dedupe, and schema-v3 JSON output.
- `vless_feed/public/nodes.json` — generated public node index.
- `vless_feed/tests/test_scanner.py` — offline unit tests.

## Important

The public JSON contains full VLESS URIs and UUID access material; the repository's commit history is public too. Source URLs and node behavior have not been independently vetted. The Action finds candidate configs; full VLESS and HTTPS validation plus failover must be done by the Android app on the user's network. The workflow is not a VPN/proxy relay.
