# Mike VPN feed-search workflow

Repo-ready skeleton that moves the old APK's feed search into GitHub Actions.

## Files

- `.github/workflows/refresh.yml` — hourly/manual workflow; uses GitHub's built-in `GITHUB_TOKEN`, no PAT.
- `vless_feed/sources.txt` — 38 static source URLs extracted from the APK, grouped tier 0/1. Their current availability and reuse terms are not verified.
- `vless_feed/scanner.py` — static fetch + bounded dynamic GitHub Search/tree discovery, parsing, dedupe, optional runner TCP prefilter, schema-v2 JSON writer.
- `vless_feed/public/nodes.json` — empty starter manifest; first Actions run fills it.
- `vless_feed/tests/test_scanner.py` — offline unit tests.

## Use

1. Create a GitHub repository and place these files at the repository root, preserving the paths shown above.
2. Review/remove source URLs that you are not authorized to fetch or republish.
3. In repository settings, allow Actions to write repository contents.
4. Run the workflow “Refresh public VLESS index” manually once; then it runs hourly on a best-effort schedule.
5. If you need a public HTTPS URL, enable GitHub Pages for the repository root and use `vless_feed/public/nodes.json`.

No credential is needed from the owner. The workflow's temporary `GITHUB_TOKEN` is supplied automatically by Actions. Do not add a personal access token to this project.

## Important

The manifest contains full VLESS URIs including UUID access material. Treat it as public/leaked if hosted in a public repository or Pages. The Action finds candidate configurations; its TCP check is only from GitHub runner egress and is not a VLESS tunnel check. The Android app must verify the full tunnel on the phone's network and choose fallbacks there.
