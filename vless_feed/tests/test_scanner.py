import base64
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from vless_feed import scanner, verify


class ScannerTests(unittest.TestCase):
    def test_extracts_and_deduplicates_by_uuid_host_port_keeping_better_variant(self):
        uri_plain = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp&security=none#node-plain"
        uri_tls = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&security=tls&sni=yandex.ru#node-tls"
        nodes = scanner.extract_uris(
            f"{uri_plain}\n{uri_tls}",
            "https://raw.githubusercontent.com/example/repo/main/list.txt",
            tier=0,
        )
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["server"], "example.com")
        self.assertEqual(nodes[0]["port"], 443)
        self.assertEqual(nodes[0]["security"], "tls")
        self.assertTrue(nodes[0]["ru_sni"])
        self.assertTrue(nodes[0]["whitelist"])
        self.assertEqual(nodes[0]["tier"], 0)

    def test_extracts_uri_with_unencoded_pipe_in_fragment(self):
        uri = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&security=reality&sni=vk.com&pbk=KEY#RU|Fast [1]"
        nodes = scanner.extract_uris(uri, "https://raw.githubusercontent.com/a/b/main/WHITE-SNI-RU-all.txt", tier=0)
        self.assertEqual(len(nodes), 1)
        self.assertTrue(nodes[0]["ru_sni"])
        self.assertTrue(nodes[0]["whitelist"])

    def test_decodes_base64_wrapped_vless_feed(self):
        uri = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp#test"
        encoded = base64.b64encode(uri.encode()).decode()
        self.assertIn("vless://", scanner._decode_text(encoded.encode()))

    def test_source_allowlist_rejects_non_allowlisted_host(self):
        with tempfile.TemporaryDirectory() as directory:
            source_file = Path(directory) / "sources.txt"
            source_file.write_text("https://example.org/nodes.txt\n", encoding="utf-8")
            with patch.object(scanner, "SOURCES_FILE", source_file):
                with self.assertRaises(ValueError):
                    scanner.configured_sources()

    def test_source_list_requires_at_least_one_enabled_url(self):
        with tempfile.TemporaryDirectory() as directory:
            source_file = Path(directory) / "sources.txt"
            source_file.write_text("# comment only\n", encoding="utf-8")
            with patch.object(scanner, "SOURCES_FILE", source_file):
                with self.assertRaises(ValueError):
                    scanner.configured_sources()

    def test_source_tier_comments_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            source_file = Path(directory) / "sources.txt"
            source_file.write_text(
                "# Tier 0\nhttps://raw.githubusercontent.com/a/a/main/a.txt\n"
                "# Tier 1\nhttps://raw.githubusercontent.com/b/b/main/b.txt\n",
                encoding="utf-8",
            )
            with patch.object(scanner, "SOURCES_FILE", source_file):
                sources = scanner.configured_sources()
        self.assertEqual([source["tier"] for source in sources], [0, 1])

    def test_candidate_file_filter_and_keyword_score(self):
        self.assertGreater(scanner._candidate_file_score("configs/vless_ru.txt", 900), 0)
        self.assertEqual(scanner._candidate_file_score("README.txt", 900), 0)
        self.assertEqual(scanner._candidate_file_score("configs/vless.json", 900), 0)
        self.assertEqual(scanner._candidate_file_score("configs/vless.txt", 499), 0)

    def test_dynamic_discovery_matches_search_and_tree_caps(self):
        now = scanner.utc_now()
        recent = scanner.iso_time(now - timedelta(days=1))
        search_hit = {
            "items": [{
                "full_name": "candidate/repo",
                "archived": False,
                "size": 1000,
                "pushed_at": recent,
                "default_branch": "main",
            }]
        }
        empty_search = {"items": []}
        tree = {"tree": [
            {"type": "blob", "path": "configs/vless_ru.txt", "size": 1200},
            {"type": "blob", "path": "README.txt", "size": 1200},
            {"type": "blob", "path": "configs/vless.json", "size": 1200},
        ]}
        with patch.dict("os.environ", {"GITHUB_TOKEN": "test-token"}):
            with patch.object(scanner, "_github_api_json", side_effect=[
                (search_hit, None), (empty_search, None), (empty_search, None), (tree, None)
            ]) as api:
                result = scanner.discover_dynamic_sources([], now)
        self.assertTrue(result["enabled"])
        self.assertEqual(result["queries"], 3)
        self.assertEqual(result["repositories"], 1)
        self.assertEqual(len(result["sources"]), 1)
        self.assertIn("candidate/repo/main/configs/vless_ru.txt", result["sources"][0]["url"])
        self.assertEqual(result["sources"][0]["tier"], 1)
        self.assertEqual(api.call_count, 4)

    def test_dynamic_discovery_skips_without_actions_token(self):
        with patch.dict("os.environ", {}, clear=True):
            result = scanner.discover_dynamic_sources([])
        self.assertFalse(result["enabled"])
        self.assertEqual(result["sources"], [])

    def test_manifest_reserves_space_for_all_source_groups(self):
        nodes = []
        for tier, source_kind, prefix, count in (
            (0, "static", "a", 250),
            (1, "static", "b", 100),
            (1, "github-search", "c", 100),
        ):
            for index in range(count):
                nodes.append({"id": f"{prefix}{index}", "tier": tier, "source_kind": source_kind})
        selected = scanner.select_manifest_nodes(nodes, 300)
        self.assertEqual(len(selected), 300)
        self.assertEqual(sum(n["source_kind"] == "static" and n["tier"] == 0 for n in selected), 180)
        self.assertEqual(sum(n["source_kind"] == "static" and n["tier"] == 1 for n in selected), 60)
        self.assertEqual(sum(n["source_kind"] == "github-search" for n in selected), 60)

    def test_finalize_puts_verified_first_sorted_by_latency(self):
        nodes = [
            {"id": "a", "tier": 0, "source_kind": "static"},
            {"id": "b", "tier": 0, "source_kind": "static"},
            {"id": "c", "tier": 1, "source_kind": "static"},
            {"id": "d", "tier": 1, "source_kind": "static"},
        ]
        result = scanner.finalize_nodes(nodes, {"c": 120, "b": 900}, {"a", "b", "c"}, "2026-01-01T00:00:00Z")
        self.assertEqual([n["id"] for n in result], ["c", "b", "a"])
        self.assertTrue(result[0]["verified"])
        self.assertEqual(result[0]["latency_ms"], 120)
        self.assertFalse(result[2]["verified"])
        self.assertNotIn("d", [n["id"] for n in result])

    def test_finalize_preserves_slow_ru_whitelist_relays_and_caps_cloudflare(self):
        nodes = []
        verified = {}
        alive = set()
        for i in range(100):
            nid = f"cf{i}"
            nodes.append({"id": nid, "tier": 0, "source_kind": "static", "cf_sni": True, "whitelist": False, "ru_sni": False, "security": "tls"})
            verified[nid] = 50 + i
            alive.add(nid)
        for i in range(15):
            nid = f"wl{i}"
            nodes.append({"id": nid, "tier": 0, "source_kind": "static", "cf_sni": False, "whitelist": True, "ru_sni": True, "security": "reality"})
            verified[nid] = 2500 + i * 100
            alive.add(nid)
        result = scanner.finalize_nodes(nodes, verified, alive, "2026-01-01T00:00:00Z", limit=40, verified_limit=30, cf_limit=10)
        ver_ids = [n["id"] for n in result if n["verified"]]
        self.assertEqual(sum(1 for i in ver_ids if i.startswith("wl")), 15)
        self.assertLessEqual(sum(1 for i in ver_ids if i.startswith("cf")), 10)

    def test_finalize_spreads_unverified_tail_across_sources(self):
        nodes = [
            {"id": f"s1-{i}", "tier": 0, "source": "https://raw.githubusercontent.com/a/r/main/BLACK.txt", "whitelist": False, "ru_sni": False}
            for i in range(20)
        ] + [
            {"id": f"s2-{i}", "tier": 0, "source": "https://raw.githubusercontent.com/b/r/main/whitelist.txt", "whitelist": True, "ru_sni": True}
            for i in range(5)
        ] + [
            {"id": f"s3-{i}", "tier": 0, "source": "https://raw.githubusercontent.com/c/r/main/ru_configs.txt", "whitelist": True, "ru_sni": False}
            for i in range(5)
        ]
        alive = {n["id"] for n in nodes}
        result = scanner.finalize_nodes(nodes, {}, alive, "2026-01-01T00:00:00Z", limit=9, verified_limit=0)
        sources_seen = {n["source"] for n in result}
        self.assertEqual(len(sources_seen), 3)

    def test_verify_config_matches_android_outbound_including_spx_and_extra(self):
        uri = (
            "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@1.2.3.4:443?security=reality&type=tcp"
            "&sni=site.example&pbk=KEY&sid=ab12&fp=firefox&flow=xtls-rprx-vision&spx=%2Fcustom#x|y"
        )
        config = verify.build_config(uri, 21000)
        outbound = config["outbounds"][0]
        reality = outbound["streamSettings"]["realitySettings"]
        self.assertEqual(reality["publicKey"], "KEY")
        self.assertEqual(reality["spiderX"], "/custom")
        self.assertEqual(outbound["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision")
        self.assertEqual(config["inbounds"][0]["port"], 21000)

        xhttp_uri = (
            "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@1.2.3.4:443?security=tls&type=xhttp"
            "&sni=cdn.example&host=TELEGRAM---SPAM&path=%2Fxp&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D"
        )
        xhttp_cfg = verify.build_config(xhttp_uri, 21001)
        xhttp_settings = xhttp_cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]
        self.assertNotIn("host", xhttp_settings)
        self.assertEqual(xhttp_settings["extra"]["scMaxEachPostBytes"], 1000000)

    def test_decodes_json_keys_feed_and_flags_cloudflare_ip(self):
        payload = (
            b'{"russia":{"best":"vless://11111111-1111-1111-1111-111111111111@104.17.145.43:443?security=tls\\u0026type=ws\\u0026sni=site.example#ru"},'
            b'"w_baltics":["vless://22222222-2222-2222-2222-222222222222@51.250.1.1:443?security=reality\\u0026type=tcp\\u0026sni=yandex.ru\\u0026pbk=K#wl"],'
            b'"germany":["vless://33333333-3333-3333-3333-333333333333@198.51.100.5:443?security=reality\\u0026type=tcp\\u0026sni=apple.com\\u0026pbk=K#de"]}'
        )
        decoded = scanner._decode_text(payload)
        nodes = {n["server"]: n for n in scanner.extract_uris(decoded, "https://raw.githubusercontent.com/tiagorrg/vless-checker/main/docs/keys.json", tier=0)}
        self.assertEqual(len(nodes), 3)
        self.assertTrue(nodes["104.17.145.43"]["cf_sni"])
        self.assertFalse(nodes["104.17.145.43"]["whitelist"])
        self.assertTrue(nodes["51.250.1.1"]["whitelist"])
        self.assertFalse(nodes["198.51.100.5"]["whitelist"])
        self.assertTrue(scanner.is_cf_ip("172.67.168.169"))
        self.assertFalse(scanner.is_cf_ip("51.250.1.1"))

    def test_verify_rejects_plain_and_unsupported_links(self):
        plain = "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@1.2.3.4:80?security=none&type=tcp"
        weird = "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@1.2.3.4:443?security=tls&type=kcp"
        self.assertIsNone(verify.build_config(plain, 21000))
        self.assertIsNone(verify.build_config(weird, 21000))


if __name__ == "__main__":
    unittest.main()
