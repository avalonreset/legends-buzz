"""Comprehensive unit tests for Jul-2026 NIP-29 extensions, mcp_map parity, routes.json, and pack.json."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import legends_buzz
from legends_buzz.api import BuzzSecurityError, BuzzValidationError, probe_relay
from legends_buzz.cli import build_parser, main as cli_main
from legends_buzz.mcp_map import (
    MCP_DOMAINS,
    OFFICIAL_MCP_SURFACES,
    mcp_domain_count,
    mcp_subcommand_count,
    query_mcp_map,
)
from legends_buzz.nip29 import (
    NIP29_KIND_EDIT_METADATA,
    NIP29_KIND_GROUP_MEMBERS,
    NIP29_KIND_GROUP_METADATA,
    NIP29_KIND_GROUP_PINNED_EVENTS,
    NIP29_KIND_JOIN_REQUEST,
    NIP29_KIND_MEMBERSHIP_DECISION,
    NIP29_KIND_UPDATE_PIN_LIST,
    _bech32_encode_tlv,
    build_join_request_event,
    build_subgroup_tree,
    build_update_pin_list_event,
    encode_naddr,
    inspect_nip29_payload,
    parse_group_members_event,
    parse_group_metadata_event,
    parse_nip11_nip29,
    parse_nip29_invite_uri,
    parse_pin_list_event,
)

SAMPLE_PUBKEY = "f87ad5a085eff18299c8409dc13be588444aa7db7d7ee41ef2de03d18f6400cb"
SAMPLE_EV_1 = "1" * 64
SAMPLE_EV_2 = "2" * 64
SAMPLE_COORD = f"30023:{SAMPLE_PUBKEY}:ops-runbook"


class Nip29PinListTests(unittest.TestCase):
    def test_parse_kind_9010_and_39005_with_e_and_a_tags(self) -> None:
        ev_9010 = build_update_pin_list_event(
            "ops-core",
            [
                ("e", SAMPLE_EV_1, "wss://buzz.example.com"),
                ("a", SAMPLE_COORD),
                {"type": "e", "event_id": SAMPLE_EV_2},
            ],
        )
        self.assertEqual(ev_9010["kind"], NIP29_KIND_UPDATE_PIN_LIST)
        parsed_9010 = parse_pin_list_event(ev_9010)
        self.assertTrue(parsed_9010["ok"])
        self.assertEqual(parsed_9010["role"], "moderation_update")
        self.assertEqual(parsed_9010["group_id"], "ops-core")
        self.assertEqual(parsed_9010["pin_count"], 3)
        self.assertEqual(parsed_9010["e_count"], 2)
        self.assertEqual(parsed_9010["a_count"], 1)
        self.assertFalse(parsed_9010["clears_pins"])
        self.assertEqual(parsed_9010["pins"][0]["relay"], "wss://buzz.example.com")
        self.assertEqual(parsed_9010["pins"][1]["kind"], 30023)
        self.assertEqual(parsed_9010["pins"][1]["pubkey"], SAMPLE_PUBKEY)
        self.assertEqual(parsed_9010["pins"][1]["identifier"], "ops-runbook")

        ev_39005 = {
            "kind": NIP29_KIND_GROUP_PINNED_EVENTS,
            "content": "",
            "tags": [
                ["d", "ops-core"],
                ["a", SAMPLE_COORD, "wss://buzz.example.com"],
                ["e", SAMPLE_EV_1],
            ],
        }
        parsed_39005 = parse_pin_list_event(ev_39005)
        self.assertTrue(parsed_39005["ok"])
        self.assertEqual(parsed_39005["role"], "relay_snapshot")
        self.assertEqual(parsed_39005["group_id"], "ops-core")
        self.assertEqual([p["type"] for p in parsed_39005["pins"]], ["a", "e"])

    def test_empty_pin_list_clears_pins_and_duplicates_flagged(self) -> None:
        empty_ev = build_update_pin_list_event("ops-core", [])
        parsed_empty = parse_pin_list_event(empty_ev)
        self.assertTrue(parsed_empty["clears_pins"])
        self.assertEqual(parsed_empty["pin_count"], 0)

        dup_ev = {
            "kind": NIP29_KIND_GROUP_PINNED_EVENTS,
            "tags": [["d", "ops-core"], ["e", SAMPLE_EV_1], ["e", SAMPLE_EV_1]],
        }
        parsed_dup = parse_pin_list_event(dup_ev)
        self.assertEqual(parsed_dup["duplicate_refs"], [f"e:{SAMPLE_EV_1}"])

    def test_pin_list_validation_rejects_malformed_inputs(self) -> None:
        # Missing group tag (h for 9010, d for 39005)
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 9010, "tags": [["d", "wrong-tag-name"], ["e", SAMPLE_EV_1]]})
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 39005, "tags": [["h", "wrong-tag-name"], ["e", SAMPLE_EV_1]]})
        # Bad e tag (not 64 hex)
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 9010, "tags": [["h", "ops"], ["e", "not-hex"]]})
        # Bad a tag coordinate
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 39005, "tags": [["d", "ops"], ["a", "30023:shortpk:slug"]]})
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 39005, "tags": [["d", "ops"], ["a", "99999:" + SAMPLE_PUBKEY + ":slug"]]})
        # Unsupported kind
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 9, "tags": [["h", "ops"]]})


class Nip29SubgroupBannerAndHiddenTests(unittest.TestCase):
    def test_parse_group_metadata_banner_hidden_and_subgroups(self) -> None:
        root_ev = {
            "kind": NIP29_KIND_GROUP_METADATA,
            "tags": [
                ["d", "tech"],
                ["name", "Tech"],
                ["about", "Engineering umbrella"],
                ["picture", "https://buzz.example.com/icon.png"],
                ["banner", "https://buzz.example.com/banner.png"],
                ["private"],
                ["closed"],
                ["hidden"],
                ["child", "nostr"],
                ["child", "rust"],
            ],
        }
        parsed_root = parse_group_metadata_event(root_ev)
        self.assertTrue(parsed_root["ok"])
        self.assertEqual(parsed_root["banner"], "https://buzz.example.com/banner.png")
        self.assertTrue(parsed_root["hidden"])
        self.assertFalse(parsed_root["metadata_visible_to_non_members"])
        self.assertTrue(parsed_root["is_root"])
        self.assertFalse(parsed_root["is_subgroup"])
        self.assertEqual(parsed_root["children"], ["nostr", "rust"])
        self.assertFalse(parsed_root["membership_inherited"])
        self.assertFalse(parsed_root["admin_roles_inherited"])

        edit_ev = {
            "kind": NIP29_KIND_EDIT_METADATA,
            "tags": [
                ["h", "nostr"],
                ["name", "Nostr"],
                ["parent", "tech"],
                ["child", "nip29"],
            ],
        }
        parsed_edit = parse_group_metadata_event(edit_ev)
        self.assertFalse(parsed_edit["hidden"])
        self.assertTrue(parsed_edit["metadata_visible_to_non_members"])
        self.assertEqual(parsed_edit["parent"], "tech")
        self.assertEqual(parsed_edit["children"], ["nip29"])
        self.assertTrue(parsed_edit["is_subgroup"])

    def test_group_metadata_rejects_cycles_multiple_parents_and_bad_banner(self) -> None:
        # Multiple parent tags forbidden
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event(
                {"kind": 39000, "tags": [["d", "sub"], ["parent", "a"], ["parent", "b"]]}
            )
        # Self-reference parent cycle
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event({"kind": 39000, "tags": [["d", "sub"], ["parent", "sub"]]})
        # Self-reference child cycle
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event({"kind": 39000, "tags": [["d", "sub"], ["child", "sub"]]})
        # Direct 2-cycle (parent also listed as child)
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event(
                {"kind": 39000, "tags": [["d", "sub"], ["parent", "root"], ["child", "root"]]}
            )
        # Unsafe banner URL schemes
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event(
                {"kind": 39000, "tags": [["d", "sub"], ["banner", "javascript:alert(1)"]]}
            )
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event(
                {"kind": 39000, "tags": [["d", "sub"], ["banner", "https://user:pass@evil.example.com/b.png"]]}
            )

    def test_display_url_requires_https_and_blocks_ssrf_and_non_global_ips(self) -> None:
        # Valid public HTTPS hostname and public global IP pass for banner and picture
        ok_ev = parse_group_metadata_event(
            {
                "kind": 39000,
                "tags": [
                    ["d", "pub-ok"],
                    ["banner", "https://cdn.example.com/banner.png"],
                    ["picture", "https://93.184.216.34/icon.png"],
                ],
            }
        )
        self.assertTrue(ok_ev["ok"])
        self.assertEqual(ok_ev["banner"], "https://cdn.example.com/banner.png")
        self.assertEqual(ok_ev["picture"], "https://93.184.216.34/icon.png")

        bad_urls = [
            "http://cdn.example.com/banner.png",
            "http://127.0.0.1/evil.png",
            "https://127.0.0.1/evil.png",
            "https://127.255.255.254/evil.png",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/evil.png",
            "https://[fe80::1]/evil.png",
            "https://[::]/evil.png",
            "https://[::ffff:127.0.0.1]/evil.png",
            "https://[::ffff:169.254.169.254]/evil.png",
            "https://[::ffff:10.0.0.1]/evil.png",
            "https://10.0.0.1/internal.png",
            "https://172.16.0.1/internal.png",
            "https://192.168.1.1/internal.png",
            "https://100.64.0.1/cgnat.png",
            "https://0.0.0.0/unspec.png",
            "https://localhost/evil.png",
            "https://sub.localhost/evil.png",
            "https://localhost./evil.png",
            "https://printer.local/evil.png",
            "https://printer.local./evil.png",
            "https://user:pass@cdn.example.com/banner.png",
            "https://:@cdn.example.com/banner.png",
            "https://cdn.example.com/banner.png\r\nX-Evil: 1",
            "https://cdn.example.com/banner.png\n",
            "https://cdn.example.com/bad path.png",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://2130706433/decimal-loopback.png",
            "https://0x7f000001/hex-loopback.png",
            "https://127.1/short-loopback.png",
        ]
        for field in ("banner", "picture"):
            for bad_url in bad_urls:
                with self.subTest(field=field, url=bad_url):
                    with self.assertRaises(BuzzValidationError):
                        parse_group_metadata_event(
                            {"kind": 39000, "tags": [["d", "g1"], [field, bad_url]]}
                        )

    def test_group_metadata_rejects_contradictory_flags(self) -> None:
        contradictions = [
            [["d", "g1"], ["public"], ["private"]],
            [["d", "g1"], ["open"], ["closed"]],
            [["d", "g1"], ["restricted"], ["unrestricted"]],
        ]
        for tags in contradictions:
            with self.subTest(tags=tags):
                with self.assertRaises(BuzzValidationError):
                    parse_group_metadata_event({"kind": 39000, "tags": tags})

    def test_build_subgroup_tree_valid_cycle_dangling_and_asymmetry(self) -> None:
        valid_tree = build_subgroup_tree(
            [
                {"kind": 39000, "tags": [["d", "tech"], ["name", "Tech"], ["child", "nostr"]]},
                {"kind": 39000, "tags": [["d", "nostr"], ["name", "Nostr"], ["parent", "tech"], ["child", "nip29"]]},
                {"kind": 39000, "tags": [["d", "nip29"], ["name", "NIP-29"], ["parent", "nostr"]]},
            ]
        )
        self.assertTrue(valid_tree["ok"])
        self.assertEqual(valid_tree["roots"], ["tech"])
        self.assertEqual(valid_tree["children_by_parent"]["tech"], ["nostr"])
        self.assertEqual(valid_tree["children_by_parent"]["nostr"], ["nip29"])
        self.assertEqual(valid_tree["cycles"], [])
        self.assertFalse(valid_tree["membership_inherited"])

        # 3-node cycle A -> B -> C -> A
        cyclic_tree = build_subgroup_tree(
            [
                {"kind": 39000, "tags": [["d", "a"], ["parent", "c"], ["child", "b"]]},
                {"kind": 39000, "tags": [["d", "b"], ["parent", "a"], ["child", "c"]]},
                {"kind": 39000, "tags": [["d", "c"], ["parent", "b"], ["child", "a"]]},
            ]
        )
        self.assertFalse(cyclic_tree["ok"])
        self.assertEqual(len(cyclic_tree["cycles"]), 1)

        # Dangling parent and asymmetry
        broken_tree = build_subgroup_tree(
            [
                {"kind": 39000, "tags": [["d", "root"], ["child", "ghost"]]},
                {"kind": 39000, "tags": [["d", "orphan"], ["parent", "missing"]]},
            ]
        )
        self.assertFalse(broken_tree["ok"])
        self.assertEqual(len(broken_tree["dangling_parents"]), 1)
        self.assertEqual(len(broken_tree["asymmetries"]), 1)

    def test_nip11_nip29_subgroups_advertisement_and_probe_relay(self) -> None:
        caps_yes = parse_nip11_nip29({"supported_nips": [1, 11, 29], "nip29": {"subgroups": True}})
        self.assertTrue(caps_yes["supported"])
        self.assertTrue(caps_yes["subgroups"])

        caps_no = parse_nip11_nip29({"supported_nips": [1, 11, 29]})
        self.assertTrue(caps_no["supported"])
        self.assertFalse(caps_no["subgroups"])

        fake_public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

        def fake_http_get(url, headers=None, **kwargs):
            if url.endswith("/_readiness"):
                return {
                    "ok": True,
                    "status": 200,
                    "elapsed_ms": 5.0,
                    "body": "ok",
                    "content_type": "text/plain",
                    "headers": {"access-control-allow-origin": "tauri://localhost"},
                }
            if url.endswith("/health"):
                return {
                    "ok": True,
                    "status": 200,
                    "elapsed_ms": 4.0,
                    "body": "ok",
                    "content_type": "text/plain",
                    "headers": {},
                }
            if headers and headers.get("Accept") == "application/nostr+json":
                doc = {
                    "name": "Buzz Test Relay",
                    "supported_nips": [1, 11, 29, 42],
                    "nip29": {"subgroups": True},
                    "limitation": {"auth_required": True, "restricted_writes": True},
                }
                return {
                    "ok": True,
                    "status": 200,
                    "elapsed_ms": 6.0,
                    "body": json.dumps(doc),
                    "content_type": "application/nostr+json",
                    "headers": {},
                }
            return {
                "ok": True,
                "status": 200,
                "elapsed_ms": 5.0,
                "body": "<html>invite</html>",
                "content_type": "text/html",
                "headers": {"content-security-policy": "default-src 'self'"},
            }

        fake_ws = {"ok": True, "status": 101, "elapsed_ms": 7.0, "accept_verified": True, "detail": "HTTP/1.1 101"}
        with (
            mock.patch("socket.getaddrinfo", return_value=fake_public),
            mock.patch("legends_buzz.api._http_get", side_effect=fake_http_get),
            mock.patch("legends_buzz.api._probe_pairing_websocket", return_value=fake_ws),
        ):
            res = probe_relay("https://buzz.example.com")
            self.assertTrue(res["healthy"])
            self.assertTrue(res["nip11"]["supports_nip29_subgroups"])
            self.assertTrue(res["nip11"]["nip29"]["subgroups"])


class Nip29InviteUriTests(unittest.TestCase):
    def test_valid_naddr_with_and_without_invite_suffix(self) -> None:
        base_naddr = encode_naddr(
            identifier="ops-room",
            pubkey_hex=SAMPLE_PUBKEY,
            kind=39000,
            relays=["wss://buzz.example.com"],
        )
        parsed_plain = parse_nip29_invite_uri(base_naddr)
        self.assertTrue(parsed_plain["ok"])
        self.assertEqual(parsed_plain["group_id"], "ops-room")
        self.assertEqual(parsed_plain["author"], SAMPLE_PUBKEY)
        self.assertEqual(parsed_plain["kind"], 39000)
        self.assertEqual(parsed_plain["relays"], ["wss://buzz.example.com"])
        self.assertIsNone(parsed_plain["invite_code"])
        self.assertEqual(parsed_plain["join_request_kind"], NIP29_KIND_JOIN_REQUEST)
        self.assertEqual(parsed_plain["join_request_tags"], [["h", "ops-room"]])

        uri_with_invite = encode_naddr(
            identifier="ops-room",
            pubkey_hex=SAMPLE_PUBKEY,
            kind=39000,
            relays=["wss://buzz.example.com"],
            invite_code="inv_2026-ALPHA_99",
        )
        self.assertIn("?invite=inv_2026-ALPHA_99", uri_with_invite)

        parsed_inv = parse_nip29_invite_uri(uri_with_invite)
        self.assertTrue(parsed_inv["ok"])
        self.assertEqual(parsed_inv["invite_code"], "inv_2026-ALPHA_99")
        self.assertEqual(parsed_inv["join_request_tags"], [["h", "ops-room"], ["code", "inv_2026-ALPHA_99"]])

        # nostr: prefix and uppercase Bech32 prefix (valid BIP-173 all-uppercase)
        parsed_prefixed = parse_nip29_invite_uri("nostr:" + base_naddr.upper() + "?invite=TOKEN-42")
        self.assertEqual(parsed_prefixed["group_id"], "ops-room")
        self.assertEqual(parsed_prefixed["invite_code"], "TOKEN-42")

        join_ev = build_join_request_event("ops-room", invite_code=parsed_inv["invite_code"], reason="onboarding")
        self.assertEqual(join_ev["kind"], 9021)
        self.assertEqual(join_ev["tags"], [["h", "ops-room"], ["code", "inv_2026-ALPHA_99"]])

    def test_malicious_and_malformed_invite_uris_rejected(self) -> None:
        valid_naddr = encode_naddr("ops-room", SAMPLE_PUBKEY, 39000, ["wss://buzz.example.com"])
        # Corrupt last checksum char on naddr
        bad_char = "q" if valid_naddr[-1] != "q" else "p"
        corrupted_naddr = valid_naddr[:-1] + bad_char

        malicious_inputs = [
            "",
            "   ",
            corrupted_naddr + "?invite=validcode",  # invalid BIP-173 checksum
            valid_naddr[:10].upper() + valid_naddr[10:] + "?invite=validcode",  # mixed-case Bech32
            "npub1lpadtgy9alcc9xwggzwuzwl93pzy4f7m04lwg8hjmcparrmyqr9ss7hkse?invite=abc",  # wrong HRP
            valid_naddr + "?",  # empty query
            valid_naddr + "?invite=",  # empty invite code
            valid_naddr + "?invite=abc&invite=def",  # duplicate invite param
            valid_naddr + "?invite=abc?invite=def",  # multiple '?'
            valid_naddr + "?invite=abc&role=admin",  # unexpected extra query param
            valid_naddr + "?code=abc",  # wrong query param name
            valid_naddr + "?invite=abc#frag",  # fragment injection
            valid_naddr + "?invite=abc%0d%0aX-Injected:1",  # CRLF injection
            valid_naddr + "?invite=abc;rm+-rf+/",  # shell metacharacter
            valid_naddr + "?invite=<script>alert(1)</script>",  # XSS / angle brackets
            valid_naddr + "?invite=../etc/passwd",  # traversal sequence
            valid_naddr + "?invite=has%20space",  # whitespace in code
            valid_naddr + "?invite=" + ("A" * 257),  # oversized code
            valid_naddr + "\n?invite=abc",  # raw newline
        ]
        for bad in malicious_inputs:
            with self.subTest(uri=bad[:80]):
                with self.assertRaises(BuzzValidationError):
                    parse_nip29_invite_uri(bad)

    def test_nip19_tlv_relays_and_pin_list_relay_hints_validated(self) -> None:
        bad_relays = [
            "javascript:alert(1)",
            "data:text/plain,evil",
            "http://127.0.0.1:8080\r\nX-Evil: 1",
            "http://buzz.example.com",
            "https://buzz.example.com",
            "ws://buzz.example.com",
            "wss://buzz.example.com\r\nX-Evil: 1",
            "wss://buzz.example.com\n",
            "wss://buzz.example.com/bad space",
            "wss://buzz.example.com#frag",
            "wss://user:pass@buzz.example.com",
            "wss://localhost",
            "wss://sub.localhost",
            "wss://relay.local",
            "wss://127.0.0.1",
            "wss://169.254.169.254",
            "wss://10.0.0.1",
            "wss://172.16.0.1",
            "wss://192.168.1.1",
            "wss://0.0.0.0",
            "wss://[::1]",
            "wss://[::ffff:127.0.0.1]",
        ]
        import struct as _struct

        for bad_relay in bad_relays:
            with self.subTest(tlv_relay=bad_relay):
                # Build raw NIP-19 TLV bytes directly so trailing control/whitespace chars are preserved
                d_bytes = b"ops-room"
                r_bytes = bad_relay.encode("utf-8")
                pk_bytes = bytes.fromhex(SAMPLE_PUBKEY)
                raw_tlv = (
                    bytes([0, len(d_bytes)])
                    + d_bytes
                    + bytes([1, len(r_bytes)])
                    + r_bytes
                    + bytes([2, len(pk_bytes)])
                    + pk_bytes
                    + bytes([3, 4])
                    + _struct.pack(">I", 39000)
                )
                malicious_uri = _bech32_encode_tlv("naddr", raw_tlv)
                with self.assertRaises(BuzzValidationError):
                    parse_nip29_invite_uri(malicious_uri)

            with self.subTest(pin_e_relay=bad_relay):
                with self.assertRaises(BuzzValidationError):
                    parse_pin_list_event(
                        {"kind": 9010, "tags": [["h", "ops"], ["e", SAMPLE_EV_1, bad_relay]]}
                    )

            with self.subTest(pin_a_relay=bad_relay):
                with self.assertRaises(BuzzValidationError):
                    parse_pin_list_event(
                        {"kind": 39005, "tags": [["d", "ops"], ["a", SAMPLE_COORD, bad_relay]]}
                    )

        # Empty string relay placeholder in pin-list tag index 2 remains valid (relay: None)
        placeholder = parse_pin_list_event(
            {"kind": 9010, "tags": [["h", "ops"], ["e", SAMPLE_EV_1, ""], ["a", SAMPLE_COORD, ""]]}
        )
        self.assertTrue(placeholder["ok"])
        self.assertIsNone(placeholder["pins"][0]["relay"])
        self.assertIsNone(placeholder["pins"][1]["relay"])

        # Whitespace-only or control-only relay hint is rejected
        for ws_relay in ("   ", "\r\n"):
            with self.assertRaises(BuzzValidationError):
                parse_pin_list_event({"kind": 9010, "tags": [["h", "ops"], ["e", SAMPLE_EV_1, ws_relay]]})

        # Builder also rejects invalid relay hints
        with self.assertRaises(BuzzValidationError):
            build_update_pin_list_event("ops", [("e", SAMPLE_EV_1, "javascript:alert(1)")])

    def test_invite_uri_rejects_non_39000_naddr(self) -> None:
        article_naddr = encode_naddr(
            identifier="longform-article",
            pubkey_hex=SAMPLE_PUBKEY,
            kind=30023,
            relays=["wss://buzz.example.com"],
        )
        article_with_invite = encode_naddr(
            identifier="longform-article",
            pubkey_hex=SAMPLE_PUBKEY,
            kind=30023,
            relays=["wss://buzz.example.com"],
            invite_code="INV-2026",
        )
        for bad_uri in (article_naddr, article_with_invite):
            with self.subTest(uri=bad_uri[:60]):
                with self.assertRaises(BuzzValidationError):
                    parse_nip29_invite_uri(bad_uri)

        err_buf = io.StringIO()
        with mock.patch("sys.stderr", err_buf):
            rc = cli_main(["nip29-inspect", "--invite-uri", article_with_invite])
        self.assertEqual(rc, 2)
        self.assertIn("BuzzValidationError", err_buf.getvalue())

    def test_cli_nip29_inspect_invite_and_events(self) -> None:
        uri = encode_naddr("ops-room", SAMPLE_PUBKEY, 39000, ["wss://buzz.example.com"], invite_code="ABC-123")
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cli_main(["nip29-inspect", "--invite-uri", uri])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["group_id"], "ops-room")
        self.assertEqual(parsed["invite_code"], "ABC-123")

        ev = build_update_pin_list_event("ops-room", [("e", SAMPLE_EV_1), ("a", SAMPLE_COORD)])
        buf2 = io.StringIO()
        with mock.patch("sys.stdout", buf2):
            rc2 = cli_main(["nip29-inspect", "--event-json", json.dumps(ev)])
        self.assertEqual(rc2, 0)
        parsed2 = json.loads(buf2.getvalue())
        self.assertEqual(parsed2["pin_count"], 2)
        self.assertEqual(parsed2["a_count"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            ev_file = Path(tmp) / "tree.json"
            ev_file.write_text(
                json.dumps(
                    [
                        {"kind": 39000, "tags": [["d", "root"], ["child", "sub"]]},
                        {"kind": 39000, "tags": [["d", "sub"], ["parent", "root"]]},
                    ]
                ),
                encoding="utf-8",
            )
            buf3 = io.StringIO()
            with mock.patch("sys.stdout", buf3):
                rc3 = cli_main(["nip29-inspect", "--event-file", str(ev_file)])
            self.assertEqual(rc3, 0)
            parsed3 = json.loads(buf3.getvalue())
            self.assertTrue(parsed3["ok"])
            self.assertEqual(parsed3["roots"], ["root"])

        # Missing required input flag returns exit code 2
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli_main(["nip29-inspect"]), 2)
        # Direct inspect_nip29_payload rejects unknown kind
        with self.assertRaises(BuzzValidationError):
            inspect_nip29_payload({"kind": 1, "tags": []})


class NipMaAndBuzzGroupsTests(unittest.TestCase):
    def test_parse_group_metadata_membership_authority_valid_and_invalid(self) -> None:
        ma_pk = "a" * 64
        ev = {
            "kind": NIP29_KIND_GROUP_METADATA,
            "tags": [
                ["d", "auth-room"],
                ["name", "Authority Room"],
                ["membership_authority", ma_pk.upper()],
            ],
        }
        parsed = parse_group_metadata_event(ev)
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["nip_ma_enabled"])
        self.assertEqual(parsed["membership_authority"], ma_pk)
        self.assertEqual(NIP29_KIND_MEMBERSHIP_DECISION, 9023)

        # Invalid pubkey, duplicate membership_authority, or kind:9002 edit-metadata rejected
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event({"kind": 9002, "tags": [["h", "ops"], ["membership_authority", ma_pk]]})
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event({"kind": 39000, "tags": [["d", "g1"], ["membership_authority", "not-hex"]]})
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event({"kind": 39000, "tags": [["d", "g1"], ["membership_authority"]]})
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event(
                {
                    "kind": 39000,
                    "tags": [["d", "g1"], ["membership_authority", ma_pk], ["membership_authority", "b" * 64]],
                }
            )

    def test_parse_group_members_event_nip_ma_authority_signed_and_mismatch(self) -> None:
        ma_pk = "c" * 64
        relay_pk = "d" * 64
        member_pk = "e" * 64

        ev_ok = {
            "kind": NIP29_KIND_GROUP_MEMBERS,
            "pubkey": ma_pk,
            "tags": [
                ["d", "auth-room"],
                ["membership_authority", ma_pk],
                ["p", member_pk, "admin"],
            ],
        }
        parsed_ok = inspect_nip29_payload(ev_ok)
        self.assertTrue(parsed_ok["ok"])
        self.assertTrue(parsed_ok["nip_ma_enabled"])
        self.assertTrue(parsed_ok["authority_signed"])
        self.assertFalse(parsed_ok["authority_mismatch"])
        self.assertEqual(parsed_ok["member_count"], 1)
        self.assertEqual(parsed_ok["members"][0]["roles"], ["admin"])

        # Valid NIP-MA authority handoff (A -> B) without --expected-authority succeeds
        ev_handoff = {
            "kind": NIP29_KIND_GROUP_MEMBERS,
            "pubkey": relay_pk,
            "tags": [
                ["d", "auth-room"],
                ["membership_authority", ma_pk],
                ["p", member_pk],
            ],
        }
        parsed_handoff = parse_group_members_event(ev_handoff)
        self.assertTrue(parsed_handoff["ok"])
        self.assertTrue(parsed_handoff["nip_ma_enabled"])
        self.assertEqual(parsed_handoff["authority_transition"], "handoff_or_upgrade")
        self.assertEqual(parsed_handoff["next_membership_authority"], ma_pk)
        self.assertFalse(parsed_handoff["authority_mismatch"])

        # Valid NIP-MA handoff back to relay via ["membership_authority", "none"]
        ev_none = {
            "kind": NIP29_KIND_GROUP_MEMBERS,
            "pubkey": ma_pk,
            "tags": [
                ["d", "auth-room"],
                ["membership_authority", "none"],
                ["p", member_pk],
            ],
        }
        parsed_none = parse_group_members_event(ev_none, expected_authority=ma_pk)
        self.assertTrue(parsed_none["ok"])
        self.assertTrue(parsed_none["nip_ma_enabled"])
        self.assertTrue(parsed_none["authority_signed"])
        self.assertFalse(parsed_none["authority_mismatch"])
        self.assertEqual(parsed_none["authority_transition"], "handoff_to_relay")
        self.assertEqual(parsed_none["membership_authority"], "none")

        # Expected-authority mismatch returns ok=False and CLI exit 1
        parsed_bad = parse_group_members_event(ev_handoff, expected_authority=ma_pk)
        self.assertFalse(parsed_bad["ok"])
        self.assertFalse(parsed_bad["authority_signed"])
        self.assertTrue(parsed_bad["authority_mismatch"])

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cli_main(
                [
                    "nip29-inspect",
                    "--event-json",
                    json.dumps(ev_handoff),
                    "--expected-authority",
                    ma_pk,
                ]
            )
        self.assertEqual(rc, 1)
        self.assertTrue(json.loads(buf.getvalue())["authority_mismatch"])

        # Expected-authority match on untagged NIP-MA roster with valid_until/community passes
        ev_untagged_ma = {
            "kind": NIP29_KIND_GROUP_MEMBERS,
            "pubkey": ma_pk,
            "tags": [
                ["d", "auth-room"],
                ["community", "ops"],
                ["valid_until", "1893456000"],
                ["p", member_pk, "", "member"],
            ],
        }
        parsed_untagged = inspect_nip29_payload(ev_untagged_ma, expected_authority=ma_pk)
        self.assertTrue(parsed_untagged["ok"])
        self.assertTrue(parsed_untagged["nip_ma_enabled"])
        self.assertTrue(parsed_untagged["authority_signed"])
        self.assertEqual(parsed_untagged["community"], "ops")
        self.assertEqual(parsed_untagged["valid_until"], "1893456000")

        # Standard kind:39002 without membership_authority passes cleanly
        ev_plain = {
            "kind": NIP29_KIND_GROUP_MEMBERS,
            "pubkey": relay_pk,
            "tags": [["d", "plain-room"], ["p", member_pk]],
        }
        parsed_plain = parse_group_members_event(ev_plain)
        self.assertTrue(parsed_plain["ok"])
        self.assertFalse(parsed_plain["nip_ma_enabled"])

        # Malformed kind:39002 rejected
        with self.assertRaises(BuzzValidationError):
            parse_group_members_event({"kind": 39002, "tags": [["p", member_pk]]})
        with self.assertRaises(BuzzValidationError):
            parse_group_members_event({"kind": 39002, "tags": [["d", "r1"], ["p", "short"]]})
        with self.assertRaises(BuzzValidationError):
            parse_group_members_event({"kind": 39002, "pubkey": "bad", "tags": [["d", "r1"]]})

    def test_nip11_buzz_groups_and_probe_relay_open_edge(self) -> None:
        self.assertTrue(parse_nip11_nip29({"supported_nips": [1, 29, "buzz-groups"]})["buzz_groups"])
        self.assertTrue(
            parse_nip11_nip29({"supported_extensions": ["nip-er", "buzz-groups", "buzz-push-v1"]})["buzz_groups"]
        )
        self.assertTrue(
            parse_nip11_nip29({"supported_extensions": ["buzz-membership-authority"]})["membership_authority"]
        )
        self.assertFalse(
            parse_nip11_nip29({"supported_extensions": ["buzz-groups"]})["membership_authority"]
        )
        self.assertTrue(parse_nip11_nip29({"extensions": ["buzz-groups"]})["buzz_groups"])
        self.assertTrue(parse_nip11_nip29({"buzz": {"groups": True}})["buzz_groups"])
        self.assertFalse(parse_nip11_nip29({"supported_nips": [1, 11, 29]})["buzz_groups"])
        self.assertFalse(
            parse_nip11_nip29({"supported_extensions": ["nip-er", "buzz-push-v1"]})["buzz_groups"]
        )

        fake_public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        fake_ws = {"ok": True, "status": 101, "elapsed_ms": 5.0, "accept_verified": True, "detail": "HTTP/1.1 101"}

        def fake_http_get_redirect_open(url, headers=None, **kwargs):
            if url.endswith("/_readiness"):
                return {
                    "ok": True,
                    "status": 200,
                    "elapsed_ms": 5.0,
                    "body": "ok",
                    "content_type": "text/plain",
                    "headers": {"access-control-allow-origin": "tauri://localhost"},
                }
            if url.endswith("/health"):
                return {"ok": True, "status": 200, "elapsed_ms": 4.0, "body": "ok", "content_type": "text/plain", "headers": {}}
            if headers and headers.get("Accept") == "application/nostr+json":
                doc = {
                    "name": "Buzz 1.0.21 Relay",
                    "supported_nips": [1, 11, 29, 42],
                    "extensions": ["buzz-groups"],
                    "nip29": {"subgroups": True},
                }
                return {"ok": True, "status": 200, "elapsed_ms": 5.0, "body": json.dumps(doc), "content_type": "application/nostr+json", "headers": {}}
            if url.endswith("/open/"):
                raise BuzzSecurityError("Refusing HTTP redirect (302) from https://buzz.example.com/open/")
            return {
                "ok": True,
                "status": 200,
                "elapsed_ms": 5.0,
                "body": "<html>invite</html>",
                "content_type": "text/html",
                "headers": {"content-security-policy": "default-src 'self'"},
            }

        with (
            mock.patch("socket.getaddrinfo", return_value=fake_public),
            mock.patch("legends_buzz.api._http_get", side_effect=fake_http_get_redirect_open),
            mock.patch("legends_buzz.api._probe_pairing_websocket", return_value=fake_ws),
        ):
            res = probe_relay("https://buzz.example.com")
            self.assertTrue(res["healthy"])
            self.assertTrue(res["nip11"]["supports_buzz_groups"])
            self.assertTrue(res["production_surfaces"]["open_edge"]["redirect_blocked"])
            self.assertFalse(res["production_surfaces"]["open_edge"]["ok"])


class ContractAndIntegrityTests(unittest.TestCase):
    def test_mcp_map_count_consistency_across_docs_and_routes(self) -> None:
        domains = mcp_domain_count()
        subcommands = mcp_subcommand_count()
        self.assertEqual(domains, len(MCP_DOMAINS))
        self.assertEqual(subcommands, sum(len(d["subcommands"]) for d in MCP_DOMAINS))
        self.assertEqual(domains, 30)
        self.assertEqual(subcommands, 149)

        domain_names = {d["domain"] for d in MCP_DOMAINS}
        self.assertIn("groups", domain_names)
        self.assertIn("gov", domain_names)
        self.assertIn("raw", domain_names)
        self.assertIn("channel_templates", domain_names)

        surface_names = {s["name"] for s in OFFICIAL_MCP_SURFACES}
        self.assertIn("buzz-mcp", surface_names)
        self.assertIn("buzz-dev-mcp", surface_names)
        self.assertIn("buzz-native", surface_names)

        # Verify README, AGENT-RECIPE, and wiki do not retain stale counts
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        recipe = (REPO_ROOT / "docs" / "AGENT-RECIPE.md").read_text(encoding="utf-8")
        wiki_map = (REPO_ROOT / "wiki" / "mcp-to-cli-complete-map.md").read_text(encoding="utf-8")

        self.assertIn(f"{domains} command domains", readme)
        self.assertIn(f"{domains}%20domains", readme)
        self.assertIn(f"{subcommands} subcommands", readme)
        self.assertNotIn("134 subcommands", readme)
        self.assertNotIn("108 subcommands", readme)
        self.assertNotIn("28 domains", readme)
        self.assertNotIn("28 command domains", readme)
        self.assertNotIn("26 domains", readme)
        self.assertNotIn("26 command domains", readme)
        self.assertIn("Agent setup (via `cto-legends`)", readme)
        # Evergreen README rule: never hardcode module version in README.md
        self.assertNotIn(legends_buzz.__version__, readme)

        self.assertIn(f"{domains} Buzz command domains and {subcommands} subcommands", recipe)
        self.assertNotIn("134 subcommands", recipe)
        self.assertNotIn("108 subcommands", recipe)
        self.assertIn(f"{domains} Command Domains ({subcommands} Subcommands)", wiki_map)

        # Verify query_mcp_map reports exact counts
        full = query_mcp_map()
        self.assertEqual(full["domain_count"], domains)
        self.assertEqual(full["subcommand_count"], subcommands)

    def test_routes_json_covers_all_cli_commands_and_safety_classes(self) -> None:
        routes_path = REPO_ROOT / "routes.json"
        self.assertTrue(routes_path.is_file(), "routes.json must exist at repo root")
        data = json.loads(routes_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "legends.routes/v1")
        self.assertEqual(data["module"], "legends-buzz")
        self.assertEqual(data["version"], legends_buzz.__version__)
        self.assertEqual(data["mcp_catalog"]["domain_count"], mcp_domain_count())
        self.assertEqual(data["mcp_catalog"]["subcommand_count"], mcp_subcommand_count())

        routes = data["routes"]
        self.assertGreaterEqual(len(routes), 15)
        allowed_classes = {"read_only", "preview", "mutation"}
        seen_classes = set()
        route_base_commands = set()
        for entry in routes:
            sc = entry["safety_class"]
            self.assertIn(sc, allowed_classes)
            seen_classes.add(sc)
            self.assertEqual(bool(entry["mutating"]), sc == "mutation")
            if sc == "mutation":
                self.assertTrue(entry["preview_first"])
                self.assertTrue(entry["requires_confirm_plan"])
            base_cmd = entry["command"].split()[0]
            route_base_commands.add(base_cmd)

        self.assertEqual(seen_classes, allowed_classes)

        # Every argparse subcommand must be covered in routes.json
        parser = build_parser()
        subparsers_actions = [
            action for action in parser._actions if getattr(action, "choices", None) and action.dest == "command"
        ]
        self.assertEqual(len(subparsers_actions), 1)
        cli_commands = set(subparsers_actions[0].choices.keys())
        self.assertEqual(cli_commands - route_base_commands, set())

    def test_pack_json_version_and_sha256_integrity(self) -> None:
        pack_path = REPO_ROOT / "knowledge" / "buzz" / "pack.json"
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
        self.assertEqual(pack["schema"], "legends.knowledge-pack/v1")
        self.assertEqual(pack["module"], "legends-buzz")
        self.assertEqual(pack["version"], legends_buzz.__version__)
        vault_dir = pack_path.parent / "vault"
        self.assertGreaterEqual(len(pack["files"]), 13)
        for item in pack["files"]:
            target = vault_dir / item["path"]
            self.assertTrue(target.is_file(), f"Missing vault file: {item['path']}")
            raw = target.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF found in vault file: {item['path']}")
            actual_sha = hashlib.sha256(raw).hexdigest()
            self.assertEqual(actual_sha, item["sha256"], f"SHA-256 mismatch for {item['path']}")

        # Verify vault sources.md documents v1.0.21, b396029f, desktop-v0.5.30, buzz-mcp, buzz-native, and 30 Block NIPs
        sources_txt = (vault_dir / "sources.md").read_text(encoding="utf-8")
        self.assertIn("v1.0.21", sources_txt)
        self.assertIn("b396029f", sources_txt)
        self.assertIn("desktop-v0.5.30", sources_txt)
        self.assertIn("dist-buzz-mcp/buzz-mcp.mjs", sources_txt)
        self.assertIn("native-mcp-client.mjs", sources_txt)
        self.assertIn("buzz-dev-mcp", sources_txt)
        for nip in (
            "NIP-AA",
            "NIP-AE",
            "NIP-B7-labels",
            "NIP-FI",
            "NIP-GG",
            "NIP-LM",
            "NIP-MA",
            "NIP-MP",
            "NIP-PM",
            "NIP-PMA",
            "NIP-PS",
            "NIP-TT",
            "NIP-WP",
        ):
            self.assertIn(nip, sources_txt)

    def test_version_and_router_pin_parity(self) -> None:
        ver = legends_buzz.__version__
        self.assertEqual(ver, "0.3.0")

        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{ver}"', pyproject)

        citation = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
        self.assertIn(f"version: {ver}", citation)

        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        m = re.search(r"^## \[(\d+\.\d+\.\d+)\]", changelog, re.MULTILINE)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), ver)

        pin = (REPO_ROOT / ".legends-router-pin").read_text(encoding="utf-8").strip()
        self.assertEqual(pin, "ff90a8bd234866f4dadd93405d58e67fa3ab82d7")

        prov = json.loads((REPO_ROOT / "docs" / "router-provenance.json").read_text(encoding="utf-8"))
        self.assertEqual(prov["commit"], pin)
        skill_bytes = (REPO_ROOT / "skills" / "cto-legends" / "SKILL.md").read_bytes()
        self.assertNotIn(b"\r\n", skill_bytes)
        self.assertEqual(hashlib.sha256(skill_bytes).hexdigest(), prov["sha256"])


if __name__ == "__main__":
    unittest.main()
