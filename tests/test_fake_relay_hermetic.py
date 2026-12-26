"""Hermetic hardening suite: an in-process fake Nostr relay plus a fake buzz CLI.

Nothing here touches a real relay, DNS name, or channel. Two fakes stand in for the outside world:

* ``FakeNostrRelay``: an in-memory NIP-01 event store with id hashing, signature checks,
  duplicate suppression (``OK true "duplicate:"``), size limits and NIP-09 deletes, served by
  ``FakeRelayServer`` on 127.0.0.1 (HTTP ``/_readiness``, ``/health``, NIP-11, ``/invite/*`` and
  the RFC 6455 ``/pair`` WebSocket upgrade).
* ``FakeBuzzCli``: a stand-in for ``subprocess.run`` so the real ``run_buzz_cli`` code path
  (argv building, env credential injection, stdout/stderr scrubbing) runs against the fake relay.

BIP-340 Schnorr signing lives inside the external buzz CLI, not this package, and needs secp256k1,
which the stdlib lacks. So the fake uses an HMAC-SHA256 stand-in: pubkey = sha256(secret), sig =
hmac(secret, id) repeated to 128 hex chars. The relay verifies it against a registry of test identities.

"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import http.server
import io
import json
import logging
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock
import uuid

from legends_buzz import api, cli
from legends_buzz.api import (
    BuzzOperationError,
    BuzzSecurityError,
    BuzzValidationError,
    channel_snapshot,
    classify_key,
    message_canary,
    probe_relay,
    run_buzz_cli,
    scrub_payload,
    scrub_secrets,
    thread_context,
)
from legends_buzz.blueprints import get_blueprint
from legends_buzz.nip29 import build_join_request_event, build_update_pin_list_event

# --------------------------------------------------------------------------------------------
# Test identities (synthetic, generated per run, never real keys)
# --------------------------------------------------------------------------------------------

_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_encode(hrp: str, data: bytes) -> str:
    acc = bits = 0
    out: list[int] = []
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(expanded + out + [0] * 6) ^ 1
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32[d] for d in out + checksum)


class FakeIdentity:
    """Synthetic keypair for the HMAC signature stand-in."""

    def __init__(self, seed: bytes | None = None) -> None:
        self.secret = seed or os.urandom(32)
        self.hex = self.secret.hex()
        self.nsec = _bech32_encode("nsec", self.secret)
        self.pubkey = hashlib.sha256(b"fake-pub:" + self.secret).hexdigest()
        self.npub = _bech32_encode("npub", bytes.fromhex(self.pubkey))

    def sign(self, event_id: str) -> str:
        mac = hmac.new(self.secret, bytes.fromhex(event_id), hashlib.sha256).hexdigest()
        return mac * 2


def nip01_id(event: dict[str, Any]) -> str:
    serialized = json.dumps(
        [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def sign_event(template: dict[str, Any], ident: FakeIdentity, created_at: int | None = None) -> dict[str, Any]:
    ev = {
        "pubkey": ident.pubkey,
        "created_at": int(created_at if created_at is not None else time.time()),
        "kind": int(template["kind"]),
        "tags": [list(t) for t in template.get("tags", [])],
        "content": str(template.get("content", "")),
    }
    ev["id"] = nip01_id(ev)
    ev["sig"] = ident.sign(ev["id"])
    return ev


# --------------------------------------------------------------------------------------------
# In-memory relay
# --------------------------------------------------------------------------------------------


class FakeNostrRelay:
    MAX_EVENT_BYTES = 64 * 1024

    def __init__(self) -> None:
        self.events: dict[str, dict[str, Any]] = {}
        self.identities: dict[str, FakeIdentity] = {}
        self.publish_log: list[list[Any]] = []
        self.lock = threading.Lock()

    def register(self, ident: FakeIdentity) -> None:
        self.identities[ident.pubkey] = ident

    def publish(self, event: Any) -> list[Any]:
        result = self._publish(event)
        self.publish_log.append(result)
        return result

    def _publish(self, event: Any) -> list[Any]:
        if not isinstance(event, dict):
            return ["OK", "", False, "invalid: event must be an object"]
        ev_id = event.get("id") if isinstance(event.get("id"), str) else ""
        if len(json.dumps(event, ensure_ascii=False).encode("utf-8")) > self.MAX_EVENT_BYTES:
            return ["OK", ev_id, False, "invalid: event too large"]
        required = {"id": str, "pubkey": str, "created_at": int, "kind": int, "tags": list, "content": str, "sig": str}
        for field, typ in required.items():
            if not isinstance(event.get(field), typ) or isinstance(event.get(field), bool):
                return ["OK", ev_id, False, f"invalid: bad field {field}"]
        if not all(isinstance(t, list) and all(isinstance(x, str) for x in t) for t in event["tags"]):
            return ["OK", ev_id, False, "invalid: tags must be arrays of strings"]
        if nip01_id(event) != event["id"]:
            return ["OK", ev_id, False, "invalid: event id does not match"]
        ident = self.identities.get(event["pubkey"])
        if ident is None or not hmac.compare_digest(ident.sign(event["id"]), event["sig"]):
            return ["OK", ev_id, False, "invalid: bad signature"]
        with self.lock:
            if ev_id in self.events:
                return ["OK", ev_id, True, "duplicate: already have this event"]
            self.events[ev_id] = dict(event)
        if event["kind"] == 5:
            with self.lock:
                for tag in event["tags"]:
                    if tag[:1] == ["e"] and len(tag) >= 2:
                        target = self.events.get(tag[1])
                        if target and target["pubkey"] == event["pubkey"]:
                            del self.events[tag[1]]
        return ["OK", ev_id, True, ""]

    def channel_events(self, channel_id: str, limit: int, kinds: tuple[int, ...] = (9,)) -> list[dict[str, Any]]:
        with self.lock:
            hits = [
                e for e in self.events.values()
                if e["kind"] in kinds and ["h", channel_id] in e["tags"]
            ]
        hits.sort(key=lambda e: e["created_at"], reverse=True)
        return [dict(e) for e in hits[:limit]]


# --------------------------------------------------------------------------------------------
# Fake buzz CLI routed through the real run_buzz_cli
# --------------------------------------------------------------------------------------------


class FakeBuzzCli:
    """Replace ``legends_buzz.api.subprocess.run``; interpret buzz CLI argv against FakeNostrRelay."""

    def __init__(self, relay: FakeNostrRelay) -> None:
        self.relay = relay
        self.calls: list[dict[str, Any]] = []
        self.echo_secret: str | bool = False  # False | "named" (KEY=value) | "bare" (raw value)
        self.fail_with_secret: str | bool = False  # same modes, on a failing command
        self.duplicate_fanout = 1
        self.extra_events: list[Any] = []
        self.channel_meta: dict[str, dict[str, Any]] = {}
        self.clock = 1_765_000_000

    def __call__(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        env = kwargs.get("env") or {}
        self.calls.append({"cmd": list(cmd), "env": dict(env), "kwargs": {k: v for k, v in kwargs.items() if k != "env"}})
        secret = env.get("BUZZ_PRIVATE_KEY", "")
        args = list(cmd[1:])
        opts: dict[str, str] = {}
        positional: list[str] = []
        i = 0
        while i < len(args):
            if args[i].startswith("--") and i + 1 < len(args) and not args[i + 1].startswith("--"):
                opts[args[i][2:]] = args[i + 1]
                i += 2
            else:
                positional.append(args[i])
                i += 1
        stderr = self._leak(self.echo_secret, secret, "debug: signing") if secret else ""
        if self.fail_with_secret:
            return subprocess.CompletedProcess(cmd, 1, "", self._leak(self.fail_with_secret, secret, "auth failed"))
        ident = self._identity(secret)
        verb = " ".join(positional[:2])
        out: Any
        if verb == "messages send":
            if ident is None:
                return subprocess.CompletedProcess(cmd, 1, "", "no signing key")
            self.clock += 1
            ev = sign_event({"kind": 9, "tags": [["h", opts["channel"]]], "content": opts.get("content", "")}, ident, self.clock)
            ok = self.relay.publish(ev)
            if not ok[2]:
                return subprocess.CompletedProcess(cmd, 1, "", ok[3])
            out = {"id": ev["id"], "event_id": ev["id"], "accepted": ok[3] or "ok"}
            if self.echo_secret:
                out["private_key"] = secret
        elif verb == "messages get":
            base = self.relay.channel_events(opts["channel"], int(opts.get("limit", "50")))
            out = []
            for ev in base:
                out.extend(dict(ev) for _ in range(self.duplicate_fanout))
            out.extend(self.extra_events)
        elif verb in ("reactions add", "reactions remove", "messages delete"):
            if ident is None:
                return subprocess.CompletedProcess(cmd, 1, "", "no signing key")
            target = opts["event"]
            if target not in self.relay.events and verb != "reactions remove":
                return subprocess.CompletedProcess(cmd, 1, "", "event not found")
            kind = {"reactions add": 7, "reactions remove": 5, "messages delete": 5}[verb]
            self.clock += 1
            ev = sign_event({"kind": kind, "tags": [["e", target]], "content": opts.get("emoji", "")}, ident, self.clock)
            if verb == "reactions remove":
                ev = sign_event({"kind": 5, "tags": [], "content": "unreact"}, ident, self.clock)
            ok = self.relay.publish(ev)
            out = {"id": ev["id"], "ok": ok[2]}
        elif verb == "channels get":
            out = self.channel_meta.get(opts["channel"], {"id": opts["channel"], "name": "lab", "channel_type": "stream"})
        elif verb == "channels members":
            out = [{"pubkey": p, "role": "member"} for p in sorted(self.relay.identities)]
        elif verb == "canvas get":
            out = {"channel": opts["channel"], "content": ""}
        else:
            return subprocess.CompletedProcess(cmd, 2, "", f"unknown command {verb!r}")
        return subprocess.CompletedProcess(cmd, 0, json.dumps(out), stderr)

    @staticmethod
    def _leak(mode: str | bool, secret: str, prefix: str) -> str:
        if mode == "named":
            return f"{prefix}: BUZZ_PRIVATE_KEY={secret}\n"
        if mode == "bare":
            return f"{prefix} with key {secret}\n"
        return ""

    def _identity(self, secret: str) -> FakeIdentity | None:
        for ident in self.relay.identities.values():
            if secret in (ident.hex, ident.nsec):
                return ident
        return None


@contextlib.contextmanager
def fake_buzz_environment(relay: FakeNostrRelay, ident: FakeIdentity, *, key_form: str = "nsec"):
    """Patch the binary resolver, DNS, subprocess and environment so only the fakes are reachable."""
    fake_cli = FakeBuzzCli(relay)
    public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    key = ident.nsec if key_form == "nsec" else ident.hex
    resolved = {"found": True, "source": "explicit", "path": "C:/fake/buzz.exe", "rejected_gui_collisions": []}
    env = {"BUZZ_PRIVATE_KEY": key, "BUZZ_RELAY_URL": "https://relay.fake-buzz.test"}
    with (
        mock.patch.dict(os.environ, env, clear=False),
        mock.patch("legends_buzz.api.resolve_buzz_binary", return_value=resolved),
        mock.patch("legends_buzz.api.subprocess.run", side_effect=fake_cli),
        mock.patch("legends_buzz.api.cli_inventory", return_value={"supports_format_agent": False}),
        mock.patch("socket.getaddrinfo", return_value=public),
    ):
        yield fake_cli


# --------------------------------------------------------------------------------------------
# Loopback HTTP + WebSocket relay server
# --------------------------------------------------------------------------------------------

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _RelayHandler(http.server.BaseHTTPRequestHandler):
    server_version = "fake-buzz-relay/1"

    def log_message(self, fmt: str, *args: Any) -> None:  # keep test output quiet
        return

    def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        srv: FakeRelayServer = self.server.owner  # type: ignore[attr-defined]
        srv.hits.append(self.path)
        if self.path.endswith("/pair"):
            self._pair(srv)
            return
        if self.path == "/_readiness":
            self._send(200, b"ready", "text/plain", {"Access-Control-Allow-Origin": "tauri://localhost"})
        elif self.path == "/health":
            self._send(200, srv.health_body, "text/plain")
        elif self.path == "/":
            self._send(200, srv.nip11_body, "application/nostr+json")
        elif self.path.startswith("/invite/"):
            self._send(200, b"<html><body>invite</body></html>", "text/html", {"Content-Security-Policy": "default-src 'self'"})
        else:
            self._send(404, b"not found", "text/plain")

    def _pair(self, srv: "FakeRelayServer") -> None:
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        if srv.ws_mode == "bad_accept":
            accept = base64.b64encode(b"x" * 20).decode("ascii")
        if srv.ws_mode == "reject":
            self._send(426, b"upgrade required", "text/plain")
            return
        status = b"HTTP/1.1 101 Switching Protocols\r\n"
        rest = (
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        if srv.ws_mode == "split":
            self.wfile.write(status)
            self.wfile.flush()
            time.sleep(0.3)
            self.wfile.write(rest)
        else:
            self.wfile.write(status + rest)
        self.wfile.flush()
        self.close_connection = True


class _QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:  # client hang-ups are expected
        return


class FakeRelayServer:
    """Threaded loopback relay. Restartable on the same port to exercise reconnect behaviour."""

    def __init__(self, port: int = 0) -> None:
        self.hits: list[str] = []
        self.ws_mode = "ok"
        self.health_body = b"ok"
        self.nip11_body = json.dumps(
            {"name": "fake-buzz", "software": "buzz-relay", "version": "1.0.0", "supported_nips": [1, 11, 29]}
        ).encode("utf-8")
        self.httpd = _QuietThreadingHTTPServer(("127.0.0.1", port), _RelayHandler)
        self.httpd.daemon_threads = True
        self.httpd.owner = self  # type: ignore[attr-defined]
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def _load_outbox_blueprint() -> type:
    namespace: dict[str, Any] = {"__name__": "durable_bridge_guard_under_test"}
    exec(compile(get_blueprint("durable-bridge-guard")["content"], "durable_bridge_guard.py", "exec"), namespace)
    return namespace["BuzzOutboxStore"]


CH_A = "6f1c2d3e-4b5a-4c6d-8e7f-0123456789ab"
CH_B = "0a9b8c7d-6e5f-4a3b-9c2d-1e0f2a3b4c5d"


# ============================================================================================
# 1. Event signing / verification
# ============================================================================================


class EventSigningAndVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = FakeNostrRelay()
        self.alice = FakeIdentity()
        self.relay.register(self.alice)

    def test_unsigned_nip29_templates_carry_no_identity_or_secret(self) -> None:
        join = build_join_request_event("legends-lab", reason="hello")
        pins = build_update_pin_list_event("legends-lab", [("e", "ab" * 32)])
        for tmpl in (join, pins):
            self.assertEqual(set(tmpl), {"kind", "content", "tags"})
            self.assertNotIn(self.alice.hex, json.dumps(tmpl))
        self.assertEqual(join["tags"][0], ["h", "legends-lab"])
        self.assertEqual(pins["tags"][1], ["e", "ab" * 32])

    def test_relay_accepts_correctly_signed_templates(self) -> None:
        for tmpl in (
            build_join_request_event("legends-lab", reason="please"),
            build_update_pin_list_event("legends-lab", [("e", "cd" * 32)]),
        ):
            ev = sign_event(tmpl, self.alice)
            self.assertEqual(self.relay.publish(ev), ["OK", ev["id"], True, ""])

    def test_relay_rejects_tampered_content_tags_and_signature(self) -> None:
        ev = sign_event({"kind": 9, "tags": [["h", CH_A]], "content": "original"}, self.alice)
        tampered_content = dict(ev, content="edited after signing")
        self.assertIn("id does not match", self.relay.publish(tampered_content)[3])
        tampered_tags = dict(ev, tags=[["h", CH_B]])
        self.assertIn("id does not match", self.relay.publish(tampered_tags)[3])
        forged = dict(ev, sig="0" * 128)
        self.assertIn("bad signature", self.relay.publish(forged)[3])
        mallory = FakeIdentity()
        impersonated = sign_event({"kind": 9, "tags": [["h", CH_A]], "content": "x"}, mallory)
        impersonated = dict(impersonated, pubkey=self.alice.pubkey)
        impersonated["id"] = nip01_id(impersonated)
        self.assertFalse(self.relay.publish(impersonated)[2])
        self.assertEqual(self.relay.events, {})

    def test_cli_signs_with_env_key_and_relay_verifies_author(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            res = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "hi", "--format", "json"])
        self.assertTrue(res["ok"])
        stored = self.relay.events[res["json"]["id"]]
        self.assertEqual(stored["pubkey"], self.alice.pubkey)
        self.assertEqual(nip01_id(stored), stored["id"])
        self.assertEqual(fake.calls[0]["env"]["BUZZ_PRIVATE_KEY"], self.alice.nsec)

    def test_hex_and_nsec_forms_classify_to_distinct_non_reversible_fingerprints(self) -> None:
        hex_info = classify_key(self.alice.hex)
        nsec_info = classify_key(self.alice.nsec)
        self.assertEqual((hex_info["kind"], nsec_info["kind"]), ("hex64", "nsec"))
        for info in (hex_info, nsec_info):
            self.assertTrue(info["valid"])
            self.assertRegex(info["fingerprint"], r"^sha256:[0-9a-f]{8}$")
            self.assertNotIn(info["fingerprint"][7:], self.alice.hex)
        corrupted = self.alice.nsec[:-1] + ("q" if self.alice.nsec[-1] != "q" else "p")
        self.assertFalse(classify_key(corrupted)["valid"])

    def test_canary_plan_hash_binds_key_fingerprint_relay_and_channel(self) -> None:
        bob = FakeIdentity()
        self.relay.register(bob)
        with fake_buzz_environment(self.relay, self.alice):
            p_alice = message_canary(CH_A)["plan_sha256"]
            p_other_channel = message_canary(CH_B)["plan_sha256"]
            p_other_relay = message_canary(CH_A, relay_url="https://other.fake-buzz.test")["plan_sha256"]
        with fake_buzz_environment(self.relay, bob):
            p_bob = message_canary(CH_A)["plan_sha256"]
        self.assertEqual(len({p_alice, p_other_channel, p_other_relay, p_bob}), 4)

    def test_canary_refuses_plan_signed_for_a_different_key_without_any_cli_call(self) -> None:
        bob = FakeIdentity()
        self.relay.register(bob)
        with fake_buzz_environment(self.relay, self.alice):
            alice_plan = message_canary(CH_A)["plan_sha256"]
        with fake_buzz_environment(self.relay, bob) as fake:
            with self.assertRaises(BuzzSecurityError):
                message_canary(CH_A, apply=True, confirm_plan=alice_plan)
        self.assertEqual(fake.calls, [])
        self.assertEqual(self.relay.events, {})


# ============================================================================================
# 2. Channel routing
# ============================================================================================


class ChannelRoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = FakeNostrRelay()
        self.alice = FakeIdentity()
        self.relay.register(self.alice)

    def test_messages_land_only_in_their_channel_snapshot(self) -> None:
        with fake_buzz_environment(self.relay, self.alice):
            run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "for A"])
            run_buzz_cli(["messages", "send", "--channel", CH_B, "--content", "for B"])
            snap_a = channel_snapshot(CH_A)
            snap_b = channel_snapshot(CH_B)
        self.assertTrue(snap_a["ok"] and snap_b["ok"])
        self.assertEqual([m["content"] for m in snap_a["messages"]], ["for A"])
        self.assertEqual([m["content"] for m in snap_b["messages"]], ["for B"])

    def test_uppercase_channel_uuid_is_canonicalised_before_routing(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            snap = channel_snapshot(CH_A.upper())
        self.assertEqual(snap["channel_id"], CH_A)
        for call in fake.calls:
            self.assertIn(CH_A, call["cmd"])
            self.assertNotIn(CH_A.upper(), call["cmd"])

    def test_option_injection_channel_values_rejected_before_any_subprocess(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            for bad in ("--relay=https://evil.test", "-h", f"{CH_A} --limit 9999", "", "../../etc"):
                with self.assertRaises(BuzzValidationError):
                    channel_snapshot(bad)
                with self.assertRaises(BuzzValidationError):
                    thread_context(bad, "ab" * 32)
        self.assertEqual(fake.calls, [])

    def test_relay_flag_and_format_ordering_in_argv(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            run_buzz_cli(["messages", "get", "--channel", CH_A, "--format", "json"], relay_url="https://relay.fake-buzz.test")
            run_buzz_cli(["--relay", "https://explicit.test", "messages", "get", "--channel", CH_A], relay_url="https://relay.fake-buzz.test")
        first, second = fake.calls[0]["cmd"], fake.calls[1]["cmd"]
        self.assertEqual(first[1:5], ["--relay", "https://relay.fake-buzz.test", "--format", "json"])
        self.assertEqual(second.count("--relay"), 1)
        self.assertIn("https://explicit.test", second)

    def test_thread_context_excludes_unrelated_channel_chatter(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            root = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "root"])["json"]["id"]
            run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "unrelated chatter"])
            fake.clock += 1
            reply = sign_event({"kind": 9, "tags": [["h", CH_A], ["e", root]], "content": "reply"}, self.alice, fake.clock)
            self.assertTrue(self.relay.publish(reply)[2])
            ctx = thread_context(CH_A, root)
        self.assertEqual([m["content"] for m in ctx["messages"]], ["root", "reply"])
        self.assertEqual(ctx["isolation_mode"], "connected_reply_component")


# ============================================================================================
# 3. Duplicate-message suppression
# ============================================================================================


class DuplicateSuppressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = FakeNostrRelay()
        self.alice = FakeIdentity()
        self.bridge = FakeIdentity()
        self.relay.register(self.alice)
        self.relay.register(self.bridge)
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "outbox.sqlite3"
        self.Store = _load_outbox_blueprint()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _event(self, ident: FakeIdentity, content: str) -> dict[str, Any]:
        return sign_event({"kind": 9, "tags": [["h", CH_A]], "content": content}, ident)

    def test_relay_republish_is_idempotent(self) -> None:
        ev = self._event(self.alice, "once")
        self.assertEqual(self.relay.publish(ev)[2:], [True, ""])
        self.assertEqual(self.relay.publish(dict(ev))[2:], [True, "duplicate: already have this event"])
        self.assertEqual(len(self.relay.events), 1)

    def test_outbox_suppresses_redelivered_inbound_events(self) -> None:
        store = self.Store(self.db)
        ev = self._event(self.alice, "hi")
        self.assertTrue(store.should_process_inbound(ev, self.bridge.pubkey))
        self.assertFalse(store.should_process_inbound(dict(ev), self.bridge.pubkey))
        store.conn.close()

    def test_outbox_dedupe_survives_bridge_restart(self) -> None:
        ev = self._event(self.alice, "persisted")
        first = self.Store(self.db)
        self.assertTrue(first.should_process_inbound(ev, self.bridge.pubkey))
        first.conn.close()
        restarted = self.Store(self.db)
        self.assertFalse(restarted.should_process_inbound(ev, self.bridge.pubkey))
        restarted.conn.close()

    def test_outbox_suppresses_own_echo_hex_any_case(self) -> None:
        store = self.Store(self.db)
        echo = self._event(self.bridge, "echo")
        self.assertFalse(store.should_process_inbound(echo, self.bridge.pubkey.upper()))
        self.assertFalse(store.should_process_inbound({"pubkey": self.alice.pubkey}, self.bridge.pubkey))
        store.conn.close()

    def test_outbox_enqueue_is_idempotent_per_source(self) -> None:
        store = self.Store(self.db)
        k1 = store.enqueue(CH_A, "hello", "src-1")
        k2 = store.enqueue(CH_A, "hello", "src-1")
        k3 = store.enqueue(CH_B, "hello", "src-1")
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        rows = store.conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
        self.assertEqual(rows, 2)
        store.mark_published(k1, "ef" * 32)
        self.assertEqual(store.enqueue(CH_A, "hello", "src-1"), k1)
        published = store.conn.execute("SELECT published_event_id FROM outbox WHERE idempotency_key=?", (k1,)).fetchone()[0]
        self.assertEqual(published, "ef" * 32)
        store.conn.close()

    def test_outbox_echo_suppression_accepts_npub_bridge_identity(self) -> None:
        """bridge_pubkey given as npub1... must fail closed so bridge echoes cannot loop back."""
        store = self.Store(self.db)
        try:
            echo = self._event(self.bridge, "echo")
            try:
                processed = store.should_process_inbound(echo, self.bridge.npub)
            except ValueError:
                return  # failing closed on a non-hex bridge identity is an acceptable fix
            self.assertFalse(processed)
        finally:
            store.conn.close()

    def test_outbox_event_id_case_variants_dedupe(self) -> None:
        """The same event id in upper and lower case must be deduplicated cleanly."""
        store = self.Store(self.db)
        try:
            ev = self._event(self.alice, "case")
            self.assertTrue(store.should_process_inbound(ev, self.bridge.pubkey))
            self.assertFalse(store.should_process_inbound(dict(ev, id=ev["id"].upper()), self.bridge.pubkey))
        finally:
            store.conn.close()

    def test_thread_context_dedupes_multi_relay_fanout(self) -> None:
        """One event delivered twice by the CLI (relay fan-out / reconnect) must render once."""
        with fake_buzz_environment(self.relay, self.alice) as fake:
            root = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "root"])["json"]["id"]
            fake.clock += 1
            reply = sign_event({"kind": 9, "tags": [["h", CH_A], ["e", root]], "content": "reply"}, self.alice, fake.clock)
            self.relay.publish(reply)
            fake.duplicate_fanout = 2
            ctx = thread_context(CH_A, root)
        ids = [m["id"] for m in ctx["messages"]]
        self.assertEqual(len(ids), len(set(ids)), f"duplicate messages rendered: {ids}")

    def test_single_event_fanout_collapses_via_non_dm_fallback(self) -> None:
        """A lone event duplicated by fan-out hits the by_id fallback and renders exactly once today."""
        with fake_buzz_environment(self.relay, self.alice) as fake:
            root = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "root"])["json"]["id"]
            fake.duplicate_fanout = 3
            ctx = thread_context(CH_A, root)
        self.assertEqual([m["id"] for m in ctx["messages"]], [root])


# ============================================================================================
# 4. Reconnect / backoff
# ============================================================================================


class ReconnectAndBackoffTests(unittest.TestCase):
    def test_probe_relay_end_to_end_against_loopback_fake(self) -> None:
        srv = FakeRelayServer()
        try:
            res = probe_relay(srv.url, allow_private_network=True, timeout=5)
        finally:
            srv.stop()
        self.assertTrue(res["healthy"])
        self.assertTrue(res["production_surfaces"]["tauri_cors"]["ok"])
        self.assertTrue(res["production_surfaces"]["invite_edge"]["ok"])
        self.assertTrue(res["production_surfaces"]["pairing_websocket"]["accept_verified"])
        self.assertEqual(res["nip11"]["supported_nips"], [1, 11, 29])
        self.assertIn("/pair", srv.hits)

    def test_probe_relay_detects_buzz_groups_in_supported_extensions(self) -> None:
        srv = FakeRelayServer()
        srv.nip11_body = json.dumps(
            {
                "name": "fake-buzz",
                "software": "https://github.com/block/buzz",
                "version": "0.3.0",
                "supported_nips": [1, 11, 29],
                "supported_extensions": ["nip-er", "buzz-groups", "buzz-push-v1"],
            }
        ).encode("utf-8")
        try:
            res = probe_relay(srv.url, allow_private_network=True, timeout=5)
        finally:
            srv.stop()
        self.assertTrue(res["healthy"])
        self.assertTrue(res["nip11"]["supports_buzz_groups"])
        self.assertTrue(res["nip11"]["nip29"]["buzz_groups"])

    def test_loopback_relay_refused_without_private_network_opt_in(self) -> None:
        srv = FakeRelayServer()
        try:
            with self.assertRaises(BuzzSecurityError):
                probe_relay(srv.url)
            with self.assertRaises(BuzzSecurityError):
                probe_relay(f"https://127.0.0.1:{srv.port}")
        finally:
            srv.stop()
        self.assertEqual(srv.hits, [])

    def test_relay_down_fails_fast_then_recovers_after_restart(self) -> None:
        srv = FakeRelayServer()
        port = srv.port
        srv.stop()
        start = time.monotonic()
        with self.assertRaises(BuzzOperationError):
            probe_relay(f"http://127.0.0.1:{port}", allow_private_network=True, timeout=3)
        # One bounded attempt (Windows loopback refusals take ~2s of SYN retries); no hidden retry loop.
        self.assertLess(time.monotonic() - start, 4.5)
        try:
            revived = FakeRelayServer(port)
        except OSError:
            self.skipTest("loopback port was reclaimed by another process")
        try:
            res = probe_relay(f"http://127.0.0.1:{port}", allow_private_network=True, timeout=5)
        finally:
            revived.stop()
        self.assertTrue(res["healthy"])

    def test_pairing_websocket_refused_and_stalled_peers_are_bounded(self) -> None:
        with socket.socket() as probe_sock:
            probe_sock.bind(("127.0.0.1", 0))
            dead_port = probe_sock.getsockname()[1]
        refused = api._probe_pairing_websocket("127.0.0.1", dead_port, timeout=2, use_tls=False)
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["status"], 0)

        with socket.socket() as stall:
            stall.bind(("127.0.0.1", 0))
            stall.listen(1)
            start = time.monotonic()
            stalled = api._probe_pairing_websocket("127.0.0.1", stall.getsockname()[1], timeout=0.5, use_tls=False)
            elapsed = time.monotonic() - start
        self.assertFalse(stalled["ok"])
        self.assertLess(elapsed, 3.0)

    def test_pairing_websocket_rejects_wrong_accept_and_non_101(self) -> None:
        srv = FakeRelayServer()
        try:
            srv.ws_mode = "bad_accept"
            bad = api._probe_pairing_websocket("127.0.0.1", srv.port, timeout=3, use_tls=False)
            srv.ws_mode = "reject"
            rejected = api._probe_pairing_websocket("127.0.0.1", srv.port, timeout=3, use_tls=False)
        finally:
            srv.stop()
        self.assertEqual(bad["status"], 101)
        self.assertFalse(bad["accept_verified"])
        self.assertEqual(rejected["status"], 426)
        self.assertFalse(rejected["ok"])

    def test_pairing_websocket_handles_split_handshake(self) -> None:
        """A valid 101 Switching Protocols response split across TCP segments must verify cleanly."""
        srv = FakeRelayServer()
        try:
            srv.ws_mode = "split"
            res = api._probe_pairing_websocket("127.0.0.1", srv.port, timeout=3, use_tls=False)
        finally:
            srv.stop()
        self.assertTrue(res["accept_verified"], res)

    def test_outbox_retry_backoff_is_exponential_and_bounded(self) -> None:
        Store = _load_outbox_blueprint()
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "o.sqlite3")
            key = store.enqueue(CH_A, "retry me", "src")
            delays = []
            with mock.patch("time.time", return_value=1_000_000):
                for attempt in range(0, 12):
                    store.mark_retry(key, attempt)
                    nxt = store.conn.execute("SELECT next_attempt_at FROM outbox WHERE idempotency_key=?", (key,)).fetchone()[0]
                    delays.append(nxt - 1_000_000)
            store.conn.close()
        self.assertEqual(delays[:9], [1, 2, 4, 8, 16, 32, 64, 128, 256])
        self.assertTrue(all(d <= 300 for d in delays))
        self.assertEqual(delays[9:], [256, 256, 256])


# ============================================================================================
# 5. Oversized and malformed events
# ============================================================================================


class OversizedAndMalformedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = FakeNostrRelay()
        self.alice = FakeIdentity()
        self.relay.register(self.alice)

    def test_fake_relay_rejects_oversized_and_malformed_shapes(self) -> None:
        big = sign_event({"kind": 9, "tags": [["h", CH_A]], "content": "x" * (FakeNostrRelay.MAX_EVENT_BYTES + 1)}, self.alice)
        self.assertIn("too large", self.relay.publish(big)[3])
        good = sign_event({"kind": 9, "tags": [["h", CH_A]], "content": "ok"}, self.alice)
        for broken in (
            "not-an-object",
            dict(good, created_at="1765000000"),
            dict(good, kind=True),
            dict(good, tags=[["h", 5]]),
            {k: v for k, v in good.items() if k != "sig"},
        ):
            self.assertFalse(self.relay.publish(broken)[2], broken)
        self.assertEqual(self.relay.events, {})

    def test_oversized_http_response_is_refused(self) -> None:
        srv = FakeRelayServer()
        srv.health_body = b"x" * 4096
        try:
            with mock.patch.object(api, "MAX_HTTP_RESPONSE_BYTES", 1024):
                with self.assertRaises(BuzzSecurityError):
                    probe_relay(srv.url, allow_private_network=True, timeout=5)
        finally:
            srv.stop()

    def test_malformed_nip11_documents_degrade_without_crashing(self) -> None:
        for body in (b"{not json", b"[1, 2, 3]", b"\xff\xfe\x00garbage", b'{"supported_nips": "29", "limitation": []}'):
            srv = FakeRelayServer()
            srv.nip11_body = body
            try:
                res = probe_relay(srv.url, allow_private_network=True, timeout=5)
            finally:
                srv.stop()
            self.assertTrue(res["healthy"], body)
            self.assertEqual(res["nip11"]["supported_nips"], [], body)

    def test_thread_context_skips_non_object_and_malformed_tag_items(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            root = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "root " + "y" * 5000])["json"]["id"]
            fake.extra_events = [
                "string-item",
                42,
                None,
                {"no_id": True},
                {"id": "11" * 32, "tags": "not-a-list", "content": "orphan", "created_at": 1},
                {"id": "22" * 32, "tags": [["e"], "bare", ["e", root.upper()]], "content": "reply via short and upper tags", "created_at": 1_765_999_999},
            ]
            ctx = thread_context(CH_A, root)
        contents = [m["content"] for m in ctx["messages"]]
        self.assertEqual(len(contents), 2)
        self.assertEqual(len(contents[0]), 2000)
        self.assertEqual(contents[1], "reply via short and upper tags")

    def test_thread_context_tolerates_bad_created_at(self) -> None:
        """A relay event with non-integer or out-of-range created_at must not crash thread_context."""
        with fake_buzz_environment(self.relay, self.alice) as fake:
            root = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "root"])["json"]["id"]
            fake.extra_events = [{"id": "33" * 32, "tags": [["e", root]], "content": "bad ts", "created_at": "yesterday"}]
            try:
                ctx = thread_context(CH_A, root)
            except (BuzzOperationError, BuzzValidationError):
                return
        self.assertIn(root, [m["id"] for m in ctx["messages"]])

    def test_cli_main_bad_created_at_returns_clean_json(self) -> None:
        """Malformed, boolean, or out-of-range created_at values clamp safely to 0 with clean JSON output."""
        with fake_buzz_environment(self.relay, self.alice) as fake:
            root = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "root"])["json"]["id"]
            fake.extra_events = [
                {"id": "44" * 32, "tags": [["e", root]], "content": "bad-str", "created_at": "nope"},
                {"id": "55" * 32, "tags": [["e", root]], "content": "bad-bool", "created_at": True},
                {"id": "66" * 32, "tags": [["e", root]], "content": "bad-huge", "created_at": 10**18},
            ]
            out, err = io.StringIO(), io.StringIO()
            with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                rc = cli.main(["thread-context", "--channel", CH_A, "--event", root])
        self.assertEqual(rc, 0)
        self.assertEqual(err.getvalue(), "")
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["ok"])
        by_content = {m["content"]: m["created_at"] for m in payload["messages"]}
        self.assertEqual(by_content["bad-str"], 0)
        self.assertEqual(by_content["bad-bool"], 0)
        self.assertEqual(by_content["bad-huge"], 0)

    def test_non_json_and_truncated_cli_output_yield_no_json(self) -> None:
        resolved = {"found": True, "source": "explicit", "path": "C:/fake/buzz.exe", "rejected_gui_collisions": []}
        for stdout in ("plain text", '{"id": "abc"', "[1, 2", ""):
            done = subprocess.CompletedProcess(["buzz"], 0, stdout, "")
            with (
                mock.patch("legends_buzz.api.resolve_buzz_binary", return_value=resolved),
                mock.patch("legends_buzz.api.subprocess.run", return_value=done),
            ):
                res = run_buzz_cli(["messages", "get"])
            self.assertTrue(res["ok"])
            self.assertIsNone(res["json"], stdout)

    def test_canary_rejects_malformed_send_ids_before_followup_mutations(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            plan = message_canary(CH_A)["plan_sha256"]
            original = fake.__call__

            def bad_id(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
                if "send" in cmd:
                    fake.calls.append({"cmd": list(cmd), "env": dict(kwargs.get("env") or {})})
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({"id": "--event=../../x"}), "")
                return original(cmd, **kwargs)

            with mock.patch("legends_buzz.api.subprocess.run", side_effect=bad_id):
                with self.assertRaises(BuzzValidationError):
                    message_canary(CH_A, apply=True, confirm_plan=plan)
        self.assertEqual([c["cmd"][5:7] for c in fake.calls], [["messages", "send"]])

    def test_canary_full_lifecycle_cleans_up_on_fake_relay(self) -> None:
        with fake_buzz_environment(self.relay, self.alice) as fake:
            plan = message_canary(CH_A)["plan_sha256"]
            res = message_canary(CH_A, apply=True, confirm_plan=plan)
        self.assertTrue(res["ok"], res)
        self.assertNotIn(res["canary_event_id"], self.relay.events)
        self.assertEqual(self.relay.channel_events(CH_A, 50), [])
        self.assertEqual(len(fake.calls), 5)
        self.assertEqual(
            [c["cmd"][5:7] for c in fake.calls],
            [["messages", "send"], ["messages", "get"], ["reactions", "add"], ["reactions", "remove"], ["messages", "delete"]],
        )
        self.assertTrue(all(c["cmd"][1:5] == ["--relay", "https://relay.fake-buzz.test", "--format", "json"] for c in fake.calls))


# ============================================================================================
# 6. Secret-key handling never logged
# ============================================================================================


class SecretKeyNeverLoggedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = FakeNostrRelay()
        self.alice = FakeIdentity()
        self.relay.register(self.alice)

    def _assert_clean(self, text: str) -> None:
        self.assertNotIn(self.alice.nsec, text)
        self.assertNotIn(self.alice.hex, text)
        self.assertNotIn(self.alice.hex.upper(), text)

    def test_key_travels_by_env_never_argv(self) -> None:
        for form in ("nsec", "hex"):
            with self.subTest(form=form), fake_buzz_environment(self.relay, self.alice, key_form=form) as fake:
                plan = message_canary(CH_A)["plan_sha256"]
                message_canary(CH_A, apply=True, confirm_plan=plan)
                channel_snapshot(CH_A)
                self.assertGreater(len(fake.calls), 5)
                for call in fake.calls:
                    self._assert_clean(" ".join(call["cmd"]))
                    self.assertIn(call["env"]["BUZZ_PRIVATE_KEY"], (self.alice.nsec, self.alice.hex))
                    self.assertFalse(call["kwargs"].get("shell", False))

    # Scrubbable leak shapes: any nsec1 (bare or named) and hex64 next to a known key name.
    _SCRUBBABLE = (("nsec", "bare"), ("nsec", "named"), ("hex", "named"))

    def test_cli_echoing_key_is_scrubbed_from_results(self) -> None:
        for form, mode in self._SCRUBBABLE:
            with self.subTest(form=form, mode=mode), fake_buzz_environment(self.relay, self.alice, key_form=form) as fake:
                fake.echo_secret = mode
                res = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "x"])
                self.assertTrue(res["ok"])
                self.assertTrue(res["stderr"])
                self._assert_clean(json.dumps(res))

    def test_failure_paths_scrub_key_from_exceptions_and_cli_stderr(self) -> None:
        for form, mode in self._SCRUBBABLE:
            with self.subTest(form=form, mode=mode), fake_buzz_environment(self.relay, self.alice, key_form=form) as fake:
                fake.fail_with_secret = mode
                with self.assertRaises(BuzzOperationError) as caught:
                    thread_context(CH_A, "ab" * 32)
                out, err = io.StringIO(), io.StringIO()
                with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                    rc = cli.main(["thread-context", "--channel", CH_A, "--event", "ab" * 32])
                self.assertEqual(rc, 1)
                self._assert_clean(str(caught.exception))
                self._assert_clean(err.getvalue() + out.getvalue())
                self.assertIn("REDACTED", err.getvalue())

    def test_bare_hex_key_echoed_by_cli_is_redacted(self) -> None:
        """A raw hex64 key echoed without a key name must be redacted from error messages."""
        with fake_buzz_environment(self.relay, self.alice, key_form="hex") as fake:
            fake.fail_with_secret = "bare"
            with self.assertRaises(BuzzOperationError) as caught:
                thread_context(CH_A, "ab" * 32)
        self._assert_clean(str(caught.exception))

    def test_bare_federated_token_echoed_by_cli_is_redacted(self) -> None:
        token = "opaque-federated-session-token-9876543210"
        resolved = {"found": True, "source": "explicit", "path": "C:/fake/buzz.exe", "rejected_gui_collisions": []}
        done = subprocess.CompletedProcess(["buzz"], 1, "", f"relay rejected token {token} and {token.upper()}")
        with (
            mock.patch("legends_buzz.api.resolve_buzz_binary", return_value=resolved),
            mock.patch("legends_buzz.api.subprocess.run", return_value=done),
        ):
            res = run_buzz_cli(["channels", "list"], federated_token=token)
        self.assertFalse(res["ok"])
        self.assertNotIn(token, res["stderr"])
        self.assertNotIn(token.upper(), res["stderr"])
        self.assertIn("[REDACTED_KNOWN_SECRET]", res["stderr"])

    def test_bare_hex_leak_is_not_on_any_success_output_path(self) -> None:
        """On success, CLI stderr is not forwarded by snapshot/canary/thread outputs."""
        with fake_buzz_environment(self.relay, self.alice, key_form="hex") as fake:
            fake.echo_secret = "bare"
            root = run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "seed"])["json"]["id"]
            plan = message_canary(CH_A)["plan_sha256"]
            outputs = [channel_snapshot(CH_A), thread_context(CH_A, root), message_canary(CH_A, apply=True, confirm_plan=plan)]
        for payload in outputs:
            self._assert_clean(json.dumps(payload))

    def test_cli_commands_emit_no_key_to_stdout_stderr_or_logging(self) -> None:
        commands = [
            ["channel-snapshot", "--channel", CH_A],
            ["message-canary", "--channel", CH_A],
            ["doctor"],
        ]
        for form in ("nsec", "hex"):
            with fake_buzz_environment(self.relay, self.alice, key_form=form) as fake:
                fake.echo_secret = "bare"
                run_buzz_cli(["messages", "send", "--channel", CH_A, "--content", "seed"])
                for argv in commands:
                    with self.subTest(form=form, argv=argv):
                        out, err = io.StringIO(), io.StringIO()
                        log_buf = io.StringIO()
                        handler = logging.StreamHandler(log_buf)
                        root = logging.getLogger()
                        old_level = root.level
                        root.addHandler(handler)
                        root.setLevel(logging.DEBUG)
                        try:
                            with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                                cli.main(argv)
                        finally:
                            root.removeHandler(handler)
                            root.setLevel(old_level)
                        self._assert_clean(out.getvalue() + err.getvalue() + log_buf.getvalue())

    def test_structured_scrub_covers_nested_relay_payloads(self) -> None:
        payload = {
            "events": [{"content": f"oops {self.alice.nsec}", "tags": [["p", self.alice.pubkey]]}],
            "debug": {"BUZZ_PRIVATE_KEY": self.alice.hex, "Private_Key ": f" {self.alice.nsec} "},
            "headers": {"Authorization": "Bearer " + "t" * 40},
            f"key:{self.alice.nsec}": "secret in a dict key",
        }
        cleaned = scrub_payload(payload)
        text = json.dumps(cleaned)
        self._assert_clean(text)
        self.assertNotIn("t" * 40, text)
        self.assertIn(self.alice.pubkey, text)  # public keys are not secrets and must survive
        self._assert_clean(scrub_secrets(f"BUZZ_PRIVATE_KEY='{self.alice.hex}' and {self.alice.nsec}"))

    def test_env_inherited_cli_and_nsec_decoded_hex_are_redacted(self) -> None:
        """Direct run_buzz_cli() calls without explicit private_key redact env-inherited hex64, tokens, and nsec-decoded hex."""
        fake_bin = {"found": True, "path": "buzz", "source": "test", "rejected_gui_collisions": []}
        # 1. Env-inherited bare 64-hex key and federated token
        token = "fed_secret_token_9876543210abcdef"
        with mock.patch.dict(
            os.environ,
            {"BUZZ_PRIVATE_KEY": self.alice.hex, "BUZZ_FEDERATED_IDENTITY_TOKEN": token},
            clear=False,
        ):
            with (
                mock.patch("legends_buzz.api.resolve_buzz_binary", return_value=fake_bin),
                mock.patch(
                    "subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        ["buzz"],
                        1,
                        stdout="",
                        stderr=f"panic: key={self.alice.hex} tok={token}",
                    ),
                ),
            ):
                res = run_buzz_cli(["channels", "list"])
                self.assertNotIn(self.alice.hex, res["stderr"])
                self.assertNotIn(token, res["stderr"])
                self.assertIn("[REDACTED_KNOWN_SECRET]", res["stderr"])

        # 2. nsec1... private_key also redacts its decoded 64-hex scalar if echoed bare on stderr
        with (
            mock.patch("legends_buzz.api.resolve_buzz_binary", return_value=fake_bin),
            mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["buzz"],
                    1,
                    stdout="",
                    stderr=f"panic: decoded scalar {self.alice.hex}",
                ),
            ),
        ):
            res2 = run_buzz_cli(["channels", "list"], private_key=self.alice.nsec)
            self.assertNotIn(self.alice.hex, res2["stderr"])
            self.assertNotIn(self.alice.nsec, res2["stderr"])
            self.assertIn("[REDACTED_KNOWN_SECRET]", res2["stderr"])

    def test_library_validation_errors_scrub_nsec_secrets(self) -> None:
        """Direct Python API calls to normalize_pubkey and nip29 validators scrub accidental nsec1... inputs."""
        from legends_buzz.api import normalize_pubkey
        from legends_buzz.nip29 import parse_group_members_event, parse_group_metadata_event

        with self.assertRaises(BuzzValidationError) as ctx1:
            normalize_pubkey(self.alice.nsec)
        self.assertNotIn(self.alice.nsec, str(ctx1.exception))

        with self.assertRaises(BuzzValidationError) as ctx2:
            parse_group_metadata_event({"kind": 39000, "tags": [["d", "g1"], ["membership_authority", self.alice.nsec]]})
        self.assertNotIn(self.alice.nsec, str(ctx2.exception))

        with self.assertRaises(BuzzValidationError) as ctx3:
            parse_group_members_event({"kind": 39002, "pubkey": self.alice.nsec, "tags": [["d", "g1"]]})
        self.assertNotIn(self.alice.nsec, str(ctx3.exception))


if __name__ == "__main__":
    unittest.main()
