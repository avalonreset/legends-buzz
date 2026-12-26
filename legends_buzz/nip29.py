"""Jul-2026 NIP-29 relay-based group protocol parsers, validators, and builders.

Supports:
- Message pinning: moderation event kind:9010 (update-pin-list) and relay snapshot
  kind:39005 (group pinned events) carrying ordered `e` (regular event) and `a`
  (addressable event) tags.
- Subgroups: `parent` and ordered `child` tags on kind:39000 group metadata and
  kind:9002 edit-metadata events, cycle and asymmetry diagnostics, and NIP-11
  `nip29.subgroups` capability parsing.
- Group display/visibility metadata: `banner` URL validation, `hidden` tag
  semantics, and `NIP-MA` `membership_authority` pubkey tagging on kind:39000 /
  kind:9002 and kind:39002 member rosters (`kind:9023` membership decisions).
- Invite code URI suffix parsing: `naddr1...?invite=<code>` with strict BIP-173
  Bech32 + NIP-19 TLV validation and extraction of `["code", "<code>"]` for
  kind:9021 join requests.
"""
from __future__ import annotations

import ipaddress
import re
import struct
from typing import Any
import urllib.parse

NIP29_KIND_CHAT_MESSAGE = 9
NIP29_KIND_PUT_USER = 9000
NIP29_KIND_REMOVE_USER = 9001
NIP29_KIND_EDIT_METADATA = 9002
NIP29_KIND_DELETE_EVENT = 9005
NIP29_KIND_CREATE_GROUP = 9007
NIP29_KIND_DELETE_GROUP = 9008
NIP29_KIND_CREATE_INVITE = 9009
NIP29_KIND_UPDATE_PIN_LIST = 9010
NIP29_KIND_JOIN_REQUEST = 9021
NIP29_KIND_LEAVE_REQUEST = 9022
NIP29_KIND_MEMBERSHIP_DECISION = 9023

NIP29_KIND_GROUP_METADATA = 39000
NIP29_KIND_GROUP_ADMINS = 39001
NIP29_KIND_GROUP_MEMBERS = 39002
NIP29_KIND_GROUP_ROLES = 39003
NIP29_KIND_GROUP_PINNED_EVENTS = 39005

NIP29_MODERATION_KINDS = frozenset(
    {
        NIP29_KIND_PUT_USER,
        NIP29_KIND_REMOVE_USER,
        NIP29_KIND_EDIT_METADATA,
        NIP29_KIND_DELETE_EVENT,
        NIP29_KIND_CREATE_GROUP,
        NIP29_KIND_DELETE_GROUP,
        NIP29_KIND_CREATE_INVITE,
        NIP29_KIND_UPDATE_PIN_LIST,
    }
)
NIP29_METADATA_KINDS = frozenset(
    {
        NIP29_KIND_GROUP_METADATA,
        NIP29_KIND_GROUP_ADMINS,
        NIP29_KIND_GROUP_MEMBERS,
        NIP29_KIND_GROUP_ROLES,
        NIP29_KIND_GROUP_PINNED_EVENTS,
    }
)

_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ADDRESS_COORD_RE = re.compile(r"^([0-9]{1,5}):([0-9a-f]{64}):(.*)$")
_INVITE_CODE_RE = re.compile(r"^[A-Za-z0-9._~:+/=-]{1,256}$")
_GROUP_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,256}$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")

_MAX_BECH32_LEN = 2048
_MAX_TLV_RELAYS = 32
_MAX_EVENT_TAGS = 4096
_MAX_SUBGROUP_EVENTS = 2000
_MAX_ADDRESS_IDENTIFIER_LEN = 256
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DNS_TLD_RE = re.compile(r"^[a-z]{2,63}$")
_DENIED_HOSTNAME_SUFFIXES = (
    ".internal",
    ".localhost",
    ".local",
    ".home.arpa",
    ".corp",
    ".lan",
    ".invalid",
)
_DENIED_BARE_HOSTNAMES = frozenset({"localhost", "local", "internal", "invalid", "corp", "lan"})


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_nip01_tags(tags: Any, *, context: str) -> list[list[str]]:
    if not isinstance(tags, list):
        raise _validation_error(f"{context} is missing a valid 'tags' array.")
    if len(tags) > _MAX_EVENT_TAGS:
        raise _validation_error(f"{context} exceeds maximum allowed tag count ({_MAX_EVENT_TAGS}).")
    for idx, tag in enumerate(tags):
        if not isinstance(tag, list) or not tag:
            raise _validation_error(
                f"{context} contains invalid tag at index {idx}: every NIP-01 tag must be a non-empty list of strings."
            )
        if not all(isinstance(elem, str) for elem in tag):
            raise _validation_error(
                f"{context} contains non-string element in tag at index {idx}: every NIP-01 tag element must be a string."
            )
    return tags


def _validation_error(message: str) -> Exception:
    from .api import BuzzValidationError, scrub_secrets

    return BuzzValidationError(scrub_secrets(message))


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(data: list[int], from_bits: int, to_bits: int, *, pad: bool) -> list[int]:
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            raise _validation_error("Invalid Bech32 bit-group value.")
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to_bits - bits)) & maxv)
    else:
        if bits >= from_bits or ((acc << (to_bits - bits)) & maxv) != 0:
            raise _validation_error("Invalid non-zero BIP-173 Bech32 padding bits.")
    return out


def _bech32_decode_tlv(raw_value: str, expected_hrp: str) -> bytes:
    """Validate BIP-173 Bech32 string with arbitrary TLV byte length and return payload bytes."""
    raw = str(raw_value or "")
    if not raw or len(raw) > _MAX_BECH32_LEN:
        raise _validation_error(f"Invalid empty or oversized Bech32 {expected_hrp} string.")
    if _CONTROL_OR_SPACE_RE.search(raw):
        raise _validation_error(f"Bech32 {expected_hrp} string must not contain whitespace or control characters.")
    if raw != raw.lower() and raw != raw.upper():
        raise _validation_error(f"Invalid mixed-case Bech32 {expected_hrp} string.")
    cleaned = raw.lower()
    prefix = f"{expected_hrp}1"
    if not cleaned.startswith(prefix):
        raise _validation_error(f"Expected Bech32 prefix '{prefix}'.")
    data_part = cleaned[len(prefix) :]
    if len(data_part) < 6:
        raise _validation_error(f"Bech32 {expected_hrp} payload is too short.")
    words = [_BECH32_ALPHABET.find(ch) for ch in data_part]
    if any(w == -1 for w in words):
        raise _validation_error(f"Invalid BIP-173 Bech32 characters in {expected_hrp}.")
    if _bech32_polymod(_bech32_hrp_expand(expected_hrp) + words) != 1:
        raise _validation_error(f"Invalid BIP-173 Bech32 checksum in {expected_hrp}.")
    return bytes(_convert_bits(words[:-6], 5, 8, pad=False))


def _bech32_encode_tlv(hrp: str, payload: bytes) -> str:
    words = _convert_bits(list(payload), 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + words + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return f"{hrp}1" + "".join(_BECH32_ALPHABET[w] for w in words + checksum)


def _validate_invite_code(code: str) -> str:
    from .api import _NSEC_RE

    if not isinstance(code, str) or not code or not _INVITE_CODE_RE.fullmatch(code) or ".." in code:
        raise _validation_error(
            "Invalid NIP-29 invite code: must be 1-256 safe URL/token characters with no whitespace or control characters."
        )
    if code.lower().startswith("nsec1") or _NSEC_RE.search(code):
        raise _validation_error(
            "Invalid NIP-29 invite code: Bech32 nsec1 secret keys are forbidden in invite codes."
        )
    return code


def _validate_group_id(group_id: str, *, field_name: str = "group_id") -> str:
    if not isinstance(group_id, str):
        raise _validation_error(f"Invalid NIP-29 {field_name}: must be a string.")
    cleaned = group_id
    if (
        not cleaned
        or _has_control_or_whitespace(cleaned)
        or not _GROUP_ID_RE.fullmatch(cleaned)
        or cleaned in (".", "..")
        or ".." in cleaned
        or cleaned.startswith("-")
    ):
        raise _validation_error(
            f"Invalid NIP-29 {field_name}: expected 1-256 safe identifier characters without traversal or leading '-'."
        )
    return cleaned


def _validate_address_coord(coord: str) -> dict[str, Any]:
    if not isinstance(coord, str):
        raise _validation_error("Invalid addressable 'a' tag coordinate: must be a string.")
    if _has_control_or_whitespace(coord):
        raise _validation_error("Invalid addressable 'a' tag coordinate: contains whitespace or control characters.")
    raw = coord
    match = _ADDRESS_COORD_RE.fullmatch(raw)
    if not match:
        raise _validation_error(
            f"Invalid NIP-01 addressable 'a' tag coordinate (expected <kind>:<64-hex-pubkey>:<d-tag>): {raw[:120]!r}"
        )
    kind_str = match.group(1)
    if len(kind_str) > 1 and kind_str.startswith("0"):
        raise _validation_error(
            f"Invalid NIP-01 addressable 'a' tag kind (leading zeros forbidden): {kind_str!r}"
        )
    kind_num = int(kind_str)
    if kind_num < 30000 or kind_num >= 40000:
        raise _validation_error(
            f"Addressable 'a' tag kind out of NIP-01 addressable range (30000..39999): {kind_num}"
        )
    pubkey_hex = match.group(2)
    identifier = match.group(3)
    if len(identifier) > _MAX_ADDRESS_IDENTIFIER_LEN:
        raise _validation_error(
            f"Addressable 'a' tag identifier exceeds maximum length ({_MAX_ADDRESS_IDENTIFIER_LEN} chars)."
        )
    return {
        "coordinate": f"{kind_num}:{pubkey_hex}:{identifier}",
        "kind": kind_num,
        "pubkey": pubkey_hex,
        "identifier": identifier,
    }


def _has_control_or_whitespace(value: str) -> bool:
    return bool(_CONTROL_OR_SPACE_RE.search(value)) or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value
    )


def _is_non_global_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None and _is_non_global_ip(addr.ipv4_mapped):
            return True
        if addr.sixtofour is not None and _is_non_global_ip(addr.sixtofour):
            return True
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            if _is_non_global_ip(server_ip) or _is_non_global_ip(client_ip):
                return True
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
        return True
    return False


def _validate_public_hostname(hostname: str, *, field_name: str) -> None:
    raw_host = str(hostname or "")
    if raw_host.endswith(".."):
        raise _validation_error(f"Invalid NIP-29 {field_name} URL: invalid hostname.")
    host = raw_host[:-1].lower() if raw_host.endswith(".") else raw_host.lower()
    if not host or "%" in host or "\\" in host or _has_control_or_whitespace(host):
        raise _validation_error(f"Invalid NIP-29 {field_name} URL: invalid hostname.")
    if host in _DENIED_BARE_HOSTNAMES or any(host.endswith(suffix) for suffix in _DENIED_HOSTNAME_SUFFIXES):
        raise _validation_error(
            f"Invalid NIP-29 {field_name} URL: local/internal hostname '{host}' is not permitted."
        )
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if all(_NUMERIC_OR_HEX_LABEL_RE.fullmatch(label) for label in labels):
            raise _validation_error(
                f"Invalid NIP-29 {field_name} URL: non-canonical numeric IP literal '{host}' is not permitted."
            )
        if "." not in host or len(host) > 253:
            raise _validation_error(
                f"Invalid NIP-29 {field_name} URL: hostname '{host}' must be a valid multi-label public FQDN."
            )
        if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
            raise _validation_error(
                f"Invalid NIP-29 {field_name} URL: hostname '{host}' contains invalid RFC 1123 DNS labels."
            )
        if not _DNS_TLD_RE.fullmatch(labels[-1]):
            raise _validation_error(
                f"Invalid NIP-29 {field_name} URL: hostname '{host}' must end with an alphabetic TLD."
            )
        return
    if _is_non_global_ip(ip_obj):
        raise _validation_error(
            f"Invalid NIP-29 {field_name} URL: non-global IP address '{host}' is not permitted."
        )


def _validate_display_url(url: str, *, field_name: str) -> str:
    raw = str(url or "")
    if not raw or _has_control_or_whitespace(raw) or "\\" in raw:
        raise _validation_error(f"Invalid NIP-29 {field_name} URL: empty or contains control/whitespace characters.")
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme != "https" or not parsed.hostname:
        raise _validation_error(
            f"Invalid NIP-29 {field_name} URL: must use https:// with a valid public hostname."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise _validation_error(f"Invalid NIP-29 {field_name} URL: must not embed credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise _validation_error(f"Invalid NIP-29 {field_name} URL: invalid port ({exc}).") from exc
    if port == 0:
        raise _validation_error(f"Invalid NIP-29 {field_name} URL: port 0 is not permitted.")
    _validate_public_hostname(parsed.hostname, field_name=field_name)
    return raw


def _validate_relay_hint_url(url: str, *, field_name: str) -> str:
    raw = str(url or "")
    if not raw or _has_control_or_whitespace(raw) or "\\" in raw:
        raise _validation_error(f"Invalid NIP-29 {field_name}: empty or contains control/whitespace characters.")
    if "#" in raw:
        raise _validation_error(f"Invalid NIP-29 {field_name}: must not contain a URL fragment ('#').")
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme != "wss" or not parsed.hostname:
        raise _validation_error(
            f"Invalid NIP-29 {field_name}: must use wss:// with a valid public hostname."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise _validation_error(f"Invalid NIP-29 {field_name}: must not embed credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise _validation_error(f"Invalid NIP-29 {field_name}: invalid port ({exc}).") from exc
    if port == 0:
        raise _validation_error(f"Invalid NIP-29 {field_name}: port 0 is not permitted.")
    _validate_public_hostname(parsed.hostname, field_name=field_name)
    return raw


def encode_naddr(
    identifier: str,
    pubkey_hex: str,
    kind: int = NIP29_KIND_GROUP_METADATA,
    relays: list[str] | None = None,
    invite_code: str | None = None,
) -> str:
    """Encode a NIP-19 naddr1... TLV entity and optionally append a NIP-29 ?invite=<code> suffix."""
    if not _is_strict_int(kind) or kind < 0 or kind > 0xFFFFFFFF:
        raise _validation_error("kind must be an unsigned 32-bit integer.")
    if not isinstance(identifier, str) or not identifier or _has_control_or_whitespace(identifier):
        raise _validation_error("naddr identifier must be a non-empty string without whitespace or control characters.")
    if kind == NIP29_KIND_GROUP_METADATA:
        identifier = _validate_group_id(identifier, field_name="naddr identifier")
    d_bytes = identifier.encode("utf-8")
    if len(d_bytes) > 255:
        raise _validation_error("naddr identifier exceeds 255 UTF-8 bytes.")
    pk = str(pubkey_hex or "").strip().lower()
    if not _HEX64_RE.fullmatch(pk):
        raise _validation_error("pubkey_hex must be 64 lowercase hexadecimal characters.")
    relay_list = list(relays) if relays is not None else []
    if len(relay_list) > _MAX_TLV_RELAYS:
        raise _validation_error(f"naddr relays exceeds maximum allowed count ({_MAX_TLV_RELAYS}).")

    tlv = bytearray()
    tlv.extend([0, len(d_bytes)])
    tlv.extend(d_bytes)
    for relay in relay_list:
        if not isinstance(relay, str):
            raise _validation_error("Each relay URL in naddr TLV must be a string.")
        validated_relay = _validate_relay_hint_url(relay, field_name="naddr relay TLV")
        r_bytes = validated_relay.encode("utf-8")
        if not r_bytes or len(r_bytes) > 255:
            raise _validation_error("Relay URL in naddr TLV must be 1-255 UTF-8 bytes.")
        tlv.extend([1, len(r_bytes)])
        tlv.extend(r_bytes)
    pk_bytes = bytes.fromhex(pk)
    tlv.extend([2, len(pk_bytes)])
    tlv.extend(pk_bytes)
    tlv.extend([3, 4])
    tlv.extend(struct.pack(">I", kind))

    encoded = _bech32_encode_tlv("naddr", bytes(tlv))
    if invite_code is not None:
        clean_code = _validate_invite_code(invite_code)
        return f"{encoded}?invite={urllib.parse.quote(clean_code, safe='')}"
    return encoded


def parse_nip29_invite_uri(uri: str) -> dict[str, Any]:
    """Parse a NIP-29 naddr1... or naddr1...?invite=<code> URI with strict BIP-173 & NIP-19 validation.

    Extracts the optional invite code cleanly for use in a kind:9021 join request `["code", "<code>"]` tag
    while preserving strict BIP-173 Bech32 checksum validation on the `naddr1...` prefix.
    """
    if not isinstance(uri, str) or not uri:
        raise _validation_error("NIP-29 invite URI must be a non-empty string.")
    raw = uri.strip()
    if not raw or _CONTROL_OR_SPACE_RE.search(raw):
        raise _validation_error("NIP-29 invite URI must not contain whitespace or control characters.")
    if "#" in raw:
        raise _validation_error("NIP-29 invite URI must not contain a URL fragment ('#').")

    if raw.lower().startswith("nostr:"):
        raw = raw[6:]
        if not raw:
            raise _validation_error("NIP-29 invite URI is empty after 'nostr:' prefix.")

    if raw.count("?") > 1:
        raise _validation_error("NIP-29 invite URI contains multiple '?' query delimiters.")

    invite_code: str | None = None
    if "?" in raw:
        naddr_part, query_part = raw.split("?", 1)
        if not query_part:
            raise _validation_error("NIP-29 invite URI has an empty query string after '?'.")
        try:
            pairs = urllib.parse.parse_qsl(query_part, keep_blank_values=True, strict_parsing=True)
        except ValueError as exc:
            raise _validation_error(f"Malformed NIP-29 invite URI query string: {exc}") from exc
        invite_values: list[str] = []
        for key, value in pairs:
            if key != "invite":
                raise _validation_error(
                    f"Unsupported query parameter '{key}' in NIP-29 invite URI (only 'invite' is permitted)."
                )
            invite_values.append(value)
        if len(invite_values) != 1:
            raise _validation_error("NIP-29 invite URI must contain exactly one 'invite' parameter when '?' is present.")
        invite_code = _validate_invite_code(invite_values[0])
    else:
        naddr_part = raw

    payload = _bech32_decode_tlv(naddr_part, "naddr")

    identifier: str | None = None
    author: str | None = None
    kind: int | None = None
    relays: list[str] = []

    idx = 0
    total = len(payload)
    while idx < total:
        if idx + 2 > total:
            raise _validation_error("Truncated TLV header in naddr payload.")
        tlv_type = payload[idx]
        tlv_len = payload[idx + 1]
        idx += 2
        if idx + tlv_len > total:
            raise _validation_error(f"Truncated TLV value for type {tlv_type} in naddr payload.")
        val = payload[idx : idx + tlv_len]
        idx += tlv_len

        if tlv_type == 0:
            if identifier is not None:
                raise _validation_error("Duplicate special (type 0) identifier TLV in naddr.")
            try:
                identifier = val.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _validation_error("Invalid UTF-8 in naddr identifier TLV.") from exc
        elif tlv_type == 1:
            if len(relays) >= _MAX_TLV_RELAYS:
                raise _validation_error("naddr exceeds maximum relay TLV entries.")
            try:
                relay_url = val.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _validation_error("Invalid UTF-8 in naddr relay TLV.") from exc
            relays.append(_validate_relay_hint_url(relay_url, field_name="naddr relay TLV"))
        elif tlv_type == 2:
            if len(val) != 32:
                raise _validation_error(f"Invalid naddr author TLV length ({len(val)} bytes; expected 32).")
            if author is not None:
                raise _validation_error("Duplicate author (type 2) TLV in naddr.")
            author = val.hex()
        elif tlv_type == 3:
            if len(val) != 4:
                raise _validation_error(f"Invalid naddr kind TLV length ({len(val)} bytes; expected 4).")
            if kind is not None:
                raise _validation_error("Duplicate kind (type 3) TLV in naddr.")
            kind = struct.unpack(">I", val)[0]
        else:
            # Per NIP-19, unknown TLV types are ignored by decoders.
            continue

    if identifier is None or author is None or kind is None:
        raise _validation_error("Incomplete NIP-19 naddr TLV: identifier (type 0), author (type 2), and kind (type 3) are required.")
    if kind != NIP29_KIND_GROUP_METADATA:
        raise _validation_error(
            f"Invalid NIP-29 invite naddr kind {kind}: expected kind {NIP29_KIND_GROUP_METADATA} (group metadata)."
        )
    identifier = _validate_group_id(identifier, field_name="naddr identifier")

    join_tags: list[list[str]] = [["h", identifier]]
    if invite_code is not None:
        join_tags.append(["code", invite_code])

    return {
        "schema": "legends-buzz.nip29-invite-uri/v1",
        "ok": True,
        "naddr": naddr_part.lower(),
        "group_id": identifier,
        "author": author,
        "kind": kind,
        "is_nip29_group_metadata": kind == NIP29_KIND_GROUP_METADATA,
        "relays": relays,
        "invite_code": invite_code,
        "join_request_kind": NIP29_KIND_JOIN_REQUEST,
        "join_request_tags": join_tags,
    }


def build_join_request_event(
    group_id: str,
    invite_code: str | None = None,
    reason: str = "",
) -> dict[str, Any]:
    """Build an unsigned NIP-29 kind:9021 join-request event template (optional `code` tag)."""
    clean_group = _validate_group_id(group_id, field_name="group_id")
    tags: list[list[str]] = [["h", clean_group]]
    if invite_code is not None:
        tags.append(["code", _validate_invite_code(invite_code)])
    return {
        "kind": NIP29_KIND_JOIN_REQUEST,
        "content": str(reason or ""),
        "tags": tags,
    }


def parse_pin_list_event(event: dict[str, Any]) -> dict[str, Any]:
    """Parse and validate a NIP-29 kind:9010 (update-pin-list) or kind:39005 (group pinned events) event."""
    if not isinstance(event, dict):
        raise _validation_error("NIP-29 pin-list event must be a JSON object.")
    kind = event.get("kind")
    if not _is_strict_int(kind) or kind not in (NIP29_KIND_UPDATE_PIN_LIST, NIP29_KIND_GROUP_PINNED_EVENTS):
        raise _validation_error(
            f"Expected NIP-29 pin-list event kind 9010 or 39005, got {kind!r}."
        )
    tags = _validate_nip01_tags(event.get("tags"), context="NIP-29 pin-list event")

    group_tag_name = "h" if kind == NIP29_KIND_UPDATE_PIN_LIST else "d"
    group_ids: list[str] = []
    pins: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    duplicate_refs: list[str] = []

    for tag in tags:
        t_name = tag[0]
        if t_name == group_tag_name:
            if len(tag) < 2:
                raise _validation_error(f"Malformed '{group_tag_name}' tag in NIP-29 pin list: missing group ID.")
            group_ids.append(_validate_group_id(tag[1], field_name=f"{group_tag_name} tag"))
        elif t_name == "e":
            if len(tag) < 2:
                raise _validation_error("Malformed 'e' tag in NIP-29 pin list: missing event ID.")
            ev_id = tag[1].strip().lower()
            if not _HEX64_RE.fullmatch(ev_id):
                raise _validation_error(f"Invalid 64-hex event ID in pin-list 'e' tag: {tag[1][:80]!r}")
            raw_relay = tag[2] if len(tag) >= 3 else ""
            relay_hint = (
                _validate_relay_hint_url(raw_relay, field_name="pin-list 'e' tag relay hint")
                if raw_relay != ""
                else None
            )
            ref_key = f"e:{ev_id}"
            if ref_key in seen_refs:
                duplicate_refs.append(ref_key)
            seen_refs.add(ref_key)
            pins.append(
                {
                    "type": "e",
                    "event_id": ev_id,
                    "ref": ev_id,
                    "relay": relay_hint,
                }
            )
        elif t_name == "a":
            if len(tag) < 2:
                raise _validation_error("Malformed 'a' tag in NIP-29 pin list: missing addressable coordinate.")
            parsed_coord = _validate_address_coord(tag[1])
            raw_relay = tag[2] if len(tag) >= 3 else ""
            relay_hint = (
                _validate_relay_hint_url(raw_relay, field_name="pin-list 'a' tag relay hint")
                if raw_relay != ""
                else None
            )
            coord = parsed_coord["coordinate"]
            ref_key = f"a:{coord}"
            if ref_key in seen_refs:
                duplicate_refs.append(ref_key)
            seen_refs.add(ref_key)
            pins.append(
                {
                    "type": "a",
                    "coordinate": coord,
                    "kind": parsed_coord["kind"],
                    "pubkey": parsed_coord["pubkey"],
                    "identifier": parsed_coord["identifier"],
                    "ref": coord,
                    "relay": relay_hint,
                }
            )

    if len(group_ids) != 1:
        raise _validation_error(
            f"NIP-29 kind:{kind} pin-list event must carry exactly one '{group_tag_name}' group identifier tag."
        )

    e_count = sum(1 for p in pins if p["type"] == "e")
    a_count = sum(1 for p in pins if p["type"] == "a")
    return {
        "schema": "legends-buzz.nip29-pin-list/v1",
        "ok": True,
        "kind": kind,
        "role": "moderation_update" if kind == NIP29_KIND_UPDATE_PIN_LIST else "relay_snapshot",
        "group_id": group_ids[0],
        "pin_count": len(pins),
        "e_count": e_count,
        "a_count": a_count,
        "clears_pins": len(pins) == 0,
        "duplicate_refs": duplicate_refs,
        "pins": pins,
    }


def build_update_pin_list_event(
    group_id: str,
    pins: list[tuple[str, str] | dict[str, Any]],
) -> dict[str, Any]:
    """Build an unsigned NIP-29 kind:9010 (update-pin-list) moderation event supporting `e` and `a` pins."""
    clean_group = _validate_group_id(group_id, field_name="group_id")
    tags: list[list[str]] = [["h", clean_group]]
    for entry in pins:
        if isinstance(entry, tuple) and len(entry) >= 2:
            tag_type = str(entry[0]).strip().lower()
            ref = str(entry[1]).strip()
            raw_relay = str(entry[2]) if len(entry) >= 3 and entry[2] is not None else ""
            relay = (
                _validate_relay_hint_url(raw_relay, field_name="pin-list relay hint")
                if raw_relay != ""
                else None
            )
        elif isinstance(entry, dict):
            tag_type = str(entry.get("type", "")).strip().lower()
            ref = str(entry.get("ref") or entry.get("event_id") or entry.get("coordinate") or "").strip()
            raw_relay = str(entry.get("relay")) if entry.get("relay") is not None else ""
            relay = (
                _validate_relay_hint_url(raw_relay, field_name="pin-list relay hint")
                if raw_relay != ""
                else None
            )
        else:
            raise _validation_error("Pin entry must be a (type, ref[, relay]) tuple or dict.")

        if tag_type == "e":
            ev_id = ref.lower()
            if not _HEX64_RE.fullmatch(ev_id):
                raise _validation_error(f"Invalid 64-hex event ID for 'e' pin: {ref!r}")
            tag = ["e", ev_id]
        elif tag_type == "a":
            coord = _validate_address_coord(ref)["coordinate"]
            tag = ["a", coord]
        else:
            raise _validation_error(f"Unsupported pin tag type {tag_type!r}; expected 'e' or 'a'.")
        if relay:
            tag.append(relay)
        tags.append(tag)
    return {
        "kind": NIP29_KIND_UPDATE_PIN_LIST,
        "content": "",
        "tags": tags,
    }


def parse_group_metadata_event(event: dict[str, Any]) -> dict[str, Any]:
    """Parse and validate a NIP-29 kind:39000 group metadata or kind:9002 edit-metadata event.

    Extracts standard fields (`name`, `about`, `picture`) plus Jul-2026 extensions:
    `banner` URL, `hidden` visibility flag, single `parent` tag, and ordered `child` tags.
    """
    if not isinstance(event, dict):
        raise _validation_error("NIP-29 group metadata event must be a JSON object.")
    kind = event.get("kind")
    if not _is_strict_int(kind) or kind not in (NIP29_KIND_GROUP_METADATA, NIP29_KIND_EDIT_METADATA):
        raise _validation_error(
            f"Expected NIP-29 group metadata kind 39000 or edit-metadata kind 9002, got {kind!r}."
        )
    tags = _validate_nip01_tags(event.get("tags"), context="NIP-29 group metadata event")

    group_tag_name = "d" if kind == NIP29_KIND_GROUP_METADATA else "h"
    group_ids: list[str] = []
    name: str | None = None
    about: str | None = None
    picture: str | None = None
    banner: str | None = None
    parents: list[str] = []
    children: list[str] = []
    seen_children: set[str] = set()
    membership_authorities: list[str] = []
    flags: set[str] = set()

    for tag in tags:
        t_name = tag[0]
        if t_name == group_tag_name:
            if len(tag) < 2:
                raise _validation_error(f"Malformed '{group_tag_name}' tag in NIP-29 metadata: missing group ID.")
            group_ids.append(_validate_group_id(tag[1], field_name=f"{group_tag_name} tag"))
        elif t_name == "name" and len(tag) >= 2:
            name = tag[1]
        elif t_name == "about" and len(tag) >= 2:
            about = tag[1]
        elif t_name == "picture" and len(tag) >= 2 and tag[1] != "":
            picture = _validate_display_url(tag[1], field_name="picture")
        elif t_name == "banner" and len(tag) >= 2 and tag[1] != "":
            banner = _validate_display_url(tag[1], field_name="banner")
        elif t_name == "parent":
            if len(tag) < 2 or not tag[1].strip():
                raise _validation_error("Malformed NIP-29 'parent' tag: missing parent group ID.")
            parents.append(_validate_group_id(tag[1], field_name="parent tag"))
        elif t_name == "child":
            if len(tag) < 2 or not tag[1].strip():
                raise _validation_error("Malformed NIP-29 'child' tag: missing child group ID.")
            child_id = _validate_group_id(tag[1], field_name="child tag")
            if child_id in seen_children:
                raise _validation_error(f"Duplicate NIP-29 'child' tag for subgroup '{child_id}'.")
            seen_children.add(child_id)
            children.append(child_id)
        elif t_name == "membership_authority":
            if kind == NIP29_KIND_EDIT_METADATA:
                raise _validation_error(
                    "NIP-MA forbids 'membership_authority' on kind:9002 edit-metadata events; "
                    "authority changes only via signed kind:39002 lists."
                )
            if len(tag) < 2 or not tag[1].strip():
                raise _validation_error("Malformed NIP-MA 'membership_authority' tag: missing 64-hex pubkey.")
            ma_pk = tag[1].strip().lower()
            if not _HEX64_RE.fullmatch(ma_pk):
                raise _validation_error(
                    f"Invalid NIP-MA 'membership_authority' pubkey (expected 64-char hex): {tag[1][:80]!r}"
                )
            membership_authorities.append(ma_pk)
        elif t_name in ("private", "public", "closed", "open", "hidden", "restricted", "unrestricted"):
            flags.add(t_name)

    if len(group_ids) != 1:
        raise _validation_error(
            f"NIP-29 kind:{kind} event must carry exactly one '{group_tag_name}' group identifier tag."
        )
    group_id = group_ids[0]

    if len(membership_authorities) > 1:
        raise _validation_error(
            f"NIP-29 kind:{kind} event for '{group_id}' carries {len(membership_authorities)} 'membership_authority' tags; at most one is permitted."
        )
    membership_authority = membership_authorities[0] if membership_authorities else None

    if len(parents) > 1:
        raise _validation_error(
            f"NIP-29 kind:{kind} event for '{group_id}' carries {len(parents)} 'parent' tags; at most one is permitted."
        )
    parent = parents[0] if parents else None
    if parent == group_id:
        raise _validation_error(f"NIP-29 subgroup cycle rejected: group '{group_id}' cannot be its own parent.")
    if group_id in seen_children:
        raise _validation_error(f"NIP-29 subgroup cycle rejected: group '{group_id}' cannot list itself as a child.")
    if parent is not None and parent in seen_children:
        raise _validation_error(
            f"NIP-29 subgroup cycle rejected: group '{group_id}' lists '{parent}' as both parent and child."
        )

    for flag_a, flag_b in (("public", "private"), ("open", "closed"), ("restricted", "unrestricted")):
        if flag_a in flags and flag_b in flags:
            raise _validation_error(
                f"Contradictory NIP-29 group metadata flags for '{group_id}': cannot combine '{flag_a}' and '{flag_b}'."
            )

    hidden = "hidden" in flags
    private = "private" in flags
    closed = "closed" in flags

    return {
        "schema": "legends-buzz.nip29-group-metadata/v1",
        "ok": True,
        "kind": kind,
        "group_id": group_id,
        "name": name,
        "about": about,
        "picture": picture,
        "banner": banner,
        "hidden": hidden,
        "metadata_visible_to_non_members": not hidden,
        "private": private,
        "closed": closed,
        "restricted": "restricted" in flags,
        "parent": parent,
        "children": children,
        "membership_authority": membership_authority,
        "nip_ma_enabled": membership_authority is not None,
        "is_root": parent is None,
        "is_subgroup": parent is not None,
        "membership_inherited": False,
        "admin_roles_inherited": False,
    }


def parse_group_members_event(
    event: dict[str, Any],
    *,
    expected_authority: str | None = None,
) -> dict[str, Any]:
    """Parse and validate a NIP-29 / NIP-MA kind:39002 group members roster event.

    Per NIP-MA, `["membership_authority", "<64-hex-or-none>"]` on `kind:39002` declares the
    next authority receiving control (or `"none"` to return control to the relay). Pass
    `expected_authority` (npub1... or 64-char hex) to verify that the event signer matches
    the expected active membership authority.
    """
    if not isinstance(event, dict):
        raise _validation_error("NIP-29 group members event must be a JSON object.")
    kind = event.get("kind")
    if not _is_strict_int(kind) or kind != NIP29_KIND_GROUP_MEMBERS:
        raise _validation_error(
            f"Expected NIP-29 group members event kind 39002, got {kind!r}."
        )
    tags = _validate_nip01_tags(event.get("tags"), context="NIP-29 group members event")

    expected_authority_hex: str | None = None
    if expected_authority is not None and str(expected_authority).strip():
        from .api import normalize_pubkey

        expected_authority_hex = normalize_pubkey(expected_authority)

    raw_signer = event.get("pubkey")
    signer_pubkey: str | None = None
    if raw_signer is not None:
        if not isinstance(raw_signer, str):
            raise _validation_error("NIP-29 kind:39002 event 'pubkey' must be a 64-char hex string.")
        cleaned_signer = raw_signer.strip().lower()
        if cleaned_signer:
            if not _HEX64_RE.fullmatch(cleaned_signer):
                raise _validation_error(
                    f"Invalid NIP-29 kind:39002 signer pubkey (expected 64-char hex): {raw_signer[:80]!r}"
                )
            signer_pubkey = cleaned_signer

    group_ids: list[str] = []
    membership_authorities: list[str] = []
    members: list[dict[str, Any]] = []
    seen_pubkeys: set[str] = set()
    duplicate_pubkeys: list[str] = []
    community: str | None = None
    valid_until: str | None = None
    roster_type: str | None = None
    owner_pubkey: str | None = None

    for tag in tags:
        t_name = tag[0]
        if t_name == "d":
            if len(tag) < 2:
                raise _validation_error("Malformed 'd' tag in NIP-29 kind:39002: missing group ID.")
            group_ids.append(_validate_group_id(tag[1], field_name="d tag"))
        elif t_name == "p":
            if len(tag) < 2:
                raise _validation_error("Malformed 'p' tag in NIP-29 kind:39002: missing member pubkey.")
            pk = tag[1].strip().lower()
            if not _HEX64_RE.fullmatch(pk):
                raise _validation_error(
                    f"Invalid 64-hex member pubkey in kind:39002 'p' tag: {tag[1][:80]!r}"
                )
            if pk in seen_pubkeys:
                duplicate_pubkeys.append(pk)
            seen_pubkeys.add(pk)
            roles = [r.strip() for r in tag[2:] if r.strip()]
            members.append({"pubkey": pk, "roles": roles})
        elif t_name == "membership_authority":
            if len(tag) != 2 or not tag[1].strip():
                raise _validation_error(
                    "Malformed NIP-MA 'membership_authority' tag: expected ['membership_authority', '<64-hex-or-none>']."
                )
            raw_ma = tag[1]
            if raw_ma == "none":
                membership_authorities.append("none")
            else:
                ma_pk = raw_ma.strip().lower()
                if not _HEX64_RE.fullmatch(ma_pk):
                    raise _validation_error(
                        f"Invalid NIP-MA 'membership_authority' value (expected 64-char hex or 'none'): {raw_ma[:80]!r}"
                    )
                membership_authorities.append(ma_pk)
        elif t_name == "community" and len(tag) >= 2 and tag[1].strip():
            community = tag[1].strip()
        elif t_name == "valid_until" and len(tag) >= 2 and tag[1].strip():
            valid_until = tag[1].strip()
        elif t_name == "t" and len(tag) >= 2 and tag[1].strip():
            roster_type = tag[1].strip()
        elif t_name == "P" and len(tag) >= 2 and tag[1].strip():
            p_upper = tag[1].strip().lower()
            if _HEX64_RE.fullmatch(p_upper):
                owner_pubkey = p_upper

    if len(group_ids) != 1:
        raise _validation_error(
            "NIP-29 kind:39002 event must carry exactly one 'd' group identifier tag."
        )
    group_id = group_ids[0]
    if len(membership_authorities) > 1:
        raise _validation_error(
            f"NIP-29 kind:39002 event for '{group_id}' carries {len(membership_authorities)} 'membership_authority' tags; at most one is permitted."
        )
    membership_authority = membership_authorities[0] if membership_authorities else None
    authority_transition: str | None = None
    if membership_authority == "none":
        authority_transition = "handoff_to_relay"
    elif membership_authority is not None and signer_pubkey is not None:
        authority_transition = "self_pin" if signer_pubkey == membership_authority else "handoff_or_upgrade"

    if expected_authority_hex is not None:
        authority_signed = bool(signer_pubkey and signer_pubkey == expected_authority_hex)
        authority_mismatch = not authority_signed
    else:
        authority_signed = bool(
            membership_authority
            and membership_authority != "none"
            and signer_pubkey
            and signer_pubkey == membership_authority
        )
        authority_mismatch = False

    nip_ma_enabled = bool(
        membership_authority is not None
        or valid_until is not None
        or community is not None
        or expected_authority_hex is not None
    )

    return {
        "schema": "legends-buzz.nip29-group-members/v1",
        "ok": not authority_mismatch,
        "kind": NIP29_KIND_GROUP_MEMBERS,
        "group_id": group_id,
        "signer_pubkey": signer_pubkey,
        "expected_authority": expected_authority_hex,
        "membership_authority": membership_authority,
        "next_membership_authority": membership_authority,
        "authority_transition": authority_transition,
        "community": community,
        "valid_until": valid_until,
        "roster_type": roster_type,
        "owner_pubkey": owner_pubkey,
        "nip_ma_enabled": nip_ma_enabled,
        "authority_signed": authority_signed,
        "authority_mismatch": authority_mismatch,
        "member_count": len(members),
        "duplicate_pubkeys": duplicate_pubkeys,
        "members": members,
    }


def build_subgroup_tree(metadata_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Assemble and diagnose a single-relay NIP-29 subgroup forest from kind:39000 metadata events."""
    if not isinstance(metadata_events, list) or not metadata_events:
        raise _validation_error("build_subgroup_tree requires a non-empty array of kind:39000 metadata events.")
    if len(metadata_events) > _MAX_SUBGROUP_EVENTS:
        raise _validation_error(
            f"build_subgroup_tree exceeds maximum allowed metadata event count ({_MAX_SUBGROUP_EVENTS})."
        )
    nodes: dict[str, dict[str, Any]] = {}
    for ev in metadata_events:
        parsed = parse_group_metadata_event(ev)
        if parsed["kind"] != NIP29_KIND_GROUP_METADATA:
            raise _validation_error("build_subgroup_tree expects kind:39000 group metadata events.")
        gid = parsed["group_id"]
        if gid in nodes:
            raise _validation_error(f"Duplicate kind:39000 metadata event for group '{gid}'.")
        nodes[gid] = parsed

    children_sets: dict[str, set[str]] = {gid: set(node["children"]) for gid, node in nodes.items()}
    dangling_parents: list[dict[str, str]] = []
    asymmetries: list[dict[str, str]] = []
    cycles: list[list[str]] = []

    for gid, node in nodes.items():
        parent_id = node["parent"]
        if parent_id is not None:
            if parent_id not in nodes:
                dangling_parents.append({"group_id": gid, "missing_parent": parent_id})
            elif gid not in children_sets[parent_id]:
                asymmetries.append(
                    {
                        "type": "parent_missing_child_tag",
                        "group_id": gid,
                        "parent_id": parent_id,
                    }
                )
        for child_id in node["children"]:
            if child_id not in nodes:
                asymmetries.append(
                    {
                        "type": "child_metadata_missing",
                        "parent_id": gid,
                        "child_id": child_id,
                    }
                )
            elif nodes[child_id]["parent"] != gid:
                asymmetries.append(
                    {
                        "type": "child_parent_mismatch",
                        "parent_id": gid,
                        "child_id": child_id,
                        "declared_parent": str(nodes[child_id]["parent"]),
                    }
                )

    # O(N) 3-color cycle detection across parent pointers (0=unvisited, 1=visiting, 2=done)
    state: dict[str, int] = {gid: 0 for gid in nodes}
    reported_cycle_sets: set[frozenset[str]] = set()
    for start_id in sorted(nodes.keys()):
        if state[start_id] != 0:
            continue
        index_in_path: dict[str, int] = {}
        path: list[str] = []
        curr: str | None = start_id
        while curr is not None and curr in nodes:
            curr_state = state[curr]
            if curr_state == 2:
                break
            if curr_state == 1:
                cycle = path[index_in_path[curr] :] + [curr]
                key = frozenset(cycle)
                if key not in reported_cycle_sets:
                    reported_cycle_sets.add(key)
                    cycles.append(cycle)
                break
            state[curr] = 1
            index_in_path[curr] = len(path)
            path.append(curr)
            curr = nodes[curr]["parent"]
        for visited_gid in path:
            state[visited_gid] = 2

    children_map: dict[str, list[str]] = {gid: list(node["children"]) for gid, node in nodes.items()}
    children_map_sets: dict[str, set[str]] = {gid: set(node["children"]) for gid, node in nodes.items()}
    for gid, node in nodes.items():
        parent_id = node["parent"]
        if parent_id in children_map and gid not in children_map_sets[parent_id]:
            children_map[parent_id].append(gid)
            children_map_sets[parent_id].add(gid)

    roots = [gid for gid, node in nodes.items() if node["parent"] is None]
    ok = len(cycles) == 0 and len(dangling_parents) == 0 and len(asymmetries) == 0
    return {
        "schema": "legends-buzz.nip29-subgroup-tree/v1",
        "ok": ok,
        "group_count": len(nodes),
        "root_count": len(roots),
        "roots": roots,
        "children_by_parent": children_map,
        "cycles": cycles,
        "dangling_parents": dangling_parents,
        "asymmetries": asymmetries,
        "membership_inherited": False,
        "admin_roles_inherited": False,
        "nodes": nodes,
    }


def _advertises_extension(doc: dict[str, Any], ext_name: str, *, bool_keys: tuple[str, ...] = ()) -> bool:
    """Detect whether a NIP-11 relay document advertises a named Buzz extension."""
    target = ext_name.strip().lower()
    for key in ("supported_nips", "supported_extensions", "extensions", "capabilities", "buzz_extensions"):
        val = doc.get(key)
        if isinstance(val, list) and any(str(item).strip().lower() == target for item in val):
            return True
    for container_key in ("buzz", "nip29"):
        container = doc.get(container_key)
        if isinstance(container, dict):
            if container.get(ext_name) is True or any(container.get(bk) is True for bk in bool_keys):
                return True
            for sub_key in ("supported_extensions", "extensions", "capabilities"):
                exts = container.get(sub_key)
                if isinstance(exts, list) and any(str(item).strip().lower() == target for item in exts):
                    return True
    return False


def _advertises_buzz_groups(doc: dict[str, Any]) -> bool:
    """Detect whether a NIP-11 relay document advertises the `buzz-groups` extension."""
    return _advertises_extension(doc, "buzz-groups", bool_keys=("groups",))


def parse_nip11_nip29(nip11_doc: dict[str, Any] | None) -> dict[str, Any]:
    """Parse NIP-29 and Buzz capability advertisements (`nip29.subgroups`, `buzz-groups`, `buzz-membership-authority`)."""
    doc = nip11_doc if isinstance(nip11_doc, dict) else {}
    supported_nips = doc.get("supported_nips") if isinstance(doc.get("supported_nips"), list) else []
    nip29_obj = doc.get("nip29") if isinstance(doc.get("nip29"), dict) else None
    subgroups_advertised = bool(nip29_obj is not None and nip29_obj.get("subgroups") is True)
    buzz_groups_advertised = _advertises_buzz_groups(doc)
    membership_authority_advertised = _advertises_extension(
        doc, "buzz-membership-authority", bool_keys=("membership_authority", "nip_ma")
    )
    supported = bool(29 in supported_nips or nip29_obj is not None)
    return {
        "supported": supported,
        "subgroups": subgroups_advertised,
        "buzz_groups": buzz_groups_advertised,
        "membership_authority": membership_authority_advertised,
        "raw": nip29_obj,
    }


def inspect_nip29_payload(payload: Any, *, expected_authority: str | None = None) -> dict[str, Any]:
    """Dispatch a NIP-29 / NIP-MA event object or list of kind:39000 events to the matching parser/validator."""
    if isinstance(payload, list):
        return build_subgroup_tree(payload)
    if isinstance(payload, dict):
        kind = payload.get("kind")
        if not _is_strict_int(kind):
            raise _validation_error(
                f"Unsupported NIP-29 event kind {kind!r}; expected integer 9002, 9010, 39000, 39002, or 39005."
            )
        if kind in (NIP29_KIND_UPDATE_PIN_LIST, NIP29_KIND_GROUP_PINNED_EVENTS):
            return parse_pin_list_event(payload)
        if kind in (NIP29_KIND_GROUP_METADATA, NIP29_KIND_EDIT_METADATA):
            return parse_group_metadata_event(payload)
        if kind == NIP29_KIND_GROUP_MEMBERS:
            return parse_group_members_event(payload, expected_authority=expected_authority)
        raise _validation_error(
            f"Unsupported NIP-29 event kind {kind!r}; expected 9002, 9010, 39000, 39002, or 39005."
        )
    raise _validation_error("NIP-29 payload must be a JSON event object or an array of kind:39000 metadata events.")
