"""QUIC Retry packet captures and address validation tokens.

A Retry packet is a long header packet with the fixed bit and the Retry type
bits set, a version, a destination and a source connection id, an opaque
address validation token and a sixteen byte integrity tag.  A token is a
base64url blob holding the issue time in milliseconds, the client address, the
lifetime and a truncated HMAC over those bytes.

A capture is a newline separated list of packets.  Inspection walks parse,
canonical, token, replay, policy and settle; the first refusing stage ends the
walk, and a refused capture reports neither packets nor a digest.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import struct

ERROR = "invalid retry capture"
STAGES = ["parse", "canonical", "token", "replay", "policy", "settle"]
VERSION = 1
TAG_LEN = 16
DCID_MIN = 8
CID_MAX = 20
TOKEN_MIN = 32
TOKEN_MAX = 512
KEY_MIN = 16
KEY_MAX = 64
HEX_ALL = "0123456789abcdefABCDEF"
B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
MAX_CAPTURE = 256

PROFILES = {
    "edge": {"max_age_ms": 10000, "max_tokens": 4, "max_packet": 1280},
    "core": {"max_age_ms": 60000, "max_tokens": 16, "max_packet": 1500},
    "lab": {"max_age_ms": 300000, "max_tokens": 64, "max_packet": 4096},
}
DEFAULT_PROFILE = "edge"


def retry_limits(profile=DEFAULT_PROFILE):
    """Return the caps that a capture inspected under this profile must obey."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_age_ms": entry["max_age_ms"],
        "max_tokens": entry["max_tokens"],
        "max_packet": entry["max_packet"],
        "dcid_bytes": (DCID_MIN, CID_MAX),
        "token_chars": (TOKEN_MIN, TOKEN_MAX),
    }


def _take(raw, position, count):
    chunk = raw[position["at"] : position["at"] + count * 2]
    if len(chunk) != count * 2:
        raise ValueError(ERROR)
    position["at"] += count * 2
    return chunk


def parse_packet(text):
    """Read one hexadecimal Retry packet without judging its token."""
    raw = str(text).strip()
    if not raw or len(raw) % 2 or len(raw) < 126 or len(raw) > 4096:
        raise ValueError(ERROR)
    if any(ch not in HEX_ALL for ch in raw):
        raise ValueError(ERROR)
    position = {"at": 0}
    first = int(_take(raw, position, 1), 16)
    if first != 0xF0:
        raise ValueError(ERROR)
    version = int(_take(raw, position, 4), 16)
    if version != VERSION:
        raise ValueError(ERROR)
    dcid_len = int(_take(raw, position, 1), 16)
    if not DCID_MIN <= dcid_len <= CID_MAX:
        raise ValueError(ERROR)
    dcid = _take(raw, position, dcid_len)
    scid_len = int(_take(raw, position, 1), 16)
    if scid_len > CID_MAX:
        raise ValueError(ERROR)
    scid = _take(raw, position, scid_len)
    if len(raw) - position["at"] <= TAG_LEN * 2:
        raise ValueError(ERROR)
    token_hex = raw[position["at"] : -TAG_LEN * 2]
    tag = raw[-TAG_LEN * 2 :]
    try:
        token = bytes.fromhex(token_hex).decode("ascii")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(ERROR) from exc
    if not TOKEN_MIN <= len(token) <= TOKEN_MAX:
        raise ValueError(ERROR)
    if any(ch not in B64URL for ch in token):
        raise ValueError(ERROR)
    return {"version": version, "dcid": dcid, "scid": scid, "token": token, "tag": tag}


def parse_capture(document):
    """Read a capture of packets, one hexadecimal packet per line."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or len(lines) > MAX_CAPTURE:
        raise ValueError(ERROR)
    return {"packets": [parse_packet(line) for line in lines]}


def _conn_id(value, minimum):
    text = str(value)
    low = text.lower()
    if len(text) % 2 or not minimum <= len(low) // 2 <= CID_MAX:
        raise ValueError(ERROR)
    if any(ch not in HEX_ALL for ch in text):
        raise ValueError(ERROR)
    return low


def _hex_field(value, size):
    text = str(value)
    if len(text) != size * 2:
        raise ValueError(ERROR)
    if any(ch not in HEX_ALL for ch in text):
        raise ValueError(ERROR)
    return text.lower()


def _token_text(value):
    text = str(value)
    if not TOKEN_MIN <= len(text) <= TOKEN_MAX:
        raise ValueError(ERROR)
    if any(ch not in B64URL for ch in text):
        raise ValueError(ERROR)
    pad = "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(text + pad)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    canonical = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if canonical != text:
        raise ValueError(ERROR)
    return text


def _canonical_packet(packet):
    version = packet.get("version")
    if int(version) != VERSION:
        raise ValueError(ERROR)
    return {
        "version": VERSION,
        "dcid": _conn_id(packet.get("dcid"), DCID_MIN),
        "scid": _conn_id(packet.get("scid"), 0),
        "token": _token_text(packet.get("token")),
        "tag": _hex_field(packet.get("tag"), TAG_LEN),
    }


def packet_digest(packet):
    """A stable fingerprint of one packet."""
    payload = json.dumps(
        {
            "version": int(packet["version"]),
            "dcid": str(packet["dcid"]),
            "scid": str(packet["scid"]),
            "token": str(packet["token"]),
            "tag": str(packet["tag"]),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def canonical_capture(record):
    """Order packets by identity and fold harmless repetition."""
    packets = [_canonical_packet(packet) for packet in record["packets"]]
    folded = {}
    for packet in packets:
        dcid = packet["dcid"]
        if dcid in folded and folded[dcid] != packet:
            raise ValueError(ERROR)
        folded[dcid] = packet
    return {"packets": [folded[dcid] for dcid in sorted(folded)]}


def issue_token(address, now_ms, key, lifetime_ms):
    """Mint a token bound to one client address."""
    text = str(address)
    if not 3 <= len(text) <= 64 or not text.isascii():
        raise ValueError(ERROR)
    if any(ch.isspace() for ch in text):
        raise ValueError(ERROR)
    if not isinstance(key, (bytes, bytearray)) or not KEY_MIN <= len(key) <= KEY_MAX:
        raise ValueError(ERROR)
    if not 1000 <= int(lifetime_ms) <= 600000:
        raise ValueError(ERROR)
    payload = (
        struct.pack(">Q", int(now_ms))
        + struct.pack(">B", len(text))
        + text.encode("ascii")
        + struct.pack(">I", int(lifetime_ms))
    )
    mac = hmac.new(bytes(key), payload, hashlib.sha256).digest()[:TAG_LEN]
    return base64.urlsafe_b64encode(payload + mac).decode("ascii").rstrip("=")


def _decode_token(token, key):
    text = str(token)
    if not TOKEN_MIN <= len(text) <= TOKEN_MAX:
        raise ValueError(ERROR)
    if any(ch not in B64URL for ch in text):
        raise ValueError(ERROR)
    pad = "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(text + pad)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not 29 <= len(raw) <= 620:
        raise ValueError(ERROR)
    (issued_ms,) = struct.unpack(">Q", raw[:8])
    address_len = raw[8]
    if not 3 <= address_len <= 64:
        raise ValueError(ERROR)
    if len(raw) != 29 + address_len:
        raise ValueError(ERROR)
    try:
        address = raw[9 : 9 + address_len].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc
    (lifetime_ms,) = struct.unpack(">I", raw[9 + address_len : 13 + address_len])
    mac = raw[13 + address_len :]
    expected = hmac.new(bytes(key), raw[: 13 + address_len], hashlib.sha256).digest()[:TAG_LEN]
    if not hmac.compare_digest(mac, expected):
        raise ValueError(ERROR)
    return {"issued_ms": issued_ms, "address": address, "lifetime_ms": lifetime_ms}


def check_token(token, address, now_ms, key, profile=DEFAULT_PROFILE):
    """Validate one token against the client address and the wall clock."""
    caps = retry_limits(profile)
    info = _decode_token(token, key)
    if info["address"] != str(address):
        raise ValueError(ERROR)
    age = int(now_ms) - info["issued_ms"]
    if age < 0:
        raise ValueError(ERROR)
    if age >= info["lifetime_ms"]:
        raise ValueError(ERROR)
    if age > caps["max_age_ms"]:
        raise ValueError(ERROR)
    return {
        "profile": profile,
        "address": info["address"],
        "age_ms": age,
        "remaining_ms": info["lifetime_ms"] - age,
    }


def merge_captures(current, incoming):
    """Fold a newer capture into an older one; the newer packet wins."""
    table = {packet["dcid"]: packet for packet in current["packets"]}
    for packet in incoming["packets"]:
        table[packet["dcid"]] = packet
    return {"packets": [table[dcid] for dcid in sorted(table)]}


def resolve_packet(record, dcid):
    """Look up one packet by its exact destination connection id."""
    wanted = str(dcid).lower()
    for packet in record["packets"]:
        if packet["dcid"] == wanted:
            return packet
    raise KeyError(wanted)


def inspect_capture(document, address, now_ms, key, profile=DEFAULT_PROFILE):
    """Run the six stage inspection and report the first refusing stage."""
    caps = retry_limits(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "packets": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        record = parse_capture(document)
    except ValueError:
        result.update(reason="malformed_capture", stages=list(attempted))
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        record = canonical_capture(record)
    except ValueError:
        result.update(reason="noncanonical_capture", stages=list(attempted))
        return result
    result["stage"] = "token"
    attempted.append("token")
    try:
        for packet in record["packets"]:
            check_token(packet["token"], address, now_ms, key, profile)
    except ValueError:
        result.update(reason="bad_token", stages=list(attempted))
        return result
    result["stage"] = "replay"
    attempted.append("replay")
    seen = set()
    for packet in record["packets"]:
        if packet["token"] in seen:
            result.update(reason="token_replay", stages=list(attempted))
            return result
        seen.add(packet["token"])
    result["stage"] = "policy"
    attempted.append("policy")
    if len(record["packets"]) > caps["max_tokens"]:
        result.update(reason="too_many_tokens", stages=list(attempted))
        return result
    result["stage"] = "settle"
    attempted.append("settle")
    digest = hashlib.sha256(
        "\n".join(packet_digest(packet) for packet in record["packets"]).encode("utf-8")
    ).hexdigest()
    result.update(
        state="loaded",
        reason="",
        stages=list(attempted),
        packets=record["packets"],
        digest=digest,
        profile=profile,
    )
    return result