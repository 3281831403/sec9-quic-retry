"""Public smoke tests for QUIC Retry capture inspection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct

import pytest

from quicretry import (
    canonical_capture,
    check_token,
    inspect_capture,
    issue_token,
    merge_captures,
    packet_digest,
    parse_capture,
    resolve_packet,
    retry_limits,
)

VERSION = 1
ADDR = "203.0.113.77:4433"
OTHER = "198.51.100.99:4433"
KEY = b"quic-retry-key-0000000000000000"
NOW = 1_800_000_000_000
DCID_A = "0102030405060708"
DCID_B = "0a0b0c0d0e0f1011"
DCID_C = "1112131415161718"
SCID = "1111111111111111"
TAG = "22" * 16


def token(address, issued_ms, lifetime_ms=60000, key=KEY):
    payload = (
        struct.pack(">Q", issued_ms) + struct.pack(">B", len(address))
        + address.encode("ascii")
        + struct.pack(">I", lifetime_ms)
    )
    mac = hmac.new(key, payload, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(payload + mac).decode("ascii").rstrip("=")


def packet(dcid, tok, scid=SCID, first=0xF0, version=VERSION, tag=TAG):
    return (
        "%02x" % first
        + "%08x" % version
        + "%02x" % (len(dcid) // 2)
        + dcid.lower()
        + "%02x" % (len(scid) // 2)
        + scid.lower()
        + tok.encode("ascii").hex()
        + tag.lower()
    )


def capture(*packets):
    return "\n".join(packets)


def dcid_at(index):
    return "%016x" % (0x0A00000000000000 + index)


def test_limits_follow_the_profile() -> None:
    edge = retry_limits()
    assert edge["profile"] == "edge"
    assert (edge["max_age_ms"], edge["max_tokens"], edge["max_packet"]) == (10000, 4, 1280)
    core = retry_limits("core")
    assert (core["max_age_ms"], core["max_tokens"], core["max_packet"]) == (60000, 16, 1500)
    assert retry_limits("lab")["max_tokens"] == 64
    assert core["dcid_bytes"] == (8, 20)
    assert core["token_chars"] == (32, 512)
    for bad in ("EDGE", "", "mesh"):
        with pytest.raises(ValueError):
            retry_limits(bad)


def test_capture_is_ordered_and_the_digest_is_stable() -> None:
    first = packet(DCID_A, token(ADDR, NOW))
    second = packet(DCID_B, token(ADDR, NOW - 1))
    loaded = inspect_capture(capture(first, second).upper(), ADDR, NOW, KEY)
    assert loaded["state"] == "loaded"
    assert loaded["stage"] == "settle"
    assert loaded["stages"] == ["parse", "canonical", "token", "replay", "policy", "settle"]
    assert [item["dcid"] for item in loaded["packets"]] == [DCID_A, DCID_B]
    assert [item["scid"] for item in loaded["packets"]] == [SCID, SCID]
    assert len(loaded["digest"]) == 64
    reordered = inspect_capture(capture(second, first), ADDR, NOW, KEY)
    assert reordered["digest"] == loaded["digest"]
    changed = capture(first, packet(DCID_B, token(ADDR, NOW + 1)))
    assert inspect_capture(changed, ADDR, NOW, KEY)["digest"] != loaded["digest"]


def test_duplicate_packets_fold_and_conflicts_are_refused() -> None:
    tok = token(ADDR, NOW)
    same = capture(packet(DCID_A, tok), packet(DCID_A, tok))
    folded = inspect_capture(same, ADDR, NOW, KEY)
    assert folded["state"] == "loaded"
    assert len(folded["packets"]) == 1
    conflict = capture(packet(DCID_A, tok), packet(DCID_A, token(ADDR, NOW + 3)))
    refused = inspect_capture(conflict, ADDR, NOW, KEY)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "canonical"
    assert refused["reason"] == "noncanonical_capture"
    assert refused["stages"] == ["parse", "canonical"]
    assert refused["packets"] is None
    assert refused["digest"] is None
    with pytest.raises(ValueError):
        canonical_capture(parse_capture(conflict))


def test_token_age_and_capture_size_follow_the_profile() -> None:
    fresh = capture(*[packet(dcid_at(index), token(ADDR, NOW - index)) for index in range(4)])
    assert inspect_capture(fresh, ADDR, NOW, KEY)["state"] == "loaded"
    five = capture(*[packet(dcid_at(index), token(ADDR, NOW - index)) for index in range(5)])
    refused = inspect_capture(five, ADDR, NOW, KEY)
    assert refused["stage"] == "policy"
    assert refused["reason"] == "too_many_tokens"
    assert refused["stages"] == ["parse", "canonical", "token", "replay", "policy"]
    assert inspect_capture(five, ADDR, NOW, KEY, profile="core")["state"] == "loaded"
    stale = capture(packet(DCID_A, token(ADDR, NOW - 20000)))
    assert inspect_capture(stale, ADDR, NOW, KEY)["reason"] == "bad_token"
    assert inspect_capture(stale, ADDR, NOW, KEY, profile="core")["state"] == "loaded"


def test_lookup_is_exact_and_merge_prefers_the_newer_packet() -> None:
    left = capture(packet(DCID_A, token(ADDR, NOW)), packet(DCID_B, token(ADDR, NOW)))
    right = capture(packet(DCID_C, token(ADDR, NOW)), packet(DCID_A, token(ADDR, NOW + 1)))
    merged = merge_captures(parse_capture(left), parse_capture(right))
    assert [item["dcid"] for item in merged["packets"]] == [DCID_A, DCID_B, DCID_C]
    assert resolve_packet(merged, DCID_A)["token"] == token(ADDR, NOW + 1)
    assert resolve_packet(merged, DCID_B)["token"] == token(ADDR, NOW)
    for shorter in ("01020304050607", "0"):
        with pytest.raises(KeyError):
            resolve_packet(merged, shorter)
    assert len(packet_digest(merged["packets"][0])) == 64
    assert issue_token(ADDR, NOW, KEY, 60000) == token(ADDR, NOW)