"""Canonical SHA-256 hashing, base58 encoding, and NEAR Intents 32-byte VersionedNonce builder."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from datetime import datetime, timedelta, timezone
from typing import Any

from eth_account import Account
from eth_account.messages import encode_defunct

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
VERSIONED_NONCE_MAGIC = bytes([86, 40, 246, 198])  # 0x5628f6c6
VERSIONED_NONCE_VERSION = bytes([0])
DEFAULT_PRODUCTION_SALT_HEX = "252812b3"


def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        out.append(B58_ALPHABET[rem])
    for b in raw:
        if b == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out))


def canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_canonical(payload: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def build_versioned_nonce(
    salt_hex: str = DEFAULT_PRODUCTION_SALT_HEX,
    *,
    now_dt: datetime | None = None,
    ttl_minutes: int = 10,
    random_tail: bytes | None = None,
) -> tuple[str, str]:
    """Build a spec-compliant 32-byte NEAR Intents VersionedNonce (Borsh layout).

    Layout (32 bytes):
      [0..4)   magic prefix [86, 40, 246, 198]
      [4..5)   version byte 0
      [5..9)   4-byte current_salt from intents.near
      [9..17)  uint64 LE deadline (nanoseconds since epoch)
      [17..25) uint64 LE start_time (nanoseconds since epoch)
      [25..32) 7 random bytes
    Returns (nonce_base64, deadline_iso_utc).
    """
    salt = bytes.fromhex(salt_hex)
    if len(salt) != 4:
        raise ValueError(f"Expected 4-byte salt, got {len(salt)} bytes")
    now = now_dt or datetime.now(timezone.utc)
    dl = now + timedelta(minutes=ttl_minutes)
    tail = random_tail if random_tail is not None else os.urandom(7)
    if len(tail) != 7:
        raise ValueError("random_tail must be exactly 7 bytes")

    dl_ns = int(dl.timestamp() * 1000) * 1_000_000
    start_ns = int(now.timestamp() * 1000) * 1_000_000
    raw = VERSIONED_NONCE_MAGIC + VERSIONED_NONCE_VERSION + salt + struct.pack("<Q", dl_ns) + struct.pack("<Q", start_ns) + tail
    assert len(raw) == 32
    return base64.b64encode(raw).decode("ascii"), dl.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def sign_erc191_empty_intent(
    private_key: bytes | str | None = None,
    *,
    salt_hex: str = DEFAULT_PRODUCTION_SALT_HEX,
    verifying_contract: str = "intents.near",
    ttl_minutes: int = 10,
) -> dict[str, Any]:
    """Create a cryptographically signed ERC-191 ownership proof (`intents: []`) for NEAR Confidential Intents auth.

    Never moves funds — strictly proves EVM wallet ownership to mint a User-Session JWT
    via POST /v0/auth/authenticate. Normalizes secp256k1 recovery byte v to {0, 1}.
    """
    acct = Account.from_key(private_key) if private_key else Account.create()
    addr_lower = acct.address.lower()
    nonce_b64, deadline_str = build_versioned_nonce(salt_hex=salt_hex, ttl_minutes=ttl_minutes)
    payload_str = json.dumps(
        {
            "signer_id": addr_lower,
            "verifying_contract": verifying_contract,
            "deadline": deadline_str,
            "nonce": nonce_b64,
            "intents": [],
        },
        separators=(",", ":"),
    )
    signed = Account.sign_message(encode_defunct(text=payload_str), acct.key)
    v_norm = signed.v - 27 if signed.v >= 27 else signed.v
    sig_bytes = signed.r.to_bytes(32, "big") + signed.s.to_bytes(32, "big") + bytes([v_norm])
    return {
        "address": acct.address,
        "signer_id": addr_lower,
        "deadline": deadline_str,
        "nonce": nonce_b64,
        "signedData": {
            "standard": "erc191",
            "payload": payload_str,
            "signature": "secp256k1:" + b58encode(sig_bytes),
        },
    }
