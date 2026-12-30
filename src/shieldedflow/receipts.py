"""Selective-Disclosure Cryptographic Merkle Audit Receipts for Confidential Payroll & Agent Payouts.

Allows a CFO, DAO multisig, or auditor to verify batch budget compliance and a single
contractor's payout inclusion WITHOUT disclosing other recipients' addresses or amounts.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from .crypto_utils import sha256_canonical


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hash_pair(left_hex: str, right_hex: str) -> str:
    return _sha256_hex(bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def build_selective_disclosure_batch(
    batch_id: str,
    entries: list[dict[str, Any]],
    *,
    budget_cap_usd: float,
    deterministic_salts: bool = True,
) -> dict[str, Any]:
    """Construct a Merkle-committed selective-disclosure receipt over confidential agent payouts."""
    if not entries:
        raise ValueError("entries cannot be empty")

    leaves: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []
    total_usd = 0.0
    all_confidential = True

    for idx, entry in enumerate(entries):
        salt = (
            hashlib.sha256(f"{batch_id}:{entry['payout_id']}:{idx}".encode()).hexdigest()[:24]
            if deterministic_salts
            else secrets.token_hex(12)
        )
        recipient_commitment = _sha256_hex(f"{salt}:{entry['recipient']}".encode("utf-8"))
        leaf_payload = {
            "payout_id": entry["payout_id"],
            "role": entry.get("label", ""),
            "origin_chain": entry.get("origin_chain", "bsc"),
            "dest_chain": entry.get("dest_chain", ""),
            "amount_usd": round(float(entry["amount_usd"]), 2),
            "confidentiality": entry.get("confidentiality", "default_confidential_oct2026"),
            "recipient_commitment": recipient_commitment,
            "salt": salt,
        }
        leaf_hash = sha256_canonical(leaf_payload)
        leaves.append(
            {
                "index": idx,
                "payout_id": entry["payout_id"],
                "leaf_hash": leaf_hash,
                "recipient_commitment": recipient_commitment,
                "disclosable_leaf": leaf_payload,
            }
        )
        leaf_hashes.append(leaf_hash)
        total_usd += float(entry["amount_usd"])
        if str(entry.get("confidentiality", "")).lower() == "public":
            all_confidential = False

    # Build standard binary Merkle tree (duplicate trailing odd node)
    levels: list[list[str]] = [leaf_hashes[:]]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt: list[str] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if (i + 1) < len(cur) else cur[i]
            nxt.append(_hash_pair(left, right))
        levels.append(nxt)

    merkle_root = levels[-1][0]

    # Precompute Merkle inclusion proofs for every leaf so any single contractor can be audited selectively
    for leaf in leaves:
        idx = leaf["index"]
        proof: list[dict[str, str]] = []
        pos = idx
        for lvl in levels[:-1]:
            if pos % 2 == 0:
                sib = lvl[pos + 1] if (pos + 1) < len(lvl) else lvl[pos]
                proof.append({"position": "right", "hash": sib})
            else:
                sib = lvl[pos - 1]
                proof.append({"position": "left", "hash": sib})
            pos //= 2
        leaf["merkle_proof"] = proof

    return {
        "batch_id": batch_id,
        "merkle_root": merkle_root,
        "payout_count": len(entries),
        "total_usd": round(total_usd, 2),
        "budget_cap_usd": round(budget_cap_usd, 2),
        "within_budget": round(total_usd, 2) <= round(budget_cap_usd, 2),
        "all_confidential": all_confidential,
        "public_summary": {
            "batch_id": batch_id,
            "merkle_root": merkle_root,
            "payout_count": len(entries),
            "total_usd": round(total_usd, 2),
            "budget_compliant": round(total_usd, 2) <= round(budget_cap_usd, 2),
            "individual_recipients_disclosed": 0,
        },
        "leaves": leaves,
    }


def verify_merkle_inclusion(
    disclosable_leaf: dict[str, Any],
    merkle_proof: list[dict[str, str]],
    expected_root: str,
) -> bool:
    """Independently verify that a single selectively disclosed payout belongs to expected_root."""
    cur = sha256_canonical(disclosable_leaf)
    for step in merkle_proof:
        sib = step["hash"]
        if step["position"] == "right":
            cur = _hash_pair(cur, sib)
        elif step["position"] == "left":
            cur = _hash_pair(sib, cur)
        else:
            return False
    return cur == expected_root
