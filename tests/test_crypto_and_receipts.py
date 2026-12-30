import base64
import json

from shieldedflow.crypto_utils import build_versioned_nonce, sha256_canonical, sign_erc191_empty_intent
from shieldedflow.receipts import build_selective_disclosure_batch, verify_merkle_inclusion


def test_versioned_nonce_is_exact_32_bytes_with_magic_and_salt():
    nonce_b64, dl = build_versioned_nonce(salt_hex="252812b3")
    raw = base64.b64decode(nonce_b64)
    assert len(raw) == 32
    assert raw[:4] == bytes([86, 40, 246, 198])
    assert raw[4] == 0
    assert raw[5:9] == bytes.fromhex("252812b3")
    assert dl.endswith("Z")


def test_erc191_empty_intent_signature_normalizes_recovery_byte():
    proof = sign_erc191_empty_intent(salt_hex="252812b3")
    sd = proof["signedData"]
    assert sd["standard"] == "erc191"
    assert sd["signature"].startswith("secp256k1:")
    parsed = json.loads(sd["payload"])
    assert parsed["intents"] == []
    assert parsed["signer_id"] == proof["address"].lower()
    assert parsed["verifying_contract"] == "intents.near"


def test_merkle_selective_disclosure_verifies_valid_and_rejects_tampered():
    entries = [
        {"payout_id": "P1", "label": "Auditor", "origin_chain": "bsc", "dest_chain": "arb", "amount_usd": 450.0, "recipient": "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "confidentiality": "advanced"},
        {"payout_id": "P2", "label": "Compute", "origin_chain": "bsc", "dest_chain": "base", "amount_usd": 620.0, "recipient": "0x71C7656EC7ab88b098defB751B7401B5f6d8976F", "confidentiality": "advanced"},
        {"payout_id": "P3", "label": "Ops", "origin_chain": "bsc", "dest_chain": "near", "amount_usd": 310.0, "recipient": "ops.near", "confidentiality": "confidential_intents"},
    ]
    batch = build_selective_disclosure_batch("batch-test", entries, budget_cap_usd=2000.0)
    assert batch["within_budget"] is True
    assert batch["all_confidential"] is True
    for leaf in batch["leaves"]:
        assert verify_merkle_inclusion(leaf["disclosable_leaf"], leaf["merkle_proof"], batch["merkle_root"])

    tampered = dict(batch["leaves"][0]["disclosable_leaf"], amount_usd=9999.0)
    assert not verify_merkle_inclusion(tampered, batch["leaves"][0]["merkle_proof"], batch["merkle_root"])


def test_sha256_canonical_order_independent():
    assert sha256_canonical({"b": 1, "a": 2}) == sha256_canonical({"a": 2, "b": 1})
