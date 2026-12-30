"""End-to-end live BNB Chain × NEAR Confidential Intents treasury workflow & evidence generator."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .crypto_utils import sha256_canonical
from .near_intents import NearIntentsClient
from .policy_engine import AgentGrantPolicy, PayoutIntent, evaluate_payout
from .privacy_analyzer import plan_anti_correlation_splits, score_onchain_exposure
from .receipts import build_selective_disclosure_batch, verify_merkle_inclusion

# Valid test destination addresses across chains (zero real funds; dry=True never creates deposit txs)
DEST_EVM_ARB = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
DEST_EVM_BASE = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
DEST_SOL = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
DEST_NEAR = "contractor-ops.near"


def _find_token(tokens: list[dict[str, Any]], chain: str, symbol: str) -> dict[str, Any]:
    for t in tokens:
        if str(t.get("blockchain", "")).lower() == chain.lower() and str(t.get("symbol", "")).upper() == symbol.upper():
            return t
    raise ValueError(f"Token not found on 1Click: {chain}:{symbol}")


def run_live_audit(client: NearIntentsClient) -> dict[str, Any]:
    """Run live BNB Chain × NEAR Confidential Intents discovery, auth, quotes, splits, policy gates & Merkle receipts."""
    run_id = f"sf-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    started_at = datetime.now(timezone.utc).isoformat()

    # 1. Live ERC-191 Confidential Intents User-Session auth + private balance probe + session refresh
    auth_proof = client.authenticate_erc191()
    balances_proof = client.get_confidential_balances()
    refresh_proof = client.refresh_user_session()

    # 2. Live 1Click Token Discovery (all active tokens + BNB Chain subset)
    all_tokens = client.list_tokens(exclude_deprecated=True)
    bnb_tokens = [t for t in all_tokens if str(t.get("blockchain", "")).lower() == "bsc"]

    bsc_usdc = _find_token(all_tokens, "bsc", "USDC")
    bsc_usdt = _find_token(all_tokens, "bsc", "USDT")
    bsc_bnb = _find_token(all_tokens, "bsc", "BNB")
    arb_usdc = _find_token(all_tokens, "arb", "USDC")
    base_usdc = _find_token(all_tokens, "base", "USDC")
    near_usdc = _find_token(all_tokens, "near", "USDC")
    sol_usdc = _find_token(all_tokens, "sol", "USDC")
    eth_usdc = _find_token(all_tokens, "eth", "USDC")

    refund_addr = auth_proof["address"]

    # 3. Execute 5 LIVE BNB Chain Cross-Chain Confidential Intents Quotes (zero mocks!)
    corridor_specs = [
        ("CORR-1", "BSC USDC → Arbitrum USDC", bsc_usdc, arb_usdc, 250.0, DEST_EVM_ARB, "DESTINATION_CHAIN"),
        ("CORR-2", "BSC USDT → Base USDC", bsc_usdt, base_usdc, 500.0, DEST_EVM_BASE, "DESTINATION_CHAIN"),
        ("CORR-3", "BSC BNB → NEAR Intents USDC", bsc_bnb, near_usdc, 0.5, DEST_NEAR, "INTENTS"),
        ("CORR-4", "BSC USDC → Solana USDC", bsc_usdc, sol_usdc, 320.0, DEST_SOL, "DESTINATION_CHAIN"),
        ("CORR-5", "BSC USDT → Ethereum USDC", bsc_usdt, eth_usdc, 600.0, DEST_EVM_ARB, "DESTINATION_CHAIN"),
    ]
    live_corridors: list[dict[str, Any]] = []
    for cid, label, orig, dest, human_amt, recip, rtype in corridor_specs:
        base_units = str(int(round(human_amt * (10 ** int(orig["decimals"])))))
        q = client.request_quote(
            origin_asset=orig["assetId"],
            destination_asset=dest["assetId"],
            amount_base_units=base_units,
            refund_to=refund_addr,
            recipient=recip,
            deposit_type="ORIGIN_CHAIN",
            recipient_type=rtype,
            refund_type="ORIGIN_CHAIN",
            confidentiality="advanced" if client.config.partner_api_key else None,
            dry=True,
        )
        live_corridors.append(
            {
                "corridor_id": cid,
                "label": label,
                "origin_chain": orig["blockchain"],
                "origin_symbol": orig["symbol"],
                "dest_chain": dest["blockchain"],
                "dest_symbol": dest["symbol"],
                "input_human": human_amt,
                **q,
            }
        )

    # 4. Anti-Correlation Split-Tranche Execution on a $1,200 Confidential Contractor Payout (3 live odd-cent quotes!)
    split_plans = plan_anti_correlation_splits(1200.0, num_tranches=3, seed=f"bnb-contractor-{run_id[:11]}")
    split_quotes: list[dict[str, Any]] = []
    for tr in split_plans:
        base_units = str(int(round(tr.amount_usd * (10 ** int(bsc_usdc["decimals"])))))
        tq = client.request_quote(
            origin_asset=bsc_usdc["assetId"],
            destination_asset=arb_usdc["assetId"],
            amount_base_units=base_units,
            refund_to=refund_addr,
            recipient=DEST_EVM_ARB,
            deposit_type="ORIGIN_CHAIN",
            recipient_type="DESTINATION_CHAIN",
            refund_type="ORIGIN_CHAIN",
            confidentiality="advanced" if client.config.partner_api_key else None,
            dry=True,
        )
        split_quotes.append({**tr.to_dict(), **tq})

    # 5. Agent Grant Policy Gate & Timelock Evaluation (Demonstrate APPROVED, TIMELOCK_HELD, and BLOCKED fail-closed!)
    policy = AgentGrantPolicy(
        agent_id="treasury-ops-agent-01",
        max_single_payout_usd=1500.0,
        max_batch_usd=3500.0,
        timelock_threshold_usd=900.0,
        max_spread_bps=150.0,
        require_confidential=True,
    )
    agent_requests = [
        PayoutIntent("PAY-01", "Senior Rust Auditor (Arbitrum)", "bsc", "USDC", "arb", "USDC", 480.0, DEST_EVM_ARB, "advanced", live_corridors[0]["effective_spread_bps"], 3),
        PayoutIntent("PAY-02", "LLM Compute Vendor (Base)", "bsc", "USDT", "base", "USDC", 620.0, DEST_EVM_BASE, "advanced", live_corridors[1]["effective_spread_bps"], 3),
        PayoutIntent("PAY-03", "Cross-Chain Liquidity Agent (NEAR)", "bsc", "BNB", "near", "USDC", 229.5, DEST_NEAR, "confidential_intents", live_corridors[2]["effective_spread_bps"], 1),
        PayoutIntent("PAY-04", "Design Agency Retainer (Arbitrum — High Value)", "bsc", "USDC", "arb", "USDC", 1200.0, DEST_EVM_ARB, "advanced", live_corridors[0]["effective_spread_bps"], 3),
        PayoutIntent("PAY-05", "Rogue Unshielded Payout Attempt (Public Mode)", "bsc", "USDC", "arb", "USDC", 300.0, DEST_EVM_ARB, "public", 5.0, 1),
        PayoutIntent("PAY-06", "Over-Cap / Sanctioned Target Attempt", "bsc", "USDT", "base", "USDC", 2400.0, "0x000000000000000000000000000000000000dEaD", "advanced", 6.0, 1),
    ]
    policy_results: list[dict[str, Any]] = []
    running_usd = 0.0
    approved_for_receipt: list[dict[str, Any]] = []
    for req in agent_requests:
        verdict = evaluate_payout(req, policy, batch_running_usd=running_usd)
        row = {
            "payout_id": req.payout_id,
            "label": req.label,
            "corridor": f"{req.origin_chain.upper()} {req.origin_symbol} → {req.dest_chain.upper()} {req.dest_symbol}",
            "amount_usd": req.amount_usd,
            "confidentiality": req.confidentiality,
            "split_tranches": req.split_tranches,
            **verdict.to_dict(),
        }
        policy_results.append(row)
        if verdict.verdict in ("APPROVED", "TIMELOCK_HELD"):
            running_usd += req.amount_usd
            approved_for_receipt.append(
                {
                    "payout_id": req.payout_id,
                    "label": req.label,
                    "origin_chain": req.origin_chain,
                    "dest_chain": req.dest_chain,
                    "amount_usd": req.amount_usd,
                    "recipient": req.recipient,
                    "confidentiality": req.confidentiality,
                }
            )

    # 6. BscScan Public vs NEAR Confidential Intents Metadata Leakage Comparison
    privacy_comparison = {
        "public_bridge": score_onchain_exposure(settlement_mode="public_bridge", amount_usd=1200.0, num_tranches=1, has_timing_jitter=False),
        "near_confidential_basic": score_onchain_exposure(settlement_mode="basic", amount_usd=1200.0, num_tranches=1, has_timing_jitter=False),
        "shieldedflow_advanced_split": score_onchain_exposure(settlement_mode="advanced_split", amount_usd=1200.0, num_tranches=3, has_timing_jitter=True),
        "near_confidential_intents_native": score_onchain_exposure(settlement_mode="confidential_intents", amount_usd=1200.0, num_tranches=1, has_timing_jitter=True),
    }

    # 7. Selective-Disclosure Merkle Audit Receipt + Self-Verification of Leaf 0
    merkle_receipt = build_selective_disclosure_batch(
        batch_id=f"batch-{run_id}",
        entries=approved_for_receipt,
        budget_cap_usd=policy.max_batch_usd,
    )
    sample_leaf = merkle_receipt["leaves"][0]
    merkle_self_verified = verify_merkle_inclusion(
        sample_leaf["disclosable_leaf"],
        sample_leaf["merkle_proof"],
        merkle_receipt["merkle_root"],
    )

    avg_spread_bps = round(sum(c["effective_spread_bps"] for c in live_corridors) / len(live_corridors), 2)
    avg_eta_sec = round(sum(int(c["time_estimate_seconds"] or 0) for c in live_corridors) / len(live_corridors), 1)
    exposure_drop_pct = round(
        ((privacy_comparison["public_bridge"]["exposure_score_0_to_100"] - privacy_comparison["shieldedflow_advanced_split"]["exposure_score_0_to_100"])
         / privacy_comparison["public_bridge"]["exposure_score_0_to_100"]) * 100.0,
        1,
    )

    evidence_core = {
        "schema_version": "shieldedflow.bnb.v1",
        "run_id": run_id,
        "started_at_utc": started_at,
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "near_intents_environment": {
            "oneclick_endpoint": client.config.base_url,
            "near_rpc_endpoint": client.config.near_rpc_url,
            "total_active_tokens": len(all_tokens),
            "bnb_chain_tokens_count": len(bnb_tokens),
            "bnb_chain_symbols": sorted({t["symbol"] for t in bnb_tokens}),
            "live_api_calls_executed": len(client.call_log),
            "partner_api_key_configured": bool(client.config.partner_api_key),
            "settlement_layer": "NEAR Confidential Intents Private Shard (intents.far)",
        },
        "erc191_user_session_proof": {
            **auth_proof,
            "private_balances_read": True,
            "private_balances_count": len(balances_proof["balances"]),
            "session_refresh_verified": refresh_proof["refreshed"],
        },
        "summary_metrics": {
            "live_bnb_corridors_verified": len(live_corridors),
            "split_tranches_quoted_live": len(split_quotes),
            "avg_spread_bps": avg_spread_bps,
            "avg_settlement_eta_seconds": avg_eta_sec,
            "public_exposure_score": privacy_comparison["public_bridge"]["exposure_score_0_to_100"],
            "shieldedflow_exposure_score": privacy_comparison["shieldedflow_advanced_split"]["exposure_score_0_to_100"],
            "exposure_reduction_pct": exposure_drop_pct,
            "policy_approved_count": sum(1 for r in policy_results if r["verdict"] == "APPROVED"),
            "policy_timelock_count": sum(1 for r in policy_results if r["verdict"] == "TIMELOCK_HELD"),
            "policy_blocked_count": sum(1 for r in policy_results if r["verdict"] == "BLOCKED"),
            "merkle_receipt_verified": merkle_self_verified,
        },
        "live_corridors": live_corridors,
        "anti_correlation_split_demo": {
            "target_payout_usd": 1200.0,
            "corridor": "BSC USDC → Arbitrum USDC",
            "tranches": split_quotes,
            "total_quoted_out_usd": round(sum(t["amount_out_usd"] for t in split_quotes), 4),
        },
        "agent_policy_audit": {
            "policy": {
                "agent_id": policy.agent_id,
                "max_single_payout_usd": policy.max_single_payout_usd,
                "max_batch_usd": policy.max_batch_usd,
                "timelock_threshold_usd": policy.timelock_threshold_usd,
                "max_spread_bps": policy.max_spread_bps,
                "require_confidential": policy.require_confidential,
            },
            "evaluations": policy_results,
        },
        "privacy_xray": privacy_comparison,
        "selective_disclosure_receipt": merkle_receipt,
    }

    return {
        "evidence_sha256": sha256_canonical(evidence_core),
        "evidence": evidence_core,
    }
